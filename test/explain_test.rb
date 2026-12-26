# frozen_string_literal: true

require "test_helper"

# OpenASN.explain: the evidence behind a lookup. It must never change a
# verdict, and every rule in result.sources must point at where its
# evidence lives.
class ExplainTest < Minitest::Test
  COMMIT = "d6887bc1d0f2279b3fd83a7c8f4add40d5ebd719"

  def setup
    super
    FixtureData.install_all(@test_data_dir)
    write_manifest(export_producer: { data_repo_commit: COMMIT, pipeline_repo_commit: "0263bee" })
    File.write(File.join(@test_data_dir, "fetch-manifest.json"), JSON.generate(
      sources: [{ id: "protonvpn", url: "https://example.org/protonvpn.txt", maps_to: "vpn" },
                { id: "aws", url: "https://ip-ranges.amazonaws.com/ip-ranges.json", maps_to: "hosting" }]
    ))
    configure do |c|
      c.tier_b = { apple_relay: true, tor: true, clouds: true, vpn_providers: true, zscaler: true, nazgul_mixed: true }
    end
  end

  def write_manifest(extra = {})
    File.write(File.join(@test_data_dir, "manifest.json"), JSON.generate({
      format_version: 1, edition: "core", build_id: Time.at(FixtureData::BUILD_TS).utc.iso8601,
      stats: { routeviews: { rib_slot_utc: "20261212.1200" } },
      sources: [
        { id: "routeviews", url: "https://www.routeviews.org/", license: "CC-BY-4.0", fetched_at: "2026-12-12T15:42:47Z" },
        { id: "ipverse-as-metadata", url: "https://github.com/ipverse/as-metadata", license: "CC0-1.0",
          fetched_at: "2026-12-12T15:44:35Z" },
        { id: "x4bnet-lists_vpn", url: "https://github.com/X4BNet/lists_vpn", license: "MIT",
          fetched_at: "2026-10-02T19:53:10Z" },
        { id: "brianhama-bad-asn-list", url: "https://github.com/brianhama/bad-asn-list", license: "MIT",
          fetched_at: "2026-07-04T21:58:31Z" }
      ]
    }.merge(extra)))
  end

  def explain(ip) = OpenASN.explain(ip)

  def test_explain_never_changes_the_result
    %w[1.0.0.1 1.0.1.1 1.0.5.1 1.0.6.1 1.0.7.1 1.0.8.1 1.0.9.1 1.0.10.1 1.0.11.1 1.0.12.1 1.0.13.1
       1.0.20.1 1.0.21.1 1.0.21.200 1.0.30.10 1.0.31.5 1.0.31.20 1.0.32.1 1.0.33.7 1.0.34.1 1.0.35.1
       10.1.2.3 100.64.0.1 2001:db8:1::1 2001:db8:3::1 2001:db8:4::5 ::1].each do |ip|
      assert_equal OpenASN.lookup(ip).to_h, explain(ip).result.to_h, ip
    end
  end

  def test_an_asn_flag_rule_points_at_the_override_file_pinned_to_the_build_commit
    e = explain("1.0.8.20")

    assert_equal [:asn_vpn_provider], e.result.sources
    assert_equal({ first: "1.0.8.0", last: "1.0.8.255", cidrs: ["1.0.8.0/24"], asn: 64_508 }, e.network)
    assert_equal({ rule: :asn_vpn_provider, kind: :override, asn: 64_508, file: "data/overrides/vpn_provider.txt",
                   file_url: "https://github.com/openasn/openasn/blob/#{COMMIT}/data/overrides/vpn_provider.txt",
                   note: "ASN listed as VPN infrastructure" }, e.evidence.first)
  end

  def test_a_canonical_overlay_hit_names_the_overlay_range_and_its_upstream_source
    e = explain("1.0.20.5")

    assert_equal [:x4b_vpn], e.result.sources
    assert_equal({ vpn: { first: "1.0.20.0", last: "1.0.20.127" } }, e.overlays)
    ev = e.evidence.first
    assert_equal [:upstream, "x4bnet-lists_vpn", "https://github.com/X4BNet/lists_vpn", "MIT", "2026-10-02T19:53:10Z"],
                 ev.values_at(:kind, :source, :url, :license, :fetched_at)
  end

  def test_both_canonical_overlays_are_reported_even_when_one_decides
    e = explain("1.0.21.200") # vpn overlay 1.0.21.192/26 inside dc overlay 1.0.21.0/24

    assert_equal :vpn, e.result.verdict
    assert_equal %i[vpn dc], e.overlays.keys
    assert_equal({ first: "1.0.21.0", last: "1.0.21.255" }, e.overlays[:dc])
  end

  # overlay_sources: the upstream behind each canonical overlay in `overlays`,
  # whichever rule decided. X4B_DC is the whole entry, as documented.
  X4B_DC = { rule: :x4b_dc, kind: :upstream, source: "x4bnet-lists_vpn", url: "https://github.com/X4BNet/lists_vpn",
             license: "MIT", fetched_at: "2026-10-02T19:53:10Z",
             note: "inside the datacenter range overlay built from X4BNet's hand-curated lists" }.freeze

  def test_overlay_sources_cite_the_overlay_that_did_not_decide
    e = explain("1.0.21.200") # the vpn overlay decides; the dc overlay covers the IP too

    assert_equal [:x4b_vpn], e.result.sources
    assert_equal %i[vpn dc], e.overlay_sources.keys
    assert_equal e.evidence.first, e.overlay_sources[:vpn]
    assert_equal X4B_DC, e.overlay_sources[:dc]
  end

  def test_overlay_sources_survive_a_tier_b_win
    e = explain("1.0.30.10") # Apple relay list decides over the dc overlay

    assert_equal [:apple_private_relay], e.result.sources
    assert_equal :tier_b, e.evidence.first[:kind]
    assert_equal({ dc: X4B_DC }, e.overlay_sources)
  end

  def test_overlay_sources_survive_an_asn_rule_win_on_ipv6
    FixtureData.write_artifact(File.join(@test_data_dir, "openasn-ipv6.bin"),
                               family: :ipv6, base: FixtureData.base_rows_v6,
                               dc: [FixtureData.range("2001:db8:3::/64")])
    OpenASN.dataset.reload!
    e = explain("2001:db8:3::1") # the vpn_provider ASN flag (rule 6) outranks the dc overlay (rule 9)

    assert_equal [:asn_vpn_provider], e.result.sources
    assert_equal :override, e.evidence.first[:kind]
    assert_equal({ dc: { first: "2001:db8:3::", last: "2001:db8:3:0:ffff:ffff:ffff:ffff" } }, e.overlays)
    assert_equal({ dc: X4B_DC }, e.overlay_sources)
  end

  def test_overlay_sources_have_exactly_the_keys_of_overlays
    %w[1.0.0.1 1.0.8.20 1.0.13.1 1.0.20.5 1.0.21.1 1.0.21.200 1.0.30.10 1.0.31.5 1.0.31.20 1.0.32.1 1.0.33.7
       100.64.0.1 2001:db8:1::1 ::1].each do |ip|
      e = explain(ip)

      assert_equal e.overlays.keys, e.overlay_sources.keys, ip
    end
    assert_equal({}, explain("1.0.8.20").overlay_sources)
    assert_equal({}, explain("100.64.0.1").overlay_sources)
  end

  # What the client's rule table alone can say about the dc overlay.
  X4B_DC_UNSOURCED = X4B_DC.slice(:rule, :kind, :source, :note).freeze

  def test_overlay_sources_omit_what_the_manifest_does_not_state
    write_manifest(sources: [{ id: "x4bnet-lists_vpn", url: "https://github.com/X4BNet/lists_vpn", license: "MIT",
                               fetched_at: nil }])
    OpenASN.dataset.reload!
    assert_equal X4B_DC.except(:fetched_at), explain("1.0.30.10").overlay_sources[:dc]

    write_manifest(sources: [{ id: "routeviews", url: "https://www.routeviews.org/", license: "CC-BY-4.0",
                               fetched_at: "2026-12-12T15:42:47Z" }])
    OpenASN.dataset.reload!
    assert_equal X4B_DC_UNSOURCED, explain("1.0.30.10").overlay_sources[:dc]
  end

  def test_overlay_sources_without_a_manifest_claim_no_url_licence_or_date
    File.delete(File.join(@test_data_dir, "manifest.json")) # a hand-installed data_dir
    OpenASN.dataset.reload!
    e = explain("1.0.21.200")

    assert_equal :data_dir, e.dataset[:origin]
    assert_equal %i[vpn dc], e.overlay_sources.keys
    assert_equal X4B_DC_UNSOURCED, e.overlay_sources[:dc]
    assert_equal e.evidence.first, e.overlay_sources[:vpn]
  end

  def test_overlay_sources_keyword_is_optional
    e = OpenASN::Explanation.new(result: OpenASN.lookup("1.0.0.1"), network: nil, overlays: {}, tier_b: [],
                                 dataset: {}, evidence: [])

    assert_equal({}, e.overlay_sources)
    assert_equal({}, e.to_h[:overlay_sources])
  end

  def test_a_tier_b_hit_carries_the_recipe_url_and_this_servers_fetch_time
    e = explain("1.0.33.7")

    assert_equal [:protonvpn], e.result.sources
    hit = e.tier_b.find { |t| t[:id] == "protonvpn" }
    assert_equal ["vpn", "ProtonVPN", "https://example.org/protonvpn.txt", "1.0.33.7", "1.0.33.7"],
                 hit.values_at(:maps_to, :provider, :url, :first, :last)
    assert_match(/\A\d{4}-\d{2}-\d{2}T/, hit[:fetched_at])
    assert_equal :tier_b, e.evidence.first[:kind]
    assert_equal "https://example.org/protonvpn.txt", e.evidence.first[:url]
  end

  def recipes(*sources) = File.write(File.join(@test_data_dir, "fetch-manifest.json"), JSON.generate(sources: sources))

  def test_an_ipv6_hit_cites_the_recipes_ipv6_file_and_an_ipv4_hit_does_not
    recipes({ id: "tor_exits", url: "https://lists.example/v4", url_ipv6: "https://lists.example/v6" },
            { id: "protonvpn", url: "https://lists.example/v4", url_ipv6: "https://lists.example/v6" })

    v6 = explain("2001:db8:4::5")
    assert_equal "https://lists.example/v6", v6.tier_b.find { |t| t[:id] == "tor_exits" }[:url]
    assert_equal "https://lists.example/v6", v6.evidence.find { |ev| ev[:rule] == :tor_exits }[:url]
    assert_equal "https://lists.example/v4", explain("1.0.33.7").evidence.first[:url]

    recipes({ id: "tor_exits", url: "https://lists.example/both" })
    assert_equal "https://lists.example/both", explain("2001:db8:4::5").tier_b.first[:url]
  end

  def test_a_recipe_with_only_a_download_page_cites_that_page
    page = "https://downloads.example/details.aspx?id=1"
    recipes({ id: "protonvpn", resolver: "azure_download_page", page_url: page })
    e = explain("1.0.33.7")
    assert_equal [page, page], [e.tier_b.first[:url], e.evidence.first[:url]]

    recipes({ id: "protonvpn", urls: ["https://lists.example/1", "https://lists.example/2"], page_url: page })
    assert_equal "https://lists.example/1", explain("1.0.33.7").tier_b.first[:url]

    recipes({ id: "protonvpn" })
    refute explain("1.0.33.7").tier_b.first.key?(:url)
  end

  def test_every_covering_tier_b_list_is_listed_not_only_the_winner
    e = explain("1.0.30.10") # relay overlay + canonical dc + hosting category

    assert_equal :relay, e.result.verdict
    assert_includes e.tier_b.map { |t| t[:id] }, "apple_private_relay"
    assert_equal({ first: "1.0.30.0", last: "1.0.30.255" }, e.overlays[:dc])
  end

  def test_category_rules_name_the_upstream_and_the_overrides_that_can_replace_it
    e = explain("1.0.0.10")

    ev = e.evidence.first
    assert_equal [:asn_category, :upstream, "ipverse-as-metadata"], ev.values_at(:rule, :kind, :source)
    assert_equal %w[corrections.yml eyeball_confirm.txt].map { |f|
      "https://github.com/openasn/openasn/blob/#{COMMIT}/data/overrides/#{f}"
    }, ev[:overrides]
  end

  def test_hosting_by_asn_signals_explains_each_signal
    e = explain("1.0.7.9") # isp category + bad_asn flag -> hosting via bad_asn

    assert_equal [:asn_bad_asn], e.result.sources
    assert_equal ["brianhama-bad-asn-list", "MIT"], e.evidence.first.values_at(:source, :license)
  end

  def test_special_ranges_have_no_network_and_cite_the_iana_registry
    e = explain("100.64.0.1")

    assert_nil e.network
    assert_equal({}, e.overlays)
    assert_equal [], e.tier_b
    assert_equal :special_range, e.evidence.first[:kind]
    assert_equal "https://www.iana.org/assignments/iana-ipv4-special-registry/", e.evidence.first[:url]
    assert_equal "https://www.iana.org/assignments/iana-ipv6-special-registry/", explain("fd00::1").evidence.first[:url]
  end

  def test_unrouted_space_cites_the_backbone
    e = explain("1.0.13.1")

    assert_nil e.network
    assert_equal [:unrouted, :upstream, "routeviews"], e.evidence.first.values_at(:rule, :kind, :source)
  end

  def test_dataset_block_states_which_build_answered
    d = explain("1.0.0.1").dataset

    assert_equal Time.at(FixtureData::BUILD_TS).utc.iso8601, d[:build_id]
    assert_equal Time.at(FixtureData::BUILD_TS).utc.iso8601, d[:built_at]
    assert_equal [:data_dir, COMMIT, "0263bee", "20261212.1200"],
                 d.values_at(:origin, :data_repo_commit, :pipeline_repo_commit, :routeviews_rib_slot_utc)
  end

  def test_a_manifest_without_producer_block_falls_back_to_main
    write_manifest
    OpenASN.dataset.reload!

    e = explain("1.0.8.20")
    refute e.dataset.key?(:data_repo_commit)
    assert_equal "https://github.com/openasn/openasn/blob/main/data/overrides/vpn_provider.txt", e.evidence.first[:file_url]
  end

  def test_ipv6_ranges_and_cidrs
    e = explain("2001:db8:3::1")

    assert_equal({ first: "2001:db8:3::", last: "2001:db8:3:ffff:ffff:ffff:ffff:ffff",
                   cidrs: ["2001:db8:3::/48"], asn: 64_508 }, e.network)
  end

  def test_cidr_cover_is_exact_for_unaligned_ranges
    cidrs = ->(fam, a, b) { OpenASN::Explanation.send(:cidrs, fam, IPAddr.new(a).to_i, IPAddr.new(b).to_i) }

    assert_equal %w[10.0.0.1/32 10.0.0.2/31 10.0.0.4/31 10.0.0.6/32], cidrs.call(:ipv4, "10.0.0.1", "10.0.0.6")
    assert_equal %w[0.0.0.0/0], cidrs.call(:ipv4, "0.0.0.0", "255.255.255.255")
    assert_equal %w[::/0], cidrs.call(:ipv6, "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
  end

  def test_both_memory_modes_return_the_same_explanation
    packed = explain("1.0.21.200").to_h
    OpenASN.reset!
    configure do |c|
      c.data_dir = @test_data_dir
      c.memory_mode = :arrays
      c.tier_b = { apple_relay: true, tor: true, clouds: true, vpn_providers: true, zscaler: true, nazgul_mixed: true }
    end

    assert_equal packed, explain("1.0.21.200").to_h
    assert_equal({ first: "1.0.8.0", last: "1.0.8.255", cidrs: ["1.0.8.0/24"], asn: 64_508 }, explain("1.0.8.20").network)
  end

  def test_invalid_input_raises_like_lookup
    assert_raises(OpenASN::InvalidIPError) { explain("not-an-ip") }
  end

  def test_to_json_round_trips
    json = JSON.parse(explain("1.0.33.7").to_json)

    assert_equal %w[result network overlays tier_b dataset evidence overlay_sources], json.keys
    assert_equal "vpn", json.dig("result", "verdict")
    assert_equal({}, json["overlay_sources"])
  end

  def test_to_h_and_json_carry_overlay_sources_for_an_overlay_that_did_not_decide
    e = explain("1.0.30.10")

    assert_equal({ dc: X4B_DC }, e.to_h[:overlay_sources])
    assert_equal({ "dc" => JSON.parse(JSON.generate(X4B_DC)) }, JSON.parse(e.to_json)["overlay_sources"])
    assert_equal %i[result network overlays tier_b dataset evidence overlay_sources], e.to_h.keys
  end
end
