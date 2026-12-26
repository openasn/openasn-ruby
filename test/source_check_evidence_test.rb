# frozen_string_literal: true

require "test_helper"

# What a build says about its last upstream check of each source:
# manifest.json `sources[].checked_at` and `sources[].cache_status`, carried
# into Snapshot#provenance and into every :upstream entry of OpenASN.explain.
#
# The manifests, the well-formed and malformed value tables and the JSON
# strings below are the same in the Python and JavaScript clients' suites
# (tests/test_source_check_evidence.py, test/sourceCheckEvidence.test.mjs),
# so the three clients answer alike, byte for byte.
class SourceCheckEvidenceTest < Minitest::Test
  COMMIT = "d6887bc1d0f2279b3fd83a7c8f4add40d5ebd719"
  TIER_B = { apple_relay: true, tor: true, clouds: true, vpn_providers: true, zscaler: true, nazgul_mixed: true }.freeze

  # Every manifest published before the fields existed.
  LEGACY_SOURCES = [
    { id: "routeviews", url: "https://www.routeviews.org/", license: "CC-BY-4.0", fetched_at: "2026-12-12T15:42:47Z" },
    { id: "ipverse-as-metadata", url: "https://github.com/ipverse/as-metadata", license: "CC0-1.0",
      fetched_at: "2026-12-12T15:44:35Z" },
    { id: "x4bnet-lists_vpn", url: "https://github.com/X4BNet/lists_vpn", license: "MIT",
      fetched_at: "2026-10-02T19:53:10Z" },
    { id: "brianhama-bad-asn-list", url: "https://github.com/brianhama/bad-asn-list", license: "MIT",
      fetched_at: "2026-07-04T21:58:31Z" }
  ].freeze

  # One source per thing a build can say, in the shape the pipeline writes.
  CHECKED_SOURCES = [
    # downloaded: the download is the check, one instant for both
    { id: "routeviews", url: "https://www.routeviews.org/", license: "CC-BY-4.0",
      fetched_at: "2026-12-12T15:42:47Z", checked_at: "2026-12-12T15:42:47Z", cache_status: "downloaded",
      inputs: [{ key: "routeviews/rib.20261212.1200.bz2", fetched_at: "2026-12-12T15:42:47Z",
                 checked_at: "2026-12-12T15:42:47Z", sha256: "a1" * 32, cache_status: "downloaded" }] },
    # revalidated: a file from November that upstream confirmed unchanged in December
    { id: "ipverse-as-metadata", url: "https://github.com/ipverse/as-metadata", license: "CC0-1.0",
      fetched_at: "2026-11-28T02:56:08Z", checked_at: "2026-12-12T15:44:35Z", cache_status: "revalidated",
      inputs: [{ key: "ipverse/as-metadata.json", fetched_at: "2026-11-28T02:56:08Z",
                 checked_at: "2026-12-12T15:44:35Z", sha256: "b2" * 32, cache_status: "revalidated" }] },
    # fallback: this build's request for one file failed, so the last
    # successful check of the source is an earlier build's
    { id: "x4bnet-lists_vpn", url: "https://github.com/X4BNet/lists_vpn", license: "MIT",
      fetched_at: "2026-10-02T19:53:10Z", checked_at: "2026-12-11T05:16:02Z", cache_status: "fallback",
      inputs: [{ key: "x4bnet/input-datacenter-ASN.txt", fetched_at: "2026-10-02T19:53:10Z",
                 checked_at: "2026-12-12T15:44:40Z", sha256: "c3" * 32, cache_status: "revalidated" },
               { key: "x4bnet/input-vpn-ASN.txt", fetched_at: "2026-10-02T19:53:11Z",
                 checked_at: "2026-12-11T05:16:02Z", sha256: "d4" * 32, cache_status: "fallback" }] },
    # unknown: the build holds no record, so no check date can be stated
    { id: "brianhama-bad-asn-list", url: "https://github.com/brianhama/bad-asn-list", license: "MIT",
      fetched_at: "2026-07-04T21:58:31Z", checked_at: nil, cache_status: "unknown",
      inputs: [{ key: "brianhama/bad-asn-list.csv", fetched_at: "2026-07-04T21:58:31Z",
                 checked_at: nil, sha256: nil, cache_status: "unknown" }] },
    # local: read from the data repo checkout, never over HTTP
    { id: "openasn-overrides", url: "https://github.com/openasn/openasn", license: "CC0-1.0",
      fetched_at: "2026-12-12T15:45:00Z", checked_at: nil, cache_status: "local", inputs: [] }
  ].freeze

  # JSON.generate(explain(ip).evidence), pinned in all three clients.
  LEGACY_X4B_JSON =
    '[{"rule":"x4b_vpn","kind":"upstream","source":"x4bnet-lists_vpn","url":"https://github.com/X4BNet/lists_vpn",' \
    '"license":"MIT","fetched_at":"2026-10-02T19:53:10Z",' \
    '"note":"inside the VPN range overlay built from X4BNet\'s hand-curated lists"}]'
  DOWNLOADED_JSON =
    '[{"rule":"unrouted","kind":"upstream","source":"routeviews","url":"https://www.routeviews.org/",' \
    '"license":"CC-BY-4.0","fetched_at":"2026-12-12T15:42:47Z","checked_at":"2026-12-12T15:42:47Z",' \
    '"cache_status":"downloaded",' \
    '"note":"no origin ASN for this address in the build\'s RouteViews-derived backbone"}]'
  REVALIDATED_JSON =
    '[{"rule":"asn_category","kind":"upstream","source":"ipverse-as-metadata",' \
    '"url":"https://github.com/ipverse/as-metadata","license":"CC0-1.0","fetched_at":"2026-11-28T02:56:08Z",' \
    '"checked_at":"2026-12-12T15:44:35Z","cache_status":"revalidated",' \
    '"note":"category isp / role access_provider for AS64500; OpenASN\'s corrections.yml and eyeball_confirm.txt ' \
    'override upstream when they list this ASN",' \
    "\"overrides\":[\"https://github.com/openasn/openasn/blob/#{COMMIT}/data/overrides/corrections.yml\"," \
    "\"https://github.com/openasn/openasn/blob/#{COMMIT}/data/overrides/eyeball_confirm.txt\"]}]"
  FALLBACK_JSON =
    '[{"rule":"x4b_vpn","kind":"upstream","source":"x4bnet-lists_vpn","url":"https://github.com/X4BNet/lists_vpn",' \
    '"license":"MIT","fetched_at":"2026-10-02T19:53:10Z","checked_at":"2026-12-11T05:16:02Z",' \
    '"cache_status":"fallback","note":"inside the VPN range overlay built from X4BNet\'s hand-curated lists"}]'
  UNKNOWN_JSON =
    '[{"rule":"asn_bad_asn","kind":"upstream","source":"brianhama-bad-asn-list",' \
    '"url":"https://github.com/brianhama/bad-asn-list","license":"MIT","fetched_at":"2026-07-04T21:58:31Z",' \
    '"cache_status":"unknown","note":"ASN is on brianhama/bad-asn-list (a hosting/cloud list, not an abuse score)"}]'

  WELL_FORMED_TIMESTAMPS = %w[
    2026-12-12T15:42:47Z 2026-01-01T00:00:00Z 2026-12-31T23:59:59Z 2028-02-29T12:00:00Z 2000-02-29T00:00:00Z
    1900-02-28T00:00:00Z 0001-01-01T00:00:00Z 0000-02-29T00:00:00Z 9999-12-31T23:59:59Z
  ].freeze
  MALFORMED_TIMESTAMPS = [
    "2026-12-12 15:42:47Z", "2026-12-12T15:42:47", "2026-12-12T15:42:47z", "2026-12-12t15:42:47Z",
    "2026-12-12T15:42:47+00:00", "2026-12-12T15:42:47.000Z", "2026-12-12T15:42Z", "2026-12-12", "20261212T154247Z",
    "2026-12-12T15:42:47Z\n", " 2026-12-12T15:42:47Z", "2026-12-12T15:42:47Z ", "2026-12-12T15:42:47ZZ",
    "2026-13-01T00:00:00Z", "2026-00-10T00:00:00Z", "2026-12-00T00:00:00Z", "2026-12-32T00:00:00Z",
    "2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2026-04-31T00:00:00Z", "2026-12-12T24:00:00Z",
    "2026-12-12T23:60:00Z", "2026-12-12T23:59:60Z", "2026-1-01T00:00:00Z", "02026-01-01T00:00:00Z",
    "\u0662\u0660\u0662\u0666-\u0661\u0662-\u0661\u0662T\u0661\u0665:\u0664\u0662:\u0664\u0667Z", # Arabic-Indic digits
    "", "never", 1_765_554_167, 1_765_554_167.5, true, false, [], ["2026-12-12T15:42:47Z"], {}
  ].freeze
  CACHE_STATUSES = %w[downloaded revalidated fallback offline local unknown].freeze
  MALFORMED_STATUSES = [
    "Downloaded", "DOWNLOADED", "downloaded ", " downloaded", "downloaded\n", "fresh", "stale", "ok", "cached",
    "re-validated", "download", "", nil, true, false, 0, 1, [], ["downloaded"], {}, { "status" => "downloaded" }
  ].freeze

  def setup
    super
    FixtureData.install_all(@test_data_dir)
    write_manifest(LEGACY_SOURCES)
    File.write(File.join(@test_data_dir, "fetch-manifest.json"), JSON.generate(
      sources: [{ id: "protonvpn", url: "https://example.org/protonvpn.txt", maps_to: "vpn" }]
    ))
    configure { |c| c.tier_b = TIER_B }
  end

  def write_manifest(sources)
    File.write(File.join(@test_data_dir, "manifest.json"), JSON.generate(
      format_version: 1, edition: "core", build_id: Time.at(FixtureData::BUILD_TS).utc.iso8601,
      stats: { routeviews: { rib_slot_utc: "20261212.1200" } },
      export_producer: { data_repo_commit: COMMIT, pipeline_repo_commit: "0263bee" },
      sources: sources
    ))
    OpenASN.dataset.reload!
  end

  def explain(ip) = OpenASN.explain(ip)
  def evidence_json(ip) = JSON.generate(explain(ip).evidence)

  # The parsed manifest source a client reads, from a Ruby literal.
  def source(fields) = JSON.parse(JSON.generate({ id: "x" }.merge(fields)))
  def provenance(fields) = OpenASN::Snapshot.provenance_from("sources" => [source(fields)])[:sources].fetch("x")

  # --- old data -------------------------------------------------------------

  def test_a_manifest_without_the_fields_explains_exactly_as_before
    e = explain("1.0.21.200")

    assert_equal LEGACY_X4B_JSON, JSON.generate(e.evidence)
    assert_equal %i[rule kind source url license fetched_at note], e.evidence.first.keys
    assert_equal %i[rule kind source url license fetched_at note], e.overlay_sources[:dc].keys
    assert_equal %i[rule kind source url license fetched_at note overrides], explain("1.0.0.10").evidence.first.keys
    assert_equal({ "url" => "https://github.com/X4BNet/lists_vpn", "license" => "MIT",
                   "fetched_at" => "2026-10-02T19:53:10Z" },
                 OpenASN.dataset.snapshot.provenance[:sources]["x4bnet-lists_vpn"])
  end

  def test_a_bad_source_does_not_hide_a_valid_receipt
    row = { "id" => "x4bnet-lists_vpn", "cache_status" => "revalidated" }
    sources = [nil, 2, [], "bad", {}, { "id" => [] }, row]
    provenance = OpenASN::Snapshot.provenance_from("sources" => sources)

    assert_equal({ "x4bnet-lists_vpn" => { "cache_status" => "revalidated" } }, provenance[:sources])
    assert_empty OpenASN::Snapshot.provenance_from("sources" => { "other" => row })[:sources]
  end

  # A real published manifest, whichever shape the bundled release has.
  def test_the_bundled_seed_keeps_what_its_manifest_states
    OpenASN.reset!
    configure do |c|
      c.data_dir = Dir.mktmpdir("openasn-empty", @test_data_dir)
      c.logger = Logger.new(File::NULL)
    end
    stated = JSON.parse(File.read(File.join(OpenASN::Snapshot::SEED_DIR, "manifest.json")))["sources"]
    sources = OpenASN.dataset.snapshot.provenance[:sources]

    assert_equal :seed, OpenASN.dataset_info[:origin]
    assert_equal stated.map { |src| src["id"] }, sources.keys
    stated.each do |src|
      kept = sources.fetch(src["id"])

      assert_equal src.slice("url", "license", "fetched_at"), kept.slice("url", "license", "fetched_at")
      assert_empty kept.keys - %w[url license fetched_at checked_at cache_status]
      assert_equal src.key?("cache_status"), kept.key?("cache_status")
    end
  end

  # --- fresh ----------------------------------------------------------------

  def test_a_downloaded_source_states_one_instant_for_download_and_check
    write_manifest(CHECKED_SOURCES)
    entry = explain("1.0.13.1").evidence.first

    assert_equal DOWNLOADED_JSON, evidence_json("1.0.13.1")
    assert_equal "downloaded", entry[:cache_status]
    assert_equal entry[:fetched_at], entry[:checked_at]
  end

  def test_a_revalidated_source_keeps_its_download_date_and_adds_the_later_check
    write_manifest(CHECKED_SOURCES)
    entry = explain("1.0.0.10").evidence.first

    assert_equal REVALIDATED_JSON, evidence_json("1.0.0.10")
    assert_equal %w[2026-11-28T02:56:08Z 2026-12-12T15:44:35Z revalidated],
                 entry.values_at(:fetched_at, :checked_at, :cache_status)
    assert_equal %i[rule kind source url license fetched_at checked_at cache_status note overrides], entry.keys
  end

  # --- fallback -------------------------------------------------------------

  def test_a_fallback_source_says_so_and_dates_the_last_check_that_succeeded
    write_manifest(CHECKED_SOURCES)
    e = explain("1.0.21.200") # the vpn overlay decides; the dc overlay covers the IP too

    assert_equal FALLBACK_JSON, JSON.generate(e.evidence)
    assert_equal %w[2026-10-02T19:53:10Z 2026-12-11T05:16:02Z fallback],
                 e.evidence.first.values_at(:fetched_at, :checked_at, :cache_status)
    assert_equal e.evidence.first, e.overlay_sources[:vpn]
    assert_equal %w[2026-12-11T05:16:02Z fallback], e.overlay_sources[:dc].values_at(:checked_at, :cache_status)
  end

  def test_overlay_sources_carry_the_check_when_another_rule_decides
    write_manifest(CHECKED_SOURCES)
    e = explain("1.0.30.10") # the Apple relay list decides over the dc overlay

    assert_equal [:apple_private_relay], e.result.sources
    assert_equal({ rule: :x4b_dc, kind: :upstream, source: "x4bnet-lists_vpn",
                   url: "https://github.com/X4BNet/lists_vpn", license: "MIT", fetched_at: "2026-10-02T19:53:10Z",
                   checked_at: "2026-12-11T05:16:02Z", cache_status: "fallback",
                   note: "inside the datacenter range overlay built from X4BNet's hand-curated lists" },
                 e.overlay_sources[:dc])
  end

  def test_a_fallback_without_a_complete_check_record_states_no_date
    write_manifest([CHECKED_SOURCES[2].merge(checked_at: nil)])
    entry = explain("1.0.21.200").evidence.first

    assert_equal "fallback", entry[:cache_status]
    refute entry.key?(:checked_at)
    assert_equal "2026-10-02T19:53:10Z", entry[:fetched_at]
  end

  # --- null -----------------------------------------------------------------

  def test_a_null_check_date_is_absent_from_the_explanation_and_nil_in_provenance
    write_manifest(CHECKED_SOURCES)
    entry = explain("1.0.7.9").evidence.first

    assert_equal UNKNOWN_JSON, evidence_json("1.0.7.9")
    assert_equal %i[rule kind source url license fetched_at cache_status note], entry.keys
    sources = OpenASN.dataset.snapshot.provenance[:sources]
    assert_equal({ "url" => "https://github.com/brianhama/bad-asn-list", "license" => "MIT",
                   "fetched_at" => "2026-07-04T21:58:31Z", "checked_at" => nil, "cache_status" => "unknown" },
                 sources["brianhama-bad-asn-list"])
    assert_equal({ "url" => "https://github.com/openasn/openasn", "license" => "CC0-1.0",
                   "fetched_at" => "2026-12-12T15:45:00Z", "checked_at" => nil, "cache_status" => "local" },
                 sources["openasn-overrides"])
  end

  def test_null_and_absent_fields_never_invent_a_value
    assert_equal({ "fetched_at" => nil }, provenance(fetched_at: nil))
    assert_equal({ "fetched_at" => nil, "checked_at" => nil }, provenance(fetched_at: nil, checked_at: nil))
    assert_equal({ "checked_at" => nil }, provenance(checked_at: nil, cache_status: nil))
    assert_equal({}, provenance(cache_status: nil))
    assert_equal({ "cache_status" => "offline" }, provenance(cache_status: "offline"))
  end

  # --- well formed and malformed ---------------------------------------------

  def test_every_status_the_pipeline_writes_is_carried
    CACHE_STATUSES.each do |status|
      assert_equal({ "cache_status" => status }, provenance(cache_status: status), status)
    end
    assert_equal CACHE_STATUSES, OpenASN::Snapshot::SOURCE_CACHE_STATUSES
  end

  def test_an_unrecognized_status_is_dropped_and_nothing_else_with_it
    MALFORMED_STATUSES.each do |status|
      assert_equal({ "url" => "u", "fetched_at" => "2026-10-02T19:53:10Z", "checked_at" => "2026-12-12T15:42:47Z" },
                   provenance(url: "u", fetched_at: "2026-10-02T19:53:10Z", checked_at: "2026-12-12T15:42:47Z",
                              cache_status: status), status.inspect)
    end
  end

  def test_a_real_utc_instant_is_carried
    WELL_FORMED_TIMESTAMPS.each do |stamp|
      assert_equal({ "checked_at" => stamp }, provenance(checked_at: stamp), stamp)
    end
  end

  def test_a_malformed_check_date_is_dropped_and_nothing_else_with_it
    MALFORMED_TIMESTAMPS.each do |stamp|
      assert_equal({ "url" => "u", "fetched_at" => "2026-10-02T19:53:10Z", "cache_status" => "revalidated" },
                   provenance(url: "u", fetched_at: "2026-10-02T19:53:10Z", checked_at: stamp,
                              cache_status: "revalidated"), stamp.inspect)
    end
  end

  def test_fetched_at_is_copied_as_it_stands
    ["2026-10-02T19:53:10Z", "2026-10-02 19:53", "", 7, nil].each do |stamp|
      assert_equal({ "fetched_at" => stamp }, provenance(fetched_at: stamp), stamp.inspect)
    end
  end

  def test_malformed_fields_leave_the_explanation_as_an_older_build_would_give_it
    write_manifest(LEGACY_SOURCES.map { |src| src.merge(checked_at: "yesterday", cache_status: "fresh", inputs: "none") })

    assert_equal LEGACY_X4B_JSON, evidence_json("1.0.21.200")
    assert_equal LEGACY_SOURCES[2].slice(:url, :license, :fetched_at).transform_keys(&:to_s),
                 OpenASN.dataset.snapshot.provenance[:sources]["x4bnet-lists_vpn"]
  end

  def test_one_malformed_field_does_not_hide_the_well_formed_one
    write_manifest([CHECKED_SOURCES[2].merge(checked_at: "2026-12-11T05:16:02+00:00")])
    assert_equal [nil, "fallback"], explain("1.0.21.200").evidence.first.values_at(:checked_at, :cache_status)

    write_manifest([CHECKED_SOURCES[2].merge(cache_status: "stale")])
    assert_equal ["2026-12-11T05:16:02Z", nil], explain("1.0.21.200").evidence.first.values_at(:checked_at, :cache_status)
  end

  # --- what is never carried --------------------------------------------------

  LEAK = "https://signed.example.invalid/rib?X-Signature=SECRET"

  def test_per_file_inputs_and_anything_else_a_source_carries_stay_out
    hostile = CHECKED_SOURCES.map do |src|
      src.merge(etag: "W/\"SECRET-etag\"", last_error: "SECRET error text", path: "/home/SECRET/cache",
                inputs: [{ key: "SECRET/key.txt", url: LEAK, error: "SECRET input error", sha256: "e5" * 32,
                           fetched_at: "2026-12-12T15:42:47Z", checked_at: "2026-12-12T15:42:47Z",
                           cache_status: "downloaded" }])
    end
    write_manifest(hostile)

    OpenASN.dataset.snapshot.provenance[:sources].each_value do |src|
      assert_empty src.keys - %w[url license fetched_at checked_at cache_status]
    end
    %w[1.0.0.10 1.0.7.9 1.0.13.1 1.0.21.200 1.0.30.10 1.0.33.7 1.0.8.20 100.64.0.1 2001:db8:3::1].each do |ip|
      json = explain(ip).to_json

      refute_includes json, "SECRET", ip
      refute_includes json, "inputs", ip
      refute_includes json, "sha256", ip
    end
    assert_equal FALLBACK_JSON, evidence_json("1.0.21.200")
  end

  def test_lists_this_server_fetched_gain_nothing
    state_path = File.join(@test_data_dir, "overlays", "state.json")
    state = JSON.parse(File.read(state_path))
    fetched_at = state.dig("sources", "protonvpn", "fetched_at")
    state["sources"]["protonvpn"].merge!("checked_at" => "2026-12-12T15:42:47Z", "cache_status" => "revalidated",
                                         "inputs" => [{ "key" => "SECRET/key.txt", "url" => LEAK }])
    File.write(state_path, JSON.generate(state))
    File.write(File.join(@test_data_dir, "fetch-manifest.json"), JSON.generate(
      sources: [{ id: "protonvpn", url: "https://example.org/protonvpn.txt", maps_to: "vpn",
                  checked_at: "2026-12-12T15:42:47Z", cache_status: "downloaded", inputs: [{ url: LEAK }] }]
    ))
    write_manifest(CHECKED_SOURCES)
    e = explain("1.0.33.7")

    assert_equal [:protonvpn], e.result.sources
    assert_equal [{ id: "protonvpn", maps_to: "vpn", provider: "ProtonVPN", url: "https://example.org/protonvpn.txt",
                    fetched_at: fetched_at, first: "1.0.33.7", last: "1.0.33.7" }], e.tier_b
    assert_equal({ rule: :protonvpn, kind: :tier_b, provider: "ProtonVPN", url: "https://example.org/protonvpn.txt",
                   fetched_at: fetched_at, note: "Tier B list fetched by this server from the original publisher" },
                 e.evidence.first)
    assert_equal %i[maps_to fetched_at records last_error], OpenASN.dataset_info[:tier_b_status][:protonvpn].keys
    refute_includes e.to_json, "SECRET"
  end

  def test_override_and_special_range_evidence_gain_nothing
    write_manifest(CHECKED_SOURCES)

    assert_equal %i[rule kind asn file file_url note], explain("1.0.8.20").evidence.first.keys
    assert_equal %i[rule kind url note], explain("100.64.0.1").evidence.first.keys
    assert_equal %i[build_id built_at origin data_repo_commit pipeline_repo_commit routeviews_rib_slot_utc],
                 explain("1.0.0.1").dataset.keys
  end

  # --- lookups ----------------------------------------------------------------

  IPS = %w[1.0.0.1 1.0.1.1 1.0.5.1 1.0.6.1 1.0.7.1 1.0.8.1 1.0.9.1 1.0.10.1 1.0.11.1 1.0.12.1 1.0.13.1
           1.0.20.1 1.0.21.1 1.0.21.200 1.0.30.10 1.0.31.5 1.0.31.20 1.0.32.1 1.0.33.7 1.0.34.1 1.0.35.1
           10.1.2.3 100.64.0.1 2001:db8:1::1 2001:db8:3::1 2001:db8:4::5 ::1].freeze

  def test_no_lookup_answer_depends_on_the_fields
    before = IPS.to_h { |ip| [ip, OpenASN.lookup(ip).to_h] }
    write_manifest(CHECKED_SOURCES)

    IPS.each do |ip|
      assert_equal before.fetch(ip), OpenASN.lookup(ip).to_h, ip
      assert_equal before.fetch(ip), explain(ip).result.to_h, ip
    end
  end
end
