# frozen_string_literal: true

require "ipaddr"
require "json"
require "socket"

module OpenASN
  # The evidence behind one lookup: the Result, plus the exact range that
  # matched, every overlay that covers the IP (not only the one that won),
  # which build answered, and for each rule in `result.sources` where its
  # evidence lives (an upstream source from the build manifest, a Tier B
  # recipe URL with its fetch time, or the data repo file that holds our
  # sourced line).
  #
  # `evidence` follows `result.sources`, so a canonical overlay that covers
  # the IP but did not decide has no entry there. `overlay_sources` closes
  # that gap: one :upstream entry per key of `overlays` (:vpn and/or :dc),
  # read from the same snapshot's manifest, whichever rule won.
  #
  # Built off the hot path on purpose: `OpenASN.lookup` stays exactly as it
  # is, and nothing here can change a verdict (it calls the same
  # Classifier). Immutable, like Result.
  #
  # What it cannot tell: which LINE of an override file applies. The
  # artifact carries the flag bits a line produces, not the line; the
  # `evidence[].file_url` points at the file pinned to the data repo commit
  # the build was made from, and the ASN is the key to search for.
  class Explanation
    DATA_REPO = "https://github.com/openasn/openasn"
    IANA_REGISTRY = {
      ipv4: "https://www.iana.org/assignments/iana-ipv4-special-registry/",
      ipv6: "https://www.iana.org/assignments/iana-ipv6-special-registry/"
    }.freeze

    # client rule -> [kind, override file or upstream source id, what it means]
    OVERRIDE_RULES = {
      asn_vpn_provider: ["vpn_provider.txt", "ASN listed as VPN infrastructure"],
      asn_enterprise_gw: ["enterprise_gateway.txt", "ASN listed as a corporate secure web gateway (SWG/SASE)"],
      asn_mobile_carrier: ["mobile_carrier.txt", "ASN listed as a dedicated mobile carrier"],
      asn_hosting_extra: ["hosting_extra.txt", "ASN listed as hosting by OpenASN curation"],
      asn_cdn: ["cdn.txt", "ASN listed as a CDN"]
    }.freeze
    UPSTREAM_RULES = {
      x4b_vpn: ["x4bnet-lists_vpn", "inside the VPN range overlay built from X4BNet's hand-curated lists"],
      x4b_dc: ["x4bnet-lists_vpn", "inside the datacenter range overlay built from X4BNet's hand-curated lists"],
      asn_bad_asn: ["brianhama-bad-asn-list", "ASN is on brianhama/bad-asn-list (a hosting/cloud list, not an abuse score)"]
    }.freeze
    CATEGORY_RULES = %i[asn_category isp_transit_ambiguous asn_no_category].freeze
    # canonical overlay (a key of `overlays`) -> the client rule that cites it
    OVERLAY_RULES = { vpn: :x4b_vpn, dc: :x4b_dc }.freeze

    attr_reader :result, :network, :overlays, :tier_b, :dataset, :evidence

    # { vpn: {...}, dc: {...} } with exactly the keys of `overlays`: for each
    # canonical overlay covering the IP, the entry `evidence` would carry if
    # that overlay had decided, present here whichever rule did:
    #
    #   { rule: :x4b_dc, kind: :upstream, source: "x4bnet-lists_vpn",
    #     url: "https://github.com/X4BNet/lists_vpn", license: "MIT",
    #     fetched_at: "2026-10-02T19:53:10Z", note: "inside the datacenter range overlay ..." }
    #
    # :rule, :kind, :source and :note come from this client's rule table and
    # are always present. :url, :license and :fetched_at are copied from the
    # manifest.json of the build that answered (the one in `dataset`), and a
    # key that manifest does not state is absent, never guessed. A build that
    # recorded its upstream checks adds :checked_at and :cache_status between
    # :fetched_at and :note, under the same rule (see Snapshot.source_provenance
    # for what they mean and when a value is left out). {} when no canonical
    # overlay covers the IP.
    attr_reader :overlay_sources

    # overlay_sources is optional so code that builds an Explanation with the
    # original six keywords keeps working.
    def initialize(result:, network:, overlays:, tier_b:, dataset:, evidence:, overlay_sources: {})
      @result = result
      @network = network
      @overlays = overlays
      @tier_b = tier_b
      @dataset = dataset
      @evidence = evidence
      @overlay_sources = overlay_sources
      freeze
    end

    # New keys are only ever added at the end.
    def to_h
      { result: result.to_h, network: network, overlays: overlays, tier_b: tier_b,
        dataset: dataset, evidence: evidence, overlay_sources: overlay_sources }
    end

    def to_json(*args) = to_h.to_json(*args)

    def inspect
      "#<OpenASN::Explanation #{result.ip} verdict=#{result.verdict} sources=#{result.sources.inspect} " \
        "build=#{dataset[:build_id]}>"
    end
    alias to_s inspect

    class << self
      # snapshot: a loaded Snapshot. fetch_manifest: the parsed
      # fetch-manifest.json (for Tier B recipe URLs), or nil.
      def build(snapshot, ip_input, fetch_manifest: nil)
        result = Classifier.classify(snapshot, ip_input)
        family, ip_int = IP.parse(ip_input)
        provenance = snapshot.provenance
        recipes = (fetch_manifest || {}).fetch("sources", []).to_h { |s| [s["id"], s] }

        special = result.sources.first.to_s.start_with?("special_")
        layers = snapshot.family(family)
        base = special ? nil : layers.base.find_range(ip_int)
        tier_b = special ? [] : tier_b_hits(snapshot, family, ip_int, recipes)
        overlays = special ? {} : canonical_overlays(layers, family, ip_int)

        new(
          result: result,
          network: base && network_for(family, base),
          overlays: overlays,
          tier_b: tier_b,
          dataset: dataset_for(snapshot, provenance),
          evidence: result.sources.map { |rule| evidence_for(rule, family, result, provenance, tier_b) },
          overlay_sources: overlay_sources_for(overlays, provenance)
        )
      end

      private

      def network_for(family, (first, last, asn, _flags))
        { first: addr(family, first), last: addr(family, last), cidrs: cidrs(family, first, last), asn: asn }
      end

      def canonical_overlays(layers, family, ip_int)
        { vpn: layers.vpn.range_at(ip_int), dc: layers.dc.range_at(ip_int) }
          .compact.transform_values { |(f, l)| { first: addr(family, f), last: addr(family, l) } }
      end

      # Keyed like `overlays` and built by the same `upstream` as `evidence`,
      # so the entry of an overlay that decided equals its evidence entry.
      def overlay_sources_for(overlays, provenance)
        overlays.to_h do |layer, _range|
          rule = OVERLAY_RULES.fetch(layer)
          [layer, upstream(rule, provenance, *UPSTREAM_RULES.fetch(rule))]
        end
      end

      def tier_b_hits(snapshot, family, ip_int, recipes)
        snapshot.overlays.filter_map do |entry|
          layer = family == :ipv4 ? entry.v4 : entry.v6
          next unless layer && (hit = layer.range_at(ip_int))

          recipe = recipes[entry.id] || {}
          { id: entry.id, maps_to: entry.maps_to, provider: entry.provider, role: entry.role,
            url: recipe_url(recipe, family), fetched_at: snapshot.tier_b_status.dig(entry.id.to_sym, :fetched_at),
            first: addr(family, hit[0]), last: addr(family, hit[1]) }.compact
        end
      end

      # Prefer the family's file. For a rotating download, cite the stable page.
      def recipe_url(recipe, family)
        (recipe["url_ipv6"] if family == :ipv6) || recipe["url"] || recipe["urls"]&.first || recipe["page_url"]
      end

      def dataset_for(snapshot, provenance)
        { build_id: snapshot.build_id, built_at: Time.at(snapshot.build_ts).utc.iso8601, origin: snapshot.origin,
          data_repo_commit: provenance[:data_repo_commit], pipeline_repo_commit: provenance[:pipeline_repo_commit],
          routeviews_rib_slot_utc: provenance[:routeviews_rib_slot_utc] }.compact
      end

      # rubocop:disable Metrics/MethodLength
      def evidence_for(rule, family, result, provenance, tier_b)
        name = rule.to_s
        if name.start_with?("special_")
          return { rule: rule, kind: :special_range, url: IANA_REGISTRY.fetch(family),
                   note: "IANA special-purpose address space; answered before any data layer" }
        end
        if (hit = tier_b.find { |t| t[:id] == name })
          return { rule: rule, kind: :tier_b, provider: hit[:provider], url: hit[:url], fetched_at: hit[:fetched_at],
                   note: "The Tier B list may come from an independent publisher" }.compact
        end
        if (file, note = OVERRIDE_RULES[rule])
          return { rule: rule, kind: :override, asn: result.asn, file: "data/overrides/#{file}",
                   file_url: file_url(provenance, file), note: note }
        end
        if (source_id, note = UPSTREAM_RULES[rule])
          return upstream(rule, provenance, source_id, note)
        end
        if CATEGORY_RULES.include?(rule)
          return upstream(rule, provenance, "ipverse-as-metadata",
                          "category #{result.category || 'none'} / role #{result.network_role || 'none'} for " \
                          "AS#{result.asn}; OpenASN's corrections.yml and eyeball_confirm.txt override upstream " \
                          "when they list this ASN")
            .merge(overrides: %w[corrections.yml eyeball_confirm.txt].map { |f| file_url(provenance, f) })
        end
        if rule == :unrouted
          return upstream(rule, provenance, "routeviews",
                          "no origin ASN for this address in the build's RouteViews-derived backbone")
        end
        { rule: rule, kind: :unknown_rule }
      end
      # rubocop:enable Metrics/MethodLength

      # checked_at and cache_status are the build's own record of its last
      # upstream check, already filtered by Snapshot.source_provenance, and
      # absent for a build that did not record them.
      def upstream(rule, provenance, source_id, note)
        src = provenance[:sources][source_id] || {}
        { rule: rule, kind: :upstream, source: source_id, url: src["url"], license: src["license"],
          fetched_at: src["fetched_at"], checked_at: src["checked_at"], cache_status: src["cache_status"],
          note: note }.compact
      end

      def file_url(provenance, file)
        "#{DATA_REPO}/blob/#{provenance[:data_repo_commit] || 'main'}/data/overrides/#{file}"
      end

      def addr(family, int) = IPAddr.new(int, family == :ipv4 ? Socket::AF_INET : Socket::AF_INET6).to_s

      # Smallest CIDR cover of [first, last] (exact: ranges in the artifact
      # are merged, so one range can be several prefixes).
      def cidrs(family, first, last)
        bits = family == :ipv4 ? 32 : 128
        out = []
        while first <= last
          size = first.zero? ? bits : [(first & -first).bit_length - 1, bits].min # trailing zero bits
          size -= 1 while size.positive? && first + (1 << size) - 1 > last
          out << "#{addr(family, first)}/#{bits - size}"
          first += 1 << size
        end
        out
      end
    end
  end
end
