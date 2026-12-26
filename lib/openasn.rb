# frozen_string_literal: true

# stdlib only (zero-dependency contract). "time" is load-bearing: it
# provides Time.parse / Time.iso8601 / Time#iso8601 used across the
# updater, overlay store, and staleness probes — do not assume another
# library loaded it (bare non-Rails processes won't have it).
require "time"

require_relative "openasn/version"
require_relative "openasn/errors"
require_relative "openasn/ip"
require_relative "openasn/binary_format"
require_relative "openasn/special_ranges"
require_relative "openasn/configuration"
require_relative "openasn/result"
require_relative "openasn/overlay_store"
require_relative "openasn/snapshot"
require_relative "openasn/seed"
require_relative "openasn/classifier"
require_relative "openasn/explanation"
require_relative "openasn/dataset"
require_relative "openasn/http_client"
require_relative "openasn/cidr_utils"
require_relative "openasn/parsers"
require_relative "openasn/tier_b"
require_relative "openasn/updater"
require_relative "openasn/middleware"
require_relative "openasn/railtie" if defined?(Rails::Railtie)

# OpenASN — offline IP origin intelligence.
#
#   OpenASN.lookup("203.0.113.42")
#   # => #<OpenASN::Result 203.0.113.42 verdict=unknown …>
#
#   r = OpenASN.lookup(request.remote_ip)
#   r.verdict          # :residential_isp | :mobile | :business | :hosting |
#                      # :vpn | :tor_exit | :relay | :enterprise_gateway |
#                      # :education | :government | :cgnat | :private | :unknown
#   r.infrastructure?  # verdict in {hosting, vpn, tor_exit} — the honest boolean
#   r.likely_human?    # verdict in {residential_isp, mobile, relay, cgnat, enterprise_gateway}
#   r.asn / r.as_org / r.category / r.network_role / r.provider / r.sources
#
# Every lookup is local (microseconds, no network). Data ships as a bundled
# seed and refreshes from OpenASN's nightly releases + Tier B authorities
# via OpenASN.update! / OpenASN::UpdateJob.
#
# REMEMBER WHAT VERDICTS MEAN: a clean/`residential_isp` verdict is absence
# of evidence, NOT proof of innocence — residential proxies are invisible
# to any offline dataset. `vpn`/`hosting`/`tor_exit` are high-confidence;
# treat everything else as a signal, not a sentence. Never hard-block
# `relay`, `cgnat`, or `mobile`: those are real people.
module OpenASN
  class << self
    def configuration
      @configuration ||= Configuration.new
    end

    def configure
      yield(configuration)
      # Config affects how snapshots load (data_dir, memory_mode, tier_b…):
      # drop any snapshot built under the old config. Cheap; lazy reload.
      @dataset = nil
    end

    def dataset
      @dataset ||= Dataset.new(configuration)
    end

    # Classify an IP (String or IPAddr). Never returns nil; raises
    # OpenASN::InvalidIPError (an ArgumentError) on unparseable input.
    def lookup(ip)
      Classifier.classify(dataset.snapshot, ip)
    end
    alias check lookup
    alias [] lookup

    # The evidence behind a lookup: the same Result, plus the matched range,
    # every overlay covering the IP, which build answered, and where each
    # rule's evidence lives (see OpenASN::Explanation). Slower than lookup
    # and allocation-heavy by design; use it for a page or an API that shows
    # its work, never on a request hot path. Raises like lookup.
    def explain(ip)
      Explanation.build(dataset.snapshot, ip, fetch_manifest: fetch_manifest)
    end

    # Like lookup, but returns nil on nil/blank/unparseable input instead of
    # raising — for analytics and rendering call sites where a missing or
    # garbage IP is ordinary data (an old DB row, a stripped header), not an
    # exceptional condition worth a begin/rescue at every call site.
    def try_lookup(ip)
      return nil if ip.nil? || (ip.is_a?(String) && ip.strip.empty?)

      lookup(ip)
    rescue InvalidIPError
      nil
    end

    # Refresh canonical artifacts + Tier B overlays now, atomically
    # swapping the in-memory dataset on success.
    # -> :updated | :tier_b_only | :unchanged | :locked
    def update!(force: false)
      Updater.new(configuration, dataset).run(force: force)
    end

    # Load the dataset at boot instead of on first lookup (call from an
    # initializer in latency-sensitive apps; first lazy load costs ~50-200ms
    # depending on memory_mode).
    def eager_load!
      dataset.eager_load!
    end

    def dataset_info
      dataset.info
    end

    # Cheap "is the on-disk data old?" probe that does NOT load the
    # dataset (used by the Railtie's boot staleness check). It judges the
    # data lookups are answered from: the downloaded build when data_dir
    # holds one, the bundled seed otherwise. Not the newer of the two:
    # downloaded data is served even when the gem's seed is newer (a gem
    # upgrade over a data_dir whose updates stopped), and a fresh seed must
    # not hide that.
    def data_stale_on_disk?(max_age: Dataset::STALE_AFTER)
      dir = configuration.data_dir
      downloaded = %w[openasn-ipv4.bin openasn-ipv6.bin manifest.json].all? { |f| File.exist?(File.join(dir, f)) }
      manifest = JSON.parse(File.read(File.join(downloaded ? dir : Snapshot::SEED_DIR, "manifest.json")))
      (Time.now - Time.iso8601(manifest["build_id"].to_s)) > max_age
    rescue JSON::ParserError, ArgumentError, TypeError, SystemCallError
      true # a build nobody can date is not known to be fresh
    end

    # The fetch-manifest the Tier B executor uses (data_dir copy, else the
    # bundled seed's), for recipe URLs in explanations. nil when unreadable.
    def fetch_manifest
      [File.join(configuration.data_dir, "fetch-manifest.json"),
       File.join(Snapshot::SEED_DIR, "fetch-manifest.json")].each do |path|
        next unless File.exist?(path)

        return JSON.parse(File.read(path))
      rescue JSON::ParserError
        next
      end
      nil
    end
    private :fetch_manifest

    # Test/console helper: forget configuration and loaded data.
    def reset!
      @configuration = nil
      @dataset = nil
    end
  end
end
