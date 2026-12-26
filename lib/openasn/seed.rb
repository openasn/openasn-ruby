# frozen_string_literal: true

require "digest"
require "json"

module OpenASN
  # Integrity of the bundled seed (lib/openasn/data/seed).
  #
  # The seed is a slice of ONE official data release: that release's
  # manifest.json and the files it pins, byte for byte. That makes the seed
  # checkable against the public release it came from, and it keeps what
  # dataset_info and explain report (build id, provenance) true of the bytes
  # that answer.
  #
  # It only holds if nobody edits a seed file. The 2026-10-02 seed carried a
  # fetch-manifest.json re-synced by hand beside a manifest.json that still
  # pinned the old bytes, and nothing noticed. A recipe fix belongs in the
  # data repo; it reaches the seed through `rake seed:refresh` and running
  # apps through their next update.
  #
  # Nothing here runs on a lookup or at load. `rake seed:verify` (which
  # `rake build` depends on), `rake seed:refresh` and the test suite call it.
  module Seed
    ARTIFACTS = { "openasn-ipv4.bin" => :ipv4, "openasn-ipv6.bin" => :ipv6 }.freeze

    # Everything the seed ships. manifest.json comes last because a refresh
    # writes it last, as the updater does in data_dir. Seed policy: no org
    # names (openasn-orgs.bin) and no ASN table (asn-categories.csv). Those
    # reach data_dir through an update, never through the gem.
    FILES = [*ARTIFACTS.keys, "fetch-manifest.json", "ATTRIBUTION.md", "manifest.json"].freeze

    module_function

    # Every way `dir` differs from a coherent seed, one sentence each.
    # Empty when it is coherent.
    def problems(dir = Snapshot::SEED_DIR)
      present = Dir.exist?(dir) ? Dir.children(dir).reject { |f| f.start_with?(".") } : []
      found = (FILES - present).map { |f| "#{f} is missing" }
      found.concat((present - FILES).sort.map { |f| "#{f} does not belong in the seed (it ships only #{FILES.join(', ')})" })
      return found unless present.include?("manifest.json")

      manifest = begin
        JSON.parse(File.read(File.join(dir, "manifest.json")))
      rescue JSON::ParserError => e
        return found << "manifest.json is not valid JSON (#{e.message})"
      end
      return found << "manifest.json is not a release manifest" unless manifest.is_a?(Hash) && manifest["files"].is_a?(Array)

      build_ts = build_ts_of(manifest)
      found << "manifest.json has no usable build_id (#{manifest['build_id'].inspect})" unless build_ts

      pinned = manifest["files"].grep(Hash).to_h { |f| [f["name"], f] }
      (FILES - ["manifest.json"] & present).each do |name|
        found.concat(file_problems(name, File.binread(File.join(dir, name)), pinned[name], manifest, build_ts))
      end
      found
    end

    # -> the seed's parsed manifest. Raises IntegrityError naming every problem.
    def verify!(dir = Snapshot::SEED_DIR)
      found = problems(dir)
      raise IntegrityError, "seed in #{dir} is incoherent: #{found.join('; ')}" unless found.empty?

      JSON.parse(File.read(File.join(dir, "manifest.json")))
    end

    def build_ts_of(manifest)
      Time.iso8601(manifest["build_id"].to_s).to_i
    rescue ArgumentError
      nil
    end
    private_class_method :build_ts_of

    def file_problems(name, bytes, pin, manifest, build_ts)
      return ["#{name} is not pinned by manifest.json"] unless pin

      sha256 = Digest::SHA256.hexdigest(bytes)
      unless sha256 == pin["sha256"] && bytes.bytesize == pin["bytes"]
        return ["#{name} is not the file manifest.json pins: it is #{bytes.bytesize} bytes, sha256 #{sha256[0, 12]}…, " \
                "and the manifest says #{pin['bytes']} bytes, sha256 #{pin['sha256'].to_s[0, 12]}…"]
      end
      return artifact_problems(name, bytes, manifest, build_ts) if ARTIFACTS.key?(name)
      return [] unless name == "fetch-manifest.json"

      recipes = JSON.parse(bytes)
      recipes.is_a?(Hash) && recipes["sources"].is_a?(Array) ? [] : ["fetch-manifest.json has no source list"]
    rescue JSON::ParserError => e
      ["#{name} is not valid JSON (#{e.message})"]
    end
    private_class_method :file_problems

    # The checksums say the bytes are the release's. These say the release is
    # the build the manifest names: the artifact's own header carries the
    # build time (FORMAT.md build_unix_ts) and its record counts.
    def artifact_problems(name, bytes, manifest, build_ts)
      family = ARTIFACTS.fetch(name)
      parsed = BinaryFormat.parse_artifact(bytes)
      return ["#{name} is not an #{family} artifact"] unless parsed[:family] == family

      found = []
      if build_ts && parsed[:build_ts] != build_ts
        found << "#{name} was built at #{Time.at(parsed[:build_ts]).utc.iso8601} and manifest.json says build #{manifest['build_id']}"
      end
      counts = manifest.dig("stats", "layer_counts") || {}
      %i[base vpn dc].each do |layer|
        expected = counts["#{layer}_#{family}"]
        next if expected.nil? || parsed[layer].count == expected

        found << "#{name} holds #{parsed[layer].count} #{layer} records, manifest.json says #{expected}"
      end
      found
    rescue FormatError => e
      ["#{name} does not parse (#{e.message})"]
    end
    private_class_method :artifact_problems
  end
end
