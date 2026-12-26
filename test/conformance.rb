# frozen_string_literal: true

require "digest"
require "fileutils"
require "tmpdir"
require "yaml"
require_relative "../lib/openasn"

# Offline check of a release and the matching panel from the data repo. Only
# the native files are copied. The source directory may belong to a live app.
module OpenASNConformance
  REQUIRED = %w[openasn-ipv4.bin openasn-ipv6.bin].freeze
  OPTIONAL = %w[openasn-orgs.bin].freeze
  FIELDS = %w[ip expect asn rule gem_sources context context_flags tier_b provider note].freeze
  module_function

  def run(env = ENV, out: $stdout)
    dir, panel = env.values_at("OPENASN_CONFORMANCE_DIR", "OPENASN_CONFORMANCE_PANEL")
    raise ArgumentError, "set OPENASN_CONFORMANCE_DIR and OPENASN_CONFORMANCE_PANEL" if [dir, panel].any? { |s| s.to_s.empty? }

    bytes = File.binread(panel)
    core, context = parse_panel(bytes)
    Dir.mktmpdir("openasn-conformance-") do |tmp|
      build = stage(dir, tmp)
      out.puts "OpenASN build #{build}, panel SHA-256 #{Digest::SHA256.hexdigest(bytes)}"
      out.puts "#{core.size} core and #{context.size} context rows (#{core.size + context.size} total)"

      config = OpenASN::Configuration.new
      config.data_dir = tmp
      config.tier_b = {}
      errors = compare(config, core)
      install_overlays(tmp, context)
      config.tier_b = OpenASN::Configuration::TIER_B_DEFAULTS.transform_values { true }
      errors.concat(compare(config, context))
      raise "Conformance failed:\n#{errors.join("\n")}" unless errors.empty?

      out.puts "All rows matched"
    end
  end

  def parse_panel(bytes)
    rows = YAML.safe_load(bytes, aliases: false).fetch("checks")
    raise ArgumentError, "expected a list of checks" unless rows.is_a?(Array)

    seen = {}
    rows.each do |row|
      unknown = row.keys - FIELDS
      raise ArgumentError, "unknown fields: #{unknown.join(", ")}" unless unknown.empty?
      raise ArgumentError, "unknown context" if row.key?("context") && row["context"] != "gem"

      ip = row.fetch("ip")
      key = OpenASN::IP.parse(ip)
      raise ArgumentError, "duplicate IP #{ip}" if seen[key]

      seen[key] = true
      sources = row.fetch("gem_sources")
      raise ArgumentError, "no expected sources for #{ip}" unless sources.is_a?(Array) && !sources.empty?
      raise ArgumentError, "no verdict for #{ip}" if row.fetch("expect").to_s.empty?
    end
    core, context = rows.partition { |row| !row.key?("context") }
    raise ArgumentError, "expected both core and context rows" if core.empty? || context.empty?

    [core, context]
  end

  def stage(dir, tmp)
    raw = File.binread(File.join(dir, "manifest.json"))
    manifest = JSON.parse(raw)
    build = manifest.fetch("build_id")
    raise ArgumentError, "missing build_id" unless build.is_a?(String) && !build.strip.empty?

    pins = manifest.fetch("files").group_by { |file| file.fetch("name") }
    (REQUIRED + OPTIONAL).each do |name|
      file = File.join(dir, name)
      next if OPTIONAL.include?(name) && !File.exist?(file)

      entries = pins[name]
      raise ArgumentError, "expected one checksum for #{name}" unless entries&.size == 1

      bytes = File.binread(file)
      raise ArgumentError, "checksum mismatch for #{name}" unless Digest::SHA256.hexdigest(bytes) == entries.first["sha256"]

      File.binwrite(File.join(tmp, name), bytes)
    end
    File.binwrite(File.join(tmp, "manifest.json"), raw)
    build
  end

  # Construct just the addresses under test, taking names and semantics
  # from the bundled recipes. No request goes to a third-party publisher.
  def install_overlays(tmp, rows)
    manifest = JSON.parse(File.read(File.join(OpenASN::Snapshot::SEED_DIR, "fetch-manifest.json")))
    recipes = manifest.fetch("sources").to_h { |source| [source.fetch("id"), source] }
    groups = Hash.new { |hash, id| hash[id] = { ipv4: [], ipv6: [] } }
    rows.each do |row|
      family, ip = OpenASN::IP.parse(row.fetch("ip"))
      ids = [row["tier_b"]].compact
      Array(row["context_flags"]).each do |flag|
        recipe = recipes.values.find { |source| source["maps_to"] == "flag:#{flag}" }
        raise ArgumentError, "unknown context flag #{flag}" unless recipe

        ids << recipe.fetch("id")
      end
      raise ArgumentError, "no overlay requested for #{row.fetch("ip")}" if ids.empty?

      ids.each { |id| groups[id][family] << [ip, ip] }
    end
    store = OpenASN::OverlayStore.new(tmp)
    groups.each do |id, ranges|
      source = recipes.fetch(id)
      store.write(id, maps_to: source.fetch("maps_to"), provider: source["provider"], role: source["role"],
                      ranges_by_family: ranges.transform_values(&:sort))
    end
  end

  def compare(config, rows)
    snapshot = OpenASN::Snapshot.build(config)
    raise "release could not be loaded, refusing to test the bundled seed" unless snapshot.origin == :data_dir

    rows.flat_map do |row|
      result = OpenASN::Classifier.classify(snapshot, row.fetch("ip"))
      actual = { "expect" => result.verdict.to_s, "asn" => result.asn, "gem_sources" => result.sources.map(&:to_s),
                 "provider" => result.provider, "context_flags" => result.context_flags.map(&:to_s) }
      errors = row.slice(*actual.keys).filter_map do |key, expected|
        next if actual[key] == expected

        "#{row.fetch("ip")} #{key}: expected #{expected.inspect}, got #{actual[key].inspect}"
      end
      if row["tier_b"] && !actual.fetch("gem_sources").include?(row["tier_b"])
        errors << "#{row.fetch("ip")} expected source #{row["tier_b"]}"
      end
      errors
    end
  end
end
