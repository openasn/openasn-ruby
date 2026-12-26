# frozen_string_literal: true

require "bundler/gem_tasks"
require "rake/testtask"

Rake::TestTask.new(:test) do |t|
  t.libs << "test"
  t.libs << "lib"
  t.test_files = FileList["test/**/*_test.rb"]
end

desc "Check a release against spotchecks.yml (set OPENASN_CONFORMANCE_DIR and OPENASN_CONFORMANCE_PANEL)"
task :conformance do
  require_relative "test/conformance"
  OpenASNConformance.run
end

# The bundled seed is a slice of ONE official data release: its manifest.json
# and the files that manifest pins, byte for byte (lib/openasn/seed.rb). So a
# seed file is never edited by hand: a fix lands in the data repo and reaches
# the seed through seed:refresh. `rake build`, and with it `rake release`,
# refuses to package a seed that fails the check.
desc "Verify the bundled data seed against its own manifest.json (offline)"
task "seed:verify" do
  require_relative "lib/openasn"
  problems = OpenASN::Seed.problems
  unless problems.empty?
    abort "seed:verify: the bundled seed is incoherent. Repair it with `rake seed:refresh`, never by hand:\n  #{problems.join("\n  ")}"
  end
  puts "seed OK: build #{OpenASN::Seed.verify!['build_id']}, #{OpenASN::Seed::FILES.size - 1} files match manifest.json"
end
task build: "seed:verify"

desc "Refresh the bundled data seed from the latest OpenASN release (run before each gem release)"
task "seed:refresh" do
  require "open-uri"
  require "fileutils"
  require "tmpdir"
  require_relative "lib/openasn"
  base = ENV.fetch("OPENASN_RELEASE_URL", "https://github.com/openasn/openasn/releases/download/latest/") # tag-addressed, badge-immune: see Configuration#release_url
  seed = OpenASN::Snapshot::SEED_DIR
  # ATTRIBUTION.md travels with the bins: the gem redistributes them, and the
  # backbone is RouteViews-derived (CC BY 4.0) plus MIT inputs whose notices
  # must accompany copies (data repo DECISIONS.md D-SRC-2 (backbone) item 5).
  # The seed carries no orgs file on purpose: Snapshot reads openasn-orgs.bin
  # only from data_dir, so a fresh install has as_org nil until its first update.
  files = OpenASN::Seed::FILES
  download = lambda do |f|
    puts "downloading #{f}…"
    URI.open("#{base}#{f}", "User-Agent" => "openasn-seed-refresh", &:read) # rubocop:disable Security/Open
  end
  build_time = ->(json) { Time.iso8601(JSON.parse(json)["build_id"].to_s) rescue nil } # rubocop:disable Style/RescueModifier

  # The manifest first: it names the build, and it is all a refresh needs to
  # know that there is nothing to do.
  manifest = download.call("manifest.json").b
  incoming = build_time.call(manifest)
  bundled = File.exist?(File.join(seed, "manifest.json")) ? File.binread(File.join(seed, "manifest.json")) : nil
  current = bundled && build_time.call(bundled)
  if bundled == manifest && OpenASN::Seed.problems.empty?
    puts "seed is already this release (build #{current&.iso8601}) and coherent; nothing to do"
    next
  end
  if current && incoming && incoming < current && ENV["OPENASN_SEED_ALLOW_OLDER"] != "1"
    abort "seed:refresh: #{base} serves build #{incoming.iso8601}, OLDER than the bundled seed (#{current.iso8601}). " \
          "Set OPENASN_SEED_ALLOW_OLDER=1 if going back is intended."
  end

  Dir.mktmpdir("openasn-seed") do |stage|
    # Stage the whole slice and verify it AS A SET before the seed is touched:
    # checksums and sizes against the release's own manifest, that the
    # artifacts parse and are the build the manifest names, and that nothing
    # outside the seed policy came along. The rolling release is republished
    # nightly, so a refresh that straddles a publish fails here, not in a gem.
    (files - ["manifest.json"]).each { |f| File.binwrite(File.join(stage, f), download.call(f)) }
    File.binwrite(File.join(stage, "manifest.json"), manifest)
    problems = OpenASN::Seed.problems(stage)
    abort "seed:refresh: #{base} did not serve one coherent release; the seed is untouched:\n  #{problems.join("\n  ")}" unless problems.empty?

    # Payload first, manifest.json last, each through a rename: an interrupted
    # refresh leaves a seed that seed:verify rejects, never a torn file.
    FileUtils.mkdir_p(seed)
    files.each do |f|
      FileUtils.cp(File.join(stage, f), File.join(seed, "#{f}.tmp"))
      File.rename(File.join(seed, "#{f}.tmp"), File.join(seed, f))
    end
  end
  leftover = OpenASN::Seed.problems
  abort "seed:refresh: the refreshed seed is still incoherent:\n  #{leftover.join("\n  ")}" unless leftover.empty?

  puts "seed refreshed: build #{current&.iso8601 || 'none'} -> #{incoming.iso8601}, #{files.size - 1} files verified against manifest.json"
  puts "now run `bundle exec rake test`: the spot panel (seed_smoke_test) and the fetch-manifest contract " \
       "(BundledManifestConsistencyTest) decide whether this seed may ship"
  puts "remember: gem versions ship on CODE changes; data freshness flows through releases + UpdateJob, never through gem releases"
end

desc "Benchmark lookup latency against the bundled seed (RUN_BENCH=1 rake bench)"
task :bench do
  ENV["RUN_BENCH"] = "1"
  ruby "-Ilib", "-Itest", "test/bench.rb"
end

task default: :test
