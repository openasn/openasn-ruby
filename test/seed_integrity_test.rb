# frozen_string_literal: true

require "test_helper"
require "digest"

# The bundled seed is a slice of ONE official data release: its manifest.json
# and the files that manifest pins, byte for byte. Nothing checked that, and
# a hand edit to fetch-manifest.json sat next to a manifest that still pinned
# the old bytes (the 2026-10-02 seed). These tests are that check:
# the first two run against the real seed, the rest prove on synthetic seeds
# that each kind of drift is caught.
class SeedIntegrityTest < Minitest::Test
  def test_the_bundled_seed_is_one_coherent_release
    problems = OpenASN::Seed.problems
    assert_empty problems, "bundled seed is incoherent (repair it with `rake seed:refresh`, " \
                           "never by hand):\n  #{problems.join("\n  ")}"
    assert_equal OpenASN.dataset_info[:build_id], OpenASN::Seed.verify!["build_id"]
  end

  # Seed policy: the two artifacts, the Tier B recipes, the credits and the
  # manifest. No org-name sidecar and no ASN table: those reach data_dir
  # through an update, never through the gem.
  def test_the_seed_ships_only_the_policy_files
    shipped = Dir.children(OpenASN::Snapshot::SEED_DIR).reject { |f| f.start_with?(".") }
    assert_equal %w[ATTRIBUTION.md fetch-manifest.json manifest.json openasn-ipv4.bin openasn-ipv6.bin],
                 shipped.sort
  end

  def test_the_gem_packages_exactly_the_seed_files
    root = File.expand_path("..", __dir__)
    skip "not a git checkout" unless File.exist?(File.join(root, ".git"))

    spec = Gem::Specification.load(File.join(root, "openasn.gemspec"))
    skip "gemspec did not load (no git?)" if spec.nil? || spec.files.empty?

    packaged = spec.files.select { |f| f.start_with?("lib/openasn/data/") }
    assert_equal OpenASN::Seed::FILES.map { |f| "lib/openasn/data/seed/#{f}" }.sort, packaged.sort
  end

  def test_a_coherent_synthetic_seed_has_no_problems
    assert_empty OpenASN::Seed.problems(build_seed)
  end

  # The incident itself: a seed file edited after the refresh.
  def test_a_hand_edited_file_is_caught
    dir = build_seed
    path = File.join(dir, "fetch-manifest.json")
    File.write(path, File.read(path).sub("example.test/a", "example.test/moved"))

    problems = OpenASN::Seed.problems(dir)
    assert_equal 1, problems.length
    assert_match(/fetch-manifest\.json is not the file manifest\.json pins/, problems.first)
    error = assert_raises(OpenASN::IntegrityError) { OpenASN::Seed.verify!(dir) }
    assert_includes error.message, "fetch-manifest.json"
  end

  def test_an_edit_that_keeps_the_size_is_caught
    dir = build_seed
    path = File.join(dir, "ATTRIBUTION.md")
    File.write(path, File.read(path).tr("c", "k"))

    assert_match(/ATTRIBUTION\.md is not the file manifest\.json pins/, OpenASN::Seed.problems(dir).join)
  end

  # Checksums can agree while the set still mixes two builds: the manifest
  # of one night beside artifacts of another, re-pinned by hand.
  def test_artifacts_from_another_build_are_caught
    dir = build_seed(build_id: Time.at(FixtureData::BUILD_TS + 86_400).utc.iso8601)

    problems = OpenASN::Seed.problems(dir)
    assert_equal 2, problems.length
    assert(problems.all? { |p| p.include?("manifest.json says build") })
  end

  def test_record_counts_that_disagree_with_the_manifest_are_caught
    dir = build_seed(layer_counts: { "base_ipv4" => 1, "base_ipv6" => 4 })

    assert_match(/openasn-ipv4\.bin holds \d+ base records, manifest\.json says 1/,
                 OpenASN::Seed.problems(dir).join)
  end

  def test_an_artifact_of_the_wrong_family_is_caught
    dir = build_seed { |d| FileUtils.cp(File.join(d, "openasn-ipv4.bin"), File.join(d, "openasn-ipv6.bin")) }

    assert_match(/openasn-ipv6\.bin is not an ipv6 artifact/, OpenASN::Seed.problems(dir).join)
  end

  def test_an_artifact_that_does_not_parse_is_caught
    dir = build_seed { |d| File.binwrite(File.join(d, "openasn-ipv4.bin"), "OASN truncated") }

    assert_match(/openasn-ipv4\.bin does not parse/, OpenASN::Seed.problems(dir).join)
  end

  def test_an_org_list_in_the_seed_is_caught
    dir = build_seed
    FixtureData.write_orgs(File.join(dir, "openasn-orgs.bin"))
    File.write(File.join(dir, "asn-categories.csv"), "asn,org\n")

    problems = OpenASN::Seed.problems(dir)
    assert_equal 2, problems.length
    assert_match(/asn-categories\.csv does not belong in the seed/, problems[0])
    assert_match(/openasn-orgs\.bin does not belong in the seed/, problems[1])
  end

  def test_a_missing_file_is_caught
    dir = build_seed
    File.delete(File.join(dir, "ATTRIBUTION.md"))

    assert_equal ["ATTRIBUTION.md is missing"], OpenASN::Seed.problems(dir)
  end

  def test_a_file_the_manifest_does_not_pin_is_caught
    dir = build_seed(unpinned: "ATTRIBUTION.md")

    assert_equal ["ATTRIBUTION.md is not pinned by manifest.json"], OpenASN::Seed.problems(dir)
  end

  def test_an_unreadable_manifest_is_caught
    dir = build_seed
    File.write(File.join(dir, "manifest.json"), "{ not json")
    assert_match(/manifest\.json is not valid JSON/, OpenASN::Seed.problems(dir).join)

    File.write(File.join(dir, "manifest.json"), JSON.generate({ "build_id" => "yesterday", "files" => [] }))
    assert_match(/manifest\.json has no usable build_id/, OpenASN::Seed.problems(dir).join)

    assert_equal OpenASN::Seed::FILES.map { |f| "#{f} is missing" }, OpenASN::Seed.problems(File.join(dir, "nowhere"))
  end

  def test_recipes_that_are_not_a_source_list_are_caught
    dir = build_seed(recipes: "[]")

    assert_match(/fetch-manifest\.json has no source list/, OpenASN::Seed.problems(dir).join)
  end

  private

  # A seed-shaped directory built from the fixture artifacts, with a manifest
  # that pins what is on disk. The block runs before the manifest is written,
  # so whatever it changes is pinned too (drift that checksums cannot see).
  def build_seed(build_id: Time.at(FixtureData::BUILD_TS).utc.iso8601, layer_counts: nil, unpinned: nil,
                 recipes: JSON.generate({ schema_version: 1, sources: [{ id: "a", url: "https://example.test/a" }] }))
    dir = File.join(@test_data_dir, "seed")
    FileUtils.mkdir_p(dir)
    FixtureData.write_artifact(File.join(dir, "openasn-ipv4.bin"), family: :ipv4, base: FixtureData.base_rows_v4,
                                                                   vpn: FixtureData.vpn_rows_v4, dc: FixtureData.dc_rows_v4)
    FixtureData.write_artifact(File.join(dir, "openasn-ipv6.bin"), family: :ipv6, base: FixtureData.base_rows_v6)
    File.write(File.join(dir, "fetch-manifest.json"), recipes)
    File.write(File.join(dir, "ATTRIBUTION.md"), "# Credits\n\nSynthetic seed.\n")
    yield dir if block_given?

    pinned = (OpenASN::Seed::FILES - ["manifest.json", unpinned]).map do |name|
      bytes = File.binread(File.join(dir, name))
      { name: name, sha256: Digest::SHA256.hexdigest(bytes), bytes: bytes.bytesize }
    end
    counts = layer_counts || { "base_ipv4" => FixtureData.base_rows_v4.length, "vpn_ipv4" => FixtureData.vpn_rows_v4.length,
                               "dc_ipv4" => FixtureData.dc_rows_v4.length, "base_ipv6" => FixtureData.base_rows_v6.length }
    File.write(File.join(dir, "manifest.json"),
               JSON.generate({ format_version: 1, edition: "core", build_id: build_id, files: pinned,
                               stats: { layer_counts: counts } }))
    dir
  end
end
