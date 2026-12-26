# frozen_string_literal: true

require "test_helper"
require_relative "conformance"
require "stringio"

class ConformanceTest < Minitest::Test
  def setup
    super
    FixtureData.install_canonical(@test_data_dir)
    @panel = path("panel.yml")
    @env = { "OPENASN_CONFORMANCE_DIR" => @test_data_dir, "OPENASN_CONFORMANCE_PANEL" => @panel }
    @rows = [
      { "ip" => "1.0.0.15", "asn" => 64_500, "expect" => "residential_isp", "gem_sources" => ["asn_category"] },
      { "ip" => "1.0.30.10", "context" => "gem", "expect" => "relay", "provider" => "iCloud Private Relay",
        "tier_b" => "apple_private_relay", "gem_sources" => ["apple_private_relay"] }
    ]
    @out = StringIO.new
    pin_files
  end

  def path(name) = File.join(@test_data_dir, name)

  def pin_files
    manifest = JSON.parse(File.read(path("manifest.json")))
    manifest["files"] = (OpenASNConformance::REQUIRED + OpenASNConformance::OPTIONAL).map do |name|
      { "name" => name, "sha256" => Digest::SHA256.file(path(name)).hexdigest }
    end
    File.write(path("manifest.json"), JSON.generate(manifest))
  end

  def check
    File.write(@panel, YAML.dump({ "checks" => @rows }))
    OpenASNConformance.run(@env, out: @out)
  end

  def test_local_overlay_and_recipe_are_ignored
    store = OpenASN::OverlayStore.new(@test_data_dir)
    store.write("tor_exits", maps_to: "tor_exit", ranges_by_family: { ipv4: [FixtureData.range("1.0.0.0/24")] })
    File.write(path("fetch-manifest.json"), "not a recipe")
    original = store.state
    check

    assert_equal original, store.state
    assert_includes @out.string, Digest::SHA256.file(@panel).hexdigest
    assert_includes @out.string, "1 core and 1 context"
    assert_includes @out.string, "All rows matched"
  end

  def test_the_optional_name_table_may_be_absent_but_must_match_when_present
    File.binwrite(path("openasn-orgs.bin"), "changed")
    assert_match(/checksum mismatch/, assert_raises(ArgumentError) { check }.message)
    FileUtils.rm(path("openasn-orgs.bin"))
    check
    assert_includes @out.string, "All rows matched"
  end

  def test_no_fallback_to_seed_or_unverified_data
    File.binwrite(path("openasn-ipv4.bin"), "broken")
    assert_match(/checksum mismatch/, assert_raises(ArgumentError) { check }.message)
    pin_files
    assert_match(/refusing to test the bundled seed/, assert_raises(RuntimeError) { check }.message)
  end

  def test_winning_path_and_provider_are_verified_alongside_verdict
    @rows.first["gem_sources"] = ["asn_bad_asn"]
    @rows.last["provider"] = "Example"
    error = assert_raises(RuntimeError) { check }
    assert_match(/gem_sources/, error.message)
    assert_match(/provider/, error.message)
    refute_includes @out.string, "All rows matched"
  end

  def test_an_incomplete_or_ambiguous_panel_cannot_pass
    @env.each_key { |name| assert_raises(ArgumentError) { OpenASNConformance.run(@env.except(name)) } }
    @rows << @rows.first.merge("gem_sources" => ["asn_category"])
    assert_match(/duplicate/, assert_raises(ArgumentError) { check }.message)
    @rows = @rows.take(1)
    assert_match(/both core and context/, assert_raises(ArgumentError) { check }.message)
  end
end
