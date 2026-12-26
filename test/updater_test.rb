# frozen_string_literal: true

require "test_helper"
require "digest"

class UpdaterTest < Minitest::Test
  RELEASE = "https://github.com/openasn/openasn/releases/download/latest/" # must mirror Configuration#release_url default (tag-addressed)

  def setup
    super
    # Fixture "release": build artifact bytes in memory and serve via webmock.
    @v4_path = File.join(@test_data_dir, "_r_v4.bin")
    @v6_path = File.join(@test_data_dir, "_r_v6.bin")
    @orgs_path = File.join(@test_data_dir, "_r_orgs.bin")
    FixtureData.write_artifact(@v4_path, family: :ipv4, base: FixtureData.base_rows_v4,
                                         vpn: FixtureData.vpn_rows_v4, dc: FixtureData.dc_rows_v4)
    FixtureData.write_artifact(@v6_path, family: :ipv6, base: FixtureData.base_rows_v6)
    FixtureData.write_orgs(@orgs_path)
    @v4 = File.binread(@v4_path)
    @v6 = File.binread(@v6_path)
    @orgs = File.binread(@orgs_path)
    [@v4_path, @v6_path, @orgs_path].each { |p| File.delete(p) }

    @recipes = JSON.generate({ schema_version: 1, sources: [] })
    @manifest = {
      format_version: 1, edition: "core", build_id: "2026-07-04T09:00:00Z",
      files: [
        { name: "openasn-ipv4.bin", sha256: Digest::SHA256.hexdigest(@v4), bytes: @v4.bytesize, records: 1 },
        { name: "openasn-ipv6.bin", sha256: Digest::SHA256.hexdigest(@v6), bytes: @v6.bytesize, records: 1 },
        { name: "openasn-orgs.bin", sha256: Digest::SHA256.hexdigest(@orgs), bytes: @orgs.bytesize, records: 3 },
        { name: "fetch-manifest.json", sha256: Digest::SHA256.hexdigest(@recipes), bytes: @recipes.bytesize, records: 0 }
      ]
    }.then { |h| JSON.generate(h) }

    # Tier B disabled for updater tests — exercised separately.
    configure { |c| c.tier_b = c.tier_b.transform_values { false } }
  end

  def stub_release!
    stub_request(:get, "#{RELEASE}manifest.json")
      .to_return(status: 200, body: @manifest, headers: { "ETag" => '"m1"' })
    stub_request(:get, "#{RELEASE}openasn-ipv4.bin").to_return(status: 200, body: @v4)
    stub_request(:get, "#{RELEASE}openasn-ipv6.bin").to_return(status: 200, body: @v6)
    stub_request(:get, "#{RELEASE}openasn-orgs.bin").to_return(status: 200, body: @orgs)
    stub_request(:get, "#{RELEASE}fetch-manifest.json")
      .to_return(status: 200, body: @recipes)
  end

  # Replace the recipe checksum to simulate a different release.
  def stub_manifest_pinning_recipes!(sha256, build_id: nil)
    manifest = JSON.parse(@manifest)
    manifest["build_id"] = build_id if build_id
    manifest["files"].find { |f| f["name"] == "fetch-manifest.json" }["sha256"] = sha256
    stub_request(:get, "#{RELEASE}manifest.json")
      .to_return(status: 200, body: JSON.generate(manifest), headers: { "ETag" => '"m-recipes"' })
  end

  def test_downloads_and_repairs_verified_attribution_when_listed
    credits = "Fixture credits.\n"
    manifest = JSON.parse(@manifest)
    manifest["files"] << { "name" => "ATTRIBUTION.md", "sha256" => Digest::SHA256.hexdigest(credits) }
    @manifest = JSON.generate(manifest)
    stub_release!
    stub_request(:get, "#{RELEASE}ATTRIBUTION.md").to_return(status: 200, body: credits)
    path = File.join(@test_data_dir, "ATTRIBUTION.md")

    assert_equal :updated, OpenASN.update!
    assert_equal credits, File.binread(path)
    File.delete(path)
    assert_equal :updated, OpenASN.update!
    assert_equal credits, File.binread(path)

    stub_request(:get, "#{RELEASE}ATTRIBUTION.md").to_return(status: 200, body: "different")
    assert_raises(OpenASN::IntegrityError) { OpenASN.update!(force: true) }
    assert_equal credits, File.binread(path)
    assert_empty Dir.glob(File.join(@test_data_dir, ".openasn-*"))
  end

  def test_a_well_formed_name_file_from_another_build_is_ignored
    stub_release!
    assert_equal :updated, OpenASN.update!
    path = File.join(@test_data_dir, "openasn-orgs.bin")
    File.binwrite(path, @orgs.sub("Fixture Residential ISP", "Changed Residential ISP"))

    snapshot = OpenASN::Snapshot.build(OpenASN.configuration)
    assert_equal :data_dir, snapshot.origin
    assert_nil snapshot.orgs
    assert_equal :updated, OpenASN.update!
    assert_equal "Fixture Residential ISP", OpenASN.lookup("1.0.0.42").as_org
  end

  def test_unconditional_304_and_invalid_manifests_are_update_errors
    stub_request(:get, "#{RELEASE}manifest.json").to_return(status: 304)
    assert_raises(OpenASN::UpdateError) { OpenASN.update! }
    ["[]", "not a manifest", '{"files":[null]}'].each do |body|
      stub_request(:get, "#{RELEASE}manifest.json").to_return(status: 200, body: body)
      assert_raises(OpenASN::UpdateError) { OpenASN.update! }
    end
  end

  def test_new_data_directories_are_private_and_existing_permissions_survive
    skip "POSIX permissions" if File::ALT_SEPARATOR

    path = File.join(@test_data_dir, "new")
    configure { |c| c.data_dir = path }
    stub_release!
    assert_equal :updated, OpenASN.update!
    assert_equal 0, File.stat(path).mode & 0o077
    File.chmod(0o750, path)
    OpenASN.update!
    assert_equal 0o750, File.stat(path).mode & 0o777
  end

  def test_full_update_downloads_verifies_and_swaps
    stub_release!

    assert_equal :updated, OpenASN.update!
    # Files landed atomically in data_dir:
    %w[openasn-ipv4.bin openasn-ipv6.bin openasn-orgs.bin manifest.json fetch-manifest.json].each do |f|
      assert File.exist?(File.join(@test_data_dir, f)), "missing #{f}"
    end
    assert_equal @recipes, File.read(File.join(@test_data_dir, "fetch-manifest.json"))
    # And the live dataset serves the new data, orgs included:
    r = OpenASN.lookup("1.0.0.42")
    assert_equal :residential_isp, r.verdict
    assert_equal "Fixture Residential ISP", r.as_org
    assert_equal :data_dir, OpenASN.dataset_info[:origin]
    assert_equal "2026-07-04T09:00:00Z", OpenASN.dataset_info[:build_id]
  end

  def test_etag_not_modified_means_unchanged
    stub_release!
    OpenASN.update!

    stub_request(:get, "#{RELEASE}manifest.json")
      .with(headers: { "If-None-Match" => '"m1"' })
      .to_return(status: 304)
    assert_equal :unchanged, OpenASN.update!
  end

  def test_a_304_repairs_only_missing_recipes_after_a_failed_first_download
    stub_release!
    path = File.join(@test_data_dir, "fetch-manifest.json")
    stub_request(:get, "#{RELEASE}fetch-manifest.json")
      .to_return({ status: 200, body: "wrong release" }, { status: 200, body: @recipes })
    assert_equal :updated, OpenASN.update!
    refute File.exist?(path)

    stub_request(:get, "#{RELEASE}manifest.json").with(headers: { "If-None-Match" => '"m1"' }).to_return(status: 304)
    2.times { assert_equal :unchanged, OpenASN.update! }
    assert_equal @recipes, File.read(path)
    assert_requested(:get, "#{RELEASE}fetch-manifest.json", times: 2)
    assert_requested(:get, "#{RELEASE}openasn-ipv4.bin", times: 1)
  end

  def test_same_build_repairs_a_damaged_recipe_file_without_redownloading_binaries
    stub_release!
    OpenASN.update!
    path = File.join(@test_data_dir, "fetch-manifest.json")
    File.write(path, "{}")

    assert_equal :unchanged, OpenASN.update!
    assert_equal @recipes, File.read(path)
    assert_requested(:get, "#{RELEASE}openasn-ipv6.bin", times: 1)
  end

  def test_same_build_id_skips_downloads
    stub_release!
    OpenASN.update!

    # Manifest re-served with a new etag but the same build_id: no downloads.
    stub_request(:get, "#{RELEASE}manifest.json")
      .to_return(status: 200, body: @manifest, headers: { "ETag" => '"m2"' })
    assert_equal :unchanged, OpenASN.update!
    # exactly the ONE download from the first update! — webmock counts by
    # URL pattern across the whole test, so times: 1 asserts "no re-download"
    assert_requested(:get, "#{RELEASE}openasn-ipv4.bin", times: 1)
  end

  def test_sha256_mismatch_refuses_install_and_keeps_previous_data
    stub_release!
    OpenASN.update!
    good_v4 = File.binread(File.join(@test_data_dir, "openasn-ipv4.bin"))

    tampered = @manifest.sub(Digest::SHA256.hexdigest(@v4), "0" * 64)
    stub_request(:get, "#{RELEASE}manifest.json")
      .to_return(status: 200, body: tampered.sub("09:00:00", "10:00:00"), headers: { "ETag" => '"m3"' })

    assert_raises(OpenASN::IntegrityError) { OpenASN.update!(force: true) }
    # Previous artifact untouched:
    assert_equal good_v4, File.binread(File.join(@test_data_dir, "openasn-ipv4.bin"))
    assert_equal :residential_isp, OpenASN.lookup("1.0.0.42").verdict
  end

  # FORMAT.md "Integrity": the release manifest pins fetch-manifest.json
  # like every other file, and this one decides which URLs the client fetches.
  def test_release_without_a_recipe_checksum_never_fetches_unverified_urls
    stub_release!
    stub_manifest_pinning_recipes!(nil)

    assert_equal :updated, OpenASN.update!
    assert_not_requested(:get, "#{RELEASE}fetch-manifest.json")
    refute File.exist?(File.join(@test_data_dir, "fetch-manifest.json"))
  end

  def test_a_pinned_recipe_file_must_still_contain_a_source_list
    stub_release!
    stub_manifest_pinning_recipes!(Digest::SHA256.hexdigest("{}"))
    stub_request(:get, "#{RELEASE}fetch-manifest.json").to_return(status: 200, body: "{}")

    assert_equal :updated, OpenASN.update!
    refute File.exist?(File.join(@test_data_dir, "fetch-manifest.json"))
  end

  def test_a_fetch_manifest_the_release_manifest_does_not_pin_is_not_installed
    stub_release!
    OpenASN.update!
    previous = File.read(File.join(@test_data_dir, "fetch-manifest.json"))

    log = StringIO.new
    configure { |c| c.logger = Logger.new(log) }
    stub_request(:get, "#{RELEASE}fetch-manifest.json")
      .to_return(status: 200, body: JSON.generate({ schema_version: 1, sources: [{ id: "from_another_build" }] }))
    stub_manifest_pinning_recipes!(Digest::SHA256.hexdigest(previous), build_id: "2026-07-05T09:00:00Z")

    # The artifacts are sound, so the canonical data still installs; only the
    # recipes stay on the copy that was already there.
    assert_equal :updated, OpenASN.update!
    assert_equal "2026-07-05T09:00:00Z", OpenASN.dataset_info[:build_id]
    assert_equal previous, File.read(File.join(@test_data_dir, "fetch-manifest.json"))
    assert_includes log.string, "fetch-manifest.json SHA-256 mismatch"
    refute File.exist?(File.join(@test_data_dir, "fetch-manifest.json.tmp"))
  end

  # An ETag or a build id says the RELEASE is unchanged, not that data_dir
  # still holds it. A pinned release never changes, so before this the gem
  # answered 304 -> :unchanged forever while every lookup came from the seed.
  def test_unusable_local_artifacts_are_downloaded_again_when_the_release_is_unchanged
    stub_release!
    OpenASN.update!
    File.binwrite(File.join(@test_data_dir, "openasn-ipv4.bin"), "torn")
    OpenASN.dataset.reload!
    assert_equal :seed, OpenASN.dataset_info[:origin]

    stub_request(:get, "#{RELEASE}manifest.json").with(headers: { "If-None-Match" => '"m1"' }).to_return(status: 304)
    assert_equal :updated, OpenASN.update!
    assert_equal :data_dir, OpenASN.dataset_info[:origin]
    assert_requested(:get, "#{RELEASE}openasn-ipv4.bin", times: 2)
  end

  def test_a_lost_org_sidecar_is_downloaded_again_when_the_release_is_unchanged
    stub_release!
    OpenASN.update!
    File.delete(File.join(@test_data_dir, "openasn-orgs.bin"))

    stub_request(:get, "#{RELEASE}manifest.json").with(headers: { "If-None-Match" => '"m1"' }).to_return(status: 304)
    assert_equal :updated, OpenASN.update!
    assert_equal "Fixture Residential ISP", OpenASN.lookup("1.0.0.42").as_org
  end

  def test_a_lost_local_manifest_is_downloaded_again_when_the_release_is_unchanged
    stub_release!
    OpenASN.update!
    File.delete(File.join(@test_data_dir, "manifest.json"))

    stub_request(:get, "#{RELEASE}manifest.json").with(headers: { "If-None-Match" => '"m1"' }).to_return(status: 304)
    assert_equal :updated, OpenASN.update!
    assert_equal "2026-07-04T09:00:00Z", OpenASN.dataset_info[:build_id]
  end

  # A manual install (artifacts copied in, manifest without checksums) has
  # nothing to verify against and must keep skipping a build it already has.
  def test_an_install_without_checksums_still_skips_a_build_it_already_has
    FixtureData.install_canonical(@test_data_dir)
    same_build = JSON.parse(@manifest).merge("build_id" => Time.at(FixtureData::BUILD_TS).utc.iso8601)
    stub_request(:get, "#{RELEASE}manifest.json")
      .to_return(status: 200, body: JSON.generate(same_build), headers: { "ETag" => '"m9"' })

    assert_equal :unchanged, OpenASN.update!
    assert_not_requested(:get, "#{RELEASE}openasn-ipv4.bin")
  end

  def test_manifest_fetch_failure_is_quiet_keep_stale_unless_forced
    stub_request(:get, "#{RELEASE}manifest.json").to_return(status: 500)
    assert_equal :unchanged, OpenASN.update!
    assert_raises(OpenASN::UpdateError) { OpenASN.update!(force: true) }
  end

  def test_manifest_missing_required_artifact_raises
    broken = JSON.generate(JSON.parse(@manifest).tap { |m| m["files"].shift }) # drop ipv4
    stub_request(:get, "#{RELEASE}manifest.json")
      .to_return(status: 200, body: broken, headers: { "ETag" => '"m4"' })
    assert_raises(OpenASN::UpdateError) { OpenASN.update!(force: true) }
  end

  def test_concurrent_update_skips_via_lock
    stub_release!
    FileUtils.mkdir_p(@test_data_dir)
    lock = File.open(File.join(@test_data_dir, ".update.lock"), File::RDWR | File::CREAT)
    assert lock.flock(File::LOCK_EX | File::LOCK_NB)
    # This process holds the lock via a separate descriptor… but flock is
    # per-process on the same file: use a subprocess to hold it instead.
    lock.flock(File::LOCK_UN)
    lock.close

    holder = spawn(RbConfig.ruby, "-e", <<~RUBY)
      f = File.open(File.join(#{@test_data_dir.inspect}, ".update.lock"), File::RDWR | File::CREAT)
      f.flock(File::LOCK_EX)
      sleep 5
    RUBY

    # Do NOT sleep a fixed interval hoping the child won the race: spawning a
    # Ruby VM takes as long as the machine is busy, and on a loaded box 0.4s
    # was not enough about half the time — the parent took the lock itself and
    # got :updated. Poll for the observable fact instead: as long as WE can
    # still take the lock non-blockingly, the child has not got it yet.
    assert wait_until(timeout: 15) { !try_lock_free?(File.join(@test_data_dir, ".update.lock")) },
           "child process never acquired the update lock"

    assert_equal :locked, OpenASN.update!
  ensure
    if holder
      Process.kill("TERM", holder)
      Process.wait(holder)
    end
  end

  # true when the lock is free (we grabbed it and immediately let go).
  def try_lock_free?(path)
    File.open(path, File::RDWR | File::CREAT) do |f|
      next false unless f.flock(File::LOCK_EX | File::LOCK_NB)

      f.flock(File::LOCK_UN)
      true
    end
  end

  def wait_until(timeout:, interval: 0.02)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return true if yield
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep interval
    end
  end

  def test_pin_version_changes_release_url
    configure { |c| c.pin_version = "v2026.07.04" }
    pinned = "https://github.com/openasn/openasn/releases/download/v2026.07.04/"
    stub = stub_request(:get, "#{pinned}manifest.json").to_return(status: 500)
    OpenASN.update!
    assert_requested(stub)
  end

  def test_default_release_url_is_tag_addressed_not_badge_addressed
    # `releases/download/latest/` (tag) vs `releases/latest/download/`
    # (GitHub's "Latest" badge = most recently created release). The badge
    # form served a frozen weekly snapshot once (2026-07-05, see data repo
    # DECISIONS.md D-REL-1) - this pins the default so nobody swaps the two
    # visually-identical shapes back. RELEASE above must mirror the default,
    # or every stub in this file silently stops covering the real URL.
    assert_equal RELEASE, OpenASN.configuration.release_url
    assert_includes RELEASE, "/releases/download/latest/"
    refute_includes RELEASE, "/releases/latest/download/"
  end
end
