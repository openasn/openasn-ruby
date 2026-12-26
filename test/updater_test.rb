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

  def test_canonical_files_must_still_match_when_the_manifest_304_arrives
    stub_release!
    OpenASN.update!
    stub_request(:get, "#{RELEASE}manifest.json").with(headers: { "If-None-Match" => '"m1"' }).to_return do
      File.binwrite(File.join(@test_data_dir, "openasn-ipv6.bin"), "torn")
      { status: 304 }
    end
    error = assert_raises(OpenASN::UpdateError) { OpenASN.update! }
    assert_match(/304/, error.message)
    assert_equal :data_dir, OpenASN.dataset_info[:origin]
  end

  def test_the_recipe_request_does_not_run_between_canonical_file_renames_and_the_marker
    stub_release!
    stub_request(:get, "#{RELEASE}fetch-manifest.json").to_return do
      refute File.exist?(File.join(@test_data_dir, "openasn-ipv4.bin"))
      { status: 200, body: @recipes }
    end
    assert_equal :updated, OpenASN.update!
    assert_equal @v4, File.binread(File.join(@test_data_dir, "openasn-ipv4.bin"))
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

  def test_a_manual_install_can_serve_lookups_but_a_refresh_establishes_its_pins
    stub_release!
    build_id = JSON.parse(@manifest).fetch("build_id")
    [{}, { files: nil }, { files: [] }].each do |manual|
      FixtureData.install_canonical(@test_data_dir)
      path = File.join(@test_data_dir, "manifest.json")
      File.write(path, JSON.generate(manual.merge(build_id: build_id)))
      OpenASN.dataset.reload!
      assert_equal :data_dir, OpenASN.dataset_info[:origin]
      assert_equal :updated, OpenASN.update!
      assert_equal @manifest, File.read(path)
    end
    assert_requested(:get, "#{RELEASE}openasn-ipv4.bin", times: 3)
    assert_not_requested(:get, "#{RELEASE}manifest.json", headers: { "If-None-Match" => '"m1"' })
  end

  # What the reader refuses, the updater does not take for an install:
  # a manifest that pins some files and not both artifacts.
  def test_a_local_manifest_that_pins_files_but_not_both_artifacts_is_downloaded_again
    stub_release!
    OpenASN.update!
    local = JSON.parse(@manifest)
    pinned = local["files"].reject { |file| file["name"] == "openasn-ipv4.bin" }
    File.write(File.join(@test_data_dir, "manifest.json"), JSON.generate(local.merge("files" => pinned)))
    OpenASN.dataset.reload!
    assert_equal :seed, OpenASN.dataset_info[:origin]

    stub_request(:get, "#{RELEASE}manifest.json").with(headers: { "If-None-Match" => '"m1"' }).to_return(status: 304)
    assert_equal :updated, OpenASN.update!
    assert_equal :data_dir, OpenASN.dataset_info[:origin]
    assert_requested(:get, "#{RELEASE}openasn-ipv4.bin", times: 2)
    assert_not_requested(:get, "#{RELEASE}manifest.json", headers: { "If-None-Match" => '"m1"' })
  end

  def test_a_malformed_or_duplicated_file_list_fails_before_anything_is_changed
    stub_release!
    OpenASN.update!
    installed = Dir.glob(File.join(@test_data_dir, "*")).select { |name| File.file?(name) }.sort.to_h { |name| [name, File.binread(name)] }
    WebMock.reset!
    good = JSON.parse(@manifest)
    [good.merge("files" => nil), good.merge("files" => []), good.merge("files" => good["files"] + [good["files"].first]),
     good.merge("files" => good["files"] + [7]), good.merge("files" => good["files"].map { |file| file.except("name") }),
     good.merge("files" => good["files"].drop(1)), good.except("files"), [good]].each do |manifest|
      stub_request(:get, "#{RELEASE}manifest.json")
        .to_return(status: 200, body: JSON.generate(manifest.is_a?(Hash) ? manifest.merge("build_id" => "another build") : manifest))
      assert_raises(OpenASN::UpdateError, manifest.inspect[0, 80]) { OpenASN.update!(force: true) }
    end
    assert_not_requested(:get, /openasn-ipv|openasn-orgs|fetch-manifest/)
    current = Dir.glob(File.join(@test_data_dir, "*")).select { |name| File.file?(name) }.sort.to_h { |name| [name, File.binread(name)] }
    assert_equal installed, current
    assert_empty Dir.glob(File.join(@test_data_dir, ".openasn-*"))
    assert_equal :data_dir, OpenASN.dataset_info[:origin]
  end

  def installed_bytes
    Dir.children(@test_data_dir).sort.to_h do |name|
      path = File.join(@test_data_dir, name)
      [name, File.file?(path) ? File.binread(path) : :directory]
    end
  end

  def test_an_unsupported_release_with_matching_checksums_cannot_replace_the_installed_one
    stub_release!
    OpenASN.update!
    before = installed_bytes
    [
      ["openasn-ipv4.bin", @v4.dup.tap { |file| file.setbyte(4, 2) }],
      ["openasn-ipv6.bin", @v6.dup.tap { |file| file.setbyte(5, 5) }],
      ["openasn-ipv4.bin", @v6],
      ["openasn-ipv6.bin", @v4],
      ["openasn-ipv4.bin", @v4[0, 7]],
      ["openasn-ipv6.bin", @v6[0...-1]],
      ["openasn-orgs.bin", @orgs[0...-1]],
      ["openasn-orgs.bin", @orgs.dup.tap { |file| file.setbyte(-1, 255) }]
    ].each do |name, bytes|
      stub_release!
      changed = JSON.parse(@manifest)
      changed.fetch("files").find { |f| f["name"] == name }["sha256"] = Digest::SHA256.hexdigest(bytes)
      stub_request(:get, "#{RELEASE}manifest.json").to_return(status: 200, body: JSON.generate(changed))
      stub_request(:get, "#{RELEASE}#{name}").to_return(status: 200, body: bytes)
      error = assert_raises(OpenASN::UpdateError) { OpenASN.update! }
      assert_match(/cannot load/, error.message)
      assert_equal before, installed_bytes
      assert_equal :residential_isp, OpenASN.lookup("1.0.0.42").verdict
    end
  end

  def test_a_pinned_but_unreadable_local_file_is_repaired
    stub_release!
    OpenASN.update!
    bytes = @v6[0, 9]
    changed = JSON.parse(@manifest)
    changed["files"][1]["sha256"] = Digest::SHA256.hexdigest(bytes)
    path = File.join(@test_data_dir, "openasn-ipv6.bin")
    File.binwrite(path, bytes)
    File.write(File.join(@test_data_dir, "manifest.json"), JSON.generate(changed))
    assert_equal :updated, OpenASN.update!
    assert_equal @v6, File.binread(path)
    assert_not_requested(:get, "#{RELEASE}manifest.json", headers: { "If-None-Match" => '"m1"' })
  end

  def test_a_same_build_recipe_change_becomes_the_new_committed_release
    stub_release!
    OpenASN.update!
    recipes = @recipes + "\n"
    stub_request(:get, "#{RELEASE}fetch-manifest.json").to_return(status: 200, body: recipes)
    stub_manifest_pinning_recipes!(Digest::SHA256.hexdigest(recipes))
    assert_equal :updated, OpenASN.update!
    assert_equal recipes, File.binread(File.join(@test_data_dir, "fetch-manifest.json"))
    manifest = JSON.parse(File.read(File.join(@test_data_dir, "manifest.json")))
    assert_equal Digest::SHA256.hexdigest(recipes), manifest["files"].last["sha256"]
  end

  def test_a_release_etag_is_bound_to_the_url_and_to_the_installed_manifest
    stub_release!
    OpenASN.update!
    url = "https://mirror.example/archive/"
    configure { |c| c.release_url = url }
    stub_request(:get, "#{url}manifest.json")
      .to_return(status: 200, body: @manifest, headers: { "ETag" => '"mirror"' })
    assert_equal :unchanged, OpenASN.update!
    assert_not_requested(:get, "#{url}manifest.json", headers: { "If-None-Match" => '"m1"' })
    path = File.join(@test_data_dir, "manifest.json")
    File.write(path, @manifest + "\n")
    assert_equal :unchanged, OpenASN.update!
    assert_not_requested(:get, "#{url}manifest.json", headers: { "If-None-Match" => '"mirror"' })
    stub_request(:get, "#{url}manifest.json").with(headers: { "If-None-Match" => '"mirror"' }).to_return(status: 304)
    assert_equal :unchanged, OpenASN.update!
    assert_requested(:get, "#{url}manifest.json", headers: { "If-None-Match" => '"mirror"' }, times: 1)
    refute_includes File.read(File.join(@test_data_dir, "update-state.json")), url
  end

  def test_invalid_utf8_in_the_release_marker_is_an_update_error
    stub_release!
    OpenASN.update!
    before = installed_bytes
    broken = @manifest.b.sub("core", "\xff".b)
    stub_request(:get, "#{RELEASE}manifest.json").to_return(status: 200, body: broken)
    assert_raises(OpenASN::UpdateError) { OpenASN.update! }
    assert_equal before, installed_bytes
  end

  def test_a_200_cannot_confirm_files_changed_during_the_request
    stub_release!
    OpenASN.update!
    path = File.join(@test_data_dir, "openasn-ipv4.bin")
    stub_request(:get, "#{RELEASE}manifest.json").to_return do
      File.binwrite(path, @v4[0...-1])
      { status: 200, body: @manifest, headers: { "ETag" => '"m1"' } }
    end
    assert_equal :updated, OpenASN.update!
    assert_equal @v4, File.binread(path)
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
