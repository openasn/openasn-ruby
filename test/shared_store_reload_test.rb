# frozen_string_literal: true

require "test_helper"

# Puma workers and a job runner share one data_dir. One process refreshes;
# the others only have the periodic disk probe to find out. Each Dataset
# here stands for one process, on a clock the test moves: nothing sleeps and
# nothing touches the network.
class SharedStoreReloadTest < Minitest::Test
  ID = "apple_private_relay"
  APPLE = "https://mask-api.icloud.com/egress-ip-ranges.csv"
  MANIFEST = "https://github.com/openasn/openasn/releases/download/latest/manifest.json"

  attr_reader :now

  def setup
    super
    FixtureData.install_canonical(@test_data_dir)
    configure { |c| c.tier_b = { apple_relay: true } }
    @now = 0.0
    @store = OpenASN::OverlayStore.new(@test_data_dir)
    @real_build = OpenASN::Snapshot.method(:build)
  end

  def teardown
    OpenASN::Snapshot.define_singleton_method(:build, @real_build)
    super
  end

  # A process that has already loaded the shared data.
  def process(config = OpenASN.configuration)
    test = self
    OpenASN::Dataset.new(config).tap do |dataset|
      dataset.define_singleton_method(:monotonic_now) { test.now }
      dataset.snapshot
    end
  end

  def next_probe = @now += OpenASN::Dataset::RELOAD_CHECK_INTERVAL + 1

  def verdict(dataset, ip) = OpenASN::Classifier.classify(dataset.snapshot, ip).verdict

  def path(*name) = File.join(@test_data_dir, *name)

  def packed(cidr) = FixtureData.range(cidr).pack("N2")

  # What the Tier B executor does with a fetched list.
  def relay(cidr)
    @store.write(ID, maps_to: "relay", provider: "iCloud Private Relay",
                     ranges_by_family: { ipv4: [FixtureData.range(cidr)], ipv6: [] })
  end

  def commit_manifest(build_id)
    File.write(path("manifest.json"), JSON.generate({ format_version: 1, edition: "core", build_id: build_id }))
  end

  # Give every file the same timestamp, as a coarse filesystem clock would.
  def flatten_timestamps
    Dir.glob(path("**", "*")).each { |file| File.utime(Time.at(0), Time.at(0), file) }
  end

  def tor(cidr)
    @store.write("tor_exits", maps_to: "tor_exit", provider: "Tor",
                              ranges_by_family: { ipv4: [FixtureData.range(cidr)], ipv6: [] })
  end

  def rewrite_state
    state = @store.state
    yield state["sources"]
    File.write(path("overlays", "state.json"), JSON.generate(state))
  end

  # An updater from before checksums: it replaces the bytes and the date and
  # carries over the keys it does not know, the revision and digests included.
  def old_writer(cidr, at: "2031-02-01T00:00:00Z")
    File.binwrite(path("overlays", "#{ID}-ipv4.bin"), packed(cidr))
    rewrite_state { |sources| sources[ID].merge!("fetched_at" => at, "etag" => '"from-an-old-writer"') }
  end

  def capture_log
    StringIO.new.tap { |io| configure { |c| c.logger = Logger.new(io) } }
  end

  # The names of the list files hashed from disk while the block runs.
  def hashed_from_disk
    hashed = []
    real = Digest::SHA256.method(:file)
    Digest::SHA256.define_singleton_method(:file) do |name|
      hashed << File.basename(name)
      real.call(name)
    end
    yield
    hashed.sort
  ensure
    Digest::SHA256.singleton_class.send(:remove_method, :file)
  end

  # Land a refresh after the next load has read its files and before the
  # loading process records what it loaded.
  def landing_mid_load(&refresh)
    real = @real_build
    OpenASN::Snapshot.define_singleton_method(:build) do |config, **options|
      OpenASN::Snapshot.define_singleton_method(:build, real)
      real.call(config, **options).tap { refresh.call }
    end
  end

  def test_a_list_only_refresh_reaches_the_other_processes
    manifest = JSON.parse(File.read(path("manifest.json")))
    manifest["files"] = %w[openasn-ipv4.bin openasn-ipv6.bin openasn-orgs.bin].map do |name|
      { name: name, sha256: Digest::SHA256.file(path(name)).hexdigest }
    end
    File.write(path("manifest.json"), JSON.generate(manifest))
    File.write(path("update-state.json"), JSON.generate("manifest_etag" => '"previous"',
                                                      "manifest_etag_for" => Digest::SHA256.hexdigest(MANIFEST),
                                                      "manifest_sha256" => Digest::SHA256.file(path("manifest.json")).hexdigest))
    web, jobs = process, process
    stub_request(:get, MANIFEST).with(headers: { "If-None-Match" => '"previous"' }).to_return(status: 304)
    stub_request(:get, APPLE).to_return(status: 200, body: "1.0.30.0/24,US,,\n")

    assert_equal :tier_b_only, OpenASN.update!
    assert_equal :hosting, verdict(web, "1.0.30.10") # the probe interval still holds
    next_probe
    assert_equal %i[relay relay], ([web, jobs].map { |reader| verdict(reader, "1.0.30.10") })
  end

  def test_a_reader_with_only_an_as_found_copy_follows_the_next_legacy_refresh
    relay("1.0.30.0/24")
    trusted = process
    old_writer("1.0.2.0/24")
    cold = process
    assert_equal :mismatch, cold.snapshot.tier_b_integrity[ID.to_sym]
    assert_equal :relay, verdict(cold, "1.0.2.10")
    old_writer("1.0.4.0/24", at: "2031-02-02T00:00:00Z")
    next_probe
    assert_equal :relay, verdict(cold, "1.0.4.10")
    assert_nil cold.snapshot.tier_b_status[ID.to_sym][:fetched_at]
    assert_equal :relay, verdict(trusted, "1.0.30.10")
    assert_equal :retained, trusted.snapshot.tier_b_integrity[ID.to_sym]
  end

  def test_a_failed_first_attempt_does_not_reload_the_process
    web = process
    snapshot = web.snapshot
    @store.record_failure(ID, "timeout")
    next_probe
    assert_same snapshot, web.snapshot
  end

  def test_a_same_size_replacement_and_a_removal_are_seen_whatever_the_timestamps_say
    relay("1.0.30.0/24")
    flatten_timestamps
    web = process

    relay("1.0.2.0/24")
    flatten_timestamps
    next_probe
    assert_equal :hosting, verdict(web, "1.0.30.10")
    assert_equal :relay, verdict(web, "1.0.2.10")

    @store.clear!(ID)
    flatten_timestamps
    next_probe
    assert_equal :business, verdict(web, "1.0.2.10")
  end

  def test_checking_a_list_again_does_not_reload_anyone
    relay("1.0.30.0/24")
    web = process
    loaded = web.snapshot

    @store.record_failure(ID, "HTTP 500")
    next_probe
    failed = web.snapshot
    assert_equal "HTTP 500", failed.tier_b_status[ID.to_sym][:last_error]
    assert_nil loaded.tier_b_status[ID.to_sym][:last_error]
    assert_same loaded.v4, failed.v4
    assert_same loaded.overlays, failed.overlays
    assert_predicate failed, :frozen?

    @store.record_fresh(ID, @store.source_state(ID)) # upstream answered 304
    next_probe
    assert_nil web.info[:tier_b_status][ID.to_sym][:last_error]
    assert_equal "HTTP 500", failed.tier_b_status[ID.to_sym][:last_error]
    assert_same loaded.overlays, web.snapshot.overlays

    relay("1.0.30.0/24") # a forced refetch of the same bytes
    next_probe
    assert_same loaded.v4, web.snapshot.v4
    assert_same loaded.overlays, web.snapshot.overlays
  end

  def test_a_warm_reader_never_waits_for_a_refresh_lock
    web = process
    loaded = web.snapshot
    relay("1.0.30.0/24")
    next_probe

    # Hold the same lock as reload! from a different thread. No sleeps.
    entered, finish = Queue.new, Queue.new
    writer = Thread.new do
      web.instance_variable_get(:@load_mutex).synchronize do
        entered << true
        finish.pop
      end
    end
    begin
      entered.pop
      reader = Thread.new { web.snapshot }
      assert reader.join(2), "reader waited for the writer"
      assert_same loaded, reader.value
    ensure
      finish << true
      writer.join
      reader&.join
    end
    assert_equal :relay, verdict(web, "1.0.30.10")
  end

  def test_a_removed_list_drops_its_etag_and_refresh_time
    @store.write(ID, maps_to: "relay", etag: "first", ranges_by_family: { ipv4: [FixtureData.range("1.0.30.0/24")] })
    @store.clear!(ID)
    assert_nil @store.source_state(ID)["etag"]
    assert_nil @store.fetched_at(ID)
  end

  def test_the_first_probe_after_an_old_writer_refresh_uses_legacy_metadata
    relay("1.0.30.0/24")
    state = @store.state
    state["sources"][ID] = state["sources"][ID].except("revision", "sha256_ipv4", "sha256_ipv6")
    File.write(path("overlays", "state.json"), JSON.generate(state))
    web = process
    state["sources"][ID]["fetched_at"] = "2031-02-01T00:00:00Z"
    File.binwrite(path("overlays", "#{ID}-ipv4.bin"), packed("1.0.2.0/24"))
    File.write(path("overlays", "state.json"), JSON.generate(state))
    next_probe
    assert_equal :relay, verdict(web, "1.0.2.10")
  end

  def test_a_process_is_not_reloaded_for_a_list_it_does_not_use
    relay("1.0.30.0/24")
    without = OpenASN::Configuration.new.tap do |c|
      c.data_dir = @test_data_dir
      c.logger = Logger.new(File::NULL)
      c.tier_b = { apple_relay: false }
    end
    web = process(without)
    loaded = web.snapshot

    relay("1.0.2.0/24")
    next_probe
    assert_same loaded, web.snapshot
  end

  def test_an_unreadable_state_file_keeps_the_loaded_lists_until_it_is_rewritten
    relay("1.0.30.0/24")
    web = process

    commit_manifest("2031-01-01T00:00:00Z")
    ["{ torn", "[]", JSON.generate({ schema: 99, sources: {} }),
     JSON.generate({ schema: 1, sources: { ID => 7 } })].each do |damage|
      File.write(path("overlays", "state.json"), damage)
      next_probe
      assert_equal :relay, verdict(web, "1.0.30.10"), damage
      assert_equal :hosting, verdict(process, "1.0.30.10"), damage # a new process starts without lists, and starts
    end

    relay("1.0.2.0/24")
    next_probe
    assert_equal :relay, verdict(web, "1.0.2.10")
    assert_equal "2031-01-01T00:00:00Z", web.info[:build_id]
  end

  def test_a_refresh_landing_while_a_process_loads_is_seen_at_its_next_probe
    relay("1.0.30.0/24")
    landing_mid_load do
      relay("1.0.2.0/24")
      commit_manifest("2031-01-01T00:00:00Z")
    end
    web = process
    assert_equal :relay, verdict(web, "1.0.30.10") # it read the files before the refresh

    next_probe
    assert_equal :relay, verdict(web, "1.0.2.10")
    assert_equal "2031-01-01T00:00:00Z", web.info[:build_id]
  end

  def test_an_interrupted_release_does_not_replace_a_warm_snapshot_with_the_seed
    web = process
    first = web.snapshot
    manifest = File.read(path("manifest.json"))
    File.write(path("manifest.json"), "{")
    next_probe
    assert_same first, web.snapshot
    File.write(path("manifest.json"), manifest)
    next_probe
    refute_same first, web.snapshot
    assert_equal :data_dir, web.info[:origin]
  end

  def test_the_release_marker_counts_by_content_and_by_commit
    web = process
    committed = File.mtime(path("manifest.json"))

    commit_manifest("2031-01-01T00:00:00Z") # another build under the same timestamp
    File.utime(committed, committed, path("manifest.json"))
    next_probe
    assert_equal "2031-01-01T00:00:00Z", web.info[:build_id]

    loaded = web.snapshot
    File.utime(committed + 60, committed + 60, path("manifest.json")) # the same build committed again: a forced or repairing download
    next_probe
    refute_same loaded, web.snapshot
  end

  def test_a_refreshed_name_table_is_seen_too
    configure { |c| c.tier_b = { org_names: true } }
    web = process

    @store.write_names("ipverse_org_names", pairs: [[64_502, "Fixture Business, Inc."]])
    next_probe
    assert_equal "Fixture Business, Inc.", OpenASN::Classifier.classify(web.snapshot, "1.0.2.10").as_org
  end

  # A writer killed after renaming a list into place and before state.json.
  def test_a_write_cut_off_before_its_commit_is_still_announced_by_the_next_one
    relay("1.0.30.0/24")
    before = process
    File.binwrite(path("overlays", "#{ID}-ipv4.bin"), packed("1.0.2.0/24"))
    relay("1.0.2.0/24") # the next run fetches the same list: the bytes are in place, state.json has yet to say so
    next_probe
    assert_equal :relay, verdict(before, "1.0.2.10")

    File.binwrite(path("overlays", "#{ID}-ipv4.bin"), packed("1.0.30.0/24"))
    during = process    # started in the gap, on bytes state.json does not describe
    relay("1.0.2.0/24") # upstream is back to what state.json says, and the file is not
    next_probe
    assert_equal :relay, verdict(during, "1.0.2.10")
  end

  def test_a_date_moved_by_an_old_writer_is_not_taken_for_the_list_in_memory
    relay("1.0.30.0/24")
    log = capture_log
    web = process
    loaded = web.snapshot
    confirmed = loaded.tier_b_status[ID.to_sym][:fetched_at]

    old_writer("1.0.2.0/24")
    next_probe
    kept = web.snapshot
    assert_equal :retained, kept.tier_b_integrity[ID.to_sym]
    assert_equal confirmed, kept.tier_b_status[ID.to_sym][:fetched_at]
    assert_match(/do not match/, kept.tier_b_status[ID.to_sym][:last_error])
    assert_same loaded.overlays, kept.overlays
    assert_equal %i[relay business], (%w[1.0.30.10 1.0.2.10].map { |ip| verdict(web, ip) })
    assert_equal :verified, loaded.tier_b_integrity[ID.to_sym]

    next_probe
    assert_same kept, web.snapshot # said once, and the files are not hashed again
    assert_equal 1, log.string.scan("keeping previous copy").size

    cold = process # nothing better in memory: the bytes as found, with no date
    assert_equal :mismatch, cold.snapshot.tier_b_integrity[ID.to_sym]
    assert_nil cold.snapshot.tier_b_status[ID.to_sym][:fetched_at]
    assert_equal :relay, verdict(cold, "1.0.2.10")

    relay("1.0.2.0/24") # a writer that pins what it wrote
    next_probe
    [web, cold].each do |reader|
      assert_equal :verified, reader.snapshot.tier_b_integrity[ID.to_sym]
      assert_nil reader.snapshot.tier_b_status[ID.to_sym][:last_error]
      assert_equal %i[hosting relay], (%w[1.0.30.10 1.0.2.10].map { |ip| verdict(reader, ip) })
    end
  end

  def test_a_probe_hashes_only_the_list_whose_refresh_it_has_to_confirm
    configure { |c| c.tier_b = { apple_relay: true, tor: true } }
    relay("1.0.30.0/24")
    tor("1.0.31.5/32")
    rewrite_state { |sources| sources.each_value { |entry| entry["fetched_at"] = "2021-01-03T00:00:00Z" } }
    web = process
    loaded = web.snapshot

    @store.record_failure(ID, "HTTP 500")
    assert_empty(hashed_from_disk { next_probe && web.snapshot }) # a failed attempt confirms nothing
    assert_equal "HTTP 500", web.snapshot.tier_b_status[ID.to_sym][:last_error]
    assert_equal "2021-01-03T00:00:00Z", web.snapshot.tier_b_status[ID.to_sym][:fetched_at]

    @store.record_fresh(ID, @store.source_state(ID)) # upstream answered 304
    assert_equal ["#{ID}-ipv4.bin", "#{ID}-ipv6.bin"], (hashed_from_disk { next_probe && web.snapshot })
    status = web.snapshot.tier_b_status[ID.to_sym]
    assert_equal @store.source_state(ID)["fetched_at"], status[:fetched_at]
    assert_nil status[:last_error]
    assert_equal({ apple_private_relay: :verified, tor_exits: :verified }, web.snapshot.tier_b_integrity)
    assert_same loaded.overlays, web.snapshot.overlays
    assert_same loaded.tier_b_status[:tor_exits], web.snapshot.tier_b_status[:tor_exits]

    assert_empty(hashed_from_disk { next_probe && web.snapshot }) # and only on the probe that saw the date move
  end

  def test_a_list_without_checksums_reports_a_revised_date_as_it_stands
    relay("1.0.30.0/24")
    rewrite_state { |sources| sources[ID].delete_if { |key, _| key.start_with?("sha256_") } }
    web = process
    assert_equal :unpinned, web.snapshot.tier_b_integrity[ID.to_sym]

    rewrite_state { |sources| sources[ID]["fetched_at"] = "2031-02-01T00:00:00Z" }
    assert_empty(hashed_from_disk { next_probe && web.snapshot })
    assert_equal :unpinned, web.snapshot.tier_b_integrity[ID.to_sym]
    assert_equal "2031-02-01T00:00:00Z", web.snapshot.tier_b_status[ID.to_sym][:fetched_at]
  end

  def test_a_lost_state_file_keeps_the_loaded_lists_and_still_lets_a_release_in
    relay("1.0.30.0/24")
    log = capture_log
    web = process
    confirmed = web.snapshot.tier_b_status[ID.to_sym][:fetched_at]

    File.delete(path("overlays", "state.json"))
    commit_manifest("2031-01-01T00:00:00Z")
    next_probe
    kept = web.snapshot
    assert_equal "2031-01-01T00:00:00Z", web.info[:build_id]
    assert_equal :relay, verdict(web, "1.0.30.10")
    assert_equal :retained, kept.tier_b_integrity[ID.to_sym]
    assert_equal confirmed, kept.tier_b_status[ID.to_sym][:fetched_at]
    assert_match(/no longer lists/, kept.tier_b_status[ID.to_sym][:last_error])
    assert_equal :hosting, verdict(process, "1.0.30.10") # a new process has no list to keep

    @store.record_failure(ID, "HTTP 500") # the marker is back, with a failed attempt and still no list
    next_probe
    assert_equal :relay, verdict(web, "1.0.30.10")
    assert_equal :retained, web.snapshot.tier_b_integrity[ID.to_sym]
    assert_equal 1, log.string.scan("no longer lists #{ID}").size

    relay("1.0.2.0/24")
    next_probe
    assert_equal :verified, web.snapshot.tier_b_integrity[ID.to_sym]
    assert_equal %i[hosting relay], (%w[1.0.30.10 1.0.2.10].map { |ip| verdict(web, ip) })
  end

  def test_a_source_state_json_lost_is_kept_while_its_siblings_refresh
    configure { |c| c.tier_b = { apple_relay: true, tor: true } }
    relay("1.0.30.0/24")
    tor("1.0.31.5/32")
    web = process
    first = web.snapshot

    rewrite_state { |sources| sources.delete(ID) } # rebuilt after damage: only what was fetched since
    tor("1.0.31.6/32")
    next_probe
    second = web.snapshot
    assert_equal({ apple_private_relay: :retained, tor_exits: :verified }, second.tier_b_integrity)
    assert_equal :relay, verdict(web, "1.0.30.10")
    assert_equal :tor_exit, verdict(web, "1.0.31.6")
    refute_equal :tor_exit, verdict(web, "1.0.31.5")
    relay_list = ->(snapshot) { snapshot.overlays.find { |list| list.id == ID } }
    assert_same relay_list.call(first), relay_list.call(second)
  end

  def test_a_removal_reaches_a_process_that_kept_a_list_state_json_had_lost
    relay("1.0.30.0/24")
    web = process
    File.delete(path("overlays", "state.json"))
    next_probe
    assert_equal :relay, verdict(web, "1.0.30.10")

    @store.clear!(ID)
    next_probe
    assert_equal :hosting, verdict(web, "1.0.30.10")
    assert_empty web.snapshot.tier_b_integrity
    assert_empty web.info[:tier_b_status]
  end

  def test_a_release_that_cannot_be_used_does_not_hold_back_a_refreshed_list
    relay("1.0.30.0/24")
    log = capture_log
    web = process
    first = web.snapshot
    intact = File.binread(path("openasn-ipv4.bin"))

    File.binwrite(path("openasn-ipv4.bin"), "torn")
    relay("1.0.2.0/24")
    next_probe
    second = web.snapshot
    assert_equal :data_dir, second.origin
    assert_same first.v4, second.v4
    assert_equal first.build_id, second.build_id
    assert_operator second.loaded_at, :>=, first.loaded_at
    assert_equal %i[hosting relay], (%w[1.0.30.10 1.0.2.10].map { |ip| verdict(web, ip) })
    assert_equal :verified, second.tier_b_integrity[ID.to_sym]
    assert_match(/data_dir artifacts unusable .*; keeping build #{Regexp.escape(first.build_id)} already in memory/, log.string)
    refute_match(/bundled seed/, log.string)

    next_probe
    assert_same second, web.snapshot # the same broken files: nothing to retry, nothing to say twice
    assert_equal 1, log.string.scan("already in memory").size

    seed = process # a process starting now has no release to keep
    assert_equal :seed, seed.info[:origin]
    assert_equal :relay, verdict(seed, "1.0.2.10")
    assert_match(/data_dir artifacts unusable .*; falling back to bundled seed/, log.string)

    File.binwrite(path("openasn-ipv4.bin"), intact)
    committed = File.mtime(path("manifest.json")) + 60
    File.utime(committed, committed, path("manifest.json")) # the same manifest committed again, as a repair does
    next_probe
    refute_same first.v4, web.snapshot.v4
    assert_equal %i[data_dir data_dir], ([web, seed].map { |reader| reader.info[:origin] })
    assert_equal :relay, verdict(web, "1.0.2.10")
  end

  def test_a_release_kept_back_is_tried_again_until_it_loads
    relay("1.0.30.0/24")
    log = capture_log
    web = process
    first = web.snapshot
    intact = File.binread(path("openasn-ipv4.bin"))

    commit_manifest("2031-01-01T00:00:00Z") # the marker first, a file after it: not how this gem installs
    File.binwrite(path("openasn-ipv4.bin"), "torn")
    2.times do
      next_probe
      assert_same first, web.snapshot # no list changed either, so readers keep the very same snapshot
    end
    assert_equal 2, log.string.scan("already in memory").size

    File.binwrite(path("openasn-ipv4.bin"), intact)
    next_probe
    assert_equal "2031-01-01T00:00:00Z", web.info[:build_id]
    assert_equal :relay, verdict(web, "1.0.30.10")
  end

  def test_a_process_on_the_seed_says_so_when_a_release_cannot_be_used
    File.delete(path("openasn-ipv4.bin"))
    log = capture_log
    web = process
    assert_equal :seed, web.info[:origin]
    assert_empty log.string.scan("artifacts")

    File.binwrite(path("openasn-ipv4.bin"), "torn")
    commit_manifest("2031-01-01T00:00:00Z")
    next_probe
    assert_equal :seed, web.info[:origin]
    assert_match(/data_dir artifacts unusable .*; staying on the bundled seed/, log.string)
    refute_match(/falling back/, log.string)
  end

  def test_an_unreadable_state_file_is_reported_once_and_does_not_hold_back_a_release
    relay("1.0.30.0/24")
    log = capture_log
    web = process
    loaded = web.snapshot

    File.write(path("overlays", "state.json"), "{ torn")
    next_probe
    kept = web.snapshot
    assert_equal :retained, kept.tier_b_integrity[ID.to_sym]
    assert_match(/unreadable/, kept.tier_b_status[ID.to_sym][:last_error])
    assert_equal loaded.tier_b_status[ID.to_sym][:fetched_at], kept.tier_b_status[ID.to_sym][:fetched_at]
    assert_same loaded.overlays.first, kept.overlays.first

    next_probe
    assert_same kept, web.snapshot

    commit_manifest("2031-01-01T00:00:00Z")
    next_probe
    assert_equal "2031-01-01T00:00:00Z", web.info[:build_id]
    assert_equal :relay, verdict(web, "1.0.30.10")
    assert_equal 1, log.string.scan("overlays/state.json is unreadable; keeping the lists already loaded (#{ID})").size

    relay("1.0.30.0/24") # rewritten with the same list
    next_probe
    assert_equal :verified, web.snapshot.tier_b_integrity[ID.to_sym]
    assert_nil web.snapshot.tier_b_status[ID.to_sym][:last_error]
  end

  def test_a_store_taken_over_by_a_newer_client_is_named_as_such
    relay("1.0.30.0/24")
    log = capture_log
    web = process
    File.write(path("overlays", "state.json"), JSON.generate(@store.state.merge("schema" => 2)))
    next_probe
    kept = web.snapshot
    assert_equal :relay, verdict(web, "1.0.30.10")
    assert_equal :retained, kept.tier_b_integrity[ID.to_sym]
    assert_match(/unsupported overlay state schema/, kept.tier_b_status[ID.to_sym][:last_error])
    assert_includes log.string, "unsupported overlay state schema in overlays/state.json; keeping the lists already loaded (#{ID})"

    assert_equal :hosting, verdict(process, "1.0.30.10")
    assert_includes log.string, "unsupported overlay state schema in overlays/state.json; no lists are loaded (update the openasn gem"
    refute_includes log.string, "unreadable"

    File.write(path("overlays", "state.json"), "{ torn")
    assert_equal :hosting, verdict(process, "1.0.30.10")
    assert_includes log.string, "overlays/state.json is unreadable; no lists are loaded (until a refresh rewrites it)"
  end

  def test_legacy_bytes_no_search_could_use_never_replace_a_loaded_list
    relay("1.0.30.0/24")
    rewrite_state { |sources| sources[ID].delete_if { |key, _| key == "revision" || key.start_with?("sha256_") } }
    web = process
    assert_equal :unpinned, web.snapshot.tier_b_integrity[ID.to_sym]

    File.binwrite(path("overlays", "#{ID}-ipv4.bin"), packed("1.0.30.0/24") + packed("1.0.2.0/24")) # descending
    rewrite_state { |sources| sources[ID]["fetched_at"] = "2031-02-01T00:00:00Z" }
    OpenASN::OverlayStore.any_instance.stubs(:sleep)
    next_probe
    kept = web.snapshot
    assert_equal :retained, kept.tier_b_integrity[ID.to_sym]
    assert_match(/not sorted and disjoint/, kept.tier_b_status[ID.to_sym][:last_error])
    assert_equal %i[relay business], (%w[1.0.30.10 1.0.2.10].map { |ip| verdict(web, ip) })

    cold = process
    assert_equal :omitted, cold.snapshot.tier_b_integrity[ID.to_sym]
    refute cold.info[:tier_b_status].key?(ID.to_sym)
    assert_equal %i[hosting business], (%w[1.0.30.10 1.0.2.10].map { |ip| verdict(cold, ip) })
  end
end
