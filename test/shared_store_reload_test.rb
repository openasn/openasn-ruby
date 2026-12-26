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

  # Land a refresh after the next load has read its files and before the
  # loading process records what it loaded.
  def landing_mid_load(&refresh)
    real = @real_build
    OpenASN::Snapshot.define_singleton_method(:build) do |config|
      OpenASN::Snapshot.define_singleton_method(:build, real)
      real.call(config).tap { refresh.call }
    end
  end

  def test_a_list_only_refresh_reaches_the_other_processes
    web, jobs = process, process
    stub_request(:get, MANIFEST).to_return(status: 304)
    stub_request(:get, APPLE).to_return(status: 200, body: "1.0.30.0/24,US,,\n")

    assert_equal :tier_b_only, OpenASN.update!
    assert_equal :hosting, verdict(web, "1.0.30.10") # the probe interval still holds
    next_probe
    assert_equal %i[relay relay], ([web, jobs].map { |reader| verdict(reader, "1.0.30.10") })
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

    @store.record_fresh(ID) # upstream answered 304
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
    state["sources"][ID].delete("revision")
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
end
