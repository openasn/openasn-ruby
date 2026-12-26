# frozen_string_literal: true

require "test_helper"

class ListIntegrityTest < Minitest::Test
  ID = "apple_private_relay"
  NAMES = "ipverse_org_names"
  URL = "https://source.example/list.csv"
  BODY = "1.0.30.0/24,US,,\n"
  TAG = '"v1"'
  OLD = "2021-01-03T00:00:00Z"

  def setup
    super
    FixtureData.install_canonical(@test_data_dir)
    @log = StringIO.new
    configure do |config|
      config.tier_b = { apple_relay: true, org_names: true }
      config.logger = Logger.new(@log)
    end
    @store = OpenASN::OverlayStore.new(@test_data_dir)
    @client = OpenASN::HttpClient.new(user_agent: "openasn-test", logger: OpenASN.configuration.logger)
    @runner = OpenASN::TierB.new(OpenASN.configuration, @client)
    @source = { "id" => ID, "url" => URL, "parser" => "csv_cidr_first_column",
                "maps_to" => "relay", "provider" => "Fixture", "cadence_hours" => 0 }
    recipes(@source)
  end

  def recipes(*entries)
    File.write(File.join(@test_data_dir, "fetch-manifest.json"),
               JSON.generate("schema_version" => 1, "sources" => entries))
  end

  def file(name) = File.join(@test_data_dir, "overlays", name)

  def amend(id = ID)
    state = @store.state
    entry = state.fetch("sources").fetch(id)
    entry["fetched_at"] = OLD
    yield entry if block_given?
    File.write(file("state.json"), JSON.generate(state))
  end

  def install
    @store.write(ID, maps_to: "relay", provider: "Fixture", etag: TAG,
                     etag_for: OpenASN::OverlayStore.etag_for(@source, URL),
                     ranges_by_family: { ipv4: [FixtureData.range("1.0.30.0/24")] })
    amend
  end

  def wrong_list
    File.binwrite(file("#{ID}-ipv4.bin"), FixtureData.range("1.0.2.0/24").pack("N2"))
  end

  def load_lists(ids = [ID], previous: {})
    @store.load_lists(ids, :packed, logger: OpenASN.configuration.logger, previous: previous)
  end

  # Another process commits something just before each read of state.json.
  # -> how many reads there were
  def committing_before_each_read
    store = @store
    real = store.method(:observed_sources)
    reads = 0
    store.define_singleton_method(:observed_sources) do |ids|
      yield(reads += 1)
      real.call(ids)
    end
    -> { reads }
  end

  # -> how often each list's files were opened
  def counting_file_reads
    store = @store
    real = store.method(:read_list)
    opened = Hash.new(0)
    store.define_singleton_method(:read_list) do |id, meta, mode|
      opened[id] += 1
      real.call(id, meta, mode)
    end
    opened
  end

  def without_pins
    amend { |entry| entry.delete_if { |key, _| key == "revision" || key.start_with?("sha256_") } }
  end

  def test_a_missing_empty_family_a_changed_list_and_a_partial_pin_each_force_a_full_get
    stub_request(:get, URL).to_return(status: 200, body: BODY, headers: { "ETag" => TAG })
    changes = [
      -> { File.delete(file("#{ID}-ipv6.bin")) },
      -> { wrong_list },
      -> { amend { |entry| entry.delete("sha256_ipv4") } },
      -> { amend { |entry| entry.delete_if { |key, _| key.start_with?("sha256_") } } },
      -> { amend { |entry| entry["sha256_ipv4"] = true } },
      -> { amend { |entry| entry["provider"] = "A previous provider" } }
    ]
    changes.each do |change|
      install
      change.call
      assert @runner.execute
      assert_equal TAG, @store.conditional_entry(@source)["etag"]
      assert_equal 0, File.size(file("#{ID}-ipv6.bin"))
      assert_equal FixtureData.range("1.0.30.0/24").pack("N2"), File.binread(file("#{ID}-ipv4.bin"))
    end
    assert_requested(:get, URL, times: changes.size) { |request| !request.headers.key?("If-None-Match") }
  end

  def test_validators_are_bound_to_the_parser_and_url_even_if_the_etag_is_the_same
    body = "1.0.30.0/24\n1.0.2.0/24,US,,\n"
    mirror = "https://mirror.example/other"
    [URL, mirror].each do |url|
      stub_request(:get, url).to_return(status: 200, body: body, headers: { "ETag" => TAG })
      stub_request(:get, url).with(headers: { "If-None-Match" => TAG }).to_return(status: 304)
    end
    recipes(@source.merge("parser" => "plain_cidr_per_line"))
    assert @runner.execute
    assert_equal 1, @store.source_state(ID)["records_ipv4"]
    recipes(@source)
    assert @runner.execute
    assert_equal 2, @store.source_state(ID)["records_ipv4"]
    refute @runner.execute
    assert_requested(:get, URL, headers: { "If-None-Match" => TAG }, times: 1)
    revision = @store.source_state(ID)["revision"]
    recipes(@source.merge("url" => mirror))
    assert @runner.execute
    assert_equal revision, @store.source_state(ID)["revision"]
    refute @runner.execute
    assert_requested(:get, mirror, headers: { "If-None-Match" => TAG }, times: 1)
    identity = Digest::SHA256.hexdigest("GET\ncsv_cidr_first_column\n#{mirror}")
    assert_equal identity, @store.source_state(ID)["etag_for"]
    refute_includes File.read(file("state.json")), mirror
  end

  def test_a_legacy_validator_needs_one_full_response_to_establish_its_scope
    install
    amend { |entry| entry.delete("etag_for") }
    stub_request(:get, URL).to_return(status: 200, body: BODY, headers: { "ETag" => TAG })
    stub_request(:get, URL).with(headers: { "If-None-Match" => TAG }).to_return(status: 304)
    assert @runner.execute
    refute @runner.execute
    assert_requested(:get, URL, headers: { "If-None-Match" => TAG }, times: 1)
  end

  def test_the_resolved_url_can_change_between_two_reads_of_one_recipe
    recipes(@source.merge("resolver" => "azure_download_page"))
    paths = ["https://example.test/a", "https://example.test/b"]
    paths.each do |url|
      stub_request(:get, url).to_return(status: 200, body: BODY, headers: { "ETag" => TAG })
      stub_request(:get, url).with(headers: { "If-None-Match" => TAG }).to_return(status: 304)
    end
    @runner.define_singleton_method(:resolve_azure) { |_page| paths.size > 1 ? paths.shift : paths.first }
    assert @runner.execute
    assert @runner.execute
    refute @runner.execute
  end

  def test_one_malformed_recipe_cannot_hold_back_a_working_list
    recipes(nil, 7, @source.merge("role" => []), @source.merge("provider" => 17), @source)
    stub_request(:get, URL).to_return(status: 200, body: BODY, headers: { "ETag" => TAG })
    assert @runner.execute
    assert_requested(:get, URL, times: 1)
    assert_equal "Fixture", @store.source_state(ID)["provider"]
  end

  def test_a_304_cannot_confirm_a_file_that_changed_during_the_fetch
    install
    stub_request(:get, URL).with(headers: { "If-None-Match" => TAG }).to_return do
      wrong_list
      { status: 304 }
    end
    refute @runner.execute
    entry = @store.source_state(ID)
    assert_equal OLD, entry["fetched_at"]
    assert_match(/304/, entry["last_error"])
    assert_nil @store.conditional_entry(@source)
    assert_equal Digest::SHA256.hexdigest(FixtureData.range("1.0.30.0/24").pack("N2")), entry["sha256_ipv4"]
  end

  def test_a_304_cannot_confirm_another_revision
    install
    stub_request(:get, URL).with(headers: { "If-None-Match" => TAG }).to_return do
      amend { |entry| entry["revision"] = "other" }
      { status: 304 }
    end
    refute @runner.execute
    assert_equal "other", @store.source_state(ID)["revision"]
    assert_equal OLD, @store.source_state(ID)["fetched_at"]
    assert_match(/304/, @store.source_state(ID)["last_error"])
  end

  def test_no_304_can_mark_a_forced_multi_url_or_post_update_fresh
    install
    stub_request(:get, URL).to_return(status: 304)
    stub_request(:post, URL).to_return(status: 304)
    [{}, { "url_ipv6" => "#{URL}?v6" }, { "method" => "POST" }].each do |change|
      recipes(@source.merge(change))
      refute @runner.execute(force: change.empty?)
      assert_match(/304/, @store.source_state(ID)["last_error"])
      assert_equal OLD, @store.source_state(ID)["fetched_at"]
    end
  end

  def test_a_partial_response_keeps_the_entire_previously_installed_list
    install
    stub_request(:get, URL).to_return(status: 206, body: "1.0.2.0/24,US,,\n")
    refute @runner.execute
    assert_match(/206/, @store.source_state(ID)["last_error"])
    assert_equal OLD, @store.source_state(ID)["fetched_at"]
    assert_equal :relay, OpenASN.lookup("1.0.30.2").verdict
    assert_equal :verified, OpenASN.dataset_info[:tier_b_integrity][ID.to_sym]
  end

  def test_a_stale_legacy_list_is_respected_until_its_scheduled_refresh
    install
    amend { |entry| entry.delete_if { |key, _| key == "revision" || key.start_with?("sha256_") } }
    assert_equal :relay, OpenASN.lookup("1.0.30.2").verdict
    assert_equal :unpinned, OpenASN.dataset_info[:tier_b_integrity][ID.to_sym]
    assert_match(/without local checksums/, @log.string)
    stub_request(:get, URL).to_return(status: 200, body: BODY, headers: { "ETag" => TAG })
    assert @runner.execute
    OpenASN.dataset.reload!
    assert_equal :verified, OpenASN.dataset_info[:tier_b_integrity][ID.to_sym]
    assert_requested(:get, URL) { |request| !request.headers.key?("If-None-Match") }
  end

  def test_a_complete_but_mismatched_cold_list_gets_no_refresh_time_even_after_a_status_probe
    install
    wrong_list
    first = OpenASN.dataset.snapshot
    assert_equal :relay, OpenASN.lookup("1.0.2.10").verdict
    assert_equal :mismatch, first.tier_b_integrity[ID.to_sym]
    assert_nil OpenASN.explain("1.0.2.10").tier_b.first[:fetched_at]
    assert_match(/unverified/, @log.string)
    probed = first.with_source_status(@store.state["sources"], store: @store, logger: OpenASN.configuration.logger)
    assert_nil probed.tier_b_status[ID.to_sym][:fetched_at]
  end

  def test_the_previous_whole_list_survives_while_other_tables_advance
    install
    first = OpenASN.dataset.snapshot
    wrong_list
    @store.write_names(NAMES, pairs: [[64_502, "Fixture Business"]])
    OpenASN.dataset.reload!
    second = OpenASN.dataset.snapshot
    assert_same first.overlays.first, second.overlays.first
    assert_equal({ apple_private_relay: :retained, ipverse_org_names: :verified }, second.tier_b_integrity)
    assert_equal OLD, second.tier_b_status[ID.to_sym][:fetched_at]
    assert_match(/keeping previous/, @log.string)
    assert_equal :relay, OpenASN.lookup("1.0.30.2").verdict
    assert_equal "Fixture Business", OpenASN.lookup("1.0.2.10").as_org
    assert_nil first.tier_b_status[ID.to_sym][:last_error]
  end

  def test_reading_during_a_commit_retries_the_marker
    install
    store = @store
    real = store.method(:observed_sources)
    calls = 0
    store.define_singleton_method(:observed_sources) do |ids|
      calls += 1
      if calls == 2
        write(ID, maps_to: "relay", provider: "New", ranges_by_family: { ipv4: [FixtureData.range("1.0.2.0/24")] })
      end
      real.call(ids)
    end
    lists = store.load_lists([ID], :packed, logger: OpenASN.configuration.logger)
    assert_equal 4, calls
    assert_equal "New", lists[ID].data.provider
    assert_equal :verified, lists[ID].integrity
  end

  def test_a_torn_family_is_not_truncated_into_a_different_list
    install
    File.open(file("#{ID}-ipv4.bin"), "ab") { |f| f.write("x") }
    assert_equal :hosting, OpenASN.lookup("1.0.30.2").verdict
    assert_equal :omitted, OpenASN.dataset_info[:tier_b_integrity][ID.to_sym]
    refute OpenASN.dataset_info[:tier_b_status].key?(ID.to_sym)
    assert_match(/incomplete list omitted/, @log.string)
  end

  def test_an_unreadable_marker_during_rebuild_keeps_the_previous_lists
    install
    first = OpenASN.dataset.snapshot
    File.write(file("state.json"), "torn")
    OpenASN.dataset.reload!
    assert_same first.overlays.first, OpenASN.dataset.snapshot.overlays.first
    assert_match(/unreadable/, @log.string)
  end

  def test_marker_recovery_preserves_readable_siblings_and_the_original_bytes
    install
    state = @store.state
    state["sources"][NAMES] = 3
    bytes = JSON.generate(state)
    File.write(file("state.json"), bytes)
    @store.record_failure(NAMES, "A failed refresh")
    assert_equal bytes, File.binread(file("state.json"))
    @store.write_names(NAMES, pairs: [[64_502, "Fixture Business"]])
    assert_equal bytes, File.binread(file("state.json.invalid"))
    assert_equal state["sources"][ID], @store.source_state(ID)
    assert_equal 1, @store.source_state(NAMES)["records_names"]
  end

  def test_an_unknown_schema_is_never_overwritten_even_by_a_forced_download
    install
    state = JSON.generate(@store.state.merge("schema" => 2))
    File.write(file("state.json"), state)
    stub_request(:get, URL).to_return(status: 200, body: "1.0.2.0/24,US,,\n")
    refute @runner.execute(force: true)
    assert_equal state, File.read(file("state.json"))
    assert_equal FixtureData.range("1.0.30.0/24").pack("N2"), File.binread(file("#{ID}-ipv4.bin"))
    assert_match(/unsupported overlay state schema/, @log.string)
  end

  def test_a_partial_name_table_is_rejected_before_it_can_break_lookups
    index = OpenASN::BinaryFormat::OrgIndex
    bytes = index.pack([[1, "Example"]])
    bytes[20, 4] = [1000].pack("N")
    assert_raises(OpenASN::FormatError) { index.new(bytes) }
  end

  def test_names_are_checked_and_repaired_like_ranges
    source = @source.merge("id" => NAMES, "parser" => "ipverse_as_csv_names", "maps_to" => "as_org")
    recipes(source)
    @store.write_names(NAMES, provider: "Fixture", pairs: [[64_502, "Example"]], etag: TAG,
                              etag_for: OpenASN::OverlayStore.etag_for(source, URL))
    amend(NAMES)
    assert_equal TAG, @store.conditional_entry(source)["etag"]
    stub_request(:get, URL).with(headers: { "If-None-Match" => TAG }).to_return(status: 304)
    refute @runner.execute
    refute_equal OLD, @store.source_state(NAMES)["fetched_at"]
    assert_equal "Example", OpenASN.lookup("1.0.2.10").as_org

    File.binwrite(file("#{NAMES}-names.bin"), "OORG\x01")
    assert_nil @store.conditional_entry(source)
    OpenASN.dataset.reload!
    assert_equal :retained, OpenASN.dataset_info[:tier_b_integrity][NAMES.to_sym]
    assert_equal "Example", OpenASN.lookup("1.0.2.10").as_org
    stub_request(:get, URL).to_return(status: 200, body: "asn,handle,description,country-code\n64502,BIZ,Business,US\n")
    assert @runner.execute
    assert_requested(:get, URL, times: 1) { |request| !request.headers.key?("If-None-Match") }
    OpenASN.dataset.reload!
    assert_equal "Business", OpenASN.lookup("1.0.2.10").as_org
  end

  def test_a_report_committed_during_a_load_casts_no_doubt_on_a_verified_list
    install
    reads = committing_before_each_read { |n| @store.record_failure(ID, "HTTP 500, attempt #{n}") }
    list = load_lists.fetch(ID)
    assert_equal :verified, list.integrity
    assert_equal 2, reads.call
    assert_equal OLD, list.status[:fetched_at]
    assert_equal "HTTP 500, attempt 2", list.status[:last_error] # the report as it stands, not as first read
    assert_empty @log.string
  end

  def test_a_date_that_moves_at_every_pass_leaves_the_bytes_verified_as_they_were_read
    install
    reads = committing_before_each_read { |n| amend { |entry| entry["fetched_at"] = "2031-01-0#{n}T00:00:00Z" } }
    list = load_lists.fetch(ID)
    assert_equal 2 * OpenASN::OverlayStore::READ_ATTEMPTS, reads.call
    assert_equal :verified, list.integrity
    assert_equal "2031-01-05T00:00:00Z", list.status[:fetched_at] # the entry these bytes were hashed against
    assert_equal :relay, list.data.maps_to.to_sym
    assert_empty @log.string
  end

  def test_a_list_replaced_at_every_pass_is_verified_against_the_commit_it_was_read_from
    install
    reads = committing_before_each_read do |n|
      @store.write(ID, maps_to: "relay", provider: "Commit #{n}",
                       ranges_by_family: { ipv4: [FixtureData.range("1.0.#{n}.0/24")] })
    end
    list = load_lists.fetch(ID)
    assert_equal 2 * OpenASN::OverlayStore::READ_ATTEMPTS, reads.call
    assert_equal :verified, list.integrity
    assert_equal "Commit 5", list.data.provider
    assert_empty @log.string
  end

  def test_a_commit_during_a_load_reads_only_that_list_again
    install
    @store.write_names(NAMES, pairs: [[64_502, "Fixture Business"]])
    opened = counting_file_reads
    committing_before_each_read do |n|
      next unless n == 2

      @store.write(ID, maps_to: "relay", provider: "New", ranges_by_family: { ipv4: [FixtureData.range("1.0.2.0/24")] })
    end
    lists = load_lists([ID, NAMES])
    assert_equal({ ID => 2, NAMES => 1 }, opened)
    assert_equal "New", lists[ID].data.provider
    assert_equal %i[verified verified], lists.values.map(&:integrity)
  end

  def test_a_doubtful_list_is_read_again_alone_and_a_known_doubt_only_once
    install
    @store.write_names(NAMES, pairs: [[64_502, "Fixture Business"]])
    wrong_list
    opened = counting_file_reads
    cold = load_lists([ID, NAMES])
    assert_equal({ ID => OpenASN::OverlayStore::READ_ATTEMPTS, NAMES => 1 }, opened)
    assert_equal({ ID => :mismatch, NAMES => :verified }, cold.transform_values(&:integrity))
    assert_equal 1, @log.string.scan("serving as found").size

    @store.stubs(:sleep).never # nothing is waited for: this doubt is not new
    warm = load_lists([ID, NAMES], previous: cold)
    assert_equal({ ID => OpenASN::OverlayStore::READ_ATTEMPTS + 1, NAMES => 2 }, opened)
    assert_equal :mismatch, warm[ID].integrity
    assert_nil warm[ID].status[:fetched_at]
    assert_equal 1, @log.string.scan("serving as found").size
  end

  def test_a_list_served_as_found_follows_the_disk_and_is_never_called_retained
    install
    wrong_list
    cold = load_lists
    assert_equal :mismatch, cold[ID].integrity
    assert cold[ID].data.v4.cover?(FixtureData.v4("1.0.2.10"))

    File.binwrite(file("#{ID}-ipv4.bin"), FixtureData.range("1.0.4.0/24").pack("N2"))
    warm = load_lists(previous: cold)
    assert_equal :mismatch, warm[ID].integrity
    assert warm[ID].data.v4.cover?(FixtureData.v4("1.0.4.10"))

    File.write(file("state.json"), "torn")
    kept = load_lists(previous: warm)
    assert_equal :mismatch, kept[ID].integrity
    assert_same warm[ID].data, kept[ID].data
    assert_match(/unreadable/, kept[ID].status[:last_error])
  end

  def test_bytes_no_search_could_use_are_omitted_whatever_stands_behind_them
    reversed = [FixtureData.v4("1.0.30.9"), FixtureData.v4("1.0.30.1")].pack("N2")
    descending = FixtureData.range("1.0.30.0/24").pack("N2") + FixtureData.range("1.0.2.0/24").pack("N2")
    overlapping = FixtureData.range("1.0.30.0/24").pack("N2") + FixtureData.range("1.0.30.128/25").pack("N2")
    twice = FixtureData.range("1.0.30.0/24").pack("N2") * 2
    [reversed, descending, overlapping, twice].each do |bytes|
      [-> {}, -> { without_pins }, -> { amend { |entry| entry["sha256_ipv4"] = Digest::SHA256.hexdigest(bytes) } }].each do |pins|
        install
        pins.call
        File.binwrite(file("#{ID}-ipv4.bin"), bytes)
        @store.stubs(:sleep)
        list = load_lists.fetch(ID)
        assert_equal :omitted, list.integrity
        assert_nil list.data
        assert_nil list.status
      end
    end
    assert_match(/list files are unusable \(ipv4 range 0 ends before it starts\); incomplete list omitted/, @log.string)
    assert_match(/ipv4 ranges are not sorted and disjoint at record 1/, @log.string)
    refute_match(/overlays\/#{ID}/, @log.string) # the reason, not the path
  end

  def test_a_missing_family_file_omits_the_list_and_names_no_path
    install
    File.delete(file("#{ID}-ipv6.bin"))
    @store.stubs(:sleep)
    assert_equal :omitted, load_lists.fetch(ID).integrity
    assert_match(/#{ID}: list files are unusable \([^)@]+\); incomplete list omitted/, @log.string)
    refute_includes @log.string, @test_data_dir
  end

  def test_an_omitted_list_is_reported_apart_from_one_served_as_found
    install
    without_pins
    File.binwrite(file("#{ID}-ipv4.bin"), FixtureData.range("1.0.30.0/24").pack("N2") * 2)
    @store.write_names(NAMES, pairs: [[64_502, "Fixture Business"]])
    File.binwrite(file("#{NAMES}-names.bin"), OpenASN::BinaryFormat::OrgIndex.pack([[64_502, "Another Name"]]))
    info = OpenASN.dataset_info
    assert_equal({ ID.to_sym => :omitted, NAMES.to_sym => :mismatch }, info[:tier_b_integrity])
    assert_equal [NAMES.to_sym], info[:tier_b_status].keys
    assert_equal %i[maps_to fetched_at records last_error], info[:tier_b_status][NAMES.to_sym].keys
    assert_equal :hosting, OpenASN.lookup("1.0.30.2").verdict
    assert_equal "Another Name", OpenASN.lookup("1.0.2.10").as_org
  end

  def test_a_name_table_no_search_could_use_is_omitted
    @store.write_names(NAMES, pairs: [[64_502, "Fixture Business"], [64_503, "Fixture School"]])
    bytes = File.binread(file("#{NAMES}-names.bin"))
    index = OpenASN::BinaryFormat::ORG_HEADER_SIZE
    bytes[index, 16] = bytes[index + 8, 8] + bytes[index, 8] # the two index entries, swapped
    File.binwrite(file("#{NAMES}-names.bin"), bytes)
    amend(NAMES) { |entry| entry["sha256_names"] = Digest::SHA256.hexdigest(bytes) }
    assert_equal :omitted, load_lists([NAMES]).fetch(NAMES).integrity
    assert_match(/OORG index is not sorted by ASN at entry 1.*omitted/, @log.string)
  end

  def test_ranges_no_reader_could_search_are_refused_before_any_file_changes
    install
    files = -> { Dir.glob(file("*")).sort.to_h { |name| [File.basename(name), File.binread(name)] } }
    before = files.call
    a, b = FixtureData.range("1.0.2.0/24"), FixtureData.range("1.0.30.0/24")
    [[b, a], [a, a], [a, [a[1], b[0]]], [[a[1], a[0]]]].each do |ranges|
      [{ ipv4: ranges }, { ipv4: [a], ipv6: ranges }].each do |families|
        assert_raises(OpenASN::FormatError) { @store.write(ID, maps_to: "relay", ranges_by_family: families) }
      end
    end
    assert_equal before, files.call
    assert_equal :verified, load_lists.fetch(ID).integrity
  end

  def test_a_hostname_list_is_resolved_again_whatever_an_etag_says
    resolver = OpenASN::TierB.dns_resolver
    answers = ["1.0.30.10"]
    OpenASN::TierB.dns_resolver = ->(_host) { answers }
    install # an earlier client left an ETag beside a list that is intact
    recipes(@source.merge("parser" => "plain_cidr_per_line", "resolve_hostnames" => true))
    stub_request(:get, URL).to_return(status: 200, body: "relay.example.test\n", headers: { "ETag" => TAG })
    stub_request(:get, URL).with(headers: { "If-None-Match" => TAG }).to_return(status: 304)

    assert_nil @store.conditional_entry(JSON.parse(File.read(File.join(@test_data_dir, "fetch-manifest.json")))["sources"].first)
    assert @runner.execute
    assert_nil @store.source_state(ID)["etag"]
    assert_equal :relay, OpenASN.lookup("1.0.30.10").verdict

    answers = ["1.0.2.10"] # the same body, another address behind the name
    assert @runner.execute
    OpenASN.dataset.reload!
    assert_equal :relay, OpenASN.lookup("1.0.2.10").verdict
    assert_equal :hosting, OpenASN.lookup("1.0.30.10").verdict
    assert_requested(:get, URL, times: 2) { |request| !request.headers.key?("If-None-Match") }
  ensure
    OpenASN::TierB.dns_resolver = resolver
  end

  def test_nothing_is_requested_for_a_store_with_an_unknown_schema
    names = @source.merge("id" => NAMES, "url" => "#{URL}?names", "parser" => "ipverse_as_csv_names", "maps_to" => "as_org")
    recipes(@source, names)
    install
    @store.write_names(NAMES, pairs: [[64_502, "Fixture Business"]])
    state = JSON.generate(@store.state.merge("schema" => 2))
    File.write(file("state.json"), state)
    kept = Dir.glob(file("*")).sort.to_h { |name| [name, File.binread(name)] }
    stub_request(:any, /source\.example/).to_return(status: 200, body: BODY)

    assert_predicate @store, :unsupported_schema?
    refute @runner.execute
    refute @runner.execute(force: true)
    assert_not_requested(:any, /source\.example/)
    assert_equal kept, (Dir.glob(file("*")).sort.to_h { |name| [name, File.binread(name)] })
    assert_equal 2, @log.string.scan("unsupported overlay state schema").size
  end

  def test_only_a_stated_foreign_schema_stops_the_requests
    install
    ["torn", "[]", JSON.generate("sources" => {}), JSON.generate("schema" => 1, "sources" => 3)].each do |damage|
      File.write(file("state.json"), damage)
      refute_predicate @store, :unsupported_schema?, damage
    end
    File.delete(file("state.json"))
    refute_predicate @store, :unsupported_schema?
    stub_request(:get, URL).to_return(status: 200, body: BODY, headers: { "ETag" => TAG })
    File.write(file("state.json"), "torn")
    assert @runner.execute # damage is repaired by the next list that arrives
    assert_equal :verified, load_lists.fetch(ID).integrity
  end

  def test_a_removal_always_leaves_its_revision
    @store.clear!(ID) # state.json never listed it
    entry = @store.source_state(ID)
    assert_match(/\A\h{16}\z/, entry["revision"])
    assert OpenASN::OverlayStore.cleared?(entry)
    refute OpenASN::OverlayStore.cleared?({})
    refute OpenASN::OverlayStore.cleared?(nil)

    install
    refute OpenASN::OverlayStore.cleared?(@store.source_state(ID))
    first = load_lists
    @store.clear!(ID)
    assert_empty load_lists(previous: first)
    refute File.exist?(file("#{ID}-ipv4.bin"))
  end

  def test_one_identity_tells_a_new_commit_from_a_report_on_the_same_one
    identity = OpenASN::OverlayStore.method(:identity)
    install
    entry = @store.source_state(ID)
    assert_equal [entry["revision"], entry.slice(*OpenASN::OverlayStore::DATA_KEYS)], identity.call(entry)
    assert_equal identity.call(entry), identity.call(entry.merge("fetched_at" => "2031-01-01T00:00:00Z", "etag" => "other",
                                                                 "last_error" => "HTTP 500", "records_ipv4" => 9))
    refute_equal identity.call(entry), identity.call(entry.merge("revision" => "other"))
    refute_equal identity.call(entry), identity.call(entry.merge("sha256_ipv4" => "0" * 64))
    refute_equal identity.call(entry), identity.call(entry.merge("provider" => "Another"))

    legacy = entry.except("revision", "sha256_ipv4", "sha256_ipv6")
    assert_equal [[OLD, TAG], legacy.slice(*OpenASN::OverlayStore::DATA_KEYS)], identity.call(legacy)
    refute_equal identity.call(legacy), identity.call(legacy.merge("fetched_at" => "2031-01-01T00:00:00Z"))
    assert_nil identity.call(nil)
    assert_nil identity.call(7)
  end
end
