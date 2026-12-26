# frozen_string_literal: true

require "test_helper"
require "digest"

class DatasetTest < Minitest::Test
  def test_falls_back_to_bundled_seed_when_data_dir_empty
    # test_data_dir is empty → the REAL bundled seed loads.
    info = OpenASN.dataset_info
    assert_equal :seed, info[:origin]
    assert_operator info[:records][:base_ipv4], :>, 100_000
  end

  def test_corrupt_data_dir_artifacts_fall_back_to_seed
    File.binwrite(File.join(@test_data_dir, "openasn-ipv4.bin"), "GARBAGE")
    File.binwrite(File.join(@test_data_dir, "openasn-ipv6.bin"), "GARBAGE")
    r = OpenASN.lookup("8.8.8.8") # must not raise
    assert_equal :hosting, r.verdict
    assert_equal :seed, OpenASN.dataset_info[:origin]
  end

  def test_manifest_checksum_mismatch_falls_back_to_seed
    FixtureData.install_canonical(@test_data_dir)
    File.write(File.join(@test_data_dir, "manifest.json"), JSON.generate({
      format_version: 1,
      edition: "core",
      build_id: Time.at(FixtureData::BUILD_TS).utc.iso8601,
      files: [
        { name: "openasn-ipv4.bin", sha256: "0" * 64 },
        { name: "openasn-ipv6.bin", sha256: Digest::SHA256.file(File.join(@test_data_dir, "openasn-ipv6.bin")).hexdigest }
      ]
    }))

    r = OpenASN.lookup("8.8.8.8")
    assert_equal :hosting, r.verdict
    assert_equal :seed, OpenASN.dataset_info[:origin]
  end

  def manifest_path = File.join(@test_data_dir, "manifest.json")

  # Artifacts copied in by hand beside a manifest that pins nothing: there
  # is nothing to compare them with, and they are served as they parse.
  def test_a_manual_install_whose_manifest_pins_nothing_is_served
    FixtureData.install_canonical(@test_data_dir)
    build = { format_version: 1, edition: "core", build_id: "a manual install" }
    [build, build.merge(files: nil), build.merge(files: [])].each do |manifest|
      File.write(manifest_path, JSON.generate(manifest))
      OpenASN.dataset.reload!
      assert_equal :data_dir, OpenASN.dataset_info[:origin], manifest.inspect
      assert_equal "a manual install", OpenASN.dataset_info[:build_id]
      assert_equal "Fixture Residential ISP", OpenASN.lookup("1.0.0.42").as_org
    end
  end

  def test_a_manifest_that_pins_something_must_pin_both_artifacts_and_be_well_formed
    FixtureData.install_canonical(@test_data_dir)
    sha = ->(name) { Digest::SHA256.file(File.join(@test_data_dir, name)).hexdigest }
    v4 = { name: "openasn-ipv4.bin", sha256: sha.call("openasn-ipv4.bin") }
    v6 = { name: "openasn-ipv6.bin", sha256: sha.call("openasn-ipv6.bin") }
    log = capture_log
    File.write(manifest_path, JSON.generate({ build_id: "pinned", files: [v4, v6] }))
    assert_equal :data_dir, OpenASN.dataset_info[:origin]

    { [{ name: "openasn-orgs.bin", sha256: sha.call("openasn-orgs.bin") }] => "missing checksum for openasn-ipv4.bin",
      [v4] => "missing checksum for openasn-ipv6.bin",
      [v4, v6, v4] => "duplicate manifest file",
      [v4, nil] => "invalid manifest file list",
      [v4, { sha256: v6[:sha256] }] => "invalid manifest file list",
      "openasn-ipv4.bin" => "invalid manifest file list",
      { "openasn-ipv4.bin" => v4[:sha256] } => "invalid manifest file list" }.each do |files, problem|
      File.write(manifest_path, JSON.generate({ build_id: "pinned", files: files }))
      OpenASN.dataset.reload!
      assert_equal :seed, OpenASN.dataset_info[:origin], files.inspect
      assert_includes log.string, "#{problem}); falling back to bundled seed"
    end
  end

  def test_a_manifest_that_is_not_an_object_falls_back_to_the_seed_and_says_why
    FixtureData.install_canonical(@test_data_dir)
    log = capture_log
    ["[]", "7", '"text"', "null"].each do |body|
      File.write(manifest_path, body)
      OpenASN.dataset.reload!
      assert_equal :seed, OpenASN.dataset_info[:origin], body
    end
    assert_equal 4, log.string.scan("manifest.json is not a release manifest); falling back to bundled seed").size
  end

  def test_reload_under_concurrent_lookups_is_safe
    FixtureData.install_canonical(@test_data_dir)
    OpenASN.eager_load!

    # Bounded work + periodic Thread.pass: busy-spinning readers would
    # starve the reloading thread of GVL reacquisition after each file
    # read (measured: 50 reloads against 8 spinners took MINUTES) — and
    # real apps don't spin lookups back-to-back anyway. The point here is
    # correctness under interleaving, not a starvation benchmark.
    errors = Queue.new
    readers = 8.times.map do
      Thread.new do
        4_000.times do |i|
          v = OpenASN.lookup("1.0.0.42").verdict
          errors << "bad verdict #{v}" unless v == :residential_isp
          Thread.pass if (i % 200).zero?
        end
      rescue StandardError => e
        errors << "#{e.class}: #{e.message}"
      end
    end

    # Hammer swaps while readers run.
    10.times { OpenASN.dataset.reload! }
    readers.each(&:join)

    assert_empty([].tap { |a| a << errors.pop until errors.empty? })
  end

  def test_snapshot_swap_is_visible_after_reload
    FixtureData.install_canonical(@test_data_dir)
    assert_equal :data_dir, OpenASN.dataset_info[:origin]
    first_loaded_at = OpenASN.dataset_info[:loaded_at]
    OpenASN.dataset.reload!
    refute_equal first_loaded_at, OpenASN.dataset_info[:loaded_at]
  end

  def test_data_stale_on_disk_probe
    FixtureData.install_canonical(@test_data_dir) # BUILD_TS is July 2026
    refute OpenASN.data_stale_on_disk?(max_age: 100 * 365 * 86_400)
    assert OpenASN.data_stale_on_disk?(max_age: 1)
  end

  # The probe has to judge the data lookups are answered from. Downloaded
  # data is served even when the gem's seed is newer (a gem upgrade over a
  # data_dir whose updates stopped), so a fresh seed must not hide old data.
  def test_data_stale_on_disk_judges_downloaded_data_even_when_the_seed_is_newer
    FixtureData.install_canonical(@test_data_dir)
    assert_operator seed_built_at.to_i, :>, FixtureData::BUILD_TS
    assert_equal :data_dir, OpenASN.dataset_info[:origin]

    assert OpenASN.data_stale_on_disk?(max_age: seed_age + 86_400)
  end

  def test_data_stale_on_disk_judges_the_seed_when_nothing_usable_is_downloaded
    refute OpenASN.data_stale_on_disk?(max_age: seed_age + 86_400)
    assert OpenASN.data_stale_on_disk?(max_age: 1)

    # A manifest alone is not data: lookups still come from the seed.
    File.write(File.join(@test_data_dir, "manifest.json"), JSON.generate({ build_id: Time.now.utc.iso8601 }))
    assert OpenASN.data_stale_on_disk?(max_age: seed_age - 60)
  end

  def seed_built_at
    Time.iso8601(JSON.parse(File.read(File.join(OpenASN::Snapshot::SEED_DIR, "manifest.json")))["build_id"])
  end

  def seed_age = Time.now - seed_built_at

  def capture_log
    io = StringIO.new
    configure { |c| c.logger = Logger.new(io) }
    io
  end

  def test_an_old_seed_warns_once_per_process
    log = capture_log
    OpenASN::Snapshot.any_instance.stubs(:age_seconds).returns(30 * 86_400)
    OpenASN.lookup("8.8.8.8")
    OpenASN.dataset.reload!
    assert_equal :seed, OpenASN.dataset_info[:origin]
    assert_equal 1, log.string.scan("serving the bundled seed").length
    assert_includes log.string, "30 days old"
    assert_includes log.string, "OpenASN.update!"
  end

  def test_a_fresh_seed_does_not_warn
    log = capture_log
    OpenASN::Snapshot.any_instance.stubs(:age_seconds).returns(86_400)
    OpenASN.lookup("8.8.8.8")
    refute_includes log.string, "bundled seed"
  end

  def test_old_downloaded_data_does_not_warn_about_the_seed
    FixtureData.install_canonical(@test_data_dir) # BUILD_TS is July 2026
    log = capture_log
    OpenASN.lookup("8.8.8.8")
    assert_equal :data_dir, OpenASN.dataset_info[:origin]
    refute_includes log.string, "bundled seed"
  end
end

class ResultTest < Minitest::Test
  def build(verdict) = OpenASN::Result.new(ip: "192.0.2.1", verdict: verdict)

  def test_infrastructure_and_likely_human_are_asymmetric_on_purpose
    # infrastructure: high-confidence non-eyeball
    assert build(:hosting).infrastructure?
    assert build(:vpn).infrastructure?
    assert build(:tor_exit).infrastructure?
    # likely human: includes the never-hard-block classes
    %i[residential_isp mobile relay cgnat enterprise_gateway].each do |v|
      assert build(v).likely_human?, v
      refute build(v).infrastructure?, v
    end
    # deliberately NEITHER: the app decides
    %i[business education government unknown private].each do |v|
      refute build(v).infrastructure?, v
      refute build(v).likely_human?, v
    end
  end

  def test_predicates
    assert build(:vpn).vpn?
    assert build(:hosting).hosting?
    assert build(:tor_exit).tor?
    assert build(:relay).relay?
    assert build(:mobile).mobile?
    assert build(:private).private?
    assert build(:cgnat).cgnat?
  end

  def test_no_suspicious_predicate_exists
    # `suspicious?` is a policy word — deliberately not provided (apps must
    # draw their own line). This test keeps it from sneaking in.
    refute build(:vpn).respond_to?(:suspicious?)
  end

  def test_to_h_is_stable_and_frozen_result
    r = OpenASN::Result.new(ip: "192.0.2.1", verdict: :vpn, asn: 9009, provider: "x",
                            sources: [:x4b_vpn], flags: 0x0202)
    assert r.frozen?
    h = r.to_h
    # Append-only contract: adding a key is fine (flag_names, 0.3.0);
    # removing or reordering existing keys is a breaking change.
    assert_equal %i[ip verdict infrastructure likely_human asn as_org category
                    network_role provider sources flags flag_names context_flags
                    unrouted crawler verified_crawler crawler_role verified_fetcher], h.keys
    assert_equal :vpn, h[:verdict]
    assert h[:infrastructure]
  end

  def test_crawler_attribution_is_optional_and_defaults_to_nil
    r = OpenASN::Result.new(ip: "192.0.2.1", verdict: :hosting)
    assert_nil r.crawler
    assert_nil r.crawler_role
    refute_predicate r, :verified_crawler?
    refute_predicate r, :verified_fetcher?
    refute r.to_h[:verified_crawler]

    bot = OpenASN::Result.new(ip: "66.249.66.1", verdict: :hosting, provider: "gcp",
                              crawler: "googlebot", crawler_role: :verified_crawler,
                              context_flags: [:verified_crawler])
    assert_equal "googlebot", bot.crawler
    assert_predicate bot, :verified_crawler?
    refute_predicate bot, :verified_fetcher?
    # Attribution never moves the verdict: the network really is a datacenter.
    # Note the provider stays "gcp" — Googlebot's geo-crawl /28s really are
    # carved out of Google Cloud — while `crawler` carries the identity.
    assert_equal :hosting, bot.verdict
    assert_equal "gcp", bot.provider
    assert_includes bot.context_flags, :verified_crawler
  end

  # A user-triggered fetcher must NOT read as well-behaved automation: a
  # person is waiting on the response, so an app that throttles "crawlers"
  # would be throttling a human. The two roles stay strictly disjoint.
  def test_verified_fetcher_is_not_reported_as_a_verified_crawler
    fetcher = OpenASN::Result.new(ip: "23.102.140.115", verdict: :hosting, provider: "azure",
                                  crawler: "chatgpt-user", crawler_role: :verified_fetcher,
                                  context_flags: [:verified_fetcher])
    assert_predicate fetcher, :verified_fetcher?
    refute_predicate fetcher, :verified_crawler?
    assert_equal "chatgpt-user", fetcher.crawler
    assert_equal :verified_fetcher, fetcher.to_h[:crawler_role]
    # Either way, "some operator list claims this IP" is just crawler != nil.
    refute_nil fetcher.crawler
  end

  def test_flag_names_decode_the_bitfield_and_bad_asn_reads_plainly
    flags = OpenASN::BinaryFormat::FLAG_BAD_ASN | OpenASN::BinaryFormat::FLAG_CDN
    r = OpenASN::Result.new(ip: "192.0.2.1", verdict: :hosting, flags: flags)
    assert_equal %i[bad_asn cdn], r.flag_names
    assert r.bad_asn?
    assert r.flag?(:cdn)
    refute r.flag?(:vpn_provider)
    assert_equal %i[bad_asn cdn], r.to_h[:flag_names]

    clean = build(:residential_isp)
    assert_empty clean.flag_names
    refute clean.bad_asn?
  end

  # `flags` is the raw Integer bitfield; `flag_names` is the Symbol list that
  # mirrors `sources`. A consumer once wrote `r.flags.map(&:to_s)` beside
  # `r.sources.map(&:to_s)`, rescued the NoMethodError, and logged 2,300
  # lookups as errors. Pin the shapes so the asymmetry stays deliberate and
  # documented, and pin that inspect/to_h surface the names, not the bits.
  def test_flags_is_the_bitfield_and_flag_names_is_the_list_beside_sources
    flags = OpenASN::BinaryFormat::FLAG_BAD_ASN | OpenASN::BinaryFormat::FLAG_CDN
    r = OpenASN::Result.new(ip: "192.0.2.1", verdict: :hosting, asn: 64_500,
                            sources: [:asn_bad_asn], flags: flags)

    assert_kind_of Integer, r.flags
    refute_respond_to r.flags, :map
    assert_kind_of Array, r.sources
    assert_kind_of Array, r.flag_names
    assert(r.flag_names.all?(Symbol))
    assert_equal %w[bad_asn cdn], r.flag_names.map(&:to_s)

    h = r.to_h
    assert_equal flags, h[:flags]
    assert_equal %i[bad_asn cdn], h[:flag_names]

    assert_includes r.inspect, "flag_names=[:bad_asn, :cdn]"
    refute_includes r.inspect, "flags=#{flags}"
    refute_includes build(:residential_isp).inspect, "flag_names="
  end

  def test_every_verdict_has_a_label
    OpenASN::Result::VERDICTS.each do |v|
      label = build(v).label
      assert_kind_of String, label
      refute_empty label
    end
  end

  def test_try_lookup_returns_nil_on_junk_and_a_result_on_real_ips
    assert_nil OpenASN.try_lookup(nil)
    assert_nil OpenASN.try_lookup("")
    assert_nil OpenASN.try_lookup("   ")
    assert_nil OpenASN.try_lookup("not-an-ip")
    assert_equal :hosting, OpenASN.try_lookup("8.8.8.8").verdict # bundled seed
  end
end

class MiddlewareTest < Minitest::Test
  def app_with(env_capture)
    app = ->(env) { env_capture << env; [200, {}, ["ok"]] }
    OpenASN::Middleware.new(app)
  end

  def test_sets_result_from_remote_addr
    FixtureData.install_canonical(@test_data_dir)
    captured = []
    app_with(captured).call({ "REMOTE_ADDR" => "1.0.0.42" })
    result = captured.first["openasn.result"]
    assert_equal :residential_isp, result.verdict
  end

  def test_missing_or_invalid_ip_yields_nil_not_an_exception
    captured = []
    app_with(captured).call({})
    assert_nil captured.first["openasn.result"]

    captured = []
    app_with(captured).call({ "REMOTE_ADDR" => "banana" })
    assert_nil captured.first["openasn.result"]
  end

  def test_lookup_errors_never_break_the_request
    OpenASN.stubs(:lookup).raises(RuntimeError.new("boom"))
    captured = []
    status, = app_with(captured).call({ "REMOTE_ADDR" => "1.2.3.4" })
    assert_equal 200, status
    assert_nil captured.first["openasn.result"]
  end
end
