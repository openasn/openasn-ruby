# frozen_string_literal: true

require "test_helper"

class IPTest < Minitest::Test
  def test_fast_v4_path_agrees_with_ipaddr
    %w[0.0.0.0 255.255.255.255 8.8.8.8 100.64.0.1 1.2.3.4 192.168.1.254].each do |ip|
      assert_equal [:ipv4, IPAddr.new(ip).to_i], OpenASN::IP.parse(ip), ip
    end
  end

  def test_v6
    assert_equal [:ipv6, IPAddr.new("2001:db8::1").to_i], OpenASN::IP.parse("2001:db8::1")
  end

  def test_v4_mapped_v6_classifies_as_the_embedded_v4
    assert_equal [:ipv4, IPAddr.new("1.2.3.4").to_i], OpenASN::IP.parse("::ffff:1.2.3.4")
    assert_equal [:ipv4, IPAddr.new("1.2.3.4").to_i], OpenASN::IP.parse(IPAddr.new("::ffff:1.2.3.4"))
  end

  def test_ipaddr_instances_accepted
    assert_equal [:ipv4, IPAddr.new("9.9.9.9").to_i], OpenASN::IP.parse(IPAddr.new("9.9.9.9"))
  end

  def test_rejects_garbage
    ["", "banana", "1.2.3", "1.2.3.4.5", "999.1.1.1", "1.2.3.256", "1..2.3", nil, 42, :ip].each do |bad|
      assert_raises(OpenASN::InvalidIPError, bad.inspect) { OpenASN::IP.parse(bad) }
    end
  end

  def test_extra_empty_octets_and_network_strings_are_not_single_addresses
    %w[8.8.8.8. 8.8.8.8.. 8.8.8.8/8 8.8.8.8/32 2001:db8::1/32 ::ffff:8.8.8.8/128].each do |bad|
      assert_raises(OpenASN::InvalidIPError, bad) { OpenASN.lookup(bad) }
      assert_raises(OpenASN::InvalidIPError, bad) { OpenASN.explain(bad) }
    end
  end

  def test_leading_zero_octets_rejected_not_misparsed
    # "010" is octal in some stacks and decimal in others — refusing beats
    # silently classifying the wrong address.
    assert_raises(OpenASN::InvalidIPError) { OpenASN::IP.parse("010.1.2.3") }
  end

  def test_invalid_ip_error_is_an_argument_error
    assert_operator OpenASN::InvalidIPError, :<, ArgumentError
  end
end

class BinaryFormatTest < Minitest::Test
  def test_golden_header_bytes
    # Byte-exact FORMAT.md conformance: one IPv4 record, known values.
    path = File.join(@test_data_dir, "golden.bin")
    FixtureData.write_artifact(path, family: :ipv4,
                                     base: [[0x01020304, 0x010203FF, 65_001, 0x0201]])
    bytes = File.binread(path)
    assert_equal "4f41534e", bytes[0, 4].unpack1("H*")             # "OASN"
    assert_equal "0104", bytes[4, 2].unpack1("H*")                 # v1, ipv4
    assert_equal "0000", bytes[6, 2].unpack1("H*")                 # reserved
    assert_equal FixtureData::BUILD_TS, bytes[8, 8].unpack1("Q>")
    assert_equal [1, 0, 0, 0], bytes[16, 16].unpack("NNNN")
    assert_equal "01020304" "010203ff" "0000fde9" "0201", bytes[32, 14].unpack1("H*")

    parsed = OpenASN::BinaryFormat.parse_artifact(bytes)
    assert_equal [65_001, 0x0201], parsed[:base].find(0x01020310)
  end

  def test_rejects_bad_magic_and_versions_and_truncation
    path = File.join(@test_data_dir, "x.bin")
    FixtureData.write_artifact(path, family: :ipv4, base: [[1, 2, 3, 0]])
    good = File.binread(path)

    assert_raises(OpenASN::FormatError) { OpenASN::BinaryFormat.parse_artifact("JUNK#{good[4..]}") }

    v2 = good.dup
    v2.setbyte(4, 0x02)
    assert_raises(OpenASN::FormatError) { OpenASN::BinaryFormat.parse_artifact(v2) }

    assert_raises(OpenASN::FormatError) { OpenASN::BinaryFormat.parse_artifact(good[0..-2]) }
    assert_raises(OpenASN::FormatError) { OpenASN::BinaryFormat.parse_artifact(good + "\x00") }
  end

  def test_org_index
    path = File.join(@test_data_dir, "orgs.bin")
    FixtureData.write_orgs(path, { 1 => "One", 300 => "Tres — ñ", 65_000 => "Last" })
    idx = OpenASN::BinaryFormat::OrgIndex.load(path)
    assert_equal "One", idx.name(1)
    assert_equal "Tres — ñ", idx.name(300)
    assert_equal "Last", idx.name(65_000)
    assert_nil idx.name(2)
    assert_equal Encoding::UTF_8, idx.name(300).encoding
  end

  def test_flag_names
    f = OpenASN::BinaryFormat::FLAG_BAD_ASN | OpenASN::BinaryFormat::FLAG_CDN
    assert_equal %i[bad_asn cdn], OpenASN::BinaryFormat.flag_names(f)
  end

  def ranges(pairs, family = :ipv4)
    pairs.flatten.map { |address| OpenASN::BinaryFormat.pack_addr(address, family) }.join.b
  end

  def check(pairs, family = :ipv4) = OpenASN::BinaryFormat.check_ranges!(ranges(pairs, family), family)

  def test_ranges_are_counted_when_whole_sorted_and_disjoint
    assert_equal 0, check([])
    assert_equal 1, check([[7, 7]])
    assert_equal 3, check([[0, 5], [6, 6], [7, 0xFFFF_FFFF]]) # touching ends are still disjoint
    high = 1 << 100
    assert_equal 0, check([], :ipv6)
    assert_equal 2, check([[high, high + 5], [high + 6, (1 << 128) - 1]], :ipv6)
    assert_equal 2, check([[1, 2], [1 << 64, 1 << 65]], :ipv6) # ordered as numbers, across both halves
  end

  def test_ranges_a_search_would_answer_wrongly_from_are_refused
    high = 1 << 100
    { "ends before it starts" => [[[5, 1]], [[1, 2], [9, 8]], [[high + 1, high]]],
      "not sorted and disjoint" => [[[10, 20], [1, 2]], [[1, 10], [10, 20]], [[1, 2], [1, 2]], [[1, 100], [5, 6]],
                                    [[high, high + 9], [high + 9, high + 20]], [[1 << 64, 1 << 65], [1, 2]]] }.each do |message, cases|
      cases.each do |pairs|
        family = pairs.flatten.max > 0xFFFF_FFFF ? :ipv6 : :ipv4
        error = assert_raises(OpenASN::FormatError, pairs.inspect) { check(pairs, family) }
        assert_includes error.message, message
        assert_includes error.message, family.to_s
      end
    end
    [[:ipv4, 9], [:ipv4, 4], [:ipv6, 33], [:ipv6, 16]].each do |family, size|
      error = assert_raises(OpenASN::FormatError) { OpenASN::BinaryFormat.check_ranges!("\x00".b * size, family) }
      assert_includes error.message, "partial record"
    end
  end

  def test_a_checked_list_answers_as_the_layer_built_from_it
    bytes = ranges([[10, 20], [30, 30], [40, 50]])
    assert_equal 3, OpenASN::BinaryFormat.check_ranges!(bytes, :ipv4)
    %i[packed arrays].each do |mode|
      layer = OpenASN::BinaryFormat::OverlayLayer.build(bytes, :ipv4, mode)
      assert_equal [10, 20, 30, 40, 50], ([9, 10, 20, 21, 29, 30, 31, 40, 50, 51].select { |address| layer.cover?(address) })
    end
  end

  # index: [[asn, offset], ...] exactly as given
  def oorg(index, blob)
    "OORG".b + [1, 0, 0].pack("CCn") + [index.length, blob.bytesize].pack("NN") + index.flatten.pack("N*") + blob.b
  end

  def test_an_org_entry_may_have_no_name
    # FORMAT.md: a name runs to the next entry's offset, and the last one to
    # the end of the blob. Two equal offsets are an entry without a name.
    table = OpenASN::BinaryFormat::OrgIndex.new(oorg([[1, 0], [2, 0], [3, 3], [4, 3], [5, 8], [6, 8]], "OneThree"))
    assert_equal 6, table.size
    assert_equal [nil, "One", nil, "Three", nil, nil, nil], ((1..7).map { |asn| table.name(asn) })

    alone = OpenASN::BinaryFormat::OrgIndex.new(oorg([[7, 0]], ""))
    assert_nil alone.name(7)
    empty = OpenASN::BinaryFormat::OrgIndex.new(oorg([], ""))
    assert_equal 0, empty.size
    assert_nil empty.name(7)
  end

  def test_an_org_index_nobody_could_search_is_refused
    { "not sorted by ASN at entry 1" => [oorg([[5, 0], [3, 1]], "ab"), oorg([[5, 0], [5, 1]], "ab")],
      "not sorted by ASN at entry 2" => [oorg([[1, 0], [9, 1], [4, 2]], "abc")],
      "invalid OORG name offset at entry 1" => [oorg([[1, 3], [2, 0]], "abcdef"), oorg([[1, 0], [2, 7]], "abcdef")],
      "invalid OORG name offset at entry 0" => [oorg([[1, 99]], "abcdef")] }.each do |message, tables|
      tables.each do |bytes|
        error = assert_raises(OpenASN::FormatError) { OpenASN::BinaryFormat::OrgIndex.new(bytes) }
        assert_includes error.message, message
      end
    end
    assert_raises(OpenASN::FormatError) { OpenASN::BinaryFormat::OrgIndex.new("OORG".b) }
    assert_raises(OpenASN::FormatError) { OpenASN::BinaryFormat::OrgIndex.new(oorg([[1, 0]], "abc") + "x") }
  end

  def test_the_local_name_writer_packs_only_as_numbers_and_what_it_packs_reads_back
    pack = OpenASN::BinaryFormat::OrgIndex.method(:pack)
    wrapping = (1 << 32) + 7
    table = OpenASN::BinaryFormat::OrgIndex.new(pack.call([[wrapping, "Wraps to seven"], [-1, "Negative"], ["7", "Text"],
                                                           [nil, "None"], [7.0, "Float"], [0xFFFF_FFFF, "Last"],
                                                           [7, "Seven"], [0, "Zero"], [9, " "]]))
    assert_equal 3, table.size
    assert_equal %w[Zero Seven Last], ([0, 7, 0xFFFF_FFFF].map { |asn| table.name(asn) })
    assert_nil table.name(9)
    assert_equal 0, OpenASN::BinaryFormat::OrgIndex.new(pack.call([])).size
  end
end

class ArraysModeTest < Minitest::Test
  # :packed and :arrays must be indistinguishable except for speed/memory.
  def test_modes_agree_on_every_fixture_ip
    FixtureData.install_all(@test_data_dir)

    results = {}
    %i[packed arrays].each do |mode|
      OpenASN.reset!
      OpenASN.configure do |c|
        c.data_dir = @test_data_dir
        c.memory_mode = mode
        c.tier_b = { apple_relay: true, tor: true, clouds: true,
                     vpn_providers: true, zscaler: true, nazgul_mixed: true }
      end
      probes = (0..40).flat_map { |i| ["1.0.#{i}.1", "1.0.#{i}.130", "1.0.#{i}.255"] }
      probes += %w[2001:db8:1::1 2001:db8:3::9 2001:db8:4::5 2001:db8:9::1 8.8.8.8]
      results[mode] = probes.map { |ip| OpenASN.lookup(ip).to_h }
    end

    assert_equal results[:packed], results[:arrays]
  end
end
