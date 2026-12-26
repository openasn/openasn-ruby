# frozen_string_literal: true

module OpenASN
  # Reader for the OASN v1 artifact format and the OORG v1 org-names
  # sidecar. The byte-exact spec lives in the data repo:
  # https://github.com/openasn/openasn/blob/main/FORMAT.md — this file is an
  # independent implementation of that document and must never drift from
  # it. All integers big-endian. Readers REJECT unknown format versions on
  # purpose: half-understanding an artifact is worse than keeping last-good
  # data.
  module BinaryFormat
    MAGIC = "OASN"
    ORG_MAGIC = "OORG"
    FORMAT_VERSION = 0x01
    HEADER_SIZE = 32
    ORG_HEADER_SIZE = 16

    # flags (u16) bit layout — see FORMAT.md
    FLAG_BAD_ASN       = 1 << 8
    FLAG_VPN_PROVIDER  = 1 << 9
    FLAG_MOBILE        = 1 << 10
    FLAG_ENTERPRISE_GW = 1 << 11
    FLAG_CDN           = 1 << 12
    FLAG_HOSTING_EXTRA = 1 << 13

    CATEGORY_MASK = 0x000F
    ROLE_SHIFT    = 4
    ROLE_MASK     = 0x00F0

    CATEGORIES = [nil, "isp", "hosting", "business", "education_research", "government_admin"].freeze
    ROLES      = [nil, "tier1_transit", "major_transit", "midsize_transit",
                  "access_provider", "content_network", "stub"].freeze

    FLAG_NAMES = {
      FLAG_BAD_ASN => :bad_asn,
      FLAG_VPN_PROVIDER => :vpn_provider,
      FLAG_MOBILE => :mobile_carrier,
      FLAG_ENTERPRISE_GW => :enterprise_gw,
      FLAG_CDN => :cdn,
      FLAG_HOSTING_EXTRA => :hosting_extra
    }.freeze

    module_function

    def category_name(flags) = CATEGORIES[flags & CATEGORY_MASK]
    def role_name(flags)     = ROLES[(flags & ROLE_MASK) >> ROLE_SHIFT]

    def flag_names(flags)
      FLAG_NAMES.filter_map { |bit, name| name if flags.anybits?(bit) }
    end

    def addr_size(family)        = family == :ipv4 ? 4 : 16
    def base_rec_size(family)    = family == :ipv4 ? 14 : 38
    def overlay_rec_size(family) = family == :ipv4 ? 8 : 32

    def pack_addr(int, family)
      if family == :ipv4
        [int].pack("N")
      else
        [int >> 64, int & 0xFFFF_FFFF_FFFF_FFFF].pack("Q>Q>")
      end
    end

    # Inverse of pack_addr; the byte length says the family.
    def unpack_addr(bytes)
      return bytes.unpack1("N") if bytes.bytesize == 4

      hi, lo = bytes.unpack("Q>Q>")
      (hi << 64) | lo
    end

    # FORMAT.md: the records of a layer are sorted ascending by start and do
    # not overlap. A binary search over anything else never fails, it just
    # answers wrongly, so range bytes nobody has vouched for (a fetched list
    # read back from disk) are checked once, when they are loaded, in a
    # single pass. Comparing the raw big-endian addresses is comparing the
    # numbers (see PackedBase). -> the record count
    def check_ranges!(bytes, family)
      asz = addr_size(family)
      rec = overlay_rec_size(family)
      raise FormatError, "#{family} ranges end in a partial record" unless (bytes.bytesize % rec).zero?

      previous_end = nil
      offset = 0
      while offset < bytes.bytesize
        first = bytes.byteslice(offset, asz)
        last = bytes.byteslice(offset + asz, asz)
        raise FormatError, "#{family} range #{offset / rec} ends before it starts" if last < first
        if previous_end && first <= previous_end
          raise FormatError, "#{family} ranges are not sorted and disjoint at record #{offset / rec}"
        end

        previous_end = last
        offset += rec
      end
      bytes.bytesize / rec
    end

    # Parse a full OASN artifact into its layers.
    # -> { family:, build_ts:, base: BaseLayer, vpn: OverlayLayer, dc: OverlayLayer, relay: OverlayLayer }
    def parse_artifact(bytes, mode: :packed)
      raise FormatError, "not an OASN artifact (bad magic)" unless bytes[0, 4] == MAGIC

      raise FormatError, "truncated OASN header" if bytes.bytesize < HEADER_SIZE

      version = bytes.getbyte(4)
      raise FormatError, "unsupported OASN format_version #{version} (this gem speaks v#{FORMAT_VERSION}); update the openasn gem" unless version == FORMAT_VERSION

      family = case bytes.getbyte(5)
               when 0x04 then :ipv4
               when 0x06 then :ipv6
               else raise FormatError, "invalid address family in OASN header"
               end
      build_ts = bytes[8, 8].unpack1("Q>")
      base_n, vpn_n, dc_n, relay_n = bytes[16, 16].unpack("NNNN")

      brec = base_rec_size(family)
      orec = overlay_rec_size(family)
      expected = HEADER_SIZE + base_n * brec + (vpn_n + dc_n + relay_n) * orec
      raise FormatError, "artifact truncated or padded: #{bytes.bytesize} bytes, header implies #{expected}" unless bytes.bytesize == expected

      offset = HEADER_SIZE
      base  = bytes[offset, base_n * brec];  offset += base_n * brec
      vpn   = bytes[offset, vpn_n * orec];   offset += vpn_n * orec
      dc    = bytes[offset, dc_n * orec];    offset += dc_n * orec
      relay = bytes[offset, relay_n * orec]

      {
        family: family, build_ts: build_ts,
        base: BaseLayer.build(base, family, mode),
        vpn: OverlayLayer.build(vpn, family, mode),
        dc: OverlayLayer.build(dc, family, mode),
        relay: OverlayLayer.build(relay, family, mode)
      }
    end

    # --- Base layer: [start, end, asn, flags] records -----------------------

    module BaseLayer
      def self.build(bytes, family, mode)
        mode == :arrays ? ArraysBase.new(bytes, family) : PackedBase.new(bytes, family)
      end
    end

    # Packed mode: binary search directly over the artifact bytes.
    # ~6MB resident for all of IPv4, ~19µs/lookup (measured on the format's
    # validation prototype). Key comparisons happen on raw big-endian
    # address bytes: for unsigned BE values, bytewise String comparison IS
    # numeric comparison, which lets IPv4 and IPv6 share one search.
    class PackedBase
      attr_reader :count

      def initialize(bytes, family)
        @bytes = bytes.freeze
        @family = family
        @asz = BinaryFormat.addr_size(family)
        @rec = BinaryFormat.base_rec_size(family)
        @count = bytes.bytesize / @rec
      end

      # -> [asn, flags] | nil
      def find(ip_int)
        key = BinaryFormat.pack_addr(ip_int, @family)
        lo = 0
        hi = @count - 1
        while lo <= hi
          mid = (lo + hi) / 2
          off = mid * @rec
          if key < @bytes[off, @asz]
            hi = mid - 1
          elsif key > @bytes[off + @asz, @asz]
            lo = mid + 1
          else
            return @bytes[off + 2 * @asz, 6].unpack("Nn")
          end
        end
        nil
      end

      # -> [start, end, asn, flags] | nil. The record #find matched, with its
      # bounds: for OpenASN.explain, off the lookup hot path (which is why
      # #find above is left untouched rather than built on this).
      def find_range(ip_int)
        key = BinaryFormat.pack_addr(ip_int, @family)
        lo = 0
        hi = @count - 1
        while lo <= hi
          mid = (lo + hi) / 2
          off = mid * @rec
          if key < @bytes[off, @asz]
            hi = mid - 1
          elsif key > @bytes[off + @asz, @asz]
            lo = mid + 1
          else
            return [BinaryFormat.unpack_addr(@bytes[off, @asz]), BinaryFormat.unpack_addr(@bytes[off + @asz, @asz]),
                    *@bytes[off + 2 * @asz, 6].unpack("Nn")]
          end
        end
        nil
      end
    end

    # Arrays mode: unpack once into parallel Integer arrays. Measured on
    # the real dataset: full lookups drop from ~15µs to ~9µs (the raw
    # range probe alone is ~2µs, but IP parsing + overlay checks dominate
    # the classify pipeline) at several× the memory. Worth it for
    # lookup-heavy batch paths; configure via `memory_mode :arrays`.
    class ArraysBase
      attr_reader :count

      def initialize(bytes, family)
        asz = BinaryFormat.addr_size(family)
        rec = BinaryFormat.base_rec_size(family)
        @count = bytes.bytesize / rec
        @starts = Array.new(@count)
        @ends   = Array.new(@count)
        @asns   = Array.new(@count)
        @flags  = Array.new(@count)
        unpack_addr = family == :ipv4 ? ->(s) { s.unpack1("N") } : ->(s) { hi, lo = s.unpack("Q>Q>"); (hi << 64) | lo }
        @count.times do |i|
          off = i * rec
          @starts[i] = unpack_addr.call(bytes[off, asz])
          @ends[i]   = unpack_addr.call(bytes[off + asz, asz])
          @asns[i], @flags[i] = bytes[off + 2 * asz, 6].unpack("Nn")
        end
        [@starts, @ends, @asns, @flags].each(&:freeze)
      end

      def find(ip_int)
        i = bsearch_le(@starts, ip_int)
        return nil unless i && ip_int <= @ends[i]

        [@asns[i], @flags[i]]
      end

      def find_range(ip_int)
        i = bsearch_le(@starts, ip_int)
        return nil unless i && ip_int <= @ends[i]

        [@starts[i], @ends[i], @asns[i], @flags[i]]
      end

      private

      # Index of the greatest start <= ip_int (rightmost candidate range).
      def bsearch_le(arr, val)
        lo = 0
        hi = arr.length - 1
        ans = nil
        while lo <= hi
          mid = (lo + hi) / 2
          if arr[mid] <= val
            ans = mid
            lo = mid + 1
          else
            hi = mid - 1
          end
        end
        ans
      end
    end

    # --- Overlay layers: sorted disjoint [start, end] ranges ----------------

    module OverlayLayer
      def self.build(bytes, family, mode)
        mode == :arrays ? ArraysOverlay.new(bytes, family) : PackedOverlay.new(bytes, family)
      end
    end

    class PackedOverlay
      attr_reader :count

      def initialize(bytes, family)
        @bytes = bytes.freeze
        @family = family
        @asz = BinaryFormat.addr_size(family)
        @rec = BinaryFormat.overlay_rec_size(family)
        @count = bytes.bytesize / @rec
      end

      def cover?(ip_int)
        return false if @count.zero?

        key = BinaryFormat.pack_addr(ip_int, @family)
        lo = 0
        hi = @count - 1
        while lo <= hi
          mid = (lo + hi) / 2
          off = mid * @rec
          if key < @bytes[off, @asz]
            hi = mid - 1
          elsif key > @bytes[off + @asz, @asz]
            lo = mid + 1
          else
            return true
          end
        end
        false
      end

      # -> [start, end] of the range covering ip_int | nil (explain path).
      def range_at(ip_int)
        return nil if @count.zero?

        key = BinaryFormat.pack_addr(ip_int, @family)
        lo = 0
        hi = @count - 1
        while lo <= hi
          mid = (lo + hi) / 2
          off = mid * @rec
          if key < @bytes[off, @asz]
            hi = mid - 1
          elsif key > @bytes[off + @asz, @asz]
            lo = mid + 1
          else
            return [BinaryFormat.unpack_addr(@bytes[off, @asz]), BinaryFormat.unpack_addr(@bytes[off + @asz, @asz])]
          end
        end
        nil
      end
    end

    class ArraysOverlay
      attr_reader :count

      def initialize(bytes, family)
        asz = BinaryFormat.addr_size(family)
        rec = BinaryFormat.overlay_rec_size(family)
        @count = bytes.bytesize / rec
        @starts = Array.new(@count)
        @ends   = Array.new(@count)
        unpack_addr = family == :ipv4 ? ->(s) { s.unpack1("N") } : ->(s) { hi, lo = s.unpack("Q>Q>"); (hi << 64) | lo }
        @count.times do |i|
          off = i * rec
          @starts[i] = unpack_addr.call(bytes[off, asz])
          @ends[i]   = unpack_addr.call(bytes[off + asz, asz])
        end
        [@starts, @ends].each(&:freeze)
      end

      def cover?(ip_int)
        lo = 0
        hi = @count - 1
        while lo <= hi
          mid = (lo + hi) / 2
          if ip_int < @starts[mid]
            hi = mid - 1
          elsif ip_int > @ends[mid]
            lo = mid + 1
          else
            return true
          end
        end
        false
      end

      def range_at(ip_int)
        lo = 0
        hi = @count - 1
        while lo <= hi
          mid = (lo + hi) / 2
          if ip_int < @starts[mid]
            hi = mid - 1
          elsif ip_int > @ends[mid]
            lo = mid + 1
          else
            return [@starts[mid], @ends[mid]]
          end
        end
        nil
      end
    end

    # --- OORG v1: ASN -> organization name ----------------------------------

    class OrgIndex
      MAX_NAME_BYTES = 96

      def self.load(path)
        new(File.binread(path))
      end

      # Local writer, used only for Tier B name tables (maps_to "as_org")
      # the gem fetched itself. It writes the same OORG v1 bytes as the
      # canonical sidecar, so one reader serves both. pairs: [[asn, name], ...]
      # in any order; the last name wins for a duplicate ASN. A number that
      # is not a u32 is dropped: packed, it would wrap into another ASN's
      # slot and leave an index no reader can search.
      def self.pack(pairs)
        names = {}
        pairs.each do |asn, name|
          next unless asn.is_a?(Integer) && asn.between?(0, 0xFFFF_FFFF)

          names[asn] = truncate_utf8(name.to_s.strip, MAX_NAME_BYTES)
        end
        names.reject! { |_, n| n.empty? }
        index = +"".b
        blob = +"".b
        names.keys.sort.each do |asn|
          index << [asn, blob.bytesize].pack("NN")
          blob << names[asn].b
        end
        out = ORG_MAGIC.b + [0x01, 0, 0].pack("CCn") + [names.size, blob.bytesize].pack("NN")
        out << index << blob
      end

      def self.truncate_utf8(str, max_bytes)
        str = str.dup.force_encoding(Encoding::UTF_8).scrub
        return str if str.bytesize <= max_bytes

        cut = str.byteslice(0, max_bytes)
        cut = cut.byteslice(0, cut.bytesize - 1) until cut.valid_encoding?
        cut
      end

      def size = @count

      def initialize(bytes)
        raise FormatError, "truncated OORG header" if bytes.bytesize < ORG_HEADER_SIZE
        raise FormatError, "not an OORG file (bad magic)" unless bytes[0, 4] == ORG_MAGIC
        raise FormatError, "unsupported OORG version #{bytes.getbyte(4)}" unless bytes.getbyte(4) == 0x01

        @bytes = bytes.freeze
        @count, @blob_size = bytes[8, 8].unpack("NN")
        @blob_base = ORG_HEADER_SIZE + @count * 8
        expected = @blob_base + @blob_size
        raise FormatError, "OORG truncated: #{bytes.bytesize} bytes, header implies #{expected}" unless bytes.bytesize == expected

        check_index!
      end

      # nil when the ASN has no entry, and when its entry has no name.
      def name(asn)
        lo = 0
        hi = @count - 1
        while lo <= hi
          mid = (lo + hi) / 2
          a, off = @bytes[ORG_HEADER_SIZE + mid * 8, 8].unpack("NN")
          if asn < a
            hi = mid - 1
          elsif asn > a
            lo = mid + 1
          else
            nxt = mid + 1 < @count ? @bytes[ORG_HEADER_SIZE + (mid + 1) * 8 + 4, 4].unpack1("N") : @blob_size
            return nil if nxt == off

            return @bytes[@blob_base + off, nxt - off].force_encoding(Encoding::UTF_8)
          end
        end
        nil
      end

      private

      # The index has to be searchable and every name has to lie inside the
      # blob, or a lookup either misses names that are there or raises. So:
      # ASNs strictly ascending, offsets never descending and never past the
      # blob. A name's length is the next offset minus its own (FORMAT.md),
      # which makes two equal offsets an entry without a name, not an error.
      # One pass over the index, once, when the file is loaded.
      def check_index!
        return if @count.zero?

        index = @bytes.unpack("N#{@count * 2}", offset: ORG_HEADER_SIZE)
        previous_asn = -1
        previous_offset = 0
        position = 0
        while position < index.length
          asn = index[position]
          offset = index[position + 1]
          raise FormatError, "OORG index is not sorted by ASN at entry #{position / 2}" unless asn > previous_asn
          unless offset >= previous_offset && offset <= @blob_size
            raise FormatError, "invalid OORG name offset at entry #{position / 2}"
          end

          # UTF-8 bytes for the whole blob alone do not ensure that an
          # index offset falls on a character boundary.
          finish = index[position + 3] || @blob_size
          if finish >= offset && finish <= @blob_size
            name = @bytes.byteslice(@blob_base + offset, finish - offset).force_encoding(Encoding::UTF_8)
            raise FormatError, "invalid UTF-8 in OORG name at entry #{position / 2}" unless name.valid_encoding?
          end
          previous_asn = asn
          previous_offset = offset
          position += 2
        end
      end
    end
  end
end
