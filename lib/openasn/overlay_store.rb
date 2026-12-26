# frozen_string_literal: true

require "digest"
require "json"
require "fileutils"
require "securerandom"

module OpenASN
  # On-disk store for Tier B overlays under {data_dir}/overlays/.
  #
  # Files: {source_id}-ipv4.bin / {source_id}-ipv6.bin — raw concatenated
  # big-endian (start, end) pairs, sorted and merged. Name-table sources
  # (maps_to "as_org") write {source_id}-names.bin instead, in the OORG v1
  # layout of the canonical openasn-orgs.bin. No header on range files: these are
  # internal files owned by this gem, versioned by the `schema` field in
  # state.json, and always written atomically (tmp + rename) so a reader
  # process can never observe a torn file.
  #
  # state.json tracks per-source metadata: what it maps to, when it was
  # fetched, ETag for conditional GETs, and the last error (keep-stale
  # semantics: a failing source keeps serving its previous data, loudly).
  #
  # state.json is also the commit marker for the lists, as manifest.json is
  # for a release: it is written after the files it describes, and each
  # source carries a `revision` that other processes compare (#observed_sources,
  # Dataset#maybe_reload_from_disk). `revision` and the `sha256_*` keys are
  # additive: a client that does not know them keeps them and ignores them.
  class OverlayStore
    SCHEMA = 1

    # The keys that decide what a lookup answers. A source gets a new
    # revision when one of them changes, and keeps it when a run only
    # confirms the list (fetched_at, etag, last_error, record counts).
    DATA_KEYS = %w[maps_to provider role sha256_ipv4 sha256_ipv6 sha256_names].freeze

    # `role` (added 2026-09: "verified_crawler") is an OPTIONAL, additive
    # descriptor a fetch-manifest source may carry alongside maps_to. It
    # never decides a verdict; it lets the classifier attribute a hit
    # ("this hosting IP is Googlebot") without growing the verdict enum.
    # Absent in state.json written by older gems -> nil, which every reader
    # treats as "no role".
    Entry = Struct.new(:id, :maps_to, :provider, :role, :v4, :v6, keyword_init: true)

    def initialize(data_dir)
      @dir = File.join(data_dir, "overlays")
      @state_path = File.join(@dir, "state.json")
    end

    def state
      readable_state || { "schema" => SCHEMA, "sources" => {} }
    end

    def source_state(id) = state.dig("sources", id) || {}

    # Take both revisions and public status from the same atomic read.
    # An absent marker is normal at first boot. An unusable one is not
    # evidence of a deletion, so a warm reader can retry later.
    def observed_sources(ids)
      return {} unless File.exist?(@state_path)

      readable_state&.fetch("sources")&.slice(*ids)
    end

    # ranges_by_family: { ipv4: [[s,e],...] (sorted, merged), ipv6: [...] }
    def write(id, maps_to:, provider: nil, role: nil, etag: nil, ranges_by_family:)
      FileUtils.mkdir_p(@dir)
      counts = {}
      digests = {}
      replaced = false
      %i[ipv4 ipv6].each do |family|
        ranges = ranges_by_family[family] || []
        counts[family] = ranges.length
        packed = ranges.map { |(s, e)| BinaryFormat.pack_addr(s, family) + BinaryFormat.pack_addr(e, family) }.join
        digests["sha256_#{family}"] = Digest::SHA256.hexdigest(packed)
        replaced |= install(file_path(id, family), packed, digests["sha256_#{family}"])
      end
      update_state(id, replaced: replaced) do |entry|
        entry.merge(
          "maps_to" => maps_to.to_s, "provider" => provider, "role" => role, "etag" => etag,
          "fetched_at" => Time.now.utc.iso8601,
          "records_ipv4" => counts[:ipv4], "records_ipv6" => counts[:ipv6],
          "last_error" => nil, **digests
        )
      end
    end

    # Tier B name tables (maps_to "as_org"): one OORG v1 file per source,
    # {source_id}-names.bin, written atomically. pairs: [[asn, name], ...]
    def write_names(id, provider: nil, etag: nil, pairs:)
      FileUtils.mkdir_p(@dir)
      bytes = BinaryFormat::OrgIndex.pack(pairs)
      sha256 = Digest::SHA256.hexdigest(bytes)
      replaced = install(names_path(id), bytes, sha256)
      update_state(id, replaced: replaced) do |entry|
        entry.merge(
          "maps_to" => "as_org", "provider" => provider, "etag" => etag,
          "fetched_at" => Time.now.utc.iso8601,
          "records_names" => bytes[8, 4].unpack1("N"),
          "last_error" => nil, "sha256_names" => sha256
        )
      end
    end

    # First usable name table among enabled_ids (in the order given), or nil.
    # A torn or corrupt file is skipped, never raised: names are optional
    # richness and must not take a lookup down.
    def load_names(enabled_ids)
      enabled_ids.each do |id|
        path = names_path(id)
        next unless File.exist?(path)

        begin
          return BinaryFormat::OrgIndex.load(path)
        rescue FormatError
          next
        end
      end
      nil
    end

    def record_failure(id, error_message)
      update_state(id) do |entry|
        entry.merge("last_error" => error_message, "last_attempt_at" => Time.now.utc.iso8601)
      end
    end

    def record_fresh(id)
      update_state(id) do |entry|
        entry.merge("fetched_at" => Time.now.utc.iso8601, "last_error" => nil)
      end
    end

    def fetched_at(id)
      ts = source_state(id)["fetched_at"]
      ts && Time.parse(ts)
    rescue ArgumentError
      nil
    end

    # Load every stored overlay among enabled_ids into memory.
    def load(enabled_ids, mode, sources: state["sources"])
      enabled_ids.filter_map do |id|
        meta = sources[id]
        next unless meta

        v4 = load_family(id, :ipv4, mode)
        v6 = load_family(id, :ipv6, mode)
        next unless v4 || v6

        Entry.new(id: id, maps_to: meta["maps_to"], provider: meta["provider"],
                  role: meta["role"], v4: v4, v6: v6)
      end
    end

    def clear!(id)
      %i[ipv4 ipv6].each { |f| FileUtils.rm_f(file_path(id, f)) }
      FileUtils.rm_f(names_path(id))
      return unless state["sources"].key?(id)

      # A removal is a change the other processes have to load too.
      # Discard the ETag and timestamp too. A missing file needs a full GET.
      update_state(id, replaced: true) { {} }
    end

    private

    def file_path(id, family) = File.join(@dir, "#{id}-#{family}.bin")
    def names_path(id) = File.join(@dir, "#{id}-names.bin")

    def load_family(id, family, mode)
      path = file_path(id, family)
      return nil unless File.exist?(path)

      bytes = File.binread(path)
      # A torn/odd-sized file would corrupt binary search: drop the tail.
      rec = BinaryFormat.overlay_rec_size(family)
      bytes = bytes[0, bytes.bytesize - (bytes.bytesize % rec)] if (bytes.bytesize % rec).positive?
      BinaryFormat::OverlayLayer.build(bytes, family, mode)
    end

    # state.json when this gem can use it. nil when it is absent, torn, not
    # the shape this gem writes, or a schema this gem does not know; #state
    # then reads as empty rather than misreading it.
    def readable_state
      return nil unless File.exist?(@state_path)

      parsed = JSON.parse(File.read(@state_path))
      return unless parsed.is_a?(Hash) && parsed["schema"] == SCHEMA
      return unless parsed["sources"].is_a?(Hash) && parsed["sources"].values.all?(Hash)

      parsed
    rescue JSON::ParserError
      nil
    end

    # Make path hold bytes, atomically. -> whether the file had to change.
    def install(path, bytes, sha256)
      return false if File.file?(path) && Digest::SHA256.file(path).hexdigest == sha256

      File.binwrite("#{path}.tmp", bytes)
      File.rename("#{path}.tmp", path)
      true
    end

    # Always called after the files are in place, so state.json commits them.
    # A new revision needs either a file that had to change or a DATA_KEYS
    # value that did. Both are checked because a writer killed between the
    # rename and this commit leaves new bytes under the old digest.
    def update_state(id, replaced: false)
      FileUtils.mkdir_p(@dir)
      current = state
      before = current["sources"][id] || {}
      entry = yield(before)
      if replaced || DATA_KEYS.any? { |key| before[key] != entry[key] }
        entry = entry.merge("revision" => SecureRandom.hex(8))
      end
      current["sources"][id] = entry
      File.write("#{@state_path}.tmp", JSON.pretty_generate(current))
      File.rename("#{@state_path}.tmp", @state_path)
    end
  end
end
