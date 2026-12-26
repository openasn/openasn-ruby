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

    # What tells one commit of a list from the next: the writer's revision
    # with the DATA_KEYS. A store from before revisions has only the
    # metadata an old writer changes on every refresh. Dataset compares it
    # to decide on a reload, and #load_lists to notice a list that was
    # replaced while it was being read. A commit that only reports on the
    # same list (a failed attempt, a 304) leaves it as it was.
    def self.identity(entry)
      return unless entry.is_a?(Hash)

      return unless entry["maps_to"].is_a?(String) || cleared?(entry)

      # An old writer can leave the revision of a removal on a new,
      # unpinned list. Its next fetch time is the only change signal.
      pinned = entry.key?("sha256_names") || entry.key?("sha256_ipv4") || entry.key?("sha256_ipv6")
      marker = entry["revision"] if pinned || cleared?(entry)
      [marker || entry.values_at("fetched_at", "etag"), entry.slice(*DATA_KEYS)]
    end

    # #clear! leaves the revision of the removal and no list: a decision to
    # stop serving it. An entry that is merely absent is not one, because
    # that is also how a lost or rebuilt state.json looks.
    def self.cleared?(entry)
      entry.is_a?(Hash) && entry.key?("revision") && DATA_KEYS.none? { |key| entry.key?(key) }
    end

    # Two results of #load_lists that no lookup and no status report could
    # tell apart: each list is the same object, or the same verified commit
    # (the same pinned bytes) with the same status.
    def self.unchanged?(lists, others)
      lists.size == others.size && lists.all? do |id, list|
        other = others[id]
        list.equal?(other) ||
          (other && list.integrity == :verified && other.integrity == :verified &&
           list.identity == other.identity && list.status == other.status)
      end
    end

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

    # state.json declares a schema this gem does not write. A newer client
    # owns that store, so nothing in it is ours to read, repair or replace,
    # and a list that could not be saved is not worth a request (TierB#execute).
    def unsupported_schema?
      return false unless File.exist?(@state_path)

      foreign_schema?(JSON.parse(File.read(@state_path)))
    rescue JSON::ParserError, SystemCallError
      false
    end

    # ranges_by_family: { ipv4: [[s,e],...] (sorted, merged), ipv6: [...] }
    def write(id, maps_to:, provider: nil, role: nil, etag: nil, etag_for: nil, ranges_by_family:)
      # Pack and check both families before the first file changes. A reader
      # refuses ranges that are not sorted and disjoint (#read_list), so
      # committing them would take the list away from every process.
      packed = %i[ipv4 ipv6].to_h do |family|
        pairs = (ranges_by_family[family] || []).map do |(first, last)|
          BinaryFormat.pack_addr(first, family) + BinaryFormat.pack_addr(last, family)
        end
        [family, pairs.join.b]
      end
      counts = packed.to_h { |family, bytes| [family, BinaryFormat.check_ranges!(bytes, family)] }
      current = writable_state
      digests = {}
      replaced = false
      packed.each do |family, bytes|
        digests["sha256_#{family}"] = Digest::SHA256.hexdigest(bytes)
        replaced |= install(file_path(id, family), bytes, digests["sha256_#{family}"])
      end
      update_state(id, current: current, replaced: replaced) do |entry|
        entry.except("sha256_names", "records_names").merge(
          "maps_to" => maps_to.to_s, "provider" => provider, "role" => role, "etag" => etag,
          "etag_for" => (etag_for if etag), "fetched_at" => Time.now.utc.iso8601,
          "records_ipv4" => counts[:ipv4], "records_ipv6" => counts[:ipv6],
          "last_error" => nil, **digests
        )
      end
    end

    # Tier B name tables (maps_to "as_org"): one OORG v1 file per source,
    # {source_id}-names.bin, written atomically. pairs: [[asn, name], ...]
    def write_names(id, provider: nil, etag: nil, etag_for: nil, pairs:)
      bytes = BinaryFormat::OrgIndex.pack(pairs)
      BinaryFormat::OrgIndex.new(bytes) # as in #write: never commit a table a reader would refuse
      current = writable_state
      sha256 = Digest::SHA256.hexdigest(bytes)
      replaced = install(names_path(id), bytes, sha256)
      update_state(id, current: current, replaced: replaced) do |entry|
        entry.except("sha256_ipv4", "sha256_ipv6", "records_ipv4", "records_ipv6", "role").merge(
          "maps_to" => "as_org", "provider" => provider, "etag" => etag,
          "etag_for" => (etag_for if etag), "fetched_at" => Time.now.utc.iso8601,
          "records_names" => bytes[8, 4].unpack1("N"),
          "last_error" => nil, "sha256_names" => sha256
        )
      end
    end

    # A range list owns both families. A name table owns one OORG file.
    # Keep what we actually loaded together with its own status, so a
    # failed read of one list need not hold up the rest of a release.
    # `identity` is the commit the data was read from (OverlayStore.identity).
    #
    # `integrity` (Snapshot#tier_b_integrity) says what stands behind the data:
    #   :verified  the bytes in memory are the ones state.json pins
    #   :unpinned  a store from before checksums: served as found
    #   :mismatch  not what state.json pins, and nothing better in memory:
    #              served as found, without a refresh time
    #   :retained  the copy this process loaded earlier (verified or
    #              unpinned then), kept with its own date because the one
    #              on disk could not be used
    #   :omitted   nothing usable on disk and nothing in memory: not served,
    #              and absent from Snapshot#tier_b_status
    List = Struct.new(:data, :status, :integrity, :identity, keyword_init: true)
    OMITTED = List.new(integrity: :omitted).freeze
    READ_ATTEMPTS = 3

    MISMATCH = "list files do not match overlays/state.json"
    NOT_LISTED = "overlays/state.json no longer lists this source"
    UNREADABLE = "overlays/state.json is unreadable"
    FOREIGN_SCHEMA = "unsupported overlay state schema in overlays/state.json"

    # previous: the lists this process already holds ({} at boot). A list
    # the disk cannot back right now keeps being served from there.
    def load_lists(ids, mode, logger:, previous: {})
      return {} if ids.empty?

      seen = {}     # the state.json entry each list was last read against
      lists = {}    # what that read gave; nil when the entry names no list
      problems = {} # why a list could not be read at all
      latest = nil
      pending = ids
      READ_ATTEMPTS.times do |attempt|
        before = observed_sources(ids)
        if before.nil?
          return keep_loaded(ids, previous, logger) if attempt.zero?

          latest = nil
          break
        end

        pending.each do |id|
          seen[id] = before[id]
          problems.delete(id)
          lists[id] = read_listed(id, before[id], mode, problems)
        end
        latest = observed_sources(ids)
        # Read again only what is in doubt: a list whose commit moved while
        # it was read, or one that does not match its entry for the first
        # time. Its siblings were hashed as they were read and stay.
        moved = latest ? ids.reject { |id| same_commit?(seen[id], latest[id]) } : ids
        pending = moved | ids.select { |id| unsettled?(lists[id]) && !unsettled?(previous[id]) }
        break if pending.empty? || attempt + 1 == READ_ATTEMPTS

        # Files are renamed into place before state.json commits them.
        sleep(0.02 * (attempt + 1)) if moved.empty?
      end

      lost = []
      result = ids.to_h do |id|
        list = lists[id]
        kept = previous[id]
        list = if settled?(list)
                 # Bytes hashed against their entry stay verified whatever
                 # was committed since: the next probe sees a newer commit.
                 with_latest_status(list, seen[id], latest && latest[id])
               elsif self.class.cleared?(seen[id])
                 nil
               elsif list.nil?
                 retain(kept, NOT_LISTED).tap { |retained| lost << id if retained && !retained.equal?(kept) }
               else
                 recover_list(id, list, kept, problems[id], logger)
               end
        [id, list]
      end.compact
      unless lost.empty?
        logger.warn("openasn: overlays/state.json no longer lists #{lost.join(', ')}; keeping the copies already loaded")
      end
      legacy = result.select { |_, list| list.integrity == :unpinned }.keys
      logger.warn("openasn: lists without local checksums: #{legacy.join(', ')}") unless legacy.empty?
      result.freeze
    end

    def record_failure(id, error_message)
      # A failed request has no new bytes with which to repair a damaged
      # marker. Leave it intact for the next successful writer.
      return if File.exist?(@state_path) && !readable_state

      update_state(id) do |entry|
        entry.merge("last_error" => error_message, "last_attempt_at" => Time.now.utc.iso8601)
      end
    end

    # A validator describes one document and how the client parsed it.
    # Record the digest only, so resolved URLs stay out of state.json.
    # DNS answers can change independently of the hostname document.
    def self.etag_for(source, url)
      return if source["method"].to_s.upcase == "POST" || source["resolve_hostnames"]
      return unless source["parser"].is_a?(String) && url.is_a?(String) && !url.empty?

      Digest::SHA256.hexdigest("GET\n#{source['parser']}\n#{url}".encode(Encoding::UTF_8))
    end

    # A refresh can only be deferred after a failure if every file still
    # matches the stored entry. A damaged or unpinned copy needs repair.
    def intact?(id, entry)
      parts(entry).all? do |part|
        digest = entry["sha256_#{part}"]
        path = file_path(id, part)
        digest.is_a?(String) && File.file?(path) && Digest::SHA256.file(path).hexdigest == digest
      end
    rescue SystemCallError
      false
    end

    # Check every file, including an empty family, before asking for a 304.
    def conditional_entry(source, identity: self.class.etag_for(source, source["url"]))
      return unless identity

      id = source["id"]
      entry = source_state(id)
      return unless identity == entry["etag_for"]
      return unless %w[maps_to role provider].all? { |key| entry[key] == source[key] }
      return unless entry["etag"].is_a?(String) && !entry["etag"].strip.empty?

      entry if intact?(id, entry)
    end

    # Check again after the network round trip, against the same marker.
    def record_fresh(id, previous)
      update_state(id) do |entry|
        unless previous && previous == entry && intact?(id, entry)
          raise IntegrityError, "HTTP 304 does not confirm the installed list"
        end

        entry.merge("fetched_at" => Time.now.utc.iso8601, "last_error" => nil)
      end
    end

    def fetched_at(id)
      ts = source_state(id)["fetched_at"]
      ts && Time.parse(ts)
    rescue ArgumentError, TypeError
      nil
    end

    # Status-only commits never cause list files to be reparsed, and a
    # status is only ever applied to the commit it was written for. A
    # failure is reported as it stands. A newer fetched_at claims more: that
    # the list on disk was confirmed again. This process takes that for its
    # own copy only while the files still are the ones state.json pins,
    # which are the ones it loaded. An updater from before checksums
    # replaces a list and leaves the old revision and digests in place, so
    # the files are hashed again for that one source, on the probe that
    # sees the date move and never otherwise. A list without checksums has
    # nothing to compare and is reported as its entry stands.
    # -> lists itself when nothing changed
    def refresh_status(lists, sources, logger:)
      refreshed = lists.to_h { |id, list| [id, refresh(id, list, sources[id], logger)] }
      refreshed.all? { |id, list| list.equal?(lists[id]) } ? lists : refreshed.freeze
    end

    def clear!(id)
      current = writable_state
      %i[ipv4 ipv6 names].each { |part| FileUtils.rm_f(file_path(id, part)) }

      # A removal is a change the other processes have to load too, so it
      # always leaves its revision (OverlayStore.cleared?), also for a source
      # state.json had lost: a process may still hold that list in memory.
      # Discard the ETag and timestamp too. A missing file needs a full GET.
      update_state(id, current: current, replaced: true) { {} }
    end

    private

    def file_path(id, family) = File.join(@dir, "#{id}-#{family}.bin")
    def names_path(id) = file_path(id, :names)

    def parts(entry) = entry["maps_to"] == "as_org" ? %i[names] : %i[ipv4 ipv6]

    def settled?(list) = !list.nil? && %i[verified unpinned].include?(list.integrity)
    def unsettled?(list) = !list.nil? && !settled?(list)

    # The same commit, and nobody has since claimed to have confirmed it again.
    def same_commit?(entry, other)
      self.class.identity(entry) == self.class.identity(other) && entry&.[]("fetched_at") == other&.[]("fetched_at")
    end

    # nil when the entry names no list. OMITTED, with the reason in
    # problems, when it names one that cannot be read.
    def read_listed(id, entry, mode, problems)
      return unless entry && entry["maps_to"].is_a?(String)

      read_list(id, entry, mode)
    rescue SystemCallError, IOError, FormatError => e
      problems[id] = e.message.split(" @ ").first.to_s # the reason, without the path
      OMITTED
    end

    # Hash the same bytes we parse. Opening a verified path a second
    # time could pick up a file from a different commit.
    def read_list(id, meta, mode)
      files = parts(meta).to_h { |part| [part, File.binread(file_path(id, part))] }
      pins = files.keys.map { |part| "sha256_#{part}" }
      integrity = if pins.none? { |key| meta.key?(key) }
                    :unpinned
                  elsif files.all? { |part, bytes| Digest::SHA256.hexdigest(bytes) == meta["sha256_#{part}"] }
                    :verified
                  else
                    :mismatch
                  end

      if files.key?(:names)
        data = BinaryFormat::OrgIndex.new(files[:names])
        counts = { names: data.size }
      else
        # Whatever the checksums say, a search only works over sorted,
        # disjoint, whole records. Anything else is refused, never trimmed
        # into a different list.
        counts = files.to_h { |family, bytes| [family, BinaryFormat.check_ranges!(bytes, family)] }
        layers = files.to_h { |family, bytes| [family, BinaryFormat::OverlayLayer.build(bytes, family, mode)] }
        provider, role = meta.values_at("provider", "role").map { |value| value if value.is_a?(String) }
        data = Entry.new(id: id, maps_to: meta["maps_to"], provider: provider,
                         role: role, v4: layers[:ipv4], v6: layers[:ipv6]).freeze
      end
      status = { maps_to: meta["maps_to"], fetched_at: meta["fetched_at"],
                 records: counts.freeze, last_error: meta["last_error"] }.freeze
      List.new(data: data, status: status, integrity: integrity, identity: self.class.identity(meta)).freeze
    end

    # A status-only commit that landed while the files were being read is
    # still about this list: report it rather than the one read before it.
    def with_latest_status(list, entry, latest)
      return list unless latest && same_commit?(entry, latest) && latest["last_error"] != list.status[:last_error]

      status = list.status.merge(last_error: latest["last_error"]).freeze
      List.new(data: list.data, status: status, integrity: list.integrity, identity: list.identity).freeze
    end

    # The copy loaded earlier, with its own date, under the reason it is
    # still served. nil when there is nothing in memory to keep. A copy
    # that was served as found stays :mismatch: state.json never stood
    # behind it. The same object when it is already kept for that reason,
    # so the caller can tell a new problem from one it has reported.
    def retain(kept, reason)
      return unless kept&.data

      integrity = kept.integrity == :mismatch ? :mismatch : :retained
      return kept if kept.integrity == integrity && kept.status[:last_error] == reason

      status = kept.status.merge(last_error: reason).freeze
      List.new(data: kept.data, status: status, integrity: integrity, identity: kept.identity).freeze
    end

    # state.json cannot be used, so nothing says which lists it commits.
    # Damage lasts until the next list that arrives rewrites the file
    # (#writable_state). Another client's schema lasts until this gem is
    # updated.
    def keep_loaded(ids, previous, logger)
      foreign = unsupported_schema?
      reason = foreign ? FOREIGN_SCHEMA : UNREADABLE
      kept = ids.to_h { |id| [id, retain(previous[id], reason)] }.compact
      if kept.empty?
        remedy = foreign ? "update the openasn gem to read them" : "until a refresh rewrites it"
        logger.warn("openasn: #{reason}; no lists are loaded (#{remedy})")
      elsif kept.any? { |id, list| !list.equal?(previous[id]) }
        logger.warn("openasn: #{reason}; keeping the lists already loaded (#{kept.keys.join(', ')})")
      end
      kept.freeze
    end

    # Neither a partial commit nor a legacy writer that left stale digests
    # behind displaces a complete list this process loaded when it was
    # verified or unpinned.
    def recover_list(id, list, kept, problem, logger)
      why = problem ? "list files are unusable (#{problem})" : MISMATCH
      as_found = kept&.integrity == :mismatch
      if list.data && (as_found || !kept&.data)
        # Older updaters can preserve unknown digest fields while replacing
        # the data. A reader with nothing better can use a complete,
        # parseable copy, and follows the disk while that lasts, but must
        # not attribute another file's successful refresh to it.
        unless as_found
          logger.warn("openasn: #{id}: #{why}; serving as found, unverified and without a refresh time")
        end
        status = list.status.merge(fetched_at: nil, last_error: why).freeze
        List.new(data: list.data, status: status, integrity: :mismatch, identity: list.identity).freeze
      elsif (retained = retain(kept, why))
        logger.warn("openasn: #{id}: #{why}; keeping previous copy") unless retained.equal?(kept)
        retained
      else
        logger.warn("openasn: #{id}: #{why}; incomplete list omitted") unless kept&.integrity == :omitted
        OMITTED
      end
    end

    def refresh(id, list, entry, logger)
      return list unless settled?(list) && self.class.identity(entry) == list.identity

      fetched_at, last_error = entry.values_at("fetched_at", "last_error")
      confirmed_again = list.status[:fetched_at] != fetched_at
      return list unless confirmed_again || list.status[:last_error] != last_error

      if confirmed_again && list.integrity == :verified && !intact?(id, entry)
        logger.warn("openasn: #{id}: #{MISMATCH}; keeping previous copy")
        return retain(list, MISMATCH)
      end
      status = list.status.merge(fetched_at: fetched_at, last_error: last_error).freeze
      List.new(data: list.data, status: status, integrity: list.integrity, identity: list.identity).freeze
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
    rescue JSON::ParserError, SystemCallError
      nil
    end

    # A marker that states a schema, and not ours. One that states none is
    # damage, which the next successful writer repairs (#writable_state).
    def foreign_schema?(parsed)
      parsed.is_a?(Hash) && parsed.key?("schema") && parsed["schema"] != SCHEMA
    end

    # Validate the marker before replacing any files. Keep unreadable bytes
    # for diagnosis, preserve unaffected entries and leave future schemas
    # to the client that understands them.
    def writable_state
      FileUtils.mkdir_p(@dir)
      return { "schema" => SCHEMA, "sources" => {} } unless File.exist?(@state_path)

      raw = File.binread(@state_path)
      parsed = begin
        JSON.parse(raw)
      rescue JSON::ParserError
        nil
      end
      raise UpdateError, "unsupported overlay state schema" if foreign_schema?(parsed)

      sources = parsed["sources"] if parsed.is_a?(Hash) && parsed["schema"] == SCHEMA
      return parsed if sources.is_a?(Hash) && sources.values.all?(Hash)

      File.binwrite("#{@state_path}.invalid.tmp", raw)
      File.rename("#{@state_path}.invalid.tmp", "#{@state_path}.invalid")
      valid = sources.is_a?(Hash) ? sources.select { |_, entry| entry.is_a?(Hash) } : {}
      { "schema" => SCHEMA, "sources" => valid }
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
    def update_state(id, current: writable_state, replaced: false)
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
