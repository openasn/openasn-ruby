# frozen_string_literal: true

require "digest"

module OpenASN
  # Owns the live Snapshot and its lifecycle. Concurrency model (the whole
  # point of this class — do not "simplify" it):
  #
  #   * Readers call #snapshot and get whatever is current. The swap is a
  #     single ivar assignment — atomic under MRI's GVL — so readers see
  #     either the old complete snapshot or the new complete snapshot,
  #     never partial state. No locks on the read path, ever.
  #   * The lazy first load and explicit reloads are serialized with a
  #     Mutex so N threads arriving on a cold process build one snapshot,
  #     not N.
  #   * Multi-process reality (puma workers, a job runner): the updater
  #     process writes new files atomically and commits them in a small
  #     marker written last: manifest.json for a release, overlays/state.json
  #     for the fetched lists. OTHER processes notice via a cheap periodic
  #     freshness probe (#maybe_reload_from_disk: it reads those two markers
  #     at most every RELOAD_CHECK_INTERVAL seconds, amortized to ~zero) and
  #     rebuild their in-memory snapshot from disk.
  class Dataset
    RELOAD_CHECK_INTERVAL = 300 # seconds
    STALE_AFTER = 7 * 86_400    # boot-time "kick a refresh" threshold (documented in README "Updates")

    def initialize(config)
      @config = config
      @snapshot = nil
      @load_mutex = Mutex.new
      @last_disk_check = 0.0
      @loaded_identity = nil
      @stale_seed_warned = false
    end

    def snapshot
      snap = @snapshot
      return snap if snap && !disk_check_due?

      snap ? maybe_reload_from_disk : load!
    end

    def eager_load!
      load!
      nil
    end

    # Called by the updater after it wrote new files: rebuild + swap now.
    def reload!
      @load_mutex.synchronize { build! }
    end

    def loaded? = !@snapshot.nil?

    def stale?
      snap = snapshot
      snap.age_seconds > STALE_AFTER
    end

    def info
      snap = snapshot
      {
        build_id: snap.build_id,
        built_at: Time.at(snap.build_ts).utc,
        loaded_at: snap.loaded_at,
        origin: snap.origin,
        memory_mode: @config.memory_mode,
        records: snap.record_counts,
        tier_b_status: snap.tier_b_status
      }
    end

    private

    def load!
      @load_mutex.synchronize do
        # Another thread may have loaded while we waited on the mutex.
        return @snapshot if @snapshot && !disk_check_due?

        build!
      end
    end

    # Caller holds @load_mutex. The identity is read BEFORE the data: the
    # writer commits a marker after its files, so what is read next is at
    # least as new as this identity, and a refresh that lands mid-build
    # costs one more reload at the next probe. Read afterwards, the new
    # identity would be recorded against the old data and that refresh
    # would stay unseen until the one after it.
    def build!
      identity = begin
        disk_identity
      rescue StandardError
        # Unreadable markers must not fail a load: Snapshot.build decides
        # what is usable, and the next probe compares again.
        { manifest: nil, overlays: nil }
      end
      @snapshot = Snapshot.build(@config)
      @loaded_identity = identity
      @last_disk_check = monotonic_now
      warn_once_if_stale_seed(@snapshot)
      @snapshot
    end

    # Serving the gem's bundled seed means no update has succeeded in
    # this data_dir: lookups work, but on data as old as the gem release.
    # Say so once per process (load path only, under the load mutex; never
    # on lookups). README "Keeping the data fresh".
    def warn_once_if_stale_seed(snap)
      return if @stale_seed_warned || snap.origin != :seed || snap.age_seconds <= STALE_AFTER

      @stale_seed_warned = true
      days = snap.age_seconds / 86_400
      @config.logger.warn("openasn: serving the bundled seed (build #{snap.build_id}, #{days} days old) " \
                          "because data_dir has no usable update - call OpenASN.update! at boot and on a schedule")
    end

    def disk_check_due?
      monotonic_now - @last_disk_check > RELOAD_CHECK_INTERVAL
    end

    # Cheap cross-process freshness: compare what the two commit markers
    # say now to what they said when this process loaded. Runs at most once
    # per RELOAD_CHECK_INTERVAL per process; costs two small file reads
    # when it does, and never opens the data files.
    def maybe_reload_from_disk
      # Keep serving the last complete snapshot when a reload is underway.
      locked = @load_mutex.try_lock
      return @snapshot unless locked && disk_check_due?

      @last_disk_check = monotonic_now
      current = disk_identity
      # A torn state file says nothing about which lists belong to the
      # new build. Try again on the next probe, even if the release moved.
      return @snapshot if current[:overlays].nil? && !@snapshot.tier_b_status.empty?

      if changed_on_disk?(current)
        @config.logger.info("openasn: dataset changed on disk — reloading")
        @snapshot = Snapshot.build(@config)
        @loaded_identity = current
      elsif current[:sources]
        # A 304 or a failed fetch only changes how fresh the lists are.
        # Publish that status without reparsing any address tables.
        @snapshot = @snapshot.with_source_status(current[:sources])
      end
      @snapshot
    rescue StandardError => e
      @config.logger.warn("openasn: reload check failed (#{e.message}); keeping current snapshot")
      @snapshot
    ensure
      @load_mutex.unlock if locked
    end

    def changed_on_disk?(current)
      current[:manifest] != @loaded_identity[:manifest] ||
        (!current[:overlays].nil? && current[:overlays] != @loaded_identity[:overlays])
    end

    def disk_identity
      ids = @config.enabled_tier_b_source_ids
      sources = ids.empty? ? {} : OverlayStore.new(@config.data_dir).observed_sources(ids)
      # A store written before per-list revisions still has its public
      # metadata. Treat a change there as a reason to reopen its files.
      revisions = sources&.transform_values do |entry|
        entry["revision"] || entry.slice("fetched_at", "etag", "maps_to", "role", "provider")
      end
      { manifest: manifest_identity, overlays: revisions, sources: sources }
    end

    # The release marker: when it was committed and exactly what it says,
    # both from one handle so they describe the same file. The digest tells
    # apart two manifests a coarse timestamp cannot. The timestamp catches
    # the same manifest committed again, which is how a forced or repairing
    # download of an unchanged release announces itself.
    def manifest_identity
      File.open(File.join(@config.data_dir, "manifest.json"), "rb") do |file|
        [file.mtime, Digest::SHA256.hexdigest(file.read)]
      end
    rescue Errno::ENOENT
      nil
    end

    def monotonic_now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end
