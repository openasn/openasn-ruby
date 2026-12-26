# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "tmpdir"

module OpenASN
  # The data refresh cycle (what OpenASN.update! / UpdateJob runs):
  #
  #   1. Canonical: GET {release_url}manifest.json (ETag-conditional).
  #      When it changed, or data_dir no longer holds what its own manifest
  #      describes, download each artifact, VERIFY ITS SHA-256
  #      against the manifest, write to *.tmp, File.rename into place
  #      (atomic on POSIX — a crashed update can never leave a torn file),
  #      then write manifest.json LAST — it is the commit marker other
  #      processes watch for (Dataset#maybe_reload_from_disk).
  #   2. Tier B: execute the fetch-manifest for enabled sources (TierB).
  #      Per-source failures keep stale data and never fail the update.
  #      Each list commits in overlays/state.json (OverlayStore), the
  #      marker the same probe reads when only the lists changed.
  #   3. Swap the in-process snapshot.
  #
  # Concurrency: a non-blocking flock serializes updaters across processes
  # (first puma worker wins; the rest skip — they'll pick up the files via
  # the freshness probe). Never raises for "someone else is updating".
  class Updater
    REQUIRED_FILES = %w[openasn-ipv4.bin openasn-ipv6.bin].freeze
    # When a release supplies names and a credit file, verify and install
    # them alongside the range data. Older mirrors may omit either one.
    CANONICAL_FILES = (REQUIRED_FILES + %w[openasn-orgs.bin ATTRIBUTION.md]).freeze

    def initialize(config, dataset)
      @config = config
      @dataset = dataset
      @http = HttpClient.new(user_agent: config.user_agent, logger: config.logger)
      @logger = config.logger
    end

    # -> :updated | :tier_b_only | :unchanged | :locked
    def run(force: false)
      FileUtils.mkdir_p(@config.data_dir, mode: 0o700) unless File.directory?(@config.data_dir)
      with_lock do
        canonical_changed = refresh_canonical(force: force)
        tier_b_changed = TierB.new(@config, @http).execute(force: force)

        if canonical_changed || tier_b_changed
          @dataset.reload!
          notify(canonical_changed ? :updated : :tier_b_only)
          canonical_changed ? :updated : :tier_b_only
        else
          :unchanged
        end
      end
    end

    private

    def refresh_canonical(force:)
      state = read_state
      # An ETag or a build id says the RELEASE has not changed, not that this
      # data_dir still holds it. When the local files are gone or no longer
      # match their manifest (the reader is already serving the seed), ask
      # unconditionally and download again. Otherwise a pinned release, whose
      # manifest never changes, answers 304 forever and never repairs itself.
      local = intact_local_manifest unless force
      begin
        response = @http.get("#{@config.release_url}manifest.json",
                             etag: local ? state["manifest_etag"] : nil)
      rescue StandardError => e
        # No manifest, no update — but never crash the job: keep-last-good
        # is the contract (the seed or previous download keeps serving).
        raise UpdateError, "could not fetch manifest: #{e.message}" if force

        @logger.warn("openasn: manifest fetch failed (#{e.message}); keeping current data")
        return false
      end
      if response == :not_modified
        raise UpdateError, "unexpected 304 without an intact local dataset" unless local

        repair_recipes(local)
        return false
      end

      manifest = parse_manifest(response.body)
      if local && manifest["build_id"] && manifest["build_id"] == local["build_id"]
        # Same build re-served (ETag miss, mirror change…): record the new
        # ETag, skip the canonical downloads.
        repair_recipes(local)
        write_state(state.merge("manifest_etag" => response.etag))
        return false
      end

      by_name = manifest.fetch("files").to_h { |f| [f["name"], f] }
      downloads = CANONICAL_FILES.filter_map do |name|
        meta = by_name[name]
        if meta.nil?
          raise UpdateError, "release manifest is missing #{name}" if REQUIRED_FILES.include?(name)

          next
        end
        [name, meta]
      end

      # Stage on the same filesystem and clean up even on a failed download.
      # Readers check the exact bytes they parse against the commit marker.
      Dir.mktmpdir(".openasn-", @config.data_dir) do |stage|
        verified = downloads.map do |(name, meta)|
          download = @http.get("#{@config.release_url}#{name}")
          raise UpdateError, "unexpected 304 for #{name}" if download == :not_modified

          body = download.body
          actual = Digest::SHA256.hexdigest(body)
          unless actual == meta["sha256"]
            raise IntegrityError,
                  "#{name} SHA-256 mismatch (expected #{meta['sha256'].to_s[0, 12]}…, got #{actual[0, 12]}…) — " \
                  "refusing to install; previous data stays live"
          end

          tmp = File.join(stage, name)
          File.binwrite(tmp, body)
          [tmp, File.join(@config.data_dir, name)]
        end
        verified.each { |(tmp, final)| File.rename(tmp, final) }
      end

      refresh_recipes(by_name.dig("fetch-manifest.json", "sha256"))

      # Commit marker LAST: other processes treat a newly committed
      # manifest.json as "new data is fully in place".
      tmp = File.join(@config.data_dir, "manifest.json.tmp")
      File.binwrite(tmp, response.body)
      File.rename(tmp, File.join(@config.data_dir, "manifest.json"))

      write_state(read_state.merge("manifest_etag" => response.etag,
                                   "updated_at" => Time.now.utc.iso8601))
      @logger.info("openasn: canonical data updated to build #{manifest['build_id']}")
      true
    end

    def parse_manifest(body)
      manifest = JSON.parse(body)
      files = manifest["files"] if manifest.is_a?(Hash)
      unless files.is_a?(Array) && files.all? { |file| file.is_a?(Hash) && file["name"].is_a?(String) }
        raise UpdateError, "release manifest is missing its file list"
      end

      manifest
    rescue JSON::ParserError
      raise UpdateError, "release manifest is not JSON"
    end

    # The canonical update can succeed while the recipe request failed.
    # Retry just that file, even when the server keeps returning 304.
    def repair_recipes(manifest)
      recipe = (manifest["files"] || []).find { |f| f["name"] == "fetch-manifest.json" }
      expected = recipe && recipe["sha256"]
      return if expected.to_s.empty?

      path = File.join(@config.data_dir, "fetch-manifest.json")
      return if File.file?(path) && Digest::SHA256.file(path).hexdigest == expected

      refresh_recipes(expected)
    rescue SystemCallError => e
      @logger.warn("openasn: cannot check installed recipes (#{e.message})")
    end

    # This file determines which URLs Tier B may fetch. A release without
    # a checksum for it keeps the previous or bundled copy. This can happen
    # on older mirrors that only publish the canonical address files.
    def refresh_recipes(expected)
      return if expected.to_s.empty?

      body = @http.get("#{@config.release_url}fetch-manifest.json").body
      actual = Digest::SHA256.hexdigest(body)
      unless actual == expected
        raise IntegrityError, "fetch-manifest.json SHA-256 mismatch (expected #{expected[0, 12]}…, got #{actual[0, 12]}…)"
      end
      recipes = JSON.parse(body)
      raise IntegrityError, "missing recipe list" unless recipes.is_a?(Hash) && recipes["sources"].is_a?(Array)

      path = File.join(@config.data_dir, "fetch-manifest.json")
      File.binwrite("#{path}.tmp", body)
      File.rename("#{path}.tmp", path)
    rescue StandardError => e
      @logger.warn("openasn: fetch-manifest refresh failed (#{e.message}); using previous/bundled copy")
    end

    # Does data_dir still hold the install its own manifest.json describes?
    # Both artifacts present, and every canonical file the manifest pins
    # matching its checksum. A manifest without checksums (artifacts copied
    # in by hand) has nothing to compare and counts as intact, as it does
    # for the reader (Snapshot.verify_manifest_hashes!).
    def intact_local_manifest
      dir = @config.data_dir
      manifest = JSON.parse(File.read(File.join(dir, "manifest.json")))
      return unless REQUIRED_FILES.all? { |name| File.exist?(File.join(dir, name)) }

      pinned = (manifest["files"] || []).map { |f| f["name"] }
      Snapshot.verify_manifest_hashes!(manifest, (CANONICAL_FILES & pinned).to_h { |name| [name, File.join(dir, name)] })
      manifest
    rescue StandardError
      nil
    end

    def read_state
      path = File.join(@config.data_dir, "update-state.json")
      state = JSON.parse(File.read(path)) if File.exist?(path)
      state.is_a?(Hash) ? state : {}
    rescue JSON::ParserError
      {}
    end

    def write_state(state)
      path = File.join(@config.data_dir, "update-state.json")
      File.write("#{path}.tmp", JSON.pretty_generate(state))
      File.rename("#{path}.tmp", path)
    end

    def with_lock
      lock_path = File.join(@config.data_dir, ".update.lock")
      File.open(lock_path, File::RDWR | File::CREAT, 0o644) do |f|
        unless f.flock(File::LOCK_EX | File::LOCK_NB)
          @logger.info("openasn: another process is updating — skipping")
          return :locked
        end
        yield
      end
    end

    def notify(kind)
      return unless defined?(ActiveSupport::Notifications)

      ActiveSupport::Notifications.instrument("openasn.updated", kind: kind,
                                                                 info: @dataset.info)
    rescue StandardError => e
      @logger.warn("openasn: notification hook failed (#{e.message})")
    end
  end
end
