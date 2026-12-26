# Changelog

## [Unreleased]

### Fixed

- Retry a failed check of an installed list after 30 minutes, even if
  the next regular refresh is days away. Forced updates still run immediately.
- Keep the last complete list when some hostnames fail to resolve.
  Custom resolvers can return an empty array for a name with no address.
- Cite the IPv6 source file for IPv6 matches and the stable download
  page for lists whose file URL rotates. Explain that a third party can
  publish a list that names a provider.
- Conditional list requests now require the same parser, resolved URL,
  mapping and verified files. A 304 checks the files again. Hostname
  lists refresh DNS answers even when the document is unchanged.
  Unsolicited 304s and partial downloads cannot mark a list fresh.
- Validate a release with the reader before installing it and recover
  damaged local files even when their checksums match. A release ETag
  requires the recorded URL and manifest digest. New recipe pins take
  effect even if the build ID is unchanged.
- A running reader can keep an individual list during an interrupted
  install while accepting changes to other lists. On a cold start,
  readable mismatches get a warning and no claimed refresh time.
  The integrity map distinguishes files served as found (`:mismatch`)
  from an unusable list with no previous copy (`:omitted`).
  See `OpenASN.dataset_info[:tier_b_integrity]` for the status by list.
- A malformed name index, a missing release file or a newer overlay
  schema is detected before use. Release installs finish their network
  requests before replacing the canonical address files.
- A Rails worker can now see a changed address list or organization table
  at its next five-minute check even when the core release is unchanged.
  A reader keeps serving the previous snapshot during an active reload.
  A failed refresh or a recovery updates list status without reloading the tables.
- The Rails installer recognizes jobs in the production schedule, keeps
  comments and other environments intact and leaves ambiguous templates
  untouched with instructions. Its initializer reflects all 14 list settings.
  The examples no longer log IPs or block a request by network type.
- A non-Rails process now uses a per-user cache. Explicit paths and the
  Rails storage default stay unchanged. Refresh once after upgrading if
  you used the old temporary folder.
- Keep manifest-pinned release credits with downloaded data and preserve
  exact bundled seed bytes on Windows. Verify the bytes actually parsed,
  including the optional name file. Ignore a mismatched name file without
  losing IP lookups.

- Reject IPv4 strings ending in dots and strings with network masks in
  single address lookups. A mask used to silently change the address
  before classification.
- A Ruby 4 bundle containing only OpenASN can now load the gem and log
  warnings without installing the optional `logger` gem. Configured and
  Rails loggers still take precedence.
- Refreshed the complete bundled seed from build `2026-12-26T05:19:11Z`
  (data commit `9c75ee4`, 405,545 IPv4 and 96,233 IPv6 ranges). The previous
  development seed mixed an updated recipe list with the older release
  manifest. That combination never shipped on RubyGems.
- `OpenASN.update!` checks the recipe file against its SHA-256 in the release
  manifest. A missing checksum, mismatched body or missing source list
  leaves the previous or bundled recipes in place. The verified network
  files can still be updated independently.
- A matching ETag or build ID could prevent repair of damaged or missing
  downloads indefinitely, especially on pinned releases. Updates now verify
  the installed canonical files before reusing them. A missing or damaged
  recipe file can be retried on its own even after an HTTP 304.
- `OpenASN.data_stale_on_disk?` checks the downloaded dataset first. A newer
  bundled seed no longer masks old installed data after a gem upgrade.

### Added

- `bundle exec rake conformance` checks a release and the matching
  `spotchecks.yml` offline, including client-only rows with fixture overlays.
  See the README for the two required paths.
- `rake seed:verify` validates the bundled file set, checksums, sizes, build
  times and record counts offline. Gem builds run it automatically.
  `rake seed:refresh` validates the complete download before installing it
  and rejects older builds unless `OPENASN_SEED_ALLOW_OLDER=1` is set.

- One warning per process when the dataset in use is the bundled seed and it
  is more than 7 days old (`Dataset::STALE_AFTER`). That state means no
  update has run in `data_dir`, so lookups answer from data as old as the gem
  release. README "Keeping the data fresh" explains how to call `OpenASN.update!` at boot and
  daily. Logged on the load path only, never per lookup.
- `OpenASN.explain(ip)` -> `OpenASN::Explanation`: the same `Result` as
  `lookup`, plus the matched base range (with its CIDR cover), every
  canonical and Tier B overlay covering the IP, the build that answered
  (build id, data and pipeline commits, RouteViews RIB slot from
  `manifest.json`), and per rule in `sources` where its evidence lives.
  Off the hot path; `lookup`, `Result` and `Result#to_h` are unchanged.
- `Explanation#overlay_sources`, also the last key of `Explanation#to_h`:
  for each canonical overlay in `overlays` (`:vpn`, `:dc`), the `:upstream`
  evidence from the answering build's `manifest.json`, including when
  another rule decided. `overlays` and `evidence` keep their shape.
- `Snapshot#provenance`, `BaseLayer#find_range`, `OverlayLayer#range_at`
  (readers used by `explain`).
- `:upstream` entries of `OpenASN.explain`, in `evidence` and in
  `overlay_sources`, carry `checked_at` and `cache_status` between
  `fetched_at` and `note` when the answering build's `manifest.json` records
  them: the build's last successful upstream check of the source, and
  whether the build downloaded it, revalidated it, fell back to a cached
  copy after a failed request, ran offline, read it locally or has no
  record. `Snapshot#provenance` sources carry the same two keys. A manifest
  without them explains byte for byte as before. A status outside the six
  known values and a timestamp that is not a real UTC time in the form
  `2026-12-12T15:44:35Z` are left out, and the per-file `inputs` list is
  never copied. `fetched_at` and Tier B entries are unchanged. README
  "Reading dates" explains each value.

No verdict, precedence, `to_h` key or config change.

### Changed

- `Result#inspect` (and its alias `to_s`) now shows `flag_names=[…]` next to
  `sources=[…]` when the ASN carries any flag, so a console session puts the
  two Symbol lists side by side. Neither is part of the stability contract;
  log `to_h`.

### Documentation

- **`flags` vs `flag_names`.** `flags` is the raw Integer bitfield; `sources`,
  `flag_names` and `context_flags` are Arrays of Symbols. A consumer wrote
  `r.flags.map(&:to_s)` beside `r.sources.map(&:to_s)`, a `rescue` swallowed
  the `NoMethodError`, and 2,300 lookups silently logged as errors. The README
  API block, the field table and the `Result` reader comments now say so side
  by side, and a test pins both shapes, `to_h[:flag_names]` and `inspect`.
- **How strong is a `:hosting` verdict?** New README section ranking `sources`:
  range overlay (strongest), curated ASN list, and `[:asn_category]` alone
  (weakest). Category-only hosting misreads regional ISPs and research
  networks; measured in a Spanish production app on 2026-10-05: RedIRIS AS766,
  Olivenet AS201746, Free Technologies Excom AS34471, SAREnet AS3262. The
  ladder is unchanged (it is a cross-client contract, see the note above
  `Classifier`); the fix for a wrong category is a `corrections.yml` line in
  the data repo.
- **Automated fetches.** New README section: an e-mail confirmation link
  opened by Outlook Safe Links or Gmail's scanner is a correct `:hosting`
  verdict about the network that says nothing about the user. Classify by
  request context and never score an e-mailed-link hit.

## 0.4.0 source changes as of 2026-10-02

This version number is present in the repository. No 0.4.0 package was
published on that date. See the README for a tested source revision.

The client can now show when a hosting address matches a published crawler
range. It also checks the scheme at each HTTP redirect during updates.

### Upgrading

- Two new Tier B groups are **on by default**, so after upgrading the update
  job makes new outbound requests: `verified_crawlers` (16 small first-party
  lists from developers.google.com, openai.com, claude.com,
  search.developer.apple.com, index.commoncrawl.org, duckduckgo.com,
  www.perplexity.ai and mistral.ai) and `org_names` (ipverse's `as.csv`,
  ~6MB, weekly, from raw.githubusercontent.com). If your
  egress is allowlisted, either add those hosts or switch the groups off
  (`config.tier_b = config.tier_b.merge(verified_crawlers: false, org_names: false)`).
  Every failure keeps last-good data as before; nothing breaks if they are
  blocked.
- No config key was renamed or removed, `Result::VERDICTS` is unchanged, and
  `Result#to_h` only gained keys at the end.

### Added

- `org_names` Tier B feature (on by default, like the other light sources): executes the data repo's new
  `ipverse_org_names` recipe (`maps_to: "as_org"`, parser
  `ipverse_as_csv_names`). It fetches ipverse's `as.csv` and fills
  `Result#as_org` only where the canonical CC0 `openasn-orgs.bin` has no
  name. Name tables are stored as `overlays/<id>-names.bin` in the OORG v1
  layout and reported in `dataset_info[:tier_b_status]` with a `names`
  count. The `min_records` breakage floor keeps stale data on a suspiciously
  small parse.

- **Verified crawler / fetcher attribution.** A `fetch-manifest.json` source
  may declare an optional `role`, and `Result` gains `#crawler` (the operator
  id, e.g. `"googlebot"`, `"chatgpt-user"`), `#crawler_role`,
  `#verified_crawler?` and `#verified_fetcher?`, plus a matching context flag.
  The verdict is untouched — a crawler egress genuinely IS a datacenter, and
  `Result::VERDICTS` remains closed and append-only. What was missing was
  attribution, so allowing Googlebot while throttling anonymous cloud traffic
  is now a one-line policy decision.

  `verified_crawler` and `verified_fetcher` are deliberately separate.
  ChatGPT-User, Perplexity-User and Google's user-triggered fetchers run
  because a PERSON asked for the page and is waiting, and they do not follow
  all robots.txt directives. Reporting them as well-behaved automation would
  invite apps to throttle a human — the exact false positive this library
  exists to avoid.

  Attribution is read from a separate role index, NOT from the verdict
  ladder, and that is load-bearing: measured 2026-09-05, 27 of 28 Bingbot
  prefixes and 100% of OpenAI's crawler prefixes sit inside Microsoft's
  published Azure ranges, and 23 of 317 Googlebot prefixes sit inside GCP's
  cloud.json. If attribution came from the ladder, the cloud overlays would
  silently swallow the entire agent web.

- **23 verified crawler / fetcher sources**, on by default where the list is
  small, official and unambiguous (16 in `verified_crawlers`): Googlebot,
  Google special-case crawlers, Google user-triggered fetchers and
  Google-Agent, OpenAI GPTBot / ChatGPT-User / OAI-SearchBot / OAI-AdsBot,
  Anthropic's combined ClaudeBot feed, Applebot, Common Crawl CCBot,
  DuckDuckBot, PerplexityBot and Perplexity-User, and Mistral AI's
  MistralAI-Index (crawler) and MistralAI-User (fetcher). Opt-in
  `verified_crawlers_extra` (7) carries Bingbot, Google's coarse
  `goog.json`, shared App Engine egress, Amazon's three HTML-wrapped lists,
  and AhrefsBot.

- **Cloud/platform sources**: `github_meta` (2101 v4 + 648 v6 — GitHub
  Actions egress is the best available answer to "is this a CI runner?"),
  `atlassian`, `huawei_cloud_geofeed` (Huawei Cloud's RFC 8805 geofeed) and
  `fastly_ranges` in opt-in `clouds_extra`, and `zscaler_gov` in `zscaler`,
  plus new feature switches `clouds_extra`, `verified_crawlers` and
  `verified_crawlers_extra`. `fastly_ranges` maps to a new `cdn_edge`
  context flag, exactly like `cloudflare_ranges` — never a verdict, and
  deliberately not `hosting`.

- **Three documentation-as-data clouds** in opt-in `clouds_extra`:
  `scaleway_ranges` (11 v4 + 1 v6), `ibm_cloud_classic` (60 v4) and
  `ovh_web_hosting_clusters` (259 v4 + 66 v6). None of these three ever built
  an ip-ranges endpoint; the authoritative list is a docs page, and all three
  now serve that page as raw markdown from their own domain. The OVH recipe's
  prize is the 24 cluster NAT gateways: every PHP script on an OVH shared
  host egresses from one of them, so a request from `91.134.248.230` is
  server-side automation by construction.

  The IBM parser is the most defensive in the gem, and deliberately so: 509
  of the 759 CIDRs on that page are RFC1918 back-end space. Ingesting the
  document whole would label every home and office LAN on earth as IBM
  hosting. It reads three allowlisted sections and applies an RFC1918 guard
  on top, so a renamed heading degrades to "too few rows" (keep-stale)
  instead of to a catastrophe. The Red Hat and Windows sections are excluded
  because they list endpoints an IBM CUSTOMER must reach — Red Hat and
  Microsoft WSUS — which are not IBM address space.

- **SWG/SASE egress beyond Zscaler**, in a new opt-in `swg_egress` switch:
  `cisco_sse_geofeed` (86 v4 + 65 v6), `broadcom_cloud_swg` (232 v4 + 36 v6)
  and `cato_pop_ranges` (40 v4). One
  Cisco feed covers both Umbrella and Cisco Secure Access. `zscaler` keeps
  its own switch — config keys are append-only.

- **`cryptostorm_configs`** in opt-in `vpn_dns` (138 first-party hostnames,
  no new parser — `ovpn_zip_remote_hosts` reads it unchanged).

- **Parsers**: `crawler_ipranges_json` (Google's envelope, copied verbatim by
  Bing, OpenAI, Anthropic, Apple, Perplexity, DuckDuckGo and Common Crawl, so
  a new crawler feed is now a manifest-only change), `amazon_bot_html_json`,
  `github_meta_json`, `fastly_public_ip_list_json`,
  `atlassian_ipranges_json`, `json_string_array`,
  `scaleway_network_mdx`, `ibm_cloud_ip_ranges_markdown`,
  `ovh_web_hosting_cluster_md`, `cato_pop_html`, `ovpn_client_entry_json`,
  `broadcom_servicepoints_json`,
  and `geofeed_csv_no_widen` —
  RFC 8805 again, but refusing to WIDEN a row. Cisco publishes 142 single
  egress addresses with a bogus /32 mask; handing those to IPAddr silently
  claims 2^96 addresses from a pinhole, so a row whose address has bits set
  below its stated prefix length becomes a host route instead.

- Context flags are now derived from whichever `flag:*` overlays a snapshot
  holds rather than two hardcoded names, so a new flag source in
  fetch-manifest.json works on gems that predate it.

- A bundled-manifest consistency test class: the seed `fetch-manifest.json`
  and `TIER_B_SOURCE_MAP` are two halves of one contract, and nothing linked
  them before. A source could ship and never be fetched because no feature
  switch named its id — invisible at runtime, since the executor just skips.

- **A bogon filter on every Tier B overlay.** A Tier B source is a remote
  party this project does not control, and a mistake in one of their files
  becomes a verdict in ours. Live audit 2026-09-12: Vultr's RFC 8805 geofeed
  (`https://geofeed.constant.com/`, recipe `vultr`, in the default-ON
  `clouds` group) publishes `192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:2::/48`, `2001:10::/28`, `2001:db8::/32` and
  `2002::/16` as its own space. Every client with Tier B enabled was
  therefore reporting the RFC 5737 test networks, the RFC 3849 documentation
  prefix and **all of 6to4** as `hosting`/vultr — and a 6to4 address embeds a
  real end user's IPv4 address, so residential visitors were being called a
  datacenter. Twenty-one other sources were clean.

  `TierB#refresh_source` now clips every source's parsed ranges against the
  non-globally-reachable entries of the IANA IPv4/IPv6 Special-Purpose
  Address Registries (`TierB::BOGON_CIDRS`) before they reach the store.
  **Clip, not drop:** `192.0.0.0/22` keeps `192.0.1.0/24` and `192.0.3.0/24`.
  A source that is entirely special-purpose yields zero ranges and takes the
  existing keep-stale branch. Globally-reachable registry entries are
  deliberately kept (NAT64 `64:ff9b::/96`, AS112, AMT) — eating those would
  be the too-aggressive failure mode. Each clipped range is logged once at
  WARN with the source id, capped at `MAX_BOGON_WARNINGS` (20) plus a count
  of the rest. Tier A canonical data is untouched: this project builds it, it
  is not a third party's claim about itself. The Python client shipped the
  same filter and the same prefix table; they are a cross-language contract.

### Changed

- `openasn-orgs.bin` now carries only CC0-sourced names (data repo
  DECISIONS.md D-SRC-2). With `org_names` on (the default) the gem fills the
  rest from the locally fetched recipe; with it off, `as_org` is nil for most
  ASNs. The byte format is unchanged (OORG v1), and no
  code change is needed to read the new sidecar.
- `Result#to_h` gains `crawler`, `verified_crawler`, `crawler_role` and
  `verified_fetcher`, appended at the END (the to_h append-only contract).
- `slickvpn_locations` parser rewritten for SlickVPN's site redesign: server
  addresses now come from each card's `data-host` copy button.
- **The bundled data seed is refreshed to the 2026-10-02 build**
  (`build_id` `2026-10-02T19:53:21Z`; every 0.x release so far shipped the
  2026-07-04 build). This is what a fresh install answers from before its
  first update. It has a RouteViews-derived IP→ASN backbone (data repo
  DECISIONS.md D-SRC-2 (backbone): the sapics RIR-stats fill of unannounced
  space is gone), and its VPN ranges are limited to X4B's own first-party
  inputs (D-SRC-3: the Apple relay, Mullvad, PIA and Proton feeds X4B merges
  are stripped). Names are CC0-only (D-SRC-2 (org names)), but the seed
  ships no orgs file, so `as_org` stays nil until the first update. Seed
  records: 401,146 IPv4 + 94,409 IPv6 ranges (was 433,579 + 125,604), and
  `vpn_ipv4` 4,725.
- The seed now ships the release's `ATTRIBUTION.md`
  (`lib/openasn/data/seed/ATTRIBUTION.md`). The bundled bins are
  RouteViews-derived (CC BY 4.0) and include MIT-licensed inputs (X4BNet
  lists_vpn, brianhama bad-asn-list), and redistributing them in the gem
  carries their attribution with them. `rake seed:refresh` now also fetches
  that file and verifies every downloaded file's SHA-256 against the
  release's `manifest.json` before writing anything.
- The bundled seed `fetch-manifest.json` grows from 47 to 83 sources and is
  byte-identical to the data repo's `fetch-manifest.json` at release time.
  It includes the data repo's `ipverse_as_country` recipe, which this gem
  deliberately does not execute (it exposes no country); the consistency
  test records that exemption with its reason.
- `windscribe_servers` stays `enabled_default` (net unchanged from 0.3.1).
  It was briefly demoted on `main` on 2026-09-05 when every Windscribe path
  answered 403 with a Cloudflare challenge, and restored on 2026-09-12 when
  a plain identifying User-Agent got 200 and 395 v4 ranges from two
  independent checks.
- `ovpn_status_servers` (32 URLs, one per datacenter) is replaced by
  `ovpn_servers`, OVPN's client bootstrap API — the same 96 exact IPs and 34
  merged ranges in ONE request. A 32x reduction in traffic aimed at a
  provider's own infrastructure, for free.

### Removed

- `vpnsecure_locations` source (the parser stays registered for clients pinned
  to an older manifest). `/vpn-locations/` 404s and `/locations` is now
  marketing copy with zero server hostnames — the list is gone, not moved.

### Security

- **Redirects to non-http(s) schemes are refused (#3).** `OpenASN::HttpClient`
  now refuses to follow a redirect whose target is not `http`/`https`, at
  every hop, and refuses a non-http(s) or hostless URL from its caller, with
  an `OpenASN::UpdateError`.

  *Affected:* every release from 0.1.0 through 0.3.1. *Who can trigger it:*
  anyone who controls a response the gem follows — the operator of any Tier B
  source (third parties this gem does not control), anyone able to tamper with
  a plain-`http` source or a redirect hop, or the configured `release_url`
  host. *What they could do:* 0.3.1 and earlier only scheme-checked a
  `Location` by testing `start_with?("http")`, then handed whatever came back
  (`file:///etc/passwd`, `ftp://…`, `data:…`, `gopher://…`) to the next hop.
  The only thing that stopped that hop from becoming a local-file read or a
  request in another protocol was `Net::HTTP` itself rejecting non-HTTP URI
  objects — an implementation detail of the stdlib, not a guarantee of this
  gem. On current Ruby/net-http this ends in a bare
  `ArgumentError: not an HTTP URI` (reproduced on Ruby 3.4.2 against 0.3.1's
  client for `file:`, `ftp:`, `data:` and `gopher:` targets), which escaped
  the documented `UpdateError` contract; the updater and Tier B executor catch
  `StandardError`, so in practice the source was marked failed and kept its
  stale data. No local-file read was observed on any supported Ruby, so treat
  this as defence in depth, not a known exploit.

  *Not changed:* cross-host http(s) redirects are still followed (GitHub
  release downloads need them), including to private or link-local http(s)
  addresses; the gem does no destination filtering, so egress controls
  remain the right place to restrict where the update job may connect.

### Fixed

- Redirect `Location` resolution now always goes through `URI.join`, so a
  *relative* target that happens to start with `http` (e.g. `httpdocs/x.txt`)
  resolves against the request URL instead of being treated as absolute.
- An `https` → `http` redirect is still followed (some sources need it) but is
  now logged as a transport downgrade.

- Bundled `fetch-manifest.json` seed re-synced with the dataset's 2026-10-02 Tier B health check: `scaleway_ranges` now points at Scaleway's moved network-information page (`/docs/account/support/scaleway-network-information.md`; the old `/reference-content/` path 404s). The parser is unchanged, and the new page parses to the same 13 tokens (11 v4 + 1 v6). `torguard_openvpn_tcp`/`_udp` notes record that TorGuard now answers 403 with a Cloudflare managed challenge; the recipes stay opt-in and keep-stale, and nothing works around the challenge.

## [0.3.1] - 2026-07-07

### Fixed

- `rails generate openasn:install` now inserts `OpenASN::UpdateJob` under an
  existing `production:` entry in `config/recurring.yml` instead of appending
  a duplicate top-level key that can make YAML parsers drop existing jobs.
- README scheduling guidance now calls out that manual update jobs should run
  after the 03:17 UTC data build, using UTC to avoid daylight-saving drift.
- Removed the top-level `rexml/document` require from the WLVPN Tier B parser
  so production Ruby 3.4 bundles that exclude the `rexml` bundled gem can boot
  and precompile assets without adding app-side dependencies.

## [0.3.0] - 2026-07-07

Ergonomics release, driven by dogfooding the analytics/enrichment use case
(surfacing IP origin in admin panels) in a production Rails app.

### Added

- `Result#label` — the verdict as a short human-readable string
  ("Residential ISP", "Hosting / datacenter", "Privacy relay") for admin
  tables, tooltips, and log lines. One label per verdict, same append-only
  contract as the enum.
- `Result#flag_names` — the ASN-level flag bitfield decoded to symbols
  (`[:bad_asn, :vpn_provider]`), plus `Result#flag?(name)` and
  `Result#bad_asn?` sugar. No more bit arithmetic to answer "is this ASN in
  bad-asn-list?".
- `OpenASN.try_lookup(ip)` — nil-safe lookup: returns `nil` on nil/blank/
  unparseable input instead of raising. The right call site for views and
  analytics over historical data, where a garbage IP is data, not an
  exception.
- `Result#to_h` now includes `flag_names` (append-only key addition; the
  raw `flags` integer was useless in a log line).

### Changed

- README reframed analytics-first: enriching admin panels/audit trails is
  the primary documented use case; acting on the signal (step-up
  verification, rate limits) is the optional later step.

## [0.2.0] - 2026-07-06

### Added

- 34 new Tier B VPN provider sources (fetch-manifest entries + parsers),
  organized into config groups:
  - `vpn_providers` (enabled by default — provider-published exact-IP
    endpoints): Mullvad, IVPN, Private Internet Access, AirVPN, Windscribe,
    PrivadoVPN, RiseupVPN, WLVPN, WorldVPN, OVPN, and Anonine — joining
    ProtonVPN from 0.1.0.
  - `vpn_heavy` (opt-in): NordVPN (~35 MB API response; deliberate opt-in).
  - `vpn_dns` (opt-in — provider-published hostnames resolved via local DNS):
    Surfshark, IPVanish, PrivateVPN, PureVPN, TorGuard, FastestVPN, VPNSecure,
    TunnelBear, StrongVPN, VyprVPN, Giganews, SlickVPN, AzireVPN, VPN.ac, and
    Trust.Zone.
  - `public_relays` (opt-in — volunteer-run, high-churn): VPN Gate, VPNBook,
    and FreeVPN.us.
- New parser machinery, all stdlib and dependency-free: HTML table/status
  parsers, a bounded ZIP reader for `.ovpn` archive sources (64 MB inflate
  cap), threaded DNS hostname resolution with an injectable
  `Configuration.dns_resolver` hook, and `HttpClient#post_form` for provider
  endpoints that require form POSTs (redirects preserve method and headers).

### Changed

- Overlay lookups are served from a per-family index precomputed once per
  snapshot — measurably faster lookups with many overlays enabled (the old
  per-lookup scan was allocation-heavy past ~8 overlays).

### Fixed

- The default dataset URL is now the tag-addressed
  `releases/download/latest/…` form, which stays pinned to the rolling
  release no matter which release holds GitHub's "Latest" badge. The
  superficially equivalent `releases/latest/download/…` form resolves via the
  badge and briefly served a frozen weekly snapshot on 2026-07-05. Applied
  everywhere the URL appears (default config, install generator template,
  docs) and pinned by a regression test. See the data repo's DECISIONS.md
  D-REL-1.

## [0.1.0] - 2026-07-05

- Initial release: offline IP origin classification (verdict-first API),
  bundled data seed, nightly refresh from OpenASN releases, Tier B
  fetch-manifest executor (Apple Private Relay, Tor exits, cloud provider
  ranges, provider-attributed VPN overlays), Rack middleware, Rails install
  generator.

[Unreleased]: https://github.com/openasn/openasn-ruby/compare/v0.3.1...main
[0.3.1]: https://github.com/openasn/openasn-ruby/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/openasn/openasn-ruby/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/openasn/openasn-ruby/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/openasn/openasn-ruby/releases/tag/v0.1.0
