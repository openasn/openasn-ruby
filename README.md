# 🛰️ `openasn`: look up an IP's network and network type in Ruby

[![Gem Version](https://badge.fury.io/rb/openasn.svg)](https://badge.fury.io/rb/openasn) [![Build Status](https://github.com/openasn/openasn-ruby/workflows/Tests/badge.svg)](https://github.com/openasn/openasn-ruby/actions)

`openasn` tells you which network (ASN) announces an IP address and what kind of network it is: residential ISP, mobile carrier, hosting, VPN-listed, Tor exit, privacy relay, corporate gateway, business, education, government, carrier NAT, private or unknown. Lookups read local files and make no network request. The gem has no runtime dependencies and runs on Ruby 3.1 or later.

```ruby
result = OpenASN.lookup("8.8.8.8")   # in a Rails app: OpenASN.lookup(request.remote_ip)

result.verdict          # => :hosting
result.label            # => "Hosting / datacenter"
result.asn              # => 15169
result.as_org           # => "Google" (nil until the first data update)
result.sources          # => [:x4b_dc]   the rule that decided
result.infrastructure?  # => true        (:hosting, :vpn or :tor_exit)
result.likely_human?    # => false
```

The data comes from the open [OpenASN dataset](https://github.com/openasn/openasn). A snapshot ships inside the gem, and `OpenASN.update!` replaces it with the latest published build.

| I want to | Go to |
|---|---|
| Try a lookup in a browser first | [openasn.com](https://openasn.com/), for example [AS15169](https://openasn.com/as/15169) |
| Follow a short setup guide | [openasn.com/developers#ruby](https://openasn.com/developers#ruby) |
| Call a JSON API and install nothing | [openasn.com/developers](https://openasn.com/developers) |
| Check a list of up to 100 addresses | [Bulk IP lookup](https://openasn.com/bulk-ip-lookup) |
| Use Python or Node.js | The SQLite recipes for [Python](https://openasn.com/developers#python) and [Node.js](https://openasn.com/developers#javascript). There is no OpenASN package for either |
| Download the data files | [openasn.com/data](https://openasn.com/data) |
| Report a wrong result | [openasn.com/corrections/new](https://openasn.com/corrections/new) |

> [!IMPORTANT]
> **A verdict describes a network. It does not describe a person or a request.**
>
> - `:vpn` means the address sits in a range or network that a VPN list names. The match is often a whole network. It cannot prove that a VPN is in use, that the address is an exit, what a user intends or that a request is fraudulent.
> - `:hosting` means the address belongs to a network or range listed as hosting, cloud or data center space. A mail scanner, a crawler, a corporate proxy or a person on a VPN can all be behind it.
> - `:residential_isp` is absence of evidence. Residential proxies send traffic through real home connections and OpenASN does not detect them.
> - `:relay`, `:cgnat` and `:mobile` addresses are shared by many people. Never hard-block them.
>
> OpenASN is not a fraud engine. Treat a verdict as one input to a policy your application owns.

## Which version has what

As of December 26, 2026, the latest [RubyGems release](https://rubygems.org/gems/openasn) is **0.3.1**. The repository already reports `0.4.0`, which has not been published to RubyGems. The examples below use [the tested source revision](https://github.com/openasn/openasn-ruby/commit/a4242ccbedf2446a38e3a789e819489bb0ef5eb6). See [the website’s installation guide](https://openasn.com/developers#ruby) for the revision deployed there.

| | RubyGems 0.3.1 | Source revision `a4242cc` |
|---|---|---|
| `lookup`, `try_lookup`, `label`, `flag_names`, `to_h`, `update!`, `dataset_info`, the Rack middleware, the install generator, `UpdateJob` | Yes | Yes |
| `OpenASN.explain` | No | Yes |
| `crawler`, `crawler_role`, `verified_crawler?`, `verified_fetcher?` | No | Yes |
| List groups `verified_crawlers`, `verified_crawlers_extra`, `clouds_extra`, `swg_egress`, `org_names` | No | Yes |
| `as_org` | Only the CC0 names in `openasn-orgs.bin` (about 3,200 ASNs) | Those, plus registry names your server fetches (`org_names`) |
| Bundled snapshot | Build of 2026-07-04 | Build of 2026-12-26 |
| Default data directory outside Rails | `Dir.tmpdir/openasn`, a shared folder. Set `config.data_dir` to a private one | A per-user cache directory |
| Input with a mask, such as `"8.8.8.8/8"` | Accepted, and the masked address is classified | Raises `OpenASN::InvalidIPError` |
| Redirect to a non-http(s) URL during an update | Not checked by the gem itself | Refused |
| Special-purpose ranges inside a fetched list | Kept | Clipped out before use |
| Checksum of the downloaded recipe file | Not verified | Verified against the release manifest |
| Warning when the bundled snapshot is over 7 days old | No | Yes, once per process |

Both can download current data: 0.3.1 fetched and loaded the release files of the 2026-12-26 build in a test on that day. The [CHANGELOG](CHANGELOG.md) has the full list, including the HTTP redirect hardening that 0.3.1 lacks.

## Installation

For the released version, add the gem to your Gemfile.

```ruby
# Gemfile
gem "openasn"
```

To use the explanation API, the shared-worker refresh fix and the current generator, pin this revision in your Gemfile.

```ruby
# Gemfile
gem "openasn", github: "openasn/openasn-ruby",
               ref: "a4242ccbedf2446a38e3a789e819489bb0ef5eb6"
```

Install the bundle and initialize a Rails app.

```bash
bundle install
bin/rails generate openasn:install
bin/rails runner 'OpenASN.update!(force: true)'
```

The generator creates `config/initializers/openasn.rb` with the defaults written out. In the source revision, it adds a daily production job to a standard Solid Queue `config/recurring.yml` and leaves other environments intact. If that file uses ERB or the generator can’t safely insert a job, it prints a reminder to schedule `OpenASN::UpdateJob` yourself. Lookups use local files in `storage/openasn/`. They require no database migrations.

The generator schedules updates at 04:12 UTC. The data build is scheduled for 03:17 UTC but can start late or skip publication. Check the build time after an update.

**Using OpenASN outside Rails**

In a Ruby 4 Bundler app using OpenASN 0.3.1, add `gem "logger"` to your Gemfile before `require "openasn"`. The source revision includes a fallback logger. Run `OpenASN.update!` daily from cron or your scheduler.

**Where the data lives outside Rails.** In the source revision the default is a per-user `openasn/ruby` directory under an absolute `$XDG_CACHE_HOME`, Windows `%LOCALAPPDATA%` or `~/.cache`. Set `OPENASN_DATA_DIR` to choose another location. A configured `data_dir` always wins, and Rails keeps its `storage/openasn` default. On 0.3.1 the default is the shared temporary folder, so set `config.data_dir` yourself. If you used that shared folder before, run one fresh update, because no files are imported from it. In a container, use a private persistent volume. If several language clients share one directory, let a single process update it, because their locking methods differ.

### Keeping the data fresh

**Until an update succeeds, the gem answers from its bundled snapshot, which is as old as the gem release.** On 0.3.1 that is the build of 2026-07-04. Lookups keep working and nothing raises, so a missing update is easy to overlook. Check with `OpenASN.dataset_info[:origin]`: `:seed` means there was no usable local release at load time. Check the storage path and logs if an update already ran. `OpenASN.dataset_info[:built_at]` shows how old the data is.

Do both of these:

1. **Call `OpenASN.update!` once at boot**, or enqueue `OpenASN::UpdateJob`, so a fresh deploy does not serve the snapshot for a day.
2. **Refresh daily** with the Solid Queue entry or your own scheduler. Use `OpenASN.dataset_info[:built_at]` to monitor the age of the release.

On Rails with `auto_update` on, the Railtie enqueues a refresh at boot when the data on disk is more than 7 days old. That only helps if an ActiveJob backend runs the job. In the source revision the gem also logs one warning per process when the snapshot in use is more than 7 days old (`openasn: serving the bundled seed …`).

A daily update does not guarantee daily data. The data build publishes nothing on a night when a quality gate fails, and the published `latest` release has been weeks old before. `built_at` is the date to trust.

## The API

### Lookup

For the same input across Ruby, Python and JavaScript, pass a bare IPv4 or IPv6 address such as `8.8.8.8` or `2001:4860:4860::8888`. Leave out brackets, zone IDs, ports and prefix lengths. The clients differ in which extra forms they accept.

```ruby
r = OpenASN.lookup("146.70.107.100")   # aliases: OpenASN.check, OpenASN.[]
# Never nil. Raises OpenASN::InvalidIPError (an ArgumentError) on input that is not one IP address.

OpenASN.try_lookup("invalid") # => nil. Use this method for optional or untrusted input.

r.verdict         # one of: :residential_isp :mobile :business :hosting :vpn
                  #         :tor_exit :relay :enterprise_gateway :education
                  #         :government :cgnat :private :unknown
r.label           # "VPN", the verdict as a short readable string
r.infrastructure? # true for :hosting, :vpn and :tor_exit
r.likely_human?   # true for :residential_isp, :mobile, :relay, :cgnat and :enterprise_gateway
[r.vpn?, r.hosting?, r.tor?, r.relay?, r.mobile?, r.private?, r.cgnat?]

r.asn             # 9009
r.as_org          # "M247 Global" (nil before the first update and for ASNs without a name)
r.category        # "hosting"          (raw upstream category)
r.network_role    # "major_transit"    (raw upstream routing role)
r.provider        # nil here. Set by a list hit: "aws", "ProtonVPN", "iCloud Private Relay", "Tor"
r.sources         # [:x4b_vpn]  Array of Symbols: the rule that decided
r.flag_names      # [:bad_asn, :vpn_provider]  Array of Symbols: ASN-level signals, decoded
r.bad_asn?        # true: the ASN is on brianhama/bad-asn-list, a hosting list and not an accusation
r.flag?(:cdn)     # named check for any flag in the flag_names vocabulary
r.context_flags   # [] here. [:cloudflare_range] for 104.16.0.1. Context never decides a verdict
r.unrouted?       # true when no ASN announces this IP
r.flags           # 802, an INTEGER (raw u16 bitfield, FORMAT.md), not a list. Use flag_names
r.to_h            # Includes the IP. Choose fields deliberately before logging.
```

Those values are a real lookup against the build of 2026-12-26. Note what the `:vpn` verdict rests on: `sources` is `[:x4b_vpn]`, a range that covers 39,680 addresses of one hosting provider. See [How far a `:vpn` verdict reaches](#how-far-a-vpn-verdict-reaches).

> **`flags` vs `flag_names`.** `sources`, `flag_names` and `context_flags` are Arrays of Symbols. `flags` is the one Integer. `r.flags.map(&:to_s)` raises `NoMethodError`, and if a `rescue` swallows it, every lookup is logged as an error. Write `r.flag_names.map(&:to_s)`, or `r.flag?(:bad_asn)` for a single check. `to_h` always carries `flag_names`.

Note the deliberate asymmetry: `:business`, `:education`, `:government` and `:unknown` are **neither** `infrastructure?` **nor** `likely_human?`. That decision is yours. There is no `suspicious?` method, because that is a policy word and your application owns policy.

### The mental model: verdict, category, flags, sources

OpenASN returns one object, but its fields answer different questions:

| Field | What it answers | How to use it |
|---|---|---|
| `verdict` | "What kind of network is this address on?" | Primary policy input. Switch on this. |
| `infrastructure?` | "Is the verdict `:hosting`, `:vpn` or `:tor_exit`?" | A shorthand. Read `sources` before acting on it. |
| `likely_human?` | "Is blocking this address likely to hit ordinary users?" | True for residential, mobile, relay, CGNAT and enterprise gateways. |
| `category` | Raw ASN category from upstream data (`"isp"`, `"hosting"`, `"business"`, ...) | Context for logs and analyst screens. Not the verdict. |
| `network_role` | Raw routing role (`"access_provider"`, `"midsize_transit"`, `"tier1_transit"`, ...) | Explains why some ISP ASNs are labelled residential while pure backbones stay unknown. |
| `sources` | Which rule or list decided the verdict | The best debugging field. Log it. |
| `provider` | The name attached to a matching list (`"aws"`, `"azure"`, `"ProtonVPN"`, ...) | Display or log it when present. nil is normal. |
| `context_flags` | Extra context that never decides the verdict | Useful for policy experiments. Do not block on it alone. |
| `flag_names` | ASN-level signals, decoded: an Array of Symbols like `sources` (`:bad_asn`, `:vpn_provider`, `:mobile_carrier`, `:enterprise_gw`, `:cdn`, `:hosting_extra`) | Display, log or iterate them. `bad_asn?` and `flag?(:name)` are shortcuts. |
| `flags` | Packed artifact bits: an **Integer**, not an Array | Wire detail. `flags.map` raises. Use `flag_names` in application code. |

Common examples:

- A DIGI Spain home IP is usually `category: "isp"` and `verdict: :residential_isp`. `category` describes the ASN, and `verdict` is the application-level label.
- An Amazon IP may be `category: "hosting"` with `sources: [:x4b_dc]`. Once the cloud lists are fetched, the same address reports `sources: [:aws]` and `provider: "aws"`. The verdict stays `:hosting`.
- `bad_asn?` is not an accusation and not a verdict. It means the ASN appears in `brianhama/bad-asn-list`, a curated MIT-licensed list of hosting, cloud and colocation ASNs. When that signal decides the classification, `sources` includes `:asn_bad_asn`.
- `:residential_isp` means "an ISP network, and no infrastructure signal found". It does **not** mean "safe user".

### Explaining a verdict: `OpenASN.explain`

> Not in RubyGems 0.3.1. Needs the source revision.

`OpenASN.explain(ip)` returns the same `Result` plus the evidence behind it, for pages and APIs that show their work. The JSON API at [openasn.com/developers](https://openasn.com/developers) returns this structure.

```ruby
e = OpenASN.explain("146.70.107.100")
e.result.verdict     # => :vpn (always identical to OpenASN.lookup)
e.network            # => { first: "146.70.61.0", last: "146.70.215.255", cidrs: ["146.70.61.0/24", ...], asn: 9009 }
e.overlays           # => { vpn: { first: "146.70.61.0", last: "146.70.215.255" }, dc: { ... } }
e.overlay_sources    # same keys as e.overlays: each overlay's upstream source, licence and fetch time
e.tier_b             # every fetched list covering the IP: id, maps_to, provider, role, url, fetched_at, first, last
e.dataset            # build_id, built_at, origin, data_repo_commit, pipeline_repo_commit, routeviews_rib_slot_utc
e.evidence           # one entry per rule in result.sources:
# => [{ rule: :x4b_vpn, kind: :upstream, source: "x4bnet-lists_vpn",
#       url: "https://github.com/X4BNet/lists_vpn", license: "MIT",
#       fetched_at: "2026-10-02T19:53:10Z",
#       note: "inside the VPN range overlay built from X4BNet's hand-curated lists" }]
e.to_h
e.to_json
```

Evidence kinds:

- `:special_range`: IANA special-purpose space. Keys `rule`, `kind`, `url`, `note`.
- `:tier_b`: a list this server fetched. Keys `rule`, `kind`, `provider`, `url`, `fetched_at`, `note`.
- `:override`: a sourced line in an OpenASN override file. Keys `rule`, `kind`, `asn`, `file`, `file_url`, `note`. `file_url` is pinned to the data commit the build was made from. Search the file for the ASN.
- `:upstream`: a source named in the build's `manifest.json`. Keys `rule`, `kind`, `source`, `url`, `license`, `fetched_at`, `note`, and `checked_at` and `cache_status` when the build recorded its upstream checks. For category rules there is also `overrides`, with links to `corrections.yml` and `eyeball_confirm.txt`, which override upstream when they list the ASN.

`network` is the artifact's base record covering the IP, so adjacent announcements with the same ASN and flags appear merged. It is nil for special ranges.

**Reading dates.** In release evidence, `fetched_at` is the last full download of the source file. A successful check that found no changes keeps the old download date. A build may also reuse its previous file if an upstream request failed. For a group of files, the date is the oldest download in that group. OpenASN calculates the VPN and data center ranges from routing data and X4BNet’s hand-curated network numbers and addresses. The date alone cannot tell you when an individual range changed.

A build with [source checks](https://github.com/openasn/openasn/blob/main/FORMAT.md#source-checks) can add two fields. This example shows an unchanged input.

```ruby
{ rule: :asn_category, kind: :upstream, source: "ipverse-as-metadata", # ...
  fetched_at: "2026-11-28T02:56:08Z",  # the file was last downloaded in November
  checked_at: "2026-12-12T15:44:35Z",  # upstream confirmed it unchanged in December
  cache_status: "revalidated" }        # and that check was made by the build that answered
```

`checked_at` is the earliest of the files’ most recent successful checks. A check is a full download or an answer that the file had not changed, so every file of the source was confirmed with upstream at or after that time. The key is absent unless every file has a check on record. `cache_status` tells you how this build obtained the data.

| `cache_status` | The build |
|---|---|
| `downloaded` | downloaded every file in full |
| `revalidated` | confirmed every file with upstream, and at least one had not changed |
| `fallback` | used a cached copy of at least one file after its request for that file failed |
| `offline` | ran offline and requested nothing |
| `local` | read the source from the data repository checkout |
| `unknown` | has no record of how it obtained at least one file, or read no files for the source |

Only `downloaded` and `revalidated` mean the build reached upstream for every file. With `fallback` or `offline`, a `checked_at` comes from an earlier build. A build from before these fields existed states neither key, and its explanations are unchanged. The client leaves out a `cache_status` that is not one of the six values and a `checked_at` that is not a real UTC time written like the one above. It never copies the per-file `inputs` list a manifest may carry.

For a list fetched directly by the Ruby client, `fetched_at` is the last successful refresh, including a check that found no changes. Those entries have no `checked_at` or `cache_status`. Inspect `OpenASN.dataset_info[:tier_b_status]` for errors.

`evidence` covers only the rules that decided. `overlay_sources` holds the same `:upstream` entry for every range in `overlays`, so an overlay that lost to another rule still names its source. `url`, `license`, `fetched_at`, `checked_at` and `cache_status` come from the answering build's `manifest.json` and are absent when it does not state them. Read `fetched_at` closely: a source can be older than the build, as in the example above.

`explain` is for a result page, not a request hot path. It allocates far more than `lookup`, and `lookup` is unchanged. It cannot name the exact line of an override file, because the artifact carries the bits a line produces, not the line.

### How far a `:vpn` verdict reaches

A `:vpn` verdict comes from one of three places, and `sources` tells you which:

| `sources` | What matched | How far it reaches |
|---|---|---|
| a provider list such as `[:protonvpn]` or `[:mullvad_relays]` | the address matches a provider-specific list your server fetched. See the recipe for its publisher | one address or a small range. Several lists hold the server addresses that clients connect to, and the fields they read do not say whether traffic leaves from the same address |
| `[:x4b_vpn]` | the address is inside the VPN range overlay built from X4BNet's hand-curated lists | usually a whole network. In the build of 2026-12-26 the overlay spans 22 networks, and two general hosting providers (AS9009 M247 and AS212238 DataCamp) hold about 85% of its addresses |
| `[:asn_vpn_provider]` | the ASN is on OpenASN's curated list of VPN infrastructure networks | every address the ASN announces |

So a `:vpn` verdict says "this address is on a network or list associated with VPN services". It does not say that a VPN is in use, that the address is an exit, or anything about the person. A missing verdict is not evidence of "no VPN" either: a VPN can run on a home connection or on a server outside every list. `public_relays` (off by default) can also label home connections as `:vpn` while volunteers advertise them as relays.

### How strong is this `:hosting`? Read `sources`

Every `:hosting` verdict is `infrastructure?`, but the evidence behind it differs, and `sources` tells you which kind you got:

| `sources` | Evidence | Reach |
|---|---|---|
| a range list: `[:x4b_dc]`, `[:aws]`, `[:gcp]`, `[:azure]`, … | the address falls inside a data center range OpenASN computed or a cloud range a provider published | the most specific |
| contains `:asn_bad_asn`, `:asn_hosting_extra` or `:asn_cdn` | the ASN is on a curated hosting or CDN list | the whole ASN |
| exactly `[:asn_category]` | only the upstream ASN category ([ipverse/as-metadata](https://github.com/ipverse/as-metadata)) says `hosting`, and no list or range corroborates it | **the weakest** |

The category-only row is where false positives concentrate. A regional ISP or a national research network that also sells hosting or transit gets the `hosting` category for its whole ASN, home and campus users included. In the build of 2026-12-26 it accounts for 55% of the IPv4 hosting ranges and 26% of the hosting addresses. Measured in a Spanish production app (2026-10-05, on the 2026-10-02 build), residential, business and university users arrived from Olivenet AS201746, Free Technologies Excom AS34471, SAREnet AS3262 and RedIRIS AS766 (Spain's academic network), all `:hosting` with `sources == [:asn_category]` at the time. Three of the four have since been corrected in the data: in the 2026-12-26 build RedIRIS is `:education`, and Olivenet and Free Technologies Excom are `:residential_isp`. SAREnet still classifies `:hosting` by category alone.

The verdict ladder is shared by every OpenASN client, so the gem does not quietly downgrade these. If your policy *acts* on `:hosting`, treat `r.hosting? && r.sources == [:asn_category]` as the weak case: show it, and do not score it alone. Wrong categories are fixed in the data. Report one at [openasn.com/corrections/new](https://openasn.com/corrections/new), or send one evidenced line to the data repository's [`data/overrides/corrections.yml`](https://github.com/openasn/openasn/blob/main/data/overrides/corrections.yml). The next published build carries the fix.

### A hosting IP is not always the user: automated fetches

A request can come from a data center even though a person is behind the account: something fetched a URL *on their behalf*. The classic case is an e-mail confirmation link. Outlook Safe Links, Gmail and other mail-security scanners open links before the recipient does, or in their place, from Microsoft (AS8075) or Google (AS15169) addresses that correctly classify `:hosting`. In the same production app, 48 of 1,232 accounts had their confirmation link opened from a hosting IP, and for 12 of them that hit was the only infrastructure observation they had.

That verdict is accurate about the *network* and says nothing about the *user*. Classify requests by context: never score a hit on a confirmation, unsubscribe, password-reset or other e-mailed link, and do not let such a GET sign anyone in or stand in for their login IP. Mail scanners mostly publish no address list, so OpenASN cannot recognise them. Your request context can.

### Crawlers and user-triggered fetchers

> Not in RubyGems 0.3.1. Needs the source revision.

Some operators publish the address ranges of their crawlers and fetchers. With `verified_crawlers` on (the default) the gem fetches 16 such lists and reports a match next to the verdict. The verdict itself does not change.

```ruby
r = OpenASN.lookup("66.249.66.1")   # after OpenASN.update!
r.verdict            # => :hosting
r.crawler            # => "googlebot"
r.crawler_role       # => :verified_crawler
r.verified_crawler?  # => true
r.verified_fetcher?  # => false
r.context_flags      # => [:verified_crawler]
```

- `verified_crawler?` is true for software that crawls on its own schedule. Ids in the default lists: `googlebot`, `google-special`, `gptbot`, `oai-searchbot`, `oai-adsbot`, `claudebot`, `applebot`, `ccbot`, `duckduckbot`, `perplexitybot`, `mistralai-index`.
- `verified_fetcher?` is true for fetches a person triggered and is waiting for: `chatgpt-user`, `perplexity-user`, `mistralai-user`, `google-user-triggered`, `google-agent`. Throttling these throttles a person, which is why the two roles are separate.
- `crawler` is nil when no list matches. `provider` can name a cloud instead (`"azure"` for an OpenAI crawler address inside Azure's published ranges) while `crawler` still says `"gptbot"`.

"Verified" means the address is on the operator's own published list as your server last fetched it. It is an allowlist signal and not proof of identity for a request.

### Verdict cheat sheet

| Verdict | What matched | Reach and limits | Suggested handling |
|---|---|---|---|
| `:hosting` | a data center or cloud range, a hosting list, or the upstream category | Depends on `sources`. Weakest when `sources == [:asn_category]` | A challenge on sensitive flows at most. Never on an e-mailed link hit |
| `:vpn` | a VPN list: a provider's published addresses, the VPN range overlay or a curated VPN network | Often a whole hosting network. Does not prove VPN use, exit, intent or fraud | Prefer a challenge to a block. People on VPNs are customers too |
| `:tor_exit` | the Tor Project's exit list, when the `tor` group has been fetched | As fresh as your last successful fetch. Exits change within hours | Your policy |
| `:relay` | Apple's published iCloud Private Relay egress ranges, when fetched | Many subscribers share each address | Treat like carrier NAT. Do not block |
| `:enterprise_gateway` | a secure web gateway vendor's network or ranges (Zscaler and similar) | Whole offices and schools behind each address | People at work. Do not block |
| `:residential_isp` | an ISP network with no infrastructure signal | Absence of evidence. Residential proxies are not detected | Do not treat as proof of a home user |
| `:mobile` | a dedicated mobile carrier network | Carriers put many people behind one address | No per-IP rate limits |
| `:cgnat` / `:private` | RFC 6598 shared space or other special-purpose space | Exact, by definition | If you see these on public traffic, check your proxy configuration |
| `:business` / `:education` / `:government` | the ASN category | Describes the operator, not the user | Your policy |
| `:unknown` | tier-1 backbone space, an ASN with no category, or unannounced space | A deliberate answer when evidence falls short | Design for it |

### API stability contract

Your `case result.verdict` statements and log parsers are API surface. The rules, from 0.1.0 onward:

- **The verdict enum is append-only.** Existing verdicts are never removed, renamed or silently redefined (a meaning change would be a major version). New verdicts may be *added* in a minor version and announced in the CHANGELOG, so give exhaustive `case` statements an `else` branch and treat a verdict you do not know as you treat `:unknown`.
- **Verdicts are code, not data: a data refresh can never emit a verdict your gem version does not know.** The published artifacts carry ranges and flag bits, and the mapping to verdicts is compiled into the client.
- **`Result#to_h` keys are append-only.** Logs you write today stay parseable.
- **`sources` and `context_flags` symbols are informational.** New ones appear as data sources change. Log them and display them, and never match on them exhaustively.
- **Config keys are additive.** Artifact bytes are governed by the data project's [FORMAT.md](https://github.com/openasn/openasn/blob/main/FORMAT.md): any layout change bumps `format_version`, and readers reject unknown versions instead of guessing.

A data refresh can still change *which* verdict an address gets, because networks and lists change. The contract covers the vocabulary and the shapes, not the answer for a given IP.

### Configuration (all optional)

```ruby
OpenASN.configure do |config|
  config.data_dir     = Rails.root.join("storage", "openasn") # Rails default. Use a persistent volume in containers
  config.memory_mode  = :packed   # default. :arrays is faster and uses several times the memory
  config.auto_update  = true
  # An explicit release_url overrides pin_version. To use your own mirror:
  # config.release_url = "https://mirror.example.org/openasn/"
  config.pin_version  = nil       # e.g. "v2026.12.20" to pin a dated data release
  config.tier_b       = { apple_relay: true, tor: true, clouds: true,
                          clouds_extra: false, verified_crawlers: true,
                          verified_crawlers_extra: false, zscaler: false,
                          swg_egress: false, vpn_providers: true, vpn_heavy: false,
                          vpn_dns: false, public_relays: false,
                          nazgul_mixed: false, org_names: true }
  config.logger       = Rails.logger
end
```

Those are the defaults of the source revision. RubyGems 0.3.1 has no `clouds_extra`, `verified_crawlers`, `verified_crawlers_extra`, `swg_egress` or `org_names` group, and ignores those keys.

**What the defaults fetch.** With the source defaults, one `OpenASN.update!` downloads the OpenASN release files from GitHub and 39 lists from their publishers: Apple, the Tor Project, seven cloud providers, Cloudflare, 16 crawler and fetcher lists, 12 VPN providers and ipverse's `as.csv` (about 6 MB, weekly). If your outbound traffic is allowlisted, add those hosts or switch groups off. A failed list keeps its last good copy.

**The groups:**

- `apple_relay`, `tor`, `clouds`: Apple's Private Relay egress ranges (`:relay`), Tor Project exits (`:tor_exit`), and AWS, GCP, Azure, Oracle, DigitalOcean, Linode and Vultr ranges (`:hosting` with `provider`). `clouds` also loads Cloudflare's ranges as a context flag that never changes a verdict.
- `vpn_providers` includes lists for Proton VPN, Mullvad, IVPN, Private Internet Access, AirVPN, Windscribe, PrivadoVPN, RiseupVPN, WLVPN, WorldVPN, OVPN and Anonine. WLVPN is white-label infrastructure used by resellers, and OpenASN labels the source as `provider: "WLVPN"` without guessing the reseller. A hit means the address is on that provider's published list. It does not mean the address is where that provider's traffic exits.
- `vpn_heavy`: large or fragile provider APIs such as NordVPN. Off by default.
- `vpn_dns`: provider-published hostnames that your server resolves at update time, covering Surfshark, IPVanish, PrivateVPN, PureVPN, TorGuard, FastestVPN, TunnelBear, StrongVPN, VyprVPN, Giganews VyprVPN, SlickVPN, AzireVPN, VPN.AC, Trust.Zone and Cryptostorm. Off by default because DNS answers vary by resolver and location.
- `public_relays`: volunteer and free relay networks such as VPN Gate, VPNBook and FreeVPN.us. Off by default. These can label home connections as `:vpn` while they are advertised as relays.
- `verified_crawlers`, `verified_crawlers_extra`: see [Crawlers and user-triggered fetchers](#crawlers-and-user-triggered-fetchers). The extra group holds coarser or shared lists (Bingbot, broad Google infrastructure, App Engine egress, Amazon's lists, AhrefsBot).
- `clouds_extra`: GitHub, Atlassian, Fastly (context flag only), Huawei Cloud, Scaleway, IBM Cloud classic and OVH web hosting clusters. Off by default.
- `zscaler`, `swg_egress`: published egress ranges of secure web gateway vendors (Zscaler, and Cisco, Cato and Broadcom) as `:enterprise_gateway`. Off by default. ASN-level entries in the core data already cover Zscaler's own networks.
- `nazgul_mixed`: a broad list used as a context flag only, never `:vpn`. Off by default.
- `org_names`: see the next section.

### Organization names (`as_org`)

`as_org` comes from `openasn-orgs.bin`, the data project's CC0 name sidecar. It holds only names with a clean source: OpenASN's own curated, sourced names plus Wikidata (CC0). In the build of 2026-12-26 that is 3,232 ASNs. Every other ASN has no canonical name. The data project stopped publishing the registry (RIR WHOIS) names it used to ship, because the registries do not allow bulk republication (data repo [DECISIONS.md](https://github.com/openasn/openasn/blob/main/DECISIONS.md) D-SRC-2). The bundled snapshot carries no name file, so `as_org` is nil for every ASN until the first update.

In the source revision the `org_names` list group (on by default) fills the rest on your own server. The gem downloads ipverse's `as.csv` (about 6 MB, weekly, from ipverse's repository and never through OpenASN) and uses it only where the CC0 sidecar has no name. Those names are RIR WHOIS records. Your server fetches them for its own use, and you are responsible for that use under the registries' terms. Do not republish the table. Classification never depends on names. To keep only the CC0 names, turn it off:

```ruby
config.tier_b = config.tier_b.merge(org_names: false)
```

With it off, and on RubyGems 0.3.1, `as_org` is nil for every ASN the CC0 sidecar does not name.

### Updates

```ruby
OpenASN.update!        # refresh now. Returns :updated, :tier_b_only, :unchanged or :locked
OpenASN.dataset_info   # build_id, built_at, origin (:seed or :data_dir), record counts, per-list status
OpenASN.eager_load!    # load at boot. Otherwise the first lookup in each process loads the data
```

In a test with the default settings on a Linux server on December 26, 2026, `update!` returned `:updated` after 28 seconds and left 14 MB in `data_dir`. A second call returned `:unchanged`.

### What changes in a running process

- Each release file is checked against the SHA-256 in the release manifest, written to a temporary file and renamed into place. The in-memory snapshot is then swapped in a single assignment, so lookups in that process do not block and do not see partial state.
- Concurrent updaters (several Puma workers, for example) coordinate through a file lock. The loser returns `:locked`.
- In this source revision, each process checks the release manifest and the enabled list revisions on the first lookup after five minutes. Workers that share a directory can pick up a list-only update even if the core release has not changed. A reader arriving during a reload uses the previous complete snapshot. For this behavior, use the same revision in both the updater and the workers.
- When a refresh fails, the client keeps the last usable copy. For a loaded list, check `last_error` in `OpenASN.dataset_info[:tier_b_status]`. A worker can refresh the status of an unchanged list at the next check without rebuilding the address tables.
- Each list has its own refresh interval in the recipe file (`cadence_hours`: 12 hours for Tor exits, 24 hours for most lists, a week for some), so a list is not refetched on every call.
- If an early check fails, the first update at least 30 minutes later retries that list. Ordinary requests still run when due. For hostname lists, the 30-minute delay also applies to an overdue list so that repeated updates avoid resolving the entire list each time. This delay requires a verified local copy. Forced updates always run immediately.
- For lists built from hostnames, a timeout or temporary resolution failure keeps the previous list and sets `last_error`, even when other names resolve. A resolver can return an empty array for a name with no addresses. The system resolver’s no-name and no-data responses also allow the remaining names to be used.

Outbound fetches only speak **http and https**. Cross-host redirects to http(s) are followed, because GitHub release downloads require it. The source revision refuses a redirect to any other scheme (`file:`, `ftp:`, `data:`) at every hop. RubyGems 0.3.1 has no such check of its own. The gem does not filter destination addresses, so use egress controls if you need to restrict where the update job may connect.

### Did the last list refresh work?

```ruby
info = OpenASN.dataset_info
info[:tier_b_integrity][:apple_private_relay] # :verified after a successful update
info[:tier_b_status][:apple_private_relay]    # last success, record counts and last error
```

A list check compares the actual bytes loaded with the local checksums in `overlays/state.json`. This tells you whether a list agrees with its last saved version. It cannot establish who published the addresses or whether a particular user is using that service.

| Value | What the process serves |
|---|---|
| `:verified` | All files for this list match the saved checksums, including an empty address family. Check `last_error` separately to see whether a newer fetch failed. |
| `:unpinned` | An older client saved the list without checksums. The updater downloads it in full when it is next due. |
| `:retained` | This process kept the previous complete list and its last known check time because the stored files or their entry became unusable. Other lists and a valid new release can still load. |
| `:mismatch` | No confirmed copy was available. This process serves structurally valid files with a warning and a nil check time. It can follow a later usable replacement. |
| `:omitted` | The files were missing or structurally unusable and there was no complete copy to keep. This list has no row in `tier_b_status`. |

A load checks each list against its entry and retries only the lists still in doubt, up to twice. An interrupted writer and an older updater that preserved unknown checksum fields can look alike. On a cold start, a mismatch can mean IPv4 and IPv6 files from different updates. Check the integrity map before relying on such a list. Run the same revision in workers and update jobs, with one writer per directory.

When just the last check time moves, a worker hashes the files of the affected verified list before using the new time. An unchanged marker costs no list file reads. A worker that already has a confirmed copy can keep that copy while an older updater writes unverified files. Only an explicit removal drops the list from a running worker.

A conditional GET requires matching local files and an ETag for the same parser and resolved URL. The client also checks the mapping, role and provider. An older entry without a request digest gets a full response when next due. Lists assembled from several URLs, fetched by POST or built from DNS answers always need a fresh response. The updater verifies local files again after HTTP 304. If a repair cannot wait, `OpenASN.update!(force: true)` requests the release and enabled lists in full. An unknown list schema requires a compatible client. A successful write can recover a damaged marker by saving its old bytes as `overlays/state.json.invalid` and preserving usable entries.

The updater stages a release on the destination filesystem. It verifies checksums, both address families and the name index before moving any canonical file. It commits `manifest.json` last. Each rename is atomic. If the process stops between renames, the reader can keep a previously loaded release and the next update repairs the files. A manually copied pair without pins remains readable, and the next update installs a checked release. A changed recipe checksum also takes effect when the publisher reuses a build ID.

### Rack middleware (optional)

```ruby
# config/initializers/openasn.rb
Rails.application.config.middleware.use OpenASN::Middleware

# anywhere downstream:
request.env["openasn.result"]&.infrastructure?
```

The result is nil when the request IP is missing or unparseable. The middleware never raises into the request cycle.

#### Trusted proxies

> [!WARNING]
> **The most common integration bug.** Behind a proxy or CDN without trusted-proxy configuration, you classify your own load balancer on every request, and everything comes back `:private` or as your host's data center. Inside Rails the middleware uses `remote_ip`, which honours `config.action_dispatch.trusted_proxies`. In bare Rack it reads `REMOTE_ADDR`. Make sure the real client IP reaches your app, for example with the `cloudflare-rails` gem when behind Cloudflare.

## Measure network types before changing access

Start with a label in an internal view that already has the IP address. If you need aggregate counts, pass only the network type to your metrics system.

```ruby
result = OpenASN.try_lookup(request.remote_ip)
result&.label    # display in an authorized view
result&.verdict  # a dimension for existing counters
```

Check which sources matched and how many legitimate users would be affected before changing a flow. A VPN provider, a corporate gateway or a cloud desktop can serve many people. A mail client can open a confirmation link for the recipient. The label alone cannot establish intent. If your own evidence warrants another verification step, make sure legitimate users can complete it.

## What you can and cannot conclude

**Can:** name the network that announces an address in the build you have loaded. Report whether the address or its network is on the hosting, VPN, Tor, relay and gateway lists that build and your fetched lists contain. Show which rule and source decided (`sources`, and `explain` in the source revision). Do all of it without sending the looked-up address anywhere.

**Cannot:**

- Tell you who sent a request, or whether a person or a program sent it.
- Prove that a VPN or proxy is in use, or that one is not.
- Detect residential proxies.
- Prove that an address is safe.
- Stay current between updates. Networks and lists change, and the published build can be more than a day old.
- Give IPv6 the same range coverage as IPv4. The VPN and data center range overlays are IPv4 only, so IPv6 relies on ASN-level flags and on the fetched lists that include IPv6.
- Locate a person or a device.

**About privacy.** A lookup makes no network request. An update does: your server contacts GitHub and each list's publisher, and those requests carry the gem's User-Agent and no looked-up address.

## Performance

Lookups are a binary search over packed records, in pure Ruby with no C extension. Measured cost per lookup:

| Setup | `:packed` (default) | `:arrays` |
|---|---|---|
| Bundled snapshot only, Apple M-series laptop (project measurement, 2026-07-04) | about 15 µs | about 9 µs |
| Bundled snapshot only, GitHub shared CI runners (same date) | about 24 µs | about 12 µs |
| Bundled snapshot only, shared Linux server, Ruby 4.0.5 (2026-12-26) | about 27 µs | about 14 µs |
| After `update!` with the 39 default lists loaded, same Linux server | about 130 µs | not measured |

Every fetched list adds work to each lookup, so the lists you enable set the real cost. The figures are single runs on shared machines and will differ on yours. Run `rake bench` to measure the bundled snapshot on your hardware. CI fails if a packed lookup on the bundled snapshot exceeds 100 µs, as a guard against algorithmic regressions.

Memory: `:packed` holds the two data files in memory as binary strings (9.6 MB for the build of 2026-12-26). `:arrays` unpacks them into integer arrays and uses several times that.

## Data provenance & licensing

Each published build records where its inputs came from. It is compiled from:

- an IP to ASN backbone that OpenASN's own code recomputes from [RouteViews](https://www.routeviews.org/) BGP RIB dumps (CC BY 4.0, facts only)
- CC0 and MIT-licensed sources: [ipverse/as-metadata](https://github.com/ipverse/as-metadata), [X4BNet/lists_vpn](https://github.com/X4BNet/lists_vpn) (X4B's own hand-curated inputs only), [brianhama/bad-asn-list](https://github.com/brianhama/bad-asn-list) and Wikidata
- OpenASN's own curated corrections

Releases include source receipts in `manifest.json` (URL, licence and fetch time per source) and source terms in [ATTRIBUTION.md](https://github.com/openasn/openasn/blob/main/ATTRIBUTION.md). OpenASN dedicates its own database contributions to CC0. Keep upstream attribution and MIT notices with redistributed data. `OpenASN.update!` downloads and verifies the credit file whenever the release includes one. Lists your server fetches come from their publishers under their own terms.

The gem bundles a snapshot of that dataset. In the source revision its credits travel with it in [`lib/openasn/data/seed/ATTRIBUTION.md`](lib/openasn/data/seed/ATTRIBUTION.md). *This product utilizes data provided by RouteViews (www.routeviews.org). Use of this data is subject to the CC BY 4.0 license.*

## Development

```bash
bundle install
bundle exec rake test    # full suite, offline (WebMock)
rake bench               # lookup latency on your machine
rake seed:refresh        # pull the latest data release into lib/openasn/data/seed/
rake seed:verify         # check the bundled snapshot against its own manifest.json (offline)
```

### Check a release against the full panel

Use the [spotchecks.yml](https://github.com/openasn/openasn/blob/main/spotchecks.yml) that belongs with the release. Set both paths and run this command from the gem checkout.

```bash
OPENASN_CONFORMANCE_DIR=/path/to/openasn-data \
OPENASN_CONFORMANCE_PANEL=/path/to/openasn/spotchecks.yml \
bundle exec rake conformance
```

The task copies and verifies the native files in a temporary directory, prints the build ID, panel digest and counts, and checks every verdict, ordered source list and specified ASN. Client-only rows use local fixture ranges built from the bundled recipes. Your installed lists stay untouched. An invalid release or missing checksum stops the run, even if the bundled seed works.

## Contributing

Bug reports and pull requests are welcome at https://github.com/openasn/openasn-ruby.

**Wrong verdict for an IP?** That is usually a *data* issue, not a gem bug. Check `result.sources`, then report it at [openasn.com/corrections/new](https://openasn.com/corrections/new) with a source we can check. If you already have the fix, the override files in [openasn/openasn](https://github.com/openasn/openasn) take one sourced line per pull request ([how to contribute](https://github.com/openasn/openasn/blob/main/CONTRIBUTING.md)).

## From the maintainer

Related gems for Rails apps: [`nondisposable`](https://github.com/rameerez/nondisposable) (disposable e-mail checks) and [`trackdown`](https://github.com/rameerez/trackdown) (IP geolocation). The maintainer also sells [RailsFast](https://railsfast.com/?ref=openasn), a Rails starter template.

## License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT). The bundled data has its own terms, described under [Data provenance & licensing](#data-provenance--licensing).
