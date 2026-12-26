# 🛰️ `openasn` — offline IP origin intelligence for Ruby

[![Gem Version](https://badge.fury.io/rb/openasn.svg)](https://badge.fury.io/rb/openasn) [![Build Status](https://github.com/openasn/openasn-ruby/workflows/Tests/badge.svg)](https://github.com/openasn/openasn-ruby/actions)

> [!TIP]
> **🚀 Ship your next Rails app 10x faster!** I've built **[RailsFast](https://railsfast.com/?ref=openasn)**, a production-ready Rails boilerplate template that comes with everything you need to launch a software business in days, not weeks. Go [check it out](https://railsfast.com/?ref=openasn)!

`openasn` tells you what kind of network an IP address is *really* coming from — **residential ISP, mobile carrier, hosting/datacenter, VPN, Tor exit, iCloud Private Relay, enterprise gateway, business, education, government, CGNAT** — entirely offline, in ~20 microseconds, with **zero API calls, zero per-lookup cost, and zero runtime dependencies**.

```ruby
result = OpenASN.lookup(request.remote_ip)

result.verdict          # => :residential_isp
result.label            # => "Residential ISP" — human-readable, for admin UIs & logs
result.infrastructure?  # => false  (true only for :hosting / :vpn / :tor_exit)
result.likely_human?    # => true   (:residential_isp, :mobile, :relay, :cgnat, :enterprise_gateway)
result.asn              # => 3352
result.as_org           # => "Telefónica de España (Movistar)"
result.sources          # => [:asn_category]  — every verdict is auditable
```

It answers, at zero marginal cost, the question every product eventually asks: **where do my signups, logins, and checkouts actually come from?** Enrich your admin panel, analytics, and audit trails with network origin — and if you ever decide to *act* on the signal, the same verdict drives step-up verification or rate limits. It's the data that costs $79–$200/month from commercial IP-intelligence APIs, as free, open, auditable data — compiled nightly from legally clean sources by the [OpenASN data project](https://github.com/openasn/openasn), with a data seed bundled right in the gem so it works on first boot, offline.

> [!IMPORTANT]
> **What this is NOT.** A clean or `:residential_isp` verdict is **absence of evidence, not proof of innocence**. Residential proxies — malicious traffic exiting through real home IPs — are structurally hard to detect offline, and OpenASN does not claim to detect them. `:vpn`, `:hosting`, and `:tor_exit` are high-confidence; treat everything else as a signal, not a sentence. **Never hard-block `:relay`, `:cgnat`, or `:mobile` — those are real people.** OpenASN tells you what the network *is*; it is not a fraud engine, and a verdict is a fact to weigh, never a sentence to execute.

## How it works

```
┌────────────────────────────┐    nightly     ┌──────────────────────────────┐
│ openasn/openasn (data)     │ ─────────────▶ │ your server                  │
│ 560k+ IP ranges, all ASNs, │  GitHub        │  gem seed → daily UpdateJob  │
│ VPN/DC overlays, curated   │  Releases      │  + Tier B overlays fetched   │
│ corrections (CC0)          │  (free CDN)    │  from original authorities:  │
└────────────────────────────┘                │  Apple relay list, Tor exits,│
                                              │  AWS/GCP/Azure/OCI ranges…   │
   lookups: local binary search, ~20µs,       └──────────────────────────────┘
   no user IP ever leaves your server
```

- **Bundled seed**: the gem ships with a full snapshot — works offline from the first boot, forever.
- **Nightly refresh**: `OpenASN::UpdateJob` pulls updated artifacts (SHA-256 verified, atomically swapped — readers never block, never see partial data).
- **Tier B overlays**: fast-moving lists (Tor exits, Apple Private Relay, cloud ranges, exact VPN provider server lists) are fetched by *your* server directly from the original authorities — never proxied through anyone.
- **Data never flows through gem releases.** The gem versions on code; the data has its own nightly release channel.

## Installation

```ruby
# Gemfile
gem "openasn"
```

Then:

```bash
bundle install
rails generate openasn:install
```

The generator creates `config/initializers/openasn.rb` (documented defaults) and, if you're on Solid Queue, schedules the daily `OpenASN::UpdateJob` in `config/recurring.yml`. **No migrations, no database** — data lives in `storage/openasn/` as memory-mapped-style packed files.

If you wire the job yourself, schedule it after the OpenASN data build
publishes at **03:17 UTC**. The generator uses `every day at 4:12am UTC` on
purpose; local time zones with daylight saving can drift before the UTC build
and fetch yesterday's release.

Not on Rails? `OpenASN.lookup` works anywhere Ruby ≥ 3.1 runs; schedule `OpenASN.update!` daily with cron/whenever.

Outside Rails the default is a per-user `openasn/ruby` directory under an absolute `$XDG_CACHE_HOME`, Windows `%LOCALAPPDATA%` or `~/.cache`. Set `OPENASN_DATA_DIR` to choose another location. A configured `data_dir` always wins, and Rails keeps its existing `storage/openasn` default. If you used the old shared temporary folder, run one fresh update. No files are imported from it automatically. For a container use a private persistent volume. When sharing a directory with other language clients, use a single updater because their locking methods differ.

### Keeping the data fresh

**Until an update succeeds, the gem answers from its bundled seed: a snapshot as old as the gem release you installed.** Lookups keep working and nothing errors, so a missing update is easy to miss. Check with `OpenASN.dataset_info[:origin]`: `:seed` means no update has run in your `data_dir` yet, and `built_at` shows how old the data is.

Do both of these:

1. **Call `OpenASN.update!` once at boot**, or enqueue `OpenASN::UpdateJob`, so a fresh deploy doesn't serve the seed for a day.
2. **Run it daily** after the 03:17 UTC data build: the generated `config/recurring.yml` entry on Solid Queue, or your own scheduler (Sidekiq-cron, GoodJob, cron, whenever).

On Rails with `auto_update` on, the Railtie enqueues a refresh at boot when the data on disk is more than 7 days old. That only works if an ActiveJob backend actually runs the job. When the seed in use is more than 7 days old, the gem logs one warning per process (`openasn: serving the bundled seed …`).

## The API

### Lookup

```ruby
r = OpenASN.lookup("146.70.107.100")   # aliases: OpenASN.check, OpenASN.[]
# Never nil. Raises OpenASN::InvalidIPError (an ArgumentError) on garbage input.

r = OpenASN.try_lookup(user.signup_ip) # nil-safe variant: nil/blank/garbage in,
                                       # nil out — right for views and analytics
                                       # over historical data

r.verdict         # one of: :residential_isp :mobile :business :hosting :vpn
                  #         :tor_exit :relay :enterprise_gateway :education
                  #         :government :cgnat :private :unknown
r.label           # "VPN" — the verdict as a short human-readable string
r.infrastructure? # :hosting | :vpn | :tor_exit — the honest, high-confidence boolean
r.likely_human?   # :residential_isp | :mobile | :relay | :cgnat | :enterprise_gateway
r.vpn? r.hosting? r.tor? r.relay? r.mobile? r.private? r.cgnat?

r.asn             # 9009
r.as_org          # "Hetzner Online" (CC0 name; nil for ASNs without one — see "Organization names" below)
r.category        # "hosting"          (raw upstream category)
r.network_role    # "major_transit"    (raw upstream routing role)
r.provider        # "aws" | "ProtonVPN" | "iCloud Private Relay" | nil (overlay attribution)
r.sources         # [:x4b_vpn] — Array of Symbols: which data layer decided; every verdict is auditable
r.flag_names      # [:bad_asn, :vpn_provider] — Array of Symbols: ASN-level signals, decoded
r.bad_asn?        # ASN is in brianhama/bad-asn-list (infrastructure signal, not an accusation)
r.flag?(:cdn)     # named check for any flag in r.flag_names' vocabulary
r.context_flags   # [:cloudflare_range] — context that never decides verdicts
r.unrouted?       # true when no ASN announces this IP
r.flags           # 818 — an INTEGER (raw u16 bitfield, FORMAT.md), not a list: use flag_names
r.to_h            # everything, stable keys (sources, flags, flag_names, …) — built for shadow-mode logging
```

> **`flags` vs `flag_names`.** `sources`, `flag_names` and `context_flags` are
> Arrays of Symbols; `flags` is the one Integer. `r.flags.map(&:to_s)` raises
> `NoMethodError` — and if a `rescue` swallows it, every lookup quietly logs as
> an error. Write `r.flag_names.map(&:to_s)`, or `r.flag?(:bad_asn)` for a single
> check. `to_h` always carries `flag_names`, and `inspect` shows it whenever it is
> non-empty.

Note the deliberate asymmetry: `:business`, `:education`, `:government`, and `:unknown` are **neither** `infrastructure?` **nor** `likely_human?` — that's your call, not the gem's. There is intentionally no `suspicious?` — that's a policy word, and your app owns policy.

### The mental model: verdict, category, flags, sources

OpenASN returns one object, but its fields answer different questions:

| Field | What it answers | How to use it |
|---|---|---|
| `verdict` | "What should my app consider this IP?" | Primary policy input. Switch on this. |
| `infrastructure?` | "Is this high-confidence non-eyeball infrastructure?" | Safe shorthand for `:hosting`, `:vpn`, `:tor_exit`. |
| `likely_human?` | "Is blocking this IP likely to hit real people?" | True for residential/mobile/relay/CGNAT/enterprise gateways. |
| `category` | Raw ASN category from upstream data (`"isp"`, `"hosting"`, `"business"`, ...) | Context for logs and analyst UI. Do not treat it as the verdict. |
| `network_role` | Raw routing role (`"access_provider"`, `"midsize_transit"`, `"tier1_transit"`, ...) | Explains why some ISP ASNs stay human while pure backbones stay unknown. |
| `sources` | Which rule/data layer decided the verdict | Best debugging field. Log it. |
| `provider` | Provider attribution from an exact overlay hit (`"aws"`, `"azure"`, `"ProtonVPN"`, ...) | Display/log it when present; nil is normal. |
| `context_flags` | Extra context that never decides the verdict | Useful for policy experiments; do not block solely on it. |
| `flag_names` | ASN-level signals, decoded: an Array of Symbols like `sources` (`:bad_asn`, `:vpn_provider`, `:mobile_carrier`, `:enterprise_gw`, `:cdn`, `:hosting_extra`) | Display/log/iterate them; `bad_asn?` and `flag?(:name)` are the sugar. |
| `flags` | Packed low-level artifact bits: an **Integer**, not an Array | Wire detail; `flags.map` raises. Use `flag_names` in app code. |

Common examples:

- A DIGI Spain home IP is usually `category: "isp"` and `verdict: :residential_isp`. That is expected: `category` describes the ASN; `verdict` is OpenASN's safer application-level label.
- An Amazon IP may be `category: "hosting"`, `sources: [:x4b_dc]`, and with Tier B enabled `provider: "aws"`. The verdict remains `:hosting`; Tier B only improves attribution.
- `bad_asn?` is not an accusation and not a verdict. It means the ASN appears in `brianhama/bad-asn-list`, a curated MIT-licensed hosting/cloud/colo ASN list. When that signal decides classification, `sources` includes `:asn_bad_asn`.
- `:residential_isp` means "known eyeball ISP, no stronger infrastructure signal found." It does **not** mean "safe user."

### Explaining a verdict: `OpenASN.explain`

`OpenASN.explain(ip)` returns the same `Result` plus the evidence behind it,
for pages and APIs that show their work:

```ruby
e = OpenASN.explain("2a01:300::10")
e.result.verdict     # => :vpn (always identical to OpenASN.lookup)
e.network            # => { first: "2a01:300::", last: "2a01:307:ffff:...", cidrs: ["2a01:300::/29"], asn: 9009 }
e.overlays           # canonical vpn/dc ranges covering the IP, even when they did not decide
e.overlay_sources    # same keys as e.overlays: each overlay's upstream source, licence and fetch time
e.tier_b             # every Tier B list covering the IP: id, provider, recipe url, this server's fetched_at, range
e.dataset            # build_id, built_at, origin, data_repo_commit, pipeline_repo_commit, routeviews_rib_slot_utc
e.evidence           # one entry per rule in result.sources:
# => [{ rule: :asn_vpn_provider, kind: :override, asn: 9009, file: "data/overrides/vpn_provider.txt",
#       file_url: "https://github.com/openasn/openasn/blob/<data_repo_commit>/data/overrides/vpn_provider.txt", ... }]
e.to_h / e.to_json
```

Evidence kinds: `:special_range` (IANA registry), `:tier_b` (recipe URL and
fetch time), `:override` (our sourced line lives in that file, pinned to the
data commit the build was made from; search it for the ASN), `:upstream`
(the source, licence and fetch time from the build's `manifest.json`; for
category rules it also links `corrections.yml` and `eyeball_confirm.txt`,
which override upstream when they list the ASN). `network` is the artifact's
base record covering the IP, so adjacent announcements with the same ASN and
flags appear merged.

`evidence` covers only the rules that decided. `overlay_sources` holds the
same `:upstream` entry for every range in `overlays`, so an overlay that
lost to another rule still names its source. `url`, `license` and
`fetched_at` come from the answering build's `manifest.json` and are absent
when it does not state them.

`explain` is for a result page, not a request hot path: it allocates far
more than `lookup`, and `lookup` is unchanged. It cannot name the exact line
of an override file, because the artifact carries the bits a line produces,
not the line.

### How strong is this `:hosting`? Read `sources`

Every `:hosting` verdict is `infrastructure?`, but the evidence behind it comes in three strengths, and `sources` tells you which one you got:

| `sources` | Evidence | Strength |
|---|---|---|
| a range overlay: `[:x4b_dc]`, `[:aws]`, `[:gcp]`, `[:azure]`, … | the address sits inside a published datacenter or cloud range | strongest |
| contains `:asn_bad_asn`, `:asn_hosting_extra` or `:asn_cdn` | the ASN is on a curated hosting/CDN list | strong, ASN-wide |
| exactly `[:asn_category]` | only the upstream ASN category ([ipverse/as-metadata](https://github.com/ipverse/as-metadata)) says `hosting`; no list or range corroborates it | **weakest** |

The category-only row is where false positives concentrate: a regional ISP or a national research network that also sells hosting or transit gets the `hosting` category for its whole ASN, home and campus users included. Measured in a Spanish production app (2026-10-05, 2026-10-02 seed), real residential, business and university users arrived from RedIRIS AS766 (Spain's academic network), Olivenet AS201746, Free Technologies Excom AS34471 and SAREnet AS3262, all `:hosting` with `sources == [:asn_category]`.

The verdict ladder is shared by every OpenASN client, so the gem does not quietly downgrade these. If your policy *acts* on `:hosting`, weigh `r.hosting? && r.sources == [:asn_category]` as the weak case (show it, don't score it alone). Wrong categories are fixed in the data, one evidenced line in the data repo's [`data/overrides/corrections.yml`](https://github.com/openasn/openasn/blob/main/data/overrides/corrections.yml), and every client picks the fix up from the nightly release.

### A hosting IP is not always the user: automated fetches

A request can come from a datacenter even though a person is behind the account: something fetched a URL *on their behalf*. The classic case is an e-mail confirmation link. Outlook Safe Links, Gmail and other mail-security scanners open links before (or instead of) the recipient, from Microsoft (AS8075) or Google (AS15169) addresses that correctly classify `:hosting`. In the same production app, 48 of 1,232 accounts had their confirmation link opened from a hosting IP, and for 12 of them that hit was the only infrastructure observation they had.

That verdict is accurate about the *network* and says nothing about the *user*. Classify requests by context: never score a hit on a confirmation, unsubscribe, password-reset or other e-mailed link, and don't let such a GET sign anyone in or stand in for their login IP. `r.crawler` / `r.verified_fetcher?` cover operators that publish their fetcher ranges (ChatGPT-User, Google's user-triggered fetchers, …); mail scanners mostly publish none, so OpenASN cannot recognize them. Your request context can.

### Verdict cheat sheet

| Verdict | Meaning | Confidence | Advice |
|---|---|---|---|
| `:hosting` | datacenter/cloud/colo | high (range or curated list); **low** when `sources == [:asn_category]` alone (see above) | fine to challenge on sensitive flows; never on an e-mailed link hit |
| `:vpn` | known VPN egress | high | challenge > block (privacy users are customers too) |
| `:tor_exit` | Tor exit node | high (with Tier B fresh) | your policy |
| `:relay` | iCloud Private Relay | high | **treat like CGNAT — real paying humans** (Apple says the same) |
| `:enterprise_gateway` | Zscaler-style corporate egress | high | humans at work; never block |
| `:residential_isp` | eyeball ISP | *absence of evidence* | trust but verify |
| `:mobile` | cellular carrier | high | one IP = hundreds of humans (CGNAT); no per-IP rate-limits |
| `:cgnat` / `:private` | RFC 6598 / RFC 1918 space | certain | check your proxy config if you see these on public traffic |
| `:business` / `:education` / `:government` | org category from ASN data | medium | your policy |
| `:unknown` | genuinely ambiguous (e.g. tier-1 backbone, uncategorized ASN) | honest | design for it — `unknown` is a feature, not a bug |

### API stability contract

Your `case result.verdict` statements and shadow-log parsers are API surface. The rules, from 0.1.0 onward:

- **The verdict enum is append-only.** Existing verdicts are never removed, renamed, or silently redefined (a meaning change would be a major version). New verdicts may be *added* in a minor version, announced loudly in the CHANGELOG — so give exhaustive `case` statements an `else` branch (treat unknown-to-you verdicts as you treat `:unknown`).
- **Verdicts are code, not data: a data refresh can never emit a verdict your gem version doesn't know.** The nightly artifacts carry ranges and flag bits; the mapping to verdicts is compiled into the client. Data updates are always safe to auto-apply.
- **`Result#to_h` keys are append-only** — shadow-mode logs you write today stay parseable tomorrow.
- **`sources` and `context_flags` symbols are informational**: new ones appear as data sources evolve. Log them, display them, never exhaustively match on them.
- **Config keys are additive**; artifact bytes are governed by the data project's [FORMAT.md](https://github.com/openasn/openasn/blob/main/FORMAT.md) (any layout change bumps `format_version`, and readers reject unknown versions rather than guess).

### Configuration (all optional)

```ruby
OpenASN.configure do |config|
  config.data_dir     = Rails.root.join("storage", "openasn") # default; use a persistent volume in containers
  config.memory_mode  = :packed   # :packed ~11MB data resident, ~15µs/lookup · :arrays faster, more RAM
  config.auto_update  = true
  config.release_url  = "https://github.com/openasn/openasn/releases/download/latest/" # self-hostable; tag-addressed on purpose (badge-immune, see data repo DECISIONS.md D-REL-1)
  config.pin_version  = nil       # e.g. "v2026.07.05" to pin a dated data release
  config.tier_b       = { apple_relay: true, tor: true, clouds: true,
                          clouds_extra: false, verified_crawlers: true,
                          verified_crawlers_extra: false, zscaler: false,
                          swg_egress: false, vpn_providers: true, vpn_heavy: false,
                          vpn_dns: false, public_relays: false,
                          nazgul_mixed: false, org_names: true }
  config.logger       = Rails.logger
end
```

`vpn_providers: true` enables small/stable exact-IP provider lists such as ProtonVPN, Mullvad, IVPN, Private Internet Access, AirVPN, Windscribe, PrivadoVPN, RiseupVPN, WLVPN, WorldVPN, OVPN, and Anonine. WLVPN is backend infrastructure powered by IPVanish and used by white-label resellers such as FastVPN/Namecheap/Spaceship; OpenASN labels the exact source as `provider: "WLVPN"` rather than guessing the reseller. WorldVPN, OVPN, and Anonine publish exact IPs in first-party server/status tables or JSON endpoints, so they do not need DNS expansion. `vpn_heavy: true` opts into large or historically fragile provider APIs such as NordVPN. `vpn_dns: true` opts into provider-published hostnames resolved by your server's DNS at update time, covering sources such as Surfshark, IPVanish, PrivateVPN, PureVPN, TorGuard, FastestVPN, VPNSecure, TunnelBear, StrongVPN, VyprVPN, Giganews VyprVPN, SlickVPN, AzireVPN, VPN.AC, and Trust.Zone; this is useful but intentionally off by default because DNS answers can vary by resolver/vantage. `public_relays: true` opts into volunteer/free relay networks such as VPN Gate, VPNBook, and FreeVPN.us, which can label residential-looking IPs as `:vpn` while they are actively advertised as relays. FreeVPN.us intentionally includes only OpenVPN/WireGuard/PPTP rows; SSH Tunnel and V2Ray rows are excluded from the VPN overlay.

### Organization names (`as_org`)

`as_org` comes from `openasn-orgs.bin`, the data project's CC0 name sidecar. Since 2026-09 it holds only names with a clean source: OpenASN's own curated, sourced names plus Wikidata (CC0). That is a few hundred ASNs, which together carry about two thirds of the world's eyeball traffic. Every other ASN has no canonical name. The data project stopped publishing the ~125k RIR WHOIS names it used to ship, because the registries do not allow bulk republication (data repo [DECISIONS.md](https://github.com/openasn/openasn/blob/main/DECISIONS.md) D-SRC-2).

The `org_names` Tier B source (on by default) fills the rest on your own server. The gem downloads ipverse's `as.csv` (~6MB, weekly, from ipverse's repository, never through OpenASN) and uses it only where the CC0 sidecar has no name. Those names are RIR WHOIS records. Your server fetches them for its own use, and you are responsible for that use under the registries' terms. Do not republish the table. Classification never depends on names. To keep only the CC0 names, turn it off:

```ruby
config.tier_b = config.tier_b.merge(org_names: false)
```

With it off, `as_org` is nil for every ASN the CC0 sidecar does not name.

### Updates

```ruby
OpenASN.update!        # refresh now → :updated | :tier_b_only | :unchanged | :locked
OpenASN.dataset_info   # build id, origin (:seed/:data_dir), record counts, per-source Tier B status
OpenASN.eager_load!    # load at boot instead of first lookup (~50–200ms once per process)
```

Updates are atomic end to end: SHA-256 verified against the release manifest → written to temp files → `rename(2)` into place → in-memory snapshot swapped in a single assignment. Concurrent lookups never block and never see partial state; concurrent updaters (multi-worker Puma) coordinate via file lock; sibling processes pick up new data within ~5 minutes via a one-`stat()` freshness probe. Every Tier B source failure keeps last-good data and surfaces in `dataset_info` — a broken upstream can never crash your app or silently blank a signal.

Outbound fetches only ever speak **http/https**: the release host and every Tier B source is a remote party this gem does not control, so a `Location:` pointing at `file://`, `ftp://`, `data:` (or anything else) is refused at every redirect hop instead of followed. Cross-host redirects to http(s) are still followed — GitHub release downloads require it.

### Rack middleware (optional)

```ruby
# config/initializers/openasn.rb
Rails.application.config.middleware.use OpenASN::Middleware

# anywhere downstream:
request.env["openasn.result"]&.infrastructure?
```

> [!WARNING]
> **The classic integration bug:** behind a proxy/CDN without trusted-proxy configuration, you'll classify your own load balancer on every request (everything comes back `:private` or your host's datacenter). Inside Rails the middleware uses `remote_ip` semantics (honors `config.action_dispatch.trusted_proxies`); make sure the real client IP reaches your app — e.g. with the `cloudflare-rails` gem when behind Cloudflare.

## Recommended rollout: enrich first, act later (maybe never)

Start where the value is certain and the risk is zero: **visibility**. Put the verdict next to every IP your team already looks at. For many apps that's the whole integration — and it's how we dogfood it ourselves.

```ruby
# 1. ENRICH — pure analytics, blocks nothing, breaks nothing:
#    surface origin in your admin panel and audit trails…
OpenASN.try_lookup(user.signup_ip)&.label   # "Residential ISP" / "VPN" / "Hosting / datacenter"

#    …and/or log it on the flows you care about:
class RegistrationsController < ApplicationController
  def create
    Rails.logger.info(openasn: OpenASN.lookup(request.remote_ip).to_h.merge(flow: "signup"))
    # … existing signup logic unchanged
  end
end

# 2. If (and only if) your OWN data says you have an abuse problem worth the
#    friction, act — prefer step-up verification (email confirm, captcha,
#    phone) over hard blocks:
Rack::Attack.blocklist("openasn: infrastructure on signup") do |req|
  req.post? && req.path == "/signup" && OpenASN.lookup(req.ip).infrastructure?
end
```

**Who should NOT rely on this:** banks, crypto exchanges, KYC flows, high-chargeback marketplaces — you need paid behavioral intelligence (MaxMind Anonymous IP/Residential Proxy, IPQS…). OpenASN is your prefilter at most.

## What you can and cannot conclude (honesty section)

**Can:** recognize known infrastructure with high confidence; identify network type; explain every verdict (`sources`); do it all offline with zero latency budget and zero privacy leakage (user IPs never leave your server).

**Cannot:** detect residential proxies (structurally invisible offline — that's why the paid products exist); prove any IP is safe; outrun VPN infrastructure churn beyond nightly + Tier B cadence; promise IPv6 range-overlay parity (v6 VPN signal rides ASN-level data; documented lower confidence).

## Performance

Measured on the bundled real dataset (433k+ IPv4 ranges, 125k+ IPv6, full overlays), pure Ruby, no C extensions:

| mode | lookup | throughput | memory |
|---|---|---|---|
| `:packed` (default) | ~15µs | ~68k/sec/core | ~11MB data |
| `:arrays` | ~9µs | ~108k/sec/core | ~40MB data |

(Apple M-series, canonical-data only; GitHub's shared CI runners measure ~24µs packed / ~12µs arrays. CI asserts a generous 100µs ceiling as a regression tripwire.) Enabling many Tier B overlays adds a few µs per active overlay; with all defaults loaded (~11 overlays) a full lookup is ~35µs on Apple Silicon, still tens of thousands per second per core. Run `rake bench` to measure on your hardware.

## Data provenance & licensing

Every byte in the dataset is traceable. It is compiled nightly from:
- an IP→ASN backbone that OpenASN's own code recomputes from [RouteViews](https://www.routeviews.org/) BGP RIB dumps (CC BY 4.0, facts only);
- CC0/MIT-licensed sources: [ipverse/as-metadata](https://github.com/ipverse/as-metadata), [X4BNet/lists_vpn](https://github.com/X4BNet/lists_vpn) (X4B's own inputs only), [brianhama/bad-asn-list](https://github.com/brianhama/bad-asn-list) and Wikidata;
- OpenASN's own curated corrections.

Releases include source receipts in `manifest.json` and source terms in [ATTRIBUTION.md](https://github.com/openasn/openasn/blob/main/ATTRIBUTION.md). OpenASN dedicates its own database contributions to CC0. Keep upstream attribution and MIT notices with redistributed data. `OpenASN.update!` downloads and verifies the credit file whenever the release includes one. Optional overlays come separately from their providers under their own terms.

The gem bundles a seed copy of that dataset. Its credits travel with it in [`lib/openasn/data/seed/ATTRIBUTION.md`](lib/openasn/data/seed/ATTRIBUTION.md). *This product utilizes data provided by RouteViews (www.routeviews.org). Use of this data is subject to the CC BY 4.0 license.*

Sibling of [`nondisposable`](https://github.com/rameerez/nondisposable) (disposable-email blocking) and [`trackdown`](https://github.com/rameerez/trackdown) (IP geolocation) — same philosophy: boring, offline, production-grade primitives for Rails apps.

## Development

```bash
bundle install
bundle exec rake test    # full suite, offline (WebMock)
rake bench               # lookup latency on your machine
rake seed:refresh        # pull the latest data release into lib/openasn/data/seed/
rake seed:verify         # check the bundled seed against its own manifest.json (offline)
```

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/openasn/openasn-ruby. Wrong verdict for an IP? That's usually a *data* issue — check `result.sources` and open it against [openasn/openasn](https://github.com/openasn/openasn) (the override files are one sourced line per PR).

## License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT).
