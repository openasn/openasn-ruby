# OpenASN looks up an IP address using local data.
# https://openasn.com/developers#ruby
#
# The settings below show the defaults. Uncomment the ones you change.

OpenASN.configure do |config|
  # Use a private, persistent volume in containers. All workers can read it.
  # config.data_dir = Rails.root.join("storage", "openasn")

  # The packed tables use less memory. Benchmark :arrays for large batches.
  # config.memory_mode = :packed

  # Check that a worker runs OpenASN::UpdateJob on your schedule.
  # config.auto_update = true

  # Choose a release tag OR an alternate mirror. An explicit URL takes priority.
  # config.release_url = "https://github.com/openasn/openasn/releases/download/latest/"
  # config.pin_version = nil  # e.g. "v2026.12.20" for a dated release

  # Tier B lists come straight from their publishers during updates.
  # Check the relevant terms and your application's outbound network policy.
  # To use only the downloadable data, set config.tier_b = {}.
  # config.tier_b = {
  #   apple_relay: true,             # iCloud Private Relay egress
  #   tor: true,                     # Tor exits
  #   clouds: true,                  # cloud provider ranges and Cloudflare context
  #   clouds_extra: false,           # platform services and other cloud providers
  #   verified_crawlers: true,       # published crawler and fetcher ranges
  #   verified_crawlers_extra: false, # additional lists, including shared ranges
  #   zscaler: false,                # Zscaler gateway ranges
  #   swg_egress: false,             # other secure web gateway ranges
  #   vpn_providers: true,           # provider lists, some with mixed uses
  #   vpn_heavy: false,              # large VPN provider downloads
  #   vpn_dns: false,                # resolve published VPN hostnames locally
  #   public_relays: false,          # public and volunteer VPN relays
  #   nazgul_mixed: false,           # broader hosting context
  #   org_names: true                # registry names for local use
  # }

  # config.logger = Rails.logger
end

# Behind a proxy, check that Rails resolves request.remote_ip to the client
# before enabling the middleware. Then read request.env["openasn.result"].
# Rails.application.config.middleware.use OpenASN::Middleware

# To move the first load from the first request to application startup:
# Rails.application.config.after_initialize { OpenASN.eager_load! }

# Shadow mode. Measure network types without changing anyone's access.
# In a controller, send only the verdict to your existing aggregate metrics.
#
#   result = OpenASN.try_lookup(request.remote_ip)
#   result&.verdict
#
# A network type cannot establish who sent a request. Shared addresses,
# VPN services and cloud platforms can all carry legitimate traffic.
