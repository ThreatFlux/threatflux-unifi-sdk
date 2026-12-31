# ThreatFlux UniFi SDK

[![Crates.io](https://img.shields.io/crates/v/threatflux-unifi-sdk.svg)](https://crates.io/crates/threatflux-unifi-sdk)
[![Documentation](https://docs.rs/threatflux-unifi-sdk/badge.svg)](https://docs.rs/threatflux-unifi-sdk)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.96.0%2B-orange.svg)](https://www.rust-lang.org)
[![CI](https://github.com/ThreatFlux/threatflux-unifi-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/ThreatFlux/threatflux-unifi-sdk/actions/workflows/ci.yml)
[![Security](https://github.com/ThreatFlux/threatflux-unifi-sdk/actions/workflows/security.yml/badge.svg)](https://github.com/ThreatFlux/threatflux-unifi-sdk/actions/workflows/security.yml)

An async Rust client, typed service layer, declarative sync engine, and CLI for
automating UniFi Network controllers.

> **Unofficial community SDK:** this project is not an official Ubiquiti or
> UniFi SDK and is not affiliated with or endorsed by Ubiquiti Inc. It uses
> controller APIs whose observed behavior can change between UniFi Network and
> firmware releases.

The crate is pre-1.0. Public APIs and controller compatibility may change as
real-world coverage grows.

## Table of contents

- [What it covers](#what-it-covers)
- [Compatibility status](#compatibility-status)
- [Requirements](#requirements)
- [Installation](#installation)
- [Security-sensitive TLS default](#security-sensitive-tls-default)
- [Quick start](#quick-start)
- [Service surface](#service-surface)
- [Configuration and authentication](#configuration-and-authentication)
- [Declarative configuration](#declarative-configuration)
- [CLI](#cli)
- [Container image](#container-image)
- [Cargo features](#cargo-features)
- [Errors and low-level access](#errors-and-low-level-access)
- [Documentation](#documentation)
- [Development](#development)
- [Project links](#project-links)
- [License](#license)

## What it covers

- API-key, password and two-factor sign-in, and UniFi OS/classic URL routing
- Ubiquiti's official Network API: sites, devices, clients, networks, WiFi,
  hotspot, zone-based firewall, ACL rules, DNS policies, and switching
- Ubiquiti's Site Manager API, and the Network API through the cloud
- Networks and VLANs, firewall rules and groups, and port forwarding
- Clients, devices, DHCP reservations, local DNS, and traffic controls
- WireGuard and site-to-site VPNs, static routes, backups, and site information
- YAML/JSON diff, apply, export, optional pruning, and best-effort rollback
- The `unifi-cli` command-line interface for common operations
- Typed models plus low-level requests to any endpoint of these APIs

See [API coverage](docs/api-coverage.md) for the source-derived surface and its
boundaries.

## Compatibility status

The client implements both the UniFi OS proxy path and the classic controller
path. Detection is a heuristic, not version negotiation: it asks the login
endpoint, and if that answer is inconclusive, such as HTTP 401, the controller's
root page. A proxy has to pass both on. See the
[connection sequence](docs/configuration.md#authentication-and-controller-detection).
The repository's credentialed tests exercise a smoke check, a network lifecycle,
and a firewall-group lifecycle against whichever controller the maintainer
configures; they do not establish a controller-model or firmware support
matrix.

| UniFi Network | What to use |
| ------------- | ----------- |
| 11 and later | The official API (`official`) where it covers the task. Every site has the zone-based firewall, so `FirewallService` refuses legacy rules, and events and alarms come from the system log. There is no classic controller any more. |
| 9 and 10 | Either API. The SDK detects which firewall a site uses. |
| Before 9 | The typed services. The official API is missing or covers little. |

This table and the endpoints come from Ubiquiti's documentation, release notes
and other clients. They are tested against a local mock server with replies in
the documented form. **Version 0.8.0 was not tested on a real controller.**

Many controller endpoints are internal, undocumented, or reverse-engineered.
Treat an implemented operation as available in the SDK, not as a guarantee
that every UniFi Network release exposes it. Validate read and write workflows
against a non-production site before deployment.

## Requirements

- Rust 1.96.0 or newer (MSRV: 1.96.0)
- Network access to a UniFi Network controller
- An API key from the controller (Integrations page), or credentials for its
  local login endpoint
- A controller certificate trusted by the client host for secure TLS

## Installation

Use Cargo to add the latest published crates.io release for normal
applications:

```bash
cargo add threatflux-unifi-sdk
cargo add tokio --features macros,rt-multi-thread
```

The quickstart uses Tokio's runtime macro, so the application must declare
Tokio directly instead of relying on the SDK's transitive dependency.

Cargo writes the selected release requirement to your application's
`Cargo.toml`, so this command remains correct when a new SDK version is
published.

Track the Git repository only when you intentionally need unreleased changes:

```toml
[dependencies]
threatflux-unifi-sdk = { git = "https://github.com/ThreatFlux/threatflux-unifi-sdk", branch = "main" }
```

A branch dependency is not reproducible over time. Before committing a
production dependency, replace `branch = "main"` with a pinned `rev`.

Install the packaged CLI from crates.io with:

```bash
cargo install --locked threatflux-unifi-sdk
unifi-cli --help
```

## Security-sensitive TLS default

**TLS verification is disabled by default** in `UnifiConfig::new` and in the
declarative connection schema for compatibility with controllers that ship
self-signed certificates. Internally, this enables reqwest's
`danger_accept_invalid_certs` option. It can expose credentials and session
cookies to an active network attacker. `UnifiConfig::for_api_key` turns
verification on.

For production, install a certificate trusted by the client runtime (or trust
the controller's issuing CA) and call `.with_verify_ssl(true)` whenever that is
possible. If controller compatibility forces `.with_verify_ssl(false)`, isolate
the management network, prevent untrusted access to it, and explicitly accept
and mitigate the resulting man-in-the-middle risk. Never disable verification
over an untrusted network.

See [configuration and security](docs/configuration.md) before connecting to a
controller.

## Quick start

After adding the crate to an application, use it from Rust code as below.
`UNIFI_HOST`, `UNIFI_USERNAME`, and `UNIFI_PASSWORD` are required at runtime;
`UNIFI_SITE` defaults to `default`. This exact example is compiled on the MSRV
and stable Rust in CI.

<!-- BEGIN QUICKSTART -->
```rust
use std::env;

use threatflux_unifi_sdk::{NetworkService, UnifiClient, UnifiConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = UnifiConfig::new(
        env::var("UNIFI_HOST")?,
        env::var("UNIFI_USERNAME")?,
        env::var("UNIFI_PASSWORD")?,
    )
    .with_site(env::var("UNIFI_SITE").unwrap_or_else(|_| "default".to_owned()))
    .with_verify_ssl(true)
    .with_timeout(30);

    let client = UnifiClient::connect(config).await?;
    let networks = NetworkService::new(&client).list().await?;

    for network in networks {
        println!("{}", network.name);
    }

    Ok(())
}
```
<!-- END QUICKSTART -->

With an API key, use `UnifiClient::connect_with_api_key`. The official API works
only with one. [`examples/official_api.rs`](examples/official_api.rs) also lists
firewall policies:

```rust,no_run
use threatflux_unifi_sdk::official::NetworkApi;
use threatflux_unifi_sdk::{UnifiClient, UnifiConfig};

async fn list_wifi(host: &str, api_key: &str) -> threatflux_unifi_sdk::Result<()> {
    let config = UnifiConfig::for_api_key(host);
    let client = UnifiClient::connect_with_api_key(config, api_key).await?;
    let site = NetworkApi::new(&client).site_by_name("default").await?;
    for wifi in site.wifi().list_all(None).await? {
        println!("{}", wifi.name);
    }
    Ok(())
}
```

The environment loading above belongs to the application. `UnifiConfig` does
not read environment variables. Pass values from your preferred secret/config
provider instead of hardcoding credentials.

## Service surface

| Client or service | Implemented operations |
| ------- | ---------------------- |
| `official::NetworkApi` | The documented Network API: see [API coverage](docs/api-coverage.md#official-network-api) |
| `site_manager::SiteManagerClient` | Hosts, sites, devices, internet metrics, SD-WAN, and requests to consoles |
| `NetworkService` | Network/VLAN list, lookup, create, update, delete, DHCP, DNS, and enablement |
| `FirewallService` | Groups, and legacy rules on sites without the zone-based firewall |
| `PortForwardService` | Port-forward CRUD, state toggles, and TCP/UDP helpers |
| `ClientService` | Client lookup, block, kick, guest access, fixed IPs, groups, and statistics |
| `DeviceService` | Device lookup, adoption, restart, provisioning, upgrades, ports, PoE, and LEDs |
| `DhcpService` | Reservation and lease operations |
| `DnsService` | Local records of all types, upstream servers, and filtering settings |
| `TrafficService` | Traffic rules, domain/IP blocking, rate limits, and statistics |
| `VpnService` | WireGuard servers/peers, site-to-site VPNs, status, and peer configs |
| `RoutingService` | Static-route CRUD and route-table queries |
| `BackupService` | Backup lifecycle, settings, downloads, restore, export, and pruning |
| `SiteService` | Sites, health, system information, events, alarms, system log, and DPI statistics |

The service modules and models are always exported. The Cargo service-name
features do not currently gate this surface.

## Configuration and authentication

`UnifiConfig` is the programmatic SDK configuration:

| Field | Default | Notes |
| ----- | ------- | ----- |
| `host` | Required | URL, hostname, or IP; HTTPS is added when no scheme is present |
| `username` | Required | Sent to the controller login endpoint |
| `password` | Required | Keep in a secret provider; `Debug` output of the config hides it, but the field is public |
| `site` | `default` | Active UniFi site |
| `verify_ssl` | `false` | Security-sensitive compatibility default of `UnifiConfig::new`; enable in production |
| `timeout_secs` | `30` | reqwest request timeout |

`UnifiConfig::for_api_key(host)` leaves the username and password empty and
turns certificate verification on.

`UnifiClient::connect` detects a controller path and logs in. An account that
needs a two-factor code gets `UnifiError::TwoFactorRequired`; use
`connect_with_two_factor`. Every request marks the session unauthenticated on
401 and returns `UnifiError::SessionExpired`; the failed request is not
replayed. If the caller explicitly retries, the next request attempts login
first. Do not blindly retry mutations whose outcome is unknown.

There is no SDK-level retry/backoff policy. Use
`UnifiError::is_retryable()` as classification input for an
application-owned policy. See [configuration and security](docs/configuration.md)
for CLI environment variables, declarative substitution, rate limits, and
timeout behavior.

## Declarative configuration

`load_config` reads YAML or JSON and substitutes `${NAME}` in string values.
An unset variable remains literal so configuration validation does not silently
replace it with an empty secret.

```bash
export UNIFI_HOST=unifi.example.net
export UNIFI_USERNAME=automation
export UNIFI_PASSWORD='use-a-secret-manager-in-production'

unifi-cli diff --config config/unifi.example.yaml
unifi-cli sync --config config/unifi.example.yaml --dry-run
```

Review [the example configuration](config/unifi.example.yaml) and the
[configuration guide](docs/configuration.md). `--prune` enables destructive
deletion of managed resource types that are absent from the desired config; it
is off by default. The sync engine manages legacy firewall rules only: on a site
with the zone-based firewall it stops before it writes anything if the file has
some.

## CLI

The binary is named `unifi-cli`. It reads connection flags or CLI-specific
environment variables:

```bash
export UNIFI_HOST=unifi.example.net
export UNIFI_USERNAME=automation
export UNIFI_PASSWORD='use-a-secret-manager-in-production'
export UNIFI_VERIFY_SSL=true

unifi-cli status
unifi-cli clients active
unifi-cli devices list
```

See the [CLI guide](docs/cli.md) for the command surface, exact environment
variable names, TLS guidance, and declarative workflows.

## Container image

The Docker workflow publishes a multi-arch (`linux/amd64`, `linux/arm64`)
image of `unifi-cli` to GitHub Container Registry, the project's primary
registry. The runtime image is distroless, runs as a non-root user, and starts
`unifi-cli` through `tini`.

| Tag | Content |
| --- | ------- |
| `X.Y.Z` | One release |
| `X.Y`, `X` | The newest release of that line |
| `main`, `latest` | The newest published build of `main`, which can hold unreleased changes |
| Commit SHA, short or full | The build of that commit |

Use a release tag or a digest in production.

```bash
docker run --rm ghcr.io/threatflux/threatflux-unifi-sdk:latest --help
```

Images built from `main` and from release tags are signed keylessly with
cosign, and the workflow keeps an SPDX SBOM of each pushed image as a workflow
artifact. Verify an image before you use it:

```bash
cosign verify ghcr.io/threatflux/threatflux-unifi-sdk:<version> \
  --certificate-identity-regexp '^https://github\.com/ThreatFlux/threatflux-unifi-sdk/\.github/workflows/docker\.yml@refs/(heads/main|tags/v.+)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Docker Hub publishing

Docker Hub publishing is off by default. Unless the `RUST_TEMPLATE_PUBLISH_DOCKERHUB`
repository or organization variable is `true`, no workflow step logs in to
Docker Hub, reads the `DOCKERHUB_*` secrets, or generates a `docker.io` tag.
Images already on Docker Hub are left as they are. To publish there again:

1. In Docker Hub, create an access token with **Read & Write** permission on
   only the repositories this workflow pushes to
   (`threatflux/threatflux-unifi-sdk`; create the repository first if it does
   not exist). Prefer an organization access token scoped to that repository,
   and do not grant Delete.
2. Store the token as the `DOCKERHUB_TOKEN` secret and the Docker Hub account
   or organization that owns it as `DOCKERHUB_USERNAME`, either as
   organization secrets available to this repository or as repository
   secrets.
3. Turn the switch on, and set `RUST_TEMPLATE_DOCKERHUB_NAMESPACE` as well if
   the images belong to a namespace other than `threatflux`:

   ```bash
   gh variable set RUST_TEMPLATE_PUBLISH_DOCKERHUB --body true \
     --repo ThreatFlux/threatflux-unifi-sdk
   ```

The next non-pull-request run then pushes the same multi-arch digest, with the
same tags (including the `base-rust-*` build-stage tags), to
`docker.io/threatflux/threatflux-unifi-sdk`. Runs from `main` and release
tags also sign the Docker Hub reference with the same keyless identity as
GHCR, so the `cosign verify` command above works for
`docker.io/threatflux/threatflux-unifi-sdk:<version>` too. If the variable is
`true` but either secret is missing, the run logs a warning and publishes to
GHCR only. To turn Docker Hub publishing off again, delete the variable or set
it to `false`.

## Cargo features

The service-name features are compatibility markers today: there are no
`cfg(feature = "...")` gates in the crate, so disabling them does not remove
modules, services, dependencies, or CLI commands. They must not be used as a
security or footprint boundary.

| Feature | Default | Current behavior |
| ------- | ------- | ---------------- |
| `default` | — | Enables `full` |
| `full` | Yes | Enables all service-name marker features |
| `firewall` | Via `full` | Marker only; `FirewallService` is always compiled |
| `vpn` | Via `full` | Marker only; `VpnService` is always compiled |
| `traffic` | Via `full` | Marker only; `TrafficService` is always compiled |
| `clients` | Via `full` | Marker only; `ClientService` is always compiled |
| `devices` | Via `full` | Marker only; `DeviceService` is always compiled |
| `dhcp` | Via `full` | Marker only; `DhcpService` is always compiled |
| `dns` | Via `full` | Marker only; `DnsService` is always compiled |
| `integration-tests` | No | Enables the credentialed `integration_tests` target |

## Errors and low-level access

Public methods return `threatflux_unifi_sdk::Result<T>` with
`UnifiError`. Common variants distinguish authentication, expired sessions,
rate limits, not-found responses, connection failures, invalid responses, and
controller API errors. An API error has the known codes in the reply and leaves
out the rest, which can repeat private values. The raw GET helpers return the body of a successful
response and an error for any other, like the typed methods.

`UnifiClient` also exposes typed low-level `get`, `get_with_query`,
`post`, `put`, `delete`, and `command` methods for endpoints not yet
covered by a service. `request` takes an `ApiScope` and reaches the v2 and
official APIs as well. Endpoint strings remain controller-version-sensitive.

## Documentation

- [API coverage and compatibility](docs/api-coverage.md)
- [Configuration, authentication, TLS, and retries](docs/configuration.md)
- [CLI guide](docs/cli.md)
- [Generated API reference](https://docs.rs/threatflux-unifi-sdk)
- [Example configuration](config/unifi.example.yaml)

## Development

```bash
make docs-check
make ci
```

Credentialed controller tests are ignored by default. Their setup and safety
notes, and those for the development container, are in
[CONTRIBUTING.md](CONTRIBUTING.md).

## Project links

- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Issue tracker](https://github.com/ThreatFlux/threatflux-unifi-sdk/issues)
- [Releases](https://github.com/ThreatFlux/threatflux-unifi-sdk/releases)
- [License](LICENSE)

## License

Licensed under the [MIT License](LICENSE).

Ubiquiti and UniFi are trademarks of their respective owner and are used here
only to describe interoperability.
