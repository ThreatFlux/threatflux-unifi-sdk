# Changelog

Per-release notes are generated from Conventional Commits and attached to each
[GitHub Release](https://github.com/ThreatFlux/threatflux-unifi-sdk/releases).
This file records changes that need more context than a commit subject.

## [Unreleased]

## [0.8.0]

> **Not tested on a real controller.** Everything new or changed in this release
> was tested only against a local mock server, with replies in the form that
> Ubiquiti's documentation or other clients describe. Make a backup and try it on
> a controller that you can afford to break first. Start with a sign-in and one
> harmless write, then compare the other ports of a switch before and after a
> change to one port, and read the output of `diff` before you run `sync`.

It has breaking changes. An entry below is marked **Breaking** if code, a config
file or a call that worked with 0.7 can need a change. In short:

- Enums and `UnifiError` need a `_` arm where you match on them.
- Models have new fields, such as `extra`. Use their constructors, or add the
  new fields to struct literals where a model has none, such as `PortOverride`.
- `TrafficRule` has the controller's shape, and `to_model` of five config types
  returns a `Result`.
- Config files with unknown keys, ambiguous names or invalid MAC addresses are
  refused. Entries of `networks` still take any key, as a controller field.
- Server errors are `ServerError`, a reply that can't be read after a write is
  `UnreadableReply`, and errors have only known codes, not the text of a reply.
- `FirewallService` refuses legacy rules on a site with the zone-based firewall.
  Use `official::NetworkApi` there.
- Redirects, unsuccessful replies to `get_raw` and binary files from
  `BackupService::download` are errors.

`sync` also refuses to write where it can't keep or restore what the controller
has. Those entries are under "Fixed" and aren't marked, because they depend on
the records of a site.

### Added

- `unifi-cli` takes `--api-key` (`UNIFI_API_KEY`) and `--two-factor-code`, and
  has `wifi list`, `firewall list-zones` and `firewall list-policies`. Config
  files take `api_key` instead of `username` and `password`.
- `official::NetworkApi`, a client for Ubiquiti's documented Network API as of
  release 11.1: sites, devices, clients, networks, WiFi, hotspot vouchers and
  guests, firewall zones and policies, ACL rules, DNS policies, traffic
  matching lists, switching and reference data. It needs an API key.
- `site_manager::SiteManagerClient` for the Site Manager API at `api.ui.com`:
  hosts, sites, devices, internet metrics and SD-WAN configurations. It can also
  carry the official Network API to a console through the cloud connector.
- `FirewallService::uses_zone_based_firewall`, `SiteService::list_health` and
  `SiteService::system_log`.
- DNS records of type MX, NS, PTR, SOA, SRV and TXT.
- `VpnService::wireguard_client_config` writes a client's configuration file
  from a server, a peer, an endpoint and a private key.
- `sync::apply_into` records changes in a report that the caller keeps when a
  later change fails, so that they can be rolled back. Each call needs a new
  report and refuses one that already has entries.
- `sync::export_with_warnings` returns what an export leaves out, and
  `unifi-cli export` prints it on standard error.
- `SyncReport::warnings` names each record that a prune leaves in place although
  the file doesn't have it, and says why. `unifi-cli diff --prune` and
  `sync --prune` print them on standard error.
- `SyncReport::uncertain` is a change that failed but that the controller may
  have made. A `unifi-cli sync` that fails names it, and tells the changes that
  were made from those that a dry run only planned.
- `diff` and `sync` print what tells records of one name apart, such as the
  ruleset of a firewall rule or the VLAN of a network, in
  `Create FirewallRule: web (LAN_IN)`. A record that is on the controller also
  has its ID there. The text of a TXT record is left out, because it can be a
  private token. All this is in `SyncChange::details`, and `SyncChange` implements
  `Display`.
- Errors about a value of the wrong type name its type but not the value, which
  can be a secret, and errors in a YAML file no longer print the lines around
  them. Errors in a JSON file now name the line and column.
- `dhcp.dns` in a config file takes up to four servers.
- An export says whether a DNS record is on, and has the settings of a network
  that a new one would get another value for, such as being switched off. A site
  that is set up from it no longer turns them on. Port forwards for only some
  of the site's internet addresses are left out, with a warning.
- `UnifiClient::connect_with_api_key` signs in with an `X-API-KEY` header
  instead of a session. It needs HTTPS, except on this computer. Username and
  password sign-in is unchanged.
- `UnifiClient::connect_with_two_factor` signs in to accounts that need a
  two-factor code. `connect` returns `UnifiError::TwoFactorRequired` for them.
- `UnifiClient::request` and `get_bytes` reach any endpoint of the private,
  v2 and official APIs with the client's authentication and error handling.

### Changed

- **Breaking:** `UnifiConnectionConfig` has `api_key`, `WireGuardClientConfig`
  defaults to enabled, and `DnsRecordConfig` has `enabled`, `priority`, `weight`
  and `port`. `SyncReport` has `warnings` and `uncertain`. Add them to struct
  literals.
- `unifi-cli --verify-ssl` also takes a value, as in `--verify-ssl=false`, and is
  on by default with an API key. An empty `UNIFI_VERIFY_SSL`, `UNIFI_SITE` or
  other text variable counts as unset. `vpn wireguard add-client` finds the only
  server by itself, takes `--address`, and no longer sends `--tunnel full` to the
  controller, where it would route all traffic to that client.
- **Breaking:** config files with an unknown key are refused, except in entries
  of `networks`, which can hold any field of the controller. A misspelled
  condition used to be dropped, which made its rule match more.
- **Breaking:** `to_model` of `NetworkConfig`, `FirewallRuleConfig`,
  `PortForwardConfig`, `TrafficRuleConfig` and `DhcpReservationConfig` returns a
  `Result`, and `NetworkConfig::vlan_enabled` and `SiteToSiteConfig::vpn_type`
  are options.
- **Breaking:** `ResourceKind` and `SyncAction` are `#[non_exhaustive]`, and
  `ResourceKind` has `DnsSettings`. Add a `_` arm where you match on them.
- **Breaking:** redirects are errors instead of being followed. If a controller
  redirects to another HTTPS address, the error names it.
- **Breaking:** `get_raw` and `get_raw_with_query` return an error for an
  unsuccessful status.
- `Debug` output of the VPN models leaves out keys and secrets.
- **Breaking:** `TrafficRule` follows the controller's shape. `schedule_days`,
  `schedule_start` and `schedule_end` are now `schedule`; `domains`,
  `ip_addresses`, `app_ids` and `app_category_ids` hold `TrafficDomain`,
  `TrafficAddress` and `TrafficAppId`; `BandwidthLimit` has `enabled`. The
  builder methods take the same arguments as before.
- **Breaking:** `DnsRecord` has `priority`, `weight`, `port` and `extra`,
  `WireGuardPeer` has `private_key`, `interface_ip`, `interface_ipv6` and
  `extra`, and `WireGuardServer` and `SiteVpn` have `extra`. Use the
  constructors instead of struct literals.
- **Breaking:** settings that the SDK can't store are refused instead of dropped:
  a disabled WireGuard peer, unless its record has a switch, local subnets of a
  site-to-site VPN, new OpenVPN site-to-site VPNs, and an address or key for an
  existing one, also if the config file doesn't name its type. WireGuard clients
  in a config file are now enabled unless it says otherwise.
- **Breaking:** `Protocol`, `FirewallAction`, `FirewallRuleset`,
  `FirewallGroupType`, `NetworkPurpose`, `PoeMode`, `DayOfWeek`, `IpsecMatch`,
  `DnsRecordType` and `SiteVpnType` are `#[non_exhaustive]` and have an `Other`
  variant for values the SDK does not know. Add a `_` arm where you match on
  them. They can no longer be cast to a number with `as`. Config files still
  reject unknown values, except for protocols.
- **Breaking:** `FirewallRule`, `FirewallGroup`, `PortForward`, `StaticRoute`,
  `PortOverride`, `TargetDevice`, `BandwidthLimit` and `ClientGroup` have an
  `extra` field that keeps the controller's other fields. Use the
  constructors, or add `extra: HashMap::new()` to struct literals.
- Exported configs refer to networks and firewall groups by name, and leave out
  VPN records, which hold private keys, from the networks section.
- **Breaking:** `UnifiError` is `#[non_exhaustive]`. Add a `_` arm where you
  match on it.
- **Breaking:** a status from 500 to 599 is a `UnifiError::ServerError` with the
  status, and no longer an `ApiError`. Its code isn't taken for an answer
  of the controller, such as that a record is missing, so nothing is written
  because of it.
- **Breaking:** `ApiError` and `ServerError` no longer have the text of a reply,
  because it can repeat private values. They have the codes that the SDK knows
  and the name of the refused field, if it was sent. Without a known code, the
  message is the meaning of the HTTP status, such as `Bad Gateway`, and a note
  that the reply is left out. To match an error:
  - A code of the private API, such as `api.err.InvalidValue`, is the first word of
    `ApiError::message`. There, `ApiError::code` is the HTTP status, or `error` for
    a refusal with status 200.
  - A code of the v2, official and Site Manager APIs is `ApiError::code`.
  - `ServerError` has only `status` and `message`. Match `status`.
- **Breaking:** a reply of the private API that has no return code, or one that
  is neither `ok` nor `error`, is no longer taken for a success. Nor is an error
  of the v2 API that comes with status 200. If the reply doesn't tell what
  happened, a write or deletion fails with `UnreadableReply`, and `sync` names
  the change as uncertain.
- Until 1.0.0, Auto Release proposes the next minor version for a breaking
  change, not a new major one.

### Fixed

- A path or ID that holds `..`, also in encoded form, or a full URL can't move a
  request to another part of the API or to another host, and `delete` reports a
  failure that the controller sends with status 200.
- **Breaking:** legacy firewall rules are refused on sites with the zone-based
  firewall, which includes every site from Network 11 on. An empty rule list
  there is an error instead of "no rules", so `diff` and `sync` no longer plan to
  create every rule again. If the controller's answers don't settle which
  firewall a site uses, nothing is written.
- `create_rule` retries a rule index of the old range (2000, 4000) as one of the
  current range (20000, 40000) when the controller refuses it, and
  `reorder_rules` keeps to the indexes that the rules already have.
- `get_events` and `get_alarms` read the system log, on as many pages as needed,
  on controllers without the event and alarm lists.
- `SiteService::list`, `get_stats` and `get_health`, and with it
  `unifi-cli status`, read the paths and shapes that controllers use.
- **Breaking:** `BackupService::download` returns an error for a binary file,
  which it used to return as damaged text. Use `download_bytes`.
- DNS records and traffic rules use the v2 API (`static-dns`,
  `trafficrules`), where controllers keep them. WireGuard servers and
  site-to-site VPNs are read from the network collection, and WireGuard peers
  from the v2 API. The earlier paths are not known to exist on any controller,
  and made `diff`, `sync` and `export` fail.
- `generate_wireguard_peer_config` writes the file itself instead of asking the
  controller for one.
- An unchanged export applies without a write, also with prune. An export fails
  if the controller has no such list, instead of saying that it is empty.
- **Breaking:** a rule that refers to a deleted network or group is refused until
  it is corrected.
- Records that a config file can't describe are left out of an export and never
  pruned, nor are records that the controller marks as not deletable.
- **Breaking:** a name that several networks or groups share is refused in a
  config file instead of being resolved to one of them. An export then writes the
  ID.
- `sync` no longer turns a VPN of the same name into a LAN.
- `sync` refuses to change a firewall rule with a condition that a config can't
  hold, such as an ICMP type or a gateway address, and a port forward whose
  source is a firewall group that it can't take away.
- **Breaking:** port forwards that are limited to nothing or to a firewall group,
  and rate limits without a rate, are refused. They were created without a limit.
- **Breaking:** a traffic rule's schedule without a day, which left the days as
  they were, and an empty list of domains, addresses or regions are refused.
- MAC addresses with dashes or capitals match, in config files and on the
  controller. **Breaking:** a config file with an invalid one is refused. A
  client that the controller has twice is not changed.
- An undo of a DHCP reservation gives the client its earlier name and network
  back, also if only one of the controller's two lookups returns them.
- DNS settings are written only if they differ, and are planned, reported and
  rolled back.
- A rollback refers to records that it creates again by their new ID, empties
  fields that an update added, lifts the limits that it gave a client group, and
  gives a known client whose reservation it removes its name and network back.
- `sync --prune` keeps networks and firewall groups that a rule which it leaves
  alone refers to, and those that a record of the file still refers to on the
  controller, such as the network of a reservation for which the file names none.
- **Breaking:** `sync` refuses a file with two DHCP reservations for the same MAC
  address, in any spelling.
- Of several records of one name, `sync` updates the one that has the most in
  common with the file, such as the public key, address, port or VLAN, and fails
  before any change if the file doesn't say which one to update or keep.
- `sync` refuses to change a WireGuard server whose name another server has too.
  An export leaves such servers and their peers out, with a warning.
- Requests that find the session expired at the same time share one sign-in, and
  a new sign-in no longer clears the session while others use it.
- `diff --prune` lists deletions, and an empty `UNIFI_API_KEY` counts as unset.
- `update_site_vpn` and `update_wireguard_server` no longer overwrite another
  network whose ID they are given.
- Route numbers sent as strings are read, and protocol spellings such as `006`
  are written back unchanged.
- `export` leaves out traffic rules that a config file can't describe. It used
  to write every rule as one for all traffic of all clients.
- One value that the SDK does not know no longer makes a whole list
  unreadable. This broke `NetworkService::list` on any site with a VPN client
  network, and the firewall list on sites with IPv6 rules. `vlan` and other
  numbers sent as `""` or as a string are read too.
- PoE passive 24 V is written as `pasv24`, and AAAA and CNAME records use
  their real type names. Config files with the earlier spellings still load.
- `DhcpService` lists only clients with a fixed IP instead of failing on the
  first client without one, and reservations, names, notes and groups are
  written to the client's ID instead of its MAC address.
- `diff` and `sync` compare only the settings that the config file sets, and
  an update keeps every other setting on the controller. A default that the
  file does not mention, such as DHCP, is no longer turned on.
- **Breaking:** `sync` reads and checks every section before it writes anything,
  and fails on a rule that names an unknown network or group. It used to drop the
  condition, which made the rule match all traffic.
- `sync --prune` no longer deletes WAN and VPN records as networks that the file
  leaves out, or firewall rules that a config file can't express. A file with a
  `vpn` section, even an empty one, still lets it delete site-to-site VPNs that
  the section doesn't list, except OpenVPN ones, which can't be created again.
- `SyncReport` holds only changes that the controller confirmed. Rolling back
  goes on after a step that fails, and creates a record again only if it is gone.
- `sync` pairs records that share a name, such as SRV records or port forwards,
  one to one. It used to compare them all with the last one, so that an
  unchanged export could overwrite one and prune another.
- `sync --prune` deletes networks, site-to-site VPNs and firewall groups after
  the records that may refer to them, and refuses a rule that refers to one it
  would delete.
- `sync --prune` keeps the network of a client whose DHCP reservation the
  controller sends only in part, and all networks if it doesn't say which one
  that is. An export looks up each client that the list tells too little of, also
  one without any sign of a reservation or block, because a prune would undo what
  is missing. It fails if the controller doesn't find such a client, says
  something else of it than the list, has a value that the SDK can't read, or
  tells only a part of its reservation.
- A record that the controller marks as not deletable in any other way than with
  `true` is never pruned. A VPN whose switch is neither on nor off is an error.
- A change to a client is refused if the controller answers the lookup of its MAC
  address with another client.
- `sync` refuses to change the DHCP reservation of a client if the controller
  leaves out what the client has, because an undo would clear it. A prune keeps
  such a reservation.
- `sync` writes VPNs before firewall and traffic rules, so a rule can refer to
  a new VPN, and one whose name a new VPN makes ambiguous is refused.
- `list_wireguard_peers_for_server` leaves out peers that name another server,
  and an export reads the peers of a server from this list, as `sync` does.
- **Breaking:** `RollbackAction` is `#[non_exhaustive]` and has `DeleteCreated`,
  for WireGuard peers and for records that the controller created without sending
  their ID. A rollback looks for such a peer by its key and name, never takes one
  that was there before for it, and returns an error for what it can't delete. It
  also covers a change whose reply couldn't be read. A peer that it creates again
  keeps its tunnel addresses and routes. Only a new peer gets an address from
  `allowed_ips`.
- **Breaking:** a write that the controller accepted with a reply that can't be
  read, or that lacks the record, fails with `UnifiError::UnreadableReply`
  instead of `InvalidResponse`, because the change may be made.
- `VpnService::get_wireguard_peer` looks up the peer's server if the list of all
  peers leaves it out, so that the peer can be changed and deleted.
- `Debug` output hides passwords, keys and tokens in the client's session, in
  networks, connection settings, VPN and network config types and rollback
  actions, and in the fields of any record that the SDK has no name for. It also
  hides the texts of DNS records and the codes of vouchers.
- Writes to UniFi OS consoles send the CSRF token that the console expects. It
  is read from the login header or from the claim inside the `TOKEN` cookie,
  and follows the console's `X-Updated-CSRF-Token` rotation. The SDK used to
  send the whole cookie.
- No password is sent if the controller answers its detection with status 429 or
  a server error.
- Consoles that answer the login probe with a status other than 405 or 404 are
  no longer taken for classic controllers.
- `delete` reports errors and expired sessions like the other methods, and
  `logout` sends the session it ends.
- `DeviceService::set_poe_mode` and `configure_port` no longer erase settings
  on other switch ports. The controller replaces the whole `port_overrides`
  list on each write, and the SDK used to send back only the five fields it
  models, dropping tagged VLANs, 802.1X, storm control, speed, aggregation and
  mirroring from every overridden port. If you changed ports with an earlier
  version, compare the switch's port settings with a controller backup.

## [0.7.13] - 2026-11-22

### Changed

- Replaced the internal Chrono clock with `time`. Public `Timeframe` values
  and the traffic API still use signed 64-bit Unix seconds. Custom ranges
  preserve both endpoints across the full `i64` range, and rolling ranges
  retain their whole-second precision. Existing SDK callers require no
  migration. The internal clock can represent the previous clock's date range.

## [0.7.7] - 2026-10-21

### Changed

- `docker.yml` reads the `DOCKERHUB_*` secrets only when the
  `RUST_TEMPLATE_PUBLISH_DOCKERHUB` variable is `true`; with it unset or
  `false` (the default) no step logs in to Docker Hub or reads its secrets,
  and only GHCR tags are generated. When it is `true`, the sign job also
  signs the Docker Hub reference keylessly with the same identity as GHCR.
  The README's "Container image" section describes how to turn Docker Hub
  publishing back on.

### Fixed

- `release.yml` writes the Windows archive's `.sha256` file with an LF line
  ending, like the Unix archives' files. The `0.7.6`
  `unifi-cli-windows-amd64.zip.sha256` asset ends in CRLF, so
  `shasum -a 256 -c` and `sha256sum -c` report the archive as missing; check
  it with `tr -d '\r' < unifi-cli-windows-amd64.zip.sha256 | shasum -a 256 -c`
  (the hash itself is correct).

## [0.7.6] - 2026-10-06

### Notes

- `0.7.6` is the first crates.io release since `0.5.4`, and the first
  published with trusted publishing (release run 37514948389 at `f71b0e9`).
  crates.io has no `0.6.x` or `0.7.0`-`0.7.5` versions.

### Added

- `release.yml` and `auto-release.yml` accept a `dry_run` dispatch input.
  A release dry run builds the binaries, SBOM, crate package
  (`cargo publish --dry-run`) and container image without creating a tag or
  GitHub Release, uploading assets, publishing the crate or pushing images.

### Changed

- The package version in `Cargo.toml` is aligned with the existing `v0.7.5`
  tag, so the next automated release is `0.7.6` or later instead of a
  `0.5.x`/`0.6.x` version that would sort below the latest tag.
- `release.yml` no longer rewrites `Cargo.toml` before packaging. A release
  now fails before any tag or GitHub Release is created when the requested
  version differs from the manifest version.
- `release.yml` keeps the notes auto-release already wrote on an existing
  GitHub Release, creates a missing tag at the commit it builds, and refuses
  to release an existing tag that points at a different commit.
- A failed crates.io publish now fails the `release.yml` run instead of being
  ignored. Versions with a `-` pre-release suffix are still never published
  to crates.io.
- `release.yml` publishes to crates.io with trusted publishing (OIDC) instead
  of a long-lived registry token secret: the publish job runs in the
  `crates-io` environment and `rust-lang/crates-io-auth-action` exchanges the
  job's GitHub identity for a short-lived token. A release whose version is
  already on crates.io skips the publish instead of failing, and dry runs
  request no token. The workflow token is read-only except where a job writes
  the GitHub Release.
- `release.yml` no longer has a `source_ref` dispatch input. Every job builds
  the commit the run was started on: the pushed tag, or the branch or tag
  picked with `gh workflow run release.yml --ref <ref>`. To rebuild an
  existing tag, dispatch on that tag. Auto Release already dispatches on the
  new tag and never passed the input.
- `auto-release.yml` uses the `ThreatFlux/github_actions` reusable release
  workflow at `v0.7.7`. It stops a release whose `Cargo.toml` version is
  lower than the latest release tag before anything is written, and its dry
  run never dispatches the downstream release workflows.
- Auto Release pushes the release commit and tag with a
  `threatflux-automation` GitHub App installation token
  (`TF_AUTOMATION_APP_ID` organization variable and
  `TF_AUTOMATION_APP_PRIVATE_KEY` organization secret) instead of
  `GITHUB_TOKEN`. The App-pushed tag starts `release.yml` and `docker.yml`
  through their `push: tags` triggers, so Auto Release no longer dispatches
  them as well and each runs once per release. The release commit on `main`
  now also runs CI and Security. `docker.yml` skips the branch push of a
  `chore: release v*` commit because the tag run for that same commit
  publishes its version, commit SHA and `latest` image tags, so two builds of
  one commit no longer race for those tags. The `main` image tag therefore
  stays on the last non-release commit. When neither the variable nor the
  secret is available, Auto Release falls back to `GITHUB_TOKEN` and
  dispatches both workflows on the new tag as before.
- The container image moves off Debian 12 (bookworm). It builds on
  `rust:1.99.0-trixie` and runs on `gcr.io/distroless/cc-debian13:nonroot`,
  both pinned by digest. The runtime image has no shell or package manager,
  runs as the distroless `nonroot` user (UID/GID 65532 instead of the former
  `app` user, UID 1000) with `/data` as its working directory, and keeps
  `tini` as PID 1, the `--version` health check, the CycloneDX SBOM at
  `/usr/share/doc/app/sbom.cdx.json` and the `linux/amd64` and `linux/arm64`
  platforms. `unifi-cli` is also on `PATH` next to `/usr/local/bin/app`.

## [0.7.5]

### Notes

- The `v0.7.5` tag and GitHub Release were created from a commit whose
  `Cargo.toml` still declared `0.5.4`, and the crates.io publish for that
  release failed. crates.io therefore has no `0.6.x` or `0.7.x` versions;
  the release after `0.5.4` on crates.io is the next automated release.
