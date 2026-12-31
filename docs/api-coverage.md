# API coverage and compatibility

This document describes the public surface implemented by this repository. It
does not promise that every operation is available on every UniFi controller,
UniFi Network application version, firmware release, site, or account.

The SDK is unofficial. The `official` and `site_manager` modules use APIs that
Ubiquiti documents; the typed services use observed or reverse-engineered
controller APIs. Ubiquiti can change either independently of this crate.

## Core client

| Area | Implemented behavior | Boundary |
| ---- | -------------------- | -------- |
| Connection | HTTPS is assumed when the host has no scheme; a reqwest request timeout is configured | The SDK does not accept a caller-built reqwest client or expose proxy configuration |
| Authentication | API key; username/password login against UniFi OS or classic endpoints, with an optional two-factor code | No OAuth or SSO flow is implemented. A two-factor code works once, so such a client can't renew its session |
| Controller routing | A GET to `/api/auth/login` returning 405 selects UniFi OS and 404 selects classic routing; otherwise the root page decides | This is a heuristic, not controller/version negotiation |
| Session data | Set-Cookie values and the CSRF token, from a header or the session token's claim, are collected and sent on later calls | There is no persistent cookie jar across client instances |
| Low-level requests | `request` for the site, v2, application and official paths; typed GET, query GET, POST, PUT, DELETE, and command helpers; raw GET and file downloads | Endpoint paths and payloads remain controller-version-sensitive |
| Errors | `UnifiError`, `Result<T>`, API envelope parsing, rate-limit metadata, and retry/auth classifiers | The classifiers do not execute retries |

### Session expiration

Every request marks the in-memory session unauthenticated when it receives 401
and returns `UnifiError::SessionExpired`. The failed request is not replayed.
If the caller retries, `ensure_authenticated` logs in before that next request.
With an API key there is no session, and 401 is
`UnifiError::AuthenticationFailed`.

The SDK has no retry or backoff loop. Blindly replaying a mutation can duplicate
an operation when the controller applied it before the response was lost.

## Official Network API

`official::NetworkApi` covers the operations that Ubiquiti documents for release
11.1.65 of the Network application, either on the controller or through the
Site Manager API's cloud connector. It needs an API key.

| Area | Operations |
| ---- | ---------- |
| Application | Version, sites, countries, DPI applications and categories, pending devices |
| Devices | List, details, adopt, remove, restart, port power cycle, latest statistics, tags |
| Clients | List, details, guest authorization |
| Networks | CRUD, forced delete, references |
| WiFi | CRUD, forced delete |
| Hotspot | Vouchers and guests, also by filter; personal WiFi passwords |
| Firewall | Zone CRUD, policy CRUD, logging, ordering |
| ACL rules | CRUD, ordering |
| DNS policies | CRUD for A, AAAA, CNAME, MX, TXT and SRV records and forwarded domains |
| Traffic matching lists | CRUD |
| Switching | LAGs, MC-LAG domains and switch stacks, read-only |
| Reference | WANs, VPN servers, site-to-site tunnels, RADIUS profiles |

Lists take the API's `offset`, `limit` and `filter`. `list_all` reads every page
and fails if the pages don't add up. An update replaces the resource, so read it
first; fields that the SDK does not model are kept in `extra` and sent back.

Some shapes are less certain than the rest, because the documentation at hand
does not show them in full: link aggregation, MC-LAG and stack details are
returned with their fields in `extra`, the request for a personal WiFi password
is plain JSON, and the `type` values of domain and MAC address filters are
inferred.

## Site Manager API

`site_manager::SiteManagerClient` reads hosts, sites, devices, internet metrics
and SD-WAN configurations from `api.ui.com`, and passes requests on to a console
with `console_request`.

## Not covered

Live events over WebSocket, the Protect, Access, Mobility and InnerSpace APIs,
NAT rules, and zone-based firewall policies in declarative configuration.

## Typed services

All service modules are public and compile regardless of Cargo service-name
features.

| Service | Source-derived capability groups |
| ------- | -------------------------------- |
| `NetworkService` | List/lookup, CRUD, corporate/guest/VLAN creation, enablement, DHCP, DNS, and custom fields |
| `FirewallService` | Group CRUD and membership; legacy rule CRUD, ruleset filtering, ordering, enablement and helper rules; detection of the zone-based firewall |
| `PortForwardService` | CRUD, enablement, TCP/UDP helpers, restrictions, destinations, and WAN ports |
| `ClientService` | Client lookup/filtering, block/unblock, kick, guest authorization, names/notes, fixed IPs, groups, and stats |
| `DeviceService` | Device lookup/filtering, adoption/forget, restart/provision, upgrades, naming, disablement, LEDs, ports, and PoE |
| `DhcpService` | Reservation CRUD/helpers and lease lookup |
| `DnsService` | CRUD/helpers for records of all types, settings, upstream servers, and filtering |
| `TrafficService` | Rule CRUD, enablement, domain/IP blocks, client rate limits, traffic stats, and DPI stats |
| `VpnService` | WireGuard server/peer CRUD, site-to-site VPN CRUD, status, and generated peer configs |
| `RoutingService` | Static-route CRUD/helpers, route-table lookup, and route searches |
| `BackupService` | Backup lifecycle, download/restore, latest backup, settings, config export, and pruning |
| `SiteService` | Site CRUD/lookup, health, stats, system information, events, alarms, system log, DPI, and provisioning |

Three limits come from the controllers:

- A site with the zone-based firewall, which includes every site from Network 11
  on, has no legacy rules. `FirewallService` returns
  `UnifiError::NotSupported` for them there, also when the rule list is empty.
- Events and alarms are gone from recent releases. `get_events` and
  `get_alarms` then return entries of the system log, which have other fields.
- WireGuard peers have no switch, and no field is known for the local subnets of
  a site-to-site VPN. Both are refused instead of dropped.

The public model types are re-exported from the crate root. Some service methods
return `serde_json::Value` where the controller response does not have a
stable typed model.

## Declarative configuration and sync

`load_config` accepts YAML or JSON and substitutes `${NAME}` in string
values. The sync engine supports these resource kinds:

- Networks
- Firewall groups and rules
- Port forwards
- Traffic rules
- WireGuard servers and peers
- Site-to-site VPNs
- DHCP reservations
- DNS records
- DNS settings (upstream servers and filtering)
- Client groups and blocked clients

Only settings that the file contains are compared, and an update keeps the
others. Switches such as `igmp_snooping` are off if the file leaves them out.

An export holds LAN and WAN networks in `networks`, and WireGuard and
site-to-site VPNs in `vpn`. It can contain secrets, such as pre-shared keys and
the password of an internet connection. Applied to the same site, an unchanged
export writes nothing. What a network has no setting for in the file, such as
being switched off, is exported under the controller's name for it, so that a
network that is created from the file has it too.

An export fails if a list can't be read, also on an old release that doesn't
have it. An empty section would let a later prune delete the records. For the same
reason it looks up each client whose record in the list doesn't say whether it has
a reservation and is blocked. That is a request for each such client, up to eight
at a time. The export fails if the client isn't found, if the two answers differ,
if one has a value that it can't read, or if they tell only a part of a
reservation.

These are left out of an export, with a warning, because a file can't describe
them, and they are never pruned:

- firewall rules with an ICMP type, an IPsec match, an excepted protocol or a
  gateway address in place of a network, and rules of the IPv6 rulesets
- port forwards whose source is a firewall group, or an address that is stored
  but turned off, those for only some of the site's internet addresses, and
  those with a limit in a form that the SDK doesn't recognize
- traffic rules with ports, several targets or other schedules
- records of a type or action that the SDK does not know

WAN and VPN client networks, records that the controller marks as not deletable,
and OpenVPN site-to-site VPNs, which an undo could not create again, are never
pruned either. A network or firewall group stays as long as a record that isn't
pruned refers to it, also if the file doesn't mention that reference.
`SyncReport::warnings` names each record that a prune leaves in place although
its section of the file doesn't have it, with the reason.

`sync::diff` performs controller reads and computes changes without writes. To
plan a prune too, use `sync::apply` with `dry_run` and `prune`.
`sync::apply` can create, update, block/unblock, and optionally prune
resources. A `SyncReport` records inverse actions and exposes `rollback`,
but apply and rollback are not transactions: either can partially complete.
A deleted record that a rollback restores gets a new ID. Rules that the rollback
restores refer to it, but other records that held the old ID do not. A rollback
empties the fields that an update added, except for numbers other than the limits
of a client group, because no empty value is known for them.

A controller can accept a change and not say what it stored:

- **A reply without a record**, such as an empty list, counts as success for
  updates of DNS records, traffic rules and WireGuard peers, for new WireGuard
  peers, for blocked clients and for deletions. `sync` lists the change and goes
  on. Any other new or updated record has to come back, or `sync` stops with
  `UnifiError::UnreadableReply`.
- **A reply that can't be read**, such as a web page instead of JSON or one with an
  unknown or missing return code, stops `sync` with the same error, whatever the
  change was.

After `UnreadableReply`, the change may be made or not. It isn't in
`SyncReport::changes` but in `SyncReport::uncertain`, and the last entry of
`SyncReport::rollback` undoes it, so look at both, not only at the changes, before
you run `sync` again or roll back. If the request got no reply, for example
because of a timeout, or `ServerError`, for a status such as 502, the controller
may have made the change too. It is then in `uncertain`, but `rollback` can't undo
it. After any other error, the change that failed is in none of them.

`sync::apply_into` keeps the report, and `sync::apply` returns only the error. Each
call of `apply_into` needs a new report and refuses one that has entries, so the
report of a failed call stays as it is for a rollback.

A rollback can't delete a new record whose ID the controller didn't send. It
returns an error, and the record has to be removed by hand if it exists. A DHCP
reservation is found by its MAC address, and a new WireGuard peer by its key and
name. The peer stays too, with an error, unless the server's list can be read and
has exactly one such peer.

Both functions plan every section before they write, so a missing name or an
unreadable section changes nothing. Always inspect a diff and test against a
non-production site.

`sync::export_config` exports the resource groups implemented by the sync
engine, and `sync::export_with_warnings` also returns what it left out. It is
not a byte-for-byte backup of every controller setting; use `BackupService` for
the controller backup endpoints.

## What the tests establish

The default test suite covers models, configuration and sync logic, and runs the
clients and services against a local HTTP server. That server answers in the
form that Ubiquiti's documentation or, for undocumented endpoints, other clients
describe. It shows that requests and replies have that form, not that a given
controller accepts them.

The `integration-tests` Cargo feature enables three ignored tests requiring a
real controller:

1. A smoke test for system information, site lookup, and controller detection.
2. A network VLAN create/read/delete lifecycle.
3. A firewall address-group create/read/delete lifecycle.

Those tests validate the configured controller only. The repository does not
currently publish a tested matrix for UDM models, Cloud Keys, self-hosted
controllers, UniFi Network versions, or firmware versions.

## Explicit non-guarantees

- This is not an official Ubiquiti SDK or API compatibility contract.
- Implemented operations are not proof of availability on a particular
  controller or account.
- There is no SDK-level automatic request replay, exponential backoff, or
  idempotency-key support.
- There is no compile-time service reduction from the service-name Cargo
  features.
- There is no API schema discovery or version negotiation.

For runtime behavior and production safeguards, see
[configuration and security](configuration.md).
