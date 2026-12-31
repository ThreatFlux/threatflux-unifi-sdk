# `unifi-cli` guide

The crate packages a binary named `unifi-cli`. The CLI is a consumer of the
SDK; its environment-variable behavior is not implicit library behavior.

## Installation

```bash
cargo install --locked threatflux-unifi-sdk
unifi-cli --help
```

To run the checkout instead:

```bash
cargo run --locked --bin unifi-cli -- --help
```

## Secure connection setup

Connection-based commands accept `--host`, `--api-key`, `--username`,
`--password`, `--site`, `--verify-ssl`, and `--timeout-secs`. The equivalent
environment variables are shown below. The flags go before the command, as in
`unifi-cli --host unifi.example.net status`.

```bash
export UNIFI_HOST=unifi.example.net
export UNIFI_API_KEY='retrieve-this-from-a-secret-manager'
export UNIFI_SITE=default
export UNIFI_VERIFY_SSL=true
export UNIFI_TIMEOUT=30
```

Set `UNIFI_USERNAME` and `UNIFI_PASSWORD` instead of `UNIFI_API_KEY` to sign in
with an account. An empty `UNIFI_API_KEY` counts as unset. `--two-factor-code`
adds a code if the account needs one.

TLS verification defaults to true with an API key and to false otherwise. Always
set `UNIFI_VERIFY_SSL=true` in production after configuring a trusted controller
certificate. Prefer an environment/secret injection mechanism over
`--password` and `--api-key`, which can be retained in shell history or process metadata.

## Commands

| Command | Purpose |
| ------- | ------- |
| `status` | Show controller health and system information |
| `export [--format FORMAT]` | Export the sync engine's declarative resource groups as YAML or JSON |
| `clients list` / `clients active` | List known or online clients |
| `clients block MAC` / `clients unblock MAC` | Change client blocking state |
| `devices list` | List managed devices |
| `devices restart MAC` | Restart a device |
| `devices upgrade-all` | Request upgrades for every device reported as upgradable |
| `vpn status` | Show VPN status |
| `vpn wireguard list-clients` | List WireGuard peers |
| `vpn wireguard add-client` | Add a WireGuard peer |
| `firewall list-zones` | List zones of the zone-based firewall; needs an API key |
| `firewall list-policies` | List policies of the zone-based firewall; needs an API key |
| `firewall list-rules` | List legacy firewall rules, optionally filtered by ruleset |
| `firewall add-rule` | Add a basic legacy firewall rule |
| `wifi list` | List WiFi networks; needs an API key |
| `port-forward list` | List port-forward rules |
| `port-forward add` | Add a port-forward rule |
| `traffic stats HOURS` | Query traffic statistics for the requested period |

Use `unifi-cli COMMAND --help` for exact arguments and accepted enum values.
Commands that mutate controllers are not automatically retried.

## Declarative diff and sync

`diff` and `sync` get their connection settings from the `unifi` section
of the supplied YAML/JSON file. They do not use the CLI's global connection
arguments.

```bash
export UNIFI_HOST=unifi.example.net
export UNIFI_USERNAME=automation
export UNIFI_PASSWORD='retrieve-this-from-a-secret-manager'

unifi-cli diff --config config/unifi.example.yaml
unifi-cli sync --config config/unifi.example.yaml --dry-run
```

Each line of a plan has the action, the kind of record and its name. What tells
it from others of that name follows in brackets, such as the ruleset of a firewall
rule or the VLAN of a network. A record that is on the controller also has its ID
there:

```text
Create FirewallRule: Block cameras (LAN_IN)
Update PortForward: web (443/tcp, ID 65a1b2c3d4e5f60718293a4b)
Create DnsRecord: example.com (TXT, 2 of 2 in the config)
```

The text of a TXT record is never printed, because it can be a private token. An
error of the controller therefore shows only the codes that the SDK knows and the
name of the refused field. The rest of the reply can repeat what was sent. New records that nothing else tells
apart have their place among those in the file.

`diff --prune` and `sync --dry-run --prune` also list what a prune would delete.
With `--prune`, `diff` and `sync` print a warning on standard error for each
record that the file leaves out and that stays all the same, with the reason. A
plan without changes but with warnings doesn't mean that the site matches the
file:

```text
warning: Network "Old lab" (VLAN 30, ID 65a1b2c3d4e5f60718293a4c) not deleted: a client or another record that stays uses it
```

After reviewing the plan, omit `--dry-run` to apply it:

```bash
unifi-cli sync --config config/unifi.example.yaml
```

If `sync` fails, it says on standard error how far it got, before the error:

| Line starts with | Meaning |
| ---------------- | ------- |
| `planned, not applied` | A dry run got this far. Nothing was changed. |
| `applied before the error` | The change was made and stays in place. |
| `uncertain` | The reply to this change couldn't be read, never came or was a server error such as 502, so the controller may have made it. Check that record there before you run `sync` again. |
| `nothing was applied` | The site is as it was. |

`--prune` allows deletion of supported resource types that are present on the
controller but absent from the desired configuration. It is disabled by
default. Test prune behavior on a non-production site and keep a controller
backup.

The declarative loader substitutes `${NAME}` inside string values. Missing
variables remain literal, so validate the required environment before running
a command.

## Operational notes

- `devices upgrade-all`, firewall changes, VPN changes, and sync/prune can
  disrupt network service.
- A command that receives an uncertain response may have been applied by the
  controller; reconcile state before rerunning it.
- Export covers the sync engine's modeled resource groups, not every controller
  setting and not a controller backup archive. It names what it leaves out on
  standard error.
- Controller endpoints can change across UniFi Network and firmware versions.

For all configuration fields and session behavior, see
[configuration and security](configuration.md). For service and integration
test coverage, see [API coverage](api-coverage.md).
