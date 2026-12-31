# Security policy

## Supported versions

| Version or channel | Supported |
| ------------------ | --------- |
| Latest published release | Yes |
| `main` | Development; security fixes may not be released yet |
| Older releases | No |

Security fixes target the latest published release and current development
branch. Upgrade to the latest release before requesting a backport.

## Reporting a vulnerability

Do not report security vulnerabilities through public GitHub issues.

Open a private report through the repository's
[GitHub Security Advisories](https://github.com/ThreatFlux/threatflux-unifi-sdk/security/advisories).

Include:

- The vulnerability type and impact
- Affected release, commit, and source paths
- Reproduction steps
- A minimal proof of concept when safe
- Any known mitigations

## Response targets

- Initial response: within 48 hours
- Status update: within 5 business days
- Resolution target: within 90 days

These are targets, not disclosure deadlines. Coordinate public disclosure with
the maintainers.

## Deployment security

Whether TLS certificates are verified by default depends on how a connection is
configured:

- **Off:** `UnifiConfig::new`, for a username and password, and the `unifi`
  section of a declarative file, also one with an API key. Turn it on with
  `.with_verify_ssl(true)` or `verify_ssl: true`.
- **On:** `UnifiConfig::for_api_key`, and `SiteManagerClient` always.
- **`unifi-cli` options:** on with an API key and off otherwise, unless
  `--verify-ssl` or `UNIFI_VERIFY_SSL` says so.

Production deployments should enable verification whenever a trusted
controller certificate or certificate authority can be configured. If
compatibility forces you to leave it off, isolate the management network and
explicitly accept and mitigate the resulting man-in-the-middle risk. See
[configuration and security](docs/configuration.md) for the exact behavior.

`Debug` output of `UnifiConfig` replaces the password with a placeholder, but
the field itself is a public `String`, so do not log it. Use a least-privilege
controller account, keep credentials in a secret manager, and restrict
management-interface access.

## Safe harbor

We consider security research conducted in good faith to be authorized. We will
not pursue legal action against researchers who:

- Make good-faith efforts to avoid privacy violations
- Avoid data destruction or service disruption
- Report vulnerabilities promptly
- Allow reasonable remediation time before disclosure
