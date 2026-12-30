# Security policy

## Reporting a vulnerability

Please report it privately through
[GitHub security advisories](https://github.com/bithubakkount/dns/security/advisories/new),
not in a public issue. Include the version, the configuration, and steps to
reproduce it. Only the latest release gets fixes.

## What localdns protects against

- **Eavesdropping and tampering between you and the upstream.** The default
  upstreams use DNS over HTTPS with certificate checks.
- **Use by strangers.** It listens on loopback and only answers this computer
  unless both `listen` and `acl` are changed.
- **Silent bypass of a proxy.** With `socks5_proxy` set, lookups fail when the
  proxy is down, and transports that would skip the proxy are rejected.

- **A compromise of localdns itself.** Root is only used to open port 53. Then it
  becomes `nobody`, permanently, before reading any packet.
- **DNS rebinding.** Private addresses are removed from public names, in A, AAAA,
  HTTPS and SVCB records, except for domains in `rebind.allow`.

## What it does not protect against

- **A dishonest upstream.** localdns does not validate DNSSEC itself. It relies on
  an upstream that does, over an encrypted and authenticated connection, and
  `localdns doctor` tests that the upstream rejects forged signatures.
- **Other programs on this computer.** They can query the resolver and read
  `/stats` and `/metrics`. If you use Redis without a password, they can also
  change cached answers; localdns logs a warning.
- **Someone with root on this computer.** They can read the saved cache, which shows
  which sites were visited. Turn it off with `cache.file: none`.
