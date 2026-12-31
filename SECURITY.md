# Security policy

localdns is a personal project and not a paid product. It comes without any
warranty, support or promise of fixes. **Security is the responsibility of whoever
uses it.**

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
- **Forged answers over plain UDP.** Questions use a random source port, number and
  letter case. TCP settles it if the case does not match.
- **Unrelated records in an answer.** They are removed.
- **Redirects.** DNS over HTTPS never follows them. Block lists only do so to
  another encrypted address.
- **DNS rebinding.** Private addresses are removed from public names, in A, AAAA,
  HTTPS and SVCB records, except for domains in `rebind.allow`.

## What it does not protect against

- **A dishonest upstream, by default.** It could change answers. `localdns dnssec on`
  prevents that for signed domains, by checking every signature from the DNS root
  down. For domains that are not signed, which are many, nobody can check. The
  validator is part of this project and has not been reviewed by others.
- **What the upstream sees.** It knows which names you look up. Tor hides who asks.
- **Other programs on this computer.** They can query the resolver and read
  `/stats` and `/metrics`. If you use Redis without a password, they can also
  change cached answers; localdns logs a warning.
- **Someone with root on this computer.** They can read the saved cache, which shows
  which sites were visited. Turn it off with `cache.file: none`.

## Tor in the installer

The downloaded installer includes Tor's network program from the Tor Project, with
its checksum pinned in `desktop/package/tor.version`. A weekly check compares it with
the latest version and verifies the signature of new ones. A fix reaches you only when
you install an update of localdns: use **Check for Updates…**.
