**Donate Bitcoin:** `bc1qe4cqw40y9uyaa666kk2ntga4a4hj32628ttgj5`

*THIS IS A PERSONAL PROJECT THAT IS PUBLICLY VISIBLE. IT HAS NO INDUSTRY OR PEER
REVIEW AND HAS RECEIVED NO OUTSIDE CONTRIBUTIONS. IT IS INTENDED FOR MY PERSONAL
USE ON A LOCAL MACHINE THAT I OWN. THE CODE AND THIS README ARE WRITTEN BY AI, AND
THE README READS LIKE AI WRITING FOR AI. I JUST SAY "AI, BUILD ME SOMETHING". USE AT
YOUR OWN RISK.*

**This is not a paid product, and it comes without any warranty. Security is the
responsibility of whoever uses it**, including checking whether it is right for them
and installing updates.

**Not open source.** All rights reserved. Using it needs permission: see
[LICENSE](LICENSE).

# localdns

A small DNS resolver that runs on your own computer. It remembers answers, so
repeated lookups take well under a millisecond, and it encrypts the lookups that
do go out. Made for macOS, and also runs on Linux.

- A cache that survives restarts
- Serves a just-expired answer immediately while refreshing it
- DNS over HTTPS (default), DNS over TLS, TCP or UDP, with failover
- Blocks ads and trackers, if you want it to
- Keeps answering from memory when your connection or provider fails
- Checks DNSSEC signatures itself, if you want it to
- Your own names for machines at home, and separate servers for a VPN
- Optional: everything through Tor, chosen with one command
- A small Mac app to switch it on and off, use Tor, and manage block lists
- `localdns doctor` tells you whether it really works

## Download

[<img src="docs/download.svg" alt="Download for Mac" width="260">](https://github.com/bithubakkount/dns/releases/latest/download/localdns.pkg)

For macOS 13 or newer, on Apple and Intel Macs. No Terminal needed:

1. Open the downloaded `localdns.pkg`. macOS says that it cannot check it, because
   it is not signed with a paid Apple membership. Click **Done**.
2. Open **System Settings → Privacy & Security**, scroll down, and click **Open
   Anyway** next to `localdns.pkg`.
3. Follow the installer. It asks for your password once. localdns then appears as a
   signpost in the menu bar.

In the app, the **localdns** menu next to the Apple menu has **Check for Updates…**
and **Uninstall localdns…**. The installer
includes Tor's network program, not Tor Browser. It does nothing unless you click
**Install Tor…** in the app, and even then it stays off until you turn on **Send
lookups through Tor**. If you do not want Tor, ignore it.

## Try it

These steps are for the owner and people with permission.

This needs no root and changes nothing on your system.

```bash
brew install go
git clone https://github.com/bithubakkount/dns localdns && cd localdns
make try
```

In a second terminal, ask twice. The second answer should report 0 or 1 msec:

```bash
dig @127.0.0.1 -p 5300 example.com
dig @127.0.0.1 -p 5300 example.com
```

## Use it for real (macOS)

From the cloned folder, to build it yourself:

```bash
sh scripts/install-macos.sh
```

It builds localdns, asks about Tor and ad blocking, starts it now and at every boot,
points your current connection at it, and runs `localdns doctor`. It changes
your DNS settings only once localdns is answering.

- Update: `git pull && sh scripts/install-macos.sh`
- Remove: **Uninstall localdns…** in the app's menu, or `sudo localdns uninstall`. It
  puts your previous DNS servers back. `sh scripts/uninstall.sh` keeps your settings.

### The app

The installer puts **localdns** in your Applications folder. It switches localdns
on and off, turns Tor and ad blocking on and off, manages block lists, sets how
long answers are kept, and shows how lookups were answered and what localdns
itself uses. Every change asks for your password, because it affects the whole Mac.

Closing the window leaves an icon in the menu bar. Its menu shows
whether localdns is on and has switches for localdns, Tor, ad blocking and DNSSEC.
**More…** opens the window again. The list of websites is in a
drawer on the right, and Settings has a light and a dark mode.

The same from Terminal:

```bash
sudo localdns stop               # back to your previous DNS servers
sudo localdns start              # or, for one connection: start "Ethernet"
sudo localdns tor on             # or off
sudo localdns block on           # or off
sudo localdns lists add https://example.com/list.txt     # or remove
sudo localdns restart            # apply the changes
sudo localdns remember 1h        # keep answers at least this long
sudo localdns forget             # clear all remembered answers
localdns usage                   # memory, processor, disk, internet, and lookup time with and without Tor
localdns activity                # what was answered from memory, blocked, sent out
localdns status
```

There is also a Homebrew formula in this repository. The installer is safer,
because Homebrew's folders can be changed by any program you run.

**Browsers can skip it.** If "secure DNS" is on in Chrome or "DNS over HTTPS" in
Firefox, the browser may ask its own server instead. Turn that off to use
localdns. A VPN may also bring its own DNS.

## How a lookup works

```mermaid
flowchart TD
    A["A program asks for the address of a name"] --> B{"One of your own names,<br/>or only valid at home?"}
    B -- yes --> Z["Answer"]
    B -- no --> C{"On a block list?"}
    C -- yes --> X["Answer that leads nowhere"]
    C -- no --> D{"In memory and<br/>not expired?"}
    D -- "yes: nothing is sent" --> Z
    D -- no --> E{"Tor on?"}
    E -- yes --> T["Tor"] --> P["DNS provider<br/>(DNS over HTTPS)"]
    E -- "no: direct, encrypted" --> P
    P --> F["Check the answer: signatures (DNSSEC, if on),<br/>unrelated records, private addresses"]
    F -- wrong --> S["Error"]
    F -- fine --> M["Remember it for at least an hour"] --> Z
    M -. "every 5 minutes, and when stopping" .-> K[("File, for the<br/>next start")]
    K -. "at the start" .-> D
```

Not in the picture: an answer that has just expired, or that is left from before a
restart, is used at once and refreshed in the background. If no provider can be
reached, answers up to a day past their time are used.

## Is it working?

`localdns doctor` tests each step and says what to do about a failure:

1. Can the upstream servers be reached?
2. Is localdns running?
3. Does it resolve, and does the second lookup come from the cache?
4. Is this computer using it?

While it runs:

| Address | Shows |
| --- | --- |
| http://127.0.0.1:8053/stats | hit rate, failures, health of each upstream |
| http://127.0.0.1:8053/health | overall state, including Redis |
| http://127.0.0.1:8053/ready | 200 when accepting queries, otherwise 503 |
| http://127.0.0.1:8053/live | the process is up |
| http://127.0.0.1:8053/metrics | Prometheus metrics |

Failing upstreams are logged, on macOS in `/var/log/localdns.log`.

## Configuration

The installer puts it in `/etc/localdns/localdns.yaml`. Every setting is
optional; [configs/localdns.yaml](configs/localdns.yaml) lists them. After a
change, check it and restart:

```bash
localdns --check-config
sudo localdns restart
```

### Your own names

```yaml
records:
  nas.home.arpa:
    A: [192.168.1.10]
  files.home.arpa:
    CNAME: [nas.home.arpa]
```

Types: A, AAAA, CNAME and TXT. **Do not use `.local`.** macOS sends those names
to Bonjour and never asks a DNS server, so `dig` finds them but nothing else
does. `home.arpa` is reserved for this purpose.

### Blocking ads and trackers

```bash
sudo localdns block on      # or off; then restart as above
```

This uses the [StevenBlack list](https://github.com/StevenBlack/hosts), refreshed
daily. Subdomains are covered, and so are trackers hiding behind an alias. It
cannot block ads that come from the same address as the content, as on YouTube.
If a site breaks, add its domain to `blocking.allow`. Add other lists with
`sudo localdns lists add`, and single domains under `blocking.block`.

### A VPN or router with its own names

```yaml
forward:
  corp.example: [10.0.0.1]
  lan: [192.168.1.1]
```

Names that only make sense at home (`.local`, `.lan`, `.internal`, `home.arpa` and
private reverse lookups) are never sent to a public server.

### Upstream servers

```yaml
upstreams:
  servers:
    - https://1.1.1.1/dns-query            # DNS over HTTPS
    - tls://9.9.9.9#dns.quad9.net          # DNS over TLS, with certificate name
    - tcp://8.8.8.8
    - 192.168.1.1                          # uses upstreams.transport
```

They are tried in order. One that fails is tried last for 30 seconds. Servers
given by name are looked up through `bootstrap` (1.1.1.1 and 8.8.8.8 by default),
unencrypted; use addresses to avoid that.

### Tor

Tor hides your address from the DNS provider and makes new lookups much slower.
It is off unless you choose it:

```bash
sudo localdns tor install  # if you used the downloaded installer
brew install tor && brew services start tor  # otherwise
sudo localdns tor on
```

Then restart as above. Go back with `sudo localdns tor off`. To try it for one
run only, use `--tor`. If Tor is down, lookups fail; they never go out directly.

Only lookups go through Tor. Websites still see your address. Some workplaces and
countries do not allow Tor; whether you may use it is your responsibility.

The downloaded installer includes the network program from the
[Tor Project](https://torproject.org)'s Tor Expert Bundle, unmodified apart from
joining the versions for Apple and Intel Macs. It runs as `nobody`, only while
localdns is on and set to use Tor. If another Tor already runs, localdns uses that
one. Its licenses are in `/Library/PrivilegedHelperTools/localdns-tor`, and its
source code is in `tor-source.tar` with each release. A weekly check tells the
maintainer about new versions. localdns is not endorsed or sponsored by, or
affiliated with, the Tor Project. Tor is a trademark of The Tor Project; all rights
reserved.

### The cache after a restart

localdns answers from memory. Every five minutes, and when it stops, it saves a
copy to `/var/db/localdns/cache` (on Linux `/var/cache/localdns/cache`) and reads
that at the next start. A saved answer is used at once for up to a day
(`cache.stale_if_error`), even if it has expired, and refreshed in the background.
In the rare case that a site has moved in between, reload the page.

Answers are kept for at least an hour, even if a site asks for less, so that
fewer requests go out. If a site moves in that time it may not load; then run
`sudo localdns forget`. `sudo localdns remember 1s` follows each site's own limit.

The file shows which sites were visited, so only root can read it. Turn it off
with `cache.file: none`.

### Counting per website

`sudo localdns activity on` counts lookups per website and kind. DNS only carries
names: it does not say which page asked, or what is downloaded, so the kind is a
guess from words in the name such as `img` or `fonts`. The list is never saved, but
other programs on this computer can read it while it is on.

### Redis

One computer does not need Redis. It is useful to share a cache between several.

```yaml
redis:
  address: 127.0.0.1:6379
```

If Redis goes down, localdns carries on without it. Set a password: whoever can
write to Redis can redirect any site.

## Security

- Only this computer can use it. To serve your network, change both
  `listen.address` and `acl.allow`, and never expose it to the internet.
- Root is given up as soon as port 53 is open.
- Private addresses are removed from public names, which stops web pages from
  reaching your router that way. If a work domain or something like Plex needs
  them, add it to `rebind.allow`.
- DNSSEC signatures are checked by the upstream, and `localdns doctor` tests that
  yours does. With `sudo localdns dnssec on`, localdns also checks them itself, so
  that not even the provider can change answers of signed domains. That costs extra
  requests for every new domain. Many domains are not signed at all.
- Answers are cut down to what was asked, plain UDP questions use random letter
  case against forgery, and encrypted ones are padded and ask the provider not to
  pass on part of your address.

[SECURITY.md](SECURITY.md) has the details and how to report a problem.

## Development

`make check` runs formatting, vet and tests; `make race` and `make fuzz` do more.
See [CONTRIBUTING.md](CONTRIBUTING.md).

## Changes in 0.7.0

- The installer includes Tor's network program (not Tor Browser). It does nothing
  until you install it in the app and turn it on.
- Without Tor, the switch for it is off limits instead of failing.

## Changes in 0.6.0

- New: an installer to download, and **Check for Updates…** in the app's menu.
- **Uninstall localdns…** moved from Settings to the app's menu.
- Block lists use about a tenth of the memory.
- The app says queries instead of questions.

## Changes in 0.5.0

- The app has a menu bar icon with the main switches, a sortable list of websites
  in a drawer, and a light and a dark mode. Closing the window leaves the icon.
- New: `localdns usage` and a Usage tab, with lookup times with and without Tor.
- New: `sudo localdns uninstall`, also a button in the app's Settings.
- No longer under the MIT License.

## Changes in 0.4.0

- **Tor is now a choice, and off by default.** Without Tor running, every lookup
  failed. Turn it on with `sudo localdns tor on`.
- New: DNSSEC validation (`localdns dnssec on`).
- Security: gives up root after starting; blocks DNS rebinding; a Redis on
  another machine needs a password and TLS; the current folder is no longer
  searched for a configuration.
- New: a macOS installer and desktop app, and commands to start and stop.
- Answers are kept for at least an hour (`remember`), and `localdns forget` clears
  them. `localdns activity` shows where answers came from.
- New: ad and tracker blocking; `forward` for a VPN or router; old answers are
  used for up to 24 hours when no server can be reached; private names stay
  private; Firefox is told to use localdns unless you chose otherwise in it.
- The cache survives restarts without Redis. Redis is optional, and an outage no
  longer breaks lookups.
- New: `localdns doctor`, `/stats`, `--port`, certificate names per DoT server.
- The default HTTP port is 8053 instead of 8080.
- Unknown or invalid settings are now errors.
- Fixed: no failover when an upstream answered with an error; oversized UDP
  replies; lost DNSSEC flags; mixed-up answers for uncommon record types; local
  CNAMEs and names with capitals; the local rate limit; too long caching of "does
  not exist"; upstream names looked up through localdns itself.

## License

All rights reserved. You may read the code here, but you need written permission
to use, copy, change or sell it. See [LICENSE](LICENSE). Versions up to commit
`a6fbe61` were published under the MIT License and stay under it.
