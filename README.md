# pcap-replay

Turn a packet capture into an animated replay of one device's traffic: where it talks, how much, and when.

`pcap-replay` reads a `.pcap` or `.pcapng` file, follows one host, and writes a **single self-contained HTML player** (play, pause, seek, speed, deep links). With `--mp4` it also renders an **H.264 video**.

It is one static binary for Linux, macOS and Windows. It has no runtime dependencies; ffmpeg is needed only for `--mp4`.

## What it shows

- **Internal Network vs internet.** The device sits in the middle, its local peers on the left and internet destinations on the right. Animated dots show traffic in each direction, sized by volume.
- **Names, not just IPs.** Destinations are named from DNS answers, TLS SNI and HTTP `Host` headers found in the capture.
- **Recognised traffic.** Tailscale (control plane, DERP relays, peer discovery, STUN), WireGuard, NTP, STUN and DNS resolvers (Google, Cloudflare, Quad9, OpenDNS).
- **Automatic captions.** Beaconing, port scans, DNS failures, large transfers, first contact with each destination, and plain HTTP.
- **Inbound grouping.** Unnamed internet hosts that connect *in*, such as RDP or SSH scanners, are grouped by service ("Inbound RDP") instead of crowding the picture.
- **Timeline.** Internet and internal traffic over the whole capture, on a log scale, with event markers.
- **Summary card.** Totals, the largest destinations, and a "Watch" line for things worth checking.

## Example

[![Merlin C2 beaconing every 92 seconds](examples/merlin-c2/screenshot.png)](https://apjone.github.io/pcap-replay/merlin-c2/)

[**Merlin C2 over HTTP/2**](https://apjone.github.io/pcap-replay/merlin-c2/) ([about it](examples/merlin-c2/)): a one-hour capture of an infected Azure VM. The C2 is one of the smallest destinations in the capture, and pcap-replay finds it from its regular 92-second check-ins.

All examples are at **https://apjone.github.io/pcap-replay/**.

## Install

Download a binary from [Releases](../../releases), or build from source with Go 1.26 or newer:

```sh
go install github.com/apjone/pcap-replay/cmd/pcap-replay@latest
```

On macOS the release binaries are not notarised. If Gatekeeper blocks one, run `xattr -d com.apple.quarantine ./pcap-replay`.

For `--mp4`, install ffmpeg: `apt install ffmpeg`, `brew install ffmpeg` or `winget install ffmpeg`. Alternatively, point `--ffmpeg` at a copy.

## Usage

```sh
# HTML player next to the capture (capture.html)
pcap-replay capture.pcap --host 192.168.1.20 --label Camera

# Also write a video
pcap-replay capture.pcapng --host 10.0.0.5 --label NAS --mp4 nas.mp4

# Video only, 720p, 90-second replay
pcap-replay capture.pcap --host 10.0.0.5 --no-html --mp4 nas.mp4 --size 1280x720 --seconds 90
```

Open the HTML file in any browser; it works offline.
- **Keys:** Space plays or pauses, and ← → skip one second.
- **Timeline:** click it to jump to that moment.
- **Deep links:** add `#t=SECONDS` to the address to open at that point, e.g. `capture.html#t=42`.

### Naming hosts

Names come from DNS, TLS SNI and HTTP `Host` headers in the capture. A few cloud platform addresses are built in: Azure's 168.63.129.16 and the 169.254.169.254 metadata service. You can label anything else with an address or a whole CIDR range.

On the command line:

```sh
pcap-replay capture.pcap --host 10.0.0.4 --name '203.0.113.5=Admin VPN' --name '192.168.5.0/24=Cameras'
```

From a file, which you can keep and reuse across captures:

```sh
pcap-replay capture.pcap --host 192.168.1.20 --names names.csv --names /etc/hosts
```

`--names` reads two formats and tells them apart automatically:

- **CSV**, if the first data line contains a comma: `address,label`. An optional header row is skipped, quotes allow commas in labels, and a spreadsheet byte-order mark is ignored. See [`examples/names.example.csv`](examples/names.example.csv).
- **Hosts-file style** otherwise: `address name [aliases…]`, as in `/etc/hosts`. The first name is used, and `#` starts a comment.

How matches are chosen:
- **Most specific wins:** a single host beats a range that contains it, and a `/24` beats a `/16`.
- **Ties:** at equal specificity, `--name` beats `--names`, and a later file beats an earlier one.
- **Ranges are grouped:** all hosts in a labelled range become one node, for example "Cameras: 3 hosts in 192.168.5.0/24". The range itself is hidden by `--redact-internal` (for internal ranges) and by `--mask-public` (for public ones).
- **Labels you supply are always shown**, even with `--redact-internal`. Use `--redact` to hide them.
- **Errors give the file and line,** for example `names.csv:7: "nope" is not an IP address or CIDR range`.

### Beaconing

Regular outbound connections to the same internet destination and port are reported as beaconing. The defaults need at least 6 connections, at least 5 seconds apart on average, with a gap spread (standard deviation divided by mean) of 0.15 or less. SYN retransmissions within 3 seconds count as one attempt. Tune it with `--beacon-min` and `--beacon-jitter`.

### Redaction

Nothing is redacted by default. To share a replay publicly:

| Option | Effect |
|---|---|
| `--redact-internal` | Internal IPs become roles such as "Internal client 1"; also hides the device IP |
| `--mask-public` | Public IPs with no hostname are shown as `84.70.*.*` |
| `--hide-host-ip` | Hides the device's IP under its label |
| `--redact 'REGEX=TEXT'` | Replaces matching text anywhere on screen. Repeatable; TEXT defaults to `*****` |
| `--public` | Same as `--redact-internal --mask-public --hide-host-ip` |

```sh
pcap-replay capture.pcap --host 192.168.1.20 --label Camera \
  --public --redact 'camera-[0-9a-f]{6,}'
```

Redaction applies to what is drawn. Never share the capture file itself: it contains everything.

### All options

```
--host IP            device to follow (required)
--label TEXT         name shown for the device (default: its IP)
--sublabel TEXT      second line under the device name
-o FILE              HTML output (default: capture name + .html)
--mp4 FILE           also write an MP4 (needs ffmpeg)
--no-html            skip the HTML output
--title TEXT         title at the top
--seconds N          replay length at 1× (default 60)
--fps N              frames per second (default 30)
--size WxH           MP4 frame size (default 1920x1080)
--internal CIDR      Internal Network range, repeatable (default RFC 1918, link-local, ULA)
--name IP=LABEL      label an address or CIDR range, repeatable (beats --names)
--names FILE         labels from a CSV or hosts-style file, repeatable
--max-nodes N        internet destinations shown before grouping as "Other" (default 10)
--max-internal N     internal hosts shown before grouping (default 2)
--scan-ports N       distinct ports in 10 s that count as a port scan (default 100)
--burst-kb N         KB in 10 s to one destination that counts as a burst (default 300)
--max-bursts N       most bursts to caption (default 6)
--beacon-min N       connections needed to report beaconing (default 6)
--beacon-jitter F    largest gap spread, stddev/mean, for a beacon (default 0.15)
--no-cards           skip the intro and summary cards
--ffmpeg PATH        ffmpeg to use for --mp4
--version            print the version
```

## Limits

- **Metadata only.** Verdicts rest on destinations, timing and volume. Encrypted contents are not inspected.
- **Byte counts are IP lengths,** headers included.
- **Thresholds are heuristics.** Event detection uses simple thresholds, so tune `--scan-ports` and `--burst-kb` for busy captures.
- **Supported link types:** Ethernet (including VLAN tags), Linux cooked (SLL and SLL2), raw IP and BSD loopback, carrying IPv4 or IPv6.

## Development

```sh
go test ./...
go build ./cmd/pcap-replay
```

The code is organised as follows:
- `internal/capture` reads pcap and pcapng and decodes packets.
- `internal/analysis` names, groups and detects events.
- `internal/scene` lays everything out once.
- `internal/htmlout` and `internal/mp4out` draw the same scene, so the HTML and MP4 outputs agree.

Releases are built by GitHub Actions when a `v*` tag is pushed.

## Licence

MIT
