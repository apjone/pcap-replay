# Example: Merlin C2 over HTTP/2 with data jitter

![Replay of the Merlin C2 capture: the infected VM beaconing to 24.199.110.233 every 92 seconds](screenshot.png)

**[▶ Play the replay in your browser](https://apjone.github.io/pcap-replay/merlin-c2/).** The replay is a single HTML file ([`index.html`](index.html)) that also works offline: download it and open it in any browser.

## The capture

This is a one-hour capture from an Azure Windows VM infected with the [Merlin](https://github.com/Ne0nd0g/merlin) command-and-control agent, talking to its server over HTTP/2. The filename gives the agent settings: a 90-second sleep with 3 seconds of jitter.

The capture comes from **Active Countermeasures, "Malware of the Day: Merlin C2 – Data Jitter"**:
https://www.activecountermeasures.com/malware-of-the-day-merlin-c2-data-jitter/

The capture file is **not** included in this repository. Download it from the article. The file used here is `merlin_http2_d90_j3_1hr.pcapng`, 86,400,665 bytes, SHA-256 `26449099bd5f81422b95244d9f40177ae057fb7f99628eaa38c87eec44e6bd50`. Despite the name, it's classic pcap rather than pcapng.

## How it was made

```sh
pcap-replay merlin_http2_d90_j3_1hr.pcapng \
  --host 10.0.0.4 --label "Infected VM" \
  --title "Merlin C2 over HTTP/2, 90 s sleep, 3 s jitter" \
  --name '72.22.150.196=RDP session (likely analyst)' \
  -o index.html
```

The only hand-added label is `--name` for the RDP client. pcap-replay found and named everything else by itself, including the beacon.

## What to look for

- **The beacon.** The VM opens a new TLS connection to **24.199.110.233:443** every 90–93 seconds: 40 connections in the hour, averaging 92 seconds apart. pcap-replay reports this as *Beaconing* in the caption, the timeline and the summary.
  - There's no DNS lookup and no TLS server name for this server, so it stays an unnamed IP. That itself is a classic C2 trait.
  - The TLS handshake asks for HTTP/2 (ALPN `h2`). The traffic is small and steady: about 45 KB out and 173 KB in over the hour.
- **Hiding in the noise.** The C2 is one of the *smallest* destinations. Most of the traffic is ordinary:
  - Azure's WireServer and the metadata service
  - the RDP session used to drive the VM
  - Microsoft and Bing telemetry
  - internet scanners hitting the VM's open RDP port, grouped as **Inbound RDP**

  Volume alone wouldn't point to the C2. The regular timing does.
- **Plain HTTP** is real but harmless here: Windows downloading certificate lists from `ctldl.windowsupdate.com` and `c.pki.goog`, plus scanners probing port 80.

## Limits

pcap-replay judges traffic by destinations, timing and volume only. It flags the beacon because the connections are regular, not because it recognises Merlin. Its default thresholds are at least 6 connections and a gap spread (standard deviation divided by mean) of at most 0.15. Change them with `--beacon-min` and `--beacon-jitter`.
