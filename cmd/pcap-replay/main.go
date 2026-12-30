// Command pcap-replay turns a packet capture into an animated replay of one
// host's traffic: a self-contained HTML player, and optionally an MP4.
package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apjone/pcap-replay/internal/analysis"
	"github.com/apjone/pcap-replay/internal/htmlout"
	"github.com/apjone/pcap-replay/internal/mp4out"
	"github.com/apjone/pcap-replay/internal/names"
	"github.com/apjone/pcap-replay/internal/scene"
)

var version = "dev" // set with -ldflags "-X main.version=v1.2.3"

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

const usage = `pcap-replay: animate one host's traffic from a packet capture.

Usage:
  pcap-replay CAPTURE --host IP [options]

Examples:
  pcap-replay capture.pcap --host 192.168.1.20 --label Camera
  pcap-replay capture.pcapng --host 10.0.0.5 --label NAS --mp4 nas.mp4
  pcap-replay capture.pcap --host 192.168.1.20 --label Camera --public --redact 'camera-[0-9a-f]{6,}'

Writes an HTML player (default: CAPTURE name + .html). With --mp4 it also writes
a video; that needs ffmpeg on PATH (or --ffmpeg).

Options:
`

func main() {
	fs := flag.NewFlagSet("pcap-replay", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage); fs.PrintDefaults() }
	var (
		host        = fs.String("host", "", "IP address of the device to follow (required)")
		label       = fs.String("label", "", "name shown for the device (default: its IP)")
		sublabel    = fs.String("sublabel", "", `second line under the device name, e.g. "Camera-*****"`)
		output      = fs.String("o", "", "HTML output file (default: capture name + .html)")
		mp4         = fs.String("mp4", "", "also write an MP4 video to this file (needs ffmpeg)")
		noHTML      = fs.Bool("no-html", false, "skip the HTML output (use with --mp4)")
		title       = fs.String("title", "", "title shown at the top")
		seconds     = fs.Float64("seconds", 60, "length of the replay at 1× playback, in seconds")
		fps         = fs.Int("fps", 30, "frames per second")
		size        = fs.String("size", "1920x1080", "MP4 frame size, e.g. 1280x720")
		maxNodes    = fs.Int("max-nodes", 10, "internet destinations shown before grouping the rest as Other")
		maxInternal = fs.Int("max-internal", 2, "internal hosts shown before grouping the rest")
		scanPorts   = fs.Int("scan-ports", 100, "distinct ports in 10 s from one source that count as a port scan")
		burstKB     = fs.Int("burst-kb", 300, "KB in 10 s to one destination that counts as a burst")
		maxBursts   = fs.Int("max-bursts", 6, "most bursts to caption")
		noCards     = fs.Bool("no-cards", false, "skip the intro and summary cards")
		ffmpeg      = fs.String("ffmpeg", "", "path to ffmpeg")
		redInt      = fs.Bool("redact-internal", false, `redaction: replace internal IPs with roles such as "Internal client 1" (also hides the host IP)`)
		maskPub     = fs.Bool("mask-public", false, "redaction: mask public IPs that have no hostname, e.g. 84.70.*.*")
		hideHost    = fs.Bool("hide-host-ip", false, "redaction: don't show the device's IP under its label")
		public      = fs.Bool("public", false, "redaction: all of --redact-internal --mask-public --hide-host-ip")
		beaconMin   = fs.Int("beacon-min", 6, "regular outbound connections to one destination needed to report beaconing")
		beaconJit   = fs.Float64("beacon-jitter", 0.15, "largest spread of beacon gaps, as standard deviation / mean")
		showVer     = fs.Bool("version", false, "print the version and exit")
		internal    multi
		redact      multi
		nameFlags   multi
		nameFiles   multi
	)
	fs.Var(&internal, "internal", "CIDR treated as the Internal Network (repeatable; default RFC 1918, link-local and ULA)")
	fs.Var(&nameFlags, "name", "label an address or range: IP=LABEL or CIDR=LABEL (repeatable; beats --names)")
	fs.Var(&nameFiles, "names", "file of labels, CSV (address,label) or hosts-file style (repeatable)")
	fs.Var(&redact, "redact", "redaction: replace text matching REGEX=TEXT anywhere on screen (repeatable; TEXT defaults to *****)")

	// allow the capture path anywhere among the flags
	var pos []string
	args := os.Args[1:]
	for {
		fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *showVer {
		fmt.Println("pcap-replay", version)
		return
	}
	if len(pos) != 1 || *host == "" {
		fs.Usage()
		os.Exit(2)
	}
	in := pos[0]
	die := func(format string, a ...any) { fmt.Fprintf(os.Stderr, "pcap-replay: "+format+"\n", a...); os.Exit(1) }

	hostIP, err := netip.ParseAddr(*host)
	if err != nil {
		die("bad --host %q: %v", *host, err)
	}
	if len(internal) == 0 {
		internal = analysis.DefaultInternal
	}
	var nets []netip.Prefix
	for _, c := range internal {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			die("bad --internal %q: %v", c, err)
		}
		nets = append(nets, p.Masked())
	}
	var lists [][]names.Entry
	for _, f := range nameFiles {
		es, format, err := names.LoadFile(f)
		if err != nil {
			die("--names: %v", err)
		}
		fmt.Fprintf(os.Stderr, "read %d names from %s (%s)\n", len(es), f, format)
		lists = append(lists, es)
	}
	var flagEntries []names.Entry
	for _, n := range nameFlags {
		ip, lab, ok := strings.Cut(n, "=")
		p, err := names.ParseAddress(ip)
		if !ok || err != nil || strings.TrimSpace(lab) == "" {
			die("bad --name %q (want IP=LABEL or CIDR=LABEL)", n)
		}
		flagEntries = append(flagEntries, names.Entry{Prefix: p, Label: strings.TrimSpace(lab), Source: "--name"})
	}
	labels := names.NewTable(append(lists, flagEntries)...)
	var rules []scene.Rule
	for _, r := range redact {
		rule, err := scene.ParseRule(r)
		if err != nil {
			die("%v", err)
		}
		rules = append(rules, rule)
	}
	if *public {
		*redInt, *maskPub, *hideHost = true, true, true
	}
	if *redInt {
		*hideHost = true
	}
	if *label == "" {
		*label = hostIP.String()
	}
	var w, h int
	if _, err := fmt.Sscanf(strings.ToLower(*size), "%dx%d", &w, &h); err != nil || w < 320 || h < 180 {
		die("bad --size %q (want WIDTHxHEIGHT, e.g. 1920x1080)", *size)
	}
	if *fps < 1 || *fps > 120 || *seconds <= 0 {
		die("--fps must be 1-120 and --seconds positive")
	}
	ffPath := ""
	if *mp4 != "" {
		if ffPath, err = mp4out.FindFFmpeg(*ffmpeg); err != nil {
			die("%v", err)
		}
	}

	start := time.Now()
	res, err := analysis.Run(in, analysis.Options{Host: hostIP, Label: *label, Internal: nets, MaxNodes: *maxNodes,
		MaxInternal: *maxInternal, RedactInternal: *redInt, MaskPublic: *maskPub, ScanPorts: *scanPorts,
		BurstKB: *burstKB, MaxBursts: *maxBursts, Names: labels, BeaconMin: *beaconMin, BeaconJitter: *beaconJit})
	if err != nil {
		die("%v", err)
	}
	fmt.Fprintf(os.Stderr, "%d packets to or from %s over %s (read in %s)\n", res.Packets, hostIP,
		analysis.HumanDuration(res.T1-res.T0), time.Since(start).Round(time.Millisecond))

	sc := scene.Build(res, scene.Options{Label: *label, Sublabel: *sublabel, Title: *title, HostIP: hostIP.String(),
		HideHostIP: *hideHost, Seconds: *seconds, FPS: *fps, Cards: !*noCards, Redact: rules,
		RedactionNote: redactionNote(*redInt, *hideHost, *maskPub, len(rules) > 0), Version: version})

	if !*noHTML {
		out := *output
		if out == "" {
			out = strings.TrimSuffix(in, filepath.Ext(in)) + ".html"
		}
		if err := htmlout.Write(sc, out); err != nil {
			die("%v", err)
		}
		fmt.Fprintln(os.Stderr, "wrote", out)
	}
	if *mp4 != "" {
		if err := mp4out.Write(sc, *mp4, w, h, ffPath, os.Stderr); err != nil {
			die("%v", err)
		}
		fmt.Fprintln(os.Stderr, "wrote", *mp4)
	}
}

func redactionNote(internal, hideHost, mask, text bool) string {
	var parts []string
	if internal {
		parts = append(parts, "internal addresses are replaced by roles")
	} else if hideHost {
		parts = append(parts, "the device's address is hidden")
	}
	if mask {
		parts = append(parts, "public IPs without a name are masked")
	}
	if text {
		parts = append(parts, "selected text is redacted")
	}
	if len(parts) == 0 {
		return ""
	}
	t := parts[len(parts)-1]
	if len(parts) > 1 {
		t = strings.Join(parts[:len(parts)-1], ", ") + " and " + t
	}
	return strings.ToUpper(t[:1]) + t[1:]
}
