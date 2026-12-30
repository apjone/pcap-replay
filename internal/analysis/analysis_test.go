package analysis

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apjone/pcap-replay/internal/names"
	"github.com/apjone/pcap-replay/internal/testcap"
)

func opts() Options {
	var nets []netip.Prefix
	for _, c := range DefaultInternal {
		nets = append(nets, netip.MustParsePrefix(c))
	}
	return Options{Host: netip.MustParseAddr("192.168.1.20"), Label: "Dev", Internal: nets, MaxNodes: 10,
		MaxInternal: 2, ScanPorts: 100, BurstKB: 300, MaxBursts: 6, BeaconMin: 6, BeaconJitter: 0.15}
}

func synth(t *testing.T) string {
	t.Helper()
	host, lan := "192.168.1.20", "192.168.1.30"
	var p []testcap.Pkt
	ts := 1798630000.0
	p = append(p,
		testcap.Pkt{TS: ts, Src: host, Dst: "8.8.8.8", Proto: 17, SPort: 5000, DPort: 53, Payload: testcap.DNSQuery(1, "update.example.com")},
		testcap.Pkt{TS: ts + 0.1, Src: "8.8.8.8", Dst: host, Proto: 17, SPort: 53, DPort: 5000, Payload: testcap.DNSResponse(1, "update.example.com", "203.0.113.9")},
		testcap.Pkt{TS: ts + 1, Src: host, Dst: "203.0.113.9", Proto: 6, SPort: 40000, DPort: 443, Flags: 0x18, Payload: testcap.ClientHello("update.example.com")},
		testcap.Pkt{TS: ts + 2, Src: host, Dst: "198.51.100.7", Proto: 17, SPort: 51820, DPort: 41641, Payload: []byte("TS\xf0\x9f\x92\xac-disco-ping")},
	)
	for i := 0; i < 150; i++ { // port scan from the LAN client
		p = append(p, testcap.Pkt{TS: ts + 40 + float64(i)*0.01, Src: lan, Dst: host, Proto: 6, SPort: 50000, DPort: uint16(1 + i), Flags: 0x02})
	}
	for i := 0; i < 5; i++ { // unanswered DNS
		p = append(p, testcap.Pkt{TS: ts + 100 + float64(i), Src: host, Dst: "8.8.4.4", Proto: 17, SPort: 5001, DPort: 53, Payload: testcap.DNSQuery(uint16(100+i), "x.example.com")})
	}
	big := make([]byte, 1400)
	for i := 0; i < 400; i++ { // ~560 KB download
		p = append(p, testcap.Pkt{TS: ts + 200 + float64(i)*0.01, Src: "203.0.113.9", Dst: host, Proto: 6, SPort: 443, DPort: 40000, Flags: 0x10, Payload: big})
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "t.pcap")
	if err := os.WriteFile(path, testcap.Pcap(p), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func find(r *Result, label string) *Group {
	for _, g := range r.Nodes {
		if g.Label == label {
			return g
		}
	}
	return nil
}

func TestRun(t *testing.T) {
	r, err := Run(synth(t), opts())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"update.example.com", "Google DNS", "Tailscale peer probes", "192.168.1.30"} {
		if find(r, want) == nil {
			var got []string
			for _, g := range r.Nodes {
				got = append(got, g.Label)
			}
			t.Errorf("no node %q; nodes: %v", want, got)
		}
	}
	if r.Scans != 1 {
		t.Errorf("scans = %d, want 1", r.Scans)
	}
	var dnsFail, burst bool
	for _, e := range r.Events {
		dnsFail = dnsFail || e.Short == "DNS failing"
		burst = burst || strings.HasPrefix(e.Caption, "560 KB downloaded from update.example.com") || strings.Contains(e.Caption, "downloaded from update.example.com")
	}
	if !dnsFail || !burst {
		t.Errorf("events missing (dns %v, burst %v): %+v", dnsFail, burst, r.Events)
	}
	if len(r.DNSTo) != 1 || r.DNSTo[0] != "Google DNS" {
		t.Errorf("DNSTo = %v", r.DNSTo)
	}
}

func TestRedaction(t *testing.T) {
	o := opts()
	o.RedactInternal, o.MaskPublic = true, true
	r, err := Run(synth(t), o)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range r.Nodes {
		if strings.Contains(g.Label, "192.168.") || strings.Contains(g.Label, "198.51.100.7") {
			t.Errorf("unredacted label %q", g.Label)
		}
	}
	for _, e := range r.Events {
		if strings.Contains(e.Caption, "192.168.") {
			t.Errorf("unredacted caption %q", e.Caption)
		}
	}
	if find(r, "Internal client 1") == nil {
		t.Error("expected role label Internal client 1")
	}
}

func TestNoPackets(t *testing.T) {
	o := opts()
	o.Host = netip.MustParseAddr("10.9.9.9")
	if _, err := Run(synth(t), o); err == nil {
		t.Error("expected an error when the host is absent")
	}
}

func writeCap(t *testing.T, p []testcap.Pkt) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "b.pcap")
	if err := os.WriteFile(path, testcap.Pcap(p), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBeaconInboundAndNames(t *testing.T) {
	host := "192.168.1.20"
	ts := 1798630000.0
	var p []testcap.Pkt
	// beacon: 10 connections, 90 s apart with +/-2 s jitter, plus one SYN retransmission
	jit := []float64{0, 1.5, -2, 0.5, 2, -1, 1, -1.5, 0.2, 0}
	for i, j := range jit {
		t0 := ts + float64(i)*90 + j
		p = append(p, testcap.Pkt{TS: t0, Src: host, Dst: "203.0.113.50", Proto: 6, SPort: uint16(50000 + i), DPort: 443, Flags: 0x02})
		if i == 3 {
			p = append(p, testcap.Pkt{TS: t0 + 1, Src: host, Dst: "203.0.113.50", Proto: 6, SPort: uint16(50000 + i), DPort: 443, Flags: 0x02})
		}
	}
	// irregular connections: not a beacon
	for i, d := range []float64{0, 5, 200, 210, 600, 610, 900} {
		p = append(p, testcap.Pkt{TS: ts + d, Src: host, Dst: "198.51.100.9", Proto: 6, SPort: uint16(51000 + i), DPort: 443, Flags: 0x02})
	}
	// inbound RDP from three scanners, and one named RDP client
	for i, src := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "198.51.100.77"} {
		p = append(p, testcap.Pkt{TS: ts + 5 + float64(i), Src: src, Dst: host, Proto: 6, SPort: uint16(40000 + i), DPort: 3389, Flags: 0x02})
	}
	o := opts()
	o.Host = netip.MustParseAddr(host)
	o.Names = names.NewTable([]names.Entry{{Prefix: netip.MustParsePrefix("198.51.100.77/32"), Label: "Admin desktop"}})
	r, err := Run(writeCap(t, p), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Beacons) != 1 {
		t.Fatalf("beacons = %+v, want one", r.Beacons)
	}
	b := r.Beacons[0]
	if b.Label != "203.0.113.50" || b.Port != 443 || b.Count != 10 || b.Interval < 88 || b.Interval > 92 {
		t.Errorf("beacon = %+v", b)
	}
	in := find(r, "Inbound RDP")
	if in == nil || in.Hosts != 3 || in.Sub != "3 hosts connected in" {
		t.Errorf("inbound group = %+v", in)
	}
	if g := find(r, "Admin desktop"); g == nil || g.Sub != "inbound RDP" {
		t.Errorf("named host = %+v", g)
	}
}

func TestRangeLabels(t *testing.T) {
	host := "192.168.1.20"
	ts := 1798630000.0
	var p []testcap.Pkt
	for i, dst := range []string{"192.168.5.10", "192.168.5.11", "192.168.5.12", "192.168.1.1", "203.0.113.7", "203.0.113.8"} {
		p = append(p, testcap.Pkt{TS: ts + float64(i), Src: host, Dst: dst, Proto: 6, SPort: uint16(40000 + i), DPort: 443, Flags: 0x18, Payload: []byte("x")})
	}
	es, _, err := names.Parse("192.168.5.0/24,Cameras\n192.168.5.12,Doorbell\n203.0.113.0/24,Vendor cloud\n", "n.csv")
	if err != nil {
		t.Fatal(err)
	}
	o := opts()
	o.Host = netip.MustParseAddr(host)
	o.MaxInternal = 4
	o.Names = names.NewTable(es)
	r, err := Run(writeCap(t, p), o)
	if err != nil {
		t.Fatal(err)
	}
	if g := find(r, "Cameras"); g == nil || !g.Internal || g.Hosts != 2 || g.Sub != "2 hosts in 192.168.5.0/24" {
		t.Errorf("Cameras = %+v", g)
	}
	if g := find(r, "Doorbell"); g == nil || !g.Internal {
		t.Errorf("Doorbell = %+v", g)
	}
	if g := find(r, "Vendor cloud"); g == nil || g.Internal || g.Hosts != 2 {
		t.Errorf("Vendor cloud = %+v", g)
	}
	if find(r, "192.168.1.1") == nil {
		t.Error("unlabelled internal host should keep its address label")
	}
	o.RedactInternal, o.MaskPublic = true, true
	r, err = Run(writeCap(t, p), o)
	if err != nil {
		t.Fatal(err)
	}
	if g := find(r, "Cameras"); g == nil || g.Sub != "2 hosts" {
		t.Errorf("redacted Cameras = %+v", g)
	}
	if g := find(r, "Vendor cloud"); g == nil || g.Sub != "2 hosts" {
		t.Errorf("masked Vendor cloud = %+v", g)
	}
}
