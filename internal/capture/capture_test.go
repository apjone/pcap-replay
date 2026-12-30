package capture

import (
	"bufio"
	"bytes"
	"math"
	"testing"

	"github.com/apjone/pcap-replay/internal/testcap"
)

var pkts = []testcap.Pkt{
	{TS: 1798630099.25, Src: "192.168.1.20", Dst: "8.8.8.8", Proto: 17, SPort: 5000, DPort: 53, Payload: testcap.DNSQuery(7, "api.example.com")},
	{TS: 1798630099.5, Src: "8.8.8.8", Dst: "192.168.1.20", Proto: 17, SPort: 53, DPort: 5000, Payload: testcap.DNSResponse(7, "api.example.com", "203.0.113.9")},
	{TS: 1798630100.125, Src: "192.168.1.20", Dst: "203.0.113.9", Proto: 6, SPort: 40000, DPort: 443, Flags: 0x18, Payload: testcap.ClientHello("api.example.com")},
}

func readAll(t *testing.T, b []byte) []Frame {
	t.Helper()
	var fs []Frame
	if err := Read(bufio.NewReader(bytes.NewReader(b)), func(f Frame) { fs = append(fs, f) }); err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestPcapAndPcapngAgree(t *testing.T) {
	for name, file := range map[string][]byte{"pcap": testcap.Pcap(pkts), "pcapng": testcap.Pcapng(pkts)} {
		fs := readAll(t, file)
		if len(fs) != len(pkts) {
			t.Fatalf("%s: got %d frames, want %d", name, len(fs), len(pkts))
		}
		for i, f := range fs {
			if math.Abs(f.TS-pkts[i].TS) > 1e-5 {
				t.Errorf("%s frame %d: ts %f, want %f", name, i, f.TS, pkts[i].TS)
			}
			p, ok := Decode(f)
			if !ok || p.Src.String() != pkts[i].Src || p.Dst.String() != pkts[i].Dst || p.DPort != pkts[i].DPort {
				t.Errorf("%s frame %d: decoded %+v", name, i, p)
			}
		}
	}
}

func TestSniffers(t *testing.T) {
	d, ok := ParseDNS(testcap.DNSResponse(7, "API.Example.com", "203.0.113.9"))
	if !ok || !d.Response || d.Question != "api.example.com" || len(d.Answers) != 1 || d.Answers[0].String() != "203.0.113.9" {
		t.Errorf("ParseDNS = %+v", d)
	}
	if got := ParseSNI(testcap.ClientHello("derp8e.tailscale.com")); got != "derp8e.tailscale.com" {
		t.Errorf("ParseSNI = %q", got)
	}
	if got := HTTPHost([]byte("GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.org:8080\r\n\r\n")); got != "example.org" {
		t.Errorf("HTTPHost = %q", got)
	}
	if !IsTailscaleDisco([]byte("TS\xf0\x9f\x92\xacrest")) || IsTailscaleDisco([]byte("TS")) {
		t.Error("IsTailscaleDisco")
	}
}

func TestGarbageDoesNotPanic(t *testing.T) {
	for _, b := range [][]byte{nil, {0x16}, {0x16, 3, 1, 0, 50, 1}, bytes.Repeat([]byte{0xc0}, 40)} {
		ParseSNI(b)
		ParseDNS(b)
		Decode(Frame{LinkType: 1, Data: b})
	}
	if err := Read(bufio.NewReader(bytes.NewReader([]byte("nonsense!"))), func(Frame) {}); err == nil {
		t.Error("expected an error for a non-capture file")
	}
}
