package names

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func lookup(t *testing.T, tb *Table, ip string) string {
	t.Helper()
	e, ok := tb.Lookup(netip.MustParseAddr(ip))
	if !ok {
		return ""
	}
	return e.Label
}

func TestCSV(t *testing.T) {
	text := "\ufeff# my network\naddress,label\n192.168.1.1,   Router\n10.0.0.0/24, Lab VLAN\n10.0.0.0/16, Site\n203.0.113.5,\"Admin VPN, London\"\n\n2001:db8::/32,Docs v6\n"
	es, f, err := Parse(text, "n.csv")
	if err != nil || f != CSV {
		t.Fatalf("Parse: %v %v", f, err)
	}
	if len(es) != 5 {
		t.Fatalf("got %d entries: %+v", len(es), es)
	}
	tb := NewTable(es)
	for ip, want := range map[string]string{
		"192.168.1.1": "Router", "10.0.0.9": "Lab VLAN", "10.0.7.1": "Site", "203.0.113.5": "Admin VPN, London",
		"2001:db8::1": "Docs v6", "8.8.8.8": "", "::ffff:192.168.1.1": "Router",
	} {
		if got := lookup(t, tb, ip); got != want {
			t.Errorf("%s: got %q, want %q", ip, got, want)
		}
	}
	if es[0].Source != "n.csv:3" {
		t.Errorf("source = %q", es[0].Source)
	}
}

func TestHosts(t *testing.T) {
	text := "# /etc/hosts\n127.0.0.1\tlocalhost\n192.168.1.20  nas nas.lan   # storage\n\n::1 ip6-localhost ip6-loopback\n10.1.0.0/16 office\n"
	es, f, err := Parse(text, "hosts")
	if err != nil || f != Hosts {
		t.Fatalf("Parse: %v %v", f, err)
	}
	tb := NewTable(es)
	for ip, want := range map[string]string{"192.168.1.20": "nas", "::1": "ip6-localhost", "10.1.2.3": "office", "127.0.0.1": "localhost"} {
		if got := lookup(t, tb, ip); got != want {
			t.Errorf("%s: got %q, want %q", ip, got, want)
		}
	}
}

func TestPrecedence(t *testing.T) {
	file := []Entry{
		{netip.MustParsePrefix("10.0.0.0/8"), "Corp", "f:1"},
		{netip.MustParsePrefix("10.0.0.5/32"), "Old name", "f:2"},
		{netip.MustParsePrefix("10.2.0.0/16"), "Branch", "f:3"},
	}
	second := []Entry{{netip.MustParsePrefix("10.2.0.0/16"), "Branch office", "g:1"}}
	flag := []Entry{{netip.MustParsePrefix("10.0.0.5/32"), "Printer", "--name"}}
	tb := NewTable(file, second, flag)
	for ip, want := range map[string]string{"10.0.0.5": "Printer", "10.2.3.4": "Branch office", "10.9.9.9": "Corp"} {
		if got := lookup(t, tb, ip); got != want {
			t.Errorf("%s: got %q, want %q", ip, got, want)
		}
	}
	if tb.Len() != 3 {
		t.Errorf("Len = %d, want 3", tb.Len())
	}
}

func TestErrors(t *testing.T) {
	for text, want := range map[string]string{
		"192.168.1.1,Router\nnot-an-ip,Thing\n": "n:2: \"not-an-ip\" is not an IP",
		"192.168.1.1,\n":                        "n:1: missing label",
		"10.0.0.1 nas\nbogus host\n":            "n:2: \"bogus\" is not an IP",
		"10.0.0.1\n":                            "n:1: missing name",
		"address,label\nip,label\n":             "n:2: \"ip\" is not an IP",
		"10.0.0.0/33,x\n":                       "n:1:",
	} {
		_, _, err := Parse(text, "n")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q) error = %v, want %q", text, err, want)
		}
	}
}

func TestLoadFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "names.csv")
	if err := os.WriteFile(p, []byte("192.0.2.1,Test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	es, _, err := LoadFile(p)
	if err != nil || len(es) != 1 || es[0].Label != "Test" {
		t.Fatalf("LoadFile = %+v, %v", es, err)
	}
	if _, _, err := LoadFile(p + ".missing"); err == nil {
		t.Error("expected error for missing file")
	}
}

func TestExampleFile(t *testing.T) {
	es, f, err := LoadFile("../../examples/names.example.csv")
	if err != nil || f != CSV || len(es) != 7 {
		t.Fatalf("example file: %d entries, %v, %v", len(es), f, err)
	}
	tb := NewTable(es)
	for ip, want := range map[string]string{"192.168.5.12": "Front doorbell", "192.168.5.99": "Cameras", "10.8.1.1": "VPN clients, office"} {
		if got := lookup(t, tb, ip); got != want {
			t.Errorf("%s: got %q, want %q", ip, got, want)
		}
	}
}
