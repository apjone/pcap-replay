// Package names loads user labels for addresses and address ranges.
//
// Two file formats are accepted and told apart automatically:
//
//	CSV:   address-or-CIDR,label      (optional header row; quotes allowed)
//	hosts: address name [aliases...]  (as in /etc/hosts; the first name is used)
//
// Lines starting with # are comments in both. A file is read as CSV if its
// first data line contains a comma, and as a hosts file otherwise.
package names

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// Entry labels one address or range.
type Entry struct {
	Prefix netip.Prefix
	Label  string
	Source string // "file:line" or "--name"
}

// Format of a names file.
type Format int

const (
	CSV Format = iota
	Hosts
)

func (f Format) String() string {
	if f == Hosts {
		return "hosts"
	}
	return "CSV"
}

// ParseAddress accepts an IP address or a CIDR range.
func ParseAddress(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// LoadFile reads a names file.
func LoadFile(path string) ([]Entry, Format, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, CSV, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		return nil, CSV, err
	}
	return Parse(string(b), path)
}

// Parse reads names from text; name is used in error messages.
func Parse(text, name string) ([]Entry, Format, error) {
	text = strings.TrimPrefix(text, "\ufeff") // spreadsheet BOM
	format := Hosts
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.Contains(t, ",") {
			format = CSV
		}
		break
	}
	var (
		out []Entry
		err error
	)
	if format == CSV {
		out, err = parseCSV(text, name)
	} else {
		out, err = parseHosts(text, name)
	}
	return out, format, err
}

func parseCSV(text, name string) ([]Entry, error) {
	r := csv.NewReader(strings.NewReader(text))
	r.Comment = '#'
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	var out []Entry
	first := true
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		line, _ := r.FieldPos(0)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if len(rec) == 1 && strings.TrimSpace(rec[0]) == "" {
			continue
		}
		p, perr := ParseAddress(rec[0])
		if perr != nil && first && looksLikeHeader(rec[0]) {
			first = false
			continue
		}
		first = false
		if perr != nil {
			return nil, fmt.Errorf("%s:%d: %q is not an IP address or CIDR range", name, line, strings.TrimSpace(rec[0]))
		}
		if len(rec) < 2 || strings.TrimSpace(rec[1]) == "" {
			return nil, fmt.Errorf("%s:%d: missing label for %s", name, line, strings.TrimSpace(rec[0]))
		}
		out = append(out, Entry{p, strings.TrimSpace(rec[1]), fmt.Sprintf("%s:%d", name, line)})
	}
}

func looksLikeHeader(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "address", "ip", "ip address", "ipaddress", "cidr", "host", "network", "range", "prefix", "addr":
		return true
	}
	return false
}

func parseHosts(text, name string) ([]Entry, error) {
	var out []Entry
	for i, line := range strings.Split(text, "\n") {
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		p, err := ParseAddress(f[0])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %q is not an IP address or CIDR range", name, i+1, f[0])
		}
		if len(f) < 2 {
			return nil, fmt.Errorf("%s:%d: missing name for %s", name, i+1, f[0])
		}
		out = append(out, Entry{p, f[1], fmt.Sprintf("%s:%d", name, i+1)})
	}
	return out, nil
}

// Table answers lookups. The most specific entry wins; for equal
// specificity the entry added last wins.
type Table struct {
	exact  map[netip.Addr]Entry
	ranges []Entry // longest prefix first
}

// NewTable builds a table; later entries override earlier ones.
func NewTable(entries ...[]Entry) *Table {
	t := &Table{exact: map[netip.Addr]Entry{}}
	byRange := map[netip.Prefix]int{}
	for _, list := range entries {
		for _, e := range list {
			if e.Prefix.IsSingleIP() {
				t.exact[e.Prefix.Addr()] = e
				continue
			}
			if i, ok := byRange[e.Prefix]; ok {
				t.ranges[i] = e
				continue
			}
			byRange[e.Prefix] = len(t.ranges)
			t.ranges = append(t.ranges, e)
		}
	}
	sort.SliceStable(t.ranges, func(i, j int) bool { return t.ranges[i].Prefix.Bits() > t.ranges[j].Prefix.Bits() })
	return t
}

// Len is the number of entries.
func (t *Table) Len() int {
	if t == nil {
		return 0
	}
	return len(t.exact) + len(t.ranges)
}

// Lookup returns the entry covering ip.
func (t *Table) Lookup(ip netip.Addr) (Entry, bool) {
	if t == nil {
		return Entry{}, false
	}
	ip = ip.Unmap().WithZone("")
	if e, ok := t.exact[ip]; ok {
		return e, true
	}
	for _, e := range t.ranges {
		if e.Prefix.Contains(ip) {
			return e, true
		}
	}
	return Entry{}, false
}
