// Package analysis follows one host through a capture: it names the peers it
// talks to, groups them, and detects notable events.
package analysis

import (
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/apjone/pcap-replay/internal/capture"
	"github.com/apjone/pcap-replay/internal/names"
)

// RGB is a display colour.
type RGB [3]uint8

// Palette shared by the renderers.
var (
	Cyan   = RGB{34, 211, 238}
	Amber  = RGB{245, 158, 11}
	Green  = RGB{52, 211, 153}
	Blue   = RGB{96, 165, 250}
	Purple = RGB{167, 139, 250}
	Red    = RGB{248, 113, 113}
	Grey   = RGB{148, 163, 184}
	Cycle  = []RGB{Cyan, {244, 114, 182}, {45, 212, 191}, {163, 230, 53}, {251, 146, 60}, {129, 140, 248}}
)

// Options controls the analysis.
type Options struct {
	Host           netip.Addr
	Label          string
	Internal       []netip.Prefix
	MaxNodes       int
	MaxInternal    int
	RedactInternal bool
	MaskPublic     bool
	ScanPorts      int
	BurstKB        int
	MaxBursts      int
	Names          *names.Table // user labels from --name and --names
	BeaconMin      int          // connections needed to call it beaconing
	BeaconJitter   float64      // max stddev/mean of the gaps
}

// DefaultInternal lists the ranges treated as the Internal Network by default.
var DefaultInternal = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"}

const (
	kindNone = iota
	kindDisco
	kindWG
	kindSTUN
)

// Record is one packet to or from the host.
type Record struct {
	TS    float64
	Out   bool
	Len   int32
	Group int32 // index into Result.Nodes
}

type raw struct {
	ts           float64
	rem          netip.Addr
	out          bool
	ln           int32
	proto        uint8
	rport, lport uint16
	kind         uint8
}

// Group is one node in the picture: a destination or a set of them.
type Group struct {
	Key      string
	Label    string
	Sub      string
	Color    RGB
	Internal bool
	First    float64
	Out, In  int64
	Hosts    int
}

// Event is something worth a caption.
type Event struct {
	Start, End float64
	Short      string // timeline label ("" = bar only)
	Color      RGB
	Caption    string
	Prio       int // lower wins
}

// Result is the outcome of Run.
type Result struct {
	T0, T1   float64
	Packets  int
	Nodes    []*Group // internet nodes first, then internal
	NumExt   int
	Records  []Record
	Events   []Event
	HTTPSeen bool
	DNSTo    []string // DNS resolvers on the internet the host used directly
	Scans    int
	Beacons  []Beacon
}

// Beacon is a run of regular outbound connections to one destination.
type Beacon struct {
	Label       string
	Port        uint16
	Count       int
	Interval    float64 // mean gap, seconds
	MinGap      float64
	MaxGap      float64
	Start, Stop float64
}

// knownIPs names well-known service addresses that have no DNS or SNI in captures.
var knownIPs = map[string][2]string{
	"168.63.129.16":   {"Azure WireServer", "VM agent and platform"},
	"169.254.169.254": {"Cloud metadata service", "instance metadata"},
}

var knownDNS = map[string]string{
	"8.8.8.8": "Google DNS", "8.8.4.4": "Google DNS", "2001:4860:4860::8888": "Google DNS", "2001:4860:4860::8844": "Google DNS",
	"1.1.1.1": "Cloudflare DNS", "1.0.0.1": "Cloudflare DNS", "9.9.9.9": "Quad9 DNS", "149.112.112.112": "Quad9 DNS",
	"208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
}

var portNames = map[uint16]string{53: "DNS", 853: "DNS over TLS", 123: "NTP", 80: "HTTP", 443: "HTTPS", 22: "SSH",
	3478: "STUN", 19302: "STUN", 5353: "mDNS", 1900: "SSDP", 67: "DHCP", 68: "DHCP", 25: "SMTP", 587: "SMTP",
	993: "IMAPS", 1883: "MQTT", 8883: "MQTT/TLS", 3389: "RDP", 445: "SMB", 5985: "WinRM", 5986: "WinRM",
	23: "Telnet", 21: "FTP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 5900: "VNC", 8080: "HTTP alt", 8443: "HTTPS alt"}

var (
	tsControl = netip.MustParsePrefix("192.200.0.0/24")
	cgnat     = netip.MustParsePrefix("100.64.0.0/10")
	derpRE    = regexp.MustCompile(`(^|\.)derp\w*\.tailscale\.com$`)
)

type analyzer struct {
	o         Options
	names     map[netip.Addr]string
	recs      []raw
	dnsq      map[[2]any]float64
	dnsEv     []dnsEvent
	synFrom   map[netip.Addr]int
	synOut    map[dstKey][]float64
	scan      map[scanKey]map[uint16]struct{}
	httpTS    []float64
	tailscale bool
}

type dnsEvent struct {
	ts       float64
	answered bool
}

type dstKey struct {
	ip   netip.Addr
	port uint16
}

type scanKey struct {
	src    netip.Addr
	bucket int64
}

// Run reads the capture and analyses traffic to and from o.Host.
func Run(path string, o Options) (*Result, error) {
	a := &analyzer{o: o, names: map[netip.Addr]string{}, dnsq: map[[2]any]float64{},
		synFrom: map[netip.Addr]int{}, synOut: map[dstKey][]float64{}, scan: map[scanKey]map[uint16]struct{}{}}
	err := capture.ReadFile(path, func(f capture.Frame) {
		p, ok := capture.Decode(f)
		if ok {
			a.add(f.TS, p)
		}
	})
	if err != nil {
		return nil, err
	}
	if len(a.recs) == 0 {
		return nil, fmt.Errorf("no packets to or from %s in %s", o.Host, path)
	}
	return a.finish(), nil
}

func (a *analyzer) internal(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, n := range a.o.Internal {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *analyzer) add(ts float64, p capture.Packet) {
	var r raw
	h := a.o.Host
	switch {
	case p.Src == h:
		r = raw{ts: ts, rem: p.Dst, out: true, rport: p.DPort, lport: p.SPort}
	case p.Dst == h:
		r = raw{ts: ts, rem: p.Src, out: false, rport: p.SPort, lport: p.DPort}
	default:
		return
	}
	r.ln, r.proto = int32(p.Len), p.Proto
	pay := p.Payload
	switch p.Proto {
	case 17:
		switch {
		case capture.IsTailscaleDisco(pay):
			r.kind = kindDisco
			a.tailscale = true
		case capture.IsWireGuardData(pay):
			r.kind = kindWG
		case capture.IsSTUN(pay) && (oneOf(r.rport, 3478, 19302) || oneOf(r.lport, 3478, 19302)):
			r.kind = kindSTUN
		}
		if p.SPort == 53 || p.DPort == 53 {
			if d, ok := capture.ParseDNS(pay); ok {
				k := [2]any{r.rem, d.ID}
				if !d.Response && r.out {
					a.dnsq[k] = ts
				} else if d.Response && !r.out {
					for _, ip := range d.Answers {
						if _, seen := a.names[ip]; !seen && d.Question != "" {
							a.names[ip] = d.Question
						}
					}
					if _, ok := a.dnsq[k]; ok {
						delete(a.dnsq, k)
						a.dnsEv = append(a.dnsEv, dnsEvent{ts, true})
					}
				}
			}
		}
	case 6:
		if len(pay) > 0 {
			if r.out && pay[0] == 0x16 {
				if s := capture.ParseSNI(pay); s != "" {
					a.names[r.rem] = s
				}
			} else if r.out {
				if hst := capture.HTTPHost(pay); hst != "" {
					if _, seen := a.names[r.rem]; !seen {
						a.names[r.rem] = hst
					}
				}
			}
			if _, platform := knownIPs[r.rem.String()]; (p.SPort == 80 || p.DPort == 80) && !platform {
				a.httpTS = append(a.httpTS, ts)
			}
		}
		if r.out && p.TCPFlags&0x12 == 0x02 {
			k := dstKey{r.rem, r.rport}
			a.synOut[k] = append(a.synOut[k], ts)
		}
		if !r.out && p.TCPFlags&0x12 == 0x02 { // SYN without ACK
			a.synFrom[r.rem]++
			k := scanKey{r.rem, int64(math.Floor(ts / 10))}
			if a.scan[k] == nil {
				a.scan[k] = map[uint16]struct{}{}
			}
			a.scan[k][r.lport] = struct{}{}
		}
	}
	a.recs = append(a.recs, r)
}

func oneOf(v uint16, xs ...uint16) bool {
	for _, x := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// Mask hides the host part of a public IP unless masking is off.
func (a *analyzer) mask(ip netip.Addr) string {
	if !a.o.MaskPublic {
		return ip.String()
	}
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.*.*", b[0], b[1])
	}
	return strings.SplitN(ip.String(), ":", 2)[0] + ":*"
}

type class struct {
	key, label, sub string
	color           RGB
	colorSet        bool
	internal        bool
	ip              netip.Addr
}

func (a *analyzer) classify(r raw) class {
	if e, ok := a.o.Names.Lookup(r.rem); ok {
		sub := portName(r.rport)
		if inbound(r) {
			sub = "inbound " + portName(r.lport)
		}
		key := "user:" + r.rem.String()
		if !e.Prefix.IsSingleIP() {
			key, sub = "range:"+e.Prefix.String(), "" // sub is filled in once hosts are counted
		}
		k := class{key: key, label: e.Label, sub: sub, internal: a.internal(r.rem), ip: r.rem}
		if k.internal {
			k.color, k.colorSet = Green, true
		}
		return k
	}
	if k, ok := knownIPs[r.rem.String()]; ok {
		return class{key: "known:" + r.rem.String(), label: k[0], sub: k[1], color: Blue, colorSet: true, internal: a.internal(r.rem), ip: r.rem}
	}
	name := a.names[r.rem]
	ts := ""
	if a.tailscale {
		ts = "Tailscale "
	}
	c := func(key, label, sub string, col RGB) class {
		return class{key: key, label: label, sub: sub, color: col, colorSet: true}
	}
	switch {
	case r.kind == kindDisco:
		return c("ts-disco", "Tailscale peer probes", "discovery pings", Purple)
	case r.kind == kindWG:
		k := c("wg", strings.TrimSpace(ts+"WireGuard tunnel"), "encrypted peer traffic", Purple)
		k.internal = a.internal(r.rem)
		return k
	case a.internal(r.rem):
		return class{key: "int:" + r.rem.String(), internal: true, ip: r.rem, color: Green, colorSet: true}
	case name != "" && derpRE.MatchString(name):
		return c("ts-derp", "Tailscale relay (DERP)", "encrypted relay", Purple)
	case name != "" && (strings.HasSuffix(name, "tailscale.com") || strings.HasSuffix(name, "tailscale.io")):
		if strings.Contains(name, "log") {
			return c("ts-log", "Tailscale logging", name, Purple)
		}
		return c("ts-ctrl", "Tailscale control plane", "coordination", Purple)
	case r.rem.Is4() && tsControl.Contains(r.rem):
		return c("ts-ctrl", "Tailscale control plane", "coordination", Purple)
	case r.rem.Is4() && cgnat.Contains(r.rem):
		return c("ts-net", "Tailnet devices", "100.64.0.0/10", Purple)
	case r.kind == kindSTUN || r.rport == 3478:
		if r.rport == 19302 {
			return c("gstun", "Google STUN", "NAT check", Blue)
		}
		col := Blue
		if a.tailscale {
			col = Purple
		}
		return c("stun", ts+"STUN checks", "NAT checks", col)
	case r.rport == 123 || r.lport == 123:
		if name != "" {
			return c("ntp", "NTP "+name, "clock sync", Blue)
		}
		return c("ntp", "NTP time servers", "clock sync", Blue)
	case r.rport == 53 || r.rport == 853:
		lab, ok := knownDNS[r.rem.String()]
		if !ok {
			lab = name
			if lab == "" {
				lab = a.mask(r.rem)
			}
		}
		sub := "DNS lookups"
		if r.rport == 853 {
			sub = "DNS over TLS"
		}
		return c("dns:"+lab, lab, sub, Amber)
	case r.proto == 17 && a.tailscale && (r.lport == 41641 || r.lport == 51820 || r.rport == 41641):
		return c("ts-disco", "Tailscale peer probes", "discovery pings", Purple)
	case name != "":
		return class{key: "name:" + name, label: name, sub: portName(r.rport)}
	case inbound(r):
		svc := portName(r.lport)
		return c("in:"+svc, "Inbound "+svc, "connections from the internet", Grey)
	}
	proto := "IP"
	if r.proto == 6 {
		proto = "TCP"
	} else if r.proto == 17 {
		proto = "UDP"
	}
	return c("ip:"+r.rem.String(), a.mask(r.rem), proto+" "+portName(r.rport), Grey)
}

// inbound reports whether the remote side is the client: it talks from a high
// port to a service port on the host.
func inbound(r raw) bool {
	if r.proto != 6 && r.proto != 17 {
		return false
	}
	_, named := portNames[r.lport]
	_, remoteNamed := portNames[r.rport]
	return r.rport >= 1024 && !remoteNamed && (named || r.lport < 1024)
}

func portName(p uint16) string {
	if n, ok := portNames[p]; ok {
		return n
	}
	return fmt.Sprintf("port %d", p)
}

func (a *analyzer) finish() *Result {
	for _, ts := range a.dnsq {
		a.dnsEv = append(a.dnsEv, dnsEvent{ts, false})
	}
	sort.Slice(a.dnsEv, func(i, j int) bool { return a.dnsEv[i].ts < a.dnsEv[j].ts })
	for _, n := range a.names {
		if strings.HasSuffix(n, "tailscale.com") || strings.HasSuffix(n, "tailscale.io") {
			a.tailscale = true
			break
		}
	}
	sort.SliceStable(a.recs, func(i, j int) bool { return a.recs[i].ts < a.recs[j].ts })

	// classify every packet
	type ginfo struct {
		class
		first   float64
		out, in int64
		hosts   map[netip.Addr]struct{}
	}
	infos := map[string]*ginfo{}
	keys := make([]string, len(a.recs))
	for i, r := range a.recs {
		c := a.classify(r)
		g := infos[c.key]
		if g == nil {
			g = &ginfo{class: c, first: r.ts, hosts: map[netip.Addr]struct{}{}}
			infos[c.key] = g
		}
		g.hosts[r.rem] = struct{}{}
		if r.out {
			g.out += int64(r.ln)
		} else {
			g.in += int64(r.ln)
		}
		keys[i] = c.key
	}
	total := func(g *ginfo) int64 { return g.out + g.in }
	byTotal := func(ks []string) {
		sort.SliceStable(ks, func(i, j int) bool {
			ti, tj := total(infos[ks[i]]), total(infos[ks[j]])
			if ti != tj {
				return ti > tj
			}
			return ks[i] < ks[j]
		})
	}

	mapping := map[string]string{}
	final := map[string]*Group{}
	// internal hosts and labelled internal addresses/ranges
	labelled := func(k string) bool { return strings.HasPrefix(k, "user:") || strings.HasPrefix(k, "range:") }
	var ints []string
	for k, g := range infos {
		if g.internal && (strings.HasPrefix(k, "int:") || labelled(k)) {
			ints = append(ints, k)
		}
	}
	byTotal(ints)
	nc, nh := 0, 0
	other := 0
	for i, k := range ints {
		g := infos[k]
		if i < a.o.MaxInternal && labelled(k) {
			final[k] = &Group{Key: k, Label: g.label, Sub: g.sub, Color: Green, Internal: true, First: g.first}
			mapping[k] = k
			continue
		}
		if i < a.o.MaxInternal {
			client := a.synFrom[g.ip] > 0
			role, sub := "", ""
			if client {
				nc++
				role, sub = fmt.Sprintf("Internal client %d", nc), "connects to the device"
			} else {
				nh++
				role, sub = fmt.Sprintf("Internal host %d", nh), "local device"
			}
			lab := role
			if !a.o.RedactInternal {
				lab = g.ip.String()
				sub = strings.ToLower(strings.TrimRight(role, " 0123456789")) + " · " + sub
			}
			final[k] = &Group{Key: k, Label: lab, Sub: sub, Color: Green, Internal: true, First: g.first}
			mapping[k] = k
		} else {
			mapping[k] = "int-other"
			other++
		}
	}
	if other > 0 {
		final["int-other"] = &Group{Key: "int-other", Label: "Other Internal Network", Sub: fmt.Sprintf("%d hosts", other), Color: Green, Internal: true}
	}
	// internet groups (and internal WireGuard)
	var ext []string
	for k, g := range infos {
		if !g.internal {
			ext = append(ext, k)
		} else if !strings.HasPrefix(k, "int:") && !labelled(k) {
			mapping[k] = k
			final[k] = &Group{Key: k, Label: g.label, Sub: g.sub, Color: g.color, Internal: true, First: g.first}
		}
	}
	byTotal(ext)
	ci := 0
	for i, k := range ext {
		g := infos[k]
		if i >= a.o.MaxNodes {
			mapping[k] = "ext-other"
			continue
		}
		col := g.color
		if !g.colorSet {
			col = Cycle[ci%len(Cycle)]
			ci++
		}
		mapping[k] = k
		final[k] = &Group{Key: k, Label: g.label, Sub: g.sub, Color: col, First: g.first}
	}
	if len(ext) > a.o.MaxNodes {
		final["ext-other"] = &Group{Key: "ext-other", Label: "Other internet", Sub: fmt.Sprintf("%d more destinations", len(ext)-a.o.MaxNodes), Color: Grey}
	}
	// totals per final group
	for i, r := range a.recs {
		g := final[mapping[keys[i]]]
		if r.out {
			g.Out += int64(r.ln)
		} else {
			g.In += int64(r.ln)
		}
	}
	for k, g := range infos {
		final[mapping[k]].Hosts += len(g.hosts)
	}
	for _, g := range final {
		pl := "s"
		if g.Hosts == 1 {
			pl = ""
		}
		switch {
		case strings.HasPrefix(g.Key, "in:"):
			g.Sub = fmt.Sprintf("%d host%s connected in", g.Hosts, pl)
		case strings.HasPrefix(g.Key, "range:"):
			g.Sub = fmt.Sprintf("%d host%s", g.Hosts, pl)
			if !(g.Internal && a.o.RedactInternal) && !(!g.Internal && a.o.MaskPublic) {
				g.Sub += " in " + strings.TrimPrefix(g.Key, "range:")
			}
		}
	}

	// order: internet by colour family then size; internal by size, "other" last
	rank := func(c RGB) int {
		switch c {
		case Purple:
			return 0
		case Blue:
			return 1
		case Amber:
			return 2
		case Grey:
			return 4
		}
		return 3
	}
	var extN, intN []*Group
	for _, g := range final {
		if g.Internal {
			intN = append(intN, g)
		} else {
			extN = append(extN, g)
		}
	}
	sort.SliceStable(extN, func(i, j int) bool {
		ri, rj := rank(extN[i].Color), rank(extN[j].Color)
		if ri != rj {
			return ri < rj
		}
		if extN[i].Out+extN[i].In != extN[j].Out+extN[j].In {
			return extN[i].Out+extN[i].In > extN[j].Out+extN[j].In
		}
		return extN[i].Key < extN[j].Key
	})
	sort.SliceStable(intN, func(i, j int) bool {
		oi, oj := intN[i].Key == "int-other", intN[j].Key == "int-other"
		if oi != oj {
			return oj
		}
		if intN[i].Out+intN[i].In != intN[j].Out+intN[j].In {
			return intN[i].Out+intN[i].In > intN[j].Out+intN[j].In
		}
		return intN[i].Key < intN[j].Key
	})
	res := &Result{T0: a.recs[0].ts, T1: a.recs[len(a.recs)-1].ts, Packets: len(a.recs), NumExt: len(extN)}
	res.Nodes = append(extN, intN...)
	idx := map[string]int32{}
	for i, g := range res.Nodes {
		idx[g.Key] = int32(i)
	}
	res.Records = make([]Record, len(a.recs))
	for i, r := range a.recs {
		res.Records[i] = Record{TS: r.ts, Out: r.out, Len: r.ln, Group: idx[mapping[keys[i]]]}
	}
	res.HTTPSeen = len(a.httpTS) > 0
	seen := map[string]bool{}
	for _, g := range extN {
		if strings.HasPrefix(g.Key, "dns:") && !seen[g.Label] {
			res.DNSTo = append(res.DNSTo, g.Label)
			seen[g.Label] = true
		}
	}
	sort.Strings(res.DNSTo)
	res.Events = a.events(res, idx, mapping)
	for _, e := range res.Events {
		if e.Short == "Port scan" {
			res.Scans++
		}
	}
	return res
}

// HumanBytes formats a byte count.
func HumanBytes(b float64) string {
	switch {
	case b >= 1e9:
		return fmt.Sprintf("%.1f GB", b/1e9)
	case b >= 1e6:
		return fmt.Sprintf("%.1f MB", b/1e6)
	case b >= 1e3:
		return fmt.Sprintf("%.0f KB", b/1e3)
	}
	return fmt.Sprintf("%d B", int64(b))
}

// HumanDuration formats seconds.
func HumanDuration(s float64) string {
	n := int(math.Round(s))
	switch {
	case n >= 3600:
		return fmt.Sprintf("%d h %d min", n/3600, n%3600/60)
	case n >= 60:
		return fmt.Sprintf("%d minutes", n/60)
	}
	return fmt.Sprintf("%d seconds", n)
}

func runs(xs []int64, gap int64) [][2]int64 {
	var out [][2]int64
	for _, x := range xs {
		if len(out) > 0 && x-out[len(out)-1][1] <= gap {
			out[len(out)-1][1] = x
		} else {
			out = append(out, [2]int64{x, x})
		}
	}
	return out
}

func (a *analyzer) events(res *Result, idx map[string]int32, mapping map[string]string) []Event {
	var ev []Event
	label := func(ip netip.Addr) string {
		for i := range a.recs {
			if a.recs[i].rem == ip {
				return res.Nodes[res.Records[i].Group].Label
			}
		}
		return ip.String()
	}
	// port scans
	scans := map[netip.Addr][]int64{}
	for k, ports := range a.scan {
		if len(ports) >= a.o.ScanPorts {
			scans[k.src] = append(scans[k.src], k.bucket)
		}
	}
	srcs := make([]netip.Addr, 0, len(scans))
	for s := range scans {
		srcs = append(srcs, s)
	}
	sort.Slice(srcs, func(i, j int) bool { return srcs[i].Less(srcs[j]) })
	for _, src := range srcs {
		bs := scans[src]
		sort.Slice(bs, func(i, j int) bool { return bs[i] < bs[j] })
		who := "internet host " + a.mask(src)
		if a.internal(src) {
			who = label(src)
		}
		for _, r := range runs(bs, 3) {
			ports := map[uint16]struct{}{}
			for b := r[0]; b <= r[1]; b++ {
				for p := range a.scan[scanKey{src, b}] {
					ports[p] = struct{}{}
				}
			}
			ev = append(ev, Event{Start: float64(r[0] * 10), End: float64(r[1]*10 + 10), Short: "Port scan", Color: Red,
				Caption: fmt.Sprintf("Port scan: %s probes %s ports on %s", who, commas(len(ports)), a.o.Label), Prio: 0})
		}
	}
	// DNS failures
	type okn struct{ ok, nok int }
	win := map[int64]*okn{}
	for _, d := range a.dnsEv {
		w := int64(math.Floor(d.ts / 60))
		if win[w] == nil {
			win[w] = &okn{}
		}
		if d.answered {
			win[w].ok++
		} else {
			win[w].nok++
		}
	}
	var bad []int64
	for w, c := range win {
		if c.nok >= 3 && float64(c.ok) <= 0.2*float64(c.ok+c.nok) {
			bad = append(bad, w)
		}
	}
	sort.Slice(bad, func(i, j int) bool { return bad[i] < bad[j] })
	for _, r := range runs(bad, 1) {
		n := 0
		for w := r[0]; w <= r[1]; w++ {
			if c := win[w]; c != nil {
				n += c.nok
			}
		}
		s := math.Max(float64(r[0]*60), res.T0)
		e := math.Min(float64(r[1]*60+60), res.T1)
		ev = append(ev, Event{Start: s, End: e, Short: "DNS failing", Color: Amber,
			Caption: fmt.Sprintf("DNS failing: %d lookups went unanswered over %s", n, HumanDuration(e-s)), Prio: 1})
	}
	// bursts
	type win2 struct{ o, i int64 }
	per := map[int32]map[int64]*win2{}
	for _, r := range res.Records {
		w := int64(math.Floor(r.TS / 10))
		m := per[r.Group]
		if m == nil {
			m = map[int64]*win2{}
			per[r.Group] = m
		}
		if m[w] == nil {
			m[w] = &win2{}
		}
		if r.Out {
			m[w].o += int64(r.Len)
		} else {
			m[w].i += int64(r.Len)
		}
	}
	type burst struct {
		tot, o, i int64
		s, e      float64
		g         int32
	}
	var bursts []burst
	for g, ws := range per {
		var hot []int64
		for w, v := range ws {
			if v.o+v.i >= int64(a.o.BurstKB)*1000 {
				hot = append(hot, w)
			}
		}
		sort.Slice(hot, func(i, j int) bool { return hot[i] < hot[j] })
		for _, r := range runs(hot, 3) {
			var o, i int64
			for w := r[0]; w <= r[1]; w++ {
				if v := ws[w]; v != nil {
					o += v.o
					i += v.i
				}
			}
			bursts = append(bursts, burst{o + i, o, i, float64(r[0] * 10), float64(r[1]*10 + 10), g})
		}
	}
	sort.Slice(bursts, func(i, j int) bool {
		if bursts[i].tot != bursts[j].tot {
			return bursts[i].tot > bursts[j].tot
		}
		return bursts[i].s < bursts[j].s
	})
	if len(bursts) > a.o.MaxBursts {
		bursts = bursts[:a.o.MaxBursts]
	}
	for _, b := range bursts {
		g := res.Nodes[b.g]
		var cap string
		switch {
		case g.Internal:
			cap = fmt.Sprintf("%s sent to %s on the Internal Network", HumanBytes(float64(b.o)), g.Label)
			if b.i > 1e5 {
				cap += fmt.Sprintf(", %s back", HumanBytes(float64(b.i)))
			}
		case b.o >= b.i:
			cap = fmt.Sprintf("%s sent to %s", HumanBytes(float64(b.o)), g.Label)
			if b.i > 1e5 {
				cap += fmt.Sprintf(" (%s back)", HumanBytes(float64(b.i)))
			}
		default:
			cap = fmt.Sprintf("%s downloaded from %s", HumanBytes(float64(b.i)), g.Label)
			if b.o > 1e5 {
				cap += fmt.Sprintf(" (%s sent)", HumanBytes(float64(b.o)))
			}
		}
		short := strings.SplitN(g.Label, " (", 2)[0]
		if g.Internal {
			short = "Internal"
		}
		if len(short) > 18 {
			short = short[:18]
		}
		ev = append(ev, Event{Start: b.s, End: b.e, Short: short, Color: g.Color, Caption: cap, Prio: 2})
	}
	// beaconing: regular outbound connections to one destination
	bkeys := make([]dstKey, 0, len(a.synOut))
	for k := range a.synOut {
		bkeys = append(bkeys, k)
	}
	sort.Slice(bkeys, func(i, j int) bool {
		if bkeys[i].ip != bkeys[j].ip {
			return bkeys[i].ip.Less(bkeys[j].ip)
		}
		return bkeys[i].port < bkeys[j].port
	})
	for _, k := range bkeys {
		ts := a.synOut[k]
		if len(ts) < a.o.BeaconMin || a.internal(k.ip) {
			continue
		}
		sort.Float64s(ts)
		// collapse SYN retransmissions (within 3 s) into one attempt
		var at []float64
		for _, t := range ts {
			if len(at) == 0 || t-at[len(at)-1] > 3 {
				at = append(at, t)
			}
		}
		if len(at) < a.o.BeaconMin {
			continue
		}
		var sum, mn, mx float64
		mn = math.Inf(1)
		gaps := make([]float64, len(at)-1)
		for i := 1; i < len(at); i++ {
			g := at[i] - at[i-1]
			gaps[i-1] = g
			sum += g
			mn, mx = math.Min(mn, g), math.Max(mx, g)
		}
		mean := sum / float64(len(gaps))
		var v float64
		for _, g := range gaps {
			v += (g - mean) * (g - mean)
		}
		sd := math.Sqrt(v / float64(len(gaps)))
		if mean < 5 || sd/mean > a.o.BeaconJitter {
			continue
		}
		b := Beacon{Label: label(k.ip), Port: k.port, Count: len(at), Interval: mean, MinGap: mn, MaxGap: mx, Start: at[0], Stop: at[len(at)-1]}
		res.Beacons = append(res.Beacons, b)
		ev = append(ev, Event{Start: b.Start, End: b.Stop, Short: "Beacon", Color: Red, Prio: 3,
			Caption: fmt.Sprintf("Beaconing: %d connections to %s:%d, every %.0f s (gaps %.0f–%.0f s)", b.Count, b.Label, b.Port, mean, mn, mx)})
	}
	// first contacts
	for _, g := range res.Nodes[:res.NumExt] {
		if g.First > 0 && g.First-res.T0 > 30 {
			ev = append(ev, Event{Start: g.First, End: g.First, Color: g.Color, Caption: "First contact: " + g.Label, Prio: 4})
		}
	}
	// plain HTTP
	if len(a.httpTS) > 0 {
		sort.Float64s(a.httpTS)
		s, e := a.httpTS[0], a.httpTS[0]
		flush := func() {
			ev = append(ev, Event{Start: s, End: e, Short: "Plain HTTP", Color: Amber,
				Caption: "Plain HTTP (port 80) in use: readable by anyone on the path", Prio: 5})
		}
		for _, t := range a.httpTS[1:] {
			if t-e <= 120 {
				e = t
			} else {
				flush()
				s, e = t, t
			}
		}
		flush()
	}
	for i := range ev {
		ev[i].Start = math.Max(ev[i].Start, res.T0)
		ev[i].End = math.Max(ev[i].End, ev[i].Start)
	}
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Start < ev[j].Start })
	return ev
}

func commas(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
