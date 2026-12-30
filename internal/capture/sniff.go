package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"regexp"
	"strings"
)

// DNSMessage is the part of a DNS message the analysis needs.
type DNSMessage struct {
	ID       uint16
	Response bool
	Question string
	Answers  []netip.Addr
}

func dnsName(m []byte, o int, depth int) (string, int, bool) {
	var labels []string
	for o < len(m) && depth < 20 {
		n := int(m[o])
		switch {
		case n == 0:
			return strings.Join(labels, "."), o + 1, true
		case n&0xc0 == 0xc0:
			if o+1 >= len(m) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(m[o:]) & 0x3fff)
			rest, _, ok := dnsName(m, ptr, depth+1)
			if !ok {
				return "", 0, false
			}
			if rest != "" {
				labels = append(labels, rest)
			}
			return strings.Join(labels, "."), o + 2, true
		default:
			if o+1+n > len(m) {
				return "", 0, false
			}
			labels = append(labels, string(m[o+1:o+1+n]))
			o += 1 + n
		}
	}
	return "", 0, false
}

// ParseDNS decodes a DNS message carried over UDP.
func ParseDNS(m []byte) (DNSMessage, bool) {
	var d DNSMessage
	if len(m) < 12 {
		return d, false
	}
	d.ID = binary.BigEndian.Uint16(m)
	d.Response = m[2]&0x80 != 0
	qd, an := int(binary.BigEndian.Uint16(m[4:])), int(binary.BigEndian.Uint16(m[6:]))
	o := 12
	for i := 0; i < qd; i++ {
		q, no, ok := dnsName(m, o, 0)
		if !ok || no+4 > len(m) {
			return d, true
		}
		if i == 0 {
			d.Question = strings.ToLower(q)
		}
		o = no + 4
	}
	for i := 0; i < an; i++ {
		_, no, ok := dnsName(m, o, 0)
		if !ok || no+10 > len(m) {
			return d, true
		}
		t := binary.BigEndian.Uint16(m[no:])
		rl := int(binary.BigEndian.Uint16(m[no+8:]))
		o = no + 10
		if o+rl > len(m) {
			return d, true
		}
		if t == 1 && rl == 4 {
			d.Answers = append(d.Answers, netip.AddrFrom4([4]byte(m[o:o+4])))
		} else if t == 28 && rl == 16 {
			d.Answers = append(d.Answers, netip.AddrFrom16([16]byte(m[o:o+16])))
		}
		o += rl
	}
	return d, true
}

// ParseSNI returns the server name from a TLS ClientHello, or "".
func ParseSNI(p []byte) string {
	if len(p) < 43 || p[0] != 0x16 || p[5] != 1 {
		return ""
	}
	o := 43
	at := func(i int) int {
		if i >= len(p) {
			return -1
		}
		return int(p[i])
	}
	u16 := func(i int) int {
		if i+2 > len(p) {
			return -1
		}
		return int(binary.BigEndian.Uint16(p[i:]))
	}
	n := at(o) // session id
	if n < 0 {
		return ""
	}
	o += 1 + n
	if n = u16(o); n < 0 { // cipher suites
		return ""
	}
	o += 2 + n
	if n = at(o); n < 0 { // compression
		return ""
	}
	o += 1 + n
	extLen := u16(o)
	if extLen < 0 {
		return ""
	}
	o += 2
	end := o + extLen
	if end > len(p) {
		end = len(p)
	}
	for o+4 <= end {
		t, l := u16(o), u16(o+2)
		if t == 0 {
			nl := u16(o + 7)
			if nl < 0 || o+9+nl > len(p) {
				return ""
			}
			return strings.ToLower(string(p[o+9 : o+9+nl]))
		}
		o += 4 + l
	}
	return ""
}

var httpRE = regexp.MustCompile(`(?is)^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH) [^\r\n]*\r\n(?:[^\r\n]*\r\n)*?host: *([^\r\n:]+)`)

// HTTPHost returns the Host header of a plain HTTP request, or "".
func HTTPHost(p []byte) string {
	if len(p) > 2048 {
		p = p[:2048]
	}
	if m := httpRE.FindSubmatch(p); m != nil {
		return strings.ToLower(string(m[2]))
	}
	return ""
}

var disco = []byte("TS\xf0\x9f\x92\xac")

// IsTailscaleDisco reports whether a UDP payload is a Tailscale discovery message.
func IsTailscaleDisco(p []byte) bool { return bytes.HasPrefix(p, disco) }

// IsWireGuardData reports whether a UDP payload looks like a WireGuard transport message.
func IsWireGuardData(p []byte) bool {
	return len(p) >= 32 && p[0] == 4 && p[1] == 0 && p[2] == 0 && p[3] == 0
}

// IsSTUN reports whether a UDP payload carries the STUN magic cookie.
func IsSTUN(p []byte) bool {
	return len(p) >= 20 && binary.BigEndian.Uint32(p[4:]) == 0x2112a442
}
