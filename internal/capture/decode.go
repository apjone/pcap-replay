package capture

import (
	"encoding/binary"
	"net/netip"
)

// Packet is the IP-level view of a frame.
type Packet struct {
	Src, Dst     netip.Addr
	Proto        uint8 // 6 TCP, 17 UDP, ...
	SPort, DPort uint16
	Len          int // IP total length (header + payload)
	Payload      []byte
	TCPFlags     uint8
}

// Link types handled.
const (
	LinkNull     = 0
	LinkEthernet = 1
	LinkRaw      = 101
	LinkRawAlt   = 12
	LinkIPv4     = 228
	LinkIPv6     = 229
	LinkSLL      = 113
	LinkSLL2     = 276
)

func ipLayer(lt int, b []byte) ([]byte, bool) {
	var et uint16
	o := 0
	switch lt {
	case LinkEthernet:
		if len(b) < 14 {
			return nil, false
		}
		o, et = 14, binary.BigEndian.Uint16(b[12:])
		for (et == 0x8100 || et == 0x88a8) && len(b) >= o+4 {
			et = binary.BigEndian.Uint16(b[o+2:])
			o += 4
		}
	case LinkSLL:
		if len(b) < 16 {
			return nil, false
		}
		o, et = 16, binary.BigEndian.Uint16(b[14:])
	case LinkSLL2:
		if len(b) < 20 {
			return nil, false
		}
		o, et = 20, binary.BigEndian.Uint16(b[0:])
	case LinkRaw, LinkRawAlt, LinkIPv4, LinkIPv6:
		o = 0
		et = 0x800
	case LinkNull:
		o, et = 4, 0x800
	default:
		return nil, false
	}
	if o >= len(b) {
		return nil, false
	}
	p := b[o:]
	if et == 0x800 || et == 0x86dd {
		return p, true
	}
	return nil, false
}

// Decode extracts IPv4/IPv6 + TCP/UDP fields. ok is false for non-IP frames.
func Decode(f Frame) (p Packet, ok bool) {
	ip, ok := ipLayer(f.LinkType, f.Data)
	if !ok || len(ip) < 1 {
		return p, false
	}
	var l4 []byte
	switch ip[0] >> 4 {
	case 4:
		if len(ip) < 20 {
			return p, false
		}
		ihl := int(ip[0]&15) * 4
		tot := int(binary.BigEndian.Uint16(ip[2:]))
		p.Proto = ip[9]
		p.Src = netip.AddrFrom4([4]byte(ip[12:16]))
		p.Dst = netip.AddrFrom4([4]byte(ip[16:20]))
		p.Len = tot
		if tot > len(ip) {
			tot = len(ip)
		}
		if ihl < 20 || ihl > tot {
			return p, true
		}
		if binary.BigEndian.Uint16(ip[6:])&0x1fff != 0 { // later fragment
			return p, true
		}
		l4 = ip[ihl:tot]
	case 6:
		if len(ip) < 40 {
			return p, false
		}
		p.Proto = ip[6]
		p.Src = netip.AddrFrom16([16]byte(ip[8:24]))
		p.Dst = netip.AddrFrom16([16]byte(ip[24:40]))
		pl := int(binary.BigEndian.Uint16(ip[4:]))
		p.Len = 40 + pl
		end := 40 + pl
		if end > len(ip) {
			end = len(ip)
		}
		l4 = ip[40:end]
		for (p.Proto == 0 || p.Proto == 43 || p.Proto == 60) && len(l4) >= 8 {
			n := (int(l4[1]) + 1) * 8
			if n > len(l4) {
				return p, true
			}
			p.Proto, l4 = l4[0], l4[n:]
		}
	default:
		return p, false
	}
	switch p.Proto {
	case 6:
		if len(l4) >= 20 {
			p.SPort, p.DPort = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
			p.TCPFlags = l4[13]
			if off := int(l4[12]>>4) * 4; off >= 20 && off <= len(l4) {
				p.Payload = l4[off:]
			}
		}
	case 17:
		if len(l4) >= 8 {
			p.SPort, p.DPort = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
			p.Payload = l4[8:]
		}
	}
	return p, true
}
