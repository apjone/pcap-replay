// Package testcap builds small synthetic captures for tests.
package testcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
)

// Pkt is a packet to synthesise.
type Pkt struct {
	TS       float64
	Src, Dst string
	Proto    uint8 // 6 or 17
	SPort    uint16
	DPort    uint16
	Flags    uint8 // TCP flags
	Payload  []byte
}

func csumless(p Pkt) []byte {
	src, dst := netip.MustParseAddr(p.Src).As4(), netip.MustParseAddr(p.Dst).As4()
	var l4 []byte
	if p.Proto == 6 {
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint16(l4, p.SPort)
		binary.BigEndian.PutUint16(l4[2:], p.DPort)
		l4[12] = 5 << 4
		l4[13] = p.Flags
	} else {
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4, p.SPort)
		binary.BigEndian.PutUint16(l4[2:], p.DPort)
		binary.BigEndian.PutUint16(l4[4:], uint16(8+len(p.Payload)))
	}
	l4 = append(l4, p.Payload...)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(l4)))
	ip[8] = 64
	ip[9] = p.Proto
	copy(ip[12:], src[:])
	copy(ip[16:], dst[:])
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:], 0x0800)
	return append(append(eth, ip...), l4...)
}

// Ethernet returns the Ethernet frame for p.
func Ethernet(p Pkt) []byte { return csumless(p) }

// Pcap returns a classic little-endian microsecond pcap file.
func Pcap(pkts []Pkt) []byte {
	var b bytes.Buffer
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h, 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 65535)
	binary.LittleEndian.PutUint32(h[20:], 1)
	b.Write(h)
	for _, p := range pkts {
		f := Ethernet(p)
		r := make([]byte, 16)
		sec := uint32(p.TS)
		binary.LittleEndian.PutUint32(r, sec)
		binary.LittleEndian.PutUint32(r[4:], uint32((p.TS-float64(sec))*1e6+0.5))
		binary.LittleEndian.PutUint32(r[8:], uint32(len(f)))
		binary.LittleEndian.PutUint32(r[12:], uint32(len(f)))
		b.Write(r)
		b.Write(f)
	}
	return b.Bytes()
}

func block(b *bytes.Buffer, typ uint32, body []byte) {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	n := uint32(12 + len(body))
	binary.Write(b, binary.LittleEndian, typ)
	binary.Write(b, binary.LittleEndian, n)
	b.Write(body)
	binary.Write(b, binary.LittleEndian, n)
}

// Pcapng returns a pcapng file with one Ethernet interface at nanosecond resolution.
func Pcapng(pkts []Pkt) []byte {
	var b bytes.Buffer
	shb := make([]byte, 16)
	binary.LittleEndian.PutUint32(shb, 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(shb[4:], 1)
	for i := 8; i < 16; i++ {
		shb[i] = 0xff
	}
	block(&b, 0x0a0d0d0a, shb)
	idb := make([]byte, 8)
	binary.LittleEndian.PutUint16(idb, 1)
	binary.LittleEndian.PutUint32(idb[4:], 65535)
	idb = append(idb, 9, 0, 1, 0, 9, 0, 0, 0) // if_tsresol = 10^-9
	idb = append(idb, 0, 0, 0, 0)             // opt_endofopt
	block(&b, 1, idb)
	for _, p := range pkts {
		f := Ethernet(p)
		ts := uint64(p.TS*1e9 + 0.5)
		e := make([]byte, 20)
		binary.LittleEndian.PutUint32(e[4:], uint32(ts>>32))
		binary.LittleEndian.PutUint32(e[8:], uint32(ts))
		binary.LittleEndian.PutUint32(e[12:], uint32(len(f)))
		binary.LittleEndian.PutUint32(e[16:], uint32(len(f)))
		block(&b, 6, append(e, f...))
	}
	return b.Bytes()
}

// DNSResponse builds a response for name with one A record.
func DNSResponse(id uint16, name, ip string) []byte {
	m := []byte{byte(id >> 8), byte(id), 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
	q := DNSName(name)
	m = append(m, q...)
	m = append(m, 0, 1, 0, 1)
	a := netip.MustParseAddr(ip).As4()
	m = append(m, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
	return append(m, a[:]...)
}

// DNSQuery builds a query for name.
func DNSQuery(id uint16, name string) []byte {
	m := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	m = append(m, DNSName(name)...)
	return append(m, 0, 1, 0, 1)
}

// DNSName encodes a domain name.
func DNSName(name string) []byte {
	var b []byte
	for _, l := range bytes.Split([]byte(name), []byte(".")) {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// ClientHello builds a minimal TLS ClientHello with an SNI extension.
func ClientHello(sni string) []byte {
	name := []byte(sni)
	ext := []byte{0, 0}
	sn := []byte{0, byte(len(name) + 3), 0, byte(len(name) >> 8), byte(len(name))}
	sn = append(sn, name...)
	ext = append(ext, byte(len(sn)>>8), byte(len(sn)))
	ext = append(ext, sn...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	body = append(body, 0, 2, 0x13, 0x01)    // cipher suites
	body = append(body, 1, 0)                // compression
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}
