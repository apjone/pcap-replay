// Package capture reads classic pcap and pcapng files and decodes IP packets.
// It has no dependency on libpcap.
package capture

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

// Frame is one captured link-layer frame.
type Frame struct {
	TS       float64 // seconds since the Unix epoch
	LinkType int
	Data     []byte
}

// ReadFile calls fn for every frame in a pcap or pcapng file.
func ReadFile(path string, fn func(Frame)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return Read(bufio.NewReaderSize(f, 1<<20), fn)
}

// Read is ReadFile for any reader.
func Read(r *bufio.Reader, fn func(Frame)) error {
	magic, err := r.Peek(4)
	if err != nil {
		return fmt.Errorf("not a capture file: %w", err)
	}
	if binary.LittleEndian.Uint32(magic) == 0x0a0d0d0a {
		return readPcapng(r, fn)
	}
	return readPcap(r, fn)
}

func readPcap(r *bufio.Reader, fn func(Frame)) error {
	hdr := make([]byte, 24)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return fmt.Errorf("short pcap header: %w", err)
	}
	var bo binary.ByteOrder
	div := 1e6
	switch binary.LittleEndian.Uint32(hdr) {
	case 0xa1b2c3d4:
		bo = binary.LittleEndian
	case 0xa1b23c4d:
		bo, div = binary.LittleEndian, 1e9
	case 0xd4c3b2a1:
		bo = binary.BigEndian
	case 0x4d3cb2a1:
		bo, div = binary.BigEndian, 1e9
	default:
		return errors.New("not a pcap or pcapng file")
	}
	lt := int(bo.Uint32(hdr[20:]) & 0xffff)
	ph := make([]byte, 16)
	for {
		if _, err := io.ReadFull(r, ph); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return nil
			}
			return err
		}
		sec, frac, cl := bo.Uint32(ph), bo.Uint32(ph[4:]), bo.Uint32(ph[8:])
		if cl > 1<<26 {
			return fmt.Errorf("corrupt pcap record (caplen %d)", cl)
		}
		data := make([]byte, cl)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil // truncated final record
		}
		fn(Frame{TS: float64(sec) + float64(frac)/div, LinkType: lt, Data: data})
	}
}

type iface struct {
	linkType int
	tsDiv    float64 // ticks per second
}

func readPcapng(r *bufio.Reader, fn func(Frame)) error {
	var bo binary.ByteOrder = binary.LittleEndian
	var ifs []iface
	head := make([]byte, 8)
	for {
		if _, err := io.ReadFull(r, head); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return nil
			}
			return err
		}
		btype := binary.LittleEndian.Uint32(head)
		if btype == 0x0a0d0d0a { // section header: byte order comes from the BOM
			bom := make([]byte, 4)
			if _, err := io.ReadFull(r, bom); err != nil {
				return err
			}
			if binary.LittleEndian.Uint32(bom) == 0x1a2b3c4d {
				bo = binary.LittleEndian
			} else {
				bo = binary.BigEndian
			}
			blen := bo.Uint32(head[4:])
			if blen < 12 || blen > 1<<26 {
				return fmt.Errorf("corrupt pcapng section header")
			}
			if _, err := r.Discard(int(blen) - 12); err != nil {
				return nil
			}
			ifs = ifs[:0]
			continue
		}
		btype = bo.Uint32(head)
		blen := bo.Uint32(head[4:])
		if blen < 12 || blen > 1<<26 {
			return fmt.Errorf("corrupt pcapng block (length %d)", blen)
		}
		body := make([]byte, blen-8)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil
		}
		switch btype {
		case 1: // interface description
			if len(body) < 8 {
				continue
			}
			it := iface{linkType: int(bo.Uint16(body)), tsDiv: 1e6}
			for o := 8; o+4 <= len(body)-4; {
				code, ol := bo.Uint16(body[o:]), int(bo.Uint16(body[o+2:]))
				if code == 0 {
					break
				}
				if code == 9 && ol >= 1 && o+4 < len(body) {
					v := body[o+4]
					if v&0x80 != 0 {
						it.tsDiv = math.Pow(2, float64(v&0x7f))
					} else {
						it.tsDiv = math.Pow(10, float64(v))
					}
				}
				o += 4 + (ol+3)&^3
			}
			ifs = append(ifs, it)
		case 6: // enhanced packet
			if len(body) < 24 {
				continue
			}
			id := bo.Uint32(body)
			it := iface{linkType: 1, tsDiv: 1e6}
			if int(id) < len(ifs) {
				it = ifs[id]
			}
			ts := uint64(bo.Uint32(body[4:]))<<32 | uint64(bo.Uint32(body[8:]))
			cl := int(bo.Uint32(body[12:]))
			if 20+cl > len(body) {
				cl = len(body) - 20
			}
			fn(Frame{TS: float64(ts) / it.tsDiv, LinkType: it.linkType, Data: body[20 : 20+cl]})
		}
		// simple packet blocks carry no timestamp, so they are skipped
	}
}
