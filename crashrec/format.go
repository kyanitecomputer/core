// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package crashrec

import (
	"encoding/binary"
	"hash/crc32"
)

// The region starts with a control block, followed by one crash record: a
// header and its payload, the text the runtime printed while the system was
// dying. All fields are little endian and aligned, because the region may be
// device memory that refuses unaligned accesses.
//
//	control block, 32 bytes at 0
//	  0  magic     "KYCT"
//	  4  version   uint8, 5 intent uint8, 6 reserved uint16
//	  8  boot      uint32  boots counted since the region was last empty
//	  12 reserved  4 x uint32
//	  28 crc       uint32  CRC-32C of bytes 0..28
//
//	record header, 48 bytes at recOff
//	  0  magic     "KYCR"
//	  4  version   uint8, 5 reason uint8, 6 flags uint16
//	  8  length    uint32  payload bytes
//	  12 boot      uint32  boot counter of the boot that wrote the record
//	  16 uptime    int64   nanoseconds from the start of that boot
//	  24 payload   uint32  CRC-32C of the payload
//	  28 reset     uint32  raw reset status of that boot
//	  32 reserved  3 x uint32
//	  44 crc       uint32  CRC-32C of bytes 4..44, the magic is the commit
const (
	ctlSize = 32
	// recOff leaves room for a second control block and keeps the header
	// aligned to a cache line.
	recOff  = 64
	hdrSize = 48

	// MinSize is the smallest region [Open] accepts: both blocks and 64 bytes
	// of payload.
	MinSize = recOff + hdrSize + 64

	version = 1

	flagTruncated = 1 << 0
)

var (
	ctlMagic = [4]byte{'K', 'Y', 'C', 'T'}
	recMagic = [4]byte{'K', 'Y', 'C', 'R'}

	// castagnoli is built at program start, so that the crash path never
	// allocates it.
	castagnoli = crc32.MakeTable(crc32.Castagnoli)
)

func crc(p []byte) uint32 { return crc32.Checksum(p, castagnoli) }

// control is the decoded control block.
type control struct {
	boot   uint32
	intent Intent
}

func putControl(mem []byte, c control) {
	b := mem[:ctlSize]
	clear(b)
	copy(b, ctlMagic[:])
	b[4] = version
	b[5] = byte(c.intent)
	binary.LittleEndian.PutUint32(b[8:], c.boot)
	binary.LittleEndian.PutUint32(b[28:], crc(b[:28]))
}

// getControl decodes the control block, false if it is absent or damaged.
func getControl(mem []byte) (control, bool) {
	b := mem[:ctlSize]
	if [4]byte(b[:4]) != ctlMagic || b[4] != version ||
		binary.LittleEndian.Uint32(b[28:]) != crc(b[:28]) {
		return control{}, false
	}
	return control{boot: binary.LittleEndian.Uint32(b[8:]), intent: Intent(b[5])}, true
}

// header is the decoded record header.
type header struct {
	length  uint32
	boot    uint32
	uptime  int64
	payload uint32
	reset   uint32
	reason  Reason
	flags   uint16
}

// put stores everything but the magic, which commits the first write and is
// set by the caller.
func (h *header) put(mem []byte) {
	b := mem[recOff : recOff+hdrSize]
	clear(b[4:])
	b[4] = version
	b[5] = byte(h.reason)
	binary.LittleEndian.PutUint16(b[6:], h.flags)
	binary.LittleEndian.PutUint32(b[8:], h.length)
	binary.LittleEndian.PutUint32(b[12:], h.boot)
	binary.LittleEndian.PutUint64(b[16:], uint64(h.uptime))
	binary.LittleEndian.PutUint32(b[24:], h.payload)
	binary.LittleEndian.PutUint32(b[28:], h.reset)
	binary.LittleEndian.PutUint32(b[44:], crc(b[4:44]))
}

// sealHeader stores the header CRC after the fields changed.
func sealHeader(mem []byte) {
	b := mem[recOff : recOff+hdrSize]
	binary.LittleEndian.PutUint32(b[44:], crc(b[4:44]))
}

func hasMagic(mem []byte) bool {
	return [4]byte(mem[recOff:recOff+4]) == recMagic
}

func setMagic(mem []byte) { copy(mem[recOff:], recMagic[:]) }

func clearMagic(mem []byte) { clear(mem[recOff : recOff+4]) }

// getHeader decodes the header, false if its CRC or version is wrong.
func getHeader(mem []byte) (header, bool) {
	b := mem[recOff : recOff+hdrSize]
	h := header{
		reason:  Reason(b[5]),
		flags:   binary.LittleEndian.Uint16(b[6:]),
		length:  binary.LittleEndian.Uint32(b[8:]),
		boot:    binary.LittleEndian.Uint32(b[12:]),
		uptime:  int64(binary.LittleEndian.Uint64(b[16:])),
		payload: binary.LittleEndian.Uint32(b[24:]),
		reset:   binary.LittleEndian.Uint32(b[28:]),
	}
	ok := b[4] == version && binary.LittleEndian.Uint32(b[44:]) == crc(b[4:44])
	return h, ok
}

// capacity is the payload space of a region of size n.
func capacity(n int) int { return n - recOff - hdrSize }
