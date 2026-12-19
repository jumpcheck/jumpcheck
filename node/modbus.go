package node

import (
	"encoding/binary"
	"errors"
	"io"
)

// errViewViolation ends a channel whose client sent something a view-scope rule does not allow.
var errViewViolation = errors.New("view violation")

// modbusReadOnly relays Modbus/TCP requests from the client to the target and passes only reads (P2, operator
// 2026-12-07): function codes 1 to 4 (coils, discrete inputs, holding registers, input registers), each a complete
// MBAP frame with protocol id 0, a PDU of exactly five bytes and a quantity inside the protocol's own limits
// (Modbus Application Protocol 1.1b3, sections 6.1 to 6.4). Anything else, a malformed frame included, returns
// errViewViolation before a byte of that frame reaches the target. A clean end between frames returns nil. It
// returns the number of bytes written to dst.
func modbusReadOnly(dst io.Writer, src io.Reader) (int64, error) {
	var n int64
	var f [12]byte // MBAP header (7 bytes) and a read request's PDU after the unit id (5 bytes)
	for {
		if _, err := io.ReadFull(src, f[:7]); err != nil {
			if errors.Is(err, io.EOF) {
				return n, nil
			}
			return n, err
		}
		// transaction id f[0:2] is the client's; protocol id must be 0; length counts unit id and PDU.
		if binary.BigEndian.Uint16(f[2:4]) != 0 || binary.BigEndian.Uint16(f[4:6]) != 6 {
			return n, errViewViolation
		}
		if _, err := io.ReadFull(src, f[7:12]); err != nil {
			return n, err
		}
		qty := binary.BigEndian.Uint16(f[10:12])
		switch f[7] {
		case 1, 2: // read coils, read discrete inputs
			if qty < 1 || qty > 2000 {
				return n, errViewViolation
			}
		case 3, 4: // read holding registers, read input registers
			if qty < 1 || qty > 125 {
				return n, errViewViolation
			}
		default:
			return n, errViewViolation
		}
		w, err := dst.Write(f[:12])
		n += int64(w)
		if err != nil {
			return n, err
		}
	}
}
