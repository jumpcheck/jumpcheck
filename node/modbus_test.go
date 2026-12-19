package node

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

func mbap(fc byte, addr, qty uint16, extra ...byte) []byte {
	pdu := append([]byte{fc, 0, 0, 0, 0}, extra...)
	binary.BigEndian.PutUint16(pdu[1:3], addr)
	binary.BigEndian.PutUint16(pdu[3:5], qty)
	h := []byte{0x12, 0x34, 0, 0, 0, 0, 0x01}
	binary.BigEndian.PutUint16(h[4:6], uint16(len(pdu)+1))
	return append(h, pdu...)
}

// P2: reads pass byte for byte; everything else stops the relay before any byte of the frame reaches the target.
func TestModbusReadOnly(t *testing.T) {
	reads := bytes.Join([][]byte{mbap(1, 0, 2000), mbap(2, 7, 1), mbap(3, 40, 125), mbap(4, 0, 1)}, nil)
	var got bytes.Buffer
	if n, err := modbusReadOnly(&got, bytes.NewReader(reads)); err != nil || n != int64(len(reads)) ||
		!bytes.Equal(got.Bytes(), reads) {
		t.Fatalf("reads: n=%d err=%v", n, err)
	}
	for name, frame := range map[string][]byte{
		"write single coil (5)":            mbap(5, 0, 0xff00),
		"write single register (6)":        mbap(6, 40, 1234),
		"write multiple coils (15)":        mbap(15, 0, 8, 1, 0xff),
		"write multiple registers (16)":    mbap(16, 40, 1, 2, 0x04, 0xd2),
		"read/write multiple (23)":         mbap(23, 0, 1, 0, 40, 0, 1, 2, 0, 1),
		"mask write register (22)":         mbap(22, 40, 0xffff, 0, 0),
		"encapsulated interface (43)":      mbap(43, 0x0e01, 0),
		"diagnostics (8)":                  mbap(8, 1, 0),
		"read holding registers qty 0":     mbap(3, 0, 0),
		"read holding registers qty 126":   mbap(3, 0, 126),
		"read coils qty 2001":              mbap(1, 0, 2001),
		"read with trailing bytes":         mbap(3, 0, 1, 0),
		"protocol id 1":                    func() []byte { f := mbap(3, 0, 1); f[3] = 1; return f }(),
		"length 255 (beyond the protocol)": func() []byte { f := mbap(3, 0, 1); f[4], f[5] = 0, 255; return f }(),
	} {
		var dst bytes.Buffer
		ok := mbap(3, 0, 1)
		_, err := modbusReadOnly(&dst, bytes.NewReader(append(append([]byte{}, ok...), frame...)))
		if !errors.Is(err, errViewViolation) {
			t.Errorf("%s: err %v, want a view violation", name, err)
		}
		if !bytes.Equal(dst.Bytes(), ok) {
			t.Errorf("%s: %d bytes reached the target, want only the read before it", name, dst.Len())
		}
	}
}

// Whatever the client sends, only complete, allowed read frames reach the target.
func FuzzModbusReadOnly(f *testing.F) {
	f.Add(mbap(3, 0, 1))
	f.Add(mbap(6, 40, 1234))
	f.Add(append(mbap(4, 0, 125), mbap(16, 0, 1, 2, 0, 1)...))
	f.Fuzz(func(t *testing.T, in []byte) {
		var dst bytes.Buffer
		_, _ = modbusReadOnly(&dst, bytes.NewReader(in))
		out := dst.Bytes()
		if len(out)%12 != 0 {
			t.Fatalf("partial frame forwarded: %d bytes", len(out))
		}
		for i := 0; i < len(out); i += 12 {
			fc, qty := out[i+7], binary.BigEndian.Uint16(out[i+10:i+12])
			if out[i+2] != 0 || out[i+3] != 0 || fc < 1 || fc > 4 || qty == 0 || (fc > 2 && qty > 125) || qty > 2000 {
				t.Fatalf("forwarded a frame that is not an allowed read: % x", out[i:i+12])
			}
		}
	})
}

// P2 end to end: through both nodes a read reaches the PLC and its answer comes back; a write never reaches it, the
// channel ends, and the close record says view_violation.
func TestModbusThroughTwoNodesIsReadOnly(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	c, err := l.reachTo("modbus", "10.0.3.14:502")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	read := mbap(3, 40, 2)
	if _, err := c.Write(read); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(read))
	if err := within(5*time.Second, func() error { _, err := io.ReadFull(c, got); return err }); err != nil ||
		!bytes.Equal(got, read) {
		t.Fatalf("read answer: %x, %v", got, err)
	}
	_, _ = c.Write(mbap(6, 40, 1234))
	if err := within(5*time.Second, func() error { _, err := io.ReadFull(c, got[:1]); return err }); err == nil {
		t.Fatal("the channel stayed open after a write")
	}
	var r jcss.Obj
	for i := 0; i < 50 && r == nil; i++ {
		if r = l.last("node-3", "close"); r == nil {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if r == nil || r["reason"] != "view_violation" {
		t.Fatalf("close record at node-3: %v", r)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !bytes.Equal(l.plcGot, read) {
		t.Fatalf("the PLC received % x, want only the read", l.plcGot)
	}
	if o := lastLocked(l, "node-3", "open_ok"); o["rule_kind"] != "modbus" || o["scope"] != "view" {
		t.Fatalf("open_ok: %v", o)
	}
}

// lastLocked is lab.last for a caller that holds l.mu.
func lastLocked(l *lab, node, kind string) jcss.Obj {
	rs := l.records[node]
	for i := len(rs) - 1; i >= 0; i-- {
		if rs[i]["kind"] == kind {
			return rs[i]
		}
	}
	return jcss.Obj{}
}
