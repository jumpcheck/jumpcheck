package node

import (
	"encoding/binary"
	"errors"
	"io"
	"net"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// clientBanner is what a client's first bytes must be (RFC 4253 4.2: only the server may send lines before its
// version string). x/crypto skips up to 1024 lines before the client's banner, so a PROXY protocol header or any
// other prefix sent to the SSH listener would otherwise pass unseen (front red team F-8, passes P3-2).
const clientBanner = "SSH-2.0-"

// hopNonceLine starts the line a node sends first to a predecessor's connection under pred_auth key, and hopFrame
// the frame the predecessor answers with before the client's bytes (H16; decision R-D2).
const (
	hopNonceLine = "JCN1 "
	hopFrame     = "JCH1"
)

var errBanner = errors.New("node: the client's first bytes are not " + clientBanner)

// bannerConn checks the client's first len(clientBanner) bytes as they arrive, so nothing waits on the client
// before the node sends its own banner. With hopOK, the first bytes may instead be one hop frame: "JCH1", a two-byte
// big-endian length and the statement envelope (at most objects.HopCap bytes), then the client's banner.
type bannerConn struct {
	net.Conn
	seen  int  // bytes of the banner checked so far
	bad   bool // the check failed
	hopOK bool
	hop   []byte // the statement envelope, as received (unparsed)
	pre   []byte // bytes read while looking for a frame, still to be returned
	began bool
}

func (b *bannerConn) Read(p []byte) (int, error) {
	if b.bad {
		return 0, errBanner
	}
	if b.hopOK && !b.began {
		b.began = true
		var h [4]byte
		if _, err := io.ReadFull(b.Conn, h[:]); err != nil {
			return 0, err
		}
		if string(h[:]) == hopFrame {
			var l [2]byte
			if _, err := io.ReadFull(b.Conn, l[:]); err != nil {
				return 0, err
			}
			k := int(binary.BigEndian.Uint16(l[:]))
			if k == 0 || k > objects.HopCap {
				b.bad = true
				return 0, errBanner
			}
			b.hop = make([]byte, k)
			if _, err := io.ReadFull(b.Conn, b.hop); err != nil {
				return 0, err
			}
		} else {
			b.pre = append(b.pre, h[:]...)
		}
	}
	var k int
	var err error
	if len(b.pre) > 0 {
		k = copy(p, b.pre)
		b.pre = b.pre[k:]
	} else {
		k, err = b.Conn.Read(p)
	}
	for i := 0; i < k && b.seen < len(clientBanner); i++ {
		if p[i] != clientBanner[b.seen] {
			b.bad = true
			return 0, errBanner
		}
		b.seen++
	}
	return k, err
}
