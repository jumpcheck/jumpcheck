package main

import (
	"encoding/base64"
	"fmt"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

var (
	rawCtx        = map[*objects.FleetState]*jcss.Value{}
	receiptStates = map[*objects.FleetState]*objects.ReceiptState{}
)

// receiptState builds the controller's view of a receipt context (generator reading on op read): reader holders
// loaded as kept objects, the open offers, and the request ids already receipted.
func receiptState(st *objects.FleetState, c *jcss.Value) *objects.ReceiptState {
	rs := &objects.ReceiptState{Fleet: st.Fleet, Now: st.Now, Skew: st.Skew, Offers: map[string]*objects.Offer{}, Receipts: map[string]bool{}}
	if rd, ok := c.Get("readers"); ok {
		for _, e := range rd.Arr {
			b, _ := base64.StdEncoding.DecodeString(e.Str)
			h, err := objects.VerifyHolderKept(st, b)
			if err != nil {
				fail(fmt.Errorf("receipt context: reader holder refused: %v", err))
			}
			rs.Readers = append(rs.Readers, h)
		}
	}
	s := func(o *jcss.Value, n string) string {
		if x, ok := o.Get(n); ok {
			return x.Str
		}
		return ""
	}
	if of, ok := c.Get("offers"); ok {
		for i := range of.Arr {
			o := &of.Arr[i]
			off := &objects.Offer{RequestID: s(o, "request_id"), Reader: s(o, "reader"), Tier: s(o, "tier"),
				Surface: s(o, "surface"), Query: s(o, "query"), ExportID: s(o, "export_id"), ToIdx: -1}
			if l, ok := o.Get("logs"); ok {
				for _, x := range l.Arr {
					off.Logs = append(off.Logs, x.Str)
				}
			}
			if x, ok := o.Get("from_idx"); ok {
				off.FromIdx = int64(x.Num)
			}
			if x, ok := o.Get("to_idx"); ok {
				off.ToIdx = int64(x.Num)
			}
			if x, ok := o.Get("reason"); ok {
				off.Reason, _ = base64.StdEncoding.DecodeString(x.Str)
			}
			rs.Offers[off.RequestID] = off
		}
	}
	if rc, ok := c.Get("receipted"); ok {
		for _, x := range rc.Arr {
			rs.Receipts[x.Str] = true
		}
	}
	return rs
}

// checkReceipts runs op check_receipts: args.checkpoint (a ctl note) and args.logged (leaf, key, index, path).
func checkReceipts(st *objects.FleetState, rs *objects.ReceiptState, held []byte, args *jcss.Value) error {
	dec := func(s string) []byte { b, _ := base64.StdEncoding.DecodeString(s); return b }
	cp, _ := args.Get("checkpoint")
	lg, _ := args.Get("logged")
	var logged []objects.LoggedRead
	for i := range lg.Arr {
		e := &lg.Arr[i]
		get := func(n string) *jcss.Value { x, _ := e.Get(n); return x }
		l := objects.LoggedRead{Leaf: dec(get("leaf").Str), Key: dec(get("key").Str), Index: uint64(get("index").Num)}
		for _, h := range get("path").Arr {
			var x merkle.Hash
			copy(x[:], dec(h.Str))
			l.Path = append(l.Path, x)
		}
		logged = append(logged, l)
	}
	return objects.CheckReceipt(st, rs.Readers, dec(cp.Str), held, logged)
}
