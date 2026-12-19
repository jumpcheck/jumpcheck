//go:build js && wasm

// Command auditor-wasm is the verifier of the auditor page (docs/ux/operator-and-auditor-screens.md, decisions SQ4
// and SQ5) compiled to WebAssembly. It runs in a Web Worker and exposes two functions to JavaScript:
//
//	jcVerify(files, pin, progress) -> JSON   files: {path: Uint8Array}; progress(event) is called as steps run
//	jcHeld(receipt, now) -> JSON             a held receipt against the last accepted bundle (section 10.6, Q16)
//
// Nothing here touches the network or the clock; `now` comes from the page.
package main

import (
	"encoding/json"
	"errors"
	"syscall/js"
	"testing/fstest"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

var last *objects.AuditReport

type located struct {
	Step  int    `json:"step"`
	Path  string `json:"path,omitempty"`
	Log   string `json:"log,omitempty"`
	Index int64  `json:"index"`
}

type result struct {
	Verdict string               `json:"verdict"`
	Code    string               `json:"code,omitempty"`
	Where   *located             `json:"where,omitempty"`
	Report  *objects.AuditReport `json:"report,omitempty"`
	Notes   []string             `json:"notes,omitempty"`
}

func bytesOf(v js.Value) []byte {
	b := make([]byte, v.Get("length").Int())
	js.CopyBytesToGo(b, v)
	return b
}

func codeOf(err error) string {
	var r *reason.Error
	if errors.As(err, &r) {
		return r.Code
	}
	return "internal"
}

func verify(_ js.Value, args []js.Value) any {
	files, pin, progress := args[0], args[1].String(), args[2]
	fsys := fstest.MapFS{}
	keys := js.Global().Get("Object").Call("keys", files)
	for i := 0; i < keys.Length(); i++ {
		k := keys.Index(i).String()
		fsys[k] = &fstest.MapFile{Data: bytesOf(files.Get(k))}
	}
	last = nil
	rep, err := objects.VerifyAuditorBundleWith(fsys, pin, objects.AuditOptions{Progress: func(e objects.AuditEvent) {
		progress.Invoke(e.Step, e.Passed, e.Log, e.Done, e.Total, e.Unit)
	}})
	var res result
	if err != nil {
		res = result{Verdict: "refuse", Code: codeOf(err)}
		var ae *objects.AuditError
		if errors.As(err, &ae) {
			res.Where = &located{ae.Step, ae.Path, ae.Log, ae.Index}
		}
	} else {
		last = rep
		res = result{Verdict: "accept", Report: rep, Notes: rep.Notes}
	}
	b, _ := json.Marshal(res)
	return string(b)
}

func held(_ js.Value, args []js.Value) any {
	out := map[string]any{}
	if last == nil {
		out["code"] = "no_bundle"
	} else if state, until, err := last.HeldState(bytesOf(args[0]), int64(args[1].Float())); err != nil {
		out["code"] = codeOf(err)
	} else {
		out["state"], out["until"] = state, until
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func main() {
	js.Global().Set("jcVerify", js.FuncOf(verify))
	js.Global().Set("jcHeld", js.FuncOf(held))
	js.Global().Call("jcReady")
	select {}
}
