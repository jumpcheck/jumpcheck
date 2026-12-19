//go:build js && wasm

// Command wasmprobe exposes the auditor-bundle verifier to JavaScript for the SQ4 file:// browser test.
package main

import (
	"encoding/base64"
	"fmt"
	"syscall/js"
	"testing/fstest"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

func verify(this js.Value, args []js.Value) any {
	files, pin := args[0], args[1].String()
	fsys := fstest.MapFS{}
	keys := js.Global().Get("Object").Call("keys", files)
	for i := 0; i < keys.Length(); i++ {
		k := keys.Index(i).String()
		b, err := base64.StdEncoding.DecodeString(files.Get(k).String())
		if err != nil {
			return "internal: " + err.Error()
		}
		fsys[k] = &fstest.MapFile{Data: b}
	}
	t0 := time.Now()
	rep, err := objects.VerifyAuditorBundle(fsys, pin)
	ms := time.Since(t0).Milliseconds()
	if err != nil {
		code := err.Error()
		if e, ok := err.(*reason.Error); ok {
			code = e.Code
		}
		return fmt.Sprintf("refuse|%s|%d files|%d ms", code, len(fsys), ms)
	}
	return fmt.Sprintf("accept|fleet %s, %d manifests, %d topology, %d records (%d opened), %d accesses, released to %s|%d files|%d ms",
		rep.Fleet[:8], rep.Manifests, rep.Topologies, rep.Leaves, rep.Opened, len(rep.Accesses), rep.Release, len(fsys), ms)
}

func main() {
	js.Global().Set("jcVerify", js.FuncOf(verify))
	js.Global().Call("jcReady")
	select {}
}
