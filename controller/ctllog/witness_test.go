package ctllog

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/witness"
)

// The ctl head goes to the demo fleet's witness, a real witness process over HTTP, and is published once cosigned;
// with the witness down it is not published, and nothing new means nothing sent.
func TestWitnessPublishesCtlHead(t *testing.T) {
	fx := newFixture(t)
	ctlV, _ := fx.man.V.Get("ctl_log_vkey")
	ctl, err := objects.ParseVkey(ctlV.Str, objects.VkeyLog)
	if err != nil {
		t.Fatal(err)
	}
	ws, _ := fx.man.V.Get("witnesses")
	keys, _ := ws.Get("keys")
	w, err := witness.New(witness.Config{Name: "witness-a1.example", Key: edKey("witness-a1"), Logs: []*objects.Vkey{ctl},
		Dir: t.TempDir(), Now: func() time.Time { return time.Unix(now-10, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	if w.Vkey() != keys.Arr[0].Str {
		t.Fatalf("the rebuilt witness is not the manifest's: %s", w.Vkey())
	}
	srv := httptest.NewServer(w.Handler())
	c, err := witness.NewCollector([]witness.Endpoint{{URL: srv.URL + "/add-checkpoint", Vkey: keys.Arr[0].Str}})
	if err != nil {
		t.Fatal(err)
	}
	before := len(fx.fleet.CheckpointList("ctl"))

	fx.read()
	res := fx.ledger.Witness(context.Background(), c)
	if len(res) != 1 || !res[0].Published || res[0].Log != "ctl" || res[0].Size != fx.fleet.Size("ctl") {
		t.Fatalf("first round: %+v", res)
	}
	if got := len(fx.fleet.CheckpointList("ctl")); got != before+1 {
		t.Fatalf("published checkpoints %d, want %d", got, before+1)
	}
	if res := fx.ledger.Witness(context.Background(), c); len(res) != 0 {
		t.Fatalf("nothing new, yet sent: %+v", res)
	}

	// The witness down: the next head is signed and sent, but not published.
	srv.Close()
	fx.read()
	res = fx.ledger.Witness(context.Background(), c)
	if len(res) != 1 || res[0].Published || res[0].Err == nil || res[0].Outcomes[0].OK {
		t.Fatalf("witness down: %+v", res)
	}
	if got := len(fx.fleet.CheckpointList("ctl")); got != before+1 {
		t.Fatalf("published while the witness was down: %d", got)
	}
}

func TestPublishLogRefusesCtl(t *testing.T) {
	fx := newFixture(t)
	if err := fx.ledger.PublishLog("ctl", nil); err == nil {
		t.Fatal("PublishLog accepted the ctl log")
	}
}
