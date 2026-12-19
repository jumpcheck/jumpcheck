package opener

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/controller/ctllog"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/witness"
)

// An opener's checkpoint waits at the controller until the witnesses cosign it; the controller's witness round
// takes it there with the ctl head, publishes both, and the opener then reads its own log back under it.
func TestWitnessRoundPublishesOpenerCheckpoint(t *testing.T) {
	r := newRig(t)
	r.readWithOpener(r.opener(), "t1")
	if r.fleet.Pending["opn"] == nil {
		t.Fatal("no pending opener checkpoint")
	}
	ctlV, _ := r.man.V.Get("ctl_log_vkey")
	ctl, err := objects.ParseVkey(ctlV.Str, objects.VkeyLog)
	if err != nil {
		t.Fatal(err)
	}
	w, err := witness.New(witness.Config{Name: "witness-a1.example", Key: edKey("witness-a1"),
		Logs: []*objects.Vkey{ctl, r.man.Opener("opn").Log}, Dir: t.TempDir(),
		Now: func() time.Time { return time.Unix(now-10, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(w.Handler())
	defer srv.Close()
	c, err := witness.NewCollector([]witness.Endpoint{{URL: srv.URL + "/add-checkpoint", Vkey: w.Vkey()}})
	if err != nil {
		t.Fatal(err)
	}
	res := r.srv.Ledger.(*ctllog.Ledger).Witness(context.Background(), c)
	if len(res) != 2 || res[0].Log != "ctl" || res[1].Log != "opn" || !res[0].Published || !res[1].Published {
		t.Fatalf("witness round: %+v", res)
	}
	if r.fleet.Pending["opn"] != nil || len(r.fleet.CheckpointList("opn")) == 0 {
		t.Fatal("the opener checkpoint is still pending or not published")
	}
	o := r.opener()
	if err := o.Sync(context.Background()); err != nil || o.checked == 0 {
		t.Fatalf("read back under the witnessed checkpoint: %v, %d checked", err, o.checked)
	}
}
