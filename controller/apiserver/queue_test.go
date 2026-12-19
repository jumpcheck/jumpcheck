package apiserver

import (
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// A job stays with the opener that claimed it first: a lapsed lease goes back to that opener, and another opener
// gets it only after Takeover, so two openers do not both open one read (red team R6).
func TestJobStaysWithItsOpener(t *testing.T) {
	clock := int64(1000)
	q := &Queue{Now: func() int64 { return clock }}
	q.init()
	q.jobs["a"] = &queued{fleet: "f", created: clock, done: make(chan struct{}), job: JobJSON{RequestID: "a"}}
	if got := q.Claim("f", "opn", 4, 0); len(got) != 1 {
		t.Fatalf("first claim: %d", len(got))
	}
	clock += 121 // the lease lapsed
	if got := q.Claim("f", "opn-b", 4, 0); len(got) != 0 {
		t.Fatal("another opener took a job before the takeover time")
	}
	if got := q.Claim("f", "opn", 4, 0); len(got) != 1 {
		t.Fatal("the first opener does not get its lapsed job back")
	}
	clock += 600
	if got := q.Claim("f", "opn-b", 4, 0); len(got) != 1 {
		t.Fatal("no takeover after the takeover time")
	}
	if err := q.Result("f", "opn", "a", nil, &Refusal{Code: "field_invalid", Detail: "x"}); err == nil {
		t.Fatal("a result from the opener that lost the lease")
	}
}

// The controller cannot open a result, but it refuses one that is not shaped like one (red team R6).
func TestResultsAreChecked(t *testing.T) {
	good := make([]byte, 32+1024+16)
	for _, c := range []struct {
		sealed []byte
		ref    *Refusal
		want   string
	}{
		{good, nil, ""},
		{make([]byte, 32+2048+16), nil, ""},
		{make([]byte, 32+1000+16), nil, "padded frame"},
		{make([]byte, 10), nil, "padded frame"},
		{nil, &Refusal{Code: "size_exceeded", Detail: "ask for a smaller range"}, ""},
		{nil, &Refusal{Code: "made_up", Detail: "x"}, "registry code"},
		{nil, &Refusal{Code: "size_exceeded", Detail: ""}, "printable"},
		{nil, &Refusal{Code: "size_exceeded", Detail: "two\nlines"}, "printable"},
		{nil, &Refusal{Code: "size_exceeded", Detail: strings.Repeat("x", 513)}, "printable"},
	} {
		got := checkResult(c.sealed, c.ref)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%d bytes %v: %q, want %q", len(c.sealed), c.ref, got, c.want)
		}
	}
	if objects.AnswerMax+8+objects.AnswerEnvCap > 32<<20 {
		t.Fatal("the largest frame no longer fits the check")
	}
}
