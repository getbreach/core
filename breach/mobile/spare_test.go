package breachmobile

import (
	"testing"

	"breach/maxproto"
)

func TestWithSpareCredsKeepsUnusedCachedOnes(t *testing.T) {
	mk := func(id string) *maxproto.Creds { return &maxproto.Creds{Credential: id} }
	cached := []*maxproto.Creds{mk("a"), mk("b"), mk("c")}

	// A one-mint run used "a" only: b and c must survive for the next 3-mint run.
	got := withSpareCreds([]*maxproto.Creds{mk("a")}, cached, 1)
	if len(got) != 3 || got[0].Credential != "a" || got[1].Credential != "b" || got[2].Credential != "c" {
		t.Fatalf("got %v", got)
	}
	// "a" was re-minted to "a2": the spares are still b, c; the old "a" is gone.
	got = withSpareCreds([]*maxproto.Creds{mk("a2")}, cached, 1)
	if len(got) != 3 || got[0].Credential != "a2" {
		t.Fatalf("remint case: %v", got)
	}
	// Nothing spare: unchanged. Fresh mint (no cache): unchanged.
	if got = withSpareCreds([]*maxproto.Creds{mk("a")}, cached[:1], 1); len(got) != 1 {
		t.Fatalf("no spare: %v", got)
	}
	if got = withSpareCreds([]*maxproto.Creds{mk("x")}, nil, 3); len(got) != 1 {
		t.Fatalf("no cache: %v", got)
	}
}
