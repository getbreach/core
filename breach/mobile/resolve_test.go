package breachmobile

import "testing"

func TestResolvePeerLiteralIPNeedsNoLookup(t *testing.T) {
	a, err := resolvePeer("203.0.113.7:48100", "", nil, func(string) {})
	if err != nil || a.String() != "203.0.113.7:48100" {
		t.Fatalf("got %v, %v", a, err)
	}
}

func TestResolvePeerRejectsMissingPort(t *testing.T) {
	if _, err := resolvePeer("example.com", "", nil, func(string) {}); err == nil {
		t.Fatal("want an error for a server without a port")
	}
}
