package maxproto

import "testing"

func TestParseConfigDirectNeedsNoIdentity(t *testing.T) {
	c, err := ParseConfig([]byte(`{"server":"1.2.3.4:48000","direct":true}`))
	if err != nil || !c.Direct {
		t.Fatalf("direct config without token/deviceId must parse: %v", err)
	}
	if _, err := ParseConfig([]byte(`{"server":"1.2.3.4:48000"}`)); err == nil {
		t.Fatal("a non-direct config without token/deviceId must still be rejected")
	}
	if _, err := ParseConfig([]byte(`{"direct":true,"raw":true}`)); err == nil {
		t.Fatal("direct+raw must be rejected")
	}
}
