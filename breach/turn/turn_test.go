package turn

import (
	"errors"
	"fmt"
	"testing"
)

func TestErrorCodeExtractsFromResponseError(t *testing.T) {
	err := &ResponseError{Operation: "allocate", Code: 486}
	if got := ErrorCode(err); got != 486 {
		t.Fatalf("ErrorCode() = %d, want 486", got)
	}
}

func TestErrorCodeWrapped(t *testing.T) {
	err := fmt.Errorf("open: %w", &ResponseError{Operation: "refresh", Code: 438})
	if got := ErrorCode(err); got != 438 {
		t.Fatalf("ErrorCode() = %d, want 438 (should unwrap)", got)
	}
}

func TestErrorCodeNonResponseError(t *testing.T) {
	if got := ErrorCode(errors.New("timeout")); got != 0 {
		t.Fatalf("ErrorCode() = %d, want 0 for a non-TURN error", got)
	}
	if got := ErrorCode(nil); got != 0 {
		t.Fatalf("ErrorCode(nil) = %d, want 0", got)
	}
}

func TestRecordSizeThresholds(t *testing.T) {
	ResetStats()
	for _, n := range []int{100, 1280, 1281, 1300, 1301, 1400} {
		recordSize(n)
	}
	if got := BigSends.Load(); got != 4 { // 1281, 1300, 1301, 1400
		t.Fatalf("BigSends = %d, want 4", got)
	}
	if got := HugeSends.Load(); got != 2 { // 1301, 1400
		t.Fatalf("HugeSends = %d, want 2", got)
	}
	if got := MaxSendSize.Load(); got != 1400 {
		t.Fatalf("MaxSendSize = %d, want 1400", got)
	}
	ResetStats()
	if BigSends.Load() != 0 || HugeSends.Load() != 0 || MaxSendSize.Load() != 0 || SentPackets.Load() != 0 {
		t.Fatal("ResetStats left counters set")
	}
}
