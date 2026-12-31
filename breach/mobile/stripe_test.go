package breachmobile

import (
	"testing"
	"time"
)

func TestClampStripe(t *testing.T) {
	for in, want := range map[int]uint64{-3: 16, 0: 16, 1: 1, 16: 16, 500: 128} {
		if got := clampStripe(in); got != want {
			t.Errorf("clampStripe(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestPickHonoursChunk(t *testing.T) {
	a, b := &stream{}, &stream{}
	p := &pool{streams: []*stream{a, b}, chunk: 4}
	var seq []*stream
	for i := 0; i < 16; i++ {
		seq = append(seq, p.pick())
	}
	// rr starts at 1, so the first chunk is 3 packets long, then 4 per stream.
	runs := 1
	for i := 1; i < len(seq); i++ {
		if seq[i] != seq[i-1] {
			runs++
		}
	}
	if runs < 4 || runs > 5 {
		t.Fatalf("chunk=4 over 16 picks gave %d runs, want 4-5", runs)
	}
	p0 := &pool{streams: []*stream{a, b}} // chunk unset -> default 16
	first := p0.pick()
	for i := 0; i < 10; i++ {
		if p0.pick() != first {
			t.Fatal("default chunk should keep a short burst on one stream")
		}
	}
}

func TestPickSkipsSilentStream(t *testing.T) {
	now := time.Now()
	dead, live := &stream{createdAt: now.Add(-time.Minute)}, &stream{createdAt: now.Add(-time.Minute)}
	dead.lastRx.Store(now.Add(-10 * time.Second).UnixNano())
	live.lastRx.Store(now.UnixNano())
	p := &pool{streams: []*stream{dead, live}, chunk: 1}
	for i := 0; i < 20; i++ {
		if p.pick() == dead {
			t.Fatal("pick returned a stream silent for 10s while a live one exists")
		}
	}
	live.lastRx.Store(now.Add(-10 * time.Second).UnixNano())
	if p.pick() == nil {
		t.Fatal("with every stream silent pick must still return one")
	}
}
