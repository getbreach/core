package breachmobile

import (
	"bytes"
	"net"
	"testing"
	"time"

	"breach/maxproto"
)

// Raw mode must put the inner datagram on the wire untouched (no DTLS-SRTP, no
// client id) and hand whatever the peer answers straight back to the mouth.
func TestRawModeRoundTrip(t *testing.T) {
	ft := newFakeTurnRaw(t)
	c := newCore(&maxproto.Config{Raw: true, Streams: 8, Mints: 3}, ft.peerAddr())
	if c.nStreams != 1 || c.nMints != 1 {
		t.Fatalf("raw core must run a single allocation, got streams=%d mints=%d", c.nStreams, c.nMints)
	}
	c.creds = []*maxproto.Creds{{
		TurnHosts: []string{ft.hostAddr()}, Username: "user", Credential: "pass",
		ExpiresAt: time.Now().Add(time.Hour),
	}}
	c.targetAllocs.Store(1)
	t.Cleanup(c.stop)

	var err error
	c.wgConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	if r := c.replenish(); r.opened != 1 {
		t.Fatalf("opened = %d, want 1", r.opened)
	}
	c.wg.Add(1)
	go c.uplinkLoop()

	app, err := net.DialUDP("udp", nil, c.wgConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	msg := bytes.Repeat([]byte{0xC3, 0x01}, 600) // QUIC-like: first byte is not 0x80
	if _, err := app.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	ft.peerConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := ft.peerConn.Read(buf)
	if err != nil {
		t.Fatalf("peer got nothing: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("peer got %d bytes that differ from the %d sent (wrapped?)", n, len(msg))
	}

	reply := []byte{0x40, 9, 8, 7, 6}
	if _, err := ft.peerConn.Write(reply); err != nil {
		t.Fatal(err)
	}
	app.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = app.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("reply not delivered to the mouth: n=%d err=%v", n, err)
	}
}
