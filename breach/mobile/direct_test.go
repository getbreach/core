package breachmobile

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"breach/maxproto"
	"breach/media"
)

// chanConn is the server's view of one client: a net.Conn fed by the test's
// UDP demux, so media.Server can run its DTLS handshake over a shared socket.
type chanConn struct {
	srv  *net.UDPConn
	addr *net.UDPAddr
	in   chan []byte
}

func (c *chanConn) Read(b []byte) (int, error) {
	p, ok := <-c.in
	if !ok {
		return 0, net.ErrClosed
	}
	return copy(b, p), nil
}
func (c *chanConn) Write(b []byte) (int, error)      { return c.srv.WriteToUDP(b, c.addr) }
func (c *chanConn) Close() error                     { return nil }
func (c *chanConn) LocalAddr() net.Addr              { return c.srv.LocalAddr() }
func (c *chanConn) RemoteAddr() net.Addr             { return c.addr }
func (c *chanConn) SetDeadline(time.Time) error      { return nil }
func (c *chanConn) SetReadDeadline(time.Time) error  { return nil }
func (c *chanConn) SetWriteDeadline(time.Time) error { return nil }

// A direct core must reach a DTLS-SRTP server with no TURN relay and no MAX
// credentials, carry the mouth's datagrams to it, and deliver its replies back.
func TestDirectModeRoundTrip(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })

	type client struct {
		cc   *chanConn
		sess chan *media.Session
	}
	var mu sync.Mutex
	clients := map[string]*client{}
	sessions := map[string]*media.Session{}
	got := make(chan []byte, 16)

	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p := append([]byte(nil), buf[:n]...)
			key := from.String()
			mu.Lock()
			cl := clients[key]
			if cl == nil && media.IsDTLS(p) {
				cl = &client{cc: &chanConn{srv: srv, addr: from, in: make(chan []byte, 64)}, sess: make(chan *media.Session, 1)}
				clients[key] = cl
				go func() {
					s, err := media.Server(cl.cc)
					if err != nil {
						return
					}
					mu.Lock()
					sessions[key] = s
					mu.Unlock()
				}()
			}
			sess := sessions[key]
			mu.Unlock()
			switch {
			case cl != nil && media.IsDTLS(p):
				cl.cc.in <- p
			case sess != nil && media.IsRTP(p):
				if pt, payload, err := sess.Unprotect(p); err == nil && pt == media.PTData && len(payload) > 8 {
					got <- payload[8:] // strip the 8-byte client id
				}
			}
		}
	}()

	c := newCore(&maxproto.Config{Direct: true, Streams: 2}, srv.LocalAddr().(*net.UDPAddr))
	if !c.direct || c.nMints != 1 {
		t.Fatalf("direct core: direct=%v mints=%d", c.direct, c.nMints)
	}
	t.Cleanup(c.stop)
	c.wgConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	c.buildPool(false)
	if n := c.p.length(); n != 2 {
		t.Fatalf("pool = %d streams, want 2", n)
	}
	if c.targetAllocs.Load() != 2 {
		t.Fatalf("target = %d, want 2", c.targetAllocs.Load())
	}
	c.wg.Add(1)
	go c.uplinkLoop()

	app, err := net.DialUDP("udp", nil, c.wgConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	msg := bytes.Repeat([]byte{0x5A, 0xC3}, 500)
	if _, err := app.Write(msg); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-got:
		if !bytes.Equal(p, msg) {
			t.Fatalf("server got %d bytes that differ from the %d sent", len(p), len(msg))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server received nothing through the direct stream")
	}

	// Reply over the first stream that has a server-side session.
	mu.Lock()
	var key string
	var sess *media.Session
	for k, s := range sessions {
		key, sess = k, s
		break
	}
	mu.Unlock()
	if sess == nil {
		t.Fatal("no server session established")
	}
	from, _ := net.ResolveUDPAddr("udp", key)
	reply := []byte("direct-reply")
	wire, err := sess.Protect(media.PTData, reply)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.WriteToUDP(wire, from); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	app.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := app.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("reply not delivered to the mouth: n=%d err=%v", n, err)
	}
}

// A dead direct stream is reopened by the normal replenish path, with no creds.
func TestDirectReplenish(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	// Bare DTLS responder: accept every new source.
	go func() {
		conns := map[string]*chanConn{}
		buf := make([]byte, 65536)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			k := from.String()
			cc := conns[k]
			if cc == nil {
				cc = &chanConn{srv: srv, addr: from, in: make(chan []byte, 64)}
				conns[k] = cc
				go media.Server(cc) //nolint:errcheck
			}
			cc.in <- append([]byte(nil), buf[:n]...)
		}
	}()
	c := newCore(&maxproto.Config{Direct: true, Streams: 3}, srv.LocalAddr().(*net.UDPAddr))
	t.Cleanup(c.stop)
	c.buildPool(false)
	if c.p.length() != 3 {
		t.Fatalf("pool = %d, want 3", c.p.length())
	}
	c.dropStream(c.p.snapshot()[0])
	if c.p.length() != 2 {
		t.Fatalf("after drop pool = %d, want 2", c.p.length())
	}
	if r := c.replenish(); r.opened != 1 {
		t.Fatalf("replenish opened %d, want 1", r.opened)
	}
	if c.p.length() != 3 {
		t.Fatalf("after replenish pool = %d, want 3", c.p.length())
	}
}
