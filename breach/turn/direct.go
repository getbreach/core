package turn

import (
	"context"
	"errors"
	"net"
	"sync"
)

// Direct is the TURN-free counterpart of Alloc: one UDP socket talking straight
// to the exit server. It has the same surface the tunnel core uses (Send / In /
// NetConn / Keepalive / Close), so a direct stream runs the identical DTLS-SRTP
// session, keepalive and striping as one relayed through MAX — only the relay
// hop is gone, and with it the need for a MAX account.
type Direct struct {
	c      *net.UDPConn
	peer   *net.UDPAddr
	in     chan []byte
	closed chan struct{}
	once   sync.Once
}

// NewDirect opens a socket (protected through Control on Android) and starts
// reading datagrams from peer. Packets from any other source are ignored.
func NewDirect(peer *net.UDPAddr) (*Direct, error) {
	lc := net.ListenConfig{Control: Control}
	pc, err := lc.ListenPacket(context.Background(), "udp", "")
	if err != nil {
		return nil, err
	}
	uc := pc.(*net.UDPConn)
	uc.SetReadBuffer(4 << 20)
	uc.SetWriteBuffer(4 << 20)
	d := &Direct{c: uc, peer: peer, in: make(chan []byte, 1024), closed: make(chan struct{})}
	go d.run()
	return d, nil
}

func (d *Direct) run() {
	buf := make([]byte, 65536)
	for {
		n, from, err := d.c.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-d.closed:
				close(d.in)
				return
			default:
				// A transient error (ICMP unreachable, network change): keep reading.
				// A closed socket surfaces as closed above.
				if errors.Is(err, net.ErrClosed) {
					d.Close()
				}
				continue
			}
		}
		if from.Port != d.peer.Port || !from.IP.Equal(d.peer.IP) {
			continue
		}
		p := make([]byte, n)
		copy(p, buf[:n])
		select {
		case d.in <- p:
		default:
		}
	}
}

// Send writes one datagram to the server.
func (d *Direct) Send(data []byte) error {
	recordSize(len(data))
	_, err := d.c.WriteToUDP(data, d.peer)
	if err != nil {
		SendErrors.Add(1)
	} else {
		SentPackets.Add(1)
	}
	return err
}

// In delivers datagrams received from the server.
func (d *Direct) In() <-chan []byte { return d.in }

// Keepalive is a no-op: a plain UDP socket has no allocation to refresh. (The
// media-layer keepalive that holds NAT bindings open runs separately.)
func (d *Direct) Keepalive() error { return nil }

// Deallocate closes the socket; there is nothing to free on a server.
func (d *Direct) Deallocate() { d.Close() }

// Close stops the reader and closes the socket.
func (d *Direct) Close() {
	d.once.Do(func() {
		close(d.closed)
		d.c.Close()
	})
}

// NetConn adapts the socket to net.Conn for the DTLS handshake (see Alloc.NetConn).
func (d *Direct) NetConn() net.Conn {
	return &allocConn{a: d, done: make(chan struct{})}
}

func (d *Direct) localAddr() net.Addr  { return d.c.LocalAddr() }
func (d *Direct) remoteAddr() net.Addr { return d.peer }

// Transport reports the transport kind, for logs.
func (d *Direct) Transport() string { return "direct" }
