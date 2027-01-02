package breachmobile

// core.go ports breach/cmd/client into a start/stoppable struct for the mobile
// wrapper. It mints MAX TURN credentials, opens a pool of TURN allocations each
// running a DTLS-SRTP session, shards the local WireGuard UDP across them, and
// keeps every allocation alive (SRTP keepalive + TURN refresh) and re-minted.
// The ONLY behavioural change versus cmd/client is that every outbound socket is
// protected from the VpnService (via the turn/maxproto Control hooks) and the
// lifecycle is cancellable. The protocol/transport is unchanged.

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"breach/maxproto"
	"breach/media"
	"breach/provider"
	"breach/turn"
)

const diagEventLimit = 64

// relay is one datagram channel to the exit: a TURN allocation (*turn.Alloc) or,
// in direct mode, a plain UDP socket (*turn.Direct).
type relay interface {
	Send(data []byte) error
	In() <-chan []byte
	Keepalive() error
	Close()
	Deallocate()
	NetConn() net.Conn
}

type stream struct {
	a            relay
	sess         *media.Session // nil in raw mode
	raw          bool
	refreshFails int
	createdAt    time.Time
	lastRx       atomic.Int64
	txPackets    atomic.Int64
	txBytes      atomic.Int64
	rxPackets    atomic.Int64
	rxBytes      atomic.Int64
	done         chan struct{}
	closeOnce    sync.Once
	turnMu       sync.Mutex
}

type diagEvent struct {
	TimeUnix int64  `json:"timeUnix"`
	Level    string `json:"level"`
	Message  string `json:"message"`
}

type diagLog struct {
	mu     sync.Mutex
	events []diagEvent
}

func (d *diagLog) add(level, message string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, diagEvent{TimeUnix: time.Now().Unix(), Level: level, Message: message})
	if len(d.events) > diagEventLimit {
		d.events = append([]diagEvent(nil), d.events[len(d.events)-diagEventLimit:]...)
	}
}

func (d *diagLog) snapshot() []diagEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]diagEvent(nil), d.events...)
}

// close frees the TURN allocation on the server (releases the credential's quota
// immediately) so a reconnect reusing a cached credential doesn't hit 486.
func (s *stream) close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.turnMu.Lock()
		s.a.Deallocate()
		s.turnMu.Unlock()
	})
}

func (s *stream) abort() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.a.Close()
	})
}

func (s *stream) keepTURNAlive() error {
	s.turnMu.Lock()
	defer s.turnMu.Unlock()
	return s.a.Keepalive()
}

type replenishResult struct {
	opened int
	quota  int
}

// stripeChunk keeps a burst of consecutive packets on one allocation before the
// round-robin advances. Per-packet striping across relays of differing RTT
// reorders the inner flow badly; WireGuard tolerates it (wide replay window) but
// the inner TCP reads reordering as loss and collapses, and QUIC-based inner
// protocols (Hysteria2) punish it harder still. A burst per relay keeps each
// flow near-ordered while load stays spread; a full sweep of the pool stays
// inside WireGuard's replay window.
const defaultStripeChunk = 16

type pool struct {
	mu      sync.RWMutex
	streams []*stream
	rr      uint64
	// chunk is the burst length per allocation; 0 means defaultStripeChunk.
	chunk uint64
}

func (p *pool) set(s []*stream) []*stream {
	p.mu.Lock()
	old := p.streams
	p.streams = s
	p.mu.Unlock()
	return old
}

func (p *pool) snapshot() []*stream {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]*stream(nil), p.streams...)
}

func (p *pool) pick() *stream {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.streams) == 0 {
		return nil
	}
	i := atomic.AddUint64(&p.rr, 1)
	// Divide BEFORE narrowing: on a 32-bit int, converting the raw counter first
	// wraps negative after tens of billions of packets and panics. Kept in uint64.
	chunk := p.chunk
	if chunk == 0 {
		chunk = defaultStripeChunk
	}
	n := uint64(len(p.streams))
	start := (i / chunk) % n
	// Skip allocations that have gone quiet: the server's keepalive arrives ~20
	// times a second, so silence for pickSkipAfter means the relay path is dead
	// in at least the return direction. Without this 1/N of the uplink is
	// black-holed until healthLoop drops the stream (12s). If every stream looks
	// dead, fall back to the plain choice rather than send nothing.
	now := time.Now()
	for k := uint64(0); k < n; k++ {
		s := p.streams[(start+k)%n]
		if s.usable(now) {
			return s
		}
	}
	return p.streams[start]
}

func (p *pool) add(s *stream) {
	p.mu.Lock()
	p.streams = append(p.streams, s)
	p.mu.Unlock()
}

// remove drops s from the pool (by identity). Returns true if it was present —
// callers use that to close/deallocate exactly once under concurrent death signals.
func (p *pool) remove(s *stream) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, x := range p.streams {
		if x == s {
			p.streams = append(p.streams[:i], p.streams[i+1:]...)
			return true
		}
	}
	return false
}

func (p *pool) length() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.streams)
}

// core is one running breach client instance.
type core struct {
	cfg           *maxproto.Config  // MAX identity (nil in wb mode)
	providerName  string            // "max" | "wb"
	wbMinters     []provider.Minter // wb mode: one minter per WB session/chat
	credCacheDir  string            // wb mode: MAX reads this from cfg instead
	turnTransport string            // default client<->relay transport; creds.Transport wins
	peer          *net.UDPAddr
	raw           bool // bare ChannelData to a stock UDP server; see maxproto.Config.Raw
	direct        bool // straight UDP to the exit, no TURN relay and no MAX account; see maxproto.Config.Direct
	nStreams      int
	nMints        int
	ka            time.Duration

	clientID [8]byte
	wgConn   *net.UDPConn
	wgClient atomic.Pointer[net.UDPAddr]
	p        *pool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	logf func(string) // mirrors pool build progress to the app Logs screen

	buildMu      sync.Mutex        // serializes buildPool (start/remint/emergency-rebuild)
	credsMu      sync.Mutex        // guards creds
	creds        []*maxproto.Creds // still-valid creds, reused to replenish dead allocations
	targetAllocs atomic.Int64      // desired live allocation count (accounts×mints×streams achieved at build)
	reconcile    chan struct{}

	// stats
	upPackets   atomic.Int64
	downData    atomic.Int64
	upBytes     atomic.Int64
	downBytes   atomic.Int64
	allocations atomic.Int64
	credsExpiry atomic.Int64 // unix seconds; earliest TURN cred expiry in the pool
	lastErr     atomic.Value // string
	diag        diagLog
}

// clampKeepalive turns a config keepalive value (ms) into a sane interval:
// 0 (unset) -> 50ms default; otherwise clamped to [20,500]ms so the UI can't
// push a value that either floods MAX (too low) or lets the throttle re-engage
// (too high).
func clampKeepalive(ms int) time.Duration {
	if ms <= 0 {
		ms = 50
	}
	if ms < 20 {
		ms = 20
	}
	if ms > 500 {
		ms = 500
	}
	return time.Duration(ms) * time.Millisecond
}

// clampStripe turns the config stripe value into a burst length: 0 (unset) keeps
// the default, otherwise [1,128]. 1 = per-packet striping (most reordering).
func clampStripe(n int) uint64 {
	if n <= 0 {
		return defaultStripeChunk
	}
	if n > 128 {
		n = 128
	}
	return uint64(n)
}

func newCore(cfg *maxproto.Config, peer *net.UDPAddr) *core {
	ctx, cancel := context.WithCancel(context.Background())
	c := &core{cfg: cfg, peer: peer, p: &pool{}, ctx: ctx, cancel: cancel, reconcile: make(chan struct{}, 1)}
	c.nStreams = cfg.Streams
	if c.nStreams <= 0 {
		c.nStreams = 4
	}
	c.nMints = cfg.Mints
	if c.nMints <= 0 {
		c.nMints = 1
	}
	if cfg.Raw {
		// One allocation: a second one would reach the server from another source
		// port, i.e. as a separate QUIC connection, and nothing would merge them.
		c.raw, c.nStreams, c.nMints = true, 1, 1
	}
	if cfg.Direct {
		// No MAX account and no per-account throttle to spread across: one "mint".
		c.direct, c.nMints = true, 1
	}
	c.ka = clampKeepalive(cfg.KeepaliveMs)
	c.p.chunk = clampStripe(cfg.Stripe)
	c.providerName = "max"
	c.turnTransport = cfg.TurnTransport
	rand.Read(c.clientID[:])
	c.lastErr.Store("")
	c.logf = func(string) {}
	return c
}

// newCoreWB builds a core that mints via a provider.Minter (WB) instead of MAX.
// Tunnel params are explicit (there is no maxproto.Config); everything below
// minting — pool, DTLS-SRTP, keepalive, replenish — is the shared MAX path.
func newCoreWB(minters []provider.Minter, peer *net.UDPAddr, streams, mints, keepaliveMs int, transport, credCacheDir string) *core {
	ctx, cancel := context.WithCancel(context.Background())
	c := &core{peer: peer, p: &pool{}, ctx: ctx, cancel: cancel, reconcile: make(chan struct{}, 1)}
	c.providerName = "wb"
	c.wbMinters = minters
	c.credCacheDir = credCacheDir
	c.nStreams = streams
	if c.nStreams <= 0 {
		c.nStreams = 4
	}
	c.nMints = mints
	if c.nMints <= 0 {
		c.nMints = 1
	}
	c.ka = clampKeepalive(keepaliveMs)
	if transport == "" {
		transport = "auto"
	}
	c.turnTransport = transport
	rand.Read(c.clientID[:])
	c.lastErr.Store("")
	c.logf = func(string) {}
	return c
}

func (c *core) log(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if c.logf != nil {
		c.logf(msg)
	}
	c.diag.add("info", msg)
}

func (c *core) setErr(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	c.lastErr.Store(msg)
	c.diag.add("error", msg)
}

func (c *core) start(wgListen string) error {
	laddr, err := net.ResolveUDPAddr("udp", wgListen)
	if err != nil {
		return fmt.Errorf("resolve wg-listen %s: %w", wgListen, err)
	}
	// The mouth is loopback only; it must NOT be protected (it is the internal
	// hand-off to wireguard-go, not traffic that should bypass the tun).
	c.wgConn, err = net.ListenUDP("udp", laddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", wgListen, err)
	}
	c.wgConn.SetReadBuffer(16 << 20)
	c.wgConn.SetWriteBuffer(16 << 20)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.buildPool(false)
	}()

	c.wg.Add(1)
	go c.turnKeepaliveLoop()
	c.wg.Add(1)
	go c.healthLoop()
	c.wg.Add(1)
	go c.remintLoop()
	c.wg.Add(1)
	go c.replenishLoop()
	c.wg.Add(1)
	go c.uplinkLoop()
	return nil
}

func (c *core) stop() {
	c.cancel()
	if c.wgConn != nil {
		c.wgConn.Close() // unblocks uplinkLoop's ReadFromUDP
	}
	// Drain repeatedly: a replenish() that started before cancel may still add a
	// stream after the first drain, and every activated stream MUST be closed or
	// its reader goroutine blocks on In() forever and wg.Wait() deadlocks.
	for i := 0; i < 5; i++ {
		for _, s := range c.p.set(nil) {
			s.close()
		}
		if c.p.length() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, s := range c.p.set(nil) {
		s.close()
	}
	c.wg.Wait()
}

// uplinkLoop reads WireGuard's encrypted packets from the mouth and relays each
// across a picked allocation as SRTP "media", tagged with the clientID.
func (c *core) uplinkLoop() {
	defer c.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, src, err := c.wgConn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-c.ctx.Done():
				return
			default:
				c.setErr("wg read: %v", err)
				return
			}
		}
		c.wgClient.Store(src)
		if s := c.p.pick(); s != nil && s.raw {
			if s.a.Send(buf[:n]) == nil {
				c.upPackets.Add(1)
				c.upBytes.Add(int64(n))
				s.txPackets.Add(1)
				s.txBytes.Add(int64(n))
			}
		} else if s != nil {
			msg := make([]byte, len(c.clientID)+n)
			copy(msg, c.clientID[:])
			copy(msg[len(c.clientID):], buf[:n])
			if wire, err := s.sess.Protect(media.PTData, msg); err == nil {
				if s.a.Send(wire) == nil {
					c.upPackets.Add(1)
					c.upBytes.Add(int64(n))
					s.txPackets.Add(1)
					s.txBytes.Add(int64(n))
				}
			}
		}
	}
}

// withSpareCreds is what gets written back to the cred cache: the creds this run
// used, plus any still-valid cached ones it did not need (index >= used). Without
// it, a run with fewer mints (e.g. a plain-Hysteria2 profile, which always uses
// one) overwrote the cache with just those, and going back to more mints had to
// mint - a new MAX conference each - for creds that were still good. The extras
// are not opened, so they cost nothing at MAX.
func withSpareCreds(usable, cached []*maxproto.Creds, used int) []*maxproto.Creds {
	if used < 0 || used >= len(cached) {
		return usable
	}
	seen := make(map[string]bool, len(usable))
	for _, u := range usable {
		seen[u.Credential] = true
	}
	out := append([]*maxproto.Creds(nil), usable...)
	for _, sp := range cached[used:] {
		if sp != nil && !seen[sp.Credential] {
			out = append(out, sp)
		}
	}
	return out
}

func (c *core) buildPool(freshMint bool) time.Time {
	if !c.buildMu.TryLock() {
		return time.Time{}
	}
	defer c.buildMu.Unlock()
	if c.direct {
		c.buildPoolDirect()
		return time.Time{}
	}
	c.log("building allocation pool (freshMint=%t)", freshMint)
	earliest := time.Time{}
	var newStreams []*stream
	var newStreamsMu sync.Mutex

	type openResult struct {
		opened int
		quota  int
	}

	openCred := func(creds *maxproto.Creds) openResult {
		var wg sync.WaitGroup
		var opened atomic.Int64
		var quota atomic.Int64
		for i := 0; i < c.nStreams; i++ {
			idx := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				s, err := c.openOne(creds, idx)
				if err != nil {
					if turn.ErrorCode(err) == 486 {
						quota.Add(1)
					}
					return
				}
				newStreamsMu.Lock()
				newStreams = append(newStreams, s)
				newStreamsMu.Unlock()
				opened.Add(1)
			}()
		}
		wg.Wait()
		return openResult{opened: int(opened.Load()), quota: int(quota.Load())}
	}

	var allCreds []*maxproto.Creds
	if c.providerName == "wb" {
		for mi, mtr := range c.wbMinters {
			// Same cache the MAX path uses — the on-disk format is provider-agnostic
			// (provider.Creds IS maxproto.Creds), only the key differs. Reusing a
			// still-valid credential is what keeps a reconnect from placing another
			// call: WB mints by ringing the chat's peer, so an uncached reconnect is
			// a real notification on someone else's phone.
			key := mtr.CacheKey()
			var cached []*maxproto.Creds
			if !freshMint {
				cached = maxproto.LoadCachedCreds(c.credCacheDir, key)
			}
			c.log("wb minter%d: %d valid cached creds (mints=%d streams=%d)", mi, len(cached), c.nMints, c.nStreams)
			var usable []*maxproto.Creds
			for m := 0; m < c.nMints; m++ {
				select {
				case <-c.ctx.Done():
					return earliest
				default:
				}
				var creds *maxproto.Creds
				fromCache := m < len(cached)
				if fromCache {
					creds = cached[m]
				} else {
					c.log("wb minter%d cred%d: minting (no cache)...", mi, m)
					nc, err := mtr.Mint("")
					if err != nil {
						c.log("wb minter%d cred%d: mint FAILED: %v", mi, m, err)
						c.setErr("wb mint failed: %v", err)
						continue
					}
					creds = nc
				}
				result := openCred(creds)
				src := "cache"
				if !fromCache {
					src = "mint"
				}
				c.log("wb minter%d cred%d (%s): %d/%d allocations up", mi, m, src, result.opened, c.nStreams)
				if result.opened == 0 && result.quota > 0 && fromCache {
					// The cached credential is spent: its relay still answers but has no
					// allocations left for it. Only a fresh mint fixes that.
					c.log("wb minter%d cred%d: cached cred quota exhausted, re-minting...", mi, m)
					if nc, err := mtr.Mint(""); err == nil {
						creds = nc
						result = openCred(creds)
						c.log("wb minter%d cred%d (remint): %d/%d allocations up", mi, m, result.opened, c.nStreams)
					} else {
						c.log("wb minter%d cred%d: re-mint FAILED: %v", mi, m, err)
						c.setErr("wb re-mint failed: %v", err)
					}
				}
				if result.quota < c.nStreams || result.opened > 0 {
					usable = append(usable, creds)
					if earliest.IsZero() || creds.ExpiresAt.Before(earliest) {
						earliest = creds.ExpiresAt
					}
				}
			}
			maxproto.SaveCachedCreds(c.credCacheDir, key, withSpareCreds(usable, cached, c.nMints))
			allCreds = append(allCreds, usable...)
		}
	} else {
		accounts := c.cfg.MintAccounts()
		for ai, acfg := range accounts {
			var cached []*maxproto.Creds
			if !freshMint {
				cached = maxproto.LoadCachedCreds(c.cfg.CredCacheDir, acfg.Token)
			}
			c.log("acct%d: %d valid cached creds (mints=%d streams=%d)", ai, len(cached), c.nMints, c.nStreams)
			var usable []*maxproto.Creds
			// Each mint creates its own group call by default so it gets its own MAX
			// throttle bucket (throughput scales with mints). ReuseGroupCall instead
			// re-joins one conference across this account's mints (seeded from a cached
			// cred across restarts) — fewer calls, but a single shared bucket.
			reuseLink := ""
			if c.cfg.ReuseGroupCall {
				for _, cc := range cached {
					if cc != nil && cc.JoinLink != "" {
						reuseLink = cc.JoinLink
						break
					}
				}
			}
			for m := 0; m < c.nMints; m++ {
				select {
				case <-c.ctx.Done():
					return earliest
				default:
				}
				var creds *maxproto.Creds
				fromCache := m < len(cached)
				if fromCache {
					creds = cached[m]
				} else {
					c.log("acct%d cred%d: minting (no cache)...", ai, m)
					nc, err := maxproto.MintFrom(acfg, reuseLink)
					if err != nil {
						c.log("acct%d cred%d: mint FAILED: %v", ai, m, err)
						c.setErr("mint acct%d failed: %v", ai, err)
						break
					}
					creds = nc
					if c.cfg.ReuseGroupCall {
						reuseLink = nc.JoinLink
					}
				}
				result := openCred(creds)
				src := "cache"
				if !fromCache {
					src = "mint"
				}
				c.log("acct%d cred%d (%s): %d/%d allocations up", ai, m, src, result.opened, c.nStreams)
				if result.opened == 0 && result.quota > 0 && fromCache {
					// Force a FRESH conference here: re-joining the old link returns the
					// SAME (exhausted) credential, so a refresh needs a new conference.
					c.log("acct%d cred%d: cached cred quota exhausted, re-minting (new conference)...", ai, m)
					if nc, err := maxproto.MintFrom(acfg, ""); err == nil {
						creds = nc
						if c.cfg.ReuseGroupCall {
							reuseLink = nc.JoinLink
						}
						result = openCred(creds)
						c.log("acct%d cred%d (remint): %d/%d allocations up", ai, m, result.opened, c.nStreams)
					} else {
						c.log("acct%d cred%d: re-mint FAILED: %v", ai, m, err)
						c.setErr("re-mint acct%d failed: %v", ai, err)
					}
				}
				if result.quota < c.nStreams || result.opened > 0 {
					usable = append(usable, creds)
					if earliest.IsZero() || creds.ExpiresAt.Before(earliest) {
						earliest = creds.ExpiresAt
					}
				}
			}
			maxproto.SaveCachedCreds(c.cfg.CredCacheDir, acfg.Token, withSpareCreds(usable, cached, c.nMints))
			allCreds = append(allCreds, usable...)
		}
	}

	if c.ctx.Err() != nil {
		for _, s := range newStreams {
			s.close()
		}
		return earliest
	}

	if len(newStreams) > 0 {
		oldStreams := c.p.set(newStreams)
		for _, s := range newStreams {
			c.activate(s)
		}
		for _, s := range oldStreams {
			s.close()
		}
		c.log("allocation pool activated: %d stream(s)", len(newStreams))
	}

	if len(allCreds) > 0 {
		c.credsMu.Lock()
		c.creds = allCreds
		c.credsMu.Unlock()
		c.targetAllocs.Store(int64(len(allCreds) * c.nStreams))
	}
	c.updateHealthyCount()
	if !earliest.IsZero() {
		c.credsExpiry.Store(earliest.Unix())
	}
	c.wakeReconciler()
	return earliest
}

// directCreds is the placeholder "credential" of a direct pool: replenish()
// needs a non-empty list to reopen dead streams, but there is nothing to mint.
var directCreds = []*maxproto.Creds{{TurnHosts: []string{"direct"}}}

// buildPoolDirect opens nStreams sockets straight to the exit. No minting, no
// credential expiry (credsExpiry stays 0, so remintLoop never fires).
func (c *core) buildPoolDirect() {
	c.log("building direct pool: %d stream(s) to %s", c.nStreams, c.peer)
	var mu sync.Mutex
	var opened []*stream
	var wg sync.WaitGroup
	for i := 0; i < c.nStreams; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := c.openOne(directCreds[0], idx)
			if err != nil {
				return
			}
			mu.Lock()
			opened = append(opened, s)
			mu.Unlock()
		}()
	}
	wg.Wait()
	c.credsMu.Lock()
	c.creds = directCreds
	c.credsMu.Unlock()
	c.targetAllocs.Store(int64(c.nStreams))
	if len(opened) > 0 {
		for _, old := range c.p.set(opened) {
			old.close()
		}
		for _, s := range opened {
			c.activate(s)
		}
		c.log("direct pool activated: %d stream(s)", len(opened))
	}
	c.updateHealthyCount()
	c.wakeReconciler()
}

func (c *core) openOne(creds *maxproto.Creds, i int) (*stream, error) {
	if c.direct {
		d, err := turn.NewDirect(c.peer)
		if err != nil {
			c.setErr("direct socket: %v", err)
			return nil, err
		}
		sess, err := media.Client(d.NetConn())
		if err != nil {
			c.setErr("dtls (direct %s): %v", c.peer, err)
			d.Close()
			return nil, err
		}
		return &stream{a: d, sess: sess, createdAt: time.Now(), done: make(chan struct{})}, nil
	}
	hosts := creds.TurnHosts
	if len(hosts) == 0 {
		return nil, fmt.Errorf("credential has no TURN hosts")
	}
	host := hosts[i%len(hosts)]
	tr := creds.Transport
	if tr == "" {
		tr = c.turnTransport
	}
	a, err := turn.NewAlloc(host, creds.Username, creds.Credential, c.peer, 0x4000, tr)
	if err != nil {
		c.setErr("alloc (%s): %v", host, err)
		return nil, err
	}
	if c.raw {
		s := &stream{a: a, raw: true, createdAt: time.Now(), done: make(chan struct{})}
		s.lastRx.Store(time.Now().UnixNano())
		return s, nil
	}
	sess, err := media.Client(a.NetConn())
	if err != nil {
		c.setErr("dtls (%s): %v", host, err)
		a.Close()
		return nil, err
	}
	return &stream{a: a, sess: sess, createdAt: time.Now(), done: make(chan struct{})}, nil
}

// activate wires a live stream's reader + keepalive goroutines.
func (c *core) activate(s *stream) {
	c.startReader(s)
	if s.raw {
		return // QUIC keeps its own idle timer; TURN refresh runs in turnKeepaliveLoop
	}
	c.wg.Add(1)
	go c.keepalive(s)
}

// dropStream removes a dead allocation from the pool (idempotent) and frees it,
// keeping the live count honest so pick() stops selecting a zombie.
func (c *core) dropStream(s *stream) {
	if c.p.remove(s) {
		s.abort()
		c.updateHealthyCount()
		c.log("allocation died -> %d in pool (target %d)", c.p.length(), c.targetAllocs.Load())
		c.wakeReconciler()
	}
}

// replenishLoop keeps the pool at targetAllocs: it reopens dead allocations on the
// still-valid creds (no re-mint), and if the pool has emptied entirely it does a
// full rebuild (which re-mints as needed). Runs continuously so the tunnel always
// self-heals in the background.
func (c *core) replenishLoop() {
	defer c.wg.Done()
	delay := 2 * time.Second
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.reconcile:
		case <-timer.C:
		}

		target := c.targetAllocs.Load()
		progress := false
		if target == 0 {
			before := c.p.length()
			c.buildPool(false)
			progress = c.p.length() > before
		} else if int64(c.p.length()) < target {
			result := c.replenish()
			progress = result.opened > 0
			if result.opened == 0 && result.quota > 0 {
				c.log("TURN quota exhausted -> rebuilding with fresh credentials")
				before := c.p.length()
				c.buildPool(true)
				progress = c.p.length() > before
			}
		}

		atTarget := int64(c.p.length()) >= c.targetAllocs.Load() && c.targetAllocs.Load() > 0
		delay = nextReplenishDelay(delay, atTarget, progress)
		timer.Reset(delay)
	}
}

// nextReplenishDelay computes replenishLoop's next poll interval: slow (30s)
// once the pool is at target, fast (2s) while actively making progress, and
// exponential backoff (capped at 30s) while stalled with nothing to show for it.
func nextReplenishDelay(cur time.Duration, atTarget, progress bool) time.Duration {
	switch {
	case atTarget:
		return 30 * time.Second
	case progress:
		return 2 * time.Second
	default:
		d := cur * 2
		if d > 30*time.Second {
			d = 30 * time.Second
		}
		return d
	}
}

// replenish opens the missing allocations on the cached creds; returns how many
// it actually opened this pass.
func (c *core) replenish() replenishResult {
	if !c.buildMu.TryLock() {
		return replenishResult{}
	}
	defer c.buildMu.Unlock()
	target := int(c.targetAllocs.Load())
	need := target - c.p.length()
	if need <= 0 {
		return replenishResult{}
	}
	c.credsMu.Lock()
	creds := append([]*maxproto.Creds(nil), c.creds...)
	c.credsMu.Unlock()
	if len(creds) == 0 {
		return replenishResult{}
	}
	// Open the missing allocations CONCURRENTLY: each open may have to wait out a
	// TURN timeout (e.g. right after connectivity returns), so opening 20+ serially
	// would take minutes — in parallel the whole pool recovers in one round-trip.
	var wg sync.WaitGroup
	var opened atomic.Int64
	var quota atomic.Int64
	for k := 0; k < need; k++ {
		if c.ctx.Err() != nil {
			break
		}
		cr := creds[k%len(creds)]
		idx := k
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := c.openOne(cr, idx)
			if err != nil {
				if turn.ErrorCode(err) == 486 {
					quota.Add(1)
				}
				return
			}
			if c.ctx.Err() != nil { // shutting down between open and add -> don't leak
				s.close()
				return
			}
			c.p.add(s)
			c.activate(s)
			opened.Add(1)
		}()
	}
	wg.Wait()
	if opened.Load() > 0 {
		n := c.p.length()
		c.log("replenished %d allocation(s) -> %d live (target %d)", opened.Load(), n, target)
	} else if quota.Load() > 0 {
		c.log("replenish hit TURN quota on %d allocation attempt(s)", quota.Load())
	}
	c.updateHealthyCount()
	return replenishResult{opened: int(opened.Load()), quota: int(quota.Load())}
}

// startReader drains one stream's inbound to the WireGuard client, dropping
// keepalive RTP packets and anything not framed as our data.
func (c *core) startReader(s *stream) {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		for raw := range s.a.In() {
			if s.raw {
				s.lastRx.Store(time.Now().UnixNano())
				c.downData.Add(1)
				c.downBytes.Add(int64(len(raw)))
				s.rxPackets.Add(1)
				s.rxBytes.Add(int64(len(raw)))
				if cl := c.wgClient.Load(); cl != nil {
					c.wgConn.WriteToUDP(raw, cl)
				}
				continue
			}
			if !media.IsRTP(raw) {
				continue
			}
			pt, payload, err := s.sess.Unprotect(raw)
			if err != nil {
				continue
			}
			first := s.lastRx.Swap(time.Now().UnixNano()) == 0
			if first {
				c.updateHealthyCount()
			}
			if pt != media.PTData {
				continue
			}
			c.downData.Add(1)
			c.downBytes.Add(int64(len(payload)))
			s.rxPackets.Add(1)
			s.rxBytes.Add(int64(len(payload)))
			if cl := c.wgClient.Load(); cl != nil {
				c.wgConn.WriteToUDP(payload, cl)
			}
		}
		// In() closed -> the allocation's socket is gone. Drop it (unless we're
		// shutting down, in which case it was already removed by stop()).
		if c.ctx.Err() == nil {
			c.dropStream(s)
		}
	}()
}

// staleDeadline is when s should be considered dead: 12s after its last
// confirmed-received packet, or 15s after creation if it has never received one
// (giving a fresh allocation slightly longer to complete its first round-trip).
func (s *stream) staleDeadline() time.Time {
	if s.raw {
		return time.Now().Add(24 * time.Hour) // no peer heartbeat to judge by
	}
	if lastRx := s.lastRx.Load(); lastRx > 0 {
		return time.Unix(0, lastRx).Add(12 * time.Second)
	}
	return s.createdAt.Add(15 * time.Second)
}

// pickSkipAfter is how long a stream may be silent before pick() routes around
// it. Far below staleDeadline's 12s (which decides teardown); this only decides
// where NEW packets go, so it is cheap to be wrong in either direction.
const pickSkipAfter = 2 * time.Second

// usable reports whether pick() should still send on s: it has heard from the
// server within pickSkipAfter, or it is new enough that it has not had a chance.
func (s *stream) usable(now time.Time) bool {
	if s.raw {
		return true
	}
	if lastRx := s.lastRx.Load(); lastRx > 0 {
		return now.Sub(time.Unix(0, lastRx)) < pickSkipAfter
	}
	return now.Sub(s.createdAt) < 15*time.Second
}

func (s *stream) isStale(now time.Time) bool {
	return now.After(s.staleDeadline())
}

func (c *core) healthLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-ticker.C:
			for _, s := range c.p.snapshot() {
				if s.isStale(now) {
					c.dropStream(s)
				}
			}
			c.updateHealthyCount()
		}
	}
}

func (c *core) updateHealthyCount() {
	cutoff := time.Now().Add(-8 * time.Second).UnixNano()
	var healthy int64
	for _, s := range c.p.snapshot() {
		if s.raw || s.lastRx.Load() >= cutoff {
			healthy++
		}
	}
	previous := c.allocations.Swap(healthy)
	if previous == 0 && healthy > 0 {
		c.lastErr.Store("")
	}
}

func (c *core) wakeReconciler() {
	select {
	case c.reconcile <- struct{}{}:
	default:
	}
}

func (c *core) networkChanged() {
	for _, s := range c.p.set(nil) {
		s.abort()
	}
	c.allocations.Store(0)
	// UDP reachability can flip on a network change (cellular↔Wi-Fi, VPN up/down),
	// so re-probe UDP instead of staying pinned to the TCP fallback.
	turn.ResetTransportProbe()
	c.log("network recovered -> rebuilding allocation pool")
	c.wakeReconciler()
}

// keepalive sends small SRTP "media" packets so MAX keeps this allocation's
// client->server direction unthrottled even when real upstream is idle.
func (c *core) keepalive(s *stream) {
	defer c.wg.Done()
	t := time.NewTicker(c.ka)
	defer t.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-s.done:
			return
		case <-t.C:
			wire, err := s.sess.Protect(media.PTKeepalive, c.clientID[:])
			if err != nil {
				c.dropStream(s) // SRTP session broken -> genuinely unusable
				return
			}
			// A Send error is a transient network condition; do NOT drop here. A real
			// network change is handled by a full VPN reconnect (app side), and a
			// genuinely dead relay is caught by turnKeepaliveLoop (refresh 2x). This
			// avoids tearing the whole pool down on a brief blip.
			_ = s.a.Send(wire)
		}
	}
}

// turnKeepaliveLoop refreshes each allocation + channel binding well before their
// ~600s TURN lifetime expires. The 60s cadence also DETECTS relay-side deaths fast
// (a refresh failure is the only reliable signal — the SRTP keepalive's UDP Send
// never errors when the relay silently drops an allocation) so replenishLoop can
// replace them promptly.
func (c *core) turnKeepaliveLoop() {
	defer c.wg.Done()
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			c.turnKeepaliveTick()
		}
	}
}

// turnKeepaliveTick refreshes every pooled allocation once. A refresh failure
// means either the relay dropped this allocation, or bursty mobile loss ate the
// refresh; it's dropped only after 2 in a row so a single lost packet doesn't
// kill a healthy allocation.
func (c *core) turnKeepaliveTick() {
	for _, s := range c.p.snapshot() {
		if err := s.keepTURNAlive(); err != nil {
			s.refreshFails++
			c.setErr("turn keepalive: %v", err)
			if s.refreshFails >= 2 {
				c.dropStream(s)
			}
		} else {
			s.refreshFails = 0
		}
	}
}

func (c *core) remintLoop() {
	defer c.wg.Done()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			exp := c.credsExpiry.Load()
			if exp == 0 || time.Until(time.Unix(exp, 0)) > 20*time.Minute {
				continue // pool not built yet, or creds still fresh
			}
			c.buildPool(false)
		}
	}
}
