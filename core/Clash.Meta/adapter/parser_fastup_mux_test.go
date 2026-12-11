package adapter

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"

	mux "github.com/metacubex/sing-mux"
	"github.com/metacubex/sing/common/logger"
	M "github.com/metacubex/sing/common/metadata"
	S "github.com/metacubex/sing/common/network"
)

// The Fastup h2mux session carries at most fastupMaxStreams streams, so a busy
// node serves new connections from the sessions it already has instead of
// paying a dial to the node for every one of them.

// fastupMuxNode stands in for the trojan adapter under sing-mux. Every dial is
// one handshake to the node, so the dial count is what session reuse cuts.
type fastupMuxNode struct {
	*outbound.Base
	dials atomic.Int64
	delay time.Duration
}

func (n *fastupMuxNode) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	n.dials.Add(1)
	if n.delay > 0 {
		time.Sleep(n.delay)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", n.Addr())
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, n), nil
}

// fastupMuxEcho answers every stream with what it was sent.
type fastupMuxEcho struct{}

func (fastupMuxEcho) NewConnection(ctx context.Context, conn net.Conn, _ M.Metadata) error {
	buf := make([]byte, 1024)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil
		}
		if _, err := conn.Write(buf[:n]); err != nil {
			return nil
		}
	}
}

func (fastupMuxEcho) NewPacketConnection(ctx context.Context, conn S.PacketConn, _ M.Metadata) error {
	return conn.Close()
}

// startFastupMuxNode runs an h2mux service on the loopback and returns the
// stand-in node whose dial counter the tests read.
func startFastupMuxNode(t *testing.T, dialDelay time.Duration) *fastupMuxNode {
	t.Helper()
	service, err := mux.NewService(mux.ServiceOptions{
		NewStreamContext: func(ctx context.Context, _ net.Conn) context.Context { return ctx },
		Logger:           logger.NOP(),
		Handler:          fastupMuxEcho{},
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var acceptDone sync.WaitGroup
	acceptDone.Add(1)
	go func() {
		defer acceptDone.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = service.NewConnection(ctx, conn, M.Metadata{})
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		acceptDone.Wait()
	})
	return &fastupMuxNode{
		Base: outbound.NewBase(outbound.BaseOption{
			Name: "fastup-mux-node",
			Addr: listener.Addr().String(),
			Type: C.Fastup,
		}),
		delay: dialDelay,
	}
}

func fastupMuxOpen(proxy outbound.ProxyAdapter) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return proxy.DialContext(ctx, &C.Metadata{Host: "fastup.test", DstPort: 443})
	}
}

func fastupMuxPing(conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte{'p'}); err != nil {
		return err
	}
	var b [1]byte
	_, err := io.ReadFull(conn, b[:])
	return err
}

// fastupMuxOpenKept opens n streams one after another, checks each one
// carries data and keeps them all open until the test ends.
func fastupMuxOpenKept(t *testing.T, open func() (net.Conn, error), n int) {
	t.Helper()
	var conns []net.Conn
	t.Cleanup(func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	for i := 0; i < n; i++ {
		conn, err := open()
		if err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		conns = append(conns, conn)
		if err := fastupMuxPing(conn); err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
	}
}

func newFastupMuxForTest(t *testing.T, option outbound.SingMuxOption, node *fastupMuxNode) outbound.ProxyAdapter {
	t.Helper()
	proxy, err := outbound.NewSingMux(option, node)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	return proxy
}

// Connections opened one after another and all kept open (a page load with its
// downloads and streams) must fit in ceil(n / fastupMaxStreams) sessions. The
// same streams under the option without the cap cost one dial each, which is
// what makes the assertion below worth having.
func TestFastupMuxReusesTheSession(t *testing.T) {
	const streams = 4 * fastupMaxStreams

	uncapped := startFastupMuxNode(t, 0)
	legacy := newFastupMuxForTest(t, outbound.SingMuxOption{Enabled: true, Protocol: "h2mux"}, uncapped)
	fastupMuxOpenKept(t, fastupMuxOpen(legacy), streams)
	legacyDials := uncapped.dials.Load()

	capped := startFastupMuxNode(t, 0)
	reused := newFastupMuxForTest(t, fastupMuxOption(), capped)
	fastupMuxOpenKept(t, fastupMuxOpen(reused), streams)
	reusedDials := capped.dials.Load()

	t.Logf("%d kept-open streams: dials without the cap = %d, with it = %d", streams, legacyDials, reusedDials)
	if want := int64(streams / fastupMaxStreams); reusedDials != want {
		t.Fatalf("dials for %d kept-open streams = %d, want %d", streams, reusedDials, want)
	}
	if legacyDials <= reusedDials {
		t.Fatalf("the cap no longer changes anything: %d dials without it, %d with it", legacyDials, reusedDials)
	}
}

// Connections started at once while every dial takes time (a TLS handshake to a
// distant node) must share the sessions opened by the ones ahead of them
// instead of each waiting for its own dial.
func TestFastupMuxConcurrentStreamsShareSessions(t *testing.T) {
	const streams = 2 * fastupMaxStreams
	node := startFastupMuxNode(t, 30*time.Millisecond)
	proxy := newFastupMuxForTest(t, fastupMuxOption(), node)
	open := fastupMuxOpen(proxy)

	var conns sync.Map
	t.Cleanup(func() {
		conns.Range(func(_, value any) bool {
			_ = value.(net.Conn).Close()
			return true
		})
	})
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn, err := open()
			if err != nil {
				t.Errorf("stream %d: %v", i, err)
				return
			}
			conns.Store(i, conn)
			if err := fastupMuxPing(conn); err != nil {
				t.Errorf("stream %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	dials := node.dials.Load()
	t.Logf("%d concurrent streams, 30ms per dial: %d dials, all up in %v", streams, dials, time.Since(start).Round(time.Millisecond))
	// The cap is soft under concurrency, so the bound is deliberately loose.
	if dials > fastupMaxStreams/2 {
		t.Fatalf("%d concurrent streams needed %d dials, want at most %d", streams, dials, fastupMaxStreams/2)
	}
}

// Both Fastup spellings still ride the capped h2mux session.
func TestFastupMuxOptionIsWhatParsersApply(t *testing.T) {
	option := fastupMuxOption()
	if !option.Enabled || option.Protocol != "h2mux" {
		t.Fatalf("fastupMuxOption() = %+v, want the enabled h2mux session", option)
	}
	if option.MaxStreams != fastupMaxStreams {
		t.Fatalf("fastupMuxOption().MaxStreams = %d, want %d", option.MaxStreams, fastupMaxStreams)
	}

	proxy, err := newFastupProxy("fastup", map[string]any{
		"name":     "fastup fixture",
		"type":     "fastup",
		"server":   "node.example",
		"port":     443,
		"password": "synthetic-password",
		"sni":      "www.example.com",
	}, &outbound.BasicOption{})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if _, ok := proxy.(*outbound.SingMux); !ok {
		t.Fatalf("type: fastup produced %T, want *outbound.SingMux", proxy)
	}

	for _, mapping := range []map[string]any{
		{
			"name":     "fastup trojan fixture",
			"type":     "trojan",
			"server":   "node.example",
			"port":     443,
			"password": "synthetic-password#fastup",
			"smux":     false,
		},
		{
			"name":     "fastup type fixture",
			"type":     "fastup",
			"server":   "node.example",
			"port":     443,
			"password": "synthetic-password",
			"smux":     false,
		},
	} {
		parsed, err := ParseProxy(mapping)
		if err != nil {
			t.Fatal(err)
		}
		defer parsed.Close()
		if got := parsed.Type(); got != C.Fastup {
			t.Fatalf("%s: type = %v, want %v", mapping["name"], got, C.Fastup)
		}
		if parsed.ProxyInfo().SMUX {
			t.Fatalf("%s: a node that opts out of mux was wrapped anyway", mapping["name"])
		}
	}
}
