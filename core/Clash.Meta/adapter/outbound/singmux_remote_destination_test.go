package outbound

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/metacubex/mihomo/component/proxydialer"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/sing/common"
	M "github.com/metacubex/sing/common/metadata"
)

type remoteDestinationTestConn struct {
	net.Conn
	remoteAddr net.Addr
}

func (c *remoteDestinationTestConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func newRemoteDestinationTestConn(t *testing.T, remoteAddr net.Addr) net.Conn {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() {
		_ = left.Close()
		_ = right.Close()
	})
	return &remoteDestinationTestConn{Conn: left, remoteAddr: remoteAddr}
}

type remoteDestinationTestSingDialer struct {
	proxydialer.SingDialer
	conn net.Conn
}

func (d *remoteDestinationTestSingDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return d.conn, nil
}

func TestSingMuxPhysicalConnPreservesSyscallConn(t *testing.T) {
	physical := &remoteDestinationTestSyscallConn{
		Conn: newRemoteDestinationTestConn(t, &net.TCPAddr{IP: net.ParseIP("198.51.100.8"), Port: 8443}),
	}
	wrapped := &singMuxPhysicalConn{Conn: physical, destination: "198.51.100.8"}

	conn, loaded := common.Cast[syscall.Conn](wrapped)
	if !loaded || conn != physical {
		t.Fatal("physical connection wrapper hides the underlying syscall.Conn")
	}
}

type remoteDestinationTestSyscallConn struct {
	net.Conn
}

func (c *remoteDestinationTestSyscallConn) SyscallConn() (syscall.RawConn, error) {
	return nil, nil
}

func TestSingMuxDestinationDialerCapturesPhysicalIP(t *testing.T) {
	physicalAddr := &net.TCPAddr{IP: net.ParseIP("198.51.100.8"), Port: 8443}
	dialer := &singMuxDestinationDialer{
		SingDialer: &remoteDestinationTestSingDialer{conn: newRemoteDestinationTestConn(t, physicalAddr)},
	}

	conn, err := dialer.DialContext(context.Background(), "tcp", M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := singMuxRemoteDestination(conn), "198.51.100.8"; got != want {
		t.Fatalf("physical destination = %q, want %q", got, want)
	}
}

func TestSingMuxDestinationDialerPreservesNestedPhysicalAddress(t *testing.T) {
	inner := &SingMux{ProxyAdapter: NewBase(BaseOption{
		Name: "inner-mux",
		Addr: "198.51.100.9:8443",
		Type: C.Fastup,
	})}
	physicalAddr := &net.TCPAddr{IP: net.ParseIP("198.51.100.8"), Port: 8443}
	dialer := &singMuxDestinationDialer{
		SingDialer: &remoteDestinationTestSingDialer{conn: &remoteDestinationTestStreamConn{
			Conn:        newRemoteDestinationTestConn(t, physicalAddr),
			destination: "198.51.100.7",
		}},
		ProxyAdapter: inner,
	}

	conn, err := dialer.DialContext(context.Background(), "tcp", M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := singMuxRemoteDestination(conn), "198.51.100.7"; got != want {
		t.Fatalf("nested physical destination = %q, want %q", got, want)
	}
	if _, wrapped := conn.(*singMuxPhysicalConn); wrapped {
		t.Fatal("nested physical destination was overwritten")
	}
}

// A node whose connection carries no RemoteDestination is tagged with the
// address the dial really went to, whether or not it is flagged as smux.
func TestSingMuxDestinationDialerWrapsNodeWithoutRemoteDestination(t *testing.T) {
	physicalAddr := &net.TCPAddr{IP: net.ParseIP("198.51.100.8"), Port: 8443}
	flagged := &SingMux{ProxyAdapter: NewBase(BaseOption{
		Name: "inner-mux",
		Addr: "198.51.100.9:8443",
		Type: C.Fastup,
	})}
	tests := []struct {
		name  string
		inner ProxyAdapter
	}{
		{name: "plain node", inner: nil},
		{name: "smux flag without RemoteDestination", inner: flagged},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dialer := &singMuxDestinationDialer{
				SingDialer:   &remoteDestinationTestSingDialer{conn: newRemoteDestinationTestConn(t, physicalAddr)},
				ProxyAdapter: test.inner,
			}

			conn, err := dialer.DialContext(context.Background(), "tcp", M.Socksaddr{})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := singMuxRemoteDestination(conn), "198.51.100.8"; got != want {
				t.Fatalf("physical destination = %q, want %q", got, want)
			}
		})
	}
}

type remoteDestinationTestStreamConn struct {
	net.Conn
	destination string
}

func (c *remoteDestinationTestStreamConn) RemoteDestination() string {
	return c.destination
}

func TestSingMuxDestinationConnUsesPhysicalIP(t *testing.T) {
	tests := []struct {
		name        string
		adapterAddr string
		physicalIP  string
		want        string
	}{
		{name: "domain IPv4", adapterAddr: "node.example.com:8443", physicalIP: "198.51.100.8", want: "198.51.100.8"},
		{name: "domain IPv6", adapterAddr: "node.example.com:8443", physicalIP: "2001:db8::1", want: "2001:db8::1"},
		{name: "literal fallback", adapterAddr: "198.51.100.9:8443", want: "198.51.100.9"},
		{name: "observed host with port", adapterAddr: "node.example.com:8443", physicalIP: "203.0.113.10:443", want: "203.0.113.10"},
		{name: "hostname is not a destination", adapterAddr: "node.example.com:8443", physicalIP: "backup.example.com", want: ""},
		{name: "domain is not a fallback", adapterAddr: "node.example.com:8443", want: ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mux := &SingMux{ProxyAdapter: NewBase(BaseOption{
				Name: "fastup",
				Addr: test.adapterAddr,
				Type: C.Fastup,
			})}
			targetAddr := &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 443}
			var stream net.Conn = newRemoteDestinationTestConn(t, targetAddr)
			if test.physicalIP != "" {
				stream = &remoteDestinationTestStreamConn{Conn: stream, destination: test.physicalIP}
			}
			conn := newSingMuxDestinationConn(stream, mux)

			if got := conn.RemoteDestination(); got != test.want {
				t.Fatalf("RemoteDestination() = %q, want %q", got, test.want)
			}
			// The tunnel adds a reference to a connection it keeps; the
			// reference must not bring the logical target back.
			conn.(AddRef).AddRef(t)
			if got := conn.RemoteDestination(); got != test.want {
				t.Fatalf("RemoteDestination() after AddRef = %q, want %q", got, test.want)
			}
		})
	}
}

type remoteDestinationTestPacketConn struct {
	net.PacketConn
}

func TestSingMuxDestinationPacketConnUsesPhysicalIP(t *testing.T) {
	mux := &SingMux{ProxyAdapter: NewBase(BaseOption{
		Name: "fastup",
		Addr: "node.example.com:8443",
		Type: C.Fastup,
	})}
	conn := newSingMuxDestinationPacketConn(&remoteDestinationTestPacketConn{}, mux, "198.51.100.8")
	if got, want := conn.RemoteDestination(), "198.51.100.8"; got != want {
		t.Fatalf("RemoteDestination() = %q, want %q", got, want)
	}
	if _, ok := conn.(AddRef); !ok {
		t.Fatal("SingMux destination packet connection lost AddRef support")
	}
}

func TestNewConnRemoteDestinationUsesPhysicalAddress(t *testing.T) {
	proxyAddr := &net.TCPAddr{IP: net.ParseIP("198.51.100.8"), Port: 8443}
	adapter := NewBase(BaseOption{
		Name: "ordinary",
		Addr: "node.example.com:8443",
		Type: C.Trojan,
	})
	conn := NewConn(newRemoteDestinationTestConn(t, proxyAddr), adapter)

	if got, want := conn.RemoteDestination(), "198.51.100.8"; got != want {
		t.Fatalf("RemoteDestination() = %q, want %q", got, want)
	}
}
