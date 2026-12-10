package outbound

import (
	"context"
	"net"
	"testing"

	"github.com/metacubex/mihomo/component/proxydialer"
	C "github.com/metacubex/mihomo/constant"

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

func TestSingMuxDestinationDialerCapturesPhysicalIP(t *testing.T) {
	physicalAddr := &net.TCPAddr{IP: net.ParseIP("198.51.100.8"), Port: 8443}
	tracker := &singMuxDestinationTracker{}
	dialer := &singMuxDestinationDialer{
		SingDialer: &remoteDestinationTestSingDialer{conn: newRemoteDestinationTestConn(t, physicalAddr)},
		tracker:    tracker,
	}
	request := &singMuxDestinationRequest{}
	ctx := context.WithValue(context.Background(), singMuxDestinationContextKey{}, request)

	if _, err := dialer.DialContext(ctx, "tcp", M.Socksaddr{}); err != nil {
		t.Fatal(err)
	}
	if got, want := request.destination, "198.51.100.8"; got != want {
		t.Fatalf("request destination = %q, want %q", got, want)
	}
	if got, want := tracker.Load(), "198.51.100.8"; got != want {
		t.Fatalf("tracked destination = %q, want %q", got, want)
	}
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
		{name: "domain is not a fallback", adapterAddr: "node.example.com:8443", want: ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tracker := &singMuxDestinationTracker{}
			tracker.Store(test.physicalIP)
			mux := &SingMux{ProxyAdapter: NewBase(BaseOption{
				Name: "fastup",
				Addr: test.adapterAddr,
				Type: C.Fastup,
			}), remoteDestination: tracker}
			targetAddr := &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 443}
			conn := newSingMuxDestinationConn(newRemoteDestinationTestConn(t, targetAddr), mux, "")

			if got := conn.RemoteDestination(); got != test.want {
				t.Fatalf("RemoteDestination() = %q, want %q", got, test.want)
			}
			if _, ok := conn.(AddRef); !ok {
				t.Fatal("SingMux destination connection lost AddRef support")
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
