package outbound

import (
	"net"
	"testing"

	C "github.com/metacubex/mihomo/constant"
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

func TestSingMuxDestinationConnUsesProxyAddress(t *testing.T) {
	tests := []struct {
		name        string
		adapterAddr string
		want        string
	}{
		{name: "IPv4", adapterAddr: "198.51.100.8:8443", want: "198.51.100.8"},
		{name: "IPv6", adapterAddr: "[2001:db8::1]:8443", want: "2001:db8::1"},
		{name: "domain", adapterAddr: "node.example.com:8443", want: "node.example.com"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			targetAddr := &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 443}
			mux := &SingMux{ProxyAdapter: NewBase(BaseOption{
				Name: "fastup",
				Addr: test.adapterAddr,
				Type: C.Fastup,
			})}
			conn := newSingMuxDestinationConn(newRemoteDestinationTestConn(t, targetAddr), mux)

			if got := conn.RemoteDestination(); got != test.want {
				t.Fatalf("RemoteDestination() = %q, want %q", got, test.want)
			}
			if _, ok := conn.(AddRef); !ok {
				t.Fatal("SingMux destination connection lost AddRef support")
			}
		})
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
