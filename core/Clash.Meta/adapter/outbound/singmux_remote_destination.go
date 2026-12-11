package outbound

import (
	"context"
	"net"
	"net/netip"

	"github.com/metacubex/mihomo/component/proxydialer"
	C "github.com/metacubex/mihomo/constant"

	M "github.com/metacubex/sing/common/metadata"
)

type singMuxPhysicalConn struct {
	net.Conn
	destination string
}

func (c *singMuxPhysicalConn) RemoteDestination() string {
	return c.destination
}

func (c *singMuxPhysicalConn) Upstream() any {
	return c.Conn
}

type singMuxDestinationDialer struct {
	proxydialer.SingDialer
	ProxyAdapter
}

func (d *singMuxDestinationDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.SingDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	// sing-mux's own stream reports the logical target; a stream of a nested
	// mux already carries the physical address of its session.
	if _, ok := conn.(interface{ RemoteDestination() string }); ok {
		return conn, nil
	}
	return &singMuxPhysicalConn{Conn: conn, destination: singMuxPhysicalIP(conn)}, nil
}

func singMuxPhysicalIP(conn net.Conn) string {
	if conn == nil || conn.RemoteAddr() == nil {
		return ""
	}
	metadata := &C.Metadata{}
	if err := metadata.SetRemoteAddr(conn.RemoteAddr()); err == nil && metadata.DstIP.IsValid() {
		return metadata.DstIP.String()
	}
	return ""
}

// sing-mux reports the logical target as RemoteAddr. RemoteDestination is the
// physical address of the session selected for this particular stream.
func singMuxRemoteDestination(conn any) string {
	if provider, ok := conn.(interface{ RemoteDestination() string }); ok {
		return provider.RemoteDestination()
	}
	return ""
}

func (s *SingMux) remoteDestinationHost(observed string) string {
	if observed != "" {
		if addr, err := netip.ParseAddrPort(observed); err == nil {
			return addr.Addr().String()
		}
		if _, err := netip.ParseAddr(observed); err == nil {
			return observed
		}
	}
	metadata := &C.Metadata{}
	if err := metadata.SetRemoteAddress(s.Addr()); err == nil && metadata.DstIP.IsValid() {
		return metadata.DstIP.String()
	}
	return ""
}

type singMuxDestinationConn struct {
	*conn
	destination string
}

func (c *singMuxDestinationConn) RemoteDestination() string {
	return c.destination
}

func newSingMuxDestinationConn(c net.Conn, s *SingMux) C.Conn {
	return &singMuxDestinationConn{
		conn:        NewConn(c, s).(*conn),
		destination: s.remoteDestinationHost(singMuxRemoteDestination(c)),
	}
}

type singMuxDestinationPacketConn struct {
	*packetConn
	destination string
}

func (c *singMuxDestinationPacketConn) RemoteDestination() string {
	return c.destination
}

func newSingMuxDestinationPacketConn(pc net.PacketConn, s *SingMux, observed string) C.PacketConn {
	return &singMuxDestinationPacketConn{
		packetConn:  NewPacketConn(pc, s).(*packetConn),
		destination: s.remoteDestinationHost(observed),
	}
}
