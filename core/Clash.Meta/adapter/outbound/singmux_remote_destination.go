package outbound

import (
	"context"
	"net"
	"sync"

	"github.com/metacubex/mihomo/component/proxydialer"
	C "github.com/metacubex/mihomo/constant"

	M "github.com/metacubex/sing/common/metadata"
)

// A sing-mux stream reports its logical target as RemoteAddr. The address of
// the physical proxy connection has to be captured before that wrapper exists.
type singMuxDestinationTracker struct {
	mu          sync.RWMutex
	destination string
}

func (t *singMuxDestinationTracker) Store(destination string) {
	if destination == "" {
		return
	}
	t.mu.Lock()
	t.destination = destination
	t.mu.Unlock()
}

func (t *singMuxDestinationTracker) Load() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.destination
}

type singMuxDestinationRequest struct {
	destination string
}

type singMuxDestinationContextKey struct{}

type singMuxDestinationDialer struct {
	proxydialer.SingDialer
	tracker *singMuxDestinationTracker
}

func (d *singMuxDestinationDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.SingDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	remoteDestination := singMuxPhysicalIP(conn)
	if request, ok := ctx.Value(singMuxDestinationContextKey{}).(*singMuxDestinationRequest); ok {
		request.destination = remoteDestination
	}
	d.tracker.Store(remoteDestination)
	return conn, nil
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

func (s *SingMux) remoteDestinationHost(observed string) string {
	if observed != "" {
		return observed
	}
	if s.remoteDestination != nil {
		if destination := s.remoteDestination.Load(); destination != "" {
			return destination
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

func newSingMuxDestinationConn(c net.Conn, s *SingMux, observed string) C.Conn {
	return &singMuxDestinationConn{
		conn:        NewConn(c, s).(*conn),
		destination: s.remoteDestinationHost(observed),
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
