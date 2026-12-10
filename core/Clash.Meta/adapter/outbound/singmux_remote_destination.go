package outbound

import (
	"net"

	C "github.com/metacubex/mihomo/constant"
)

// sing-mux streams report the logical target as RemoteAddr; keep the proxy
// server as the remote destination shown for the connection instead.
type singMuxDestinationConn struct {
	*conn
	destination string
}

func (c *singMuxDestinationConn) RemoteDestination() string {
	return c.destination
}

func newSingMuxDestinationConn(c net.Conn, s *SingMux) C.Conn {
	host, _, err := net.SplitHostPort(s.Addr())
	if err != nil {
		host = s.Addr()
	}
	return &singMuxDestinationConn{
		conn:        NewConn(c, s).(*conn),
		destination: host,
	}
}
