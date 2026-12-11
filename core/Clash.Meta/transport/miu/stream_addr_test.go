package miu

import (
	"net"
	"testing"
)

type fixedRemoteConn struct {
	net.Conn
	remote net.Addr
}

func (c *fixedRemoteConn) RemoteAddr() net.Addr { return c.remote }

func TestStreamRemoteAddrIsTheLanePeer(t *testing.T) {
	entry := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 8), Port: 8443}
	s := &stream{}
	s.lane.Store(newLane(&fixedRemoteConn{remote: entry}, false, false))

	if got := s.RemoteAddr(); got != entry {
		t.Fatalf("RemoteAddr() = %v, want the lane's peer %v", got, entry)
	}
}

func TestStreamRemoteAddrFollowsAReplayedLane(t *testing.T) {
	first := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 8), Port: 8443}
	second := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 8443}
	s := &stream{}
	s.lane.Store(newLane(&fixedRemoteConn{remote: first}, false, false))
	s.lane.Store(newLane(&fixedRemoteConn{remote: second}, false, false))

	if got := s.RemoteAddr(); got != second {
		t.Fatalf("RemoteAddr() = %v after the lane was replaced, want %v", got, second)
	}
}
