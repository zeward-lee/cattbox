package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	mux "github.com/metacubex/sing-mux"
	"github.com/metacubex/sing/common/logger"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

type shippedSingMuxPhysicalConn struct {
	net.Conn
}

func (c *shippedSingMuxPhysicalConn) RemoteDestination() string {
	return "198.51.100.8"
}

type shippedSingMuxDialer struct {
	conn net.Conn
}

func (d *shippedSingMuxDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return &shippedSingMuxPhysicalConn{Conn: d.conn}, nil
}

func (d *shippedSingMuxDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}

type shippedSingMuxHandler struct{}

func (shippedSingMuxHandler) NewConnection(context.Context, net.Conn, M.Metadata) error {
	return nil
}

func (shippedSingMuxHandler) NewPacketConnection(context.Context, N.PacketConn, M.Metadata) error {
	return nil
}

// openStream returns a different stream wrapper per protocol (yamuxWrapStream,
// wrapStreamCloseWrite, wrapStream), so every protocol must keep the address.
func TestShippedSingMuxExposesPhysicalRemoteDestination(t *testing.T) {
	for _, protocol := range []string{"h2mux", "yamux", "smux"} {
		t.Run(protocol, func(t *testing.T) {
			clientPipe, serverPipe := net.Pipe()
			service, err := mux.NewService(mux.ServiceOptions{
				// the service dereferences NewStreamContext for every accepted stream
				NewStreamContext: func(ctx context.Context, _ net.Conn) context.Context { return ctx },
				Logger:           logger.NOP(),
				Handler:          shippedSingMuxHandler{},
			})
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				_ = service.NewConnection(context.Background(), serverPipe, M.Metadata{})
			}()
			t.Cleanup(func() { _ = serverPipe.Close() })

			client, err := mux.NewClient(mux.Options{
				Dialer:     &shippedSingMuxDialer{conn: clientPipe},
				Logger:     logger.NOP(),
				Protocol:   protocol,
				TCPTimeout: time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })

			destination := M.ParseSocksaddrHostPort("example.com", 443)
			conn, err := client.DialContext(context.Background(), N.NetworkTCP, destination)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			provider, ok := conn.(interface{ RemoteDestination() string })
			if !ok {
				t.Fatal("shipped sing-mux does not expose RemoteDestination")
			}
			if got := provider.RemoteDestination(); got != "198.51.100.8" {
				t.Fatalf("RemoteDestination() = %q, want physical proxy IP", got)
			}
			// RemoteAddr must stay the logical target (port 443), never the physical proxy IP.
			remoteAddr := conn.RemoteAddr().String()
			if !strings.HasSuffix(remoteAddr, ":443") || strings.Contains(remoteAddr, "198.51.100.8") {
				t.Fatalf("RemoteAddr() = %q, want logical target port 443 without physical IP", remoteAddr)
			}
		})
	}
}
