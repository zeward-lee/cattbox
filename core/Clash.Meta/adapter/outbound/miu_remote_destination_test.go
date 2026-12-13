package outbound

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/miu"
)

// A Miu connection is a stream on a lane to the node. The connection page reports where the connection
// goes, which is the node: the stream's own target is carried inside the OPEN frame.
func TestMiuRemoteDestinationIsTheNode(t *testing.T) {
	const psk = "psk-remote-destination"
	cert, err := miu.SelfSignedCert("miu.test")
	if err != nil {
		t.Fatal(err)
	}
	server, err := miu.NewServer(miu.ServerConfig{
		Users:      []miu.User{{Name: "user", PSK: psk}},
		DisableRaw: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _ = server.Serve(ctx, conn) }()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Error("the Miu server did not stop")
		}
	})

	_, portStr, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	miuProxy, err := NewMiu(MiuOption{
		Name:           "miu",
		Server:         "127.0.0.1",
		Port:           port,
		PSK:            psk,
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := miuProxy.DialContext(ctx, &C.Metadata{Host: "203.0.113.10", DstPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = conn.Close()
		_ = miuProxy.Close()
	}()

	if got, want := conn.RemoteDestination(), "127.0.0.1"; got != want {
		t.Fatalf("RemoteDestination() = %q, want the node address %q", got, want)
	}
}
