package xhttp

import (
	"io"
	"strings"
	"testing"

	"github.com/metacubex/http"
)

func TestEfanDialStreamRequestShape(t *testing.T) {
	cfg := &Config{
		Host:     "updates.cdn-apple.com",
		Path:     "/x365",
		EfanDial: true,
		Headers: map[string]string{
			"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		},
	}
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	req, err := http.NewRequest(http.MethodPost, "https://updates.cdn-apple.com/x365", pr)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.FillStreamRequest(req, ""); err != nil {
		t.Fatal(err)
	}
	if len(req.Header) != 3 {
		t.Fatalf("headers=%v", req.Header)
	}
	referer := req.Header.Get("Referer")
	const prefix = "https://updates.cdn-apple.com/x365/?x_padding="
	if !strings.HasPrefix(referer, prefix) {
		t.Fatalf("referer=%q", referer)
	}
	padding := strings.TrimPrefix(referer, prefix)
	if len(padding) < 10 || len(padding) > 1000 || strings.Trim(padding, "X") != "" {
		t.Fatalf("padding length=%d value=%q", len(padding), padding)
	}
	if req.URL.RequestURI() != "/x365" {
		t.Fatalf("request path changed to %q", req.URL.RequestURI())
	}
}
