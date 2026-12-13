package adapter

import "github.com/metacubex/mihomo/adapter/outbound"

// fastupMaxStreams caps how many streams share one h2mux session with the
// node. sing-mux only reuses a session while it carries no stream unless this
// is set, so on a busy node every new connection paid its own dial to the
// node, one after another under the client lock. 8 is the sing-box / Xray
// multiplex default.
const fastupMaxStreams = 8

// fastupMuxOption is the h2mux session every Fastup node rides on. The two
// call sites live in private_parsers.go; keep this helper in its own file so
// syncing the upstream parser stays a two-line merge.
func fastupMuxOption() outbound.SingMuxOption {
	return outbound.SingMuxOption{
		Enabled:    true,
		Protocol:   "h2mux",
		MaxStreams: fastupMaxStreams,
	}
}
