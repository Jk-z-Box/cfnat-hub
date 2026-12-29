package netutil

import (
	"context"
	"net"
	"net/http"
	"time"
)

const preferIPv4AttemptTimeout = 6 * time.Second

var defaultBaseDialer = &net.Dialer{
	Timeout:   15 * time.Second,
	KeepAlive: 30 * time.Second,
}

type contextDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// DialPreferIPv4 dials TCP targets preferring IPv4 and automatically falling back to IPv6
// when tcp4 fails (e.g. IPv6-only host or AAAA-only domain). Literal IPv6 addresses dial tcp6 directly.
func DialPreferIPv4(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialWithDialer(ctx, network, addr, defaultBaseDialer.DialContext)
}

func dialWithDialer(ctx context.Context, network, addr string, dialFn contextDialFunc) (net.Conn, error) {
	if network != "tcp" {
		return dialFn(ctx, network, addr)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return dialFn(ctx, network, addr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return dialFn(ctx, "tcp6", addr)
		}
		return dialFn(ctx, "tcp4", addr)
	}

	v4Ctx := ctx
	var cancel context.CancelFunc
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > preferIPv4AttemptTimeout {
		v4Ctx, cancel = context.WithTimeout(ctx, preferIPv4AttemptTimeout)
		defer cancel()
	}

	conn, err := dialFn(v4Ctx, "tcp4", addr)
	if err == nil {
		return conn, nil
	}
	if ctx.Err() != nil {
		return nil, err
	}
	return dialFn(ctx, "tcp6", addr)
}

// NewPreferIPv4Transport clones http.DefaultTransport (preserving ProxyFromEnvironment and
// standard timeouts) and configures DialContext to use DialPreferIPv4.
func NewPreferIPv4Transport() *http.Transport {
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr := base.Clone()
		tr.DialContext = DialPreferIPv4
		return tr
	}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           DialPreferIPv4,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}
