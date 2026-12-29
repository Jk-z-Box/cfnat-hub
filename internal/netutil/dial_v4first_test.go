package netutil

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

type fakeConn struct {
	net.Conn
	label string
}

func TestDialWithDialer(t *testing.T) {
	t.Run("literal IPv4 dials tcp4 only", func(t *testing.T) {
		var calls []string
		_, err := dialWithDialer(context.Background(), "tcp", "192.3.93.237:8787", func(_ context.Context, network, _ string) (net.Conn, error) {
			calls = append(calls, network)
			return &fakeConn{label: network}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(calls, []string{"tcp4"}) {
			t.Fatalf("expected [tcp4], got %v", calls)
		}
	})

	t.Run("literal IPv6 dials tcp6 only", func(t *testing.T) {
		var calls []string
		_, err := dialWithDialer(context.Background(), "tcp", "[2600:9000:2000::1]:443", func(_ context.Context, network, _ string) (net.Conn, error) {
			calls = append(calls, network)
			return &fakeConn{label: network}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(calls, []string{"tcp6"}) {
			t.Fatalf("expected [tcp6], got %v", calls)
		}
	})

	t.Run("hostname prefers tcp4 when available", func(t *testing.T) {
		var calls []string
		_, err := dialWithDialer(context.Background(), "tcp", "iptxt.jasonhub.uk:443", func(_ context.Context, network, _ string) (net.Conn, error) {
			calls = append(calls, network)
			return &fakeConn{label: network}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(calls, []string{"tcp4"}) {
			t.Fatalf("expected [tcp4], got %v", calls)
		}
	})

	t.Run("hostname falls back to tcp6 when tcp4 fails", func(t *testing.T) {
		var calls []string
		c, err := dialWithDialer(context.Background(), "tcp", "v6only.example:443", func(_ context.Context, network, _ string) (net.Conn, error) {
			calls = append(calls, network)
			if network == "tcp4" {
				return nil, errors.New("no ipv4 route")
			}
			return &fakeConn{label: network}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if c.(*fakeConn).label != "tcp6" {
			t.Fatalf("expected tcp6 conn, got %+v", c)
		}
		if !reflect.DeepEqual(calls, []string{"tcp4", "tcp6"}) {
			t.Fatalf("expected [tcp4 tcp6], got %v", calls)
		}
	})

	t.Run("explicit tcp6 bypasses fallback logic", func(t *testing.T) {
		var calls []string
		_, err := dialWithDialer(context.Background(), "tcp6", "example.com:443", func(_ context.Context, network, _ string) (net.Conn, error) {
			calls = append(calls, network)
			return &fakeConn{label: network}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(calls, []string{"tcp6"}) {
			t.Fatalf("expected [tcp6], got %v", calls)
		}
	})
}

func TestNewPreferIPv4TransportLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	client := &http.Client{Transport: NewPreferIPv4Transport()}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Fatalf("unexpected body: %q", string(body))
	}
}
