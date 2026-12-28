package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

func TestAdminWSPushRoutingByChannel(t *testing.T) {
	hub := &adminWSHub{clients: make(map[*adminWSClient]struct{})}
	cfClient := &adminWSClient{
		hub:          hub,
		send:         make(chan []byte, 8),
		done:         make(chan struct{}),
		watchNodeID:  "n1",
		watchChannel: hubproto.ProviderCloudflare,
		watchRuntime: true,
		watchLogs:    true,
	}
	awsClient := &adminWSClient{
		hub:          hub,
		send:         make(chan []byte, 8),
		done:         make(chan struct{}),
		watchNodeID:  "n1",
		watchChannel: hubproto.ProviderCloudFront,
		watchRuntime: true,
		watchLogs:    true,
	}
	sysLogClient := &adminWSClient{
		hub:          hub,
		send:         make(chan []byte, 8),
		done:         make(chan struct{}),
		watchNodeID:  "n1",
		watchChannel: hubproto.ChannelSystem,
		watchLogs:    true,
	}
	hub.clients[cfClient] = struct{}{}
	hub.clients[awsClient] = struct{}{}
	hub.clients[sysLogClient] = struct{}{}

	hub.PushNodeRuntime("n1", hubproto.ProviderCloudFront, json.RawMessage(`{"channel":"cloudfront","listen":"0.0.0.0:1235"}`), map[string]json.RawMessage{
		"cloudfront": json.RawMessage(`{"channel":"cloudfront"}`),
	})

	// AWS client receives node_runtime for cloudfront.
	select {
	case raw := <-awsClient.send:
		if !strings.Contains(string(raw), `"type":"node_runtime"`) || !strings.Contains(string(raw), `"channel":"cloudfront"`) {
			t.Fatalf("unexpected awsClient message: %s", string(raw))
		}
	default:
		t.Fatal("expected awsClient to receive cloudfront node_runtime")
	}

	// CF client must NOT receive cloudfront node_runtime (only lightweight node_channels summary).
	select {
	case raw := <-cfClient.send:
		if strings.Contains(string(raw), `"type":"node_runtime"`) {
			t.Fatalf("cfClient leaked cloudfront node_runtime: %s", string(raw))
		}
	default:
		t.Fatal("expected cfClient to receive node_channels summary")
	}

	// Log routing: cloudfront log goes ONLY to awsClient.
	hub.PushNodeLogs("n1", hubproto.NodeLogPushPayload{
		Channel: hubproto.ProviderCloudFront,
		Lines:   []string{"aws log line"},
		Reset:   true,
	})
	select {
	case raw := <-awsClient.send:
		if !strings.Contains(string(raw), "aws log line") {
			t.Fatalf("unexpected aws log msg: %s", string(raw))
		}
	default:
		t.Fatal("expected awsClient to receive cloudfront log")
	}
	select {
	case raw := <-cfClient.send:
		t.Fatalf("cfClient leaked cloudfront log: %s", string(raw))
	default:
	}
	select {
	case raw := <-sysLogClient.send:
		t.Fatalf("sysLogClient leaked cloudfront log: %s", string(raw))
	default:
	}
}
