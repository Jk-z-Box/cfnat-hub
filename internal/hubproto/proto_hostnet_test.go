package hubproto

import (
	"encoding/json"
	"testing"
)

func TestHostIPv6ReadyBackwardCompat(t *testing.T) {
	// Legacy node payload without host_ipv6_ready must unmarshal to nil.
	var oldAuth AuthPayload
	if err := json.Unmarshal([]byte(`{"node_id":"abc","version":"v1.13.4"}`), &oldAuth); err != nil {
		t.Fatal(err)
	}
	if oldAuth.HostIPv6Ready != nil {
		t.Fatalf("expected nil HostIPv6Ready for legacy payload, got %v", *oldAuth.HostIPv6Ready)
	}

	// New node payload preserves explicit false & true.
	f := false
	raw, err := json.Marshal(ProfileUpdatePayload{DeviceName: "n1", HostIPv6Ready: &f})
	if err != nil {
		t.Fatal(err)
	}
	var got ProfileUpdatePayload
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.HostIPv6Ready == nil || *got.HostIPv6Ready != false {
		t.Fatalf("expected explicit false round-trip, got %v", got.HostIPv6Ready)
	}
}
