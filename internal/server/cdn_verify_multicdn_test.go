package server

import (
	"testing"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
)

func TestRegionProviderKeyIsolation(t *testing.T) {
	store := newHubStore(t.TempDir())
	reg := region.Region{Province: "广东省", City: "深圳市", ISP: "电信"}

	// Report cloudflare blacklist.
	kCF, changed, _, err := store.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		Channel:      hubproto.ProviderCloudflare,
		AddBlacklist: []string{"1.1.1.1"},
	})
	if err != nil || !changed || kCF != reg.Key() {
		t.Fatalf("unexpected CF report result: key=%q changed=%v err=%v", kCF, changed, err)
	}

	// Report cloudfront blacklist to the SAME region.
	kAWS, changed, _, err := store.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		Channel:      hubproto.ProviderCloudFront,
		AddBlacklist: []string{"3.173.209.181"},
	})
	if err != nil || !changed || kAWS != reg.Key()+"::cloudfront" {
		t.Fatalf("unexpected CloudFront report result: key=%q changed=%v err=%v", kAWS, changed, err)
	}

	// Verify strict isolation between CF and CloudFront lists.
	cfLists := store.exportRegionLists(kCF)
	awsLists := store.exportRegionLists(kAWS)
	if len(cfLists.Blacklist) != 1 || cfLists.Blacklist[0] != "1.1.1.1" {
		t.Fatalf("CF list polluted: %+v", cfLists.Blacklist)
	}
	if len(awsLists.Blacklist) != 1 || awsLists.Blacklist[0] != "3.173.209.181" || awsLists.Channel != hubproto.ProviderCloudFront {
		t.Fatalf("AWS list mismatch: %+v", awsLists)
	}

	// Verify region policy isolation.
	latCF, latAWS := 400, 200
	if _, err := store.setRegionPolicy(kCF, hubproto.RegionNodePolicy{Enabled: true, MaxLatencyMS: &latCF}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := store.setRegionPolicy(kAWS, hubproto.RegionNodePolicy{Enabled: true, MaxLatencyMS: &latAWS}, false); err != nil {
		t.Fatal(err)
	}
	if p := store.exportRegionConfig(kCF); p == nil || *p.Policy.MaxLatencyMS != 400 || p.Channel != "" {
		t.Fatalf("unexpected CF policy: %+v", p)
	}
	if p := store.exportRegionConfig(kAWS); p == nil || *p.Policy.MaxLatencyMS != 200 || p.Channel != hubproto.ProviderCloudFront {
		t.Fatalf("unexpected AWS policy: %+v", p)
	}
}

func TestColoValidationForGcoreAndCloudFront(t *testing.T) {
	if !isValidColoForProvider(hubproto.ProviderGcore, "HK2") || !isValidColoForProvider(hubproto.ProviderGcore, "SG1") || !isValidColoForProvider(hubproto.ProviderGcore, "DMK") {
		t.Fatal("expected Gcore alphanumeric PoPs to be valid")
	}
	if isValidColoForProvider(hubproto.ProviderCloudFront, "HK2") {
		t.Fatal("expected HK2 to be invalid for 3-letter CloudFront PoP")
	}
	if got := normalizeColoListForProvider(hubproto.ProviderGcore, "hk2, sg1, dmk, bad!"); got != "HK2,SG1,DMK" {
		t.Fatalf("unexpected normalized Gcore colos: %q", got)
	}
}
