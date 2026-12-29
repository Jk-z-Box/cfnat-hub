package server

import (
	"testing"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

func iPtr(v int) *int          { return &v }
func fPtr(v float64) *float64  { return &v }
func bPtr(v bool) *bool        { return &v }
func sPtr(v string) *string    { return &v }
func ssPtr(v ...string) *[]string { s := append([]string(nil), v...); return &s }

func TestValidateRegionNodePolicyFullFields(t *testing.T) {
	p := &hubproto.RegionNodePolicy{
		Enabled:                    true,
		Colos:                      ssPtr("nrt", "kix"),
		ExcludeColos:               ssPtr("bjs", "pek"),
		ScanProbeMode:              sPtr("http"),
		HealthProbeMode:            sPtr("tcp"),
		RecoveryProbeMode:          sPtr("icmp"),
		AvailabilityCheckEnabled:   bPtr(true),
		ExpectedStatus:             iPtr(200),
		PoolSize:                   iPtr(20),
		ValidIPCount:               iPtr(30),
		MinHealthyCount:            iPtr(5),
		DialTimeoutMS:              iPtr(3000),
		MaxCandidates:              iPtr(4000),
		LatencyMonitorIntervalSec:  iPtr(2),
		ScanIntervalEnabled:        bPtr(true),
		ScanInterval:               sPtr("6h"),
		HealthInterval:             sPtr("45s"),
		HealthFailures:             iPtr(4),
		RecoveryCooldown:           sPtr("3m"),
		RecoverySuccesses:          iPtr(2),
		Concurrency:                iPtr(200),
		ScanProbeConcurrency:       iPtr(30),
		HealthConcurrencyEnabled:   bPtr(true),
		HealthConcurrency:          iPtr(20),
		RecoveryConcurrencyEnabled: bPtr(true),
		RecoveryConcurrency:        iPtr(10),
		SpeedTestConcurrency:       iPtr(2),
		ExemptLatencyConcurrency:   iPtr(20),
		BlacklistRetestConcurrency: iPtr(2),
		SpeedTestTimeoutSec:        iPtr(8),
		SpeedTestMaxCandidates:     iPtr(30),
		PostPoolTimeoutSec:         iPtr(5),
		BlacklistRetestTimeoutSec:  iPtr(5),
		ExemptDirectPoolEnabled:    bPtr(true),
		ExemptLatencyFilterEnabled: bPtr(true),
		ExemptProbeMode:            sPtr("tcp"),
		ExemptRecoveryEvictEnabled: bPtr(true),
		ExemptRecoveryWindowHours:  iPtr(24),
		ExemptRecoveryMaxRatio:     fPtr(0.6),
		ExemptRecoveryMinSamples:   iPtr(20),
	}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudFront, p); err != nil {
		t.Fatalf("expected valid full policy, got %v", err)
	}
	if got := len(p.ManagedFieldNames()); got != 39 {
		t.Fatalf("expected 39 managed fields (38 new + exclude_colos), got %d: %v", got, p.ManagedFieldNames())
	}

	// Overlap between colos and exclude_colos must fail.
	badOverlap := &hubproto.RegionNodePolicy{Colos: ssPtr("NRT", "HKG"), ExcludeColos: ssPtr("HKG")}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudFront, badOverlap); err == nil {
		t.Fatalf("expected overlap conflict error")
	}

	// Gcore allows alphanumeric PoP codes like SG1/TY2.
	gcOK := &hubproto.RegionNodePolicy{Colos: ssPtr("SG1", "TY2")}
	if err := validateRegionNodePolicy(hubproto.ProviderGcore, gcOK); err != nil {
		t.Fatalf("expected Gcore PoP codes valid, got %v", err)
	}

	// min_healthy_count > pool_size must fail when both are managed.
	badPool := &hubproto.RegionNodePolicy{PoolSize: iPtr(5), MinHealthyCount: iPtr(8)}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudflare, badPool); err == nil {
		t.Fatalf("expected min_healthy > pool_size error")
	}

	// Fault-tolerance bounds.
	if err := validateRegionNodePolicy(hubproto.ProviderCloudflare, &hubproto.RegionNodePolicy{HealthInterval: sPtr("1s")}); err == nil {
		t.Fatalf("expected health_interval < 5s error")
	}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudflare, &hubproto.RegionNodePolicy{HealthFailures: iPtr(25)}); err == nil {
		t.Fatalf("expected health_failures > 20 error")
	}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudflare, &hubproto.RegionNodePolicy{RecoveryCooldown: sPtr("2s")}); err == nil {
		t.Fatalf("expected recovery_cooldown < 10s error")
	}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudflare, &hubproto.RegionNodePolicy{RecoverySuccesses: iPtr(11)}); err == nil {
		t.Fatalf("expected recovery_successes > 10 error")
	}

	// Concurrency bounds.
	if err := validateRegionNodePolicy(hubproto.ProviderCloudflare, &hubproto.RegionNodePolicy{Concurrency: iPtr(1500)}); err == nil {
		t.Fatalf("expected concurrency > 1000 error")
	}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudflare, &hubproto.RegionNodePolicy{SpeedTestConcurrency: iPtr(32)}); err == nil {
		t.Fatalf("expected speed_test_concurrency > 16 error")
	}
}
