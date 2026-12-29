package server

import (
	"fmt"
	"strings"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

func writeRegionPolicyPanel(b *strings.Builder, regionKey string, p *hubproto.RegionNodePolicy) {
	en := p != nil && p.Enabled
	ver := int64(0)
	managedCount := 0
	if p != nil {
		ver = p.Version
		managedCount = len(p.ManagedFieldNames())
	}
	badge := `<span class="badge">未启用</span>`
	if en {
		badge = `<span class="badge on">已启用 · v` + esc(ver) + ` · 托管 ` + esc(managedCount) + ` 项</span>`
	}

	intVal := func(ptr *int, def int) string {
		if ptr != nil {
			return fmt.Sprintf("%d", *ptr)
		}
		return fmt.Sprintf("%d", def)
	}
	floatVal := func(ptr *float64, def float64) string {
		if ptr != nil {
			return fmt.Sprintf("%g", *ptr)
		}
		return fmt.Sprintf("%g", def)
	}
	strVal := func(ptr *string, def string) string {
		if ptr != nil {
			return *ptr
		}
		return def
	}
	boolVal := func(ptr *bool, def bool) bool {
		if ptr != nil {
			return *ptr
		}
		return def
	}
	chk := func(on bool) string { return checked(on) }

	mMaxLat := p != nil && p.MaxLatencyMS != nil
	mHealthMult := p != nil && p.HealthLatencyMultiplier != nil
	mCheckURL := p != nil && p.CheckURL != nil
	mProbe := p != nil && p.ProbeMode != nil
	mSpEn := p != nil && p.SpeedTestEnabled != nil
	mSpMode := p != nil && p.SpeedMode != nil
	mSpURL := p != nil && p.SpeedURL != nil
	mSpTok := p != nil && (p.SpeedToken != nil || p.SpeedTokenSet)
	mSpStr := p != nil && p.SpeedStreams != nil
	mSpWarm := p != nil && p.SpeedWarmupMS != nil
	mSpEarly := p != nil && p.SpeedEarlyStop != nil
	mSpMin := p != nil && p.SpeedMinMBps != nil
	mPPEn := p != nil && p.PostPoolEnabled != nil
	mPPMin := p != nil && p.PostPoolMinMBps != nil
	mAutoBL := p != nil && p.AutoBlacklist != nil
	mFailThr := p != nil && p.BlacklistFailThreshold != nil
	mFailWin := p != nil && p.BlacklistFailWindowHours != nil
	mExEn := p != nil && p.ExemptEnabled != nil
	mExLat := p != nil && p.ExemptMaxLatencyMS != nil
	mBLRetEn := p != nil && p.BlacklistRetestEnabled != nil
	mBLRetH := p != nil && p.BlacklistRetestIntervalHours != nil
	mPxHedgeEn := p != nil && p.ProxyHedgeEnabled != nil
	mPxHedgeDelay := p != nil && p.ProxyHedgeDelayMS != nil
	mPxHedgeWidth := p != nil && p.ProxyHedgeWidth != nil
	mPxJitterW := p != nil && p.ProxyJitterPenaltyWeight != nil
	mSampleMode := p != nil && p.IPSampleMode != nil
	mSubnetBits := p != nil && p.SampleSubnetBits != nil
	mSubnetCnt := p != nil && p.SubnetSampleCount != nil
	mUnlimCand := p != nil && p.ScanUnlimitedCandidates != nil
	mTCPTimeout := p != nil && p.ScanTCPTimeoutMS != nil
	mFullProbe := p != nil && p.ScanFullProbe != nil
	mMaxPerSub := p != nil && p.MaxIPsPerSubnet != nil
	mExMaxPool := p != nil && p.ExemptMaxPoolSize != nil
	mExStandbyIv := p != nil && p.ExemptStandbyRefreshInterval != nil

	mColos := p != nil && p.Colos != nil
	colosVal := ""
	if p != nil && p.Colos != nil {
		colosVal = strings.Join(*p.Colos, ",")
	}
	mAvailEn := p != nil && p.AvailabilityCheckEnabled != nil
	mExpectedStatus := p != nil && p.ExpectedStatus != nil
	legacyProbe := strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.ProbeMode }), "http")
	mScanProbe := p != nil && (p.ScanProbeMode != nil || p.ProbeMode != nil)
	mHealthProbe := p != nil && (p.HealthProbeMode != nil || p.ProbeMode != nil)
	mRecProbe := p != nil && (p.RecoveryProbeMode != nil || p.ProbeMode != nil)
	scanProbeVal := strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.ScanProbeMode }), legacyProbe)
	healthProbeVal := strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.HealthProbeMode }), legacyProbe)
	recProbeVal := strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.RecoveryProbeMode }), legacyProbe)

	mPoolSize := p != nil && p.PoolSize != nil
	mValidCnt := p != nil && p.ValidIPCount != nil
	mMinHealthy := p != nil && p.MinHealthyCount != nil
	mDialTimeout := p != nil && p.DialTimeoutMS != nil
	mMaxCand := p != nil && p.MaxCandidates != nil
	mLatIv := p != nil && p.LatencyMonitorIntervalSec != nil
	mScanEn := p != nil && p.ScanIntervalEnabled != nil
	mScanIv := p != nil && p.ScanInterval != nil
	mHealthIv := p != nil && p.HealthInterval != nil
	mHealthFails := p != nil && p.HealthFailures != nil
	mRecCool := p != nil && p.RecoveryCooldown != nil
	mRecOK := p != nil && p.RecoverySuccesses != nil

	mConc := p != nil && p.Concurrency != nil
	mScanConc := p != nil && p.ScanProbeConcurrency != nil
	mHealthConcEn := p != nil && p.HealthConcurrencyEnabled != nil
	mHealthConc := p != nil && p.HealthConcurrency != nil
	mRecConcEn := p != nil && p.RecoveryConcurrencyEnabled != nil
	mRecConc := p != nil && p.RecoveryConcurrency != nil
	mSpConc := p != nil && p.SpeedTestConcurrency != nil
	mExConc := p != nil && p.ExemptLatencyConcurrency != nil
	mBLRetConc := p != nil && p.BlacklistRetestConcurrency != nil

	mSpTimeout := p != nil && p.SpeedTestTimeoutSec != nil
	mSpMaxCand := p != nil && p.SpeedTestMaxCandidates != nil
	mPPTimeout := p != nil && p.PostPoolTimeoutSec != nil
	mBLRetTimeout := p != nil && p.BlacklistRetestTimeoutSec != nil

	mExDirect := p != nil && p.ExemptDirectPoolEnabled != nil
	mExLatEn := p != nil && p.ExemptLatencyFilterEnabled != nil
	mExProbe := p != nil && p.ExemptProbeMode != nil
	mExEvict := p != nil && p.ExemptRecoveryEvictEnabled != nil
	mExWin := p != nil && p.ExemptRecoveryWindowHours != nil
	mExRatio := p != nil && p.ExemptRecoveryMaxRatio != nil
	mExSamples := p != nil && p.ExemptRecoveryMinSamples != nil

	countBool := func(flags ...bool) int {
		n := 0
		for _, f := range flags {
			if f {
				n++
			}
		}
		return n
	}
	grpBadge := func(n int) string {
		if n > 0 {
			return `<span class="badge on">托管 ` + esc(n) + ` 项</span>`
		}
		return `<span class="badge">未托管</span>`
	}
	_ = mProbe

	_, rpCh := hubproto.SplitRegionProviderKey(regionKey)
	isCFV6 := hubproto.IsIPv6Provider(rpCh)
	defSampleMode := "prefix_balanced"
	if hubproto.IsCloudFrontProvider(rpCh) {
		defSampleMode = "per_subnet"
	}
	defSubnetBits, minSubnetBits, maxSubnetBits, subnetBitsLabel, maxPerSubLabel := 24, 16, 32, "子网拆分粒度 (/16–/32)", "单 /24 最多入池数"
	if isCFV6 {
		defSubnetBits, minSubnetBits, maxSubnetBits, subnetBitsLabel, maxPerSubLabel = 48, 32, 64, "子网拆分粒度 (/32–/64)", "单 /48 最多入池数"
	}
	defCheckURL := "https://cloudflare.com/cdn-cgi/trace"
	defSpeedURL := "https://speed.cloudflare.com/__down?bytes=50000000"
	switch rpCh {
	case hubproto.ProviderCloudFront, hubproto.ProviderCloudFrontV6:
		defCheckURL = "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip"
		defSpeedURL = "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip"
	case hubproto.ProviderGcore:
		defCheckURL = "https://assets.gcore.pro/assets/icons/shield-lock.svg"
		defSpeedURL = "https://assets.gcore.pro/assets/icons/shield-lock.svg"
	}
	mSpMaxBytes := p != nil && p.SpeedMaxBytes != nil
	mExclColos := p != nil && p.ExcludeColos != nil
	exclColosVal := ""
	if p != nil && p.ExcludeColos != nil {
		exclColosVal = strings.Join(*p.ExcludeColos, ",")
	}
	maxBytesVal := int64(0)
	if p != nil && p.SpeedMaxBytes != nil {
		maxBytesVal = *p.SpeedMaxBytes
	}
	nGrp1 := countBool(mMaxLat, mHealthMult, mColos, mExclColos, mScanProbe, mHealthProbe, mRecProbe, mAvailEn, mCheckURL, mExpectedStatus)
	nGrp2 := countBool(mPoolSize, mValidCnt, mMinHealthy, mDialTimeout, mMaxCand, mLatIv, mScanEn, mScanIv, mHealthIv, mHealthFails, mRecCool, mRecOK)
	nGrp3 := countBool(mSampleMode, mSubnetBits, mSubnetCnt, mUnlimCand, mTCPTimeout, mFullProbe, mMaxPerSub)
	nGrp4 := countBool(mConc, mScanConc, mHealthConcEn, mHealthConc, mRecConcEn, mRecConc, mSpConc, mExConc, mBLRetConc)
	nGrp5 := countBool(mSpEn, mSpMode, mSpMin, mSpStr, mSpWarm, mSpEarly, mSpTimeout, mSpMaxCand, mSpURL, mSpMaxBytes, mSpTok,
		mPPEn, mPPMin, mPPTimeout, mAutoBL, mFailThr, mFailWin,
		mExEn, mExDirect, mExLatEn, mExLat, mExProbe, mExEvict, mExWin, mExRatio, mExSamples, mExMaxPool, mExStandbyIv,
		mBLRetEn, mBLRetH, mBLRetTimeout)
	nGrp6 := countBool(mPxHedgeEn, mPxHedgeDelay, mPxHedgeWidth, mPxJitterW)

	var tokPh string
	if p != nil && p.SpeedTokenSet {
		tokPh = "已设置（留空保留原值）"
	} else {
		tokPh = "可选，匹配 Worker Secret"
	}

	b.WriteString(`<details class="sub-group" style="margin-top:12px;">
  <summary><span><span class="group-caret"></span>统一节点配置（按项勾选托管 · 防止同地区多节点打乒乓）</span>` + badge + `</summary>
  <form method="post" action="/hub/lists/region_config" class="rp-form" style="margin-top:10px;">
    <input type="hidden" name="region_key" value="` + esc(regionKey) + `">
    <div class="switch-card">
      <label class="checkline" style="margin:0;"><input type="checkbox" name="policy_enabled" value="1"` + chk(en) + `> 启用本地区统一节点配置（仅对勾选「托管」的字段下发覆盖；未托管字段保留节点本地值）</label>
      <div class="field-hint">不托管通道开关/端口、IP 源和独立 Cloudflare DNS，避免每台设备个性化配置冲突。节点可在「节点管理」中单独切换是否接受地区策略。</div>
    </div>

    <details class="sub-group" style="margin-top:10px;"` + condStr(nGrp1 > 0, " open", "") + `>
      <summary><span><span class="group-caret"></span>1. 延迟、PoP 与可用性探测</span>` + grpBadge(nGrp1) + `</summary>
      <div class="grid-3" style="margin-top:10px;">
        <div class="field">
          <div class="field-top"><label>最大延迟 (ms)</label><label class="mini-check"><input type="checkbox" name="m_max_latency_ms" value="1"` + chk(mMaxLat) + `>托管</label></div>
          <input name="max_latency_ms" type="number" min="20" max="10000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.MaxLatencyMS }), 300)) + `">
          <div class="field-hint">范围 20–10000 ms</div>
        </div>
        <div class="field">
          <div class="field-top"><label>健康延迟宽出倍率</label><label class="mini-check"><input type="checkbox" name="m_health_latency_multiplier" value="1"` + chk(mHealthMult) + `>托管</label></div>
          <input name="health_latency_multiplier" type="number" step="0.1" min="1" max="3" value="` + esc(floatVal(optFloatPtr(p, func(x *hubproto.RegionNodePolicy) *float64 { return x.HealthLatencyMultiplier }), 1.5)) + `">
          <div class="field-hint">范围 1.0–3.0（默认 1.5×）</div>
        </div>
        <div class="field">
          <div class="field-top"><label>允许 PoP / 机房码</label><label class="mini-check"><input type="checkbox" name="m_colos" value="1"` + chk(mColos) + `>托管</label></div>
          <input name="colos" value="` + esc(colosVal) + `" placeholder="留空不限，如 NRT,KIX,SIN">
          <div class="field-hint">逗号分隔，不能与排除 PoP 重叠</div>
        </div>
        <div class="field">
          <div class="field-top"><label>排除 PoP / 机房码</label><label class="mini-check"><input type="checkbox" name="m_exclude_colos" value="1"` + chk(mExclColos) + `>托管</label></div>
          <input name="exclude_colos" value="` + esc(exclColosVal) + `" placeholder="如 BJS,PEK,SHA,PVG,SZX,CAN,ZHY">
          <div class="field-hint">逗号分隔，CloudFront 建议排除中国区</div>
        </div>
        <div class="field">
          <div class="field-top"><label>扫描复筛检测方式</label><label class="mini-check"><input type="checkbox" name="m_scan_probe_mode" value="1"` + chk(mScanProbe) + `>托管</label></div>
          <select name="scan_probe_mode">` + opt("http", "HTTP/TLS", scanProbeVal) + opt("tcp", "TCPing", scanProbeVal) + opt("icmp", "ICMP", scanProbeVal) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>健康/延迟监控方式</label><label class="mini-check"><input type="checkbox" name="m_health_probe_mode" value="1"` + chk(mHealthProbe) + `>托管</label></div>
          <select name="health_probe_mode">` + opt("http", "HTTP/TLS", healthProbeVal) + opt("tcp", "TCPing", healthProbeVal) + opt("icmp", "ICMP", healthProbeVal) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>冷却恢复检测方式</label><label class="mini-check"><input type="checkbox" name="m_recovery_probe_mode" value="1"` + chk(mRecProbe) + `>托管</label></div>
          <select name="recovery_probe_mode">` + opt("http", "HTTP/TLS", recProbeVal) + opt("tcp", "TCPing", recProbeVal) + opt("icmp", "ICMP", recProbeVal) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>启用可用性检测</label><label class="mini-check"><input type="checkbox" name="m_availability_check_enabled" value="1"` + chk(mAvailEn) + `>托管</label></div>
          <select name="availability_check_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.AvailabilityCheckEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.AvailabilityCheckEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>可用性检测 URL</label><label class="mini-check"><input type="checkbox" name="m_check_url" value="1"` + chk(mCheckURL) + `>托管</label></div>
          <input name="check_url" value="` + esc(strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.CheckURL }), defCheckURL)) + `" placeholder="` + esc(defCheckURL) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>预期 HTTP 状态码</label><label class="mini-check"><input type="checkbox" name="m_expected_status" value="1"` + chk(mExpectedStatus) + `>托管</label></div>
          <input name="expected_status" type="number" min="100" max="599" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ExpectedStatus }), 200)) + `">
        </div>
      </div>
    </details>

    <details class="sub-group" style="margin-top:8px;"` + condStr(nGrp2 > 0, " open", "") + `>
      <summary><span><span class="group-caret"></span>2. 池规模、健康容错与扫描调度</span>` + grpBadge(nGrp2) + `</summary>
      <div class="grid-3" style="margin-top:10px;">
        <div class="field">
          <div class="field-top"><label>池目标数量 (pool_size)</label><label class="mini-check"><input type="checkbox" name="m_pool_size" value="1"` + chk(mPoolSize) + `>托管</label></div>
          <input name="pool_size" type="number" min="1" max="1000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.PoolSize }), 15)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>有效 IP 目标数</label><label class="mini-check"><input type="checkbox" name="m_valid_ip_count" value="1"` + chk(mValidCnt) + `>托管</label></div>
          <input name="valid_ip_count" type="number" min="1" max="1000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ValidIPCount }), 25)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>最小健康 IP 数</label><label class="mini-check"><input type="checkbox" name="m_min_healthy_count" value="1"` + chk(mMinHealthy) + `>托管</label></div>
          <input name="min_healthy_count" type="number" min="1" max="1000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.MinHealthyCount }), 5)) + `">
          <div class="field-hint">不得大于池目标数量</div>
        </div>
        <div class="field">
          <div class="field-top"><label>拨号超时 (ms)</label><label class="mini-check"><input type="checkbox" name="m_dial_timeout_ms" value="1"` + chk(mDialTimeout) + `>托管</label></div>
          <input name="dial_timeout_ms" type="number" min="200" max="30000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.DialTimeoutMS }), 3000)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>TCP 初筛最大值</label><label class="mini-check"><input type="checkbox" name="m_max_candidates" value="1"` + chk(mMaxCand) + `>托管</label></div>
          <input name="max_candidates" type="number" min="1" max="200000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.MaxCandidates }), 2000)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>延迟监控间隔 (秒)</label><label class="mini-check"><input type="checkbox" name="m_latency_monitor_interval_sec" value="1"` + chk(mLatIv) + `>托管</label></div>
          <input name="latency_monitor_interval_sec" type="number" min="1" max="300" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.LatencyMonitorIntervalSec }), 2)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>启用定期扫描</label><label class="mini-check"><input type="checkbox" name="m_scan_interval_enabled" value="1"` + chk(mScanEn) + `>托管</label></div>
          <select name="scan_interval_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ScanIntervalEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ScanIntervalEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>定期扫描间隔</label><label class="mini-check"><input type="checkbox" name="m_scan_interval" value="1"` + chk(mScanIv) + `>托管</label></div>
          <input name="scan_interval" value="` + esc(strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.ScanInterval }), "6h")) + `" placeholder="6h">
          <div class="field-hint">范围 1m–168h（即时热生效）</div>
        </div>
        <div class="field">
          <div class="field-top"><label>健康检查间隔</label><label class="mini-check"><input type="checkbox" name="m_health_interval" value="1"` + chk(mHealthIv) + `>托管</label></div>
          <input name="health_interval" value="` + esc(strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.HealthInterval }), "60s")) + `" placeholder="60s">
          <div class="field-hint">空池重试周期，范围 5s–1h</div>
        </div>
        <div class="field">
          <div class="field-top"><label>连续失败进冷却次数</label><label class="mini-check"><input type="checkbox" name="m_health_failures" value="1"` + chk(mHealthFails) + `>托管</label></div>
          <input name="health_failures" type="number" min="1" max="20" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.HealthFailures }), 3)) + `">
          <div class="field-hint">范围 1–20（默认 3）</div>
        </div>
        <div class="field">
          <div class="field-top"><label>冷却时长</label><label class="mini-check"><input type="checkbox" name="m_recovery_cooldown" value="1"` + chk(mRecCool) + `>托管</label></div>
          <input name="recovery_cooldown" value="` + esc(strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.RecoveryCooldown }), "5m")) + `" placeholder="5m">
          <div class="field-hint">范围 10s–24h（默认 5m）</div>
        </div>
        <div class="field">
          <div class="field-top"><label>恢复连续成功次数</label><label class="mini-check"><input type="checkbox" name="m_recovery_successes" value="1"` + chk(mRecOK) + `>托管</label></div>
          <input name="recovery_successes" type="number" min="1" max="10" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.RecoverySuccesses }), 2)) + `">
          <div class="field-hint">范围 1–10（默认 2）</div>
        </div>
      </div>
    </details>

    <details class="sub-group" style="margin-top:8px;"` + condStr(nGrp3 > 0, " open", "") + `>
      <summary><span><span class="group-caret"></span>3. 扫描采样与入池多样性</span>` + grpBadge(nGrp3) + `</summary>
      <div class="grid-3" style="margin-top:10px;">
        <div class="field">
          <div class="field-top"><label>网段采样模式</label><label class="mini-check"><input type="checkbox" name="m_ip_sample_mode" value="1"` + chk(mSampleMode) + `>托管</label></div>
          <select name="ip_sample_mode">` + opt("per_subnet", "按子网分层采样", strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.IPSampleMode }), defSampleMode)) + opt("all", "完整展开全部 IP", strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.IPSampleMode }), defSampleMode)) + opt("prefix_balanced", "按原 CIDR 均分", strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.IPSampleMode }), defSampleMode)) + `</select>
          <div class="field-hint">AWS 建议按子网分层采样</div>
        </div>
        <div class="field">
          <div class="field-top"><label>` + esc(subnetBitsLabel) + `</label><label class="mini-check"><input type="checkbox" name="m_sample_subnet_bits" value="1"` + chk(mSubnetBits) + `>托管</label></div>
          <input name="sample_subnet_bits" type="number" min="` + esc(minSubnetBits) + `" max="` + esc(maxSubnetBits) + `" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.SampleSubnetBits }), defSubnetBits)) + `">
          <div class="field-hint">仅分层采样模式生效（默认 ` + esc(defSubnetBits) + `）</div>
        </div>
        <div class="field">
          <div class="field-top"><label>每子网抽样 IP 数</label><label class="mini-check"><input type="checkbox" name="m_subnet_sample_count" value="1"` + chk(mSubnetCnt) + `>托管</label></div>
          <input name="subnet_sample_count" type="number" min="1" max="16" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.SubnetSampleCount }), 1)) + `">
          <div class="field-hint">范围 1–16（默认 1）</div>
        </div>
        <div class="field">
          <div class="field-top"><label>不限候选上限</label><label class="mini-check"><input type="checkbox" name="m_scan_unlimited_candidates" value="1"` + chk(mUnlimCand) + `>托管</label></div>
          <select name="scan_unlimited_candidates">` + opt("0", "关闭（按最大值截断）", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ScanUnlimitedCandidates }), false), "1", "0")) + opt("1", "开启（扫完整列表）", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ScanUnlimitedCandidates }), false), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>TCP 初筛超时 (ms)</label><label class="mini-check"><input type="checkbox" name="m_scan_tcp_timeout_ms" value="1"` + chk(mTCPTimeout) + `>托管</label></div>
          <input name="scan_tcp_timeout_ms" type="number" min="0" max="10000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ScanTCPTimeoutMS }), 0)) + `">
          <div class="field-hint">0=跟随拨号超时，或 200–10000 ms</div>
        </div>
        <div class="field">
          <div class="field-top"><label>完整复筛（关闭早停）</label><label class="mini-check"><input type="checkbox" name="m_scan_full_probe" value="1"` + chk(mFullProbe) + `>托管</label></div>
          <select name="scan_full_probe">` + opt("0", "关闭（凑够即停）", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ScanFullProbe }), false), "1", "0")) + opt("1", "开启（扫完低延迟段）", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ScanFullProbe }), false), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>` + esc(maxPerSubLabel) + `</label><label class="mini-check"><input type="checkbox" name="m_max_ips_per_subnet" value="1"` + chk(mMaxPerSub) + `>托管</label></div>
          <input name="max_ips_per_subnet" type="number" min="0" max="16" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.MaxIPsPerSubnet }), 0)) + `">
          <div class="field-hint">0=不限，范围 0–16</div>
        </div>
      </div>
    </details>

    <details class="sub-group" style="margin-top:8px;"` + condStr(nGrp4 > 0, " open", "") + `>
      <summary><span><span class="group-caret"></span>4. 各类并发数（设备性能相关）</span>` + grpBadge(nGrp4) + `</summary>
      <div class="field-hint" style="margin-top:8px;color:#b45309;">提示：并发数与设备 CPU / 路由器 conntrack 容量相关；若同地区存在低配旁路由，建议谨慎托管或对该节点关闭「地区策略」。</div>
      <div class="grid-3" style="margin-top:10px;">
        <div class="field">
          <div class="field-top"><label>TCP 总并发数</label><label class="mini-check"><input type="checkbox" name="m_concurrency" value="1"` + chk(mConc) + `>托管</label></div>
          <input name="concurrency" type="number" min="1" max="1000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.Concurrency }), 200)) + `">
          <div class="field-hint">范围 1–1000</div>
        </div>
        <div class="field">
          <div class="field-top"><label>扫描复筛并发</label><label class="mini-check"><input type="checkbox" name="m_scan_probe_concurrency" value="1"` + chk(mScanConc) + `>托管</label></div>
          <input name="scan_probe_concurrency" type="number" min="1" max="200" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ScanProbeConcurrency }), 25)) + `">
          <div class="field-hint">范围 1–200</div>
        </div>
        <div class="field">
          <div class="field-top"><label>初筛下载测速并发</label><label class="mini-check"><input type="checkbox" name="m_speed_test_concurrency" value="1"` + chk(mSpConc) + `>托管</label></div>
          <input name="speed_test_concurrency" type="number" min="1" max="16" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.SpeedTestConcurrency }), 2)) + `">
          <div class="field-hint">范围 1–16</div>
        </div>
        <div class="field">
          <div class="field-top"><label>启用健康检查并发</label><label class="mini-check"><input type="checkbox" name="m_health_concurrency_enabled" value="1"` + chk(mHealthConcEn) + `>托管</label></div>
          <select name="health_concurrency_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.HealthConcurrencyEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.HealthConcurrencyEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>健康检查并发</label><label class="mini-check"><input type="checkbox" name="m_health_concurrency" value="1"` + chk(mHealthConc) + `>托管</label></div>
          <input name="health_concurrency" type="number" min="1" max="200" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.HealthConcurrency }), 20)) + `">
          <div class="field-hint">需开启左侧并发开关</div>
        </div>
        <div class="field">
          <div class="field-top"><label>免测延迟筛选并发</label><label class="mini-check"><input type="checkbox" name="m_exempt_latency_concurrency" value="1"` + chk(mExConc) + `>托管</label></div>
          <input name="exempt_latency_concurrency" type="number" min="1" max="200" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ExemptLatencyConcurrency }), 20)) + `">
          <div class="field-hint">范围 1–200</div>
        </div>
        <div class="field">
          <div class="field-top"><label>启用冷却恢复并发</label><label class="mini-check"><input type="checkbox" name="m_recovery_concurrency_enabled" value="1"` + chk(mRecConcEn) + `>托管</label></div>
          <select name="recovery_concurrency_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.RecoveryConcurrencyEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.RecoveryConcurrencyEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>冷却恢复并发</label><label class="mini-check"><input type="checkbox" name="m_recovery_concurrency" value="1"` + chk(mRecConc) + `>托管</label></div>
          <input name="recovery_concurrency" type="number" min="1" max="200" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.RecoveryConcurrency }), 10)) + `">
          <div class="field-hint">需开启左侧并发开关</div>
        </div>
        <div class="field">
          <div class="field-top"><label>黑名单重测并发</label><label class="mini-check"><input type="checkbox" name="m_blacklist_retest_concurrency" value="1"` + chk(mBLRetConc) + `>托管</label></div>
          <input name="blacklist_retest_concurrency" type="number" min="1" max="16" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.BlacklistRetestConcurrency }), 2)) + `">
          <div class="field-hint">范围 1–16</div>
        </div>
      </div>
    </details>

    <details class="sub-group" style="margin-top:8px;"` + condStr(nGrp5 > 0, " open", "") + `>
      <summary><span><span class="group-caret"></span>5. 测速、免测与黑名单重测</span>` + grpBadge(nGrp5) + `</summary>
      <div class="form-block-title" style="margin-top:10px;">下载测速引擎</div>
      <div class="grid-3">
        <div class="field">
          <div class="field-top"><label>启用初筛下载测速</label><label class="mini-check"><input type="checkbox" name="m_speed_test_enabled" value="1"` + chk(mSpEn) + `>托管</label></div>
          <select name="speed_test_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.SpeedTestEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.SpeedTestEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>测速模式</label><label class="mini-check"><input type="checkbox" name="m_speed_mode" value="1"` + chk(mSpMode) + `>托管</label></div>
          <select name="speed_mode">` + opt("http", "HTTP", strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.SpeedMode }), "http")) + opt("ws", "WebSocket", strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.SpeedMode }), "http")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>初筛最低速度 (MB/s)</label><label class="mini-check"><input type="checkbox" name="m_speed_min_mbps" value="1"` + chk(mSpMin) + `>托管</label></div>
          <input name="speed_min_mbps" type="number" step="0.1" min="0" value="` + esc(floatVal(optFloatPtr(p, func(x *hubproto.RegionNodePolicy) *float64 { return x.SpeedMinMBps }), 0.1)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>并发流数 (1–4)</label><label class="mini-check"><input type="checkbox" name="m_speed_streams" value="1"` + chk(mSpStr) + `>托管</label></div>
          <input name="speed_streams" type="number" min="1" max="4" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.SpeedStreams }), 1)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>跳过预热 (ms)</label><label class="mini-check"><input type="checkbox" name="m_speed_warmup_ms" value="1"` + chk(mSpWarm) + `>托管</label></div>
          <input name="speed_warmup_ms" type="number" min="0" max="10000" step="100" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.SpeedWarmupMS }), 1500)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>双向早停省流</label><label class="mini-check"><input type="checkbox" name="m_speed_early_stop" value="1"` + chk(mSpEarly) + `>托管</label></div>
          <select name="speed_early_stop">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.SpeedEarlyStop }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.SpeedEarlyStop }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>初筛单 IP 测速时长 (秒)</label><label class="mini-check"><input type="checkbox" name="m_speed_test_timeout_sec" value="1"` + chk(mSpTimeout) + `>托管</label></div>
          <input name="speed_test_timeout_sec" type="number" min="1" max="60" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.SpeedTestTimeoutSec }), 8)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>初筛每批最大候选数</label><label class="mini-check"><input type="checkbox" name="m_speed_test_max_candidates" value="1"` + chk(mSpMaxCand) + `>托管</label></div>
          <input name="speed_test_max_candidates" type="number" min="1" max="1000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.SpeedTestMaxCandidates }), 30)) + `">
        </div>
      </div>
      <div class="grid-3" style="margin-top:10px;">
        <div class="field">
          <div class="field-top"><label>测速地址 URL</label><label class="mini-check"><input type="checkbox" name="m_speed_url" value="1"` + chk(mSpURL) + `>托管</label></div>
          <input name="speed_url" value="` + esc(strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.SpeedURL }), defSpeedURL)) + `">
          <div class="field-hint">切勿使用主代理域名做批量测速</div>
        </div>
        <div class="field">
          <div class="field-top"><label>单次测速流量上限 (字节)</label><label class="mini-check"><input type="checkbox" name="m_speed_max_bytes" value="1"` + chk(mSpMaxBytes) + `>托管</label></div>
          <input name="speed_max_bytes" type="number" min="0" value="` + esc(maxBytesVal) + `">
          <div class="field-hint">0 表示不限</div>
        </div>
        <div class="field">
          <div class="field-top"><label>SPEED_TOKEN（可选）</label><label class="mini-check"><input type="checkbox" name="m_speed_token" value="1"` + chk(mSpTok) + `>托管</label></div>
          <input name="speed_token" type="password" value="" placeholder="` + esc(tokPh) + `">
          <label class="mini-check" style="margin-top:4px;"><input type="checkbox" name="clear_speed_token" value="1"> 清空节点端 TOKEN</label>
        </div>
      </div>

      <div class="form-block-title" style="margin-top:14px;">入池后测速、防误杀与免测策略</div>
      <div class="grid-3">
        <div class="field">
          <div class="field-top"><label>入池后测速开关</label><label class="mini-check"><input type="checkbox" name="m_post_pool_enabled" value="1"` + chk(mPPEn) + `>托管</label></div>
          <select name="post_pool_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.PostPoolEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.PostPoolEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>入池最低速度 (MB/s)</label><label class="mini-check"><input type="checkbox" name="m_post_pool_min_mbps" value="1"` + chk(mPPMin) + `>托管</label></div>
          <input name="post_pool_min_mbps" type="number" step="0.1" min="0" value="` + esc(floatVal(optFloatPtr(p, func(x *hubproto.RegionNodePolicy) *float64 { return x.PostPoolMinMBps }), 5)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>入池后单 IP 测速时长 (秒)</label><label class="mini-check"><input type="checkbox" name="m_post_pool_timeout_sec" value="1"` + chk(mPPTimeout) + `>托管</label></div>
          <input name="post_pool_timeout_sec" type="number" min="1" max="60" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.PostPoolTimeoutSec }), 5)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>低速自动拉黑</label><label class="mini-check"><input type="checkbox" name="m_auto_blacklist" value="1"` + chk(mAutoBL) + `>托管</label></div>
          <select name="auto_blacklist">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.AutoBlacklist }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.AutoBlacklist }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>拉黑连续次数</label><label class="mini-check"><input type="checkbox" name="m_blacklist_fail_threshold" value="1"` + chk(mFailThr) + `>托管</label></div>
          <input name="blacklist_fail_threshold" type="number" min="1" max="5" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.BlacklistFailThreshold }), 2)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>防误杀窗口 (小时)</label><label class="mini-check"><input type="checkbox" name="m_blacklist_fail_window_hours" value="1"` + chk(mFailWin) + `>托管</label></div>
          <input name="blacklist_fail_window_hours" type="number" min="0" max="720" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.BlacklistFailWindowHours }), 24)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>免测机制开关</label><label class="mini-check"><input type="checkbox" name="m_exempt_enabled" value="1"` + chk(mExEn) + `>托管</label></div>
          <select name="exempt_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ExemptEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ExemptEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>精确 IP 直接入池</label><label class="mini-check"><input type="checkbox" name="m_exempt_direct_pool_enabled" value="1"` + chk(mExDirect) + `>托管</label></div>
          <select name="exempt_direct_pool_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ExemptDirectPoolEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ExemptDirectPoolEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>入池前先做延迟筛选</label><label class="mini-check"><input type="checkbox" name="m_exempt_latency_filter_enabled" value="1"` + chk(mExLatEn) + `>托管</label></div>
          <select name="exempt_latency_filter_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ExemptLatencyFilterEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ExemptLatencyFilterEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>免测延迟门槛 (ms)</label><label class="mini-check"><input type="checkbox" name="m_exempt_max_latency_ms" value="1"` + chk(mExLat) + `>托管</label></div>
          <input name="exempt_max_latency_ms" type="number" min="20" max="10000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ExemptMaxLatencyMS }), 200)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>免测延迟检测方式</label><label class="mini-check"><input type="checkbox" name="m_exempt_probe_mode" value="1"` + chk(mExProbe) + `>托管</label></div>
          <select name="exempt_probe_mode">` + opt("tcp", "TCPing", strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.ExemptProbeMode }), "tcp")) + opt("http", "HTTP/TLS", strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.ExemptProbeMode }), "tcp")) + opt("icmp", "ICMP", strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.ExemptProbeMode }), "tcp")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>免测在池上限</label><label class="mini-check"><input type="checkbox" name="m_exempt_max_pool_size" value="1"` + chk(mExMaxPool) + `>托管</label></div>
          <input name="exempt_max_pool_size" type="number" min="0" max="1000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ExemptMaxPoolSize }), 0)) + `">
          <div class="field-hint">0=不限；正数时与池目标数量叠加</div>
        </div>
        <div class="field">
          <div class="field-top"><label>免测热备轮巡间隔</label><label class="mini-check"><input type="checkbox" name="m_exempt_standby_refresh_interval" value="1"` + chk(mExStandbyIv) + `>托管</label></div>
          <input name="exempt_standby_refresh_interval" value="` + esc(strVal(optStrPtr(p, func(x *hubproto.RegionNodePolicy) *string { return x.ExemptStandbyRefreshInterval }), "15m")) + `" placeholder="15m">
          <div class="field-hint">如 15m，0s=关闭，范围 1m–24h</div>
        </div>
        <div class="field">
          <div class="field-top"><label>长期冷却自动移出</label><label class="mini-check"><input type="checkbox" name="m_exempt_recovery_evict_enabled" value="1"` + chk(mExEvict) + `>托管</label></div>
          <select name="exempt_recovery_evict_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ExemptRecoveryEvictEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ExemptRecoveryEvictEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>冷却统计窗口 (小时)</label><label class="mini-check"><input type="checkbox" name="m_exempt_recovery_window_hours" value="1"` + chk(mExWin) + `>托管</label></div>
          <input name="exempt_recovery_window_hours" type="number" min="1" max="720" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ExemptRecoveryWindowHours }), 24)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>冷却占比门槛 (0–1)</label><label class="mini-check"><input type="checkbox" name="m_exempt_recovery_max_ratio" value="1"` + chk(mExRatio) + `>托管</label></div>
          <input name="exempt_recovery_max_ratio" type="number" step="0.05" min="0" max="1" value="` + esc(floatVal(optFloatPtr(p, func(x *hubproto.RegionNodePolicy) *float64 { return x.ExemptRecoveryMaxRatio }), 0.6)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>最小观察样本</label><label class="mini-check"><input type="checkbox" name="m_exempt_recovery_min_samples" value="1"` + chk(mExSamples) + `>托管</label></div>
          <input name="exempt_recovery_min_samples" type="number" min="1" max="10000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ExemptRecoveryMinSamples }), 20)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>黑名单定时重测</label><label class="mini-check"><input type="checkbox" name="m_blacklist_retest_enabled" value="1"` + chk(mBLRetEn) + `>托管</label></div>
          <select name="blacklist_retest_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.BlacklistRetestEnabled }), false), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.BlacklistRetestEnabled }), false), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>重测间隔 (小时)</label><label class="mini-check"><input type="checkbox" name="m_blacklist_retest_interval_hours" value="1"` + chk(mBLRetH) + `>托管</label></div>
          <input name="blacklist_retest_interval_hours" type="number" min="1" max="720" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.BlacklistRetestIntervalHours }), 6)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>黑名单重测单 IP 时长 (秒)</label><label class="mini-check"><input type="checkbox" name="m_blacklist_retest_timeout_sec" value="1"` + chk(mBLRetTimeout) + `>托管</label></div>
          <input name="blacklist_retest_timeout_sec" type="number" min="1" max="60" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.BlacklistRetestTimeoutSec }), 5)) + `">
        </div>
      </div>
    </details>

    <details class="sub-group" style="margin-top:8px;"` + condStr(nGrp6 > 0, " open", "") + `>
      <summary><span><span class="group-caret"></span>6. TCP 转发与防抖评分</span>` + grpBadge(nGrp6) + `</summary>
      <div class="grid-4" style="margin-top:10px;">
        <div class="field">
          <div class="field-top"><label>并发抢跑建连</label><label class="mini-check"><input type="checkbox" name="m_proxy_hedge_enabled" value="1"` + chk(mPxHedgeEn) + `>托管</label></div>
          <select name="proxy_hedge_enabled">` + opt("1", "开启", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ProxyHedgeEnabled }), true), "1", "0")) + opt("0", "关闭", condStr(boolVal(optBoolPtr(p, func(x *hubproto.RegionNodePolicy) *bool { return x.ProxyHedgeEnabled }), true), "1", "0")) + `</select>
        </div>
        <div class="field">
          <div class="field-top"><label>抢跑触发延迟 (ms)</label><label class="mini-check"><input type="checkbox" name="m_proxy_hedge_delay_ms" value="1"` + chk(mPxHedgeDelay) + `>托管</label></div>
          <input name="proxy_hedge_delay_ms" type="number" min="0" max="1000" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ProxyHedgeDelayMS }), 0)) + `">
          <div class="field-hint">0=自适应 (120–350ms)</div>
        </div>
        <div class="field">
          <div class="field-top"><label>抢跑并发路数 (2–4)</label><label class="mini-check"><input type="checkbox" name="m_proxy_hedge_width" value="1"` + chk(mPxHedgeWidth) + `>托管</label></div>
          <input name="proxy_hedge_width" type="number" min="2" max="4" value="` + esc(intVal(optIntPtr(p, func(x *hubproto.RegionNodePolicy) *int { return x.ProxyHedgeWidth }), 3)) + `">
        </div>
        <div class="field">
          <div class="field-top"><label>抖动惩罚权重 (0–3)</label><label class="mini-check"><input type="checkbox" name="m_proxy_jitter_penalty_weight" value="1"` + chk(mPxJitterW) + `>托管</label></div>
          <input name="proxy_jitter_penalty_weight" type="number" step="0.1" min="0" max="3" value="` + esc(floatVal(optFloatPtr(p, func(x *hubproto.RegionNodePolicy) *float64 { return x.ProxyJitterPenaltyWeight }), 1.5)) + `">
        </div>
      </div>
    </details>

    <div class="actions">
      <button type="submit">保存并下发本区在线节点</button>
    </div>
  </form>
</details>`)
}

func optIntPtr(p *hubproto.RegionNodePolicy, fn func(*hubproto.RegionNodePolicy) *int) *int {
	if p == nil {
		return nil
	}
	return fn(p)
}
func optFloatPtr(p *hubproto.RegionNodePolicy, fn func(*hubproto.RegionNodePolicy) *float64) *float64 {
	if p == nil {
		return nil
	}
	return fn(p)
}
func optStrPtr(p *hubproto.RegionNodePolicy, fn func(*hubproto.RegionNodePolicy) *string) *string {
	if p == nil {
		return nil
	}
	return fn(p)
}
func optBoolPtr(p *hubproto.RegionNodePolicy, fn func(*hubproto.RegionNodePolicy) *bool) *bool {
	if p == nil {
		return nil
	}
	return fn(p)
}

func writeClearAllModal(b *strings.Builder) {
	b.WriteString(`<dialog id="clear-lists-modal" class="modal modal-sm"><div class="modal-shell">
  <div class="modal-head"><h2 id="clm-title">一键清除三表名单</h2><button type="button" class="ghost sm" onclick="document.getElementById('clear-lists-modal').close()">关闭</button></div>
  <form method="post" action="/hub/lists/clear_all" class="modal-form">
    <div class="modal-body">
      <input type="hidden" name="scope" id="clm-scope" value="region">
      <input type="hidden" name="region_key" id="clm-region" value="">
      <p id="clm-desc" style="margin:0 0 12px;font-size:14px;line-height:1.6;"></p>
      <div class="switch-card">
        <label class="checkline" style="margin:0;"><input type="checkbox" name="include_locked" value="1"> 同时清除已锁定条目</label>
        <div class="field-hint">默认保留手动「锁定」的条目；勾选后将一并清空。所有清空操作均会刷新重置水位线，防止离线节点重连回灌旧名单。</div>
      </div>
    </div>
    <div class="modal-foot">
      <button type="button" class="ghost" onclick="document.getElementById('clear-lists-modal').close()">取消</button>
      <button type="submit" class="danger">确认一键清除</button>
    </div>
  </form>
</div></dialog>`)
}

func writeRemoteNodeModal(b *strings.Builder) {
	b.WriteString(`<dialog id="remote-node-modal" class="modal"><div class="modal-shell">
  <div class="modal-head">
    <div><h2 id="rn-title" style="margin:0;display:inline-flex;align-items:center;flex-wrap:wrap;gap:8px;"><span>远程管理节点</span><span id="rn-live-pill" class="badge" style="display:none;font-size:12px;"></span></h2><div id="rn-sub" class="small" style="margin-top:2px;"></div></div>
    <button type="button" class="ghost sm" onclick="document.getElementById('remote-node-modal').close()">关闭</button>
  </div>
  <div class="modal-subtabs" id="rn-ch-tabs" style="border-bottom:1px dashed var(--line);padding:6px 14px;gap:8px;display:flex;align-items:center;flex-wrap:wrap;background:#f8fafc;">
    <span class="small" style="font-weight:600;">CDN 通道：</span>
    <button type="button" class="subtab active" data-rn-ch="cloudflare" onclick="switchRNChannel('cloudflare')">Cloudflare</button>
    <button type="button" class="subtab" data-rn-ch="cloudfront" onclick="switchRNChannel('cloudfront')">AWS CloudFront</button>
    <button type="button" class="subtab" data-rn-ch="cloudfront_v6" onclick="switchRNChannel('cloudfront_v6')">AWS CloudFront v6</button>
    <button type="button" class="subtab" data-rn-ch="gcore" onclick="switchRNChannel('gcore')">Gcore CDN</button>
    <button type="button" class="ghost sm" id="rn-btn-ch-enable" onclick="rnToggleChannelEnabled()" style="margin-left:auto;">启用/停用本通道</button>
    <button type="button" class="ghost sm" onclick="rnAction('sync_dns')">同步本通道 DNS</button>
    <button type="button" class="ghost sm" onclick="rnTestSpeedURL()">校验测速地址</button>
  </div>
  <div class="modal-subtabs">
    <button type="button" class="subtab active" data-rn-tab="cfg" onclick="switchRNTab('cfg')">节点配置</button>
    <button type="button" class="subtab" data-rn-tab="rt" onclick="switchRNTab('rt')">转发池与运维</button>
    <button type="button" class="subtab" data-rn-tab="logs" onclick="switchRNTab('logs')">最近日志</button>
  </div>
  <div class="modal-body">
    <div id="rn-banner" class="small" style="display:none;margin-bottom:10px;padding:9px 12px;border-radius:8px;"></div>

    <div id="rn-pane-cfg">
      <div id="rn-cfg-loading" class="small" style="padding:18px 0;">正在通过 WebSocket 读取节点配置...</div>
      <div id="rn-cfg-form" style="display:none;">
        <div class="grid-3" style="margin-bottom:10px;padding:10px 12px;background:#f8fafc;border:1px solid var(--line);border-radius:10px;">
          <div class="field"><label>通道启用状态</label><select id="rn-enabled"><option value="1">已启用</option><option value="0">已停用</option></select></div>
          <div class="field"><label>本地监听地址:端口</label><input id="rn-listen" placeholder="0.0.0.0:1234"></div>
          <div class="field"><label>目标端口（CDN 回源）</label><input id="rn-target-port" type="number" min="1" max="65535" value="443"></div>
        </div>

        <details class="sub-group" open style="margin-top:8px;">
          <summary><span><span class="group-caret"></span>IP 源设置</span><span class="small" style="font-weight:400;">本地/URL 源 + 匹配本池的管理端共享订阅</span></summary>
          <div style="margin-top:10px;">
            <div class="field"><label>IP 源（每行一个，留空仅用管理端共享源）</label><textarea id="rn-ip-sources" style="min-height:68px;" placeholder="https://www.cloudflare.com/ips-v4"></textarea></div>
            <div class="field" style="margin-top:10px;">
              <label>从管理端获取共享 IP 源（仅匹配当前 CDN 通道，可多选）</label>
              <div id="rn-hub-profiles" style="display:flex;flex-wrap:wrap;gap:8px;padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:#fff;min-height:36px;"></div>
            </div>
          </div>
        </details>

        <details class="sub-group" style="margin-top:8px;">
          <summary><span><span class="group-caret"></span>优选与健康</span><span class="small" style="font-weight:400;">延迟门槛 · PoP 允许/排除 · 三阶段探测</span></summary>
          <div style="margin-top:10px;">
            <div class="grid-3">
              <div class="field"><label>最大优选延迟 (ms)</label><input id="rn-max-latency" data-rf="max_latency_ms" type="number" min="20"></div>
              <div class="field"><label>健康延迟宽出倍率 (1.0–3.0)</label><input id="rn-health-lat-mult" data-rf="health_latency_multiplier" data-v3="1" type="number" step="0.1" min="1" max="3"></div>
              <div class="field"><label>允许 PoP / 机房码（逗号分隔）</label><input id="rn-colos" data-rf="colos" placeholder="留空不限，如 NRT,SIN,HKG"></div>
              <div class="field"><label>排除 PoP / 机房码（逗号分隔）</label><input id="rn-exclude-colos" data-rf="exclude_colos" placeholder="如 BJS,PEK,SHA,PVG,SZX,CAN,ZHY"></div>
              <div class="field"><label>扫描复筛检测方式</label><select id="rn-scan-probe" data-rf="scan_probe_mode" data-v2="1"><option value="http">HTTP/TLS 探测</option><option value="tcp">TCPing</option><option value="icmp">ICMP Ping</option></select></div>
              <div class="field"><label>健康/延迟监控方式</label><select id="rn-health-probe" data-rf="health_probe_mode" data-v2="1"><option value="http">HTTP/TLS 探测</option><option value="tcp">TCPing</option><option value="icmp">ICMP Ping</option></select></div>
              <div class="field"><label>冷却恢复检测方式</label><select id="rn-rec-probe" data-rf="recovery_probe_mode" data-v2="1"><option value="http">HTTP/TLS 探测</option><option value="tcp">TCPing</option><option value="icmp">ICMP Ping</option></select></div>
              <div class="field"><label>扫描复筛并发</label><input id="rn-scan-conc" data-rf="scan_probe_concurrency" data-v2="1" type="number" min="1"></div>
              <div class="field"><label>最小健康 IP 数</label><input id="rn-min-healthy" data-rf="min_healthy_count" type="number" min="1"></div>
              <div class="field"><label>启用健康检查并发</label><select id="rn-health-conc-en" data-rf="health_concurrency_enabled" data-v2="1"><option value="1">开启</option><option value="0">关闭</option></select></div>
              <div class="field"><label>健康检查并发</label><input id="rn-health-conc" data-rf="health_concurrency" data-v2="1" type="number" min="1"></div>
              <div class="field"><label>启用冷却恢复并发</label><select id="rn-rec-conc-en" data-rf="recovery_concurrency_enabled" data-v2="1"><option value="1">开启</option><option value="0">关闭</option></select></div>
              <div class="field"><label>冷却恢复并发</label><input id="rn-rec-conc" data-rf="recovery_concurrency" data-v2="1" type="number" min="1"></div>
              <div class="field"><label>延迟监控间隔 (秒)</label><input id="rn-lat-interval" data-rf="latency_monitor_interval_sec" data-v2="1" type="number" min="1"></div>
              <div class="field"><label>TCP 初筛最大值</label><input id="rn-max-cand" data-rf="max_candidates" data-v2="1" type="number" min="1"></div>
              <div class="field"><label>健康检查间隔 (如 60s)</label><input id="rn-health-interval" data-rf="health_interval" placeholder="60s"></div>
              <div class="field"><label>连续失败进冷却次数</label><input id="rn-health-failures" data-rf="health_failures" type="number" min="1" max="20"></div>
              <div class="field"><label>冷却时长 (如 5m)</label><input id="rn-rec-cooldown" data-rf="recovery_cooldown" placeholder="5m"></div>
              <div class="field"><label>恢复连续成功次数</label><input id="rn-rec-successes" data-rf="recovery_successes" type="number" min="1" max="10"></div>
            </div>
            <div class="grid-3" style="margin-top:10px;padding-top:10px;border-top:1px dashed var(--line);">
              <div class="field"><label>启用可用性检测</label><select id="rn-avail-en" data-rf="availability_check_enabled" data-v2="1"><option value="1">开启</option><option value="0">关闭</option></select></div>
              <div class="field"><label>可用性检测 URL</label><input id="rn-check-url" data-rf="check_url"></div>
              <div class="field"><label>预期 HTTP 状态码</label><input id="rn-expected-status" data-rf="expected_status" data-v2="1" type="number" min="100" max="599"></div>
            </div>
            <details class="sub-group" style="margin-top:10px;">
              <summary><span><span class="group-caret"></span>高级扫描参数</span></summary>
              <div class="grid-3" style="margin-top:8px;">
                <div class="field"><label>池目标数量 (pool_size)</label><input id="rn-pool-size" data-rf="pool_size" type="number" min="1"></div>
                <div class="field"><label>有效 IP 目标数</label><input id="rn-valid-cnt" data-rf="valid_ip_count" data-v2="1" type="number" min="1"></div>
                <div class="field"><label>总并发数</label><input id="rn-concurrency" data-rf="concurrency" type="number" min="1"></div>
                <div class="field"><label>拨号超时 (ms)</label><input id="rn-dial-timeout" data-rf="dial_timeout_ms" type="number" min="200"></div>
                <div class="field"><label>定期扫描</label><select id="rn-scan-en" data-rf="scan_interval_enabled"><option value="1">开启</option><option value="0">关闭</option></select></div>
                <div class="field"><label>定期扫描间隔</label><input id="rn-scan-interval" data-rf="scan_interval" placeholder="6h"></div>
                <div class="field"><label>网段采样模式</label><select id="rn-sample-mode" data-rf="ip_sample_mode" data-v2="1" onchange="syncRNSampleUI()"><option value="per_subnet">按子网分层采样</option><option value="all">完整展开全部 IP</option><option value="prefix_balanced">按原 CIDR 均分</option></select></div>
                <div class="field"><label>子网拆分粒度 (/16–/32)</label><input id="rn-subnet-bits" data-rf="sample_subnet_bits" data-v2="1" type="number" min="16" max="32"></div>
                <div class="field"><label>每子网抽样 IP 数</label><input id="rn-subnet-cnt" data-rf="subnet_sample_count" data-v2="1" type="number" min="1" max="16"></div>
                <div class="field"><label>不限候选上限</label><select id="rn-unlim-cand" data-rf="scan_unlimited_candidates" data-v2="1" onchange="syncRNSampleUI()"><option value="0">关闭（按最大值截断）</option><option value="1">开启（扫完整列表）</option></select></div>
                <div class="field"><label>TCP 初筛超时 (ms, 0=跟随拨号)</label><input id="rn-tcp-timeout" data-rf="scan_tcp_timeout_ms" data-v2="1" type="number" min="0" max="10000"></div>
                <div class="field"><label>完整复筛（关闭早停）</label><select id="rn-full-probe" data-rf="scan_full_probe" data-v2="1"><option value="0">关闭（凑够即停）</option><option value="1">开启（扫完低延迟段）</option></select></div>
                <div class="field"><label>单 /24 最多入池数 (0=不限)</label><input id="rn-max-per-sub" data-rf="max_ips_per_subnet" data-v2="1" type="number" min="0" max="16"></div>
              </div>
            </details>
          </div>
        </details>

        <details class="sub-group" style="margin-top:8px;">
          <summary><span><span class="group-caret"></span>测速筛选</span><span class="small" style="font-weight:400;">初筛测速 · 入池后测速 · 免测高级 · 黑名单重测</span></summary>
          <div style="margin-top:10px;">
            <div class="form-block" style="margin-top:0;">
              <div class="form-block-title">TCP 初筛后测速</div>
              <div class="grid-3">
                <div class="field"><label>启用下载测速</label><select id="rn-sp-en" data-rf="speed_test_enabled"><option value="1">开启</option><option value="0">关闭</option></select></div>
                <div class="field"><label>测速模式</label><select id="rn-sp-mode" data-rf="speed_mode"><option value="http">HTTP 流式下载</option><option value="ws">WebSocket 吞吐</option></select></div>
                <div class="field"><label>并发流数 (1–4)</label><input id="rn-sp-streams" data-rf="speed_streams" type="number" min="1" max="4"></div>
                <div class="field"><label>下载测速最低 (MB/s)</label><input id="rn-sp-min" data-rf="speed_min_mbps" type="number" step="0.1" min="0"></div>
                <div class="field"><label>单 IP 测速时长 (秒)</label><input id="rn-sp-timeout" data-rf="speed_test_timeout_sec" type="number" min="1" max="60"></div>
                <div class="field"><label>跳过慢启动预热 (秒)</label><input id="rn-sp-warmup" data-rf="speed_warmup_ms" type="number" step="0.5" min="0" max="10"></div>
                <div class="field"><label>每批最大候选数</label><input id="rn-sp-maxcand" data-rf="speed_test_max_candidates" type="number" min="1"></div>
                <div class="field"><label>下载测速并发</label><input id="rn-sp-conc" data-rf="speed_test_concurrency" type="number" min="1"></div>
                <div class="field"><label>双向早停省流</label><select id="rn-sp-early" data-rf="speed_early_stop"><option value="1">开启</option><option value="0">关闭</option></select></div>
                <div class="field"><label>单次流量上限 Bytes（0=不限）</label><input id="rn-sp-maxbytes" data-rf="speed_max_bytes" type="number" min="0" value="0"></div>
              </div>
              <div class="grid-2" style="margin-top:10px;">
                <div class="field">
                  <label>测速地址 URL</label>
                  <div style="display:flex;gap:6px;"><input id="rn-sp-url" data-rf="speed_url" style="flex:1;"><button type="button" class="ghost sm" onclick="rnTestSpeedURL()">校验</button></div>
                </div>
                <div class="field">
                  <div class="field-top"><label>SPEED_TOKEN</label><label class="mini-check"><input type="checkbox" id="rn-sp-token-clear" data-rf="speed_token"> 清空</label></div>
                  <input id="rn-sp-token" data-rf="speed_token" type="password" placeholder="留空不修改">
                </div>
              </div>
            </div>

            <div class="form-block">
              <div class="form-block-title">入池后逐个测速</div>
              <div class="grid-3">
                <div class="field"><label>启用入池后测速</label><select id="rn-pp-en" data-rf="post_pool_enabled"><option value="1">开启</option><option value="0">关闭</option></select></div>
                <div class="field"><label>入池最低速度 (MB/s)</label><input id="rn-pp-min" data-rf="post_pool_min_mbps" type="number" step="0.1" min="0"></div>
                <div class="field"><label>单 IP 测速时长 (秒)</label><input id="rn-pp-timeout" data-rf="post_pool_timeout_sec" data-v2="1" type="number" min="1" max="60"></div>
                <div class="field"><label>低速自动拉黑</label><select id="rn-auto-bl" data-rf="auto_blacklist"><option value="1">开启</option><option value="0">关闭</option></select></div>
                <div class="field"><label>连续低速拉黑次数 (1–5)</label><input id="rn-fail-thr" data-rf="blacklist_fail_threshold" type="number" min="1" max="5"></div>
                <div class="field"><label>低速计数窗口 (小时, 0=不清空)</label><input id="rn-fail-win" data-rf="blacklist_fail_window_hours" type="number" min="0" max="720"></div>
              </div>
            </div>

            <div class="form-block">
              <div class="form-block-title">免测高级策略</div>
              <div class="grid-3">
                <div class="field"><label>免测机制开关</label><select id="rn-ex-en" data-rf="exempt_enabled"><option value="1">开启</option><option value="0">关闭</option></select></div>
                <div class="field"><label>精确 IP 直接入池</label><select id="rn-ex-direct" data-rf="exempt_direct_pool_enabled" data-v2="1"><option value="1">开启</option><option value="0">关闭</option></select></div>
                <div class="field"><label>入池前先做延迟筛选</label><select id="rn-ex-lat-en" data-rf="exempt_latency_filter_enabled" data-v2="1"><option value="1">开启</option><option value="0">关闭</option></select></div>
                <div class="field"><label>免测入池最大延迟 (ms)</label><input id="rn-ex-lat" data-rf="exempt_max_latency_ms" type="number" min="20"></div>
                <div class="field"><label>免测延迟检测方式</label><select id="rn-ex-probe" data-rf="exempt_probe_mode" data-v2="1"><option value="http">HTTP/TLS 探测</option><option value="tcp">TCPing</option><option value="icmp">ICMP Ping</option></select></div>
                <div class="field"><label>免测延迟筛选并发</label><input id="rn-ex-conc" data-rf="exempt_latency_concurrency" data-v2="1" type="number" min="1"></div>
                <div class="field"><label>长期冷却自动移出</label><select id="rn-ex-evict" data-rf="exempt_recovery_evict_enabled" data-v2="1"><option value="1">开启</option><option value="0">关闭</option></select></div>
                <div class="field"><label>冷却统计窗口 (小时)</label><input id="rn-ex-win" data-rf="exempt_recovery_window_hours" data-v2="1" type="number" min="1" max="720"></div>
                <div class="field"><label>冷却占比门槛 (0–1)</label><input id="rn-ex-ratio" data-rf="exempt_recovery_max_ratio" data-v2="1" type="number" step="0.05" min="0" max="1"></div>
                <div class="field"><label>最小观察样本</label><input id="rn-ex-samples" data-rf="exempt_recovery_min_samples" data-v2="1" type="number" min="1"></div>
                <div class="field"><label>免测在池上限 (0=不限, 与池目标数量叠加)</label><input id="rn-ex-max-pool" data-rf="exempt_max_pool_size" data-v2="1" type="number" min="0" max="1000"></div>
                <div class="field"><label>热备轮巡间隔 (如 15m, 0s=关闭)</label><input id="rn-ex-standby-iv" data-rf="exempt_standby_refresh_interval" data-v2="1" placeholder="15m"></div>
              </div>
            </div>

            <div class="form-block" style="margin-bottom:0;">
              <div class="form-block-title">黑名单 IP 定时测速</div>
              <div class="grid-4">
                <div class="field"><label>启用定时重测</label><select id="rn-blr-en" data-rf="blacklist_retest_enabled"><option value="1">开启</option><option value="0">关闭</option></select></div>
                <div class="field"><label>测速周期 (小时)</label><input id="rn-blr-h" data-rf="blacklist_retest_interval_hours" type="number" min="1" max="720"></div>
                <div class="field"><label>并发测速数量</label><input id="rn-blr-conc" data-rf="blacklist_retest_concurrency" data-v2="1" type="number" min="1"></div>
                <div class="field"><label>单 IP 测速时长 (秒)</label><input id="rn-blr-timeout" data-rf="blacklist_retest_timeout_sec" data-v2="1" type="number" min="1" max="60"></div>
              </div>
            </div>
          </div>
        </details>

        <details class="sub-group" style="margin-top:8px;">
          <summary><span><span class="group-caret"></span>独立 Cloudflare DNS 同步</span><span id="rn-dns-badge" class="badge"></span></summary>
          <div style="margin-top:10px;">
            <div class="grid-3">
              <div class="field"><label>启用本通道 DNS 同步</label><select id="rn-dns-en"><option value="0">关闭</option><option value="1">开启</option></select></div>
              <div class="field"><label>Cloudflare Zone ID</label><input id="rn-dns-zone" placeholder="32 位十六进制"></div>
              <div class="field"><label>专属解析子域名（各池不重复）</label><input id="rn-dns-name" placeholder="如 aws-yx.example.com"></div>
              <div class="field"><label>同步 IP 数量</label><input id="rn-dns-count" type="number" min="1" value="1"></div>
              <div class="field"><label>TTL（1=自动，或 ≥60）</label><input id="rn-dns-ttl" type="number" min="1" value="1"></div>
              <div class="field"><label>API Token 环境变量名</label><input id="rn-dns-token-env" placeholder="CF_API_TOKEN"></div>
              <div class="field" style="grid-column:1/-1;"><label>记录托管标记 (Marker)</label><input id="rn-dns-marker" placeholder="managed-by:cfnat-linux:cloudfront"></div>
            </div>
            <div class="actions" style="margin-top:8px;align-items:center;">
              <button type="button" class="ghost sm" onclick="rnAction('sync_dns')">立即同步本通道 DNS</button>
              <span class="small" id="rn-dns-ips"></span>
            </div>
          </div>
        </details>

        <details class="sub-group" style="margin-top:8px;">
          <summary><span><span class="group-caret"></span>TCP 转发与防抖评分</span><span class="small" style="font-weight:400;">并发抢跑建连 · 抖动惩罚权重</span></summary>
          <div style="margin-top:10px;">
            <div class="grid-4">
              <div class="field"><label>并发抢跑建连</label><select id="rn-proxy-hedge-en" data-v4="1" data-rf="proxy_hedge_enabled"><option value="1">开启</option><option value="0">关闭</option></select></div>
              <div class="field"><label>抢跑触发延迟 (ms, 0=自适应)</label><input id="rn-proxy-hedge-delay" data-v4="1" data-rf="proxy_hedge_delay_ms" type="number" min="0" max="1000"></div>
              <div class="field"><label>最大抢跑并发路数 (2–4)</label><input id="rn-proxy-hedge-width" data-v4="1" data-rf="proxy_hedge_width" type="number" min="2" max="4"></div>
              <div class="field"><label>抖动评分惩罚权重 (0.0–3.0)</label><input id="rn-proxy-jitter-weight" data-v4="1" data-rf="proxy_jitter_penalty_weight" type="number" step="0.1" min="0" max="3"></div>
            </div>
            <div class="field-hint" style="margin-top:6px;">仅在 TCP SYN 建连阶段触发抢跑；0 表示按主用 IP 延迟 × 2.2 自适应（限幅 120–350ms）。</div>
          </div>
        </details>

        <details class="sub-group" style="margin-top:8px;">
          <summary><span><span class="group-caret"></span>三表名单（黑名单 / 免测 / 不免测）</span><span id="rn-lists-badge" class="badge"></span></summary>
          <div style="margin-top:10px;">
            <div id="rn-lists-synced-note" class="small" style="display:none;padding:9px 12px;background:#eef4ff;color:#1e3a8a;border:1px solid #bfdbfe;border-radius:8px;">该节点已启用「地区三表协同」，名单由管理端「三表名单」统一去重与下发，请前往「三表名单」标签页增删或一键清空。</div>
            <div id="rn-lists-edit" style="display:none;">
              <div class="grid-3">
                <div class="field"><label>IP 黑名单（每行一个）</label><textarea id="rn-list-bl" style="min-height:110px;font-family:monospace;font-size:12px;"></textarea></div>
                <div class="field"><label>入池免测速名单（每行一个）</label><textarea id="rn-list-ex" style="min-height:110px;font-family:monospace;font-size:12px;"></textarea></div>
                <div class="field"><label>入池不免测速名单（每行一个）</label><textarea id="rn-list-ft" style="min-height:110px;font-family:monospace;font-size:12px;"></textarea></div>
              </div>
              <div class="field-hint" style="margin-top:6px;">独立节点（未开启地区三表协同）可在此直接维护三表；保存时自动处理三表互斥并刷新转发池。</div>
            </div>
          </div>
        </details>

        <details id="rn-raw-details" class="sub-group" style="margin-top:8px;" ontoggle="if(this.open && !_rnRawLoaded) loadRNRawConfig()">
          <summary><span><span class="group-caret"></span>配置文件修改（原始 <code>/etc/cfnat/config.json</code>）</span><span class="badge warn">高级</span></summary>
          <div style="margin-top:10px;">
            <div class="field-hint" style="margin-bottom:8px;">保存前将验证 JSON 与配置合法性；<code>node_hub</code> 对接段已强制锁定保护，且显示为 <code>__REDACTED_KEEP__</code> 的密钥字段保留原值不会覆盖。</div>
            <textarea id="rn-raw-json" style="width:100%;min-height:280px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;line-height:1.45;"></textarea>
            <div class="actions" style="margin-top:8px;">
              <button type="button" class="ghost sm" onclick="loadRNRawConfig()">重新读取</button>
              <button type="button" class="danger sm" id="rn-raw-save-btn" onclick="if(confirm('确认验证并覆盖节点原始 config.json？node_hub 段会自动保留。')) saveRNRawConfig()">验证并保存配置文件</button>
            </div>
          </div>
        </details>
      </div>
    </div>

    <div id="rn-pane-rt" style="display:none;">
      <div class="actions" style="margin:0 0 12px;">
        <button type="button" class="sm" onclick="rnAction('scan')">立即扫描</button>
        <button type="button" class="sec sm" id="rn-btn-pause" onclick="rnAction('toggle_pause')">暂停/恢复扫描</button>
        <button type="button" class="sec sm" id="rn-btn-proxy" onclick="rnAction('toggle_proxy')">暂停/恢复转发</button>
        <button type="button" class="danger sm" onclick="if(confirm('确认远程重启该节点进程？')) rnAction('restart')">重启节点进程</button>
        <button type="button" class="ghost sm" onclick="loadRNRuntime()">刷新状态</button>
      </div>
      <div id="rn-rt-summary" class="grid" style="margin-bottom:10px;"></div>
      <div id="rn-rt-progress" style="display:none;margin-bottom:10px;padding:9px 12px;border:1px solid var(--line);border-radius:8px;background:#f8fafc;font-size:13px;"></div>
      <div class="small" style="font-weight:600;margin:8px 0 4px;" id="rn-rt-title">健康转发池 (0)</div>
      <div id="rn-rt-table-wrap" class="table-wrap" style="max-height:360px;overflow:auto;">
        <table><thead><tr><th>IP</th><th>状态</th><th>延迟</th><th>测速</th><th>Colo</th></tr></thead><tbody id="rn-rt-tbody"></tbody></table>
      </div>
      <details id="rn-rec-details" class="sub-group" style="margin-top:10px;">
        <summary><span><span class="group-caret"></span>冷却恢复池</span><span id="rn-rec-badge" class="badge">0</span></summary>
        <div id="rn-rec-table-wrap" class="table-wrap" style="max-height:260px;overflow:auto;margin-top:8px;">
          <table><thead><tr><th>IP</th><th>状态</th><th>延迟</th><th>最近错误 / 时间</th></tr></thead><tbody id="rn-rec-tbody"></tbody></table>
        </div>
      </details>
    </div>

    <div id="rn-pane-logs" style="display:none;">
      <div class="actions" style="margin:0 0 8px;align-items:center;">
        <button type="button" class="subtab active" data-rn-logmode="channel" onclick="switchRNLogMode('channel')">本通道日志</button>
        <button type="button" class="subtab" data-rn-logmode="system" onclick="switchRNLogMode('system')">系统公共日志</button>
        <button type="button" class="ghost sm" onclick="loadRNRuntime()" style="margin-left:auto;">手动刷新</button>
        <button type="button" class="sec sm" id="rn-logs-follow-btn" style="display:none;" onclick="followRNLogs()">回到最新</button>
      </div>
      <pre id="rn-logs-pre" style="max-height:420px;margin:0;font-size:12px;overflow:auto;">加载中...</pre>
    </div>
  </div>
  <div class="modal-foot">
    <button type="button" class="ghost" onclick="document.getElementById('remote-node-modal').close()">关闭</button>
    <button type="button" id="rn-save-btn" onclick="saveRNConfig()">保存并下发到节点</button>
  </div>
</div></dialog>`)
}

func writeAdminClientJS(b *strings.Builder) {
	b.WriteString(`<script>
// Keep browser address bar clean without ?tab= or ?open= suffixes.
if (window.location.search || window.location.pathname !== '/') {
  history.replaceState({}, '', '/');
}

// Copy helper supporting both HTTPS Clipboard API and HTTP LAN fallback.
async function copyTextToClipboard(text) {
  if (!text) return false;
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {}
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.left = '-9999px';
    const host = document.querySelector('dialog[open]') || document.body;
    host.appendChild(ta);
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, text.length);
    const ok = document.execCommand('copy');
    ta.remove();
    if (ok) return true;
  } catch {}
  window.prompt('请手动复制', text);
  return false;
}

// Copy buttons.
document.querySelectorAll('[data-copy]').forEach(btn => {
  btn.addEventListener('click', async () => {
    let val = btn.dataset.copy;
    if (btn.dataset.abs === '1') val = new URL(val, window.location.origin).href;
    const ok = await copyTextToClipboard(val);
    if (ok) {
      const old = btn.textContent;
      btn.textContent = '已复制';
      setTimeout(() => btn.textContent = old, 1200);
    }
  });
});

// Option A: live disable linkage inside edit-profile dialogs.
function syncProfileModalLinkage(dlg) {
  if (!dlg) return;
  const st = dlg.querySelector('select[name="source_type"]');
  const pv = dlg.querySelector('select[name="provider"]');
  const ve = dlg.querySelector('input[name="verify_enabled"]');
  const isOfficial = st && st.value === 'official_cdn';
  if (ve && isOfficial) { ve.checked = false; ve.disabled = true; }
  else if (ve) { ve.disabled = false; }
  const body = dlg.querySelector('.verify-body');
  if (ve && body) body.classList.toggle('is-disabled', !ve.checked);

  const l2 = dlg.querySelector('input[name="verify_l2_sni"]');
  const l2h = dlg.querySelector('input[name="verify_l2_host"]');
  if (l2 && l2h) l2h.disabled = !l2.checked;

  const idf = dlg.querySelector('select[name="verify_identity_filter"]');
  const colo = dlg.querySelector('input[name="verify_colo_filter"]');
  const isCF = !pv || pv.value === 'cloudflare';
  if (idf && colo) colo.disabled = isCF && idf.value === 'official_only';

  const vs = dlg.querySelector('input[name="verify_schedule_enabled"]');
  const vi = dlg.querySelector('input[name="verify_schedule_interval_hours"]');
  if (vs && vi) vi.disabled = !vs.checked;

  const sch = dlg.querySelector('input[name="schedule_enabled"]');
  const sb = dlg.querySelector('.sched-body');
  if (sch && sb) sb.classList.toggle('is-disabled', !sch.checked);
}
document.querySelectorAll('dialog.profile-edit-modal').forEach(dlg => {
  syncProfileModalLinkage(dlg);
  dlg.querySelectorAll('input,select').forEach(el => {
    el.addEventListener('change', () => syncProfileModalLinkage(dlg));
  });
});

// One-click clear 3-list confirmation modal.
function openClearListsModal(scope, regionKey, displayLabel) {
  const dlg = document.getElementById('clear-lists-modal');
  if (!dlg) return;
  document.getElementById('clm-scope').value = scope;
  document.getElementById('clm-region').value = regionKey || '';
  const title = document.getElementById('clm-title');
  const desc = document.getElementById('clm-desc');
  if (scope === 'all') {
    title.textContent = '一键清除全部地区三表名单';
    desc.textContent = '将清空所有地区分组下的黑名单、不免测（观察）和免测名单，并向所有在线节点广播最新水位线。确认继续？';
  } else {
    title.textContent = '一键清除本区三表名单';
    desc.textContent = '将清空「' + (displayLabel || regionKey) + '」的黑名单、不免测（观察）和免测名单，并通知同地区在线节点。确认继续？';
  }
  const cb = dlg.querySelector('input[name="include_locked"]');
  if (cb) cb.checked = false;
  dlg.showModal();
}

// Remote node config & ops modal (Option 2A).
let _rnNodeID = '';
let _rnManaged = new Set();
let _rnSchemaVer = 2;
let _rnStandaloneLists = false;
let _rnRawLoaded = false;
let _rnActiveTab = 'cfg';
let _rnLogLines = [];
let _rnLogAutoScroll = true;
let _rnLiveCapable = true;

function setRNLivePill(kind, text) {
  const pill = document.getElementById('rn-live-pill');
  if (!pill) return;
  if (!text) { pill.style.display = 'none'; return; }
  pill.style.display = '';
  pill.className = 'badge ' + (kind || '');
  pill.textContent = text;
}
function syncRNWatch() {
  const dlg = document.getElementById('remote-node-modal');
  if (!dlg || !dlg.open || !_rnNodeID) return;
  if (!_adminWS || _adminWS.readyState !== WebSocket.OPEN) {
    if (_rnActiveTab === 'rt' || _rnActiveTab === 'logs') setRNLivePill('warn', '○ 实时通道重连中');
    return;
  }
  const targetLogCh = _rnLogMode === 'system' ? 'system' : _rnChannel;
  if (_rnActiveTab === 'rt') {
    _adminWS.send(JSON.stringify({ type: 'watch_node', node_id: _rnNodeID, channel: _rnChannel, runtime: true, logs: false }));
  } else if (_rnActiveTab === 'logs') {
    _adminWS.send(JSON.stringify({ type: 'watch_node', node_id: _rnNodeID, channel: targetLogCh, runtime: false, logs: true }));
  } else {
    _adminWS.send(JSON.stringify({ type: 'unwatch_node' }));
    setRNLivePill('', '');
  }
}
function stopRNWatch() {
  if (_adminWS && _adminWS.readyState === WebSocket.OPEN) {
    try { _adminWS.send(JSON.stringify({ type: 'unwatch_node' })); } catch {}
  }
  setRNLivePill('', '');
}
function followRNLogs() {
  _rnLogAutoScroll = true;
  const pre = document.getElementById('rn-logs-pre');
  if (pre) pre.scrollTop = pre.scrollHeight;
  const fb = document.getElementById('rn-logs-follow-btn');
  if (fb) fb.style.display = 'none';
}
(function bindRNModalEvents() {
  const dlg = document.getElementById('remote-node-modal');
  if (dlg) {
    dlg.addEventListener('close', () => stopRNWatch());
    dlg.addEventListener('click', async (ev) => {
      const btn = ev.target.closest('.copy-ip-btn[data-copy-ip]');
      if (!btn) return;
      ev.preventDefault();
      ev.stopPropagation();
      const ip = btn.dataset.copyIp || '';
      if (!ip) return;
      const ok = await copyTextToClipboard(ip);
      if (ok) {
        const old = btn.textContent;
        btn.textContent = '已复制';
        setTimeout(() => { btn.textContent = old; }, 900);
      }
    });
  }
  const pre = document.getElementById('rn-logs-pre');
  if (pre) {
    pre.addEventListener('scroll', () => {
      const nearBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 28;
      _rnLogAutoScroll = nearBottom;
      const fb = document.getElementById('rn-logs-follow-btn');
      if (fb) fb.style.display = nearBottom ? 'none' : '';
    });
  }
})();

let _rnChannel = 'cloudflare';
let _rnLogMode = 'channel';
let _rnChannelEnabled = true;
let _rnConfigLoadedChannel = '';
let _rnConfigReqSeq = 0;

function rnChannelLabel(ch) {
  return ch === 'cloudfront_v6' ? 'AWS CloudFront v6' : (ch === 'cloudfront' ? 'AWS CloudFront' : (ch === 'gcore' ? 'Gcore CDN' : 'Cloudflare'));
}
function renderRNChannelPills(chMap) {
  if (!chMap) return;
  let lookup = chMap;
  if (Array.isArray(chMap)) {
    lookup = {};
    chMap.forEach(item => { if (item && item.channel) lookup[item.channel] = item; });
  }
  document.querySelectorAll('[data-rn-ch]').forEach(btn => {
    const ch = btn.dataset.rnCh;
    const raw = lookup[ch];
    if (!raw) return;
    let info = raw;
    if (typeof raw === 'string') { try { info = JSON.parse(raw); } catch { return; } }
    if (ch === _rnChannel && info.enabled !== undefined) {
      _rnChannelEnabled = !!info.enabled;
      const chBtn = document.getElementById('rn-btn-ch-enable');
      if (chBtn) chBtn.textContent = _rnChannelEnabled ? '停用本通道' : '启用本通道';
    }
    const suffix = info.enabled ? (info.primary_ip ? (' · ' + info.primary_ip + (info.primary_latency_ms ? ' ' + info.primary_latency_ms + 'ms' : '')) : ' · 启动中') : ' · 未启用';
    btn.textContent = rnChannelLabel(ch) + (info.listen ? ' [' + info.listen.split(':').pop() + ']' : '') + suffix;
    btn.classList.toggle('active', ch === _rnChannel);
  });
}
function switchRNChannel(ch) {
  _rnChannel = ch || 'cloudflare';
  document.querySelectorAll('[data-rn-ch]').forEach(b => b.classList.toggle('active', b.dataset.rnCh === _rnChannel));
  const tb = document.getElementById('rn-rt-tbody');
  if (tb) tb.innerHTML = '<tr><td colspan="5" class="small">正在切换至 ' + escHTML(rnChannelLabel(_rnChannel)) + ' 通道...</td></tr>';
  const sum = document.getElementById('rn-rt-summary');
  if (sum) sum.innerHTML = '';
  const lp = document.getElementById('rn-logs-pre');
  if (lp && _rnLogMode === 'channel') { _rnLogLines = []; lp.textContent = '正在切换至 ' + rnChannelLabel(_rnChannel) + ' 日志...'; }
  if (_rnActiveTab === 'cfg') {
    loadRNConfig();
  } else if (_adminWS && _adminWS.readyState === WebSocket.OPEN) {
    syncRNWatch();
    if (!_rnLiveCapable) loadRNRuntime();
  } else {
    loadRNRuntime();
  }
}
function switchRNLogMode(mode) {
  _rnLogMode = mode === 'system' ? 'system' : 'channel';
  document.querySelectorAll('[data-rn-logmode]').forEach(b => b.classList.toggle('active', b.dataset.rnLogmode === _rnLogMode));
  _rnLogLines = [];
  const lp = document.getElementById('rn-logs-pre');
  if (lp) lp.textContent = '正在加载' + (_rnLogMode === 'system' ? '系统公共日志' : (rnChannelLabel(_rnChannel) + ' 日志')) + '...';
  if (_adminWS && _adminWS.readyState === WebSocket.OPEN) syncRNWatch();
  else loadRNRuntime();
  if (!_rnLiveCapable) loadRNRuntime();
}
async function rnToggleChannelEnabled() {
  const next = !_rnChannelEnabled;
  try {
    const d = await adminNodeRPC(
      { action: 'set_config', node_id: _rnNodeID, channel: _rnChannel, patch: { enabled: next } },
      '/hub/node/remote_config',
      { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ node_id: _rnNodeID, channel: _rnChannel, patch: { enabled: next } }) }
    );
    if (!d.ok) { showRNBanner('err', '切换通道开关失败：' + (d.error || '未知错误')); return; }
    _rnChannelEnabled = next;
    const btn = document.getElementById('rn-btn-ch-enable');
    if (btn) btn.textContent = _rnChannelEnabled ? '停用本通道' : '启用本通道';
    showRNBanner('ok', (next ? '已启用 ' : '已停用 ') + rnChannelLabel(_rnChannel) + ' 通道');
    if (_rnActiveTab === 'cfg') loadRNConfig();
    else if (!_adminWS || _adminWS.readyState !== WebSocket.OPEN) loadRNRuntime();
  } catch (e) { showRNBanner('err', '切换失败：' + e); }
}
async function rnTestSpeedURL() {
  const url = (_rnConfigLoadedChannel === _rnChannel && document.getElementById('rn-sp-url')) ? document.getElementById('rn-sp-url').value : '';
  showRNBanner('warn', '正在通过节点 ' + rnChannelLabel(_rnChannel) + ' 通道校验测速地址...');
  try {
    const d = await adminNodeRPC(
      { action: 'test_speed_url', node_id: _rnNodeID, channel: _rnChannel, url },
      '/hub/node/remote_action',
      { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ node_id: _rnNodeID, channel: _rnChannel, action: 'test_speed_url', url }) }
    );
    const res = (d && d.data) || {};
    if (d.ok && res.ok) showRNBanner('ok', '测速校验通过 | IP: ' + (res.tested_ip||'-') + ' | HTTP ' + res.status_code + ' | PoP: ' + (res.pop||'-') + ' | 缓存: ' + (res.cache_header||'-') + ' | ' + (res.sample_mbps||0) + ' MB/s');
    else showRNBanner('err', '测速校验失败：' + (res.error || d.error || '未知原因'));
  } catch (e) { showRNBanner('err', '校验请求失败：' + e); }
}

function openRemoteNodeModal(nodeID, deviceName) {
  stopRNWatch();
  _rnNodeID = nodeID;
  _rnChannel = 'cloudflare';
  _rnConfigLoadedChannel = '';
  _rnConfigReqSeq++;
  _rnLogMode = 'channel';
  _rnChannelEnabled = true;
  document.querySelectorAll('[data-rn-ch]').forEach(b => { b.disabled = false; b.textContent = rnChannelLabel(b.dataset.rnCh); b.classList.toggle('active', b.dataset.rnCh === 'cloudflare'); });
  document.querySelectorAll('[data-rn-logmode]').forEach(b => b.classList.toggle('active', b.dataset.rnLogmode === 'channel'));
  _rnManaged = new Set();
  _rnSchemaVer = 2;
  _rnStandaloneLists = false;
  _rnRawLoaded = false;
  _rnActiveTab = 'cfg';
  _rnLogLines = [];
  _rnLogAutoScroll = true;
  _rnLiveCapable = true;
  const rawDet = document.getElementById('rn-raw-details');
  if (rawDet) rawDet.open = false;
  const rawTA = document.getElementById('rn-raw-json');
  if (rawTA) rawTA.value = '';
  const recDet = document.getElementById('rn-rec-details');
  if (recDet) recDet.open = false;
  const dlg = document.getElementById('remote-node-modal');
  const titleSpan = document.querySelector('#rn-title span');
  if (titleSpan) titleSpan.textContent = '远程管理节点：' + deviceName;
  document.getElementById('rn-sub').textContent = '节点 ID：' + nodeID;
  setRNLivePill('', '');
  showRNBanner('', '');
  switchRNTab('cfg');
  dlg.showModal();
  loadRNConfig();
}
function showRNBanner(kind, text) {
  const el = document.getElementById('rn-banner');
  if (!el) return;
  if (!text) { el.style.display = 'none'; return; }
  el.style.display = 'block';
  el.textContent = text;
  if (kind === 'err') { el.style.background = '#fef2f2'; el.style.color = '#991b1b'; el.style.border = '1px solid #fecaca'; }
  else if (kind === 'warn') { el.style.background = '#fffbeb'; el.style.color = '#92400e'; el.style.border = '1px solid #fde68a'; }
  else { el.style.background = '#edf7ed'; el.style.color = '#14532d'; el.style.border = '1px solid #b9dfbc'; }
}
function switchRNTab(tab) {
  _rnActiveTab = tab;
  document.querySelectorAll('[data-rn-tab]').forEach(b => b.classList.toggle('active', b.dataset.rnTab === tab));
  document.getElementById('rn-pane-cfg').style.display = tab === 'cfg' ? '' : 'none';
  document.getElementById('rn-pane-rt').style.display = tab === 'rt' ? '' : 'none';
  document.getElementById('rn-pane-logs').style.display = tab === 'logs' ? '' : 'none';
  document.getElementById('rn-save-btn').style.display = tab === 'cfg' ? '' : 'none';
  if (tab === 'cfg') {
    if (_rnConfigLoadedChannel !== _rnChannel) loadRNConfig();
    syncRNWatch();
  } else if (tab === 'rt' || tab === 'logs') {
    if (_adminWS && _adminWS.readyState === WebSocket.OPEN) {
      syncRNWatch();
    } else {
      loadRNRuntime();
    }
  } else {
    syncRNWatch();
  }
}
async function fetchJSON(url, opts = {}) {
  const headers = Object.assign({ 'Accept': 'application/json' }, opts.headers || {});
  const resp = await fetch(url, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
  const text = await resp.text();
  try {
    return JSON.parse(text);
  } catch {
    const m = text.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    const title = m ? m[1].replace(/\s+/g, ' ').trim() : '';
    const snippet = text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 140);
    let hint = '';
    if (resp.status === 401 || resp.status === 403) hint = '（可能会话已过期或被 CDN/WAF 拦截）';
    return {
      ok: false,
      error: 'HTTP ' + resp.status + ' 非 JSON 响应' + (title ? '（' + title + '）' : '') + hint + (snippet && !title ? '：' + snippet : '')
    };
  }
}

let _adminWS = null;
let _adminRPCSeq = 0;
const _adminRPCPending = new Map();

function callAdminWSRPC(payload, timeoutMs = 15000) {
  if (!_adminWS || _adminWS.readyState !== WebSocket.OPEN) {
    return Promise.resolve(null);
  }
  const wsRef = _adminWS;
  const reqID = 'rpc-' + (++_adminRPCSeq);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      _adminRPCPending.delete(reqID);
      // Force-close stalled WS (e.g. half-open proxy connection) and reject so caller falls back to HTTP.
      try { if (_adminWS === wsRef) wsRef.close(); } catch {}
      reject(new Error('ws_timeout'));
    }, timeoutMs);
    _adminRPCPending.set(reqID, { resolve, reject, timer });
    try {
      wsRef.send(JSON.stringify(Object.assign({ type: 'rpc_request', request_id: reqID }, payload)));
    } catch (e) {
      clearTimeout(timer);
      _adminRPCPending.delete(reqID);
      try { if (_adminWS === wsRef) wsRef.close(); } catch {}
      reject(e);
    }
  });
}

async function adminNodeRPC(wsPayload, httpUrl, httpOpts) {
  try {
    const wsRes = await callAdminWSRPC(wsPayload);
    if (wsRes !== null) return wsRes;
  } catch {
    // WebSocket closed mid-flight: fall back to HTTP.
  }
  return await fetchJSON(httpUrl, httpOpts);
}

async function loadRNConfig() {
  const reqCh = _rnChannel;
  const reqSeq = ++_rnConfigReqSeq;
  _rnConfigLoadedChannel = '';
  document.getElementById('rn-cfg-loading').style.display = '';
  document.getElementById('rn-cfg-loading').textContent = '正在读取 ' + rnChannelLabel(reqCh) + ' 节点配置...';
  document.getElementById('rn-cfg-form').style.display = 'none';
  document.getElementById('rn-save-btn').disabled = true;
  try {
    let d;
    try {
      const wsRes = await callAdminWSRPC({ action: 'get_config', node_id: _rnNodeID, channel: reqCh });
      if (wsRes !== null) {
        d = wsRes.ok ? Object.assign({ ok: true }, wsRes.data || {}) : wsRes;
      } else {
        d = await fetchJSON('/hub/node/remote_config?node_id=' + encodeURIComponent(_rnNodeID) + '&channel=' + encodeURIComponent(reqCh));
      }
    } catch {
      d = await fetchJSON('/hub/node/remote_config?node_id=' + encodeURIComponent(_rnNodeID) + '&channel=' + encodeURIComponent(reqCh));
    }
    if (reqSeq !== _rnConfigReqSeq || reqCh !== _rnChannel) return;
    if (!d.ok) { showRNBanner('err', '读取节点配置失败：' + (d.error || '未知错误')); document.getElementById('rn-cfg-loading').textContent = '无法加载配置。'; return; }
    document.querySelectorAll('[data-rn-ch]').forEach(b => {
      const ch = b.dataset.rnCh;
      if (ch !== 'cloudflare' && d.multi_cdn_capable === false) {
        b.disabled = true; b.title = '节点版本不支持多 CDN 通道';
      } else if (ch === 'cloudfront_v6' && d.cloudfront_v6_capable === false) {
        b.disabled = true; b.title = '节点版本不支持 CloudFront IPv6 通道（需 v1.13.9+）';
      } else {
        b.disabled = false; b.title = '';
      }
    });
    _rnConfigLoadedChannel = reqCh;
    const c = d.config || {};
    _rnSchemaVer = c.schema_version || 1;
    _rnManaged = new Set(d.managed_fields || []);
    const avail = d.available_profiles || [];
    const selSet = new Set(c.selected_profiles || []);
    const isSynced = !!(c.hub_sync_lists && c.region_set);
    _rnStandaloneLists = _rnSchemaVer >= 2 && !isSynced;

    document.getElementById('rn-sub').textContent = '地区：' + (d.region_label || '未设置') + ' · ID：' + d.node_id + (_rnManaged.size ? ' · ' + _rnManaged.size + ' 项字段已由地区统一托管' : '');
    const rnWarns = [];
    if (reqCh === 'cloudfront_v6' && d.host_ipv6_ready === false) {
      rnWarns.push('该节点当前未获取公网 IPv6，请在节点本地控制台「系统与全局设置 → 主机 IPv6 网络」或宿主机终端开启 IPv6 后再启用本通道。');
    }
    if (_rnManaged.size) {
      rnWarns.push('带灰色锁定态的字段正由所属地区「统一节点配置」托管，如需单独调整请前往三表名单修改地区策略或关闭该节点的「地区策略」开关。');
    }
    if (rnWarns.length) showRNBanner('warn', rnWarns.join(' '));
    else showRNBanner('', '');

    _rnChannelEnabled = c.enabled !== false;
    const chBtn = document.getElementById('rn-btn-ch-enable');
    if (chBtn) chBtn.textContent = _rnChannelEnabled ? '停用本通道' : '启用本通道';
    document.getElementById('rn-enabled').value = _rnChannelEnabled ? '1' : '0';
    document.getElementById('rn-listen').value = c.listen || '';
    document.getElementById('rn-target-port').value = c.target_port || 443;
    document.getElementById('rn-ip-sources').value = (c.ip_sources || []).join('\n');
    document.getElementById('rn-colos').value = (c.colos || []).join(',');
    document.getElementById('rn-exclude-colos').value = (c.exclude_colos || []).join(',');

    const profBox = document.getElementById('rn-hub-profiles');
    profBox.innerHTML = '';
    if (!avail.length) {
      profBox.innerHTML = '<span class="small">暂无匹配 ' + escHTML(rnChannelLabel(_rnChannel)) + ' 的共享 IP 源' + (_rnChannel === 'cloudflare' ? '（请开启 Shodan 配置共享）' : '，可直接配置上方官方 JSON URL') + '</span>';
    } else {
      avail.forEach(name => {
        const lbl = document.createElement('label');
        lbl.className = 'mini-check';
        lbl.style.fontSize = '13px';
        lbl.style.padding = '3px 8px';
        lbl.style.border = '1px solid var(--line)';
        lbl.style.borderRadius = '6px';
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.className = 'rn-prof-cb';
        cb.value = name;
        cb.checked = selSet.has(name);
        lbl.appendChild(cb);
        lbl.appendChild(document.createTextNode(' ' + name));
        profBox.appendChild(lbl);
      });
    }

    document.getElementById('rn-max-latency').value = c.max_latency_ms ?? '';
    document.getElementById('rn-health-lat-mult').value = c.health_latency_multiplier ?? 1.5;
    document.getElementById('rn-scan-probe').value = c.scan_probe_mode || c.probe_mode || 'http';
    document.getElementById('rn-health-probe').value = c.health_probe_mode || c.probe_mode || 'http';
    document.getElementById('rn-rec-probe').value = c.recovery_probe_mode || c.probe_mode || 'http';
    document.getElementById('rn-scan-conc').value = c.scan_probe_concurrency ?? 20;
    document.getElementById('rn-health-conc-en').value = c.health_concurrency_enabled ? '1' : '0';
    document.getElementById('rn-health-conc').value = c.health_concurrency ?? 20;
    document.getElementById('rn-rec-conc-en').value = c.recovery_concurrency_enabled ? '1' : '0';
    document.getElementById('rn-rec-conc').value = c.recovery_concurrency ?? 10;
    document.getElementById('rn-min-healthy').value = c.min_healthy_count ?? '';
    document.getElementById('rn-lat-interval').value = c.latency_monitor_interval_secs ?? 2;
    document.getElementById('rn-max-cand').value = c.max_candidates ?? 2000;
    document.getElementById('rn-avail-en').value = (c.availability_check_enabled !== false) ? '1' : '0';
    document.getElementById('rn-check-url').value = c.check_url || '';
    document.getElementById('rn-expected-status').value = c.expected_status ?? 200;

    document.getElementById('rn-pool-size').value = c.pool_size ?? '';
    document.getElementById('rn-valid-cnt').value = c.valid_ip_count ?? 20;
    document.getElementById('rn-concurrency').value = c.concurrency ?? '';
    document.getElementById('rn-dial-timeout').value = c.dial_timeout_ms ?? '';
    document.getElementById('rn-scan-en').value = c.scan_interval_enabled ? '1' : '0';
    document.getElementById('rn-scan-interval').value = c.scan_interval || '';
    document.getElementById('rn-health-interval').value = c.health_interval || '60s';
    document.getElementById('rn-health-failures').value = c.health_failures ?? 3;
    document.getElementById('rn-rec-cooldown').value = c.recovery_cooldown || '5m';
    document.getElementById('rn-rec-successes').value = c.recovery_successes ?? 2;
    const isV6Ch = _rnChannel === 'cloudfront_v6';
    const rnBitsEl = document.getElementById('rn-subnet-bits');
    if (rnBitsEl) {
      rnBitsEl.min = isV6Ch ? '32' : '16';
      rnBitsEl.max = isV6Ch ? '64' : '32';
      const lbl = rnBitsEl.closest('.field') && rnBitsEl.closest('.field').querySelector('label');
      if (lbl) lbl.textContent = isV6Ch ? '子网拆分粒度 (/32–/64)' : '子网拆分粒度 (/16–/32)';
    }
    const rnPerSubEl = document.getElementById('rn-max-per-sub');
    if (rnPerSubEl) {
      const lbl = rnPerSubEl.closest('.field') && rnPerSubEl.closest('.field').querySelector('label');
      if (lbl) lbl.textContent = isV6Ch ? '单 /48 最多入池数 (0=不限)' : '单 /24 最多入池数 (0=不限)';
    }
    document.getElementById('rn-sample-mode').value = c.ip_sample_mode || ((_rnChannel === 'cloudfront' || isV6Ch) ? 'per_subnet' : 'prefix_balanced');
    document.getElementById('rn-subnet-bits').value = c.sample_subnet_bits ?? (isV6Ch ? 48 : 24);
    document.getElementById('rn-subnet-cnt').value = c.subnet_sample_count ?? 1;
    document.getElementById('rn-unlim-cand').value = c.scan_unlimited_candidates ? '1' : '0';
    document.getElementById('rn-tcp-timeout').value = c.scan_tcp_timeout_ms ?? 0;
    document.getElementById('rn-full-probe').value = c.scan_full_probe ? '1' : '0';
    document.getElementById('rn-max-per-sub').value = c.max_ips_per_subnet ?? 0;

    document.getElementById('rn-sp-en').value = c.speed_test_enabled ? '1' : '0';
    document.getElementById('rn-sp-mode').value = c.speed_mode || 'http';
    document.getElementById('rn-sp-streams').value = c.speed_streams || 1;
    document.getElementById('rn-sp-min').value = c.speed_min_mbps ?? 0;
    document.getElementById('rn-sp-timeout').value = c.speed_timeout_secs ?? (c.speed_timeout_ms ? Math.round(c.speed_timeout_ms / 1000) : 10);
    document.getElementById('rn-sp-warmup').value = c.speed_warmup_secs ?? (c.speed_warmup_ms ? (c.speed_warmup_ms / 1000) : 0);
    document.getElementById('rn-sp-maxcand').value = c.speed_max_candidates ?? '';
    document.getElementById('rn-sp-conc').value = c.speed_concurrency ?? '';
    document.getElementById('rn-sp-early').value = c.speed_early_stop ? '1' : '0';
    document.getElementById('rn-sp-maxbytes').value = c.speed_max_bytes ?? 0;
    document.getElementById('rn-sp-url').value = c.speed_url || '';
    document.getElementById('rn-sp-token').value = '';
    document.getElementById('rn-sp-token').placeholder = c.speed_token_set ? '已设置（留空保留）' : '未设置';
    document.getElementById('rn-sp-token-clear').checked = false;

    document.getElementById('rn-dns-en').value = c.dns_enabled ? '1' : '0';
    document.getElementById('rn-dns-zone').value = c.dns_zone_id || '';
    document.getElementById('rn-dns-name').value = c.dns_record_name || '';
    document.getElementById('rn-dns-count').value = c.dns_sync_count || 1;
    document.getElementById('rn-dns-ttl').value = c.dns_ttl || 1;
    document.getElementById('rn-dns-token-env').value = c.dns_token_env || 'CF_API_TOKEN';
    document.getElementById('rn-dns-marker').value = c.dns_marker || '';
    const db = document.getElementById('rn-dns-badge');
    if (db) {
      db.textContent = c.dns_enabled ? (c.dns_synced ? '已同步' : '未同步') : '未启用';
      db.className = 'badge ' + (c.dns_enabled ? (c.dns_synced ? 'on' : 'warn') : '');
    }
    const di = document.getElementById('rn-dns-ips');
    if (di) di.textContent = (c.dns_synced_ips && c.dns_synced_ips.length) ? ('已同步 IP: ' + c.dns_synced_ips.join(', ')) : (c.dns_last_error || '');

    document.getElementById('rn-pp-en').value = c.post_pool_enabled ? '1' : '0';
    document.getElementById('rn-pp-min').value = c.post_pool_min_mbps ?? 0;
    document.getElementById('rn-pp-timeout').value = c.post_pool_timeout_secs ?? (c.post_pool_timeout_ms ? Math.round(c.post_pool_timeout_ms / 1000) : 5);
    document.getElementById('rn-auto-bl').value = c.auto_blacklist ? '1' : '0';
    document.getElementById('rn-fail-thr').value = c.blacklist_fail_threshold ?? 2;
    document.getElementById('rn-fail-win').value = c.blacklist_fail_window_hours ?? 24;

    document.getElementById('rn-ex-en').value = c.exempt_enabled ? '1' : '0';
    document.getElementById('rn-ex-direct').value = c.exempt_direct_pool_enabled ? '1' : '0';
    document.getElementById('rn-ex-lat-en').value = c.exempt_latency_filter_enabled ? '1' : '0';
    document.getElementById('rn-ex-lat').value = c.exempt_max_latency_ms ?? 200;
    document.getElementById('rn-ex-probe').value = c.exempt_probe_mode || 'tcp';
    document.getElementById('rn-ex-conc').value = c.exempt_latency_concurrency ?? 20;
    document.getElementById('rn-ex-evict').value = c.exempt_recovery_evict_enabled ? '1' : '0';
    document.getElementById('rn-ex-win').value = c.exempt_recovery_window_hours ?? 24;
    document.getElementById('rn-ex-ratio').value = c.exempt_recovery_max_ratio ?? 0.8;
    document.getElementById('rn-ex-samples').value = c.exempt_recovery_min_samples ?? 10;
    document.getElementById('rn-ex-max-pool').value = c.exempt_max_pool_size ?? 0;
    document.getElementById('rn-ex-standby-iv').value = c.exempt_standby_refresh_interval ?? '15m';

    document.getElementById('rn-blr-en').value = c.blacklist_retest_enabled ? '1' : '0';
    document.getElementById('rn-blr-h').value = c.blacklist_retest_interval_hours ?? 6;
    document.getElementById('rn-blr-conc').value = c.blacklist_retest_concurrency ?? 2;
    document.getElementById('rn-blr-timeout').value = c.blacklist_retest_timeout_secs ?? 5;

    document.getElementById('rn-proxy-hedge-en').value = (c.proxy_hedge_enabled !== false) ? '1' : '0';
    document.getElementById('rn-proxy-hedge-delay').value = c.proxy_hedge_delay_ms ?? 0;
    document.getElementById('rn-proxy-hedge-width').value = c.proxy_hedge_width ?? 3;
    document.getElementById('rn-proxy-jitter-weight').value = c.proxy_jitter_penalty_weight ?? 1.5;

    const lb = document.getElementById('rn-lists-badge');
    if (lb) lb.textContent = _rnSchemaVer < 2 ? '需 v1.6+' : ('黑 ' + (c.blacklist_count || 0) + ' / 免 ' + (c.exempt_count || 0) + ' / 观 ' + (c.force_test_count || 0));
    document.getElementById('rn-lists-synced-note').style.display = (_rnSchemaVer >= 2 && isSynced) ? '' : 'none';
    document.getElementById('rn-lists-edit').style.display = _rnStandaloneLists ? '' : 'none';
    if (_rnStandaloneLists) {
      document.getElementById('rn-list-bl').value = (c.ip_blacklist || []).join('\n');
      document.getElementById('rn-list-ex').value = (c.exempt_list || []).join('\n');
      document.getElementById('rn-list-ft').value = (c.force_test_list || []).join('\n');
    }

    document.querySelectorAll('#rn-cfg-form [data-v2]').forEach(el => {
      el.disabled = _rnSchemaVer < 2;
    });
    document.querySelectorAll('#rn-cfg-form [data-v3]').forEach(el => {
      el.disabled = _rnSchemaVer < 3;
    });
    document.querySelectorAll('#rn-cfg-form [data-v4]').forEach(el => {
      el.disabled = _rnSchemaVer < 4;
    });
    document.querySelectorAll('#rn-cfg-form [data-rf]').forEach(el => {
      const v2Blocked = el.hasAttribute('data-v2') && _rnSchemaVer < 2;
      const v3Blocked = el.hasAttribute('data-v3') && _rnSchemaVer < 3;
      const v4Blocked = el.hasAttribute('data-v4') && _rnSchemaVer < 4;
      const rfKey = el.dataset.rf;
      const legacyProbeLock = (rfKey === 'scan_probe_mode' || rfKey === 'health_probe_mode' || rfKey === 'recovery_probe_mode') && _rnManaged.has('probe_mode');
      const locked = _rnManaged.has(rfKey) || legacyProbeLock;
      el.disabled = v2Blocked || v3Blocked || v4Blocked || locked;
      el.classList.toggle('region-locked', locked);
      const field = el.closest('.field');
      if (field) {
        let tag = field.querySelector('.lock-tag');
        if (locked && !tag) {
          tag = document.createElement('span');
          tag.className = 'badge blue lock-tag';
          tag.style.marginLeft = '4px';
          tag.textContent = '地区托管';
          const lbl = field.querySelector('label');
          if (lbl) lbl.appendChild(tag);
        } else if (!locked && tag) {
          tag.remove();
        }
      }
    });
    syncRNSampleUI();

    document.getElementById('rn-raw-save-btn').disabled = _rnSchemaVer < 2;
    document.getElementById('rn-cfg-loading').style.display = 'none';
    document.getElementById('rn-cfg-form').style.display = '';
    document.getElementById('rn-save-btn').disabled = false;
  } catch (e) {
    showRNBanner('err', '请求失败：' + e);
  }
}
function splitLines(id) {
  return document.getElementById(id).value.split('\n').map(s => s.trim()).filter(Boolean);
}
async function saveRNConfig() {
  if (_rnConfigLoadedChannel !== _rnChannel) {
    showRNBanner('warn', '当前表单不是 ' + rnChannelLabel(_rnChannel) + ' 的最新配置，已为你重新加载，请确认后再保存。');
    loadRNConfig();
    return;
  }
  const splitCSV = id => document.getElementById(id).value.split(/[,\s]+/).map(s => s.trim().toUpperCase()).filter(Boolean);
  const patch = {
    enabled: document.getElementById('rn-enabled').value === '1',
    listen: document.getElementById('rn-listen').value.trim(),
    target_port: Number(document.getElementById('rn-target-port').value) || 443,
    ip_sources: splitLines('rn-ip-sources'),
    dns_enabled: document.getElementById('rn-dns-en').value === '1',
    dns_zone_id: document.getElementById('rn-dns-zone').value.trim(),
    dns_record_name: document.getElementById('rn-dns-name').value.trim(),
    dns_sync_count: Number(document.getElementById('rn-dns-count').value) || 1,
    dns_ttl: Number(document.getElementById('rn-dns-ttl').value) || 1,
    dns_token_env: document.getElementById('rn-dns-token-env').value.trim() || 'CF_API_TOKEN',
    dns_marker: document.getElementById('rn-dns-marker').value.trim(),
  };
  const setIfUnlocked = (key, val) => { if (!_rnManaged.has(key)) patch[key] = val; };
  setIfUnlocked('colos', splitCSV('rn-colos'));
  setIfUnlocked('concurrency', Number(document.getElementById('rn-concurrency').value));
  setIfUnlocked('pool_size', Number(document.getElementById('rn-pool-size').value));
  setIfUnlocked('min_healthy_count', Number(document.getElementById('rn-min-healthy').value));
  setIfUnlocked('scan_interval_enabled', document.getElementById('rn-scan-en').value === '1');
  setIfUnlocked('scan_interval', document.getElementById('rn-scan-interval').value.trim());
  setIfUnlocked('health_interval', document.getElementById('rn-health-interval').value.trim());
  setIfUnlocked('health_failures', Number(document.getElementById('rn-health-failures').value));
  setIfUnlocked('recovery_cooldown', document.getElementById('rn-rec-cooldown').value.trim());
  setIfUnlocked('recovery_successes', Number(document.getElementById('rn-rec-successes').value));
  setIfUnlocked('dial_timeout_ms', Number(document.getElementById('rn-dial-timeout').value));
  setIfUnlocked('speed_concurrency', Number(document.getElementById('rn-sp-conc').value));
  setIfUnlocked('speed_max_candidates', Number(document.getElementById('rn-sp-maxcand').value));
  if (!_rnManaged.has('speed_test_timeout_sec')) {
    patch.speed_timeout_secs = Number(document.getElementById('rn-sp-timeout').value);
    patch.speed_timeout_ms = Number(document.getElementById('rn-sp-timeout').value) * 1000;
  }
  setIfUnlocked('exclude_colos', splitCSV('rn-exclude-colos'));
  setIfUnlocked('speed_max_bytes', Number(document.getElementById('rn-sp-maxbytes').value) || 0);
  setIfUnlocked('max_latency_ms', Number(document.getElementById('rn-max-latency').value));
  setIfUnlocked('check_url', document.getElementById('rn-check-url').value.trim());
  setIfUnlocked('speed_test_enabled', document.getElementById('rn-sp-en').value === '1');
  setIfUnlocked('speed_mode', document.getElementById('rn-sp-mode').value);
  setIfUnlocked('speed_min_mbps', Number(document.getElementById('rn-sp-min').value));
  setIfUnlocked('speed_streams', Number(document.getElementById('rn-sp-streams').value));
  const warmSecs = Number(document.getElementById('rn-sp-warmup').value);
  if (!_rnManaged.has('speed_warmup_ms')) {
    patch.speed_warmup_secs = warmSecs;
    patch.speed_warmup_ms = Math.round(warmSecs * 1000);
  }
  setIfUnlocked('speed_early_stop', document.getElementById('rn-sp-early').value === '1');
  setIfUnlocked('speed_url', document.getElementById('rn-sp-url').value.trim());
  if (!_rnManaged.has('speed_token')) {
    if (document.getElementById('rn-sp-token-clear').checked) patch.clear_speed_token = true;
    else {
      const tok = document.getElementById('rn-sp-token').value.trim();
      if (tok) patch.speed_token = tok;
    }
  }
  setIfUnlocked('post_pool_enabled', document.getElementById('rn-pp-en').value === '1');
  setIfUnlocked('post_pool_min_mbps', Number(document.getElementById('rn-pp-min').value));
  setIfUnlocked('auto_blacklist', document.getElementById('rn-auto-bl').value === '1');
  setIfUnlocked('blacklist_fail_threshold', Number(document.getElementById('rn-fail-thr').value));
  setIfUnlocked('blacklist_fail_window_hours', Number(document.getElementById('rn-fail-win').value));
  setIfUnlocked('exempt_enabled', document.getElementById('rn-ex-en').value === '1');
  setIfUnlocked('exempt_max_latency_ms', Number(document.getElementById('rn-ex-lat').value));
  setIfUnlocked('blacklist_retest_enabled', document.getElementById('rn-blr-en').value === '1');
  setIfUnlocked('blacklist_retest_interval_hours', Number(document.getElementById('rn-blr-h').value));

  if (_rnSchemaVer >= 2) {
    patch.selected_profiles = Array.from(document.querySelectorAll('.rn-prof-cb:checked')).map(cb => cb.value);
    if (!_rnManaged.has('probe_mode')) {
      setIfUnlocked('scan_probe_mode', document.getElementById('rn-scan-probe').value);
      setIfUnlocked('health_probe_mode', document.getElementById('rn-health-probe').value);
      setIfUnlocked('recovery_probe_mode', document.getElementById('rn-rec-probe').value);
    }
    setIfUnlocked('scan_probe_concurrency', Number(document.getElementById('rn-scan-conc').value));
    setIfUnlocked('health_concurrency_enabled', document.getElementById('rn-health-conc-en').value === '1');
    setIfUnlocked('health_concurrency', Number(document.getElementById('rn-health-conc').value));
    setIfUnlocked('recovery_concurrency_enabled', document.getElementById('rn-rec-conc-en').value === '1');
    setIfUnlocked('recovery_concurrency', Number(document.getElementById('rn-rec-conc').value));
    if (!_rnManaged.has('latency_monitor_interval_sec')) {
      patch.latency_monitor_interval_secs = Number(document.getElementById('rn-lat-interval').value);
    }
    setIfUnlocked('max_candidates', Number(document.getElementById('rn-max-cand').value));
    setIfUnlocked('ip_sample_mode', document.getElementById('rn-sample-mode').value);
    setIfUnlocked('sample_subnet_bits', Number(document.getElementById('rn-subnet-bits').value) || 24);
    setIfUnlocked('subnet_sample_count', Number(document.getElementById('rn-subnet-cnt').value) || 1);
    setIfUnlocked('scan_unlimited_candidates', document.getElementById('rn-unlim-cand').value === '1');
    setIfUnlocked('scan_tcp_timeout_ms', Number(document.getElementById('rn-tcp-timeout').value) || 0);
    setIfUnlocked('scan_full_probe', document.getElementById('rn-full-probe').value === '1');
    setIfUnlocked('max_ips_per_subnet', Number(document.getElementById('rn-max-per-sub').value) || 0);
    setIfUnlocked('availability_check_enabled', document.getElementById('rn-avail-en').value === '1');
    setIfUnlocked('expected_status', Number(document.getElementById('rn-expected-status').value));
    setIfUnlocked('valid_ip_count', Number(document.getElementById('rn-valid-cnt').value));
    if (!_rnManaged.has('post_pool_timeout_sec')) {
      patch.post_pool_timeout_secs = Number(document.getElementById('rn-pp-timeout').value);
    }
    setIfUnlocked('exempt_direct_pool_enabled', document.getElementById('rn-ex-direct').value === '1');
    setIfUnlocked('exempt_latency_filter_enabled', document.getElementById('rn-ex-lat-en').value === '1');
    setIfUnlocked('exempt_probe_mode', document.getElementById('rn-ex-probe').value);
    setIfUnlocked('exempt_latency_concurrency', Number(document.getElementById('rn-ex-conc').value));
    setIfUnlocked('exempt_recovery_evict_enabled', document.getElementById('rn-ex-evict').value === '1');
    setIfUnlocked('exempt_recovery_window_hours', Number(document.getElementById('rn-ex-win').value));
    setIfUnlocked('exempt_recovery_max_ratio', Number(document.getElementById('rn-ex-ratio').value));
    setIfUnlocked('exempt_recovery_min_samples', Number(document.getElementById('rn-ex-samples').value));
    setIfUnlocked('exempt_max_pool_size', Number(document.getElementById('rn-ex-max-pool').value) || 0);
    setIfUnlocked('exempt_standby_refresh_interval', (document.getElementById('rn-ex-standby-iv').value || '').trim() || '0s');
    setIfUnlocked('blacklist_retest_concurrency', Number(document.getElementById('rn-blr-conc').value));
    if (!_rnManaged.has('blacklist_retest_timeout_sec')) {
      patch.blacklist_retest_timeout_secs = Number(document.getElementById('rn-blr-timeout').value);
    }
    if (_rnStandaloneLists) {
      patch.ip_blacklist = splitLines('rn-list-bl');
      patch.exempt_list = splitLines('rn-list-ex');
      patch.force_test_list = splitLines('rn-list-ft');
    }
  } else if (!_rnManaged.has('probe_mode')) {
    patch.probe_mode = document.getElementById('rn-scan-probe').value;
  }
  if (_rnSchemaVer >= 3 && !_rnManaged.has('health_latency_multiplier')) {
    patch.health_latency_multiplier = Number(document.getElementById('rn-health-lat-mult').value);
  }
  if (_rnSchemaVer >= 4) {
    setIfUnlocked('proxy_hedge_enabled', document.getElementById('rn-proxy-hedge-en').value === '1');
    setIfUnlocked('proxy_hedge_delay_ms', Number(document.getElementById('rn-proxy-hedge-delay').value));
    setIfUnlocked('proxy_hedge_width', Number(document.getElementById('rn-proxy-hedge-width').value));
    setIfUnlocked('proxy_jitter_penalty_weight', Number(document.getElementById('rn-proxy-jitter-weight').value));
  }

  const btn = document.getElementById('rn-save-btn');
  btn.disabled = true;
  try {
    const d = await adminNodeRPC(
      { action: 'set_config', node_id: _rnNodeID, channel: _rnChannel, patch },
      '/hub/node/remote_config',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: _rnNodeID, channel: _rnChannel, patch })
      }
    );
    if (!d.ok) showRNBanner('err', '保存失败：' + (d.error || '未知错误'));
    else {
      showRNBanner('ok', (d.data && d.data.message) || '配置已保存并生效');
      const savedCfg = d.data && d.data.config;
      if (savedCfg) {
        _rnChannelEnabled = savedCfg.enabled !== false;
        const chBtn = document.getElementById('rn-btn-ch-enable');
        if (chBtn) chBtn.textContent = _rnChannelEnabled ? '停用本通道' : '启用本通道';
        const dnsBadge = document.getElementById('rn-dns-badge');
        if (dnsBadge) dnsBadge.textContent = savedCfg.dns_enabled ? (savedCfg.dns_synced ? '已同步' : ('未同步' + (savedCfg.dns_last_error ? ' · ' + savedCfg.dns_last_error : ''))) : '未启用';
        const dnsIPs = document.getElementById('rn-dns-ips');
        if (dnsIPs) dnsIPs.textContent = (savedCfg.dns_synced_ips && savedCfg.dns_synced_ips.length) ? ('已同步 IP: ' + savedCfg.dns_synced_ips.join(', ')) : '';
      }
      _rnRawLoaded = false;
    }
  } catch (e) {
    showRNBanner('err', '保存请求失败：' + e);
  } finally {
    btn.disabled = false;
  }
}
async function loadRNRawConfig() {
  const ta = document.getElementById('rn-raw-json');
  if (_rnSchemaVer < 2) {
    ta.value = '需将节点升级至 v1.6.0 后支持远程编辑原始 config.json。';
    return;
  }
  ta.value = '正在读取 /etc/cfnat/config.json ...';
  try {
    const d = await adminNodeRPC(
      { action: 'get_config_file', node_id: _rnNodeID },
      '/hub/node/remote_config_file?node_id=' + encodeURIComponent(_rnNodeID)
    );
    if (!d.ok) { showRNBanner('err', '读取原始配置失败：' + (d.error || '未知错误')); ta.value = ''; return; }
    ta.value = (d.data && d.data.config_json) || '';
    _rnRawLoaded = true;
  } catch (e) {
    showRNBanner('err', '读取原始配置失败：' + e);
  }
}
async function saveRNRawConfig() {
  const ta = document.getElementById('rn-raw-json');
  const btn = document.getElementById('rn-raw-save-btn');
  btn.disabled = true;
  try {
    const d = await adminNodeRPC(
      { action: 'set_config_file', node_id: _rnNodeID, config_json: ta.value },
      '/hub/node/remote_config_file',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: _rnNodeID, config_json: ta.value })
      }
    );
    if (!d.ok) showRNBanner('err', '保存原始配置失败：' + (d.error || '未知错误'));
    else {
      if (d.data && d.data.config_json) ta.value = d.data.config_json;
      showRNBanner('ok', (d.data && d.data.message) || '配置文件已保存生效');
      loadRNConfig();
    }
  } catch (e) {
    showRNBanner('err', '保存原始配置请求失败：' + e);
  } finally {
    btn.disabled = false;
  }
}
function ipCopyHTML(ip) {
  const s = escHTML(ip);
  return '<code>' + s + '</code> <button type="button" class="ghost sm copy-ip-btn" data-copy-ip="' + s + '" style="padding:2px 6px;font-size:11px;line-height:1.3;">复制</button>';
}
function renderRNRuntime(rt) {
  if (!rt) return;
  if (rt.channels) renderRNChannelPills(rt.channels);
  if (rt.channel && rt.channel !== _rnChannel) return;
  const pauseBtn = document.getElementById('rn-btn-pause');
  if (pauseBtn) pauseBtn.textContent = rt.scan_paused ? '恢复扫描' : '暂停扫描';
  const proxyBtn = document.getElementById('rn-btn-proxy');
  if (proxyBtn) proxyBtn.textContent = rt.proxy_enabled ? '暂停转发' : '恢复转发';

  const primHTML = rt.primary_ip ? ipCopyHTML(rt.primary_ip) : '-';
  const targets = rt.targets || [];
  const recovery = rt.recovery || [];
  const targetsTotal = rt.targets_total != null ? rt.targets_total : targets.length;
  const recTotal = rt.recovery_count != null ? rt.recovery_count : recovery.length;

  const ps = rt.proxy_stats || null;
  const hedgeSub = ps
    ? ('抢跑胜出 ' + (ps.hedge_wins || 0) + ' / 触发 ' + (ps.hedge_started || 0) + ' / 总拨号 ' + (ps.total_dials || 0))
    : ('最大延迟：' + escHTML(rt.max_latency || '-'));
  document.getElementById('rn-rt-summary').innerHTML =
    '<div class="card"><div class="k">节点状态</div><div class="v">' + escHTML(rt.status || '-') + '</div><div class="s">' + (rt.proxy_enabled ? '转发中' : '转发暂停') + ' · ' + (rt.scan_paused ? '扫描暂停' : '扫描正常') + '</div></div>' +
    '<div class="card"><div class="k">主用 IP</div><div class="v" style="font-size:15px;display:flex;align-items:center;gap:6px;flex-wrap:wrap;">' + primHTML + '</div><div class="s">监听：' + escHTML(rt.listen || '-') + '</div></div>' +
    '<div class="card"><div class="k">健康目标 / 冷却</div><div class="v">' + escHTML(targetsTotal) + ' / ' + escHTML(recTotal) + '</div><div class="s">' + hedgeSub + '</div></div>';

  const progBox = document.getElementById('rn-rt-progress');
  if (progBox) {
    const parts = [];
    const sc = rt.scan || {};
    if (sc.in_progress || sc.status === 'scanning' || sc.running) {
      const total = sc.total || sc.candidates || 0;
      const done = sc.checked || sc.tested || sc.completed || 0;
      const pct = total > 0 ? Math.min(100, Math.round(done * 100 / total)) : 0;
      parts.push('<div><strong>扫描进行中：</strong>' + escHTML(sc.stage || sc.phase || '筛选中') + (total ? '（' + done + '/' + total + '，' + pct + '%）' : '') + '</div>' + (total ? '<div class="pbar"><div class="pbar-fill" style="width:' + pct + '%"></div></div>' : ''));
    }
    const pp = rt.post_pool_speed || {};
    if (pp.in_progress) {
      const pct = pp.total > 0 ? Math.min(100, Math.round((pp.checked || 0) * 100 / pp.total)) : 0;
      const curInfo = pp.current_ip ? (' · 当前：' + escHTML(pp.current_ip)) : '';
      const spdInfo = pp.last_speed_mbps ? (' · 上个：' + Number(pp.last_speed_mbps).toFixed(2) + ' MB/s') : '';
      parts.push('<div style="margin-top:' + (parts.length ? '6px' : '0') + ';"><strong>入池后测速中：</strong>' + (pp.checked || 0) + '/' + (pp.total || 0) + '（剔除 ' + (pp.removed || 0) + '，跳过 ' + (pp.skipped || 0) + '）' + curInfo + spdInfo + '</div><div class="pbar"><div class="pbar-fill" style="width:' + pct + '%"></div></div>');
    }
    if (parts.length) { progBox.style.display = ''; progBox.innerHTML = parts.join(''); }
    else { progBox.style.display = 'none'; progBox.innerHTML = ''; }
  }

  const rtTitle = document.getElementById('rn-rt-title');
  if (rtTitle) rtTitle.textContent = '健康转发池 (' + targets.length + ')';
  const rtWrap = document.getElementById('rn-rt-table-wrap');
  const prevRTScroll = rtWrap ? rtWrap.scrollTop : 0;
  const tb = document.getElementById('rn-rt-tbody');
  let rtRows = '';
  for (let i = 0; i < targets.length; i++) {
    const t = targets[i];
    const sp = t.speed_mbps ? Number(t.speed_mbps).toFixed(2) + ' MB/s' : '-';
    let latHTML = escHTML(t.latency_ms ? t.latency_ms + ' ms' : '-');
    if (t.latency_ms && (t.handshake_ms || t.jitter_ms || t.score_ms)) {
      const extras = [];
      if (t.handshake_ms) extras.push('握手 ' + t.handshake_ms + 'ms');
      if (t.jitter_ms) extras.push('抖动 ' + t.jitter_ms + 'ms');
      if (t.score_ms) extras.push('评分 ' + t.score_ms);
      latHTML += ' <span class="small" style="color:var(--muted);white-space:nowrap;">(' + escHTML(extras.join(' · ')) + ')</span>';
    }
    rtRows += '<tr><td style="white-space:nowrap;">' + ipCopyHTML(t.ip) + '</td><td>' + escHTML(t.status || '-') + '</td><td>' + latHTML + '</td><td>' + escHTML(sp) + '</td><td>' + escHTML(t.colo || '-') + '</td></tr>';
  }
  tb.innerHTML = rtRows || '<tr><td colspan="5" class="small">暂无健康目标</td></tr>';
  if (rtWrap) rtWrap.scrollTop = prevRTScroll;

  const recBadge = document.getElementById('rn-rec-badge');
  if (recBadge) recBadge.textContent = String(recTotal);
  const recWrap = document.getElementById('rn-rec-table-wrap');
  const prevRecScroll = recWrap ? recWrap.scrollTop : 0;
  const rtb = document.getElementById('rn-rec-tbody');
  if (rtb) {
    let recRows = '';
    for (let i = 0; i < recovery.length; i++) {
      const r = recovery[i];
      const errOrAt = r.last_error || (r.checked_at ? String(r.checked_at).replace('T', ' ').slice(0, 19) : '-');
      recRows += '<tr><td style="white-space:nowrap;">' + ipCopyHTML(r.ip) + '</td><td>' + escHTML(r.status || 'cooling') + '</td><td>' + escHTML(r.latency_ms ? r.latency_ms + ' ms' : '-') + '</td><td class="small">' + escHTML(errOrAt) + '</td></tr>';
    }
    rtb.innerHTML = recRows || '<tr><td colspan="4" class="small">冷却恢复池为空</td></tr>';
    if (recWrap) recWrap.scrollTop = prevRecScroll;
  }
}
function renderRNLogsPush(p) {
  if (!p) return;
  const pre = document.getElementById('rn-logs-pre');
  if (!pre) return;
  const lines = p.lines || [];
  if (p.reset) {
    _rnLogLines = lines.slice(-500);
  } else {
    for (let i = 0; i < lines.length; i++) _rnLogLines.push(lines[i]);
    if (_rnLogLines.length > 500) _rnLogLines = _rnLogLines.slice(-500);
  }
  const prevScroll = pre.scrollTop;
  pre.textContent = _rnLogLines.join('\n') || '暂无日志';
  if (_rnLogAutoScroll) pre.scrollTop = pre.scrollHeight;
  else pre.scrollTop = prevScroll;
}
async function loadRNRuntime() {
  const reqCh = _rnChannel;
  const reqLogCh = _rnLogMode === 'system' ? 'system' : reqCh;
  try {
    const d = await adminNodeRPC(
      { action: 'get_runtime', node_id: _rnNodeID, channel: reqCh, log_channel: reqLogCh },
      '/hub/node/remote_runtime?node_id=' + encodeURIComponent(_rnNodeID) + '&channel=' + encodeURIComponent(reqCh) + '&log_channel=' + encodeURIComponent(reqLogCh)
    );
    if (!d.ok) { showRNBanner('err', '读取运行状态失败：' + (d.error || '未知错误')); return; }
    const rt = d.data || {};
    if (reqCh !== _rnChannel) return;
    renderRNRuntime(rt);
    if (rt.logs && reqLogCh === (_rnLogMode === 'system' ? 'system' : _rnChannel)) {
      _rnLogLines = rt.logs.slice(-500);
      renderRNLogsPush({ lines: _rnLogLines, reset: true });
    }
  } catch (e) {
    showRNBanner('err', '加载运行状态失败：' + e);
  }
}
async function rnAction(action) {
  try {
    const d = await adminNodeRPC(
      { action: 'action', node_id: _rnNodeID, channel: _rnChannel, op: action },
      '/hub/node/remote_action',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: _rnNodeID, channel: _rnChannel, action })
      }
    );
    if (!d.ok) showRNBanner('err', '操作失败：' + (d.error || '未知错误'));
    else {
      showRNBanner('ok', (d.data && d.data.message) || '指令已下发');
      if (action === 'sync_dns' && d.data && d.data.dns) {
        const dns = d.data.dns;
        const dnsBadge = document.getElementById('rn-dns-badge');
        if (dnsBadge) dnsBadge.textContent = dns.synced ? '已同步' : ('未同步' + (dns.last_error ? ' · ' + dns.last_error : ''));
        const dnsIPs = document.getElementById('rn-dns-ips');
        if (dnsIPs) dnsIPs.textContent = (dns.synced_ips && dns.synced_ips.length) ? ('已同步 IP: ' + dns.synced_ips.join(', ')) : '';
      }
      if (!_rnLiveCapable || !_adminWS || _adminWS.readyState !== WebSocket.OPEN) {
        setTimeout(loadRNRuntime, 800);
      }
    }
  } catch (e) {
    showRNBanner('err', '操作请求失败：' + e);
  }
}
const _otaAutoHideTimers = {};
function clearNodeOTATimer(nodeID) {
  if (_otaAutoHideTimers[nodeID]) {
    clearTimeout(_otaAutoHideTimers[nodeID]);
    delete _otaAutoHideTimers[nodeID];
  }
}
function scheduleNodeOTAAutoHide(otaEl, nodeID, expMS) {
  clearNodeOTATimer(nodeID);
  const remain = expMS - Date.now();
  if (remain <= 0) {
    otaEl.style.display = 'none';
    otaEl.removeAttribute('data-ota-expires-at');
    return false;
  }
  otaEl.setAttribute('data-ota-expires-at', String(expMS));
  _otaAutoHideTimers[nodeID] = setTimeout(() => {
    delete _otaAutoHideTimers[nodeID];
    otaEl.style.display = 'none';
    otaEl.removeAttribute('data-ota-expires-at');
  }, remain);
  return true;
}
async function dismissNodeOTA(nodeID) {
  clearNodeOTATimer(nodeID);
  const row = document.querySelector('[data-node-live="' + CSS.escape(nodeID) + '"]');
  const ota = row ? row.querySelector('[data-nm="ota"]') : null;
  try {
    const resp = await fetch('/hub/ota/dismiss', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json', 'X-Requested-With': 'fetch' },
      body: 'node_id=' + encodeURIComponent(nodeID)
    });
    const d = await resp.json();
    if (!resp.ok || !d.ok) {
      showToast('error', (d && d.error) || '清除 OTA 提示失败');
      return;
    }
    if (ota) {
      ota.style.display = 'none';
      ota.innerHTML = '';
      ota.removeAttribute('data-ota-expires-at');
    }
  } catch (e) {
    showToast('error', '清除 OTA 提示失败：' + e);
  }
}
function renderNodeOTAEl(ota, nodeID, n) {
  if (!ota) return;
  clearNodeOTATimer(nodeID);
  if (!n.update_stage) {
    ota.style.display = 'none';
    ota.innerHTML = '';
    ota.removeAttribute('data-ota-expires-at');
    return;
  }
  const dismissHTML = ' <button type="button" onclick="dismissNodeOTA(' + escHTML(JSON.stringify(nodeID)) + ')" title="清除提示" style="border:0;background:transparent;color:var(--muted);cursor:pointer;font-size:13px;line-height:1;padding:0 3px;font-weight:700;">×</button>';
  if (n.update_stage === 'success') {
    const expMS = n.update_updated_at_unix ? (n.update_updated_at_unix * 1000 + 180000) : 0;
    if (expMS && !scheduleNodeOTAAutoHide(ota, nodeID, expMS)) return;
    const tv = n.update_target_version || n.version || '';
    ota.style.display = '';
    ota.innerHTML = '<span class="badge on">OTA 成功</span> 已升级至 ' + escHTML(tv) + dismissHTML;
    return;
  }
  ota.removeAttribute('data-ota-expires-at');
  if (n.update_stage === 'failed') {
    ota.style.display = '';
    ota.innerHTML = '<span class="badge off">OTA 失败' + (n.update_target_version ? ' ' + escHTML(n.update_target_version) : '') + '</span> ' + escHTML(n.update_message || '') + dismissHTML;
    return;
  }
  const retryTag = (n.update_retry_attempt > 0 && n.update_retry_max > 0) ? ' · 重试 ' + n.update_retry_attempt + '/' + n.update_retry_max : '';
  ota.style.display = '';
  ota.innerHTML = '<span class="badge warn">OTA:' + escHTML(n.update_stage_label || n.update_stage) + (n.update_target_version ? ' ' + escHTML(n.update_target_version) : '') + escHTML(retryTag) + '</span> ' + escHTML(n.update_message || '');
}
function initOTAAutoHideTimers() {
  document.querySelectorAll('[data-node-live]').forEach(row => {
    const nodeID = row.getAttribute('data-node-live');
    const ota = row.querySelector('[data-nm="ota"][data-ota-expires-at]');
    if (!nodeID || !ota) return;
    const expMS = parseInt(ota.getAttribute('data-ota-expires-at') || '0', 10);
    if (expMS > 0) scheduleNodeOTAAutoHide(ota, nodeID, expMS);
  });
}
function syncRNSampleUI() {
  const mode = (document.getElementById('rn-sample-mode') || {}).value || 'prefix_balanced';
  const unlim = (document.getElementById('rn-unlim-cand') || {}).value === '1';
  const bitsEl = document.getElementById('rn-subnet-bits');
  const cntEl = document.getElementById('rn-subnet-cnt');
  const maxEl = document.getElementById('rn-max-cand');
  const v2Blocked = _rnSchemaVer < 2;
  if (bitsEl) bitsEl.disabled = v2Blocked || _rnManaged.has('sample_subnet_bits') || (mode !== 'per_subnet');
  if (cntEl) cntEl.disabled = v2Blocked || _rnManaged.has('subnet_sample_count') || (mode !== 'per_subnet');
  if (maxEl) maxEl.disabled = v2Blocked || unlim;
}

function escHTML(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

// Real-time Admin WebSocket (/ws/admin) with auto-reconnect and surgical DOM updates.
function showToast(level, msg, ts) {
  const wrap = document.getElementById('live-toasts');
  if (!wrap) return;
  const div = document.createElement('div');
  div.className = 'toast ' + (level || 'info');
  div.textContent = (ts ? '[' + ts + '] ' : '') + msg;
  wrap.appendChild(div);
  setTimeout(() => div.remove(), 6500);
}
function setText(id, val) {
  const el = document.getElementById(id);
  if (el && el.textContent !== String(val)) el.textContent = val;
}
function applyAdminSnapshot(s) {
  if (!s) return;
  const c = s.counts || {};
  setText('nav-cnt-profiles', c.profiles_count ?? 0);
  setText('nav-cnt-nodes', (c.online_nodes ?? 0) + '/' + (c.total_nodes ?? 0));
  setText('nav-cnt-lists', c.lists_total ?? 0);

  // Overview cards
  setText('ov-fetch-state', s.fetch_label || '-');
  setText('ov-fetch-last', '最近成功：' + ((s.fetch && s.fetch.last_success_at) || '-'));
  setText('ov-prof-cnt', (c.profiles_count ?? 0) + ' / ' + (c.shared_profiles ?? 0));
  setText('ov-ip-sum', '总 IP 数：' + (c.ip_sum ?? 0));
  setText('ov-node-cnt', (c.online_nodes ?? 0) + ' / ' + (c.total_nodes ?? 0));
  setText('ov-region-cnt', c.region_groups ?? 0);
  setText('ov-lists-sub', '黑 ' + (c.bl_total ?? 0) + ' · 不免测 ' + (c.ft_total ?? 0) + ' · 免测 ' + (c.ex_total ?? 0));
  const errBox = document.getElementById('ov-fetch-err-wrap');
  const errPre = document.getElementById('ov-fetch-err');
  if (errBox && errPre) {
    const errText = (s.fetch && s.fetch.last_error) || '';
    errBox.style.display = errText ? '' : 'none';
    if (errText) errPre.textContent = errText;
  }

  // Profiles live banners & rows (never touch open dialogs!)
  const fb = document.getElementById('live-fetch-banner');
  if (fb) {
    if (s.fetch && s.fetch.state === 'running') {
      fb.style.display = '';
      fb.innerHTML = '<strong>Shodan 获取中：</strong>' + escHTML(s.fetch.active_profile || '-') + ' · 正在请求 API...';
    } else if (s.fetch && s.fetch.state === 'error' && s.fetch.last_error) {
      fb.style.display = '';
      fb.innerHTML = '<strong style="color:var(--danger);">Shodan 最近错误：</strong>' + escHTML(s.fetch.last_error);
    } else {
      fb.style.display = 'none';
    }
  }
  const vb = document.getElementById('live-verify-banner');
  if (vb) {
    const v = s.verify || {};
    if (v.running) {
      const pct = v.total ? Math.round(v.checked * 100 / v.total) : 0;
      const q = (v.queued && v.queued.length) ? ' · 排队：' + v.queued.join(', ') : '';
      vb.style.display = '';
      vb.innerHTML = '<div><strong>CDN 预清洗进行中：</strong>' + escHTML(v.profile) + '（' + v.checked + '/' + v.total + '，合格 ' + v.passed + '，' + pct + '%）' + escHTML(q) + '</div><div class="pbar"><div class="pbar-fill" style="width:' + pct + '%"></div></div>';
    } else {
      vb.style.display = 'none';
    }
  }
  if (s.profiles) {
    Object.values(s.profiles).forEach(p => {
      const row = document.querySelector('[data-profile-live="' + CSS.escape(p.name) + '"]');
      if (!row) return;
      const meta = row.querySelector('[data-pm="meta"]');
      if (meta) meta.textContent = '最新：' + (p.last_success_at || '-') + ' · IP：' + p.unique_ips_written + ' · Shodan：' + p.reported_total + ' · 下载：' + (meta.dataset.dl || '-');
      const vl = row.querySelector('[data-pm="verify"]');
      if (vl && p.last_verify_at) {
        const pct = p.last_verify_raw > 0 ? Math.floor(p.last_verify_passed * 100 / p.last_verify_raw) : 0;
        const colo = p.last_verify_top_colos ? ' · ' + p.last_verify_top_colos : '';
        vl.style.display = '';
        vl.innerHTML = '<strong>最近验证：</strong>原始 ' + p.last_verify_raw + ' → 合格 ' + p.last_verify_passed + ' (' + pct + '%) · 反代 ' + p.last_verify_proxy_count + ' / 官方 ' + p.last_verify_official_count + escHTML(colo) + ' · ' + escHTML(p.last_verify_at);
      }
      const vw = row.querySelector('[data-pm="warn"]');
      if (vw) {
        vw.style.display = p.last_verify_warning ? '' : 'none';
        vw.textContent = p.last_verify_warning ? '⚠ ' + p.last_verify_warning : '';
      }
    });
  }

  // Nodes live rows
  (s.nodes || []).forEach(n => {
    const row = document.querySelector('[data-node-live="' + CSS.escape(n.node_id) + '"]');
    if (!row) return;
    const sb = row.querySelector('[data-nm="status"]');
    if (sb) {
      if (!n.enabled) { sb.className = 'badge off'; sb.textContent = '已禁用'; }
      else if (n.online) { sb.className = 'badge on'; sb.textContent = '在线'; }
      else { sb.className = 'badge'; sb.textContent = '离线'; }
    }
    const ls = row.querySelector('[data-nm="seen"]');
    if (ls) ls.textContent = n.last_seen_at || '-';
    const verEl = row.querySelector('[data-nm="ver"]');
    if (verEl) {
      if (n.version) {
        verEl.textContent = n.version;
        verEl.style.display = '';
      }
      if (n.last_ota_success_tooltip) verEl.title = n.last_ota_success_tooltip;
      else verEl.removeAttribute('title');
    }
    const ota = row.querySelector('[data-nm="ota"]');
    if (ota) renderNodeOTAEl(ota, n.node_id, n);
    const cancelBtn = row.querySelector('[data-nm="cancel-retry"]');
    if (cancelBtn) {
      cancelBtn.style.display = (n.update_retry_state === 'waiting_retry' || n.update_retry_state === 'waiting_online') ? 'inline-block' : 'none';
    }
    const oa = row.querySelector('[data-nm="online-actions"]');
    if (oa) oa.style.display = (n.enabled && n.online) ? 'inline-flex' : 'none';
    const cm = row.querySelector('[data-nm="channels-meta"]');
    if (cm) cm.innerHTML = renderNodeChannelMetaJS(n);
    const rpv = row.querySelector('[data-nm="rp"]');
    if (rpv) {
      const rp = renderNodeRegionPolicyJS(n);
      rpv.style.display = rp.show ? '' : 'none';
      rpv.innerHTML = rp.html;
    }
  });

  // Regions live summary badges & channel filter totals
  const chTotals = { all: 0, cloudflare: 0, cloudfront: 0, cloudfront_v6: 0, gcore: 0 };
  (s.regions || []).forEach(r => {
    const ch = r.channel || (r.key && r.key.endsWith('::cloudfront_v6') ? 'cloudfront_v6' : (r.key && r.key.endsWith('::cloudfront') ? 'cloudfront' : (r.key && r.key.endsWith('::gcore') ? 'gcore' : 'cloudflare')));
    const total = (r.bl || 0) + (r.ft || 0) + (r.ex || 0);
    chTotals.all += total;
    if (chTotals[ch] !== undefined) chTotals[ch] += total;
    const det = document.querySelector('[data-region-live="' + CSS.escape(r.key) + '"]');
    if (!det) return;
    const bl = det.querySelector('[data-rm="bl"]'); if (bl) bl.textContent = '黑名单 ' + r.bl;
    const ft = det.querySelector('[data-rm="ft"]'); if (ft) ft.textContent = '不免测 ' + r.ft;
    const ex = det.querySelector('[data-rm="ex"]'); if (ex) ex.textContent = '免测 ' + r.ex;
    const ver = det.querySelector('[data-rm="ver"]');
    if (ver) ver.textContent = (r.virtual && !r.version) ? '暂无数据' : ('v' + r.version);
  });
  Object.keys(chTotals).forEach(ch => {
    const badge = document.querySelector('[data-lc="' + ch + '"]');
    if (badge) badge.textContent = chTotals[ch];
  });
}

function fmtMBpsJS(v) {
  return String(Math.round(v * 100) / 100) + ' MB/s';
}
function shortChLabelJS(ch) {
  return ch === 'cloudfront_v6' ? 'AWS6' : (ch === 'cloudfront' ? 'AWS' : (ch === 'gcore' ? 'Gcore' : 'CF'));
}
function renderNodeChannelMetaJS(n) {
  const cm = n.channel_meta || null;
  const order = ['cloudflare', 'cloudfront', 'cloudfront_v6', 'gcore'];
  const pills = [];
  order.forEach(ch => {
    let meta = cm && cm[ch];
    if (!meta) {
      if (ch === 'cloudflare') {
        meta = {
          enabled: true,
          speed_test_enabled: !!(n.speed_mode || n.speed_streams > 0),
          post_pool_enabled: n.min_mbps > 0,
          min_mbps: n.min_mbps || 0,
          speed_mode: n.speed_mode || '',
          speed_streams: n.speed_streams || 0
        };
      } else {
        return;
      }
    }
    const label = shortChLabelJS(ch);
    if (!meta.enabled) {
      pills.push('<span class="badge" style="opacity:.65;font-weight:500;">' + escHTML(label) + ' 停用</span>');
      return;
    }
    if (!meta.post_pool_enabled && !meta.speed_test_enabled) {
      pills.push('<span class="badge" style="font-weight:500;">' + escHTML(label) + ' 未开测速</span>');
      return;
    }
    const parts = [];
    if (meta.post_pool_enabled && meta.min_mbps > 0) parts.push(fmtMBpsJS(meta.min_mbps));
    else if (meta.post_pool_enabled) parts.push('0 MB/s');
    else parts.push('仅预筛');
    const sm = (meta.speed_mode || 'HTTP').toUpperCase();
    const ss = meta.speed_streams > 0 ? meta.speed_streams : 1;
    parts.push(sm + '·' + ss + '流');
    pills.push('<span class="badge blue" style="font-weight:500;">' + escHTML(label + ' ' + parts.join('·')) + '</span>');
  });
  return pills.join('');
}
function renderNodeRegionPolicyJS(n) {
  const order = ['cloudflare', 'cloudfront', 'cloudfront_v6', 'gcore'];
  const okParts = [];
  const errParts = [];
  order.forEach(ch => {
    const label = shortChLabelJS(ch);
    let errMsg = (n.region_policy_errors && n.region_policy_errors[ch]) || '';
    if (!errMsg && ch === 'cloudflare') errMsg = n.region_policy_error || '';
    if (errMsg) {
      errParts.push('<span style="color:var(--danger);">' + escHTML(label + ' 失败：' + errMsg) + '</span>');
      return;
    }
    let ver = (n.region_policy_versions && n.region_policy_versions[ch]) || 0;
    if (!ver && ch === 'cloudflare') ver = n.region_policy_version || 0;
    if (ver > 0) okParts.push(escHTML(label + ' v' + ver));
  });
  const all = [];
  if (okParts.length) all.push('<span style="color:var(--muted);">策略：' + okParts.join(' · ') + '</span>');
  errParts.forEach(e => all.push(e));
  return { show: all.length > 0, html: all.join(' · ') };
}

(function initListsChannelFilter() {
  const bar = document.getElementById('lists-ch-bar');
  if (!bar) return;
  const openReg = bar.dataset.openRegion || '';
  const hasSearch = bar.dataset.searchActive === '1';
  const emptyHint = document.getElementById('lists-ch-empty');
  const chFromKey = (k) => {
    if (k.endsWith('::cloudfront_v6')) return 'cloudfront_v6';
    if (k.endsWith('::cloudfront')) return 'cloudfront';
    if (k.endsWith('::gcore')) return 'gcore';
    return 'cloudflare';
  };
  let cur = 'all';
  if (openReg) {
    cur = chFromKey(openReg);
  } else if (hasSearch) {
    cur = 'all';
  } else {
    try { cur = localStorage.getItem('cfnat_lists_ch') || 'all'; } catch {}
  }
  if (!['all', 'cloudflare', 'cloudfront', 'cloudfront_v6', 'gcore'].includes(cur)) cur = 'all';

  function apply(ch, persist) {
    cur = ch;
    if (persist) { try { localStorage.setItem('cfnat_lists_ch', ch); } catch {} }
    bar.querySelectorAll('[data-lists-ch]').forEach(btn => {
      const active = btn.dataset.listsCh === ch;
      btn.className = active ? 'sm' : 'ghost sm';
    });
    let visible = 0;
    document.querySelectorAll('details.region-group').forEach(det => {
      const show = (ch === 'all' || det.dataset.regionCh === ch);
      det.style.display = show ? '' : 'none';
      if (show) visible++;
    });
    if (emptyHint) emptyHint.style.display = visible === 0 ? '' : 'none';
  }

  bar.querySelectorAll('[data-lists-ch]').forEach(btn => {
    btn.addEventListener('click', () => apply(btn.dataset.listsCh, true));
  });
  apply(cur, false);
})();

(function initAdminWS() {
  const pill = document.getElementById('ws-live-pill');
  let retryDelay = 1000;
  let hbTimer = null;
  let pongTimer = null;
  function stopHB() {
    if (hbTimer) { clearInterval(hbTimer); hbTimer = null; }
    if (pongTimer) { clearTimeout(pongTimer); pongTimer = null; }
  }
  function connect() {
    const proto = window.location.protocol === 'https:' ? 'wss://' : 'ws://';
    let ws;
    try { ws = new WebSocket(proto + window.location.host + '/ws/admin'); } catch { schedule(); return; }
    ws.onopen = () => {
      retryDelay = 1000;
      _adminWS = ws;
      if (pill) { pill.className = 'badge on'; pill.textContent = '● 实时已连接'; }
      syncRNWatch();
      stopHB();
      hbTimer = setInterval(() => {
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        try { ws.send(JSON.stringify({ type: 'ping' })); } catch { try { ws.close(); } catch {} return; }
        if (pongTimer) clearTimeout(pongTimer);
        pongTimer = setTimeout(() => { try { ws.close(); } catch {} }, 10000);
      }, 20000);
    };
    ws.onmessage = (ev) => {
      if (pongTimer) { clearTimeout(pongTimer); pongTimer = null; }
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'pong') return;
        if (msg.type === 'snapshot') applyAdminSnapshot(msg.data);
        else if (msg.type === 'alert' && msg.data) showToast(msg.data.level, msg.data.message, msg.data.time);
        else if (msg.type === 'watch_status' && msg.node_id === _rnNodeID) {
          _rnLiveCapable = !!msg.live_capable;
          if (!msg.online) {
            setRNLivePill('warn', '○ 节点离线，等待重连...');
          } else if (!msg.live_capable) {
            setRNLivePill('', '静态快照 (需节点 v1.7+)');
            if (_rnActiveTab === 'rt' || _rnActiveTab === 'logs') loadRNRuntime();
          } else {
            setRNLivePill('on', '● 实时推送中');
          }
        }
        else if (msg.type === 'node_channels' && msg.node_id === _rnNodeID) {
          renderRNChannelPills(msg.channels);
        }
        else if (msg.type === 'node_runtime' && msg.node_id === _rnNodeID) {
          if (msg.channels) renderRNChannelPills(msg.channels);
          if (!msg.channel || msg.channel === _rnChannel) renderRNRuntime(msg.data);
        }
        else if (msg.type === 'node_logs' && msg.node_id === _rnNodeID) {
          const expectedLogCh = _rnLogMode === 'system' ? 'system' : _rnChannel;
          if (!msg.channel || msg.channel === expectedLogCh) renderRNLogsPush(msg.data);
        }
        else if (msg.type === 'rpc_response' && msg.request_id && _adminRPCPending.has(msg.request_id)) {
          const entry = _adminRPCPending.get(msg.request_id);
          _adminRPCPending.delete(msg.request_id);
          clearTimeout(entry.timer);
          entry.resolve({ ok: !!msg.ok, data: msg.data, error: msg.error || '' });
        }
      } catch {}
    };
    ws.onclose = () => {
      stopHB();
      if (_adminWS === ws) _adminWS = null;
      _adminRPCPending.forEach((entry) => {
        clearTimeout(entry.timer);
        entry.reject(new Error('ws_closed'));
      });
      _adminRPCPending.clear();
      if (pill) { pill.className = 'badge warn'; pill.textContent = '○ 重连中'; }
      schedule();
    };
    ws.onerror = () => { try { ws.close(); } catch {} };
  }
  function schedule() {
    setTimeout(connect, retryDelay);
    retryDelay = Math.min(retryDelay * 2, 15000);
  }
  initOTAAutoHideTimers();
  connect();
})();
</script>`)
}
