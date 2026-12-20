package region

import "testing"

func TestRegionsLoaded(t *testing.T) {
	provs := Provinces()
	if len(provs) < 34 {
		t.Fatalf("expected at least 34 provincial divisions, got %d", len(provs))
	}
	if len(RawJSON()) < 10000 {
		t.Fatalf("embedded regions JSON unexpectedly small: %d bytes", len(RawJSON()))
	}
}

func TestRegionKeyAndDisplay(t *testing.T) {
	empty := Region{}
	if empty.IsSet() || empty.Key() != "" || empty.DisplayLabel() != "未设置地区" {
		t.Fatalf("unexpected empty region behavior: %+v", empty)
	}

	r := Region{Province: "广东省", City: "广州市", District: "天河区", ISP: "电信"}
	if !r.IsSet() {
		t.Fatal("expected IsSet to be true")
	}
	if got := r.Key(); got != "广东省/广州市/天河区|电信" {
		t.Fatalf("unexpected key: %s", got)
	}
	if got := r.DisplayLabel(); got != "广东省 / 广州市 / 天河区（电信）" {
		t.Fatalf("unexpected display label: %s", got)
	}
	parsed := ParseKey(r.Key())
	if parsed != r {
		t.Fatalf("roundtrip mismatch: got %+v want %+v", parsed, r)
	}

	rNoISP := Region{Province: "北京市", City: "市辖区", District: "海淀区"}
	if got := rNoISP.Key(); got != "北京市/市辖区/海淀区" {
		t.Fatalf("unexpected key without ISP: %s", got)
	}
	if got := rNoISP.DisplayLabel(); got != "北京市 / 市辖区 / 海淀区" {
		t.Fatalf("unexpected label without ISP: %s", got)
	}
	if (Region{Province: "上海市", ISP: "未知运营商"}).Normalize().ISP != "" {
		t.Fatal("expected invalid ISP to be normalized to empty")
	}
}
