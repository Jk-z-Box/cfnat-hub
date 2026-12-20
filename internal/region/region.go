package region

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
	"sync"
)

//go:embed regions.json
var rawRegionsJSON []byte

// ISPs lists optional ISP choices for region grouping.
var ISPs = []string{"", "电信", "联通", "移动", "广电", "其他"}

// Region describes a node's optional geographic region and ISP.
type Region struct {
	Province string `json:"province"`
	City     string `json:"city"`
	District string `json:"district"`
	ISP      string `json:"isp,omitempty"`
}

var (
	parseOnce sync.Once
	parsedMap map[string]map[string][]string
)

func loadMap() map[string]map[string][]string {
	parseOnce.Do(func() {
		m := make(map[string]map[string][]string)
		_ = json.Unmarshal(rawRegionsJSON, &m)
		parsedMap = m
	})
	return parsedMap
}

// RawJSON returns the embedded minified China 3-level administrative division JSON.
func RawJSON() []byte {
	return rawRegionsJSON
}

// Provinces returns all provincial-level names in deterministic order.
func Provinces() []string {
	m := loadMap()
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Normalize trims whitespace and normalizes ISP to allowed values.
func (r Region) Normalize() Region {
	out := Region{
		Province: strings.TrimSpace(r.Province),
		City:     strings.TrimSpace(r.City),
		District: strings.TrimSpace(r.District),
		ISP:      strings.TrimSpace(r.ISP),
	}
	if out.Province == "" {
		return Region{}
	}
	if !slices.Contains(ISPs, out.ISP) {
		out.ISP = ""
	}
	return out
}

// IsSet reports whether the node has configured a region (at least province).
func (r Region) IsSet() bool {
	return strings.TrimSpace(r.Province) != ""
}

// Key returns the canonical grouping key, e.g. "广东省/广州市/天河区" or "广东省/广州市/天河区|电信".
func (r Region) Key() string {
	n := r.Normalize()
	if !n.IsSet() {
		return ""
	}
	parts := []string{n.Province}
	if n.City != "" {
		parts = append(parts, n.City)
	}
	if n.District != "" {
		parts = append(parts, n.District)
	}
	base := strings.Join(parts, "/")
	if n.ISP != "" {
		return base + "|" + n.ISP
	}
	return base
}

// DisplayLabel returns a human-readable label for Web UI display.
func (r Region) DisplayLabel() string {
	n := r.Normalize()
	if !n.IsSet() {
		return "未设置地区"
	}
	parts := []string{n.Province}
	if n.City != "" {
		parts = append(parts, n.City)
	}
	if n.District != "" {
		parts = append(parts, n.District)
	}
	label := strings.Join(parts, " / ")
	if n.ISP != "" {
		label += "（" + n.ISP + "）"
	}
	return label
}

// ParseKey reconstructs a Region from its canonical key string.
func ParseKey(key string) Region {
	key = strings.TrimSpace(key)
	if key == "" {
		return Region{}
	}
	isp := ""
	if idx := strings.IndexByte(key, '|'); idx >= 0 {
		isp = key[idx+1:]
		key = key[:idx]
	}
	parts := strings.Split(key, "/")
	r := Region{ISP: isp}
	if len(parts) > 0 {
		r.Province = parts[0]
	}
	if len(parts) > 1 {
		r.City = parts[1]
	}
	if len(parts) > 2 {
		r.District = parts[2]
	}
	return r.Normalize()
}
