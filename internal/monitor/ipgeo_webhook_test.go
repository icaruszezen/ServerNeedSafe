package monitor

import (
	"strings"
	"testing"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestFormatAlertNotificationBodiesIncludesIPGeo(t *testing.T) {
	alerts := []vault.MonitorAlert{
		{
			RuleKind: "ssh_bruteforce",
			Severity: vault.SeverityCritical,
			Title:    "[edge-01] 近 15 分钟检测到 60 次 SSH 登录失败尝试",
			Detail:   "精准时间窗内认证日志捕获频繁失败记录，高频来源: 198.51.100.22(40), 2001:db8::99(20)",
			IPGeos: map[string]vault.IPGeoInfo{
				"198.51.100.22": {
					IP:    "198.51.100.22",
					Scope: "public",
					Label: "中国 广东省 深圳市 · 中国电信",
				},
				"2001:db8::99": {
					IP:    "2001:db8::99",
					Scope: "public",
					Label: "日本 Tokyo · WIDE Project",
				},
			},
		},
	}

	_, summary, md, _ := formatAlertNotificationBodies(alerts, nil)
	for _, body := range []string{summary, md} {
		if !strings.Contains(body, "198.51.100.22(40) [中国 广东省 深圳市 · 中国电信]") {
			t.Fatalf("expected IPv4 geo inline in webhook body, got:\n%s", body)
		}
		if !strings.Contains(body, "2001:db8::99(20) [日本 Tokyo · WIDE Project]") {
			t.Fatalf("expected IPv6 geo inline in webhook body, got:\n%s", body)
		}
	}
}
