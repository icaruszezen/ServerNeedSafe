package ipgeo

import (
	"net/netip"
	"strings"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

var (
	cgnatPrefix        = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleULAPrefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// NormalizeIP parses a raw IP string (accepting IP, IP:port, [IPv6]:port, IP(count), zone IDs)
// into an unmapped netip.Addr and canonical string representation.
func NormalizeIP(raw string) (netip.Addr, string, bool) {
	norm := vault.NormalizeIPToken(raw)
	if norm == "" {
		return netip.Addr{}, "", false
	}
	addr, err := netip.ParseAddr(norm)
	if err != nil {
		return netip.Addr{}, "", false
	}
	addr = addr.Unmap()
	return addr, addr.String(), true
}

// ClassifyLocalIP identifies loopback, RFC1918/ULA private, Tailscale/CGNAT overlay,
// link-local, multicast, and unspecified addresses locally without consulting external databases.
func ClassifyLocalIP(addr netip.Addr) (vault.IPGeoInfo, bool) {
	addr = addr.Unmap()
	ipStr := addr.String()

	switch {
	case addr.IsLoopback():
		return vault.IPGeoInfo{
			IP:     ipStr,
			Scope:  "loopback",
			Label:  "本地回环",
			Source: "builtin",
		}, true
	case addr.IsUnspecified():
		return vault.IPGeoInfo{
			IP:     ipStr,
			Scope:  "reserved",
			Label:  "未指定地址",
			Source: "builtin",
		}, true
	case tailscaleULAPrefix.Contains(addr):
		return vault.IPGeoInfo{
			IP:     ipStr,
			Scope:  "cgnat",
			Label:  "Tailscale 组网",
			Source: "builtin",
		}, true
	case cgnatPrefix.Contains(addr):
		return vault.IPGeoInfo{
			IP:     ipStr,
			Scope:  "cgnat",
			Label:  "组网 / CGNAT",
			Source: "builtin",
		}, true
	case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast():
		return vault.IPGeoInfo{
			IP:     ipStr,
			Scope:  "link_local",
			Label:  "链路本地地址",
			Source: "builtin",
		}, true
	case addr.IsPrivate():
		return vault.IPGeoInfo{
			IP:     ipStr,
			Scope:  "private",
			Label:  "内网私有地址",
			Source: "builtin",
		}, true
	case addr.IsMulticast():
		return vault.IPGeoInfo{
			IP:     ipStr,
			Scope:  "reserved",
			Label:  "组播地址",
			Source: "builtin",
		}, true
	default:
		return vault.IPGeoInfo{}, false
	}
}

func cleanField(s string) string {
	v := strings.TrimSpace(s)
	if v == "" || v == "0" || v == "-" || strings.EqualFold(v, "unknown") || strings.EqualFold(v, "null") {
		return ""
	}
	return v
}

func isISOAlpha2(s string) bool {
	if len(s) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// ParseRegionString parses an ip2region v2 or v3 pipe-separated region string into a compact localized IPGeoInfo.
//   - v3 layout: Country|Province|City|ISP|ISO-Alpha2 (e.g. "中国|广东省|深圳市|中国电信|CN")
//   - v2 layout: Country|Area|Province|City|ISP (e.g. "中国|0|广东省|深圳市|电信")
func ParseRegionString(ipStr, raw string, structureVersion uint16, source string) vault.IPGeoInfo {
	parts := strings.Split(strings.TrimSpace(raw), "|")
	var countryRaw, province, city, isp, isoCode string

	switch {
	case structureVersion == XDBStructure20 && len(parts) >= 5:
		countryRaw = cleanField(parts[0])
		province = cleanField(parts[2])
		city = cleanField(parts[3])
		isp = cleanField(parts[4])
	case len(parts) >= 5 && isISOAlpha2(strings.ToUpper(strings.TrimSpace(parts[4]))):
		countryRaw = cleanField(parts[0])
		province = cleanField(parts[1])
		city = cleanField(parts[2])
		isp = cleanField(parts[3])
		isoCode = strings.ToUpper(strings.TrimSpace(parts[4]))
	case structureVersion == XDBStructure30 && len(parts) >= 4:
		countryRaw = cleanField(parts[0])
		province = cleanField(parts[1])
		city = cleanField(parts[2])
		isp = cleanField(parts[3])
		if len(parts) >= 5 {
			cand := strings.ToUpper(cleanField(parts[4]))
			if isISOAlpha2(cand) {
				isoCode = cand
			}
		}
	case len(parts) == 5 && strings.TrimSpace(parts[1]) == "0":
		// Legacy v2 fallback when structure version was unspecified.
		countryRaw = cleanField(parts[0])
		province = cleanField(parts[2])
		city = cleanField(parts[3])
		isp = cleanField(parts[4])
	case len(parts) >= 4:
		countryRaw = cleanField(parts[0])
		province = cleanField(parts[1])
		city = cleanField(parts[2])
		isp = cleanField(parts[3])
	case len(parts) > 0:
		countryRaw = cleanField(parts[0])
	}

	// Detect reserved / intranet sentinel rows inside XDB.
	if strings.EqualFold(countryRaw, "Reserved") || strings.EqualFold(province, "Reserved") {
		return vault.IPGeoInfo{
			IP:     ipStr,
			Scope:  "reserved",
			Label:  "保留地址",
			Source: source,
		}
	}
	if strings.Contains(isp, "内网IP") || strings.Contains(city, "内网IP") || strings.Contains(countryRaw, "内网IP") {
		return vault.IPGeoInfo{
			IP:     ipStr,
			Scope:  "private",
			Label:  "内网地址",
			Source: source,
		}
	}

	country := localizeCountry(countryRaw, isoCode)
	if isoCode == "" && country == "中国" {
		isoCode = "CN"
	}

	// Deduplicate SAR/municipality/identical province & city names cleanly.
	if samePlace(country, province) {
		province = ""
	}
	if samePlace(country, city) || samePlace(province, city) {
		city = ""
	}
	if strings.EqualFold(province, "Reserved") {
		province = ""
	}
	if strings.EqualFold(city, "Reserved") {
		city = ""
	}

	var locParts []string
	if country != "" {
		locParts = append(locParts, country)
	}
	if province != "" {
		locParts = append(locParts, province)
	}
	if city != "" {
		locParts = append(locParts, city)
	}
	locText := strings.Join(locParts, " ")

	label := locText
	if isp != "" {
		if label != "" && !samePlace(label, isp) {
			label = label + " · " + isp
		} else if label == "" {
			label = isp
		}
	}

	scope := "public"
	if label == "" {
		scope = "unknown"
	}

	return vault.IPGeoInfo{
		IP:          ipStr,
		Scope:       scope,
		Country:     country,
		CountryCode: isoCode,
		Province:    province,
		City:        city,
		ISP:         isp,
		Label:       label,
		Source:      source,
	}
}

func samePlace(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	na := normalizePlaceToken(a)
	nb := normalizePlaceToken(b)
	return na != "" && strings.EqualFold(na, nb)
}

func normalizePlaceToken(s string) string {
	v := strings.TrimSpace(s)
	for _, suf := range []string{"特别行政区", "自治区", "省", "市"} {
		if strings.HasSuffix(v, suf) && len([]rune(v)) > len([]rune(suf))+1 {
			v = strings.TrimSuffix(v, suf)
			break
		}
	}
	v = strings.TrimPrefix(v, "中国")
	return strings.TrimSpace(v)
}

func localizeCountry(raw, isoCode string) string {
	if isoCode != "" {
		if zh, ok := isoCountryZH[isoCode]; ok {
			return zh
		}
	}
	if raw == "" {
		return ""
	}
	if zh, ok := englishCountryZH[strings.ToLower(raw)]; ok {
		return zh
	}
	return raw
}

var isoCountryZH = map[string]string{
	"CN": "中国",
	"HK": "中国香港",
	"TW": "中国台湾",
	"MO": "中国澳门",
	"US": "美国",
	"JP": "日本",
	"SG": "新加坡",
	"KR": "韩国",
	"DE": "德国",
	"GB": "英国",
	"FR": "法国",
	"NL": "荷兰",
	"RU": "俄罗斯",
	"CA": "加拿大",
	"AU": "澳大利亚",
	"IN": "印度",
	"BR": "巴西",
	"VN": "越南",
	"TH": "泰国",
	"MY": "马来西亚",
	"ID": "印度尼西亚",
	"PH": "菲律宾",
	"SE": "瑞典",
	"CH": "瑞士",
	"FI": "芬兰",
	"NO": "挪威",
	"DK": "丹麦",
	"IE": "爱尔兰",
	"IT": "意大利",
	"ES": "西班牙",
	"PT": "葡萄牙",
	"BE": "比利时",
	"AT": "奥地利",
	"PL": "波兰",
	"CZ": "捷克",
	"HU": "匈牙利",
	"RO": "罗马尼亚",
	"BG": "保加利亚",
	"GR": "希腊",
	"UA": "乌克兰",
	"BY": "白俄罗斯",
	"LT": "立陶宛",
	"LV": "拉脱维亚",
	"EE": "爱沙尼亚",
	"TR": "土耳其",
	"IL": "以色列",
	"AE": "阿联酋",
	"SA": "沙特阿拉伯",
	"QA": "卡塔尔",
	"IR": "伊朗",
	"PK": "巴基斯坦",
	"BD": "孟加拉国",
	"KH": "柬埔寨",
	"LA": "老挝",
	"MM": "缅甸",
	"MN": "蒙古",
	"KZ": "哈萨克斯坦",
	"UZ": "乌兹别克斯坦",
	"ZA": "南非",
	"EG": "埃及",
	"NG": "尼日利亚",
	"KE": "肯尼亚",
	"MA": "摩洛哥",
	"MX": "墨西哥",
	"AR": "阿根廷",
	"CL": "智利",
	"CO": "哥伦比亚",
	"PE": "秘鲁",
	"VE": "委内瑞拉",
	"NZ": "新西兰",
	"LU": "卢森堡",
	"IS": "冰岛",
	"SK": "斯洛伐克",
	"SI": "斯洛文尼亚",
	"HR": "克罗地亚",
	"RS": "塞尔维亚",
	"MD": "摩尔多瓦",
	"GE": "格鲁吉亚",
	"AM": "亚美尼亚",
	"AZ": "阿塞拜疆",
	"SC": "塞舌尔",
	"PA": "巴拿马",
	"CY": "塞浦路斯",
	"MT": "马耳他",
}

var englishCountryZH = map[string]string{
	"china":                 "中国",
	"hong kong":             "中国香港",
	"taiwan":                "中国台湾",
	"macao":                 "中国澳门",
	"macau":                 "中国澳门",
	"united states":         "美国",
	"united states of america": "美国",
	"usa":                   "美国",
	"japan":                 "日本",
	"singapore":             "新加坡",
	"south korea":           "韩国",
	"korea":                 "韩国",
	"republic of korea":     "韩国",
	"germany":               "德国",
	"united kingdom":        "英国",
	"great britain":         "英国",
	"france":                "法国",
	"netherlands":           "荷兰",
	"russia":                "俄罗斯",
	"russian federation":    "俄罗斯",
	"canada":                "加拿大",
	"australia":             "澳大利亚",
	"india":                 "印度",
	"brazil":                "巴西",
	"vietnam":               "越南",
	"viet nam":              "越南",
	"thailand":              "泰国",
	"malaysia":              "马来西亚",
	"indonesia":             "印度尼西亚",
	"philippines":           "菲律宾",
	"sweden":                "瑞典",
	"switzerland":           "瑞士",
	"finland":               "芬兰",
	"norway":                "挪威",
	"denmark":               "丹麦",
	"ireland":               "爱尔兰",
	"italy":                 "意大利",
	"spain":                 "西班牙",
	"portugal":              "葡萄牙",
	"belgium":               "比利时",
	"austria":               "奥地利",
	"poland":                "波兰",
	"czech republic":        "捷克",
	"czechia":               "捷克",
	"ukraine":               "乌克兰",
	"turkey":                "土耳其",
	"turkiye":               "土耳其",
	"israel":                "以色列",
	"united arab emirates":  "阿联酋",
	"saudi arabia":          "沙特阿拉伯",
	"south africa":          "南非",
	"mexico":                "墨西哥",
	"argentina":             "阿根廷",
	"chile":                 "智利",
	"colombia":              "哥伦比亚",
	"new zealand":           "新西兰",
	"luxembourg":            "卢森堡",
}
