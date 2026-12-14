package business

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

var (
	highRiskInternalPorts = map[int]struct {
		label    string
		category string
	}{
		2375:  {"Docker API (明文未加密)", "docker_api"},
		2376:  {"Docker API TLS", "docker_api"},
		3306:  {"MySQL / MariaDB", "database"},
		5432:  {"PostgreSQL", "database"},
		6379:  {"Redis", "database"},
		27017: {"MongoDB", "database"},
		9200:  {"Elasticsearch", "database"},
		5672:  {"RabbitMQ", "database"},
		11211: {"Memcached", "database"},
		6060:  {"Go pprof 调试口", "internal_admin"},
		9090:  {"Prometheus / Metrics", "internal_admin"},
		9100:  {"Node Exporter Metrics", "internal_admin"},
		8888:  {"宝塔运维面板", "dashboard"},
		9999:  {"1Panel 运维面板", "dashboard"},
		9000:  {"Portainer / 管理端口", "dashboard"},
		7000:  {"FRP 默认控制口", "tunnel"},
		7500:  {"FRP Dashboard 面板", "dashboard"},
	}
	ssHostPortRe     = regexp.MustCompile(`^(.+):(\d+)$`)
	ssProcPIDRe      = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)
	netstatProcPIDRe = regexp.MustCompile(`^(\d+)/([^\s/]+)`)
	dockerPortRe     = regexp.MustCompile(`(?:0\.0\.0\.0|\[::\]|::|\*):(\d+)->(\d+)/(tcp|udp)`)
	ufwRuleSplitRe   = regexp.MustCompile(`(?i)^(.+?)\s+(ALLOW|LIMIT|DENY|REJECT)(?:\s+(IN|OUT|FWD))?\s+(.+)$`)
	ufwPortTokRe     = regexp.MustCompile(`(?i)^(\d+)(?::(\d+))?(?:/(tcp|udp))?$`)
	ufwOnIfaceRe     = regexp.MustCompile(`(?i)\s+on\s+([^\s]+)`)
	nftDportSingleRe = regexp.MustCompile(`\bdport\s+(\d+)(?:-(\d+))?\b`)
	nftDportSetRe    = regexp.MustCompile(`\bdport\s*\{\s*([^}]+)\}`)
	semverTokenRe    = regexp.MustCompile(`(\d+\.\d+(?:\.\d+)?(?:p\d+|[a-z])?(?:-[a-zA-Z0-9.+~]+)?)`)
)

func highRiskInternalPortInfo(port int, proc string) (struct {
	label    string
	category string
}, bool) {
	info, ok := highRiskInternalPorts[port]
	if !ok {
		return info, false
	}
	// Port 9090 is commonly used by local proxy controllers (e.g. Clash/Mihomo) or Cockpit;
	// only classify :9090 as Prometheus/Metrics when process is unknown or matches a metrics daemon.
	if port == 9090 {
		low := strings.ToLower(strings.TrimSpace(proc))
		if low != "" &&
			!strings.Contains(low, "prom") &&
			!strings.Contains(low, "victoria") &&
			!strings.Contains(low, "thanos") &&
			!strings.Contains(low, "alertmanager") &&
			!strings.Contains(low, "pushgateway") &&
			!strings.Contains(low, "vmagent") &&
			!strings.Contains(low, "metrics") {
			return struct {
				label    string
				category string
			}{}, false
		}
	}
	return info, true
}

func isPrivateInterfaceName(iface string) bool {
	tok := strings.ToLower(strings.Trim(strings.TrimSpace(iface), `"'`))
	if tok == "" {
		return false
	}
	for _, privPfx := range []string{"lo", "docker", "tailscale", "wg", "tun", "br-", "veth", "cni", "podman", "virbr"} {
		if tok == privPfx || strings.HasPrefix(tok, privPfx) {
			return true
		}
	}
	return false
}

type fwPortRange struct {
	Start int
	End   int
}

func (r fwPortRange) contains(port int) bool {
	return port >= r.Start && port <= r.End
}

type ufwParsedRule struct {
	Proto    string        // "", "tcp", "udp"
	Ranges   []fwPortRange // matched destination port ranges
	AllPorts bool          // true for wildcard "Anywhere" destination
	Action   string        // "allow", "restricted", "deny"
	IsV6     bool
}

func parseUFWPortSpec(spec string) (ranges []fwPortRange, proto string, allPorts bool, privDest bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil, "", false, false
	}

	// Optional leading destination IP/CIDR: e.g. "147.135.38.214 443/tcp" or "10.0.0.1 80,443/tcp"
	fields := strings.Fields(s)
	if len(fields) >= 2 {
		destTok := strings.Trim(fields[0], "[]")
		if pfx, err := netip.ParsePrefix(destTok); err == nil {
			if pfx.Bits() > 0 && !isBindPublicExposed(pfx.Addr().String()) {
				privDest = true
			}
			s = strings.Join(fields[1:], " ")
		} else if addr, err := netip.ParseAddr(destTok); err == nil {
			if !isBindPublicExposed(addr.String()) {
				privDest = true
			}
			s = strings.Join(fields[1:], " ")
		}
	}

	low := strings.ToLower(strings.Join(strings.Fields(s), " "))
	if low == "anywhere" || low == "any" {
		return []fwPortRange{{Start: 1, End: 65535}}, "", true, privDest
	}

	// Named UFW application profiles
	switch low {
	case "openssh", "ssh":
		return []fwPortRange{{Start: 22, End: 22}}, "tcp", false, privDest
	case "http", "nginx http", "apache":
		return []fwPortRange{{Start: 80, End: 80}}, "tcp", false, privDest
	case "https", "nginx https", "apache secure":
		return []fwPortRange{{Start: 443, End: 443}}, "tcp", false, privDest
	case "nginx full", "apache full":
		return []fwPortRange{{Start: 80, End: 80}, {Start: 443, End: 443}}, "tcp", false, privDest
	case "mysql":
		return []fwPortRange{{Start: 3306, End: 3306}}, "tcp", false, privDest
	case "postgresql":
		return []fwPortRange{{Start: 5432, End: 5432}}, "tcp", false, privDest
	case "redis":
		return []fwPortRange{{Start: 6379, End: 6379}}, "tcp", false, privDest
	case "dns":
		return []fwPortRange{{Start: 53, End: 53}}, "", false, privDest
	}

	// Trailing global proto suffix on comma-separated list, e.g. "80,443/tcp" or "20,21,39000:40000/tcp"
	body := strings.ReplaceAll(low, " ", "")
	if strings.HasSuffix(body, "/tcp") {
		proto = "tcp"
		body = strings.TrimSuffix(body, "/tcp")
	} else if strings.HasSuffix(body, "/udp") {
		proto = "udp"
		body = strings.TrimSuffix(body, "/udp")
	}

	parts := strings.Split(body, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		pm := ufwPortTokRe.FindStringSubmatch(part)
		if len(pm) < 2 {
			return nil, "", false, privDest
		}
		if pm[3] != "" && proto == "" {
			proto = strings.ToLower(pm[3])
		}
		p1, err1 := strconv.Atoi(pm[1])
		if err1 != nil || p1 <= 0 || p1 > 65535 {
			return nil, "", false, privDest
		}
		p2 := p1
		if pm[2] != "" {
			v, err2 := strconv.Atoi(pm[2])
			if err2 != nil || v < p1 || v > 65535 {
				return nil, "", false, privDest
			}
			p2 = v
		}
		ranges = append(ranges, fwPortRange{Start: p1, End: p2})
	}
	if len(ranges) == 0 {
		return nil, "", false, privDest
	}
	return ranges, proto, false, privDest
}

// parseUFWFullRule parses one `ufw status` / `ufw status verbose` ingress rule line with full
// support for multi-port lists, arbitrary port ranges (e.g. 39000:40000/tcp), IPv4/IPv6 separation,
// and first-match-wins global DENY/REJECT semantics.
// Single-IP / CIDR DENY/REJECT blacklist lines (From != Anywhere/0.0.0.0/0/::/0) are strictly ignored.
func parseUFWFullRule(rule string) (ufwParsedRule, bool) {
	line := strings.TrimSpace(rule)
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	m := ufwRuleSplitRe.FindStringSubmatch(line)
	if len(m) != 5 {
		return ufwParsedRule{}, false
	}
	toPart := strings.TrimSpace(m[1])
	actionRaw := strings.ToUpper(strings.TrimSpace(m[2]))
	dir := strings.ToUpper(strings.TrimSpace(m[3]))
	fromPart := strings.TrimSpace(m[4])
	if dir == "OUT" || dir == "FWD" {
		return ufwParsedRule{}, false
	}

	var privIface bool
	if im := ufwOnIfaceRe.FindStringSubmatch(toPart); len(im) == 2 {
		if isPrivateInterfaceName(im[1]) {
			privIface = true
		}
		toPart = strings.TrimSpace(ufwOnIfaceRe.ReplaceAllString(toPart, ""))
	}
	if im := ufwOnIfaceRe.FindStringSubmatch(fromPart); len(im) == 2 {
		if isPrivateInterfaceName(im[1]) {
			privIface = true
		}
		fromPart = strings.TrimSpace(ufwOnIfaceRe.ReplaceAllString(fromPart, ""))
	}

	hasV6Suffix := func(s string) bool {
		return strings.HasSuffix(strings.ToLower(strings.TrimSpace(s)), "(v6)")
	}
	stripV6 := func(s string) string {
		s = strings.TrimSpace(s)
		if strings.HasSuffix(strings.ToLower(s), "(v6)") {
			s = strings.TrimSpace(s[:len(s)-4])
		}
		return s
	}

	isV6 := hasV6Suffix(toPart) || hasV6Suffix(fromPart)
	toClean := stripV6(toPart)
	fromClean := strings.ToLower(stripV6(fromPart))
	if !isV6 && strings.Contains(fromClean, ":") {
		isV6 = true
	}

	ranges, proto, allPorts, privDest := parseUFWPortSpec(toClean)
	if len(ranges) == 0 {
		return ufwParsedRule{}, false
	}

	isSourceAny := fromClean == "anywhere" || fromClean == "0.0.0.0/0" || fromClean == "::/0"

	switch actionRaw {
	case "DENY", "REJECT":
		// Strictly ignore single-IP / CIDR blacklist rules (e.g. fail2ban / ufw insert 1 deny from <ip>)
		// and private-interface-only denies; they never block general public access to the port.
		if !isSourceAny || privIface || privDest {
			return ufwParsedRule{}, false
		}
		return ufwParsedRule{
			Proto:    proto,
			Ranges:   ranges,
			AllPorts: allPorts,
			Action:   "deny",
			IsV6:     isV6,
		}, true
	case "ALLOW", "LIMIT":
		// Ignore catch-all "Anywhere on <private-iface> ALLOW ..." so it doesn't classify unrelated ports.
		if allPorts && (privIface || privDest) {
			return ufwParsedRule{}, false
		}
		act := "allow"
		if !isSourceAny || privIface || privDest {
			act = "restricted"
		}
		return ufwParsedRule{
			Proto:    proto,
			Ranges:   ranges,
			AllPorts: allPorts,
			Action:   act,
			IsV6:     isV6,
		}, true
	}
	return ufwParsedRule{}, false
}

// parseUFWIptablesRule parses one `-A ufw-user-input ...` line from `iptables -S` / `ip6tables -S`
// when falling back from a slow/timed-out Python `ufw status`.
func parseUFWIptablesRule(rule string, isV6 bool) (ufwParsedRule, bool) {
	fields := strings.Fields(strings.TrimSpace(rule))
	if len(fields) < 4 || fields[0] != "-A" || fields[1] != "ufw-user-input" {
		return ufwParsedRule{}, false
	}
	var proto, src, dst, inIface, target string
	var dportRaw []string
	for i := 2; i < len(fields); i++ {
		switch fields[i] {
		case "-p", "--protocol":
			if i+1 < len(fields) {
				proto = strings.ToLower(fields[i+1])
				i++
			}
		case "-s", "--source":
			if i+1 < len(fields) {
				src = strings.ToLower(fields[i+1])
				i++
			}
		case "-d", "--destination":
			if i+1 < len(fields) {
				dst = strings.ToLower(fields[i+1])
				i++
			}
		case "-i", "--in-interface":
			if i+1 < len(fields) {
				inIface = fields[i+1]
				i++
			}
		case "--dport", "--dports":
			if i+1 < len(fields) {
				dportRaw = append(dportRaw, fields[i+1])
				i++
			}
		case "-j", "--jump":
			if i+1 < len(fields) {
				target = fields[i+1]
				i++
			}
		}
	}
	if proto != "tcp" && proto != "udp" {
		proto = ""
	}
	isSourceAny := src == "" || src == "0.0.0.0/0" || src == "::/0"
	privIface := isPrivateInterfaceName(inIface)
	privDest := false
	if dst != "" && dst != "0.0.0.0/0" && dst != "::/0" {
		if pfx, err := netip.ParsePrefix(dst); err == nil {
			if pfx.Bits() > 0 && !isBindPublicExposed(pfx.Addr().String()) {
				privDest = true
			}
		} else if !isBindPublicExposed(dst) {
			privDest = true
		}
	}

	var ranges []fwPortRange
	allPorts := false
	if len(dportRaw) == 0 {
		allPorts = true
		ranges = []fwPortRange{{Start: 1, End: 65535}}
	} else {
		for _, tok := range dportRaw {
			rs, _, _, _ := parseUFWPortSpec(tok)
			ranges = append(ranges, rs...)
		}
	}
	if len(ranges) == 0 {
		return ufwParsedRule{}, false
	}

	switch target {
	case "ACCEPT", "ufw-user-limit":
		if allPorts && (privIface || privDest) {
			return ufwParsedRule{}, false
		}
		act := "allow"
		if !isSourceAny || privIface || privDest {
			act = "restricted"
		}
		return ufwParsedRule{Proto: proto, Ranges: ranges, AllPorts: allPorts, Action: act, IsV6: isV6}, true
	case "DROP", "REJECT":
		if !isSourceAny || privIface || privDest {
			return ufwParsedRule{}, false
		}
		return ufwParsedRule{Proto: proto, Ranges: ranges, AllPorts: allPorts, Action: "deny", IsV6: isV6}, true
	}
	return ufwParsedRule{}, false
}

// parseUFWRule parses one `ufw status` rule line and returns affected ports plus scope:
//   - "allow"      : unrestricted public ingress (Anywhere / 0.0.0.0/0 / ::/0 without private iface)
//   - "restricted" : source-IP/CIDR restricted or scoped to a private/VPN interface (e.g. tailscale0)
//   - ""           : non-ingress (OUT/FWD), DENY/REJECT, wildcard Anywhere, or unparseable
func parseUFWRule(rule string) ([]int, string) {
	parsed, ok := parseUFWFullRule(rule)
	if !ok || parsed.AllPorts || (parsed.Action != "allow" && parsed.Action != "restricted") {
		return nil, ""
	}
	var ports []int
	for _, r := range parsed.Ranges {
		if r.End-r.Start <= 100 {
			for p := r.Start; p <= r.End; p++ {
				if !slices.Contains(ports, p) {
					ports = append(ports, p)
				}
			}
		} else if !slices.Contains(ports, r.Start) {
			ports = append(ports, r.Start)
		}
	}
	if len(ports) == 0 {
		return nil, ""
	}
	return ports, parsed.Action
}

func evalUFWFamily(rules []ufwParsedRule, defaultIncoming string, isV6 bool, proto string, port int) string {
	sawRestricted := false
	for _, r := range rules {
		if r.IsV6 != isV6 {
			continue
		}
		if r.Proto != "" && proto != "" && r.Proto != proto {
			continue
		}
		matched := false
		for _, rng := range r.Ranges {
			if rng.contains(port) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		switch r.Action {
		case "allow":
			return "allow"
		case "deny":
			if sawRestricted {
				return "restricted"
			}
			return "deny"
		case "restricted":
			sawRestricted = true
		}
	}
	if sawRestricted {
		return "restricted"
	}
	if defaultIncoming == "allow" {
		return "allow"
	}
	return "deny"
}

func evalUFWPort(raw HostAuditRawData, proto string, port int, bindAddr string) string {
	if len(raw.UFWRules) == 0 {
		if raw.FirewallAllowsPorts[port] {
			return "allow"
		}
		if raw.FirewallRestrictedPorts[port] {
			return "restricted"
		}
		if raw.FirewallDefaultIncoming == "allow" {
			return "allow"
		}
		return "deny"
	}
	pNorm := ""
	lowProto := strings.ToLower(strings.TrimSpace(proto))
	if strings.HasPrefix(lowProto, "tcp") {
		pNorm = "tcp"
	} else if strings.HasPrefix(lowProto, "udp") {
		pNorm = "udp"
	}

	b := strings.Trim(strings.TrimSpace(bindAddr), "[]")
	isIPv6Specific := false
	isDualStack := b == "::" || b == "" || b == "*"
	if !isDualStack && b != "0.0.0.0" {
		if addr, err := netip.ParseAddr(b); err == nil && addr.Is6() && !addr.Is4In6() {
			isIPv6Specific = true
		}
	}

	if isIPv6Specific {
		return evalUFWFamily(raw.UFWRules, raw.FirewallDefaultIncoming, true, pNorm, port)
	}
	v4 := evalUFWFamily(raw.UFWRules, raw.FirewallDefaultIncoming, false, pNorm, port)
	if !isDualStack {
		return v4
	}
	v6 := evalUFWFamily(raw.UFWRules, raw.FirewallDefaultIncoming, true, pNorm, port)
	if v4 == "allow" || v6 == "allow" {
		return "allow"
	}
	if v4 == "restricted" || v6 == "restricted" {
		return "restricted"
	}
	return "deny"
}

// BuildHostDefenseScript constructs a single-pass, strictly read-only, low-priority POSIX shell script
// collecting Pillar 2 (ss + firewall + Docker NAT), Pillar 5 (local listeners), Pillar 6 (FRP/Tailscale/ip_forward),
// Pillar 7 (privilege inversion on UID=0 processes, sshd -T, container security, systemd sandboxing), and Pillar 8/9 (webroot IOC).
func BuildHostDefenseScript(webRoots []string, skipHeavy bool) string {
	var cleanRoots []string
	for _, r := range webRoots {
		cr := sanitizeShellArg(r)
		if strings.HasPrefix(cr, "/") && len(cr) > 1 && !strings.Contains(cr, "..") && !slices.Contains(cleanRoots, cr) {
			cleanRoots = append(cleanRoots, cr)
		}
	}
	if len(cleanRoots) > 6 {
		cleanRoots = cleanRoots[:6]
	}

	var b strings.Builder
	b.WriteString(`[ -n "${ZSH_VERSION:-}" ] && emulate -L sh 2>/dev/null || true
export LC_ALL=C LANG=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
SNS_OS=$(uname -s 2>/dev/null || echo Linux)
SNS_TO_MODE=0
if [ "$SNS_OS" != "Darwin" ] && command -v timeout >/dev/null 2>&1; then
  if timeout -k 1 2 true >/dev/null 2>&1; then SNS_TO_MODE=1
  elif timeout 2 true >/dev/null 2>&1; then SNS_TO_MODE=2
  fi
fi
HAS_NICE=0; command -v nice >/dev/null 2>&1 && HAS_NICE=1
HAS_IONICE=0; [ "$SNS_OS" != "Darwin" ] && command -v ionice >/dev/null 2>&1 && HAS_IONICE=1
sns_low() {
  _t="$1"; shift
  if [ "$HAS_IONICE" = "1" ] && [ "$HAS_NICE" = "1" ]; then
    if [ "$SNS_TO_MODE" = "1" ]; then timeout -k 1 "$_t" ionice -c 3 nice -n 19 "$@" 2>/dev/null
    elif [ "$SNS_TO_MODE" = "2" ]; then timeout "$_t" ionice -c 3 nice -n 19 "$@" 2>/dev/null
    else ionice -c 3 nice -n 19 "$@" 2>/dev/null
    fi
  elif [ "$HAS_NICE" = "1" ]; then
    if [ "$SNS_TO_MODE" = "1" ]; then timeout -k 1 "$_t" nice -n 19 "$@" 2>/dev/null
    elif [ "$SNS_TO_MODE" = "2" ]; then timeout "$_t" nice -n 19 "$@" 2>/dev/null
    else nice -n 19 "$@" 2>/dev/null
    fi
  else
    if [ "$SNS_TO_MODE" = "1" ]; then timeout -k 1 "$_t" "$@" 2>/dev/null
    elif [ "$SNS_TO_MODE" = "2" ]; then timeout "$_t" "$@" 2>/dev/null
    else "$@" 2>/dev/null
    fi
  fi
}
echo "===BIZ_HOST:LISTEN==="
if [ "$SNS_OS" = "Darwin" ]; then
  if command -v lsof >/dev/null 2>&1; then
    sns_low 4 lsof -nP -iTCP -sTCP:LISTEN | awk 'NR>1 {
      cmd=$1; pid=$2; ep=$(NF-1);
      if ($(NF) != "(LISTEN)") ep=$NF;
      sub(/^.*\//, "", cmd); gsub(/"/, "", cmd);
      if (match(ep, /:[0-9]+$/)) {
        host = substr(ep, 1, RSTART-1);
        port = substr(ep, RSTART+1);
        if (host == "*") host = "0.0.0.0";
        printf "LP=tcp|%s:%s|%s/%s\n", host, port, pid, cmd;
      }
    }' | head -n 160
  fi
elif command -v ss >/dev/null 2>&1; then
  sns_low 4 ss -tulnpH | awk '{print "LP=" $1 "|" $5 "|" $7}' | head -n 160
elif command -v netstat >/dev/null 2>&1; then
  sns_low 4 netstat -tulnp | awk 'NR>2 {proc=$7; if(proc=="" && $6 ~ /^[0-9]+\//) proc=$6; print "LP=" $1 "|" $4 "|" proc}' | head -n 160
fi

echo "===BIZ_HOST:FIREWALL==="
FW_BE="none"
if command -v ufw >/dev/null 2>&1; then
  UFW_OUT=$(sns_low 6 ufw status verbose || true)
  if printf "%s\n" "$UFW_OUT" | grep -qi "Status: active"; then
    FW_BE="ufw"
    printf "FW_BACKEND=ufw\n"
    UFW_DEF=$(printf "%s\n" "$UFW_OUT" | awk '
      tolower($0) ~ /^default:/ {
        low = tolower($0)
        if (match(low, /(allow|deny|reject)[[:space:]]+\(incoming\)/)) {
          s = substr(low, RSTART, RLENGTH)
          sub(/[[:space:]]+\(incoming\)/, "", s)
          print s; exit
        }
      }
    ')
    [ -n "$UFW_DEF" ] && printf "FW_DEFAULT_IN=%s\n" "$UFW_DEF"
    # Drop single-IP / CIDR DENY/REJECT blacklist lines (e.g. fail2ban / ufw insert 1 deny from <ip>)
    # BEFORE bounding output so hundreds of ban entries never truncate ALLOW/LIMIT or global DENY rules.
    printf "%s\n" "$UFW_OUT" | awk '
      /^--/ { in_rules = 1; next }
      !in_rules || NF == 0 { next }
      {
        line = $0
        clean = line
        sub(/[[:space:]]*#.*$/, "", clean)
        up = toupper(clean)
        if (up ~ /[[:space:]](ALLOW|LIMIT)([[:space:]]+(IN|OUT|FWD))?[[:space:]]/) {
          if (up ~ /[[:space:]](ALLOW|LIMIT)[[:space:]]+(OUT|FWD)[[:space:]]/) next
          print "FW_RULE=" line
        } else if (up ~ /[[:space:]](DENY|REJECT)([[:space:]]+(IN|OUT|FWD))?[[:space:]]/) {
          if (up ~ /[[:space:]](DENY|REJECT)[[:space:]]+(OUT|FWD)[[:space:]]/) next
          from = clean
          sub(/^.*[[:space:]]([Dd][Ee][Nn][Yy]|[Rr][Ee][Jj][Ee][Cc][Tt])([[:space:]]+[Ii][Nn])?[[:space:]]+/, "", from)
          gsub(/^[[:space:]]+|[[:space:]]+$/, "", from)
          low = tolower(from)
          sub(/[[:space:]]*\(v6\)$/, "", low)
          sub(/[[:space:]]+on[[:space:]]+[^[:space:]]+/, "", low)
          gsub(/^[[:space:]]+|[[:space:]]+$/, "", low)
          if (low == "anywhere" || low == "0.0.0.0/0" || low == "::/0") {
            print "FW_RULE=" line
          }
        }
      }
    ' | head -n 2000
  elif [ -z "$UFW_OUT" ] && [ -r /etc/ufw/ufw.conf ] && grep -qiE '^[[:space:]]*ENABLED[[:space:]]*=[[:space:]]*yes' /etc/ufw/ufw.conf 2>/dev/null; then
    # Automatic netfilter fallback when Python ufw status times out (e.g. massive fail2ban blacklists)
    if command -v iptables >/dev/null 2>&1; then
      UFW_IPT4=$(sns_low 4 iptables -S ufw-user-input || true)
      if [ -n "$UFW_IPT4" ]; then
        FW_BE="ufw"
        printf "FW_BACKEND=ufw\n"
        if sns_low 2 iptables -S INPUT | grep -qE '^-P INPUT ACCEPT'; then
          printf "FW_DEFAULT_IN=allow\n"
        else
          printf "FW_DEFAULT_IN=deny\n"
        fi
        printf "%s\n" "$UFW_IPT4" | awk '
          /^-A ufw-user-input / {
            if ($0 ~ /-j (ACCEPT|ufw-user-limit)([[:space:]]|$)/) {
              print "UFW_IPT=" $0
            } else if ($0 ~ /-j (DROP|REJECT)([[:space:]]|$)/ && $0 !~ /[[:space:]]-s[[:space:]]/) {
              print "UFW_IPT=" $0
            }
          }
        ' | head -n 2000
        if command -v ip6tables >/dev/null 2>&1; then
          sns_low 4 ip6tables -S ufw-user-input | awk '
            /^-A ufw-user-input / {
              if ($0 ~ /-j (ACCEPT|ufw-user-limit)([[:space:]]|$)/) {
                print "UFW_IP6T=" $0
              } else if ($0 ~ /-j (DROP|REJECT)([[:space:]]|$)/ && $0 !~ /[[:space:]]-s[[:space:]]/) {
                print "UFW_IP6T=" $0
              }
            }
          ' | head -n 2000
        fi
      fi
    fi
  fi
fi
if [ "$FW_BE" = "none" ] && command -v firewall-cmd >/dev/null 2>&1; then
  if [ "$(sns_low 3 firewall-cmd --state || true)" = "running" ]; then
    FW_BE="firewalld"
    printf "FW_BACKEND=firewalld\n"
    printf "FWD_PORTS=%s\n" "$(sns_low 3 firewall-cmd --list-ports || true)"
    printf "FWD_SERVICES=%s\n" "$(sns_low 3 firewall-cmd --list-services || true)"
  fi
fi
if [ "$FW_BE" = "none" ] && command -v nft >/dev/null 2>&1; then
  NFT_OUT=$(sns_low 3 nft list ruleset || true)
  if [ -n "$NFT_OUT" ]; then
    FW_BE="nftables"
    printf "FW_BACKEND=nftables\n"
    printf "%s\n" "$NFT_OUT" | grep -E '(^[[:space:]]*chain[[:space:]]|hook[[:space:]]|dport|policy drop|policy reject|^[[:space:]]*\})' | head -n 120 | sed 's/^/NFT=/'
  fi
fi
if [ "$FW_BE" = "none" ]; then
  printf "FW_BACKEND=none\n"
fi
if command -v iptables >/dev/null 2>&1; then
  sns_low 3 iptables -t nat -S DOCKER | awk '/-A DOCKER/ && /--dport/ {print "DOCKER_NAT=" $0}' | head -n 80
  sns_low 3 iptables -S DOCKER-USER | awk '{print "DOCKER_USER=" $0}' | head -n 30
fi

echo "===BIZ_HOST:DOCKER==="
if command -v docker >/dev/null 2>&1; then
  echo "DOCKER_BIN=1"
  sns_low 4 docker ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Ports}}' | head -n 60 | sed 's/^/DPS=/'
  CIDS=$(sns_low 3 docker ps -q | head -n 40 | tr '\n' ' ')
  if [ -n "$CIDS" ]; then
    sns_low 5 docker inspect --format 'DINS={{.Id}}|{{.Name}}|{{.Config.Image}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.PidMode}}|{{.Config.User}}|{{.HostConfig.Memory}}|{{.HostConfig.PidsLimit}}|{{range .HostConfig.Binds}}{{.}};{{end}}|{{range .Mounts}}{{.Source}};{{end}}' $CIDS | head -n 40
  fi
fi

echo "===BIZ_HOST:SSHD==="
SSHD_OUT=""
if command -v sshd >/dev/null 2>&1; then
  SSHD_OUT=$(sns_low 3 sshd -T | awk '/^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|permitrootlogin|permitemptypasswords)[[:space:]]/ {print "SSHD=" tolower($1) "=" tolower($2)}' || true)
  if [ -z "$SSHD_OUT" ]; then
    SSHD_OUT=$(sns_low 3 sshd -T -C user=root,host=localhost,addr=127.0.0.1 | awk '/^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|permitrootlogin|permitemptypasswords)[[:space:]]/ {print "SSHD=" tolower($1) "=" tolower($2)}' || true)
  fi
fi
if [ -n "$SSHD_OUT" ]; then
  printf "%s\n" "$SSHD_OUT"
elif [ -r /etc/ssh/sshd_config ]; then
  awk '!/^[[:space:]]*#/ && NF>=2 {k=tolower($1); if(k=="passwordauthentication"||k=="kbdinteractiveauthentication"||k=="permitrootlogin"||k=="permitemptypasswords") print "SSHD_STATIC=" k "=" tolower($2)}' /etc/ssh/sshd_config 2>/dev/null
fi

echo "===BIZ_HOST:PRIV_INV==="
if [ "$SNS_OS" != "Darwin" ] && [ -d /proc ]; then
  HOST_ROOT_ID=$(stat -L -c '%d:%i' /proc/1/root 2>/dev/null || true)
  HOST_PID_NS=$(readlink /proc/1/ns/pid 2>/dev/null || true)
  sns_anc_blocked() {
    _ap="$1"
    case "$_ap" in /*) ;; *) return 1 ;; esac
    _ad=$(dirname "$_ap")
    while [ -n "$_ad" ] && [ "$_ad" != "/" ] && [ "$_ad" != "." ]; do
      _ast=$(stat -L -c '%u|%g|%a' "$_ad" 2>/dev/null || true)
      if [ -n "$_ast" ]; then
        _au=${_ast%%|*}
        _ar=${_ast#*|}
        _ag=${_ar%%|*}
        _am=${_ar#*|}
        if [ "$_au" = "0" ]; then
          case "$_am" in
            *[1357]) _ox=1 ;;
            *) _ox=0 ;;
          esac
          case "$_am" in
            *[1357]?) _gx=1 ;;
            *) _gx=0 ;;
          esac
          if [ "$_ox" = "0" ] && { [ "$_ag" = "0" ] || [ "$_gx" = "0" ]; }; then
            return 0
          fi
        fi
      fi
      _ad=$(dirname "$_ad")
    done
    return 1
  }
  sns_low 4 ps -eo pid=,ppid=,uid=,comm=,args= | awk '$3 == 0 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $1 != 2 && $2 != 2 {print $0}' | head -n 200 | while read -r pid ppid uid comm args; do
    [ -r "/proc/$pid/cmdline" ] || continue
    _cmd=$(head -c 256 "/proc/$pid/cmdline" 2>/dev/null | tr -d '\0' || true)
    [ -n "$_cmd" ] || continue
    if [ -n "$HOST_ROOT_ID" ]; then
      proot=$(stat -L -c '%d:%i' "/proc/$pid/root" 2>/dev/null || true)
      [ -n "$proot" ] && [ "$proot" != "$HOST_ROOT_ID" ] && continue
    fi
    if [ -n "$HOST_PID_NS" ]; then
      pns=$(readlink "/proc/$pid/ns/pid" 2>/dev/null || true)
      [ -n "$pns" ] && [ "$pns" != "$HOST_PID_NS" ] && continue
    fi
    if [ -r "/proc/$pid/exe" ] || [ -L "/proc/$pid/exe" ]; then
      exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)
      case "$exe" in
        ""|/proc|/proc/*|/sys|/sys/*|*" (deleted)"|/usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/lib/*|/usr/lib/*|/usr/libexec/*) ;;
        /*)
          if [ -e "$exe" ]; then
            if ! sns_anc_blocked "$exe"; then
              st=$(stat -L -c '%U|%G|%a' "$exe" 2>/dev/null || true)
              [ -n "$st" ] && printf "PI=exe|%s|%s|%s|%s\n" "$pid" "$comm" "$exe" "$st"
            fi
            pdir=$(dirname "$exe")
            if ! sns_anc_blocked "$pdir"; then
              dst=$(stat -L -c '%U|%G|%a' "$pdir" 2>/dev/null || true)
              [ -n "$dst" ] && printf "PI=parent_dir|%s|%s|%s|%s\n" "$pid" "$comm" "$pdir" "$dst"
            fi
          fi
          ;;
      esac
    fi
    cfg=$(printf "%s\n" "$args" | awk '{for(i=1;i<=NF;i++){if(($i=="-c"||$i=="--config"||$i=="-f") && $(i+1) ~ /^\//){print $(i+1); exit} else if($i ~ /^--config=\//){sub(/^--config=/,"",$i); print $i; exit}}}')
    case "$cfg" in /proc|/proc/*|/sys|/sys/*) cfg="" ;; esac
    if [ -n "$cfg" ] && [ -e "$cfg" ]; then
      rcfg=$(readlink -f "$cfg" 2>/dev/null || true)
      _cfg_blk=0
      if sns_anc_blocked "$cfg"; then _cfg_blk=1; fi
      if [ "$_cfg_blk" = "0" ] && [ -n "$rcfg" ] && [ "$rcfg" != "$cfg" ] && sns_anc_blocked "$rcfg"; then _cfg_blk=1; fi
      if [ "$_cfg_blk" = "0" ]; then
        cst=$(stat -L -c '%U|%G|%a' "$cfg" 2>/dev/null || true)
        [ -n "$cst" ] && printf "PI=config|%s|%s|%s|%s\n" "$pid" "$comm" "$cfg" "$cst"
      fi
      cdir=$(dirname "$cfg")
      if ! sns_anc_blocked "$cdir"; then
        cdst=$(stat -L -c '%U|%G|%a' "$cdir" 2>/dev/null || true)
        [ -n "$cdst" ] && printf "PI=parent_dir|%s|%s|%s|%s\n" "$pid" "$comm" "$cdir" "$cdst"
      fi
      case "$rcfg" in
        ""|/proc|/proc/*|/sys|/sys/*) ;;
        /*)
          if [ -e "$rcfg" ]; then
            rcdir=$(dirname "$rcfg")
            if [ "$rcdir" != "$cdir" ] && ! sns_anc_blocked "$rcdir"; then
              rcdst=$(stat -L -c '%U|%G|%a' "$rcdir" 2>/dev/null || true)
              [ -n "$rcdst" ] && printf "PI=parent_dir|%s|%s|%s|%s\n" "$pid" "$comm" "$rcdir" "$rcdst"
            fi
          fi
          ;;
      esac
    fi
  done | head -n 80
fi

echo "===BIZ_HOST:SYSTEMD_SANDBOX==="
if command -v systemctl >/dev/null 2>&1; then
  for svc in frps frpc new-api caddy traefik cloudflared; do
    if [ "$(sns_low 2 systemctl is-active "$svc" || true)" = "active" ]; then
      props=$(sns_low 2 systemctl show "$svc" -p User -p NoNewPrivileges -p ProtectSystem -p PrivateTmp -p ProtectHome | tr '\n' '|')
      printf "SVC_SB=%s|%s\n" "$svc" "$props"
    fi
  done
fi

echo "===BIZ_HOST:TUNNEL_MESH==="
sns_low 3 ps -eo pid=,user=,args= | awk 'tolower($0) ~ /(frps|frpc|tailscaled|wireguard)/ && $0 !~ /awk/ {print "TPROC=" $0}' | head -n 20
[ -r /proc/sys/net/ipv4/ip_forward ] && printf "IP_FORWARD=%s\n" "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)"
if command -v tailscale >/dev/null 2>&1; then
  echo "TS_INSTALLED=1"
  TS_ST=$(sns_low 3 tailscale status --json --peers=false || true)
  if [ -n "$TS_ST" ]; then
    echo "TS_RUNNING=1"
    printf "TS_SELF_JSON=%s\n" "$(printf "%s" "$TS_ST" | tr -d '\r\n' | head -c 8192)"
  fi
fi
WG_LIVE_IFACES=""
if command -v wg >/dev/null 2>&1; then
  WG_AIP=$(sns_low 2 wg show all allowed-ips || true)
  if [ -n "$WG_AIP" ]; then
    printf "%s\n" "$WG_AIP" | awk 'NF>=3 {ips=$3; for(i=4;i<=NF;i++) ips=ips "," $i; print "WG_PEER=" $1 "|" substr($2,1,8) "|" ips}' | head -n 40
    WG_LIVE_IFACES=$(printf "%s\n" "$WG_AIP" | awk 'NF>=1 {print $1}' | sort -u | tr '\n' ' ')
  fi
fi
for wgcfg in /etc/wireguard/*.conf; do
  [ -r "$wgcfg" ] || continue
  wgbase=$(basename "$wgcfg" .conf)
  case " $WG_LIVE_IFACES " in *" $wgbase "*) continue ;; esac
  sns_low 2 awk -v ifn="$wgbase" '{low=tolower($0)} low ~ /^[[:space:]]*allowedips[[:space:]]*=/ {sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]*#.*/, ""); print "WG_CONF=" ifn "|" $0}' "$wgcfg" | head -n 20
done
if command -v ip >/dev/null 2>&1; then
  sns_low 2 ip rule show | head -n 40 | sed 's/^/IP_RULE=/'
  sns_low 2 ip route show table all | awk '/table[[:space:]]+/ && $0 !~ /table[[:space:]]+(local|main|default|253|254|255)([[:space:]]|$)/ {print "IP_RT=" $0}' | head -n 60
  sns_low 2 ip -4 -o addr show | awk '$2 ~ /^(docker|br-)/ {print "DOCKER_BR=" $2 "|" $4}' | head -n 16
fi

echo "===BIZ_HOST:EGRESS_IMDS==="
echo "EG_CHECKED=1"
if command -v curl >/dev/null 2>&1; then
  IMDS_CODE=$(sns_low 2 env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY -u all_proxy -u ALL_PROXY curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --connect-timeout 1 --max-time 1 http://169.254.169.254/latest/meta-data/ || true)
  case "$IMDS_CODE" in
    [0-9][0-9][0-9]) printf "IMDS_V1_CODE=%s\n" "$IMDS_CODE" ;;
    *) echo "IMDS_V1_CODE=000" ;;
  esac
fi
if command -v iptables >/dev/null 2>&1; then
  sns_low 2 iptables -S OUTPUT | awk '/(DROP|REJECT)/ && /-d[[:space:]]+(127\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|169\.254\.)/ {print "EG_IPT=" $0}' | head -n 30
  sns_low 2 iptables -S DOCKER-USER | awk '/(DROP|REJECT)/ && /-d[[:space:]]+(127\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|169\.254\.)/ {print "EG_DOCKER=" $0}' | head -n 30
fi
if command -v nft >/dev/null 2>&1; then
  sns_low 2 nft list ruleset | awk '
    /^[[:space:]]*chain[[:space:]]+/ {in_eg=0; ch=1; next}
    ch && /hook[[:space:]]+(output|forward)/ {in_eg=1}
    /^[[:space:]]*\}/ {in_eg=0; ch=0}
    in_eg && /(drop|reject)/ && /daddr/ && /(127\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|169\.254\.)/ {print "EG_NFT=" $0}
  ' | head -n 30
fi

echo "===BIZ_HOST:COMPONENTS==="
if [ -r /etc/os-release ]; then
  awk -F= '/^(ID|VERSION_ID)=/ {gsub(/"/, "", $2); print "OS_" $1 "=" $2}' /etc/os-release 2>/dev/null
fi
printf "COMP=linux-kernel|Linux Kernel|%s\n" "$(uname -r 2>/dev/null || true)"
if command -v ssh >/dev/null 2>&1; then
  SSH_V=$(ssh -V 2>&1 | head -n 1 | tr '\r\n' ' ')
  [ -n "$SSH_V" ] && printf "COMP=openssh|OpenSSH|%s\n" "$SSH_V"
fi
if command -v openssl >/dev/null 2>&1; then
  OSSL_V=$(openssl version 2>&1 | head -n 1 | tr '\r\n' ' ')
  [ -n "$OSSL_V" ] && printf "COMP=openssl|OpenSSL|%s\n" "$OSSL_V"
fi
if command -v nginx >/dev/null 2>&1; then
  NGX_OUT=$(nginx -V 2>&1 || true)
  NGX_V=$(printf "%s\n" "$NGX_OUT" | grep -i 'nginx version:' | head -n 1)
  [ -n "$NGX_V" ] && printf "COMP=nginx|Nginx|%s\n" "$NGX_V"
  NGX_ARGS=$(printf "%s\n" "$NGX_OUT" | grep -i 'configure arguments:' | head -n 1)
  [ -n "$NGX_ARGS" ] && printf "NGINX_ARGS=%s\n" "$NGX_ARGS"
fi
if command -v caddy >/dev/null 2>&1; then
  CADDY_V=$(sns_low 2 caddy version | head -n 1 || true)
  [ -n "$CADDY_V" ] && printf "COMP=caddy|Caddy|%s\n" "$CADDY_V"
fi
if command -v traefik >/dev/null 2>&1; then
  TRK_V=$(sns_low 2 traefik version | grep -i 'Version:' | head -n 1 || true)
  [ -n "$TRK_V" ] && printf "COMP=traefik|Traefik|%s\n" "$TRK_V"
fi
if command -v docker >/dev/null 2>&1; then
  DK_V=$(sns_low 2 docker version --format '{{.Server.Version}}' | head -n 1 || true)
  [ -n "$DK_V" ] && printf "COMP=docker|Docker|%s\n" "$DK_V"
fi
if command -v mysqld >/dev/null 2>&1; then
  MY_V=$(mysqld --version 2>&1 | head -n 1)
  [ -n "$MY_V" ] && printf "COMP=mysql|MySQL / MariaDB|%s\n" "$MY_V"
elif command -v mysql >/dev/null 2>&1; then
  MY_V=$(mysql --version 2>&1 | head -n 1)
  [ -n "$MY_V" ] && printf "COMP=mysql|MySQL / MariaDB|%s\n" "$MY_V"
fi
if command -v postgres >/dev/null 2>&1; then
  PG_V=$(postgres --version 2>&1 | head -n 1)
  [ -n "$PG_V" ] && printf "COMP=postgresql|PostgreSQL|%s\n" "$PG_V"
elif command -v psql >/dev/null 2>&1; then
  PG_V=$(psql --version 2>&1 | head -n 1)
  [ -n "$PG_V" ] && printf "COMP=postgresql|PostgreSQL|%s\n" "$PG_V"
fi
if command -v redis-server >/dev/null 2>&1; then
  RD_V=$(redis-server --version 2>&1 | head -n 1)
  [ -n "$RD_V" ] && printf "COMP=redis|Redis|%s\n" "$RD_V"
fi
if command -v frps >/dev/null 2>&1; then
  FRP_V=$(sns_low 2 frps -v | head -n 1 || true)
  [ -n "$FRP_V" ] && printf "COMP=frp|FRP|%s\n" "$FRP_V"
elif command -v frpc >/dev/null 2>&1; then
  FRP_V=$(sns_low 2 frpc -v | head -n 1 || true)
  [ -n "$FRP_V" ] && printf "COMP=frp|FRP|%s\n" "$FRP_V"
fi
if command -v tailscale >/dev/null 2>&1; then
  TS_V=$(sns_low 2 tailscale version | head -n 1 || true)
  [ -n "$TS_V" ] && printf "COMP=tailscale|Tailscale|%s\n" "$TS_V"
fi
if command -v dpkg-query >/dev/null 2>&1; then
  sns_low 3 dpkg-query -W -f='DPKG=${Package}|${Version}\n' openssh-server openssl nginx nginx-core nginx-full docker-ce docker.io mariadb-server mysql-server postgresql redis-server "linux-image-$(uname -r 2>/dev/null || echo none)" 2>/dev/null | head -n 20
elif command -v rpm >/dev/null 2>&1; then
  sns_low 3 rpm -q --qf 'RPM=%{NAME}|%{VERSION}-%{RELEASE}\n' openssh-server openssl nginx docker-ce mariadb-server mysql-server postgresql-server redis kernel 2>/dev/null | grep -v 'is not installed' | head -n 20
fi
`)

	if !skipHeavy {
		b.WriteString("echo \"===BIZ_HOST:WEBROOT===\"\n")
		var explicitEmit strings.Builder
		for _, cr := range cleanRoots {
			fmt.Fprintf(&explicitEmit, "  printf '%%s\\n' '%s'\n", cr)
		}
		fmt.Fprintf(&b, `WR_HAS_EXPLICIT=%d
WR_CFG_FOUND=0
for _chk in /etc/nginx/conf.d /etc/nginx/sites-enabled /www/server/panel/vhost/nginx /opt/1panel/apps/openresty/openresty/conf/conf.d /etc/nginx/nginx.conf /www/server/nginx/conf/nginx.conf /etc/caddy/Caddyfile /etc/caddy/conf.d /etc/apache2/sites-enabled /etc/httpd/conf.d /www/server/panel/vhost/apache; do
  if [ -e "$_chk" ]; then WR_CFG_FOUND=1; break; fi
done
WR_LIST=$(
  (
%s  for _nd in /etc/nginx/conf.d /etc/nginx/sites-enabled /www/server/panel/vhost/nginx /opt/1panel/apps/openresty/openresty/conf/conf.d; do
    [ -d "$_nd" ] || continue
    for _nf in "$_nd"/*; do
      [ -f "$_nf" ] && [ -r "$_nf" ] || continue
      case "$_nf" in *.bak|*.disabled|*.off|*.old|*~) continue ;; esac
      awk '{gsub(/\r/, "")} /^[[:space:]]*#/ {next} /^[[:space:]]*(root|alias)[[:space:]]+/ { sub(/^[[:space:]]*(root|alias)[[:space:]]+/, ""); sub(/[[:space:]]*;.*/, ""); gsub(/^["'\'']|["'\'']$/, ""); gsub(/\/+$/, ""); if ($0 ~ /^\// && $0 !~ /\$/) print $0 }' "$_nf" 2>/dev/null
    done
  done
  for _nc in /etc/nginx/nginx.conf /www/server/nginx/conf/nginx.conf; do
    [ -f "$_nc" ] && [ -r "$_nc" ] || continue
    awk '{gsub(/\r/, "")} /^[[:space:]]*#/ {next} /^[[:space:]]*(root|alias)[[:space:]]+/ { sub(/^[[:space:]]*(root|alias)[[:space:]]+/, ""); sub(/[[:space:]]*;.*/, ""); gsub(/^["'\'']|["'\'']$/, ""); gsub(/\/+$/, ""); if ($0 ~ /^\// && $0 !~ /\$/) print $0 }' "$_nc" 2>/dev/null
  done
  for _cf in /etc/caddy/Caddyfile /etc/caddy/conf.d/*; do
    [ -f "$_cf" ] && [ -r "$_cf" ] || continue
    case "$_cf" in *.bak|*.disabled|*.off|*.old|*~) continue ;; esac
    awk '{gsub(/\r/, "")} /^[[:space:]]*#/ {next} /^[[:space:]]*root[[:space:]]+/ { sub(/^[[:space:]]*root[[:space:]]+/, ""); sub(/^\*[[:space:]]+/, ""); sub(/[[:space:]]*#.*/, ""); sub(/[[:space:]]+$/, ""); gsub(/^["'\'']|["'\'']$/, ""); gsub(/\/+$/, ""); if ($0 ~ /^\// && $0 !~ /\$/) print $0 }' "$_cf" 2>/dev/null
  done
  for _ad in /etc/apache2/sites-enabled /etc/httpd/conf.d /www/server/panel/vhost/apache; do
    [ -d "$_ad" ] || continue
    for _af in "$_ad"/*; do
      [ -f "$_af" ] && [ -r "$_af" ] || continue
      case "$_af" in *.bak|*.disabled|*.off|*.old|*~) continue ;; esac
      awk '{gsub(/\r/, "")} /^[[:space:]]*#/ {next} tolower($1) == "documentroot" && NF >= 2 { r=$2; gsub(/^["'\'']|["'\'']$/, "", r); gsub(/\/+$/, "", r); if (r ~ /^\// && r !~ /\$/) print r }' "$_af" 2>/dev/null
    done
  done
  ) | awk '
    $0 == "" || $0 == "/" || $0 ~ /\.\./ || $0 ~ /\*/ { next }
    $0 == "/www/server/stop" || $0 ~ /^\/www\/server\/stop\// { next }
    $0 == "/www/server/nginx/html" || $0 == "/usr/share/nginx/html" || $0 == "/var/www/default" || $0 == "/etc/nginx/html" || $0 == "/usr/local/openresty/nginx/html" || $0 == "/opt/1panel/apps/openresty/openresty/www/common" { next }
    !seen[$0]++ { print $0 }
  ' | head -n 24
)
if [ -z "$WR_LIST" ] && [ "$WR_HAS_EXPLICIT" = "0" ] && [ "$WR_CFG_FOUND" = "0" ] && [ -d "/var/www/html" ]; then
  WR_LIST="/var/www/html"
fi
if [ -n "$WR_LIST" ]; then
  printf "%%s\n" "$WR_LIST" | while IFS= read -r wr; do
    [ -d "$wr" ] || continue
    sns_low 3 find "$wr" -maxdepth 3 -type f \( -name '*.sql' -o -name '*.sql.gz' -o -name '*.bak' -o -name '*.tar.gz' -o -name '*.tgz' -o -name '*.zip' -o -name '.env' \) 2>/dev/null | head -n 20 | sed 's/^/WR_BAK=/'
    sns_low 3 find "$wr" -maxdepth 4 -type f \( -name '*.php' -o -name '*.jsp' -o -name '*.phtml' \) -mtime -2 2>/dev/null | head -n 15 | sed 's/^/WR_RECENT=/'
  done
fi
`, boolToInt(len(cleanRoots) > 0), explicitEmit.String())
	}

	b.WriteString("echo \"===SNS_BIZ_HOST_END===\"\ntrue\n")
	return b.String()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// HostAuditRawData holds parsed remote Inside-Out host defense telemetry prior to Outside-In correlation.
type HostAuditRawData struct {
	Complete                bool
	Listening               []vault.ListeningPortStat
	FirewallBackend         string
	FirewallDefaultIncoming string
	FirewallAllowsPorts     map[int]bool
	FirewallRestrictedPorts map[int]bool
	UFWRules                []ufwParsedRule
	NFTDefaultDrop          bool
	DockerNATPorts          map[int]string // hostPort -> containerName/rule
	DockerUserHasRules      bool
	PrivilegeInversions     []vault.PrivilegeInversionFinding
	SSHDPosture             vault.SSHDEffectivePosture
	ContainerRisks          []vault.ContainerSecurityFinding
	SystemdSandboxRisks     []vault.SystemdSandboxFinding
	TunnelMesh              vault.HostTunnelMeshSummary
	EgressAudit             vault.HostEgressAudit
	OSDistroID              string
	OSDistroVersion         string
	Components              []vault.HostComponentFingerprint
	WebrootFindings         []vault.WebrootIOCFinding
}

// ParseHostDefenseOutput parses the structured output emitted by BuildHostDefenseScript.
func ParseHostDefenseOutput(stdout string) HostAuditRawData {
	res := HostAuditRawData{
		Complete:                strings.Contains(stdout, "===SNS_BIZ_HOST_END==="),
		FirewallAllowsPorts:     make(map[int]bool),
		FirewallRestrictedPorts: make(map[int]bool),
		DockerNATPorts:          make(map[int]string),
	}
	section := ""
	dockerPortOwner := make(map[int]string)
	nftSkipChain := false
	compByID := make(map[string]*vault.HostComponentFingerprint)
	var nginxArgsRaw string
	distroPkgs := make(map[string]string) // pkgName -> version
	distroPkgSrc := ""
	var ipRules []string
	var ipRoutes []string
	seenPI := make(map[string]bool)

	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "===BIZ_HOST:") && strings.HasSuffix(line, "===") {
			section = strings.TrimSuffix(strings.TrimPrefix(line, "===BIZ_HOST:"), "===")
			continue
		}
		switch section {
		case "LISTEN":
			if !strings.HasPrefix(line, "LP=") {
				continue
			}
			parts := strings.SplitN(strings.TrimPrefix(line, "LP="), "|", 3)
			if len(parts) < 2 {
				continue
			}
			proto := strings.ToLower(strings.TrimSpace(parts[0]))
			m := ssHostPortRe.FindStringSubmatch(strings.TrimSpace(parts[1]))
			if len(m) != 3 {
				continue
			}
			port, err := strconv.Atoi(m[2])
			if err != nil || port <= 0 || port > 65535 {
				continue
			}
			bindAddr := strings.Trim(strings.TrimSpace(m[1]), "[]")
			if bindAddr == "*" {
				bindAddr = "0.0.0.0"
			}
			procName := ""
			pid := 0
			if len(parts) == 3 {
				if pm := ssProcPIDRe.FindStringSubmatch(parts[2]); len(pm) == 3 {
					procName = pm[1]
					pid, _ = strconv.Atoi(pm[2])
				} else if nm := netstatProcPIDRe.FindStringSubmatch(strings.TrimSpace(parts[2])); len(nm) == 3 {
					pid, _ = strconv.Atoi(nm[1])
					procName = nm[2]
				}
			}
			pub := isBindPublicExposed(bindAddr)
			res.Listening = append(res.Listening, vault.ListeningPortStat{
				Proto:         proto,
				BindAddr:      bindAddr,
				Port:          port,
				PublicExposed: pub,
				PID:           pid,
				Process:       procName,
			})

		case "FIREWALL":
			switch {
			case strings.HasPrefix(line, "FW_BACKEND="):
				res.FirewallBackend = strings.TrimSpace(strings.TrimPrefix(line, "FW_BACKEND="))
			case strings.HasPrefix(line, "FW_DEFAULT_IN="):
				res.FirewallDefaultIncoming = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "FW_DEFAULT_IN=")))
			case strings.HasPrefix(line, "FW_RULE="):
				rule := strings.TrimSpace(strings.TrimPrefix(line, "FW_RULE="))
				if parsed, ok := parseUFWFullRule(rule); ok {
					res.UFWRules = append(res.UFWRules, parsed)
				}
			case strings.HasPrefix(line, "UFW_IPT="):
				rule := strings.TrimSpace(strings.TrimPrefix(line, "UFW_IPT="))
				if parsed, ok := parseUFWIptablesRule(rule, false); ok {
					res.UFWRules = append(res.UFWRules, parsed)
				}
			case strings.HasPrefix(line, "UFW_IP6T="):
				rule := strings.TrimSpace(strings.TrimPrefix(line, "UFW_IP6T="))
				if parsed, ok := parseUFWIptablesRule(rule, true); ok {
					res.UFWRules = append(res.UFWRules, parsed)
				}
			case strings.HasPrefix(line, "NFT="):
				nftLine := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "NFT=")))
				if strings.HasPrefix(nftLine, "chain ") || nftLine == "}" {
					nftSkipChain = false
					continue
				}
				if strings.Contains(nftLine, "hook ") {
					nftSkipChain = !strings.Contains(nftLine, "hook input")
				}
				if nftSkipChain {
					continue
				}
				if strings.Contains(nftLine, "policy drop") || strings.Contains(nftLine, "policy reject") {
					res.NFTDefaultDrop = true
				}
				if strings.Contains(nftLine, "accept") {
					targetMap := res.FirewallAllowsPorts
					if isNFTRuleSourceOrPrivateRestricted(nftLine) {
						targetMap = res.FirewallRestrictedPorts
					}
					addPortRange := func(a, b int) {
						if a <= 0 || a > 65535 {
							return
						}
						if b < a || b > 65535 || b-a > 100 {
							targetMap[a] = true
							return
						}
						for p := a; p <= b; p++ {
							targetMap[p] = true
						}
					}
					for _, m := range nftDportSingleRe.FindAllStringSubmatch(nftLine, -1) {
						p1, _ := strconv.Atoi(m[1])
						p2 := p1
						if len(m) >= 3 && m[2] != "" {
							p2, _ = strconv.Atoi(m[2])
						}
						addPortRange(p1, p2)
					}
					for _, m := range nftDportSetRe.FindAllStringSubmatch(nftLine, -1) {
						for _, tok := range strings.Split(m[1], ",") {
							tok = strings.TrimSpace(tok)
							if dash := strings.IndexByte(tok, '-'); dash > 0 {
								p1, err1 := strconv.Atoi(strings.TrimSpace(tok[:dash]))
								p2, err2 := strconv.Atoi(strings.TrimSpace(tok[dash+1:]))
								if err1 == nil && err2 == nil {
									addPortRange(p1, p2)
								}
							} else if p, err := strconv.Atoi(tok); err == nil {
								addPortRange(p, p)
							}
						}
					}
				}
			case strings.HasPrefix(line, "FWD_PORTS="):
				for _, tok := range strings.Fields(strings.TrimPrefix(line, "FWD_PORTS=")) {
					if idx := strings.IndexByte(tok, '/'); idx > 0 {
						portPart := tok[:idx]
						if dash := strings.IndexByte(portPart, '-'); dash > 0 {
							p1, err1 := strconv.Atoi(portPart[:dash])
							p2, err2 := strconv.Atoi(portPart[dash+1:])
							if err1 == nil && err2 == nil && p1 > 0 && p2 >= p1 && p2 <= 65535 && p2-p1 <= 100 {
								for p := p1; p <= p2; p++ {
									res.FirewallAllowsPorts[p] = true
								}
							} else if err1 == nil && p1 > 0 && p1 <= 65535 {
								res.FirewallAllowsPorts[p1] = true
							}
						} else if p, err := strconv.Atoi(portPart); err == nil && p > 0 && p <= 65535 {
							res.FirewallAllowsPorts[p] = true
						}
					}
				}
			case strings.HasPrefix(line, "FWD_SERVICES="):
				for _, svc := range strings.Fields(strings.TrimPrefix(line, "FWD_SERVICES=")) {
					switch strings.ToLower(svc) {
					case "ssh":
						res.FirewallAllowsPorts[22] = true
					case "http":
						res.FirewallAllowsPorts[80] = true
					case "https":
						res.FirewallAllowsPorts[443] = true
					}
				}
			case strings.HasPrefix(line, "DOCKER_NAT="):
				rule := strings.TrimPrefix(line, "DOCKER_NAT=")
				if !isDockerNATRulePublic(rule) {
					continue
				}
				if idx := strings.Index(rule, "--dport "); idx >= 0 {
					rest := strings.Fields(rule[idx+len("--dport "):])
					if len(rest) > 0 {
						if p, err := strconv.Atoi(rest[0]); err == nil && p > 0 {
							res.DockerNATPorts[p] = "iptables-DOCKER"
						}
					}
				}
			case strings.HasPrefix(line, "DOCKER_USER="):
				rule := strings.TrimPrefix(line, "DOCKER_USER=")
				if strings.Contains(rule, "DROP") || strings.Contains(rule, "REJECT") {
					res.DockerUserHasRules = true
				}
			}

		case "DOCKER":
			if strings.HasPrefix(line, "DPS=") {
				parts := strings.SplitN(strings.TrimPrefix(line, "DPS="), "|", 4)
				if len(parts) == 4 {
					cname := strings.TrimSpace(parts[1])
					for _, m := range dockerPortRe.FindAllStringSubmatch(parts[3], -1) {
						if len(m) >= 2 {
							if hp, err := strconv.Atoi(m[1]); err == nil && hp > 0 {
								dockerPortOwner[hp] = cname
								res.DockerNATPorts[hp] = cname
							}
						}
					}
				}
			} else if strings.HasPrefix(line, "DINS=") {
				if finding, ok := parseDockerInspectSecurityLine(strings.TrimPrefix(line, "DINS=")); ok {
					res.ContainerRisks = append(res.ContainerRisks, finding)
				}
			}

		case "SSHD":
			if strings.HasPrefix(line, "SSHD=") || strings.HasPrefix(line, "SSHD_STATIC=") {
				res.SSHDPosture.Checked = true
				kv := line[strings.IndexByte(line, '=')+1:]
				parts := strings.SplitN(kv, "=", 2)
				if len(parts) == 2 {
					k, v := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
					switch k {
					case "passwordauthentication":
						res.SSHDPosture.PasswordAuth = v
					case "kbdinteractiveauthentication", "challengeresponseauthentication":
						if res.SSHDPosture.KbdInteractiveAuth == "" || v == "yes" {
							res.SSHDPosture.KbdInteractiveAuth = v
						}
					case "permitrootlogin":
						res.SSHDPosture.PermitRootLogin = v
					case "permitemptypasswords":
						res.SSHDPosture.PermitEmptyPasswords = v
					}
				}
			}

		case "PRIV_INV":
			if strings.HasPrefix(line, "PI=") {
				if f, ok := parsePrivilegeInversionLine(strings.TrimPrefix(line, "PI=")); ok {
					dedupKey := f.PathKind + "\x00" + f.Path
					if !seenPI[dedupKey] {
						seenPI[dedupKey] = true
						res.PrivilegeInversions = append(res.PrivilegeInversions, f)
					}
				}
			}

		case "SYSTEMD_SANDBOX":
			if strings.HasPrefix(line, "SVC_SB=") {
				if f, ok := parseSystemdSandboxLine(strings.TrimPrefix(line, "SVC_SB=")); ok {
					res.SystemdSandboxRisks = append(res.SystemdSandboxRisks, f)
				}
			}

		case "TUNNEL_MESH":
			switch {
			case strings.HasPrefix(line, "TPROC="):
				tp := strings.TrimSpace(strings.TrimPrefix(line, "TPROC="))
				if len(tp) > 160 {
					tp = tp[:160] + "..."
				}
				res.TunnelMesh.FRPProcesses = append(res.TunnelMesh.FRPProcesses, tp)
			case strings.HasPrefix(line, "IP_FORWARD="):
				res.TunnelMesh.IPForwardEnabled = strings.TrimSpace(strings.TrimPrefix(line, "IP_FORWARD=")) == "1"
			case line == "TS_INSTALLED=1":
				res.TunnelMesh.TailscaleInstalled = true
			case line == "TS_RUNNING=1":
				res.TunnelMesh.TailscaleRunning = true
			case strings.HasPrefix(line, "TS_SELF_JSON="):
				exitOpt, routes := parseTailscaleSelfJSON(strings.TrimPrefix(line, "TS_SELF_JSON="))
				if exitOpt {
					res.TunnelMesh.ExitNodeAdvertised = true
				}
				for _, rt := range routes {
					if !slices.Contains(res.TunnelMesh.AdvertisedSubnets, rt) {
						res.TunnelMesh.AdvertisedSubnets = append(res.TunnelMesh.AdvertisedSubnets, rt)
					}
				}
			case strings.HasPrefix(line, "TS_JSON="):
				jline := strings.TrimSpace(strings.TrimPrefix(line, "TS_JSON="))
				if strings.Contains(jline, `"ExitNodeOption": true`) {
					res.TunnelMesh.ExitNodeAdvertised = true
				}
				if strings.Contains(jline, `"PrimaryRoutes"`) && !strings.Contains(jline, "null") && !strings.Contains(jline, "[]") {
					res.TunnelMesh.AdvertisedSubnets = append(res.TunnelMesh.AdvertisedSubnets, jline)
				}
			case strings.HasPrefix(line, "WG_PEER="):
				parts := strings.SplitN(strings.TrimPrefix(line, "WG_PEER="), "|", 3)
				if len(parts) == 3 {
					iface := strings.TrimSpace(parts[0])
					peerPrefix := strings.TrimSpace(parts[1])
					allowedIPs := strings.TrimSpace(parts[2])
					if iface != "" && !slices.Contains(res.TunnelMesh.WireGuardInterfaces, iface) {
						res.TunnelMesh.WireGuardInterfaces = append(res.TunnelMesh.WireGuardInterfaces, iface)
					}
					for _, broad := range findBroadWireGuardAllowedIPs(iface, peerPrefix, allowedIPs) {
						if !slices.Contains(res.TunnelMesh.WireGuardBroadPeers, broad) {
							res.TunnelMesh.WireGuardBroadPeers = append(res.TunnelMesh.WireGuardBroadPeers, broad)
						}
					}
				}
			case strings.HasPrefix(line, "WG_CONF="):
				parts := strings.SplitN(strings.TrimPrefix(line, "WG_CONF="), "|", 2)
				if len(parts) == 2 {
					iface := strings.TrimSpace(parts[0])
					allowedIPs := strings.TrimSpace(parts[1])
					if iface != "" && !slices.Contains(res.TunnelMesh.WireGuardInterfaces, iface) {
						res.TunnelMesh.WireGuardInterfaces = append(res.TunnelMesh.WireGuardInterfaces, iface)
					}
					for _, broad := range findBroadWireGuardAllowedIPs(iface, "conf", allowedIPs) {
						if !slices.Contains(res.TunnelMesh.WireGuardBroadPeers, broad) {
							res.TunnelMesh.WireGuardBroadPeers = append(res.TunnelMesh.WireGuardBroadPeers, broad)
						}
					}
				}
			case strings.HasPrefix(line, "IP_RULE="):
				ipRules = append(ipRules, strings.TrimSpace(strings.TrimPrefix(line, "IP_RULE=")))
			case strings.HasPrefix(line, "IP_RT="):
				ipRoutes = append(ipRoutes, strings.TrimSpace(strings.TrimPrefix(line, "IP_RT=")))
			case strings.HasPrefix(line, "DOCKER_BR="):
				parts := strings.SplitN(strings.TrimPrefix(line, "DOCKER_BR="), "|", 2)
				if len(parts) == 2 {
					if pfx, err := netip.ParsePrefix(strings.TrimSpace(parts[1])); err == nil {
						cidr := pfx.Masked().String()
						if !slices.Contains(res.TunnelMesh.DockerBridgeSubnets, cidr) {
							res.TunnelMesh.DockerBridgeSubnets = append(res.TunnelMesh.DockerBridgeSubnets, cidr)
						}
					}
				}
			}

		case "EGRESS_IMDS":
			res.EgressAudit.Checked = true
			switch {
			case line == "EG_CHECKED=1":
				res.EgressAudit.Checked = true
			case strings.HasPrefix(line, "IMDS_V1_CODE="):
				res.EgressAudit.IMDSv1Checked = true
				code, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "IMDS_V1_CODE=")))
				res.EgressAudit.IMDSStatusCode = code
				if code == 200 {
					res.EgressAudit.IMDSv1Exposed = true
				}
			case strings.HasPrefix(line, "EG_IPT=") || strings.HasPrefix(line, "EG_DOCKER=") || strings.HasPrefix(line, "EG_NFT="):
				rule := line[strings.IndexByte(line, '=')+1:]
				lowRule := strings.ToLower(rule)
				// Reject source-only / inbound anti-spoofing rules that do not constrain destination egress.
				if strings.HasPrefix(line, "EG_NFT=") && strings.Contains(lowRule, "saddr") && !strings.Contains(lowRule, "daddr") {
					break
				}
				if (strings.HasPrefix(line, "EG_IPT=") || strings.HasPrefix(line, "EG_DOCKER=")) && strings.Contains(lowRule, " -s ") && !strings.Contains(lowRule, " -d ") {
					break
				}
				if len(res.EgressAudit.EgressRulesFound) < 20 {
					res.EgressAudit.EgressRulesFound = append(res.EgressAudit.EgressRulesFound, rule)
				}
				if ruleMatchesEgressDest(lowRule, "loopback") {
					res.EgressAudit.BlocksLoopback = true
				}
				if ruleMatchesEgressDest(lowRule, "private") {
					res.EgressAudit.BlocksPrivateNet = true
				}
				if ruleMatchesEgressDest(lowRule, "metadata") {
					res.EgressAudit.BlocksMetadata = true
				}
			}

		case "COMPONENTS":
			switch {
			case strings.HasPrefix(line, "OS_ID="):
				res.OSDistroID = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "OS_ID=")))
			case strings.HasPrefix(line, "OS_VERSION_ID="):
				res.OSDistroVersion = strings.TrimSpace(strings.TrimPrefix(line, "OS_VERSION_ID="))
			case strings.HasPrefix(line, "COMP="):
				parts := strings.SplitN(strings.TrimPrefix(line, "COMP="), "|", 3)
				if len(parts) == 3 {
					cid := strings.ToLower(strings.TrimSpace(parts[0]))
					cname := strings.TrimSpace(parts[1])
					rawVer := strings.TrimSpace(parts[2])
					upVer := extractComponentVersion(cid, rawVer)
					if cid != "" && upVer != "" {
						compByID[cid] = &vault.HostComponentFingerprint{
							ComponentID:     cid,
							Name:            cname,
							UpstreamVersion: upVer,
							Source:          "binary",
						}
					}
				}
			case strings.HasPrefix(line, "NGINX_ARGS="):
				nginxArgsRaw = strings.TrimPrefix(line, "NGINX_ARGS=")
			case strings.HasPrefix(line, "DPKG="):
				parts := strings.SplitN(strings.TrimPrefix(line, "DPKG="), "|", 2)
				if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
					distroPkgs[strings.ToLower(strings.TrimSpace(parts[0]))] = strings.TrimSpace(parts[1])
					distroPkgSrc = "dpkg"
				}
			case strings.HasPrefix(line, "RPM="):
				parts := strings.SplitN(strings.TrimPrefix(line, "RPM="), "|", 2)
				if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
					distroPkgs[strings.ToLower(strings.TrimSpace(parts[0]))] = strings.TrimSpace(parts[1])
					distroPkgSrc = "rpm"
				}
			}

		case "WEBROOT":
			if strings.HasPrefix(line, "WR_BAK=") {
				p := strings.TrimSpace(strings.TrimPrefix(line, "WR_BAK="))
				if p != "" {
					res.WebrootFindings = append(res.WebrootFindings, vault.WebrootIOCFinding{
						Path:     p,
						Kind:     "backup_residue",
						Detail:   "Web 可访问目录中残留敏感备份/环境文件，易被公开下载窃取数据与凭据",
						Severity: "critical",
					})
				}
			} else if strings.HasPrefix(line, "WR_RECENT=") {
				p := strings.TrimSpace(strings.TrimPrefix(line, "WR_RECENT="))
				if p != "" {
					res.WebrootFindings = append(res.WebrootFindings, vault.WebrootIOCFinding{
						Path:     p,
						Kind:     "recent_script",
						Detail:   "近 48 小时内发生修改的动态脚本文件，请核实是否为正常发布或疑似 WebShell 植入",
						Severity: "warning",
					})
				}
			}
		}
	}

	// Merge container names into DockerNATPorts
	for p, cname := range dockerPortOwner {
		res.DockerNATPorts[p] = cname
	}

	// Materialize effective UFW allow/restricted port maps for referenced and listening ports using first-match-wins semantics.
	if len(res.UFWRules) > 0 {
		candidatePorts := make(map[int]bool)
		for _, r := range res.UFWRules {
			if r.AllPorts {
				continue
			}
			for _, rng := range r.Ranges {
				if rng.End-rng.Start <= 100 {
					for p := rng.Start; p <= rng.End; p++ {
						candidatePorts[p] = true
					}
				} else {
					candidatePorts[rng.Start] = true
				}
			}
		}
		for _, lp := range res.Listening {
			if lp.Port > 0 && lp.Port <= 65535 {
				candidatePorts[lp.Port] = true
			}
		}
		for p := range res.DockerNATPorts {
			if p > 0 && p <= 65535 {
				candidatePorts[p] = true
			}
		}
		for p := range candidatePorts {
			switch evalUFWPort(res, "", p, "::") {
			case "allow":
				res.FirewallAllowsPorts[p] = true
			case "restricted":
				res.FirewallRestrictedPorts[p] = true
			}
		}
	}

	// Evaluate Linux policy routing anomalies
	res.TunnelMesh.PolicyRouteAnomalies = detectPolicyRouteAnomalies(ipRules, ipRoutes, res.TunnelMesh.TailscaleRunning)

	// Finalize collected component fingerprints with distro packages & Nginx loaded modules
	if len(compByID) > 0 {
		if ngx, ok := compByID["nginx"]; ok && nginxArgsRaw != "" {
			ngx.LoadedModules = extractNginxLoadedModules(nginxArgsRaw)
		}
		distroPkgMap := map[string][]string{
			"linux-kernel": {"linux-image", "kernel"},
			"openssh":      {"openssh-server"},
			"openssl":      {"openssl"},
			"nginx":        {"nginx", "nginx-full", "nginx-core"},
			"docker":       {"docker-ce", "docker.io"},
			"mysql":        {"mariadb-server", "mysql-server"},
			"postgresql":   {"postgresql", "postgresql-server"},
			"redis":        {"redis-server", "redis"},
		}
		ids := make([]string, 0, len(compByID))
		for id := range compByID {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			c := compByID[id]
			c.DistroID = res.OSDistroID
			c.DistroVersion = res.OSDistroVersion
			for _, candidatePkg := range distroPkgMap[id] {
				for pkgName, pkgVer := range distroPkgs {
					if pkgName == candidatePkg || (candidatePkg == "linux-image" && strings.HasPrefix(pkgName, "linux-image-")) {
						c.DistroPackage = pkgName
						c.DistroPkgVersion = pkgVer
						if distroPkgSrc != "" {
							c.Source = distroPkgSrc
						}
						break
					}
				}
				if c.DistroPkgVersion != "" {
					break
				}
			}
			res.Components = append(res.Components, *c)
		}
	}

	// Evaluate sshd -T effective weaknesses
	if res.SSHDPosture.Checked {
		if res.SSHDPosture.PermitEmptyPasswords == "yes" {
			res.SSHDPosture.WeakFindings = append(res.SSHDPosture.WeakFindings, "PermitEmptyPasswords=yes（允许空密码登录）")
		}
		if res.SSHDPosture.PasswordAuth == "yes" {
			res.SSHDPosture.WeakFindings = append(res.SSHDPosture.WeakFindings, "PasswordAuthentication=yes（仍启用 SSH 密码认证）")
		}
		if res.SSHDPosture.KbdInteractiveAuth == "yes" {
			res.SSHDPosture.WeakFindings = append(res.SSHDPosture.WeakFindings, "KbdInteractiveAuthentication=yes（仍启用键盘交互认证）")
		}
		if res.SSHDPosture.PermitRootLogin == "yes" && (res.SSHDPosture.PasswordAuth == "yes" || res.SSHDPosture.KbdInteractiveAuth == "yes") {
			res.SSHDPosture.WeakFindings = append(res.SSHDPosture.WeakFindings, "PermitRootLogin=yes 且未禁密码认证")
		}
	}

	return res
}

func isBindPublicExposed(bindAddr string) bool {
	b := strings.Trim(strings.TrimSpace(bindAddr), "[]")
	if idx := strings.IndexByte(b, '%'); idx > 0 {
		b = b[:idx]
	}
	if b == "" || b == "0.0.0.0" || b == "::" || b == "*" {
		return true
	}
	addr, err := netip.ParseAddr(b)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return false
	}
	// Tailscale CGNAT 100.64.0.0/10 & Docker bridge 172.16.0.0/12 are private overlay/bridge, not direct public internet
	if cgnat, err := netip.ParsePrefix("100.64.0.0/10"); err == nil && cgnat.Contains(addr) {
		return false
	}
	return !addr.IsPrivate()
}

// isDockerNATRulePublic returns false when an iptables DOCKER NAT rule explicitly restricts destination (-d)
// to a loopback or private address (e.g. `-p 127.0.0.1:3306:3306` -> `-d 127.0.0.1/32`).
func isDockerNATRulePublic(rule string) bool {
	fields := strings.Fields(rule)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "-d" || fields[i] == "--destination" {
			dest := strings.TrimSpace(fields[i+1])
			if pfx, err := netip.ParsePrefix(dest); err == nil {
				if pfx.Bits() == 0 {
					return true
				}
				return isBindPublicExposed(pfx.Addr().String())
			}
			return isBindPublicExposed(dest)
		}
	}
	return true
}

func parseTailscaleSelfJSON(raw string) (exitNode bool, routes []string) {
	var parsed struct {
		Self struct {
			ExitNodeOption bool     `json:"ExitNodeOption"`
			PrimaryRoutes  []string `json:"PrimaryRoutes"`
		} `json:"Self"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &parsed); err != nil {
		return false, nil
	}
	for _, r := range parsed.Self.PrimaryRoutes {
		if t := strings.TrimSpace(r); t != "" {
			routes = append(routes, t)
		}
	}
	return parsed.Self.ExitNodeOption, routes
}

func parsePrivilegeInversionLine(raw string) (vault.PrivilegeInversionFinding, bool) {
	// Format: pathKind|pid|comm|path|owner|group|octalMode[|blocked|open]
	parts := strings.SplitN(raw, "|", 8)
	if len(parts) < 7 {
		return vault.PrivilegeInversionFinding{}, false
	}
	if len(parts) >= 8 && strings.EqualFold(strings.TrimSpace(parts[7]), "blocked") {
		return vault.PrivilegeInversionFinding{}, false
	}
	pathKind := strings.TrimSpace(parts[0])
	pid, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
	proc := strings.TrimSpace(parts[2])
	targetPath := strings.TrimSpace(parts[3])
	owner := strings.TrimSpace(parts[4])
	group := strings.TrimSpace(parts[5])
	modeStr := strings.TrimSpace(parts[6])

	// Ignore harmless system temp/root-only dirs and defense-in-depth reject kernel thread PID 2,
	// procfs/sysfs pseudo-paths (e.g. /proc/<pid>/exe 0777 symlink), and unlinked (deleted) binaries.
	if pid == 2 ||
		targetPath == "" || targetPath == "/" || targetPath == "/etc" || targetPath == "/var" || targetPath == "/usr" ||
		targetPath == "/proc" || strings.HasPrefix(targetPath, "/proc/") ||
		targetPath == "/sys" || strings.HasPrefix(targetPath, "/sys/") ||
		strings.HasSuffix(targetPath, " (deleted)") {
		return vault.PrivilegeInversionFinding{}, false
	}
	modeVal, err := strconv.ParseUint(modeStr, 8, 32)
	if err != nil {
		return vault.PrivilegeInversionFinding{}, false
	}

	ownerNonRoot := owner != "" && owner != "root" && owner != "0"
	groupNonRoot := group != "" && group != "root" && group != "0"
	worldWritable := (modeVal & 0o002) != 0
	groupWritableByNonRoot := (modeVal&0o020) != 0 && groupNonRoot
	worldReadable := (modeVal & 0o004) != 0
	stickyDir := pathKind == "parent_dir" && (modeVal&0o1000) != 0

	writableByNonRoot := ownerNonRoot || ((worldWritable || groupWritableByNonRoot) && !stickyDir)
	readableSensitiveConfig := pathKind == "config" && (worldReadable || ownerNonRoot) && isSensitiveConfigPath(targetPath)

	if !writableByNonRoot && !readableSensitiveConfig {
		return vault.PrivilegeInversionFinding{}, false
	}

	sev := "warning"
	var reasons []string
	if ownerNonRoot {
		sev = "critical"
		reasons = append(reasons, fmt.Sprintf("归属非 root 用户 %s:%s", owner, group))
	}
	if worldWritable {
		sev = "critical"
		reasons = append(reasons, fmt.Sprintf("权限 %s 允许任意用户写入", modeStr))
	} else if groupWritableByNonRoot {
		sev = "critical"
		reasons = append(reasons, fmt.Sprintf("权限 %s 允许非 root 属组 (%s) 写入", modeStr, group))
	}
	if readableSensitiveConfig && !writableByNonRoot {
		reasons = append(reasons, fmt.Sprintf("敏感配置权限 %s 允许其他低权用户读取凭据（建议收敛为 0600/0640）", modeStr))
	}

	return vault.PrivilegeInversionFinding{
		PID:               pid,
		Process:           proc,
		PathKind:          pathKind,
		Path:              targetPath,
		Owner:             owner + ":" + group,
		Mode:              modeStr,
		WritableByNonRoot: writableByNonRoot,
		ReadableByOther:   worldReadable,
		Severity:          sev,
		Detail:            fmt.Sprintf("root 进程 %s (PID %d) 关联的 %s (%s) %s", proc, pid, pathKind, targetPath, strings.Join(reasons, "，")),
	}, true
}

func isSensitiveConfigPath(p string) bool {
	low := strings.ToLower(p)
	for _, kw := range []string{"frps", "frpc", ".env", "secret", "token", "passwd", "key", "traefik", "caddy", "redis", "mysql", "postgres", "mongo"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func parseDockerInspectSecurityLine(raw string) (vault.ContainerSecurityFinding, bool) {
	// Format: id|name|image|privileged|netMode|pidMode|user|memory|pidsLimit|binds|mounts
	parts := strings.SplitN(raw, "|", 11)
	if len(parts) < 10 {
		return vault.ContainerSecurityFinding{}, false
	}
	cid := strings.TrimSpace(parts[0])
	if len(cid) > 12 {
		cid = cid[:12]
	}
	name := strings.TrimPrefix(strings.TrimSpace(parts[1]), "/")
	image := strings.TrimSpace(parts[2])
	privileged := strings.EqualFold(strings.TrimSpace(parts[3]), "true")
	netMode := strings.ToLower(strings.TrimSpace(parts[4]))
	pidMode := strings.ToLower(strings.TrimSpace(parts[5]))
	user := strings.TrimSpace(parts[6])
	memLimit, _ := strconv.ParseInt(strings.TrimSpace(parts[7]), 10, 64)
	pidsLimit, _ := strconv.ParseInt(strings.TrimSpace(parts[8]), 10, 64)
	binds := strings.ToLower(parts[9])
	mounts := ""
	if len(parts) > 10 {
		mounts = strings.ToLower(parts[10])
	}

	sockMounted := strings.Contains(binds, "docker.sock") || strings.Contains(mounts, "docker.sock")
	hostNet := netMode == "host"
	hostPID := pidMode == "host"
	runsAsRoot := user == "" || user == "0" || strings.EqualFold(user, "root") || strings.HasPrefix(user, "0:")
	noMem := memLimit <= 0
	noPID := pidsLimit <= 0

	var issues []string
	sev := "warning"
	if privileged {
		sev = "critical"
		issues = append(issues, "启用 --privileged 特权容器（等同宿主机 root）")
	}
	if sockMounted {
		sev = "critical"
		issues = append(issues, "挂载宿主机 docker.sock（容器逃逸即可接管整机）")
	}
	if hostNet {
		issues = append(issues, "使用 hostNetwork 共享宿主机网络命名空间")
	}
	if hostPID {
		sev = "critical"
		issues = append(issues, "使用 hostPID 共享宿主机进程空间")
	}
	if noMem {
		issues = append(issues, "未设置内存上限（易被攻击 OOM 拖垮宿主机）")
	}
	if noPID {
		issues = append(issues, "未设置 PID 数量上限（防 Fork 炸弹不足）")
	}
	if len(issues) == 0 {
		return vault.ContainerSecurityFinding{}, false
	}

	return vault.ContainerSecurityFinding{
		ContainerID:       cid,
		Name:              name,
		Image:             image,
		Privileged:        privileged,
		DockerSockMounted: sockMounted,
		HostNetwork:       hostNet,
		HostPID:           hostPID,
		RunsAsRoot:        runsAsRoot,
		NoMemLimit:        noMem,
		NoPIDLimit:        noPID,
		Issues:            issues,
		Severity:          sev,
	}, true
}

func parseSystemdSandboxLine(raw string) (vault.SystemdSandboxFinding, bool) {
	// Format: svc|User=...|NoNewPrivileges=...|ProtectSystem=...|PrivateTmp=...|ProtectHome=...
	parts := strings.Split(raw, "|")
	if len(parts) < 2 {
		return vault.SystemdSandboxFinding{}, false
	}
	unit := strings.TrimSpace(parts[0])
	kv := make(map[string]string)
	for _, p := range parts[1:] {
		if idx := strings.IndexByte(p, '='); idx > 0 {
			kv[strings.TrimSpace(p[:idx])] = strings.TrimSpace(p[idx+1:])
		}
	}
	user := kv["User"]
	if user == "" {
		user = "root"
	}
	var missing []string
	if user == "root" || user == "0" {
		missing = append(missing, "以 root 运行（建议独立低权系统账号）")
	}
	if !strings.EqualFold(kv["NoNewPrivileges"], "yes") {
		missing = append(missing, "缺少 NoNewPrivileges=yes")
	}
	if kv["ProtectSystem"] == "" || strings.EqualFold(kv["ProtectSystem"], "no") {
		missing = append(missing, "缺少 ProtectSystem=strict/full")
	}
	if !strings.EqualFold(kv["PrivateTmp"], "yes") {
		missing = append(missing, "缺少 PrivateTmp=yes")
	}
	if len(missing) == 0 {
		return vault.SystemdSandboxFinding{}, false
	}
	return vault.SystemdSandboxFinding{
		Unit:               unit,
		User:               user,
		MissingProtections: missing,
		Detail:             fmt.Sprintf("服务 %s (运行用户 %s) 缺少沙箱加固：%s", unit, user, strings.Join(missing, "、")),
	}, true
}

// BuildHostDefenseSnapshot synthesizes Pillar 1, 2, 5, 6, 7, 8/9 host findings from Inside-Out raw telemetry,
// Outside-In blackhole/TCP probes, and registered business assets hosted on this server using the default strict policy.
func BuildHostDefenseSnapshot(
	srv vault.ServerView,
	raw HostAuditRawData,
	blackhole vault.HostBlackhole443Result,
	publicPortReachable map[int]string,
	publicProbeVantage string,
	hostedAssets []vault.BusinessAsset,
	durationMs int64,
	now time.Time,
) (*vault.HostDefenseSnapshot, []vault.BusinessSecurityEvent) {
	return BuildHostDefenseSnapshotWithPolicy(
		srv, raw, blackhole, publicPortReachable, publicProbeVantage, hostedAssets, vault.HostAuditPolicy{}, durationMs, now,
	)
}

// BuildHostDefenseSnapshotWithPolicy synthesizes host defense-in-depth findings while applying an opt-in
// per-host HostAuditPolicy (hard security redlines remain strictly non-exemptible).
func BuildHostDefenseSnapshotWithPolicy(
	srv vault.ServerView,
	raw HostAuditRawData,
	blackhole vault.HostBlackhole443Result,
	publicPortReachable map[int]string,
	publicProbeVantage string,
	hostedAssets []vault.BusinessAsset,
	policy vault.HostAuditPolicy,
	durationMs int64,
	now time.Time,
) (*vault.HostDefenseSnapshot, []vault.BusinessSecurityEvent) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Capture actual public TCP :443 listener process for context-aware remediation hints (e.g. nginx vs xray/caddy/traefik).
	if strings.TrimSpace(blackhole.ListenerProcess) == "" {
		for _, lp := range raw.Listening {
			if strings.HasPrefix(lp.Proto, "tcp") && lp.Port == 443 && lp.PublicExposed && strings.TrimSpace(lp.Process) != "" {
				blackhole.ListenerProcess = strings.TrimSpace(lp.Process)
				break
			}
		}
	}

	// Build expected public ports allowlist for this server (default SSH/HTTP/HTTPS + asset-declared + host policy).
	pol := vault.NormalizeHostAuditPolicy(policy)
	expectedPublic := map[int]string{
		22:  "default",
		80:  "default",
		443: "default",
	}
	if srv.Port > 0 && srv.Port <= 65535 {
		expectedPublic[srv.Port] = "default"
	}
	for _, a := range hostedAssets {
		for _, p := range a.ExpectedPublicPorts {
			if p > 0 && p <= 65535 && expectedPublic[p] == "" {
				expectedPublic[p] = "asset"
			}
		}
		if a.Kind == vault.BusinessKindTunnelMesh && a.TunnelControlPort > 0 && expectedPublic[a.TunnelControlPort] == "" {
			expectedPublic[a.TunnelControlPort] = "asset"
		}
	}
	for _, p := range pol.ExpectedPublicPorts {
		if pol.IsExpectedPublicPort(p) && expectedPublic[p] == "" {
			expectedPublic[p] = "host_policy"
		}
	}

	// 1. Pillar 2: Four-Way Network Boundary Reconciliation
	isPrivateHost := isPrivateOrLocalHost(srv.Host)
	seenPort := make(map[string]bool)
	var boundary []vault.NetworkBoundaryEntry
	var localHighRisk []vault.LocalListenerItem
	hasPublicWeb := false
	var publicWebIndicators []string
	hasTunnelServer := false

	for _, a := range hostedAssets {
		if !isPrivateHost && (a.Kind == vault.BusinessKindWebAPI || a.Kind == vault.BusinessKindCMSEdge || a.Kind == vault.BusinessKindNewAPI) {
			hasPublicWeb = true
			publicWebIndicators = append(publicWebIndicators, fmt.Sprintf("%s (%s)", a.Name, a.Kind))
		}
		if a.Kind == vault.BusinessKindTunnelMesh {
			hasTunnelServer = true
		}
	}

	resolveFirewallAllow := func(proto string, port int, bindAddr string) string {
		switch raw.FirewallBackend {
		case "ufw":
			return evalUFWPort(raw, proto, port, bindAddr)
		case "firewalld":
			if raw.FirewallAllowsPorts[port] {
				return "allow"
			}
			if raw.FirewallRestrictedPorts[port] {
				return "restricted"
			}
			return "deny"
		case "nftables":
			if raw.FirewallAllowsPorts[port] {
				return "allow"
			}
			if raw.FirewallRestrictedPorts[port] {
				return "restricted"
			}
			if raw.NFTDefaultDrop {
				return "deny"
			}
		case "none":
			return "allow"
		}
		return "unknown"
	}

	for _, lp := range raw.Listening {
		if strings.HasPrefix(lp.Proto, "udp") && lp.Port >= 32768 {
			continue
		}
		if !isPrivateHost && (lp.Port == 80 || lp.Port == 443) && lp.PublicExposed {
			hasPublicWeb = true
			if len(publicWebIndicators) == 0 {
				publicWebIndicators = append(publicWebIndicators, fmt.Sprintf("公网监听 :%d (%s)", lp.Port, lp.Process))
			}
		}
		if strings.Contains(strings.ToLower(lp.Process), "frps") {
			hasTunnelServer = true
		}

		// Record high-risk local/internal listeners for Pillar 5 Co-location SSRF Matrix (deduplicated by port)
		recordLocalHighRisk := func(item vault.LocalListenerItem) {
			for i := range localHighRisk {
				if localHighRisk[i].Port == item.Port {
					if item.PublicExposed && !localHighRisk[i].PublicExposed {
						localHighRisk[i] = item
					}
					return
				}
			}
			localHighRisk = append(localHighRisk, item)
		}
		if info, isHigh := highRiskInternalPortInfo(lp.Port, lp.Process); isHigh {
			recordLocalHighRisk(vault.LocalListenerItem{
				Port:          lp.Port,
				BindAddr:      lp.BindAddr,
				Process:       lp.Process,
				Category:      info.category,
				ServiceLabel:  info.label,
				PublicExposed: lp.PublicExposed,
			})
		} else if strings.Contains(strings.ToLower(lp.Process), "frps") && lp.Port != 7000 {
			recordLocalHighRisk(vault.LocalListenerItem{
				Port:          lp.Port,
				BindAddr:      lp.BindAddr,
				Process:       lp.Process,
				Category:      "tunnel",
				ServiceLabel:  fmt.Sprintf("FRP 隧道映射口 :%d", lp.Port),
				PublicExposed: lp.PublicExposed,
			})
		}

		key := fmt.Sprintf("%s|%d|%s", lp.Proto, lp.Port, lp.BindAddr)
		if seenPort[key] {
			continue
		}
		seenPort[key] = true

		dockerContainer, isDockerNAT := raw.DockerNATPorts[lp.Port]
		if !lp.PublicExposed && !isDockerNAT {
			continue
		}

		fwAllows := resolveFirewallAllow(lp.Proto, lp.Port, lp.BindAddr)
		pubReach := publicPortReachable[lp.Port]
		if pubReach == "" {
			pubReach = "unchecked"
		}

		hrInfo, isHighRiskPort := highRiskInternalPortInfo(lp.Port, lp.Process)
		expSource := expectedPublic[lp.Port]
		expAllowed := expSource != ""

		label := lp.Process
		if isHighRiskPort {
			label = hrInfo.label
		}
		if label == "" {
			label = fmt.Sprintf("端口 %d", lp.Port)
		}

		bypassFW := !isPrivateHost && isDockerNAT && (fwAllows == "deny" || fwAllows == "restricted") && !raw.DockerUserHasRules
		entry := vault.NetworkBoundaryEntry{
			Proto:                 lp.Proto,
			Port:                  lp.Port,
			BindAddr:              lp.BindAddr,
			Process:               lp.Process,
			PID:                   lp.PID,
			ServiceLabel:          label,
			Listening:             true,
			FirewallBackend:       raw.FirewallBackend,
			FirewallAllows:        fwAllows,
			DockerNATExposed:      isDockerNAT,
			DockerContainer:       dockerContainer,
			PublicReachable:       pubReach,
			PublicProbeVantage:    publicProbeVantage,
			ExpectedAllowed:       expAllowed,
			ExpectedAllowedSource: expSource,
			BypassFirewall:        bypassFW,
		}
		evaluateNetworkBoundaryEntry(&entry, isPrivateHost)
		boundary = append(boundary, entry)
	}

	// Synthesize boundary entries for Docker NAT ports not visible in ss/netstat (e.g. --userland-proxy=false)
	representedPorts := make(map[int]bool, len(boundary))
	for _, nb := range boundary {
		representedPorts[nb.Port] = true
	}
	var missingNATPorts []int
	for p := range raw.DockerNATPorts {
		if !representedPorts[p] {
			missingNATPorts = append(missingNATPorts, p)
		}
	}
	sort.Ints(missingNATPorts)
	for _, p := range missingNATPorts {
		dockerContainer := raw.DockerNATPorts[p]
		fwAllows := resolveFirewallAllow("tcp", p, "0.0.0.0")
		pubReach := publicPortReachable[p]
		if pubReach == "" {
			pubReach = "unchecked"
		}
		hrInfo, isHighRiskPort := highRiskInternalPortInfo(p, dockerContainer)
		expSource := expectedPublic[p]
		expAllowed := expSource != ""
		label := dockerContainer
		if isHighRiskPort {
			label = hrInfo.label
		}
		if label == "" {
			label = fmt.Sprintf("Docker NAT :%d", p)
		}
		bypassFW := !isPrivateHost && (fwAllows == "deny" || fwAllows == "restricted") && !raw.DockerUserHasRules
		entry := vault.NetworkBoundaryEntry{
			Proto:                 "tcp",
			Port:                  p,
			BindAddr:              "0.0.0.0",
			Process:               "docker-nat",
			ServiceLabel:          label,
			Listening:             true,
			FirewallBackend:       raw.FirewallBackend,
			FirewallAllows:        fwAllows,
			DockerNATExposed:      true,
			DockerContainer:       dockerContainer,
			PublicReachable:       pubReach,
			PublicProbeVantage:    publicProbeVantage,
			ExpectedAllowed:       expAllowed,
			ExpectedAllowedSource: expSource,
			BypassFirewall:        bypassFW,
		}
		evaluateNetworkBoundaryEntry(&entry, isPrivateHost)
		boundary = append(boundary, entry)
	}

	// 2. Pillar 5: Co-location SSRF Jump-Host Risk Matrix (raw facts; policy & egress linkage evaluated in EvaluateHostDefenseSnapshot)
	ssrfMatrix := vault.HostSSRFRiskMatrix{
		HasPublicWebExposure:   !isPrivateHost && hasPublicWeb,
		PublicWebIndicators:    publicWebIndicators,
		LocalHighRiskListeners: localHighRisk,
		HasTunnelServer:        hasTunnelServer,
		MetadataV1Suspected:    raw.EgressAudit.IMDSv1Exposed,
		RiskLevel:              "safe",
	}

	// 3. Pillar 6: Precompute tunnel/mesh route anomalies using registered asset MeshExpectedSubnets
	tunnelMesh := raw.TunnelMesh
	var meshAnomalies []string
	if tunnelMesh.TailscaleRunning && (tunnelMesh.ExitNodeAdvertised || len(tunnelMesh.AdvertisedSubnets) > 0) {
		if tunnelMesh.ExitNodeAdvertised {
			meshAnomalies = append(meshAnomalies, "Tailscale 已发布 Exit Node 出口节点")
		}
		if len(tunnelMesh.AdvertisedSubnets) > 0 {
			meshAnomalies = append(meshAnomalies, fmt.Sprintf("Tailscale 发布子网路由 (%s)", strings.Join(tunnelMesh.AdvertisedSubnets, ", ")))
		}
		if tunnelMesh.IPForwardEnabled {
			meshAnomalies = append(meshAnomalies, "内核 ip_forward=1")
		}
	}
	var expectedMeshSubnets []string
	for _, a := range hostedAssets {
		for _, sn := range a.MeshExpectedSubnets {
			if t := strings.TrimSpace(sn); t != "" && !slices.Contains(expectedMeshSubnets, t) {
				expectedMeshSubnets = append(expectedMeshSubnets, t)
			}
		}
	}
	for _, wgBroad := range tunnelMesh.WireGuardBroadPeers {
		if !isWireGuardFindingAllowlisted(wgBroad, expectedMeshSubnets) {
			meshAnomalies = append(meshAnomalies, wgBroad)
		}
	}
	for _, pr := range tunnelMesh.PolicyRouteAnomalies {
		meshAnomalies = append(meshAnomalies, pr)
	}
	tunnelMesh.RouteAnomalies = meshAnomalies

	baseSnap := &vault.HostDefenseSnapshot{
		ServerID:            srv.ID,
		ServerName:          srv.Name,
		ServerHost:          srv.Host,
		CollectedAt:         now,
		DurationMs:          durationMs,
		Reachable:           true,
		IsPrivateHost:       isPrivateHost,
		DefenseScore:        100,
		RiskLevel:           vault.BusinessThreatSafe,
		Blackhole443:        blackhole,
		NetworkBoundary:     boundary,
		SSRFRisk:            ssrfMatrix,
		PrivilegeInversions: raw.PrivilegeInversions,
		SSHDPosture:         raw.SSHDPosture,
		ContainerRisks:      raw.ContainerRisks,
		SystemdSandboxRisks: raw.SystemdSandboxRisks,
		TunnelMesh:          tunnelMesh,
		EgressAudit:         raw.EgressAudit,
		OSDistroID:          raw.OSDistroID,
		OSDistroVersion:     raw.OSDistroVersion,
		Components:          raw.Components,
		WebrootFindings:     raw.WebrootFindings,
	}

	return EvaluateHostDefenseSnapshot(baseSnap, srv.Port, policy, now)
}

func blackhole443RemediationGuidance(listenerProc string) (chokePoint, hint string) {
	proc := strings.TrimSpace(listenerProc)
	low := strings.ToLower(proc)
	switch {
	case strings.Contains(low, "xray") || strings.Contains(low, "v2ray") || strings.Contains(low, "sing-box") ||
		strings.Contains(low, "hysteria") || strings.Contains(low, "trojan") || strings.Contains(low, "naive"):
		return "在代理服务端 :443 TLS 入站启用 rejectUnknownSni: true（勿与 Nginx 争抢 :443），或迁移至 XTLS-Reality / 独立无关域名证书",
			fmt.Sprintf("当前 :443 由代理进程 (%s) 监听而非 Nginx：请确认客户端已配置正确 SNI 后在入站 tlsSettings 启用 rejectUnknownSni: true，或改用 Reality 避免无 SNI 泄露业务域名 SAN。", proc)
	case strings.Contains(low, "caddy"):
		return "在 Caddy 配置严格 SNI 握手策略并避免在无 SNI 时返回默认业务证书",
			"检查 Caddyfile 默认 443 站点与 on_demand / default_sni 设置，拒绝非合法 SNI 握手或使用自签占位黑洞证书。"
	case strings.Contains(low, "traefik"):
		return "在 Traefik TLS Options 中启用 sniStrict: true，拒绝未知/无 SNI 握手",
			"在 Traefik 动态配置 tls.options.default 中设置 sniStrict: true，确保未匹配合法域名的请求不会返回业务证书。"
	default:
		return "在 Nginx/Caddy 配置 default_server 443 黑洞（ssl_reject_handshake on / return 444）",
			"添加监听 443 default_server 的空站点并启用 ssl_reject_handshake on，拒绝非合法 SNI 握手。"
	}
}

func privilegeInversionRemediationGuidance(findings []vault.PrivilegeInversionFinding) (chokePoint, hint string) {
	hasExe, hasDir, hasCfg := false, false, false
	for _, pi := range findings {
		switch pi.PathKind {
		case "exe":
			hasExe = true
		case "parent_dir":
			hasDir = true
		case "config":
			hasCfg = true
		}
	}
	var parts []string
	if hasExe {
		parts = append(parts, "可执行文件归属 root:root 并收紧至 0750/0700（保留执行位 +x）")
	}
	if hasDir {
		parts = append(parts, "父目录归属 root:root（或 root:<服务组>）并收紧至 0755/0750")
	}
	if hasCfg {
		parts = append(parts, "敏感配置归属 root:root 并收紧至 0600/0640")
	}
	if len(parts) == 0 {
		parts = append(parts, "root 进程二进制、父目录与配置归属 root:root 并移除非 root 写权限")
	}
	choke := "立即修正权限倒挂：" + strings.Join(parts, "；")
	hint = "先核实同目录低权子进程对日志/数据子目录的写依赖，避免盲目递归 chown -R 或对可执行文件去除 +x 位；对非特权守护进程建议改用专用低权系统账号并配置 systemd 沙箱。"
	return choke, hint
}

// isHighRiskInternalBoundaryPort reports whether a public boundary port must still be treated as
// a hard-redline internal exposure. Tunnel control ports (7000) and explicitly declared admin
// dashboards (8888/9999/9000/7500) are released once expectedAllowed is true; database, Docker API,
// and internal debug/metrics ports ALWAYS remain hard redlines.
func isHighRiskInternalBoundaryPort(port int, proc string, expectedAllowed bool) (label string, treatAsHighRisk bool) {
	hrInfo, isHigh := highRiskInternalPortInfo(port, proc)
	if !isHigh {
		return "", false
	}
	if expectedAllowed && (hrInfo.category == "tunnel" || hrInfo.category == "dashboard") {
		return hrInfo.label, false
	}
	return hrInfo.label, true
}

// evaluateNetworkBoundaryEntry deterministically recomputes RiskLevel and Summary for one
// NetworkBoundaryEntry so both fresh sweeps and zero-SSH host policy re-evaluations stay identical.
func evaluateNetworkBoundaryEntry(nb *vault.NetworkBoundaryEntry, isPrivateHost bool) {
	if nb == nil {
		return
	}
	risk := "safe"
	var summaryParts []string
	if isPrivateHost {
		summaryParts = append(summaryParts, "私网节点（已豁免公网暴露规则）")
	} else {
		procHint := nb.Process
		if nb.Process == "docker-nat" && nb.DockerContainer != "" {
			procHint = nb.DockerContainer
		}
		_, treatAsHighRiskInternal := isHighRiskInternalBoundaryPort(nb.Port, procHint, nb.ExpectedAllowed)
		label := nb.ServiceLabel
		if label == "" {
			label = fmt.Sprintf("端口 %d", nb.Port)
		}
		pubExposed := isBindPublicExposed(nb.BindAddr) || nb.Process == "docker-nat"
		fwUnrestricted := nb.FirewallAllows != "deny" && nb.FirewallAllows != "restricted"
		isSynthNAT := nb.Process == "docker-nat"

		if nb.BypassFirewall {
			risk = "critical"
			summaryParts = append(summaryParts, fmt.Sprintf("Docker NAT (%s) 绕过 %s 防火墙直出公网", nb.DockerContainer, nb.FirewallBackend))
		}
		if treatAsHighRiskInternal && (nb.PublicReachable == "open" || nb.BypassFirewall || (nb.PublicReachable != "closed" && pubExposed && fwUnrestricted)) {
			risk = "critical"
			if isSynthNAT {
				summaryParts = append(summaryParts, fmt.Sprintf("高敏内部服务 %s 通过 Docker NAT 直接暴露公网", label))
			} else {
				summaryParts = append(summaryParts, fmt.Sprintf("高敏内部服务 %s 直接暴露公网", label))
			}
		} else if treatAsHighRiskInternal && nb.PublicReachable == "closed" && pubExposed && fwUnrestricted && !isSynthNAT {
			if risk == "safe" {
				risk = "warning"
			}
			summaryParts = append(summaryParts, fmt.Sprintf("高敏内部服务 %s 监听公网网卡且宿主机防火墙未拦截（当前仅靠外部安全组阻断）", label))
		} else if nb.PublicReachable == "open" && nb.FirewallAllows == "deny" {
			risk = "critical"
			if isSynthNAT {
				summaryParts = append(summaryParts, "宿主机防火墙显示拒绝，但公网实测仍可直接连通（Docker NAT 绕过）")
			} else {
				summaryParts = append(summaryParts, "宿主机防火墙显示拒绝，但公网实测仍可直接连通（存在绕过或云安全组/规则不一致）")
				if !nb.ExpectedAllowed {
					summaryParts = append(summaryParts, "且不在预期暴露白名单中")
				}
			}
		} else if nb.PublicReachable == "open" && nb.FirewallAllows == "restricted" && !nb.ExpectedAllowed {
			if risk == "safe" {
				risk = "warning"
			}
			if isSynthNAT {
				summaryParts = append(summaryParts, "Docker NAT 映射端口受源 IP 白名单限制，但当前探测视角仍可直接连通")
			} else {
				summaryParts = append(summaryParts, "宿主机防火墙配置了源 IP/接口白名单，但当前探测视角仍可直接连通（请核对白名单来源或代理自环）")
			}
		} else if nb.PublicReachable == "open" && !nb.ExpectedAllowed {
			if risk == "safe" {
				risk = "warning"
			}
			if isSynthNAT {
				summaryParts = append(summaryParts, "Docker NAT 映射端口公网实测可达但不在预期暴露白名单中")
			} else {
				summaryParts = append(summaryParts, "公网实测可达但不在预期暴露白名单中")
			}
		} else if nb.FirewallAllows == "restricted" && !nb.BypassFirewall && risk == "safe" {
			summaryParts = append(summaryParts, "受源 IP/私网接口白名单保护")
		} else if nb.ExpectedAllowed && nb.ExpectedAllowedSource == "host_policy" && !nb.BypassFirewall && risk == "safe" {
			summaryParts = append(summaryParts, "已纳入主机预期公网端口白名单")
		}
	}
	nb.RiskLevel = risk
	nb.Summary = strings.Join(summaryParts, "；")
}

// EvaluateHostDefenseSnapshot deterministically evaluates host findings, audit score, and host events
// from a collected HostDefenseSnapshot and opt-in HostAuditPolicy. It is idempotent and supports
// instant in-memory re-evaluation whenever an operator updates per-host exemptions without a new SSH sweep.
func EvaluateHostDefenseSnapshot(
	in *vault.HostDefenseSnapshot,
	srvPort int,
	policy vault.HostAuditPolicy,
	now time.Time,
) (*vault.HostDefenseSnapshot, []vault.BusinessSecurityEvent) {
	if in == nil {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	pol := vault.NormalizeHostAuditPolicy(policy)

	snap := *in
	if in.Blackhole443.CheckedAt != nil {
		t := *in.Blackhole443.CheckedAt
		snap.Blackhole443.CheckedAt = &t
	}
	snap.Blackhole443.LeakedSANs = slices.Clone(in.Blackhole443.LeakedSANs)
	snap.Blackhole443.PolicyExempted = false
	snap.NetworkBoundary = slices.Clone(in.NetworkBoundary)
	snap.SSRFRisk.PublicWebIndicators = slices.Clone(in.SSRFRisk.PublicWebIndicators)
	snap.SSRFRisk.LocalHighRiskListeners = slices.Clone(in.SSRFRisk.LocalHighRiskListeners)
	snap.SSRFRisk.PolicyExempted = false
	snap.SSRFRisk.ExemptReason = ""
	snap.PrivilegeInversions = slices.Clone(in.PrivilegeInversions)
	snap.SSHDPosture.WeakFindings = nil
	snap.SSHDPosture.ExemptedFindings = nil
	snap.SSHDPosture.PolicyExempted = false
	snap.SystemdSandboxRisks = slices.Clone(in.SystemdSandboxRisks)
	snap.TunnelMesh.FRPProcesses = slices.Clone(in.TunnelMesh.FRPProcesses)
	snap.TunnelMesh.FRPIssues = slices.Clone(in.TunnelMesh.FRPIssues)
	snap.TunnelMesh.AdvertisedSubnets = slices.Clone(in.TunnelMesh.AdvertisedSubnets)
	snap.TunnelMesh.WireGuardInterfaces = slices.Clone(in.TunnelMesh.WireGuardInterfaces)
	snap.TunnelMesh.WireGuardBroadPeers = slices.Clone(in.TunnelMesh.WireGuardBroadPeers)
	snap.TunnelMesh.PolicyRouteAnomalies = slices.Clone(in.TunnelMesh.PolicyRouteAnomalies)
	snap.TunnelMesh.DockerBridgeSubnets = slices.Clone(in.TunnelMesh.DockerBridgeSubnets)
	snap.TunnelMesh.RouteAnomalies = slices.Clone(in.TunnelMesh.RouteAnomalies)
	snap.EgressAudit.EgressRulesFound = slices.Clone(in.EgressAudit.EgressRulesFound)
	snap.EgressAudit.Issues = nil
	snap.EgressAudit.PolicyExempted = false
	snap.EgressAudit.ExemptReason = ""
	snap.Components = slices.Clone(in.Components)
	snap.WebrootFindings = slices.Clone(in.WebrootFindings)
	snap.ExemptedRules = nil
	snap.DefenseScore = 100
	snap.ActiveIssueCount = 0
	snap.CriticalCount = 0
	snap.WarningCount = 0
	snap.RiskLevel = vault.BusinessThreatSafe

	// Backfill :443 listener process from NetworkBoundary when evaluating previously persisted snapshots.
	if strings.TrimSpace(snap.Blackhole443.ListenerProcess) == "" {
		for _, nb := range snap.NetworkBoundary {
			if strings.HasPrefix(nb.Proto, "tcp") && nb.Port == 443 && strings.TrimSpace(nb.Process) != "" {
				snap.Blackhole443.ListenerProcess = strings.TrimSpace(nb.Process)
				break
			}
		}
	}

	isPrivateHost := snap.IsPrivateHost || isPrivateOrLocalHost(snap.ServerHost)
	snap.IsPrivateHost = isPrivateHost

	// 0. Re-evaluate Pillar 2 NetworkBoundary entries idempotently against per-host ExpectedPublicPorts
	for i := range snap.NetworkBoundary {
		nb := &snap.NetworkBoundary[i]
		isDefaultPort := nb.Port == 22 || nb.Port == 80 || nb.Port == 443 || (srvPort > 0 && nb.Port == srvPort)
		baseExpected := false
		baseSource := ""
		if isDefaultPort {
			baseExpected = true
			baseSource = "default"
		} else if nb.ExpectedAllowed && nb.ExpectedAllowedSource != "host_policy" {
			baseExpected = true
			if nb.ExpectedAllowedSource != "" {
				baseSource = nb.ExpectedAllowedSource
			} else {
				baseSource = "asset"
			}
		}
		if baseExpected {
			nb.ExpectedAllowed = true
			nb.ExpectedAllowedSource = baseSource
		} else if pol.IsExpectedPublicPort(nb.Port) {
			nb.ExpectedAllowed = true
			nb.ExpectedAllowedSource = "host_policy"
		} else {
			nb.ExpectedAllowed = false
			nb.ExpectedAllowedSource = ""
		}
		evaluateNetworkBoundaryEntry(nb, isPrivateHost)
	}

	recordExemptedRule := func(ruleKind string) {
		if ruleKind != "" && !slices.Contains(snap.ExemptedRules, ruleKind) {
			snap.ExemptedRules = append(snap.ExemptedRules, ruleKind)
		}
	}

	// 1. Evaluate EgressAudit & IMDSv1 posture (bare-metal unreachable IMDSv1 does not require explicit 169.254 drop)
	egressAudit := snap.EgressAudit
	imdsUnreachable := egressAudit.IMDSv1Checked && !egressAudit.IMDSv1Exposed && egressAudit.IMDSStatusCode == 0
	egressAdequate := !egressAudit.IMDSv1Exposed && egressAudit.BlocksPrivateNet && (egressAudit.BlocksMetadata || imdsUnreachable)

	if egressAudit.IMDSv1Exposed {
		egressAudit.Issues = append(egressAudit.Issues, "云主机元数据接口 http://169.254.169.254/latest/meta-data/ 无 Token 返回 HTTP 200（IMDSv1 未禁用）")
	}
	if egressAudit.Checked && !isPrivateHost {
		if !egressAudit.BlocksMetadata && !imdsUnreachable {
			egressAudit.Issues = append(egressAudit.Issues, "宿主机/Docker 出网规则未显式封禁云元数据地址 169.254.169.254")
		}
		if !egressAudit.BlocksPrivateNet {
			egressAudit.Issues = append(egressAudit.Issues, "宿主机/Docker 出网规则未显式限制私有内网段 (RFC1918) 外联")
		}
	}

	// 2. Evaluate SSRF Co-location Matrix (with ExpectedLocalPorts & Egress protection linkage)
	hasPublicWeb := !isPrivateHost && snap.SSRFRisk.HasPublicWebExposure
	hasTunnelServer := snap.SSRFRisk.HasTunnelServer
	var activeLocal []vault.LocalListenerItem
	exemptedLocalCount := 0
	for i := range snap.SSRFRisk.LocalHighRiskListeners {
		item := &snap.SSRFRisk.LocalHighRiskListeners[i]
		item.Exempted = false
		item.ExemptReason = ""
		// Guardrail: ExpectedLocalPorts ONLY exempts non-public listeners (127.0.0.1 / Tailscale / private IP);
		// a listener accidentally bound to 0.0.0.0 / :: is NEVER exempted.
		if !item.PublicExposed && pol.IsExpectedLocalPort(item.Port) {
			item.Exempted = true
			item.ExemptReason = fmt.Sprintf("端口 :%d 已登记为主机预期本地/私网端口", item.Port)
			exemptedLocalCount++
			continue
		}
		activeLocal = append(activeLocal, *item)
	}

	ssrfMatrix := snap.SSRFRisk
	ssrfMatrix.HasPublicWebExposure = hasPublicWeb
	ssrfMatrix.MetadataV1Suspected = egressAudit.IMDSv1Exposed
	ssrfMatrix.RiskLevel = "safe"
	ssrfMatrix.Summary = ""

	if isPrivateHost {
		ssrfMatrix.Summary = "私网/局域网节点，已自动豁免公网共驻 SSRF 与出网隔离告警"
	} else if hasPublicWeb && (len(activeLocal) > 0 || hasTunnelServer || egressAudit.IMDSv1Exposed) {
		hasTunnelOrDockerAPI := false
		allActiveLocalPrivate := true
		for _, item := range activeLocal {
			if item.Category == "tunnel" || item.Category == "docker_api" {
				hasTunnelOrDockerAPI = true
			}
			if item.PublicExposed {
				allActiveLocalPrivate = false
			}
		}
		if hasTunnelOrDockerAPI || hasTunnelServer || egressAudit.IMDSv1Exposed {
			if !egressAudit.IMDSv1Exposed && pol.IsRuleExempted("biz_ssrf_colocation_jump") {
				ssrfMatrix.RiskLevel = "safe"
				ssrfMatrix.PolicyExempted = true
				ssrfMatrix.ExemptReason = "主机策略已豁免同机 SSRF 共驻告警"
				ssrfMatrix.Summary = "同机存在高敏共驻监听口，已按主机策略豁免"
				recordExemptedRule("biz_ssrf_colocation_jump")
			} else {
				ssrfMatrix.RiskLevel = "critical"
				if egressAudit.IMDSv1Exposed {
					ssrfMatrix.Summary = fmt.Sprintf("高危 SSRF 跳板面：云元数据 IMDSv1 可无 Token 访问且同机存在公网 Web 暴露（另有 %d 个本机高敏端口），SSRF 可直窃云 IAM 凭据", len(activeLocal))
				} else {
					ssrfMatrix.Summary = fmt.Sprintf("同机共驻高危跳板：公网 Web/业务与 %d 个本机高敏/穿透监听口共处同一网络命名空间，一旦发生 SSRF 可直接穿透内网或接管容器", len(activeLocal))
				}
			}
		} else if allActiveLocalPrivate && egressAudit.Checked && egressAdequate {
			// Co-located local DB/admin port on loopback/Tailscale is protected by active egress filtering.
			ssrfMatrix.RiskLevel = "safe"
			ssrfMatrix.PolicyExempted = true
			ssrfMatrix.ExemptReason = "同机仅存在非公网本地数据库/管理口且已检出有效应用出网隔离规则"
			ssrfMatrix.Summary = "同机存在非公网本地数据库/管理监听口，已受有效出网隔离保护（SSRF 跳板风险受控）"
		} else if pol.IsRuleExempted("biz_ssrf_colocation_jump") {
			ssrfMatrix.RiskLevel = "safe"
			ssrfMatrix.PolicyExempted = true
			ssrfMatrix.ExemptReason = "主机策略已豁免同机 SSRF 共驻告警"
			ssrfMatrix.Summary = "同机存在本地数据库/管理监听口，已按主机策略豁免"
			recordExemptedRule("biz_ssrf_colocation_jump")
		} else {
			ssrfMatrix.RiskLevel = "warning"
			ssrfMatrix.Summary = fmt.Sprintf("同机存在公网 Web 业务与 %d 个本机数据库/管理监听口，需确保应用出网限制已封禁回环与私有网段", len(activeLocal))
		}
	} else if hasPublicWeb && len(activeLocal) == 0 && exemptedLocalCount > 0 {
		ssrfMatrix.RiskLevel = "safe"
		ssrfMatrix.PolicyExempted = true
		ssrfMatrix.ExemptReason = fmt.Sprintf("%d 个非公网本机端口已纳入主机预期本地端口白名单", exemptedLocalCount)
		ssrfMatrix.Summary = "同机非公网数据库/管理监听口均已纳入主机预期本地端口白名单（策略豁免）"
		recordExemptedRule("biz_ssrf_colocation_jump")
	}
	snap.SSRFRisk = ssrfMatrix

	// 3. Evaluate SSHD effective posture (AllowSSHPasswordAuth / rule exemption NEVER allows PermitEmptyPasswords=yes)
	if snap.SSHDPosture.Checked {
		allowPwd := pol.AllowSSHPasswordAuth || pol.IsRuleExempted("biz_sshd_effective_weak")
		if snap.SSHDPosture.PermitEmptyPasswords == "yes" {
			snap.SSHDPosture.WeakFindings = append(snap.SSHDPosture.WeakFindings, "PermitEmptyPasswords=yes（允许空密码登录）")
		}
		var pwdFindings []string
		if snap.SSHDPosture.PasswordAuth == "yes" {
			pwdFindings = append(pwdFindings, "PasswordAuthentication=yes（仍启用 SSH 密码认证）")
		}
		if snap.SSHDPosture.KbdInteractiveAuth == "yes" {
			pwdFindings = append(pwdFindings, "KbdInteractiveAuthentication=yes（仍启用键盘交互认证）")
		}
		if snap.SSHDPosture.PermitRootLogin == "yes" && (snap.SSHDPosture.PasswordAuth == "yes" || snap.SSHDPosture.KbdInteractiveAuth == "yes") {
			pwdFindings = append(pwdFindings, "PermitRootLogin=yes 且未禁密码认证")
		}
		if len(pwdFindings) > 0 {
			if allowPwd {
				snap.SSHDPosture.ExemptedFindings = pwdFindings
				snap.SSHDPosture.PolicyExempted = true
				recordExemptedRule("biz_sshd_effective_weak")
			} else {
				snap.SSHDPosture.WeakFindings = append(snap.SSHDPosture.WeakFindings, pwdFindings...)
			}
		}
	}

	// 4. Evaluate Container Security Baseline with granular per-container check exemptions
	var activeContainerRisks []vault.ContainerSecurityFinding
	anyContainerExempted := false
	if len(in.ContainerRisks) > 0 {
		evaluated := make([]vault.ContainerSecurityFinding, 0, len(in.ContainerRisks))
		for _, orig := range in.ContainerRisks {
			cr := orig
			cr.Issues = nil
			cr.ExemptedIssues = nil
			cr.PolicyExempted = false

			type chkSpec struct {
				triggered bool
				token     string
				critical  bool
				msg       string
			}
			specs := []chkSpec{
				{cr.Privileged, "privileged", true, "启用 --privileged 特权容器（等同宿主机 root）"},
				{cr.DockerSockMounted, "docker_sock", true, "挂载宿主机 docker.sock（容器逃逸即可接管整机）"},
				{cr.HostNetwork, "host_network", false, "使用 hostNetwork 共享宿主机网络命名空间"},
				{cr.HostPID, "host_pid", true, "使用 hostPID 共享宿主机进程空间"},
				{cr.NoMemLimit, "no_mem_limit", false, "未设置内存上限（易被攻击 OOM 拖垮宿主机）"},
				{cr.NoPIDLimit, "no_pid_limit", false, "未设置 PID 数量上限（防 Fork 炸弹不足）"},
			}
			sev := ""
			for _, sp := range specs {
				if !sp.triggered {
					continue
				}
				if pol.IsContainerCheckExempted(cr.Name, sp.token) {
					cr.ExemptedIssues = append(cr.ExemptedIssues, sp.msg)
					anyContainerExempted = true
					continue
				}
				cr.Issues = append(cr.Issues, sp.msg)
				if sp.critical {
					sev = "critical"
				} else if sev == "" {
					sev = "warning"
				}
			}
			if len(cr.Issues) == 0 && len(cr.ExemptedIssues) == 0 {
				continue
			}
			if len(cr.Issues) == 0 {
				cr.PolicyExempted = true
				cr.Severity = "exempted"
			} else {
				cr.Severity = sev
				activeContainerRisks = append(activeContainerRisks, cr)
			}
			evaluated = append(evaluated, cr)
		}
		snap.ContainerRisks = evaluated
	}
	if anyContainerExempted {
		recordExemptedRule("biz_container_security_baseline")
	}

	// 5. Generate deterministic host-level events & compute DefenseScore
	var events []vault.BusinessSecurityEvent
	addHostEvent := func(ruleKind, cat, ruleName string, sev vault.AlertSeverity, title, summary, metric, dataSource, choke, hint string, ports []int, samples []string) {
		ev := vault.BusinessSecurityEvent{
			DedupKey:        fmt.Sprintf("bizhost|%s|%s", snap.ServerID, ruleKind),
			Scope:           "host",
			Layer:           "inside_out",
			ServerID:        snap.ServerID,
			ServerName:      snap.ServerName,
			Category:        cat,
			RuleKind:        ruleKind,
			RuleName:        ruleName,
			Severity:        sev,
			Status:          vault.AlertStatusFiring,
			Title:           title,
			Summary:         summary,
			MetricText:      metric,
			DataSource:      dataSource,
			ChokePoint:      choke,
			RemediationHint: hint,
			TargetPorts:     ports,
			HitCount:        1,
			EvidenceSamples: samples,
			FirstSeenAt:     now,
			LastSeenAt:      now,
		}
		if ruleKind == "biz_443_blackhole_missing" {
			ev.Layer = "outside_in"
		} else if ruleKind == "biz_docker_bypass_firewall" || ruleKind == "biz_fourway_boundary_drift" {
			ev.Layer = "cross_layer"
		}
		events = append(events, ev)
		snap.ActiveIssueCount++
		if sev == vault.SeverityCritical {
			snap.CriticalCount++
			snap.DefenseScore -= 22
		} else {
			snap.WarningCount++
			snap.DefenseScore -= 10
		}
	}

	// Event: Pillar 1 - 443 Blackhole missing (context-aware for Nginx vs Xray/Caddy/Traefik)
	if !isPrivateHost && snap.Blackhole443.Status == "leaked" {
		if pol.IsRuleExempted("biz_443_blackhole_missing") {
			snap.Blackhole443.PolicyExempted = true
			recordExemptedRule("biz_443_blackhole_missing")
		} else {
			choke443, hint443 := blackhole443RemediationGuidance(snap.Blackhole443.ListenerProcess)
			addHostEvent(
				"biz_443_blackhole_missing", "anti_osint",
				"公网 IP :443 缺失默认黑洞", vault.SeverityWarning,
				"公网 IP:443 无/随机 SNI 泄露默认证书或指纹",
				snap.Blackhole443.Detail,
				fmt.Sprintf("%d 个泄露 SAN", len(snap.Blackhole443.LeakedSANs)),
				"outside_in_443",
				choke443,
				hint443,
				[]int{443}, snap.Blackhole443.LeakedSANs,
			)
		}
	}

	// Event: Pillar 2 - Docker bypassing firewall (HARD REDLINE) & internal ports public (HARD REDLINE) & 4-way drift
	var dockerBypassPorts, internalPublicPorts, driftPorts []int
	var dockerSamples, internalSamples, driftSamples []string
	for _, nb := range snap.NetworkBoundary {
		if nb.BypassFirewall && !slices.Contains(dockerBypassPorts, nb.Port) {
			dockerBypassPorts = append(dockerBypassPorts, nb.Port)
			dockerSamples = append(dockerSamples, fmt.Sprintf(":%d (%s) 绕过 %s", nb.Port, nb.DockerContainer, nb.FirewallBackend))
		}
		procHint := nb.Process
		if nb.Process == "docker-nat" && nb.DockerContainer != "" {
			procHint = nb.DockerContainer
		}
		_, treatAsHigh := isHighRiskInternalBoundaryPort(nb.Port, procHint, nb.ExpectedAllowed)
		if treatAsHigh && nb.RiskLevel == "critical" {
			if !slices.Contains(internalPublicPorts, nb.Port) {
				internalPublicPorts = append(internalPublicPorts, nb.Port)
				internalSamples = append(internalSamples, fmt.Sprintf("%s:%d (%s, 公网=%s)", nb.BindAddr, nb.Port, nb.ServiceLabel, nb.PublicReachable))
			}
		} else if nb.RiskLevel != "safe" && !nb.BypassFirewall {
			if !slices.Contains(driftPorts, nb.Port) {
				driftPorts = append(driftPorts, nb.Port)
				driftSamples = append(driftSamples, fmt.Sprintf(":%d %s (%s)", nb.Port, nb.Process, nb.Summary))
			}
		}
	}
	if len(dockerBypassPorts) > 0 {
		addHostEvent(
			"biz_docker_bypass_firewall", "network_boundary",
			"Docker NAT 绕过宿主机防火墙", vault.SeverityCritical,
			fmt.Sprintf("检测到 %d 个容器端口绕过宿主机防火墙直出公网", len(dockerBypassPorts)),
			strings.Join(dockerSamples, "；"),
			fmt.Sprintf("%d 端口绕过", len(dockerBypassPorts)),
			"fourway_reconcile",
			"将容器端口映射改为 127.0.0.1:<port>:<port> 或在 DOCKER-USER 链配置默认拒绝策略",
			"核查 docker-compose ports 绑定地址，避免对数据库/内部 API 使用 0.0.0.0 发布。",
			dockerBypassPorts, dockerSamples,
		)
	}
	if len(internalPublicPorts) > 0 {
		addHostEvent(
			"biz_internal_port_public", "network_boundary",
			"数据库 / 内部高敏端口公网暴露", vault.SeverityCritical,
			fmt.Sprintf("检测到 %d 个高敏内部服务端口公网暴露", len(internalPublicPorts)),
			strings.Join(internalSamples, "；"),
			fmt.Sprintf("%d 个高危口", len(internalPublicPorts)),
			"fourway_reconcile",
			"将数据库/Redis/Docker API/面板绑定收敛至 127.0.0.1 或私有内网",
			"修改服务 bind 配置与云安全组，禁止内部基础设施对 0.0.0.0 公网开放。",
			internalPublicPorts, internalSamples,
		)
	}
	if len(driftPorts) > 0 {
		if pol.IsRuleExempted("biz_fourway_boundary_drift") {
			recordExemptedRule("biz_fourway_boundary_drift")
		} else {
			addHostEvent(
				"biz_fourway_boundary_drift", "network_boundary",
				"四方网络边界对账不一致", vault.SeverityWarning,
				fmt.Sprintf("发现 %d 个端口存在防火墙/白名单/公网实测口径偏差", len(driftPorts)),
				strings.Join(driftSamples, "；"),
				fmt.Sprintf("%d 项偏差", len(driftPorts)),
				"fourway_reconcile",
				"核对云安全组、宿主机防火墙与业务预期公开端口白名单",
				"清理非预期暴露端口，或将合法公开端口登记至对应业务的预期公开端口白名单。",
				driftPorts, driftSamples,
			)
		}
	}

	// Event: Pillar 5 - Co-location SSRF jump-host risk
	if snap.SSRFRisk.RiskLevel != "safe" {
		sev := vault.SeverityWarning
		if snap.SSRFRisk.RiskLevel == "critical" {
			sev = vault.SeverityCritical
		}
		var ssrfPorts []int
		var ssrfSamples []string
		for _, l := range activeLocal {
			ssrfPorts = append(ssrfPorts, l.Port)
			ssrfSamples = append(ssrfSamples, fmt.Sprintf("%s:%d (%s)", l.BindAddr, l.Port, l.ServiceLabel))
		}
		addHostEvent(
			"biz_ssrf_colocation_jump", "ssrf_colocation",
			"同机共驻潜在本地 SSRF 跳板风险", sev,
			"公网 Web 业务与本机高敏/穿透端口共驻同一主机",
			snap.SSRFRisk.Summary,
			fmt.Sprintf("%d 个本机跳板口", len(activeLocal)),
			"ssrf_colocation_matrix",
			"停用多余穿透监听与本机面板，或在 DOCKER-USER 为对外容器配置精准出网隔离",
			"在应用出网侧封禁无关私有网段与元数据地址（注意保留合法 Docker 桥与回环/Tailscale 业务链路），或为合法本地库端口登记主机预期端口白名单。",
			ssrfPorts, ssrfSamples,
		)
	}

	// Event: Pillar 7 - Privilege inversion (HARD REDLINE — never exemptible; path-kind-aware hints)
	if len(snap.PrivilegeInversions) > 0 {
		sev := vault.SeverityWarning
		var samples []string
		for _, pi := range snap.PrivilegeInversions {
			if pi.Severity == "critical" {
				sev = vault.SeverityCritical
			}
			samples = append(samples, pi.Detail)
		}
		chokePI, hintPI := privilegeInversionRemediationGuidance(snap.PrivilegeInversions)
		addHostEvent(
			"biz_privilege_inversion", "host_privilege",
			"高危权限倒挂检测", sev,
			fmt.Sprintf("检测到 %d 处 root 进程文件/配置权限倒挂", len(snap.PrivilegeInversions)),
			strings.Join(samples[:min(3, len(samples))], "；"),
			fmt.Sprintf("%d 处倒挂", len(snap.PrivilegeInversions)),
			"host_priv_audit",
			chokePI,
			hintPI,
			nil, samples[:min(6, len(samples))],
		)
	}

	// Event: Pillar 7 - sshd -T effective weak auth
	if len(snap.SSHDPosture.WeakFindings) > 0 {
		sev := vault.SeverityWarning
		if snap.SSHDPosture.PermitEmptyPasswords == "yes" ||
			(snap.SSHDPosture.PermitRootLogin == "yes" && snap.SSHDPosture.PasswordAuth == "yes") {
			sev = vault.SeverityCritical
		}
		sshPort := srvPort
		if sshPort <= 0 {
			sshPort = 22
		}
		addHostEvent(
			"biz_sshd_effective_weak", "host_privilege",
			"SSH 生效配置（sshd -T）弱认证告警", sev,
			"sshd -T 最终生效配置仍允许密码/键盘交互认证",
			strings.Join(snap.SSHDPosture.WeakFindings, "；"),
			fmt.Sprintf("%d 项弱配置", len(snap.SSHDPosture.WeakFindings)),
			"sshd_effective",
			"排查 /etc/ssh/sshd_config.d/*.conf 覆盖项并强制关闭 PasswordAuthentication 与 KbdInteractiveAuthentication",
			"确认公钥登录正常后禁用密码认证，执行 sshd -t 预检后再优雅重载 sshd（如为内网主机需保留密码登录，可在主机规则豁免中显式开启）。",
			[]int{sshPort}, snap.SSHDPosture.WeakFindings,
		)
	}

	// Event: Pillar 7 - Container security baseline (computed only from unexempted issues)
	if len(activeContainerRisks) > 0 {
		sev := vault.SeverityWarning
		var samples []string
		for _, cr := range activeContainerRisks {
			if cr.Severity == "critical" {
				sev = vault.SeverityCritical
			}
			samples = append(samples, fmt.Sprintf("%s: %s", cr.Name, strings.Join(cr.Issues, "、")))
		}
		addHostEvent(
			"biz_container_security_baseline", "host_privilege",
			"容器安全基线与资源隔离风险", sev,
			fmt.Sprintf("检测到 %d 个运行容器存在高危特权或缺少资源限制", len(activeContainerRisks)),
			strings.Join(samples[:min(3, len(samples))], "；"),
			fmt.Sprintf("%d 个容器", len(activeContainerRisks)),
			"docker_inspect",
			"为运行容器在线热补 mem_limit 与 pids_limit（docker update，零重启），并收敛非必要的特权或 docker.sock 挂载",
			"遵循最小权限容器规范：生产容器可先通过 docker stats 摸底后用 docker update 热加宽松内存与 PID 上限，避免单容器失控拖垮宿主机。",
			nil, samples[:min(6, len(samples))],
		)
	}

	// Event: Pillar 7 - Systemd sandbox missing
	if len(snap.SystemdSandboxRisks) > 0 {
		if pol.IsRuleExempted("biz_systemd_sandbox_missing") {
			recordExemptedRule("biz_systemd_sandbox_missing")
		} else {
			var samples []string
			for _, sb := range snap.SystemdSandboxRisks {
				samples = append(samples, sb.Detail)
			}
			addHostEvent(
				"biz_systemd_sandbox_missing", "host_privilege",
				"守护进程缺少降权或 systemd 沙箱约束", vault.SeverityWarning,
				fmt.Sprintf("%d 个非特权守护服务仍以 root 运行或缺少 systemd 沙箱", len(snap.SystemdSandboxRisks)),
				strings.Join(samples[:min(3, len(samples))], "；"),
				fmt.Sprintf("%d 个服务", len(snap.SystemdSandboxRisks)),
				"systemd_sandbox",
				"为服务配置独立无登录系统账号，并开启 NoNewPrivileges=yes、ProtectSystem=strict、PrivateTmp=yes",
				"使用 systemd drop-in override 为业务守护进程启用最小沙箱边界。",
				nil, samples[:min(5, len(samples))],
			)
		}
	}

	// Event: Pillar 5 - Cloud IMDSv1 exposed (HARD REDLINE — always Critical, never exemptible)
	if egressAudit.IMDSv1Exposed {
		addHostEvent(
			"biz_imdsv1_exposed", "ssrf_colocation",
			"云主机元数据 IMDSv1 未禁用", vault.SeverityCritical,
			"云元数据接口 169.254.169.254 允许无 Token 访问 (IMDSv1)",
			"无 IMDSv2 Session Token 请求 http://169.254.169.254/latest/meta-data/ 返回 HTTP 200，任意 SSRF 漏洞可直接窃取云主机临时 IAM 凭据",
			"HTTP 200 (IMDSv1)",
			"host_imds_audit",
			"在云控制台/CLI 将实例元数据强制切换为 HttpTokens=required (IMDSv2)，并在宿主机/容器出网封禁 169.254.169.254",
			"AWS: aws ec2 modify-instance-metadata-options --http-tokens required；或在 iptables OUTPUT/DOCKER-USER 对非特权用户与容器封禁 169.254.169.254。",
			nil, []string{"GET http://169.254.169.254/latest/meta-data/ -> HTTP 200 (no token)"},
		)
	}

	// Event: Pillar 5 - Application Egress Unrestricted (noise-controlled: respects bare-metal IMDS unreachability & ExpectedLocalPorts)
	hasSSRFSurface := !isPrivateHost && egressAudit.Checked && hasPublicWeb && (len(activeLocal) > 0 || hasTunnelServer || egressAudit.IMDSv1Exposed)
	if hasSSRFSurface && !egressAdequate {
		if !egressAudit.IMDSv1Exposed && pol.IsRuleExempted("biz_egress_unrestricted") {
			egressAudit.PolicyExempted = true
			egressAudit.ExemptReason = "主机策略已豁免应用出网隔离告警"
			recordExemptedRule("biz_egress_unrestricted")
		} else {
			var missingEg []string
			if !egressAudit.BlocksMetadata && !imdsUnreachable {
				missingEg = append(missingEg, "未封禁云元数据 169.254.169.254")
			}
			if !egressAudit.BlocksPrivateNet {
				missingEg = append(missingEg, "未封禁 RFC1918 私有网段")
			}
			if !egressAudit.BlocksLoopback {
				missingEg = append(missingEg, "未限制跨容器访问回环 127.0.0.0/8（可选加固）")
			}
			addHostEvent(
				"biz_egress_unrestricted", "ssrf_colocation",
				"公网 Web/CMS 共驻跳板面缺少应用出网 Egress 隔离", vault.SeverityWarning,
				"同机存在公网 Web/CMS 与内网跳板面但未检出出网隔离规则",
				strings.Join(missingEg, "；"),
				fmt.Sprintf("缺失 %d 项出网阻断", len(missingEg)),
				"host_egress_audit",
				"在 DOCKER-USER 为对外容器配置精准出网阻断（首条放行 ESTABLISHED,RELATED，并避开业务 Docker 网桥与 Tailscale）",
				"对可拉取外部 URL 的 Web/API 容器精准封禁无关私网段（如 10.0.0.0/8、192.168.0.0/16）及元数据单 IP 169.254.169.254/32，切勿误封业务 Docker 桥或回环。",
				nil, missingEg,
			)
		}
	} else if !isPrivateHost && egressAudit.Checked && hasPublicWeb && len(activeLocal) == 0 && exemptedLocalCount > 0 && !hasTunnelServer && !egressAudit.IMDSv1Exposed {
		egressAudit.PolicyExempted = true
		egressAudit.ExemptReason = "同机高敏端口均已纳入预期本地端口白名单"
	}
	snap.EgressAudit = egressAudit

	// Event: Pillar 6 - Tailscale / WireGuard / Policy Routing drift on host
	if len(snap.TunnelMesh.RouteAnomalies) > 0 {
		if pol.IsRuleExempted("biz_mesh_route_drift") {
			recordExemptedRule("biz_mesh_route_drift")
		} else {
			anoms := snap.TunnelMesh.RouteAnomalies
			addHostEvent(
				"biz_mesh_route_drift", "tunnel_mesh",
				"虚拟组网（Tailscale / WireGuard / 策略路由）异常漂移", vault.SeverityWarning,
				fmt.Sprintf("检测到 %d 项虚拟组网或 Linux 策略路由异常漂移", len(anoms)),
				strings.Join(anoms[:min(3, len(anoms))], "；"),
				fmt.Sprintf("%d 项路由信号", len(anoms)),
				"host_mesh_audit",
				"收敛 WireGuard AllowedIPs 至精确主机 /32 网段，核查 ip rule/策略路由表并关闭非预期 Exit Node / Subnet Route",
				"检查 wg show、/etc/wireguard/*.conf 与 ip rule / ip route show table all，防止全网流量劫持或横向内网渗透。",
				nil, anoms[:min(6, len(anoms))],
			)
		}
	}

	// Event: Pillar 8/9 - Webroot backup residue / recent suspicious scripts (HARD REDLINE — never exemptible)
	if len(snap.WebrootFindings) > 0 {
		sev := vault.SeverityWarning
		var samples []string
		for _, wf := range snap.WebrootFindings {
			if wf.Severity == "critical" {
				sev = vault.SeverityCritical
			}
			samples = append(samples, fmt.Sprintf("[%s] %s", wf.Kind, wf.Path))
		}
		addHostEvent(
			"biz_webroot_ioc_or_backup", "ioc_attack",
			"Web 目录备份残留或近期可疑脚本变更", sev,
			fmt.Sprintf("Web 目录检出 %d 项备份残留或近期动态脚本变动", len(snap.WebrootFindings)),
			strings.Join(samples[:min(3, len(samples))], "；"),
			fmt.Sprintf("%d 项异常", len(snap.WebrootFindings)),
			"webroot_ioc",
			"立刻移出 Web 公开目录中的 .sql/.tar.gz/.bak/.env 备份文件并核验近期改动脚本",
			"数据库备份应落盘至独立受限目录或异机只读拉取，严禁存放于 Web 根目录。",
			nil, samples[:min(6, len(samples))],
		)
	}

	if snap.DefenseScore < 0 {
		snap.DefenseScore = 0
	}
	sort.Strings(snap.ExemptedRules)
	switch {
	case snap.CriticalCount > 0 || snap.DefenseScore < 45:
		snap.RiskLevel = vault.BusinessThreatCritical
	case snap.WarningCount > 0 || snap.DefenseScore < 80:
		snap.RiskLevel = vault.BusinessThreatElevated
	default:
		snap.RiskLevel = vault.BusinessThreatSafe
	}

	return &snap, events
}

// isNFTRuleSourceOrPrivateRestricted reports whether an nftables accept rule is scoped to
// specific source IPs (saddr) or private/loopback/VPN interfaces (iif/iifname) rather than
// permitting arbitrary public traffic.
func isNFTRuleSourceOrPrivateRestricted(nftLine string) bool {
	if idx := strings.Index(nftLine, "saddr "); idx >= 0 {
		rest := strings.TrimSpace(nftLine[idx+len("saddr "):])
		if !strings.HasPrefix(rest, "0.0.0.0/0") && !strings.HasPrefix(rest, "::/0") {
			return true
		}
	}
	for _, kw := range []string{"iifname ", "iif "} {
		if idx := strings.Index(nftLine, kw); idx >= 0 {
			rest := strings.TrimSpace(nftLine[idx+len(kw):])
			if strings.HasPrefix(rest, "!=") {
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) == 0 {
				continue
			}
			firstTok := strings.Trim(fields[0], `"'`)
			for _, privPfx := range []string{"lo", "docker", "tailscale", "wg", "tun", "br-", "veth", "cni", "podman", "virbr"} {
				if firstTok == privPfx || strings.HasPrefix(firstTok, privPfx) {
					return true
				}
			}
		}
	}
	return false
}

func ruleMatchesEgressDest(lowRule, kind string) bool {
	// Extract destination portion after -d / daddr when present so source addresses never trigger false match.
	scope := lowRule
	if idx := strings.Index(lowRule, "daddr"); idx >= 0 {
		scope = lowRule[idx:]
	} else if idx := strings.Index(lowRule, " -d "); idx >= 0 {
		scope = lowRule[idx:]
	}
	switch kind {
	case "loopback":
		return strings.Contains(scope, "127.0.0.") || strings.Contains(scope, "127.0.0.0/8")
	case "metadata":
		return strings.Contains(scope, "169.254.169.254") || strings.Contains(scope, "169.254.0.0/16")
	case "private":
		if strings.Contains(scope, "10.0.0.0/8") || strings.Contains(scope, "10.0.0.") ||
			strings.Contains(scope, "192.168.0.0/16") || strings.Contains(scope, "192.168.") ||
			strings.Contains(scope, "172.16.0.0/12") {
			return true
		}
		for oct := 16; oct <= 31; oct++ {
			if strings.Contains(scope, fmt.Sprintf("172.%d.", oct)) {
				return true
			}
		}
	}
	return false
}

func isRFC1918RouteLine(low string) bool {
	if strings.HasPrefix(low, "10.") || strings.HasPrefix(low, "192.168.") {
		return true
	}
	for oct := 16; oct <= 31; oct++ {
		if strings.HasPrefix(low, fmt.Sprintf("172.%d.", oct)) {
			return true
		}
	}
	return false
}

// isWireGuardFindingAllowlisted checks via parsed netip.Prefix whether the CIDR in a WireGuard
// broad-peer finding is explicitly covered by the configured MeshExpectedSubnets allowlist.
func isWireGuardFindingAllowlisted(finding string, expectedSubnets []string) bool {
	if len(expectedSubnets) == 0 {
		return false
	}
	var foundPfx netip.Prefix
	hasPfx := false
	for _, tok := range strings.Fields(finding) {
		clean := strings.Trim(tok, "(),;[]（）：")
		if p, err := netip.ParsePrefix(clean); err == nil {
			foundPfx = p.Masked()
			hasPfx = true
			break
		}
	}
	if !hasPfx {
		return false
	}
	for _, rawExp := range expectedSubnets {
		exp, err := netip.ParsePrefix(strings.TrimSpace(rawExp))
		if err != nil {
			continue
		}
		exp = exp.Masked()
		if exp == foundPfx || (exp.Contains(foundPfx.Addr()) && foundPfx.Bits() >= exp.Bits()) {
			return true
		}
	}
	return false
}

// findBroadWireGuardAllowedIPs inspects a WireGuard peer's comma-separated AllowedIPs for overly broad
// default routes (0.0.0.0/0, ::/0, split-default /1) or wide private/CGNAT blocks that increase lateral-movement blast radius.
func findBroadWireGuardAllowedIPs(iface, peerHint, allowedCSV string) []string {
	var out []string
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	for _, rawTok := range strings.Split(allowedCSV, ",") {
		tok := strings.TrimSpace(rawTok)
		if tok == "" || tok == "(none)" {
			continue
		}
		pfx, err := netip.ParsePrefix(tok)
		if err != nil {
			continue
		}
		pfx = pfx.Masked()
		bits := pfx.Bits()
		addr := pfx.Addr().Unmap()
		if bits == 0 || bits == 1 {
			out = append(out, fmt.Sprintf("WireGuard %s (%s) AllowedIPs 包含全流量/分半默认路由 %s", iface, peerHint, pfx.String()))
		} else if addr.Is4() && bits <= 16 && addr.IsPrivate() {
			out = append(out, fmt.Sprintf("WireGuard %s (%s) AllowedIPs 授权过宽私网段 %s（建议收敛至精确 /24 或 /32）", iface, peerHint, pfx.String()))
		} else if addr.Is4() && bits <= 12 && cgnat.Contains(addr) {
			out = append(out, fmt.Sprintf("WireGuard %s (%s) AllowedIPs 授权过宽 CGNAT 网段 %s（建议收敛至精确主机 /32）", iface, peerHint, pfx.String()))
		} else if addr.Is6() && addr.IsPrivate() && bits <= 16 {
			out = append(out, fmt.Sprintf("WireGuard %s (%s) AllowedIPs 授权过宽 IPv6 私网段 %s", iface, peerHint, pfx.String()))
		}
	}
	return out
}

// detectPolicyRouteAnomalies inspects Linux ip rule & non-standard ip route tables for unexpected default routes
// or private production-subnet redirections injected into custom tables.
func detectPolicyRouteAnomalies(rules, routes []string, tailscaleRunning bool) []string {
	var anomalies []string
	for _, rt := range routes {
		low := strings.ToLower(strings.TrimSpace(rt))
		if low == "" {
			continue
		}
		// Standard Tailscale policy routing table 52 is expected when Tailscale is active,
		// EXCEPT if a custom default route is injected unexpectedly.
		isTailscaleTable := strings.Contains(low, " table 52 ") || strings.HasSuffix(low, " table 52")
		if isTailscaleTable && tailscaleRunning && !strings.HasPrefix(low, "default ") {
			continue
		}
		// Standard OpenClash transparent proxy routing table 354 (0x162) on OpenWrt/ImmortalWrt routers.
		isOpenClashTable := strings.Contains(low, " table 354 ") || strings.HasSuffix(low, " table 354")
		if isOpenClashTable && (strings.HasPrefix(low, "local default dev lo") || strings.Contains(low, " dev utun") || strings.Contains(low, " dev meta")) {
			continue
		}
		if strings.HasPrefix(low, "default ") {
			anomalies = append(anomalies, fmt.Sprintf("策略路由表存在非默认表缺省出口路由: %s", rt))
		} else if !isTailscaleTable && isRFC1918RouteLine(low) &&
			(strings.Contains(low, " dev wg") || strings.Contains(low, " dev tun") || strings.Contains(low, " dev tailscale")) {
			anomalies = append(anomalies, fmt.Sprintf("虚拟组网策略路由表指向私有网段: %s", rt))
		}
	}
	for _, r := range rules {
		low := strings.ToLower(strings.TrimSpace(r))
		if low == "" ||
			strings.Contains(low, "lookup local") || strings.Contains(low, "lookup main") || strings.Contains(low, "lookup default") ||
			strings.HasSuffix(low, "lookup 255") || strings.HasSuffix(low, "lookup 254") || strings.HasSuffix(low, "lookup 253") ||
			strings.Contains(low, "lookup 255 ") || strings.Contains(low, "lookup 254 ") || strings.Contains(low, "lookup 253 ") {
			continue
		}
		if tailscaleRunning && (strings.Contains(low, "lookup 52") || strings.Contains(low, "fwmark 0x80000")) {
			continue
		}
		// Exempt OpenClash default transparent proxy fwmark 0x162 -> routing table 354 (0x162 == 354).
		if strings.Contains(low, "fwmark 0x162") && (strings.Contains(low, "lookup 354") || strings.Contains(low, "lookup 0x162")) {
			continue
		}
		if strings.Contains(low, "lookup ") && (strings.Contains(low, "from ") || strings.Contains(low, "iif ")) {
			anomalies = append(anomalies, fmt.Sprintf("检测到自定义 Linux 策略路由规则: %s", r))
		}
	}
	if len(anomalies) > 10 {
		anomalies = anomalies[:10]
	}
	return anomalies
}

// extractComponentVersion normalizes raw version command output (ssh -V, openssl version, nginx -V, etc.)
// into a clean comparable upstream version string.
func extractComponentVersion(componentID, raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	switch componentID {
	case "linux-kernel":
		// e.g. "6.1.0-21-amd64" -> "6.1.0"
		if idx := strings.IndexAny(s, "-+ "); idx > 0 {
			return s[:idx]
		}
		return s
	case "openssh":
		// e.g. "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 ..."
		if idx := strings.Index(strings.ToLower(s), "openssh_"); idx >= 0 {
			rest := s[idx+len("openssh_"):]
			if sp := strings.IndexAny(rest, " ,;\t"); sp > 0 {
				rest = rest[:sp]
			}
			return strings.TrimSpace(rest)
		}
	case "openssl":
		// e.g. "OpenSSL 3.0.13 30 Jan 2024" -> "3.0.13"
		fields := strings.Fields(s)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "openssl") {
			return strings.TrimSpace(fields[1])
		}
	case "nginx":
		// e.g. "nginx version: nginx/1.24.0 (Ubuntu)" or "openresty/1.25.3.1"
		if idx := strings.IndexByte(s, '/'); idx >= 0 {
			rest := s[idx+1:]
			if sp := strings.IndexAny(rest, " (\t"); sp > 0 {
				rest = rest[:sp]
			}
			return strings.TrimSpace(rest)
		}
	case "caddy":
		// e.g. "v2.8.4 h1:..."
		fields := strings.Fields(s)
		if len(fields) > 0 {
			return strings.TrimPrefix(strings.TrimSpace(fields[0]), "v")
		}
	case "redis":
		// e.g. "Redis server v=7.2.4 sha=..."
		if idx := strings.Index(s, "v="); idx >= 0 {
			rest := s[idx+2:]
			if sp := strings.IndexAny(rest, " \t"); sp > 0 {
				rest = rest[:sp]
			}
			return strings.TrimSpace(rest)
		}
	}
	if m := semverTokenRe.FindStringSubmatch(s); len(m) >= 2 {
		return strings.TrimPrefix(m[1], "v")
	}
	return s
}

// extractNginxLoadedModules parses `nginx -V` configure arguments to collect statically compiled optional modules.
func extractNginxLoadedModules(configureArgs string) []string {
	var mods []string
	ignoredFlags := map[string]bool{
		"cc-opt": true, "ld-opt": true, "cpu-opt": true,
		"openssl": true, "openssl-opt": true, "pcre": true, "pcre-opt": true, "pcre-jit": true,
		"zlib": true, "zlib-opt": true, "libatomic": true,
		"debug": true, "file-aio": true, "threads": true, "compat": true, "ipv6": true,
		"poll_module": true, "select_module": true,
	}
	for _, tok := range strings.Fields(configureArgs) {
		if strings.HasPrefix(tok, "--with-") {
			raw := strings.TrimPrefix(tok, "--with-")
			// Dynamically compiled modules (`--with-foo=dynamic`) are not active unless loaded via load_module.
			if strings.HasSuffix(strings.ToLower(raw), "=dynamic") {
				continue
			}
			mod := raw
			if idx := strings.IndexByte(mod, '='); idx > 0 {
				mod = mod[:idx]
			}
			if mod != "" && !ignoredFlags[strings.ToLower(mod)] && !slices.Contains(mods, mod) {
				mods = append(mods, mod)
			}
		} else if strings.Contains(tok, "lua") && !slices.Contains(mods, "ngx_http_lua_module") {
			mods = append(mods, "ngx_http_lua_module")
		}
	}
	sort.Strings(mods)
	return mods
}
