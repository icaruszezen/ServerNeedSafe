package vault

import (
	"fmt"
	"strings"
)

// SetIPGeoResolver registers the runtime IP geolocation lookup callback used to automatically
// annotate security alerts, host security telemetry, and attack summaries without circular imports.
func (s *Store) SetIPGeoResolver(fn IPGeoResolver) {
	s.ipGeoMu.Lock()
	s.ipGeoResolver = fn
	s.ipGeoMu.Unlock()
}

func (s *Store) getIPGeoResolver() IPGeoResolver {
	s.ipGeoMu.RLock()
	fn := s.ipGeoResolver
	s.ipGeoMu.RUnlock()
	return fn
}

// ResolveIPGeo resolves a single IP via the registered IPGeoResolver if available.
func (s *Store) ResolveIPGeo(rawIP string) (IPGeoInfo, bool) {
	fn := s.getIPGeoResolver()
	if fn == nil {
		return IPGeoInfo{}, false
	}
	return fn(rawIP)
}

// ResolveIPGeoMap resolves a batch of raw IP tokens into a deduplicated canonical IP -> IPGeoInfo map.
func (s *Store) ResolveIPGeoMap(rawIPs []string) map[string]IPGeoInfo {
	fn := s.getIPGeoResolver()
	if fn == nil || len(rawIPs) == 0 {
		return nil
	}
	return resolveIPGeoMapWithFn(fn, rawIPs)
}

func resolveIPGeoMapWithFn(fn IPGeoResolver, rawIPs []string) map[string]IPGeoInfo {
	if fn == nil || len(rawIPs) == 0 {
		return nil
	}
	var out map[string]IPGeoInfo
	for _, raw := range rawIPs {
		norm := NormalizeIPToken(raw)
		if norm == "" {
			continue
		}
		if out != nil {
			if _, done := out[norm]; done {
				continue
			}
		}
		if info, ok := fn(norm); ok && strings.TrimSpace(info.Label) != "" {
			if out == nil {
				out = make(map[string]IPGeoInfo)
			}
			out[norm] = info
		}
	}
	return out
}

// EnrichAlertIPGeos populates or backfills IPGeos on a MonitorAlert using the registered resolver.
// Existing resolved entries from ip2region are preserved unless missing or previously only "unknown".
func (s *Store) EnrichAlertIPGeos(al *MonitorAlert) {
	if al == nil {
		return
	}
	fn := s.getIPGeoResolver()
	if fn == nil {
		return
	}
	enrichAlertIPGeosWithFn(fn, al)
}

func enrichAlertIPGeosWithFn(fn IPGeoResolver, al *MonitorAlert) {
	if fn == nil || al == nil || !IsIPAlertRuleKind(al.RuleKind) {
		return
	}
	ips := ExtractAlertIPs(*al)
	if len(ips) == 0 {
		return
	}
	for _, ip := range ips {
		if existing, exists := al.IPGeos[ip]; exists && existing.Label != "" && existing.Scope != "unknown" {
			continue
		}
		if info, ok := fn(ip); ok && strings.TrimSpace(info.Label) != "" {
			if al.IPGeos == nil {
				al.IPGeos = make(map[string]IPGeoInfo)
			}
			al.IPGeos[ip] = info
		}
	}
}

// EnrichSnapshotSecurityIPGeos populates Security.IPGeos on a ServerMonitorSnapshot for all
// SSH brute-force IPs, recent SSH logins, active logged-in users, new SSH login IPs, and suspicious outbound targets.
func (s *Store) EnrichSnapshotSecurityIPGeos(snap *ServerMonitorSnapshot) {
	if snap == nil {
		return
	}
	fn := s.getIPGeoResolver()
	if fn == nil {
		return
	}
	enrichSnapshotSecurityIPGeosWithFn(fn, snap)
}

func enrichSnapshotSecurityIPGeosWithFn(fn IPGeoResolver, snap *ServerMonitorSnapshot) {
	if fn == nil || snap == nil {
		return
	}
	var rawIPs []string
	rawIPs = append(rawIPs, snap.Security.TopFailedIPs...)
	rawIPs = append(rawIPs, snap.Security.NewSSHLoginIPs...)
	for _, ev := range snap.Security.RecentSSHLogins {
		if ev.FromIP != "" {
			rawIPs = append(rawIPs, ev.FromIP)
		}
	}
	for _, u := range snap.Security.ActiveUsers {
		if u.FromIP != "" {
			rawIPs = append(rawIPs, u.FromIP)
		}
	}
	for _, oc := range snap.Security.SuspiciousOutbound {
		if oc.RemoteIP != "" {
			rawIPs = append(rawIPs, oc.RemoteIP)
		}
	}
	if len(rawIPs) == 0 {
		return
	}
	resolved := resolveIPGeoMapWithFn(fn, rawIPs)
	if len(resolved) == 0 {
		return
	}
	if snap.Security.IPGeos == nil {
		snap.Security.IPGeos = make(map[string]IPGeoInfo, len(resolved))
	}
	for k, v := range resolved {
		snap.Security.IPGeos[k] = v
	}
}

// GetIPGeoSettings returns the normalized IP geolocation engine configuration.
func (s *Store) GetIPGeoSettings() (IPGeoSettings, error) {
	s.secMu.RLock()
	defer s.secMu.RUnlock()
	if s.secrets == nil {
		return DefaultIPGeoSettings(), ErrVaultLocked
	}
	return NormalizeIPGeoSettings(s.secrets.IPGeoSettings), nil
}

// UpdateIPGeoSettings validates and persists IPGeoSettings inside encrypted secrets.enc.
func (s *Store) UpdateIPGeoSettings(in IPGeoSettings, clientIP string) (IPGeoSettings, error) {
	clean, err := ValidateIPGeoSettings(in)
	if err != nil {
		return IPGeoSettings{}, err
	}
	var saved IPGeoSettings
	err = s.mutateSecrets(func(sec *SecretsState) error {
		sec.IPGeoSettings = clean
		saved = clean
		return nil
	})
	if err != nil {
		return IPGeoSettings{}, err
	}
	detail := fmt.Sprintf("启用=%v, 自动更新=%v, 周期=%d天", saved.Enabled, saved.AutoUpdateEnabled, saved.UpdateIntervalDays)
	s.RecordAudit("ipgeo.config", "ipdb", detail, clientIP, true)
	return saved, nil
}
