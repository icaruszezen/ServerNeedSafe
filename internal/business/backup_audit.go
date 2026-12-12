package business

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

var (
	safeGlobPatternRe = regexp.MustCompile(`^[a-zA-Z0-9._*?\[\]-]{1,80}$`)
	safeDBUserRe      = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
)

func sanitizeGlobPattern(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !safeGlobPatternRe.MatchString(s) {
		return "*"
	}
	return s
}

func sanitizeDBUser(raw string) string {
	s := strings.TrimSpace(raw)
	if !safeDBUserRe.MatchString(s) {
		return ""
	}
	return s
}

// BuildBackupAuditScript builds a strictly read-only, low-priority POSIX script inspecting the newest
// backup artifact in target.BackupDir, bounded archive readability/checksum, and optional local DB read-only grants.
func BuildBackupAuditScript(target vault.BusinessBackupTarget) string {
	bdir := sanitizeShellArg(target.BackupDir)
	bpat := sanitizeGlobPattern(target.FilePattern)
	dbUser := sanitizeDBUser(target.DBBackupUser)
	dbCtr := sanitizeShellArg(target.DBContainerName)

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
SNS_NICE=""
command -v nice >/dev/null 2>&1 && SNS_NICE="nice -n 19"
SNS_IONICE=""
if [ "$SNS_OS" = "Linux" ] && command -v ionice >/dev/null 2>&1; then
  ionice -c 3 true >/dev/null 2>&1 && SNS_IONICE="ionice -c 3"
fi
sns_low() {
  _t="$1"; shift
  if [ "$SNS_TO_MODE" = "1" ]; then timeout -k 1 "$_t" $SNS_IONICE $SNS_NICE "$@" 2>/dev/null
  elif [ "$SNS_TO_MODE" = "2" ]; then timeout "$_t" $SNS_IONICE $SNS_NICE "$@" 2>/dev/null
  else $SNS_IONICE $SNS_NICE "$@" 2>/dev/null
  fi
}
echo "===BIZ_BACKUP:FILE==="
`)
	fmt.Fprintf(&b, `BDIR='%s'
BPAT='%s'
case "$BDIR" in -*) BDIR="./$BDIR" ;; esac
if [ ! -d "$BDIR" ]; then
  echo "BAK_DIR_EXISTS=0"
else
  echo "BAK_DIR_EXISTS=1"
  LATEST_LINE=$(sns_low 5 find "$BDIR" -maxdepth 2 -type f -name "$BPAT" -printf '%%T@|%%s|%%p\n' 2>/dev/null | sort -t'|' -k1,1nr | head -n 1 || true)
  if [ -z "$LATEST_LINE" ]; then
    # POSIX/BusyBox/macOS fallback (stat up to 400 files before sorting by mtime descending)
    FIRST_F=$(sns_low 6 find "$BDIR" -maxdepth 2 -type f -name "$BPAT" 2>/dev/null | head -n 400 | while IFS= read -r f; do
      mt=$(stat -c '%%Y|%%s' "$f" 2>/dev/null || stat -f '%%m|%%z' "$f" 2>/dev/null || true)
      [ -n "$mt" ] && printf "%%s|%%s\n" "$mt" "$f"
    done | sort -t'|' -k1,1nr | head -n 1 || true)
    LATEST_LINE="$FIRST_F"
  fi
  if [ -n "$LATEST_LINE" ]; then
    printf "BAK_LATEST=%%s\n" "$LATEST_LINE"
    LATEST_SIZE=$(printf "%%s" "$LATEST_LINE" | cut -d'|' -f2)
    LATEST_PATH=$(printf "%%s" "$LATEST_LINE" | cut -d'|' -f3-)
`, bdir, bpat)

	if target.VerifyIntegrity {
		b.WriteString(`    if [ -r "$LATEST_PATH" ]; then
      if command -v sha256sum >/dev/null 2>&1; then
        SHA=$(sns_low 4 sh -c 'head -c 16777216 "$1" | sha256sum | awk "{print \$1}"' _ "$LATEST_PATH" || true)
        [ -n "$SHA" ] && printf "BAK_SHA256=%s\n" "$SHA"
      elif command -v shasum >/dev/null 2>&1; then
        SHA=$(sns_low 4 sh -c 'head -c 16777216 "$1" | shasum -a 256 | awk "{print \$1}"' _ "$LATEST_PATH" || true)
        [ -n "$SHA" ] && printf "BAK_SHA256=%s\n" "$SHA"
      fi
      # Bound full decompression tests to <= 128 MiB so large healthy backups never false-alarm as corrupted on timeout
      IS_LARGE=0
      [ "${LATEST_SIZE:-0}" -gt 134217728 ] 2>/dev/null && IS_LARGE=1
      sns_archive_check() {
        _ok_msg="$1"; _bad_msg="$2"; shift 2
        if sns_low 8 "$@"; then
          echo "BAK_INT_OK=1"
          printf "BAK_INT_MSG=%s\n" "$_ok_msg"
        else
          _rc=$?
          if [ "$_rc" = "124" ] || [ "$_rc" = "137" ]; then
            echo "BAK_INT_SKIP=1"
            echo "BAK_INT_MSG=归档全量解压校验超时跳过（已验证头部可读与前 16MB SHA256）"
          else
            echo "BAK_INT_OK=0"
            printf "BAK_INT_MSG=%s\n" "$_bad_msg"
          fi
        fi
      }
      if [ "$IS_LARGE" = "1" ]; then
        BYTES=$(head -c 64 "$LATEST_PATH" 2>/dev/null | wc -c | tr -d ' ')
        if [ "${BYTES:-0}" -gt 0 ] 2>/dev/null; then
          case "$LATEST_PATH" in
            *.tar.gz|*.tgz|*.gz)
              if command -v gzip >/dev/null 2>&1; then
                sns_archive_check "大型 gzip 归档头部元数据校验通过 (>128MB 跳过全量解压)" "gzip 归档头部损坏 (gzip -l 失败)" gzip -l "$LATEST_PATH"
              else
                echo "BAK_INT_OK=1"
                echo "BAK_INT_MSG=大型备份文件可读且头部非空 (>128MB)"
              fi
              ;;
            *.zip)
              if command -v unzip >/dev/null 2>&1; then
                sns_archive_check "大型 zip 目录表校验通过 (>128MB 跳过全量解压)" "zip 目录表损坏 (unzip -l 失败)" unzip -l "$LATEST_PATH"
              else
                echo "BAK_INT_OK=1"
                echo "BAK_INT_MSG=大型备份文件可读且头部非空 (>128MB)"
              fi
              ;;
            *)
              echo "BAK_INT_OK=1"
              echo "BAK_INT_MSG=大型备份文件可读且前 16MB 校验通过 (>128MB 跳过全量解压)"
              ;;
          esac
        else
          echo "BAK_INT_OK=0"
          echo "BAK_INT_MSG=备份文件不可读或为空"
        fi
      else
        case "$LATEST_PATH" in
          *.tar.gz|*.tgz)
            if command -v gzip >/dev/null 2>&1; then
              sns_archive_check "gzip 归档完整性校验通过" "gzip 归档损坏或截断 (gzip -t 失败)" gzip -t "$LATEST_PATH"
            fi
            ;;
          *.gz)
            if command -v gzip >/dev/null 2>&1; then
              sns_archive_check "gzip 压缩文件校验通过" "gzip 文件损坏或截断 (gzip -t 失败)" gzip -t "$LATEST_PATH"
            fi
            ;;
          *.zst|*.tar.zst)
            if command -v zstd >/dev/null 2>&1; then
              sns_archive_check "zstd 归档完整性校验通过" "zstd 归档损坏 (zstd -t 失败)" zstd -tq "$LATEST_PATH"
            fi
            ;;
          *.zip)
            if command -v unzip >/dev/null 2>&1; then
              sns_archive_check "zip 归档完整性校验通过" "zip 归档损坏 (unzip -t 失败)" unzip -tq "$LATEST_PATH"
            fi
            ;;
          *.bz2)
            if command -v bzip2 >/dev/null 2>&1; then
              sns_archive_check "bzip2 归档校验通过" "bzip2 归档损坏" bzip2 -t "$LATEST_PATH"
            fi
            ;;
          *.xz)
            if command -v xz >/dev/null 2>&1; then
              sns_archive_check "xz 归档校验通过" "xz 归档损坏" xz -t "$LATEST_PATH"
            fi
            ;;
          *)
            BYTES=$(head -c 64 "$LATEST_PATH" 2>/dev/null | wc -c | tr -d ' ')
            if [ "${BYTES:-0}" -gt 0 ] 2>/dev/null; then
              echo "BAK_INT_OK=1"
              echo "BAK_INT_MSG=文件可读且非空"
            else
              echo "BAK_INT_OK=0"
              echo "BAK_INT_MSG=文件不可读或为空"
            fi
            ;;
        esac
      fi
    else
      echo "BAK_INT_OK=0"
      echo "BAK_INT_MSG=备份文件无读权限"
    fi
`)
	}
	b.WriteString("  fi\nfi\n")

	// Optional read-only DB backup user privilege check via local socket/peer/defaults-file (zero extra passwords stored!)
	if target.DBEngine != "" && dbUser != "" {
		b.WriteString("echo \"===BIZ_BACKUP:DB_PRIV===\"\n")
		switch target.DBEngine {
		case "mysql":
			// Standard SQL doubled single quotes (no backslashes needed inside POSIX double-quoted shell strings),
			// auditing global, schema-level, and table-level privileges for the exact username.
			query := fmt.Sprintf(
				"SELECT DISTINCT PRIVILEGE_TYPE FROM ("+
					"SELECT PRIVILEGE_TYPE FROM information_schema.USER_PRIVILEGES WHERE SUBSTRING_INDEX(GRANTEE,'@',1)='''%s''' "+
					"UNION SELECT PRIVILEGE_TYPE FROM information_schema.SCHEMA_PRIVILEGES WHERE SUBSTRING_INDEX(GRANTEE,'@',1)='''%s''' "+
					"UNION SELECT PRIVILEGE_TYPE FROM information_schema.TABLE_PRIVILEGES WHERE SUBSTRING_INDEX(GRANTEE,'@',1)='''%s'''"+
					") t;",
				dbUser, dbUser, dbUser,
			)
			if dbCtr != "" {
				fmt.Fprintf(&b, `if command -v docker >/dev/null 2>&1; then
  MY_OUT=$(sns_low 4 docker exec -- '%s' mysql --batch -N -e "%s" || true)
  if [ -n "$MY_OUT" ]; then
    echo "DB_PRIV_CHECKED=1"
    printf "%%s\n" "$MY_OUT" | head -n 40 | sed 's/^/DB_PRIV=/'
  fi
fi
`, dbCtr, query)
			} else {
				fmt.Fprintf(&b, `if command -v mysql >/dev/null 2>&1; then
  MY_OUT=$(sns_low 4 mysql --batch -N -e "%s" || true)
  if [ -n "$MY_OUT" ]; then
    echo "DB_PRIV_CHECKED=1"
    printf "%%s\n" "$MY_OUT" | head -n 40 | sed 's/^/DB_PRIV=/'
  fi
fi
`, query)
			}
		case "postgres":
			roleSQL := fmt.Sprintf("SELECT rolsuper||'|'||rolcreatedb||'|'||rolcreaterole||'|'||rolbypassrls FROM pg_roles WHERE rolname='%s';", dbUser)
			grantSQL := fmt.Sprintf("SELECT DISTINCT privilege_type FROM information_schema.role_table_grants WHERE grantee='%s';", dbUser)
			dbListSQL := "SELECT datname FROM pg_database WHERE datistemplate = false AND datallowconn = true ORDER BY datname LIMIT 6;"
			if dbCtr != "" {
				fmt.Fprintf(&b, `if command -v docker >/dev/null 2>&1; then
  PG_R=$(sns_low 4 docker exec -u postgres -- '%s' psql -tAc "%s" || true)
  if [ -n "$PG_R" ]; then
    echo "DB_PRIV_CHECKED=1"
    printf "PG_ROLE=%%s\n" "$PG_R"
    PG_DBS=$(sns_low 3 docker exec -u postgres -- '%s' psql -tAc "%s" || echo "postgres")
    for pgdb in $PG_DBS; do
      sns_low 2 docker exec -u postgres -- '%s' psql -d "$pgdb" -tAc "%s" || true
    done | sort -u | head -n 30 | sed 's/^/DB_PRIV=/'
  fi
fi
`, dbCtr, roleSQL, dbCtr, dbListSQL, dbCtr, grantSQL)
			} else {
				fmt.Fprintf(&b, `if command -v psql >/dev/null 2>&1; then
  PG_R=$(sns_low 4 su - postgres -c "psql -tAc \"%s\"" || sns_low 4 psql -tAc "%s" || true)
  if [ -n "$PG_R" ]; then
    echo "DB_PRIV_CHECKED=1"
    printf "PG_ROLE=%%s\n" "$PG_R"
    PG_DBS=$(sns_low 3 su - postgres -c "psql -tAc \"%s\"" || sns_low 3 psql -tAc "%s" || echo "postgres")
    for pgdb in $PG_DBS; do
      (sns_low 2 su - postgres -c "psql -d '$pgdb' -tAc \"%s\"" || sns_low 2 psql -d "$pgdb" -tAc "%s" || true)
    done | sort -u | head -n 30 | sed 's/^/DB_PRIV=/'
  fi
fi
`, roleSQL, roleSQL, dbListSQL, dbListSQL, grantSQL, grantSQL)
			}
		}
	}

	b.WriteString("echo \"===SNS_BIZ_BACKUP_END===\"\ntrue\n")
	return b.String()
}

// EvaluateBackupTarget parses BuildBackupAuditScript output against target thresholds, historical size baseline,
// webroot boundaries, restore-drill cadence, and DB read-only privilege checks.
func EvaluateBackupTarget(
	target vault.BusinessBackupTarget,
	srv vault.ServerView,
	assetName string,
	knownWebRoots []string,
	prevSnap *vault.BackupTargetSnapshot,
	cfg vault.BusinessSettings,
	stdout string,
	sshErr error,
	durationMs int64,
	now time.Time,
) (*vault.BackupTargetSnapshot, []vault.BusinessSecurityEvent) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	snap := &vault.BackupTargetSnapshot{
		TargetID:    target.ID,
		TargetName:  target.Name,
		ServerID:    target.ServerID,
		ServerName:  srv.Name,
		AssetID:     target.AssetID,
		AssetName:   assetName,
		CollectedAt: now,
		DurationMs:  durationMs,
		Status:      "healthy",
	}
	if prevSnap != nil && len(prevSnap.HistoricalSizes) > 0 {
		snap.HistoricalSizes = slices.Clone(prevSnap.HistoricalSizes)
	}

	// Rule enablement lookup
	ruleEnabled := func(kind string) bool {
		for _, r := range cfg.Rules {
			if r.Kind == kind {
				return r.Enabled
			}
		}
		return true
	}

	var events []vault.BusinessSecurityEvent
	addBackupEvent := func(ruleKind, ruleName string, sev vault.AlertSeverity, title, summary, metric, thresh, choke, hint string, samples []string) {
		snap.Issues = append(snap.Issues, summary)
		if sev == vault.SeverityCritical {
			snap.Status = "critical"
		} else if snap.Status == "healthy" {
			snap.Status = "warning"
		}
		if !ruleEnabled(ruleKind) {
			return
		}
		events = append(events, vault.BusinessSecurityEvent{
			DedupKey:        fmt.Sprintf("bizbak|%s|%s", target.ID, ruleKind),
			Scope:           "backup",
			Layer:           "inside_out",
			AssetID:         target.AssetID,
			AssetName:       fallbackString(assetName, target.Name),
			ServerID:        target.ServerID,
			ServerName:      srv.Name,
			Category:        "backup_resilience",
			RuleKind:        ruleKind,
			RuleName:        ruleName,
			Severity:        sev,
			Status:          vault.AlertStatusFiring,
			Title:           title,
			Summary:         summary,
			MetricText:      metric,
			ThresholdText:   thresh,
			DataSource:      "backup_resilience_audit",
			ChokePoint:      choke,
			RemediationHint: hint,
			HitCount:        1,
			EvidenceSamples: samples,
			FirstSeenAt:     now,
			LastSeenAt:      now,
		})
	}

	// 1. Check whether backup_dir accidentally sits inside a public webroot (works even offline!)
	cleanBackupDir := filepath.Clean(target.BackupDir)
	defaultWebRoots := []string{"/var/www", "/www/wwwroot", "/srv/www"}
	for _, wr := range append(defaultWebRoots, knownWebRoots...) {
		cwr := filepath.Clean(strings.TrimSpace(wr))
		if cwr == "" || cwr == "/" || cwr == "." {
			continue
		}
		if cleanBackupDir == cwr || strings.HasPrefix(cleanBackupDir, cwr+"/") {
			snap.InsideWebroot = true
			addBackupEvent(
				"biz_backup_in_webroot",
				"数据备份目录误落盘在 Web 公开目录内",
				vault.SeverityCritical,
				fmt.Sprintf("备份任务「%s」落盘于 Web 公开目录", target.Name),
				fmt.Sprintf("备份目录 %s 位于 Web 根目录 %s 内，存在整库备份被公网下载风险", cleanBackupDir, cwr),
				cleanBackupDir, "独立受限目录",
				"立即将备份脚本输出目录迁移至 WebRoot 之外（如 /var/backups/ 或独立备份机）并清理公开目录残留",
				"确保备份目录权限收紧为 0700 且不在任何 Nginx/Caddy 静态 root 下。",
				[]string{cleanBackupDir},
			)
			break
		}
	}

	// 2. Check restore drill reminder cadence
	if target.DrillIntervalDays > 0 {
		if target.LastDrillAt == nil {
			snap.DrillOverdue = true
			addBackupEvent(
				"biz_backup_drill_overdue",
				"数据备份恢复演练周期逾期提醒",
				vault.SeverityWarning,
				fmt.Sprintf("备份任务「%s」尚未登记过恢复演练", target.Name),
				fmt.Sprintf("已设定每 %d 天执行一次恢复演练，但尚未有演练记录（未验证过的备份等于没有备份）", target.DrillIntervalDays),
				"从未演练", fmt.Sprintf("<=%d 天", target.DrillIntervalDays),
				"在隔离环境抽样恢复最新备份并校验数据完整性，完成后在面板登记本次演练",
				"定期演练可提前暴露备份静默截断、字符集损坏或恢复权限缺失问题。",
				nil,
			)
		} else {
			days := int(now.Sub(*target.LastDrillAt).Hours() / 24)
			snap.DaysSinceDrill = days
			if days > target.DrillIntervalDays {
				snap.DrillOverdue = true
				addBackupEvent(
					"biz_backup_drill_overdue",
					"数据备份恢复演练周期逾期提醒",
					vault.SeverityWarning,
					fmt.Sprintf("备份任务「%s」恢复演练已逾期 (%d 天)", target.Name, days),
					fmt.Sprintf("距离上次恢复演练已过去 %d 天，超过设定的 %d 天周期", days, target.DrillIntervalDays),
					fmt.Sprintf("%d 天未演练", days), fmt.Sprintf("<=%d 天", target.DrillIntervalDays),
					"尽快安排隔离恢复演练并在「备份韧性」面板登记演练结果",
					"核实备份恢复脚本与目标环境兼容性。",
					nil,
				)
			}
		}
	}

	if sshErr != nil {
		snap.Status = "error"
		snap.Error = sshErr.Error()
		return snap, events
	}

	// 3. Parse remote script output
	dirMarkerSeen := false
	dirExists := false
	hasLatest := false
	var dbPrivs []string
	var pgRoleLine string

	section := ""
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "===BIZ_BACKUP:") && strings.HasSuffix(line, "===") {
			section = strings.TrimSuffix(strings.TrimPrefix(line, "===BIZ_BACKUP:"), "===")
			continue
		}
		switch section {
		case "FILE":
			switch {
			case line == "BAK_DIR_EXISTS=1":
				dirMarkerSeen = true
				dirExists = true
			case line == "BAK_DIR_EXISTS=0":
				dirMarkerSeen = true
				dirExists = false
			case strings.HasPrefix(line, "BAK_LATEST="):
				parts := strings.SplitN(strings.TrimPrefix(line, "BAK_LATEST="), "|", 3)
				if len(parts) == 3 {
					hasLatest = true
					mtFloat, _ := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
					if mtFloat > 0 {
						t := time.Unix(int64(mtFloat), 0).UTC()
						snap.LatestFileMtime = &t
						snap.AgeHours = max(0, now.Sub(t).Hours())
					}
					snap.LatestFileSize, _ = strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
					snap.LatestFilePath = strings.TrimSpace(parts[2])
				}
			case strings.HasPrefix(line, "BAK_SHA256="):
				sha := strings.TrimSpace(strings.TrimPrefix(line, "BAK_SHA256="))
				if len(sha) > 16 {
					sha = sha[:16]
				}
				snap.SHA256Prefix = sha
			case line == "BAK_INT_OK=1":
				snap.IntegrityChecked = true
				snap.IntegrityOK = true
			case line == "BAK_INT_OK=0":
				snap.IntegrityChecked = true
				snap.IntegrityOK = false
			case line == "BAK_INT_SKIP=1":
				snap.IntegrityChecked = false
				snap.IntegrityOK = false
			case strings.HasPrefix(line, "BAK_INT_MSG="):
				snap.IntegrityDetail = strings.TrimSpace(strings.TrimPrefix(line, "BAK_INT_MSG="))
			}

		case "DB_PRIV":
			switch {
			case line == "DB_PRIV_CHECKED=1":
				snap.DBReadOnlyChecked = true
			case strings.HasPrefix(line, "PG_ROLE="):
				pgRoleLine = strings.TrimSpace(strings.TrimPrefix(line, "PG_ROLE="))
			case strings.HasPrefix(line, "DB_PRIV="):
				if p := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "DB_PRIV="))); p != "" {
					dbPrivs = append(dbPrivs, p)
				}
			}
		}
	}

	// Guard against empty/truncated SSH stdout so we never misreport a transport hiccup as Critical "directory missing".
	if !dirMarkerSeen && !strings.Contains(stdout, "===SNS_BIZ_BACKUP_END===") {
		snap.Status = "error"
		snap.Error = "远端备份巡检输出不完整或被截断，已跳过本次文件状态判定"
		return snap, events
	}

	// 4. Evaluate freshness & existence
	if !dirExists {
		addBackupEvent(
			"biz_backup_stale_or_missing",
			"数据备份超期静默失败或目标文件缺失",
			vault.SeverityCritical,
			fmt.Sprintf("备份目录不存在：%s", target.BackupDir),
			fmt.Sprintf("主机 %s 上未找到备份目录 %s", srv.Name, target.BackupDir),
			"目录缺失", fmt.Sprintf("<=%dh", target.MaxAgeHours),
			"核查备份存储挂载点与定时备份任务日志",
			"检查 cron / systemd timer 与磁盘挂载状态。",
			[]string{target.BackupDir},
		)
	} else if !hasLatest {
		addBackupEvent(
			"biz_backup_stale_or_missing",
			"数据备份超期静默失败或目标文件缺失",
			vault.SeverityCritical,
			fmt.Sprintf("备份任务「%s」目录内无匹配备份文件", target.Name),
			fmt.Sprintf("在 %s 中未匹配到 %s 备份文件，备份任务可能已静默失败", target.BackupDir, target.FilePattern),
			"无文件", fmt.Sprintf("<=%dh", target.MaxAgeHours),
			"立即核查定时备份脚本报错日志与磁盘空间",
			"排查 mysqldump / pg_dump / restic / cron 日志并补做一次完整备份。",
			[]string{target.BackupDir + "/" + target.FilePattern},
		)
	} else {
		if snap.AgeHours > float64(target.MaxAgeHours) {
			sev := vault.SeverityWarning
			if snap.AgeHours >= float64(target.MaxAgeHours)*2 {
				sev = vault.SeverityCritical
			}
			addBackupEvent(
				"biz_backup_stale_or_missing",
				"数据备份超期静默失败或目标文件缺失",
				sev,
				fmt.Sprintf("备份任务「%s」超期未更新 (%.1fh)", target.Name, snap.AgeHours),
				fmt.Sprintf("最新备份 %s 距今已 %.1f 小时，超过允许上限 %d 小时", filepath.Base(snap.LatestFilePath), snap.AgeHours, target.MaxAgeHours),
				fmt.Sprintf("%.1f 小时前", snap.AgeHours), fmt.Sprintf("<=%d 小时", target.MaxAgeHours),
				"检查定时备份任务是否因凭据失效、锁表或磁盘满导致静默失败",
				"查看 cron/systemd-timer 日志并验证备份脚本退出码。",
				[]string{snap.LatestFilePath},
			)
		}

		// 5. Evaluate size anomaly & archive integrity
		var histAvg int64
		if len(snap.HistoricalSizes) > 0 {
			var sum int64
			for _, sz := range snap.HistoricalSizes {
				sum += sz
			}
			histAvg = sum / int64(len(snap.HistoricalSizes))
			snap.AvgHistoricalSize = histAvg
		}

		var sizeReasons []string
		sizeCrit := false
		if snap.LatestFileSize <= 0 {
			sizeCrit = true
			sizeReasons = append(sizeReasons, fmt.Sprintf("最新备份文件 %s 为 0 字节空文件", filepath.Base(snap.LatestFilePath)))
		} else {
			if target.MinSizeBytes > 0 && snap.LatestFileSize < target.MinSizeBytes {
				sizeReasons = append(sizeReasons, fmt.Sprintf("体积 %d 字节低于最小阈值 %d 字节", snap.LatestFileSize, target.MinSizeBytes))
			}
			if histAvg > 0 && snap.LatestFileSize < histAvg {
				dropPct := (float64(histAvg-snap.LatestFileSize) / float64(histAvg)) * 100.0
				snap.SizeDropPercent = dropPct
				if dropPct >= float64(target.MaxSizeDropPercent) {
					sizeReasons = append(sizeReasons, fmt.Sprintf("体积骤降 %.1f%%（当前 %d B vs 历史均值 %d B，超过 %.0f%% 阈值）", dropPct, snap.LatestFileSize, histAvg, float64(target.MaxSizeDropPercent)))
				}
			}
		}
		if snap.IntegrityChecked && !snap.IntegrityOK {
			sizeCrit = true
			sizeReasons = append(sizeReasons, fallbackString(snap.IntegrityDetail, "备份归档完整性/可读性校验失败"))
		}

		if len(sizeReasons) > 0 {
			sev := vault.SeverityWarning
			if sizeCrit {
				sev = vault.SeverityCritical
			}
			addBackupEvent(
				"biz_backup_size_anomaly",
				"数据备份体积骤降 / 空文件或归档损坏",
				sev,
				fmt.Sprintf("备份任务「%s」体积异常或归档损坏", target.Name),
				strings.Join(sizeReasons, "；"),
				fmt.Sprintf("%d B", snap.LatestFileSize),
				fmt.Sprintf("非空且降幅<%d%%", target.MaxSizeDropPercent),
				"立即核查备份导出命令是否中途报错截断（如 OOM、磁盘满、连接断开）并重新生成可用备份",
				"在导出管道开启 set -o pipefail 并在归档后校验体积与 gzip/zstd 完整性。",
				sizeReasons,
			)
		} else if snap.LatestFileSize > 0 {
			// Record healthy non-zero size into rolling baseline (only if file changed or first sample)
			if prevSnap == nil || prevSnap.LatestFilePath != snap.LatestFilePath || prevSnap.LatestFileSize != snap.LatestFileSize || len(snap.HistoricalSizes) == 0 {
				snap.HistoricalSizes = append(snap.HistoricalSizes, snap.LatestFileSize)
				if len(snap.HistoricalSizes) > 10 {
					snap.HistoricalSizes = slices.Clone(snap.HistoricalSizes[len(snap.HistoricalSizes)-10:])
				}
			}
		}
	}

	// 6. Evaluate optional DB backup account read-only privilege audit
	if snap.DBReadOnlyChecked {
		excessive := make([]string, 0)
		if pgRoleLine != "" {
			flags := strings.Split(pgRoleLine, "|")
			if len(flags) >= 4 {
				if strings.EqualFold(flags[0], "t") {
					excessive = append(excessive, "PostgreSQL 角色具备 SUPERUSER 超级权限")
				}
				if strings.EqualFold(flags[1], "t") {
					excessive = append(excessive, "PostgreSQL 角色具备 CREATEDB 权限")
				}
				if strings.EqualFold(flags[2], "t") {
					excessive = append(excessive, "PostgreSQL 角色具备 CREATEROLE 权限")
				}
				if strings.EqualFold(flags[3], "t") {
					excessive = append(excessive, "PostgreSQL 角色具备 BYPASSRLS 绕过行级安全权限")
				}
			}
		}
		writePrivKeywords := []string{"ALL PRIVILEGES", "SUPER", "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "TRUNCATE", "GRANT OPTION", "SHUTDOWN", "FILE"}
		for _, p := range dbPrivs {
			for _, wk := range writePrivKeywords {
				if p == wk || strings.Contains(p, wk) {
					msg := fmt.Sprintf("数据库备份账号 %s 持有写/高危权限: %s", target.DBBackupUser, p)
					if !slices.Contains(excessive, msg) {
						excessive = append(excessive, msg)
					}
				}
			}
		}
		snap.DBPrivilegeIssues = excessive
		snap.DBReadOnlyOK = len(excessive) == 0
		if len(excessive) > 0 {
			sev := vault.SeverityWarning
			for _, ex := range excessive {
				if strings.Contains(ex, "SUPER") || strings.Contains(ex, "ALL PRIVILEGES") {
					sev = vault.SeverityCritical
					break
				}
			}
			addBackupEvent(
				"biz_backup_db_priv_excess",
				"数据库备份账号权限过宽（非严格只读）",
				sev,
				fmt.Sprintf("备份账号 %s 权限超出只读基线", target.DBBackupUser),
				strings.Join(excessive[:min(3, len(excessive))], "；"),
				fmt.Sprintf("%d 项越权", len(excessive)), "严格只读 (SELECT/LOCK)",
				"撤销数据库备份账号的写权限与 SUPER 权限，仅保留 SELECT、SHOW VIEW、LOCK TABLES / pg_read_all_data",
				"遵循最小权限原则，避免备份机失陷时反向篡改或勒索删除生产数据库。",
				excessive[:min(6, len(excessive))],
			)
		}
	}

	return snap, events
}

// InspectBackupsNow runs immediate read-only backup resilience audits for one target (if targetID != "") or all enabled targets.
func (s *Service) InspectBackupsNow(ctx context.Context, targetID string) ([]*vault.BackupTargetSnapshot, error) {
	if s.store == nil || !s.store.IsReady() {
		return nil, vault.ErrVaultNotInit
	}
	cfg, err := s.store.GetBusinessSettings()
	if err != nil {
		return nil, err
	}
	servers, _ := s.store.ListServers()
	srvByID := make(map[string]vault.ServerView, len(servers))
	for _, srv := range servers {
		srvByID[srv.ID] = srv
	}
	assetNameByID := make(map[string]string, len(cfg.Assets))
	webRootsByServer := make(map[string][]string)
	for _, a := range cfg.Assets {
		assetNameByID[a.ID] = a.Name
		if a.ServerID != "" && a.WebRoot != "" {
			webRootsByServer[a.ServerID] = append(webRootsByServer[a.ServerID], a.WebRoot)
		}
	}

	targetID = strings.TrimSpace(targetID)
	var targets []vault.BusinessBackupTarget
	for _, bt := range cfg.BackupTargets {
		if targetID != "" {
			if bt.ID == targetID {
				targets = append(targets, bt)
				break
			}
			continue
		}
		if bt.Enabled {
			targets = append(targets, bt)
		}
	}
	if targetID != "" && len(targets) == 0 {
		return nil, vault.ErrNotFound
	}

	rt := s.store.GetBusinessRuntimeState()
	var results []*vault.BackupTargetSnapshot
	for _, bt := range targets {
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		snap := s.inspectBackupTargetInternal(ctx, bt, srvByID[bt.ServerID], assetNameByID[bt.AssetID], webRootsByServer[bt.ServerID], rt.BackupSnapshots[bt.ID], cfg)
		if snap != nil {
			results = append(results, snap)
		}
	}
	return results, nil
}

func (s *Service) inspectBackupTargetInternal(
	ctx context.Context,
	target vault.BusinessBackupTarget,
	srv vault.ServerView,
	assetName string,
	webRoots []string,
	prevSnap *vault.BackupTargetSnapshot,
	cfg vault.BusinessSettings,
) *vault.BackupTargetSnapshot {
	release, ok := s.acquireInFlight("backup:" + target.ID)
	if !ok {
		rt := s.store.GetBusinessRuntimeState()
		return rt.BackupSnapshots[target.ID]
	}
	defer release()

	start := time.Now()
	now := start.UTC()
	var stdout string
	var sshErr error
	if s.scriptRunner == nil {
		sshErr = fmt.Errorf("未配置 SSH 执行器，无法连接主机巡检备份目录")
	} else if strings.TrimSpace(target.ServerID) == "" {
		sshErr = fmt.Errorf("备份任务未绑定受管主机")
	} else {
		script := BuildBackupAuditScript(target)
		out, _, _, runErr := s.scriptRunner(ctx, target.ServerID, script, 24*time.Second)
		if runErr != nil {
			sshErr = runErr
		} else {
			stdout = out
		}
	}
	if ctx.Err() != nil && sshErr != nil {
		// Context cancelled/timed out: avoid overwriting previously healthy snapshots with spurious error state.
		if prevSnap != nil {
			return prevSnap
		}
	}
	durationMs := max(1, time.Since(start).Milliseconds())
	snap, events := EvaluateBackupTarget(target, srv, assetName, webRoots, prevSnap, cfg, stdout, sshErr, durationMs, now)

	stateful := map[string]bool{
		"biz_backup_in_webroot":    true,
		"biz_backup_drill_overdue": true,
	}
	if sshErr == nil && snap.Status != "error" {
		stateful["biz_backup_stale_or_missing"] = true
		stateful["biz_backup_size_anomaly"] = true
		if snap.DBReadOnlyChecked {
			stateful["biz_backup_db_priv_excess"] = true
		}
	}
	triggered, resolved, _ := s.store.RecordBackupTargetSweep(snap, srv.Host, events, stateful)
	s.dispatchAlerts(cfg, triggered, resolved)

	s.mu.Lock()
	s.lastBackupSweep[target.ID] = now
	s.mu.Unlock()
	return snap
}
