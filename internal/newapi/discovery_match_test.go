package newapi

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/icaruszezen/ServerNeedSafe/internal/vault"
)

func TestMatchNewAPIContainer_ExcludesInfraAndNonBoundaryNames(t *testing.T) {
	cases := []struct {
		name  string
		image string
		want  bool
	}{
		{"postgres_newapi_1650", "postgres:15-alpine", false},
		{"redis_newapi_cache", "redis:7-alpine", false},
		{"mysql-new-api", "mysql:8.0", false},
		{"mariadb_oneapi", "mariadb:11", false},
		{"nginx-newapi-proxy", "nginx:1.25-alpine", false},
		{"newapibot-newapibot", "ghcr.io/foo/newapibot:latest", false},
		{"my-newapihelper", "local/newapihelper:v1", false},
		{"new-api_us4", "calciumion/new-api:latest", true},
		{"new-api_1650", "local/custom-api:v1", true},
		{"new_api_main", "ubuntu:22.04", true},
		{"newapi", "local/app:latest", true},
		{"api-gateway", "calciumion/new-api:v0.6.0", true},
		{"custom-ctr", "registry.example.com/team/newapi:v2", true},
	}
	for _, tc := range cases {
		signals := MatchNewAPIContainer(tc.name, tc.image)
		if (len(signals) > 0) != tc.want {
			t.Errorf("MatchNewAPIContainer(%q, %q) signals=%v (matched=%v), want %v", tc.name, tc.image, signals, len(signals) > 0, tc.want)
		}
	}

	infraImages := []string{"postgres:15", "docker.io/library/redis:7", "bitnami/mysql:8", "nginx:alpine", "caddy:2", "valkey/valkey:8"}
	for _, img := range infraImages {
		if !IsInfrastructureContainerImage(img) {
			t.Errorf("IsInfrastructureContainerImage(%q) = false, want true", img)
		}
	}
	appImages := []string{"calciumion/new-api:latest", "justsong/one-api:v0.6", "ghcr.io/veloera/veloera:latest"}
	for _, img := range appImages {
		if IsInfrastructureContainerImage(img) {
			t.Errorf("IsInfrastructureContainerImage(%q) = true, want false", img)
		}
	}
}

func TestNewAPIScripts_ZshPreludeAndSyntax(t *testing.T) {
	const zshPrelude = `[ -n "${ZSH_VERSION:-}" ] && emulate -L sh 2>/dev/null || true`
	scripts := map[string]string{
		"BuildDiscoveryScript": BuildDiscoveryScript(),
		"BuildInspectionScript": BuildInspectionScript(vault.NewAPIInstance{
			ContainerName: "new-api",
			ContainerPort: 3000,
			AccessLogPath: "/var/log/nginx/access.log",
		}, vault.NewAPILogCursor{}, 500, false),
	}
	for name, sc := range scripts {
		if !strings.HasPrefix(sc, zshPrelude) {
			t.Errorf("%s missing zsh emulate -L sh prelude", name)
		}
		if shPath, err := exec.LookPath("sh"); err == nil {
			cmd := exec.Command(shPath, "-n")
			cmd.Stdin = strings.NewReader(sc)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s failed sh -n: %v\n%s", name, err, string(out))
			}
		}
	}
}
