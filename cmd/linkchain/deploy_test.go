package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The variables of docs/design.md section 13.
var section13 = []string{"LINKCHAIN_LISTEN", "LINKCHAIN_PUBLIC_URL", "LINKCHAIN_DATABASE_URL", "LINKCHAIN_KEYS_DIR",
	"LINKCHAIN_SIGNING_KIDS", "LINKCHAIN_LINKKEYS_RUNTIME", "LINKCHAIN_SESSION_IDLE", "LINKCHAIN_SESSION_MAX",
	"LINKCHAIN_TRUSTED_PROXIES", "LINKCHAIN_BOOTSTRAP_DOMAINS"}

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// deploymentEnv reads the env list of deploy/deployment.yaml: each
// "- name: X" with the "value: Y" of the next line.
func deploymentEnv(t *testing.T, y string) (names []string, env map[string]string) {
	t.Helper()
	env = map[string]string{}
	lines := strings.Split(y, "\n")
	for i, l := range lines {
		name, ok := strings.CutPrefix(strings.TrimSpace(l), "- name: LINKCHAIN_")
		if !ok {
			continue
		}
		name = "LINKCHAIN_" + name
		if i+1 >= len(lines) {
			t.Fatalf("%s has no value", name)
		}
		v, ok := strings.CutPrefix(strings.TrimSpace(lines[i+1]), "value: ")
		if !ok {
			t.Fatalf("%s: the next line is not a value: %q", name, lines[i+1])
		}
		if u, err := strconv.Unquote(v); err == nil {
			v = u
		}
		names = append(names, name)
		env[name] = v
	}
	return names, env
}

// The Deployment sets the variables of section 13, with values that the
// configuration takes: secrets as files under the mounted secret
// directories, and no password in the environment. It has the probes, the
// strategy, and the security settings of the task, and nothing of the
// legacy renewal of magi1. tokens.
func TestDeployment(t *testing.T) {
	y := readRepoFile(t, "deploy/deployment.yaml")
	names, env := deploymentEnv(t, y)
	if !slices.Equal(names, section13) {
		t.Fatalf("variables of the Deployment = %v, want %v", names, section13)
	}
	for _, v := range []string{"LINKCHAIN_PUBLIC_URL", "LINKCHAIN_DATABASE_URL", "LINKCHAIN_KEYS_DIR", "LINKCHAIN_SIGNING_KIDS", "LINKCHAIN_LINKKEYS_RUNTIME"} {
		if env[v] == "" {
			t.Errorf("%s is required and empty", v)
		}
	}
	if hasPassword(env["LINKCHAIN_DATABASE_URL"]) {
		t.Errorf("LINKCHAIN_DATABASE_URL has a password: %s", env["LINKCHAIN_DATABASE_URL"])
	}
	if !strings.HasPrefix(env["LINKCHAIN_PUBLIC_URL"], "https://") || !strings.HasSuffix(env["LINKCHAIN_PUBLIC_URL"], ".example.local") {
		t.Errorf("LINKCHAIN_PUBLIC_URL = %q, want an https example.local URL", env["LINKCHAIN_PUBLIC_URL"])
	}
	for _, v := range []string{"LINKCHAIN_SESSION_IDLE", "LINKCHAIN_SESSION_MAX"} {
		if _, err := duration(getenvOf(env), v, 0); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	if _, err := parseProxies(env["LINKCHAIN_TRUSTED_PROXIES"]); err != nil {
		t.Errorf("LINKCHAIN_TRUSTED_PROXIES: %v", err)
	}
	if _, err := parseDomains(env["LINKCHAIN_BOOTSTRAP_DOMAINS"]); err != nil {
		t.Errorf("LINKCHAIN_BOOTSTRAP_DOMAINS: %v", err)
	}
	var mounts []string
	for _, l := range strings.Split(y, "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(l), "mountPath: "); ok {
			mounts = append(mounts, p)
		}
	}
	_, passfile, _ := strings.Cut(env["LINKCHAIN_DATABASE_URL"], "passfile=")
	for what, path := range map[string]string{"LINKCHAIN_KEYS_DIR": env["LINKCHAIN_KEYS_DIR"],
		"LINKCHAIN_LINKKEYS_RUNTIME": filepath.Dir(env["LINKCHAIN_LINKKEYS_RUNTIME"]), "the passfile": filepath.Dir(passfile)} {
		if !slices.Contains(mounts, path) {
			t.Errorf("%s: %q is not a mounted directory (%v)", what, path, mounts)
		}
	}
	for _, want := range []string{"namespace: linkchain", "replicas: 1", "type: Recreate", "path: /readyz", "path: /healthz",
		"runAsNonRoot: true", "runAsUser: 65532", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false",
		"automountServiceAccountToken: false", "containerPort: 8080",
		"secretName: linkchain-keys", "secretName: linkchain-database", "secretName: linkchain-linkkeys"} {
		if !strings.Contains(y, want) {
			t.Errorf("deploy/deployment.yaml has no %q", want)
		}
	}
	// The legacy renewal of magi1. tokens is gone: no variable, volume, or
	// key file of it.
	for _, gone := range []string{"LINKCHAIN_LEGACY", "linkchain-legacy-keys", "/etc/linkchain/legacy", "magi-keys.json", "magi1"} {
		if strings.Contains(y, gone) {
			t.Errorf("deploy/deployment.yaml still has %q", gone)
		}
	}
	s := readRepoFile(t, "deploy/service.yaml")
	for _, want := range []string{"kind: Service", "namespace: linkchain", "targetPort: http"} {
		if !strings.Contains(s, want) {
			t.Errorf("deploy/service.yaml has no %q", want)
		}
	}
}

// localDirs gives the top directories of the repository of each package of
// this module that dir imports, with dir itself, without test files.
func localDirs(t *testing.T, dir string, seen map[string]bool) {
	t.Helper()
	if seen[dir] {
		return
	}
	seen[dir] = true
	entries, err := os.ReadDir(filepath.Join("..", "..", dir))
	if err != nil {
		t.Fatal(err)
	}
	const module = "github.com/catalystcommunity/linkchain/"
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", dir, e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if rest, ok := strings.CutPrefix(path, module); ok {
				localDirs(t, rest, seen)
			}
		}
	}
}

// The Dockerfile builds a static binary on golang:1.27-bookworm and runs it
// on distroless nonroot. Its build stage copies each local package that
// cmd/linkchain imports, and the .dockerignore lets each of them in.
func TestDockerfile(t *testing.T) {
	d := readRepoFile(t, "Dockerfile")
	for _, want := range []string{"FROM golang:1.27-bookworm AS build", "CGO_ENABLED=0", "COPY go.mod go.sum ./",
		"FROM gcr.io/distroless/static-debian12:nonroot", "USER 65532:65532", "EXPOSE 8080",
		`ENTRYPOINT ["/linkchain"]`, "COPY --from=build /out/linkchain /linkchain", "-o /out/linkchain ./cmd/linkchain"} {
		if !strings.Contains(d, want) {
			t.Errorf("Dockerfile has no %q", want)
		}
	}
	ignore := readRepoFile(t, ".dockerignore")
	for _, f := range []string{"go.mod", "go.sum"} {
		if !strings.Contains(ignore, "\n!"+f+"\n") {
			t.Errorf(".dockerignore does not let %s in", f)
		}
	}
	seen := map[string]bool{}
	localDirs(t, "cmd/linkchain", seen)
	for dir := range seen {
		top, _, _ := strings.Cut(dir, "/")
		if !strings.Contains(d, "COPY "+top+"/ "+top+"/\n") {
			t.Errorf("the build stage does not copy %s/ (for the package %s)", top, dir)
		}
		if !strings.Contains(ignore, "\n!"+top+"/\n") {
			t.Errorf(".dockerignore does not let %s/ in (for the package %s)", top, dir)
		}
	}
	if !seen["internal/store"] || !seen["api"] {
		t.Fatalf("the imports of cmd/linkchain = %v, want internal/store and api among them", seen)
	}
}
