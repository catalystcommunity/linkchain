package tools

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The tests run the real tools/check.sh with /bin/sh, the interpreter of its
// first line, in a small repository with a root module and one tools/
// module.

const (
	goodMain = "package main\n\nfunc main() {}\n"
	goodTest = "package main\n\nimport \"testing\"\n\nfunc TestOK(t *testing.T) {}\n"
	failTest = "package main\n\nimport \"testing\"\n\nfunc TestFail(t *testing.T) { t.Fatal(\"broken on purpose\") }\n"
	// go vet reports the wrong number of arguments for the format.
	vetBad = "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Printf(\"%d %d\\n\", 1) }\n"
	// gofmt changes the spacing.
	unformatted = "package main\n\nfunc   main( ) {}\n"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// repo makes a repository that passes all checks. Its files can be changed
// before the check runs.
func repo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	script, err := os.ReadFile("check.sh")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "tools", "check.sh"), string(script))
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.local/root\n\ngo 1.27.0\n")
	writeFile(t, filepath.Join(dir, "main.go"), goodMain)
	writeFile(t, filepath.Join(dir, "main_test.go"), goodTest)
	writeFile(t, filepath.Join(dir, "tools", "sub", "go.mod"), "module example.local/sub\n\ngo 1.27.0\n")
	writeFile(t, filepath.Join(dir, "tools", "sub", "main.go"), goodMain)
	writeFile(t, filepath.Join(dir, "tools", "sub", "main_test.go"), goodTest)
	return dir
}

func check(t *testing.T, dir string) (int, string) {
	t.Helper()
	cmd := exec.Command("/bin/sh", filepath.Join(dir, "tools", "check.sh"))
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(out)
		}
		t.Fatalf("run check.sh: %v", err)
	}
	return 0, string(out)
}

func TestCheckPasses(t *testing.T) {
	code, out := check(t, repo(t))
	if code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
	for _, want := range []string{
		"== go vet + go test: .\n",
		"== go vet + go test: tools/sub\n",
		"ALL CHECKS PASSED",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output has no %q:\n%s", want, out)
		}
	}
}

func TestCheckFails(t *testing.T) {
	cases := []struct {
		name string
		file string // relative to the repository
		body string
		want string // in the output
	}{
		{"gofmt root", "main.go", unformatted, "gofmt would change these files:\nmain.go"},
		{"gofmt tools module", "tools/sub/main.go", unformatted, "gofmt would change these files:\ntools/sub/main.go"},
		{"vet root", "main.go", vetBad, "fmt.Printf format %d reads arg #2, but call has 1 arg"},
		{"vet tools module", "tools/sub/main.go", vetBad, "fmt.Printf format %d reads arg #2, but call has 1 arg"},
		{"test root", "main_test.go", failTest, "broken on purpose"},
		{"test tools module", "tools/sub/main_test.go", failTest, "broken on purpose"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := repo(t)
			writeFile(t, filepath.Join(dir, tc.file), tc.body)
			code, out := check(t, dir)
			if code == 0 {
				t.Fatalf("exit 0, want a failure:\n%s", out)
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("output has no %q:\n%s", tc.want, out)
			}
			if strings.Contains(out, "ALL CHECKS PASSED") {
				t.Fatalf("output says the checks passed:\n%s", out)
			}
		})
	}
}

// The repository has the dispatchgen module in tools/, so check.sh vets
// and tests it.
func TestDispatchgenIsAToolsModule(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("dispatchgen", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "module github.com/catalystcommunity/linkchain/tools/dispatchgen\n") {
		t.Fatalf("tools/dispatchgen/go.mod:\n%s", b)
	}
	if !strings.Contains(string(b), "\ngo 1.27.0\n") {
		t.Fatalf("tools/dispatchgen/go.mod has no go 1.27.0:\n%s", b)
	}
}

// ciJob reads the fields of the one Reactorcide job of the repository.
func ciJob(t *testing.T) map[string]string {
	t.Helper()
	jobs, err := filepath.Glob(filepath.Join("..", ".reactorcide", "jobs", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("Reactorcide jobs = %v, want one", jobs)
	}
	b, err := os.ReadFile(jobs[0])
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok || strings.HasPrefix(key, "#") {
			continue
		}
		switch {
		case len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"':
			value = value[1 : len(value)-1]
		case len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'':
			value = strings.ReplaceAll(value[1:len(value)-1], "''", "'")
		}
		fields[key] = value
	}
	return fields
}

func TestCIJob(t *testing.T) {
	job := ciJob(t)
	if job["name"] != "linkchain-checks" {
		t.Fatalf("name = %q, want %q", job["name"], "linkchain-checks")
	}
	if job["image"] != "golang:1.27-bookworm" {
		t.Fatalf("image = %q, want golang:1.27-bookworm", job["image"])
	}
	if job["branches"] != "[main]" {
		t.Fatalf("branches = %q, want [main]", job["branches"])
	}
	if job["priority"] != "10" {
		t.Fatalf("priority = %q, want 10", job["priority"])
	}
	if job["user"] != "host" {
		t.Fatalf("run_local user = %q, want host", job["user"])
	}
}

// The command of the CI job runs check.sh of the source checkout, not a
// check.sh in the directory where the job starts, and gives its exit status.
func TestCIJobRunsCheckOfSourceCheckout(t *testing.T) {
	command := ciJob(t)["command"]
	if command == "" {
		t.Fatal("the job has no command")
	}
	run := func(src string) (int, string) {
		jobDir := t.TempDir()
		writeFile(t, filepath.Join(jobDir, "tools", "check.sh"), "#!/bin/sh\necho WRONG CHECKOUT\nexit 3\n")
		cmd := exec.Command("/bin/sh", "-c", command)
		cmd.Dir = jobDir
		cmd.Env = append(os.Environ(), "GOWORK=off", "REACTORCIDE_CODE_DIR="+src)
		out, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(out)
		} else if err != nil {
			t.Fatal(err)
		}
		return 0, string(out)
	}

	code, out := run(repo(t))
	if code != 0 || !strings.Contains(out, "ALL CHECKS PASSED") || strings.Contains(out, "WRONG CHECKOUT") {
		t.Fatalf("good checkout: exit %d:\n%s", code, out)
	}

	bad := repo(t)
	writeFile(t, filepath.Join(bad, "main_test.go"), failTest)
	code, out = run(bad)
	if code == 0 || !strings.Contains(out, "broken on purpose") || strings.Contains(out, "WRONG CHECKOUT") {
		t.Fatalf("bad checkout: exit %d, want a failure of its test:\n%s", code, out)
	}
}
