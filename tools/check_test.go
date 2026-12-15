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
