package tools

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The tests run the real tools/check.sh with /bin/sh, the interpreter of its
// first line, in a small repository with a root module, one tools/ module,
// and a stub tools/gen-check.sh.

const (
	goodMain = "package main\n\nfunc main() {}\n"
	goodTest = "package main\n\nimport \"testing\"\n\nfunc TestOK(t *testing.T) {}\n"
	failTest = "package main\n\nimport \"testing\"\n\nfunc TestFail(t *testing.T) { t.Fatal(\"broken on purpose\") }\n"
	// go vet reports the wrong number of arguments for the format.
	vetBad = "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Printf(\"%d %d\\n\", 1) }\n"
	// gofmt changes the spacing.
	unformatted = "package main\n\nfunc   main( ) {}\n"
	// Stubs of tools/gen-check.sh.
	genCheckOK   = "#!/bin/sh\necho GEN-CHECK RAN\n"
	genCheckFail = "#!/bin/sh\necho generated code differs from the contract: api/types.gen.go\nexit 1\n"
	// A stub of tools/test-db.sh: it runs the command after -- with a
	// database URL, as the real script does after it starts PostgreSQL.
	testDBStub = "#!/bin/sh\n[ \"$1\" = -- ] || exit 2\nshift\necho TEST-DB RAN >&2\nexport LINKCHAIN_TEST_DATABASE_URL=postgres://stub\nexec \"$@\"\n"
	// A stub of tools/test-db.sh whose PostgreSQL does not start.
	testDBFail = "#!/bin/sh\necho tools/test-db.sh found no free port from 55500 up >&2\nexit 1\n"
)

// dbTest is a root test that passes only when LINKCHAIN_TEST_DATABASE_URL
// has the value want.
func dbTest(want string) string {
	return "package main\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\n" +
		"func TestDB(t *testing.T) {\n\tif got := os.Getenv(\"LINKCHAIN_TEST_DATABASE_URL\"); got != " +
		strconv.Quote(want) + " {\n\t\tt.Fatalf(\"LINKCHAIN_TEST_DATABASE_URL = %q\", got)\n\t}\n}\n"
}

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
	writeFile(t, filepath.Join(dir, "tools", "gen-check.sh"), genCheckOK)
	writeFile(t, filepath.Join(dir, "tools", "test-db.sh"), testDBStub)
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.local/root\n\ngo 1.27.0\n")
	writeFile(t, filepath.Join(dir, "main.go"), goodMain)
	writeFile(t, filepath.Join(dir, "main_test.go"), goodTest)
	writeFile(t, filepath.Join(dir, "tools", "sub", "go.mod"), "module example.local/sub\n\ngo 1.27.0\n")
	writeFile(t, filepath.Join(dir, "tools", "sub", "main.go"), goodMain)
	writeFile(t, filepath.Join(dir, "tools", "sub", "main_test.go"), goodTest)
	return dir
}

// runCmd runs cmd and gives its exit status and its combined output.
func runCmd(t *testing.T, cmd *exec.Cmd) (int, string) {
	t.Helper()
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), string(out)
	} else if err != nil {
		t.Fatalf("run %v: %v", cmd.Args, err)
	}
	return 0, string(out)
}

// checkEnv is the environment of this test without the settings that
// choose the database of check.sh: no LINKCHAIN_TEST_DATABASE_URL, no
// TEST_DB, and no directory with initdb or pg_ctl on PATH. extraPath goes
// first on PATH, and env is added.
func checkEnv(extraPath string, env ...string) []string {
	var out []string
	for _, kv := range os.Environ() {
		key, value, _ := strings.Cut(kv, "=")
		switch key {
		case "LINKCHAIN_TEST_DATABASE_URL", "TEST_DB":
			continue
		case "PATH":
			var dirs []string
			if extraPath != "" {
				dirs = append(dirs, extraPath)
			}
			for _, d := range filepath.SplitList(value) {
				if !isFile(filepath.Join(d, "initdb")) && !isFile(filepath.Join(d, "pg_ctl")) {
					dirs = append(dirs, d)
				}
			}
			kv = "PATH=" + strings.Join(dirs, string(filepath.ListSeparator))
		}
		out = append(out, kv)
	}
	return append(append(out, "GOWORK=off"), env...)
}

func isFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func checkWith(t *testing.T, dir string, env []string) (int, string) {
	t.Helper()
	cmd := exec.Command("/bin/sh", filepath.Join(dir, "tools", "check.sh"))
	cmd.Env = env
	return runCmd(t, cmd)
}

// check runs check.sh with no database settings.
func check(t *testing.T, dir string) (int, string) {
	t.Helper()
	return checkWith(t, dir, checkEnv(""))
}

// fakePostgresBin makes a directory with stub initdb and pg_ctl.
func fakePostgresBin(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	for _, name := range []string{"initdb", "pg_ctl"} {
		writeFile(t, filepath.Join(bin, name), "#!/bin/sh\nexit 0\n")
		if err := os.Chmod(filepath.Join(bin, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

// check.sh chooses the database of the tests: the given URL, a throwaway
// PostgreSQL of tools/test-db.sh (with TEST_DB=1, or with initdb and pg_ctl
// on PATH), or none.
func TestCheckDatabase(t *testing.T) {
	cases := []struct {
		name     string
		testDB   string // the tools/test-db.sh of the repository
		env      func(t *testing.T) []string
		wantURL  string // LINKCHAIN_TEST_DATABASE_URL of the go tests
		wantCode int
		want     []string // in the output
	}{
		{"url set", testDBStub, func(t *testing.T) []string {
			return checkEnv("", "LINKCHAIN_TEST_DATABASE_URL=postgres://given")
		}, "postgres://given", 0, []string{"database tests: run (LINKCHAIN_TEST_DATABASE_URL is set)\n"}},
		{"TEST_DB=1", testDBStub, func(t *testing.T) []string {
			return checkEnv("", "TEST_DB=1")
		}, "postgres://stub", 0, []string{"database tests: run (TEST_DB=1, throwaway PostgreSQL)\n", "TEST-DB RAN"}},
		{"TEST_DB=1, no database", testDBFail, func(t *testing.T) []string {
			return checkEnv("", "TEST_DB=1")
		}, "", 1, []string{"found no free port"}},
		{"postgres on PATH", testDBStub, func(t *testing.T) []string {
			return checkEnv(fakePostgresBin(t))
		}, "postgres://stub", 0, []string{"database tests: run (throwaway PostgreSQL)\n", "TEST-DB RAN"}},
		{"postgres on PATH does not start", testDBFail, func(t *testing.T) []string {
			return checkEnv(fakePostgresBin(t))
		}, "", 0, []string{"database tests: skipped (PostgreSQL did not start: tools/test-db.sh found no free port from 55500 up)\n"}},
		{"no postgres", testDBStub, func(t *testing.T) []string {
			return checkEnv("")
		}, "", 0, []string{"database tests: skipped (no PostgreSQL"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := repo(t)
			writeFile(t, filepath.Join(dir, "tools", "test-db.sh"), tc.testDB)
			writeFile(t, filepath.Join(dir, "db_test.go"), dbTest(tc.wantURL))
			code, out := checkWith(t, dir, tc.env(t))
			if (code == 0) != (tc.wantCode == 0) {
				t.Fatalf("exit %d, want %d:\n%s", code, tc.wantCode, out)
			}
			passed := strings.Contains(out, "ALL CHECKS PASSED")
			if passed != (tc.wantCode == 0) {
				t.Fatalf("ALL CHECKS PASSED in the output: %v, want %v:\n%s", passed, tc.wantCode == 0, out)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Fatalf("output has no %q:\n%s", want, out)
				}
			}
		})
	}
}

// The real tools/test-db.sh starts a PostgreSQL that answers at
// LINKCHAIN_TEST_DATABASE_URL while the command runs, and exits with the
// status of the command.
func TestTestDBScript(t *testing.T) {
	code, out := runCmd(t, exec.Command("bash", "test-db.sh"))
	if code != 2 || !strings.Contains(out, "tools/test-db.sh -- COMMAND...") {
		t.Fatalf("without --: exit %d, want 2 and the usage:\n%s", code, out)
	}
	initdb, err := exec.LookPath("initdb")
	if err != nil {
		t.Skip("no initdb on PATH")
	}
	isReady := filepath.Join(filepath.Dir(initdb), "pg_isready")
	code, out = runCmd(t, exec.Command("bash", "test-db.sh", "--", "sh", "-c",
		`"$0" -q -d "$LINKCHAIN_TEST_DATABASE_URL" && printf 'URL=%s\n' "$LINKCHAIN_TEST_DATABASE_URL"`, isReady))
	if code != 0 || !strings.Contains(out, "URL=postgres://linkchain@127.0.0.1:") {
		t.Fatalf("exit %d, want 0 and a URL of a server that answers:\n%s", code, out)
	}
	code, out = runCmd(t, exec.Command("bash", "test-db.sh", "--", "sh", "-c", "exit 7"))
	if code != 7 {
		t.Fatalf("exit %d, want the status 7 of the command:\n%s", code, out)
	}
}

func TestCheckPasses(t *testing.T) {
	code, out := check(t, repo(t))
	if code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
	for _, want := range []string{
		"== generated code\nGEN-CHECK RAN\n== gofmt\n",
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
		{"generated code", "tools/gen-check.sh", genCheckFail, "generated code differs from the contract: api/types.gen.go"},
		{"placeholder requirement of the root module", "tools/sub/go.mod",
			"module example.local/sub\n\ngo 1.27.0\n\nrequire (\n\texample.local/root " + placeholderVersion + "\n)\n\nreplace example.local/root => ../..\n",
			"FAIL: a go.mod requires a module of this repository at the placeholder version:\ntools/sub/go.mod: requires example.local/root " + placeholderVersion + "\n"},
		{"placeholder requirement of a sub-module", "go.mod",
			"module example.local/root\n\ngo 1.27.0\n\nrequire example.local/root/verify " + placeholderVersion + " // indirect\n",
			"\ngo.mod: requires example.local/root/verify " + placeholderVersion + "\n"},
		{"placeholder requirement message", "tools/sub/go.mod",
			"module example.local/sub\n\ngo 1.27.0\n\nrequire example.local/root " + placeholderVersion + "\n\nreplace example.local/root => ../..\n",
			"Require a published pseudo-version"},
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

// The placeholder version that Go writes for a module with no version. A
// module outside the repository cannot get it.
const placeholderVersion = "v0.0.0-00010101000000-000000000000"

// check.sh passes a go.mod that requires a module of the repository at a
// published pseudo-version, and does not take a comment, a module of
// another path that starts with the root path, or a replace line for a
// requirement at the placeholder version.
func TestCheckModuleRequirements(t *testing.T) {
	dir := repo(t)
	writeFile(t, filepath.Join(dir, "other", "rootx", "go.mod"), "module example.local/rootx\n\ngo 1.27.0\n")
	writeFile(t, filepath.Join(dir, "tools", "sub", "go.mod"), "module example.local/sub\n\ngo 1.27.0\n\n"+
		"// example.local/root "+placeholderVersion+" in a comment\n"+
		"require (\n\texample.local/root v0.0.0-20261215225709-0e428d1df678\n\texample.local/rootx "+placeholderVersion+"\n)\n\n"+
		"replace (\n\texample.local/root => ../..\n\texample.local/rootx "+placeholderVersion+" => ../../other/rootx\n)\n")
	code, out := check(t, dir)
	if code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
	for _, want := range []string{"== gofmt\n== module requirements\n== go vet + go test: .\n", "ALL CHECKS PASSED"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output has no %q:\n%s", want, out)
		}
	}
}

// check.sh vets and tests the client modules verify/ and tokensource/,
// after the root module and before the tools/ modules.
func TestCheckClientModules(t *testing.T) {
	dir := repo(t)
	for _, m := range []string{"verify", "tokensource"} {
		writeFile(t, filepath.Join(dir, m, "go.mod"), "module example.local/"+m+"\n\ngo 1.27.0\n")
		writeFile(t, filepath.Join(dir, m, "main.go"), goodMain)
		writeFile(t, filepath.Join(dir, m, "main_test.go"), goodTest)
	}
	code, out := check(t, dir)
	if code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
	last := -1
	for _, m := range []string{".", "verify", "tokensource", "tools/sub"} {
		i := strings.Index(out, "== go vet + go test: "+m+"\n")
		if i <= last {
			t.Fatalf("output has no %q after the module before it:\n%s", m, out)
		}
		last = i
	}
	for _, tc := range []struct{ file, body, want string }{
		{"verify/main_test.go", failTest, "broken on purpose"},
		{"tokensource/main_test.go", failTest, "broken on purpose"},
		{"verify/main.go", vetBad, "fmt.Printf format %d reads arg #2, but call has 1 arg"},
		{"tokensource/main.go", vetBad, "fmt.Printf format %d reads arg #2, but call has 1 arg"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			bad := repo(t)
			for _, m := range []string{"verify", "tokensource"} {
				writeFile(t, filepath.Join(bad, m, "go.mod"), "module example.local/"+m+"\n\ngo 1.27.0\n")
				writeFile(t, filepath.Join(bad, m, "main.go"), goodMain)
				writeFile(t, filepath.Join(bad, m, "main_test.go"), goodTest)
			}
			writeFile(t, filepath.Join(bad, tc.file), tc.body)
			code, out := check(t, bad)
			if code == 0 || !strings.Contains(out, tc.want) || strings.Contains(out, "ALL CHECKS PASSED") {
				t.Fatalf("exit %d, want a failure with %q:\n%s", code, tc.want, out)
			}
		})
	}
}

// The repository has the client modules verify/ and tokensource/ (section
// 7.4) with their module paths. verify has no requirement, so a consumer
// does not pull the server; tokensource takes the root module (package api)
// from its local path.
func TestClientModules(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", path))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	v := read("verify/go.mod")
	if !strings.HasPrefix(v, "module github.com/catalystcommunity/linkchain/verify\n") || !strings.Contains(v, "\ngo 1.27.0\n") ||
		strings.Contains(v, "require") {
		t.Fatalf("verify/go.mod:\n%s", v)
	}
	ts := read("tokensource/go.mod")
	if !strings.HasPrefix(ts, "module github.com/catalystcommunity/linkchain/tokensource\n") || !strings.Contains(ts, "\ngo 1.27.0\n") ||
		!strings.Contains(ts, "github.com/catalystcommunity/linkchain => ../\n") {
		t.Fatalf("tokensource/go.mod:\n%s", ts)
	}
	if strings.Contains(read("verify/verify.go")+read("verify/token.go")+read("verify/jwks.go"), "linkchain/internal") {
		t.Fatal("the verify module imports a package of the server")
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
		return runCmd(t, cmd)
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

// genCheckTree copies the parts of this repository that tools/gen-check.sh
// reads into a new directory: the contract, the generator scripts,
// dispatchgen, and the generated files of api/.
func genCheckTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"contracts", "tools/dispatchgen"} {
		if err := os.CopyFS(filepath.Join(dir, d), os.DirFS(filepath.Join("..", d))); err != nil {
			t.Fatal(err)
		}
	}
	gen, err := filepath.Glob(filepath.Join("..", "api", "*.gen.go"))
	if err != nil {
		t.Fatal(err)
	}
	if len(gen) == 0 {
		t.Fatal("no generated files in api/")
	}
	files := map[string]string{ // source -> path in dir
		"gen.sh":       filepath.Join("tools", "gen.sh"),
		"gen-check.sh": filepath.Join("tools", "gen-check.sh"),
	}
	for _, f := range gen {
		files[f] = filepath.Join("api", filepath.Base(f))
	}
	for src, dst := range files {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, dst), string(b))
	}
	return dir
}

func genCheck(t *testing.T, dir string) (int, string) {
	t.Helper()
	return runCmd(t, exec.Command("/bin/sh", filepath.Join(dir, "tools", "gen-check.sh")))
}

// The real tools/gen-check.sh passes on the generated files of the
// repository, and fails when a generated file differs from the contract.
func TestGenCheck(t *testing.T) {
	code, out := genCheck(t, genCheckTree(t))
	if strings.Contains(out, "not checked") {
		t.Skipf("gen-check.sh needs csilgen: %s", out)
	}
	if code != 0 || !strings.Contains(out, "generated code agrees with the contract") {
		t.Fatalf("exit %d, want 0 and agreement:\n%s", code, out)
	}

	cases := []struct {
		name   string
		change func(t *testing.T, dir string)
		want   []string // in the output
	}{
		{"generated file changed by hand", func(t *testing.T, dir string) {
			f := filepath.Join(dir, "api", "types.gen.go")
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, f, string(b)+"\n// changed by hand\n")
		}, []string{"generated code differs from the contract: api/types.gen.go\n"}},
		{"generated file removed", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "api", "client.gen.go")); err != nil {
				t.Fatal(err)
			}
		}, []string{"generated code differs from the contract: api/client.gen.go\n"}},
		{"generated file with no contract", func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, "api", "extra.gen.go"), "package linkchainapi\n")
		}, []string{"generated file with no contract: api/extra.gen.go\n"}},
		{"contract changed without gen.sh", func(t *testing.T, dir string) {
			f := filepath.Join(dir, "contracts", "linkchain.csil")
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			old := "  ? missing_scopes: [* text],\n"
			if !strings.Contains(string(b), old) {
				t.Fatalf("the contract has no %q", old)
			}
			writeFile(t, f, strings.Replace(string(b), old, old+"  ? detail: text,\n", 1))
		}, []string{
			"generated code differs from the contract: api/codec.gen.go\n",
			"generated code differs from the contract: api/types.gen.go\n",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := genCheckTree(t)
			tc.change(t, dir)
			code, out := genCheck(t, dir)
			if code == 0 {
				t.Fatalf("exit 0, want a failure:\n%s", out)
			}
			for _, want := range append(tc.want, "Do not edit generated files.") {
				if !strings.Contains(out, want) {
					t.Fatalf("output has no %q:\n%s", want, out)
				}
			}
		})
	}
}
