package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// copyDir copies the regular files of src to a new temporary directory.
func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatalf("no files in %s", src)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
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

// The csilgen output of the identity contract of Magi gives the same
// dispatch file that Magi has for it (testdata/identity.dispatch.golden).
func TestIdentityMatchesMagi(t *testing.T) {
	dir := copyDir(t, filepath.Join("testdata", "identity"))
	if err := run([]string{dir}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, outName))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "identity.dispatch.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("dispatch.gen.go differs from the golden file:\n%s", got)
	}
}

// A second run reads the directory that has the first dispatch file and
// gives the same file.
func TestSecondRunIsTheSame(t *testing.T) {
	dir := copyDir(t, filepath.Join("testdata", "identity"))
	if err := run([]string{dir}); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(filepath.Join(dir, outName))
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{dir}); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(filepath.Join(dir, outName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("the second run changed dispatch.gen.go")
	}
}

func TestUsage(t *testing.T) {
	err := run(nil)
	if err == nil || err.Error() != "usage: dispatchgen DIR" {
		t.Fatalf("err = %v, want the usage", err)
	}
}

// A directory with the client but no service interface has nothing to
// dispatch.
func TestNoServiceInterface(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "client.gen.go"), fixtureClient)
	err := run([]string{dir})
	if err == nil || !strings.Contains(err.Error(), "no service interface in") {
		t.Fatalf("err = %v, want no service interface", err)
	}
	if _, err := os.Stat(filepath.Join(dir, outName)); !os.IsNotExist(err) {
		t.Fatalf("dispatch.gen.go was written: %v", err)
	}
}

// Without the client, the operation names are not known.
func TestNoClientCall(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "services.gen.go"), fixtureServices)
	err := run([]string{dir})
	if err == nil || !strings.Contains(err.Error(), "no client call for EchoService.Say") {
		t.Fatalf("err = %v, want no client call for EchoService.Say", err)
	}
}

const fixtureServices = `package fixtureapi

import "context"

type EchoService interface {
	Say(ctx context.Context, req SayRequest) (SayResponse, error)
	Fail(ctx context.Context, req SayRequest) (Empty, error)
}

type ClockService interface {
	Now(ctx context.Context, req Empty) (SayResponse, error)
}
`

const fixtureClient = `package fixtureapi

import "context"

type Transport interface {
	Call(ctx context.Context, service string, op string, req []byte) ([]byte, error)
}

type EchoClient struct{ transport Transport }

func (c *EchoClient) Say(ctx context.Context, req SayRequest) (SayResponse, error) {
	b, err := EncodeSayRequest(req)
	if err != nil {
		return SayResponse{}, err
	}
	out, err := c.transport.Call(ctx, "EchoService", "say-it", b)
	if err != nil {
		return SayResponse{}, err
	}
	return DecodeSayResponse(out)
}

func (c *EchoClient) Fail(ctx context.Context, req SayRequest) (Empty, error) {
	b, err := EncodeSayRequest(req)
	if err != nil {
		return Empty{}, err
	}
	out, err := c.transport.Call(ctx, "EchoService", "fail", b)
	if err != nil {
		return Empty{}, err
	}
	return DecodeEmpty(out)
}

type ClockClient struct{ transport Transport }

func (c *ClockClient) Now(ctx context.Context, req Empty) (SayResponse, error) {
	b, err := EncodeEmpty(req)
	if err != nil {
		return SayResponse{}, err
	}
	out, err := c.transport.Call(ctx, "ClockService", "now", b)
	if err != nil {
		return SayResponse{}, err
	}
	return DecodeSayResponse(out)
}
`

const fixtureCodec = `package fixtureapi

import "encoding/json"

type SayRequest struct{ Text string }
type SayResponse struct{ Text string }
type Empty struct{}

func EncodeSayRequest(v SayRequest) ([]byte, error) { return json.Marshal(v) }
func DecodeSayRequest(b []byte) (SayRequest, error) {
	var v SayRequest
	err := json.Unmarshal(b, &v)
	return v, err
}
func EncodeSayResponse(v SayResponse) ([]byte, error) { return json.Marshal(v) }
func DecodeSayResponse(b []byte) (SayResponse, error) {
	var v SayResponse
	err := json.Unmarshal(b, &v)
	return v, err
}
func EncodeEmpty(v Empty) ([]byte, error) { return json.Marshal(v) }
func DecodeEmpty(b []byte) (Empty, error) {
	var v Empty
	err := json.Unmarshal(b, &v)
	return v, err
}
`

// The test of the fixture module calls the generated tables: a success,
// an error of the implementation, and a request that does not decode.
const fixtureTest = `package fixtureapi

import (
	"context"
	"errors"
	"testing"
)

type echo struct{}

var errFail = errors.New("fail on purpose")

func (echo) Say(ctx context.Context, req SayRequest) (SayResponse, error) {
	return SayResponse{Text: "echo " + req.Text}, nil
}

func (echo) Fail(ctx context.Context, req SayRequest) (Empty, error) {
	return Empty{}, errFail
}

type clock struct{}

func (clock) Now(ctx context.Context, req Empty) (SayResponse, error) {
	return SayResponse{Text: "noon"}, nil
}

func TestTables(t *testing.T) {
	ctx := context.Background()
	ops := EchoServiceOps(echo{})
	if len(ops) != 2 {
		t.Fatalf("EchoServiceOps has %d ops, want 2", len(ops))
	}
	out, err := ops["say-it"](ctx, []byte(` + "`" + `{"Text":"hi"}` + "`" + `))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != ` + "`" + `{"Text":"echo hi"}` + "`" + ` {
		t.Fatalf("say-it = %s", out)
	}
	if _, err := ops["fail"](ctx, []byte("{}")); !errors.Is(err, errFail) {
		t.Fatalf("fail err = %v, want errFail", err)
	}
	_, err = ops["say-it"](ctx, []byte("not json"))
	var de *DecodeError
	if !errors.As(err, &de) || de.StatusCode() != 400 {
		t.Fatalf("bad request err = %v, want a DecodeError with status 400", err)
	}
	if got := de.Error(); len(got) < 17 || got[:17] != "invalid request: " {
		t.Fatalf("DecodeError text = %q", got)
	}
	out, err = ClockServiceOps(clock{})["now"](ctx, []byte("{}"))
	if err != nil || string(out) != ` + "`" + `{"Text":"noon"}` + "`" + ` {
		t.Fatalf("now = %s, %v", out, err)
	}
}
`

// The generated file compiles with the csilgen output beside it, and its
// tables call the implementation.
func TestGeneratedTablesWork(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatal("the go command is needed for this test")
	}
	mod := t.TempDir()
	writeFile(t, filepath.Join(mod, "go.mod"), "module example.local/fixture\n\ngo 1.27.0\n")
	api := filepath.Join(mod, "fixtureapi")
	writeFile(t, filepath.Join(api, "services.gen.go"), fixtureServices)
	writeFile(t, filepath.Join(api, "client.gen.go"), fixtureClient)
	writeFile(t, filepath.Join(api, "codec.gen.go"), fixtureCodec)
	if err := run([]string{api}); err != nil {
		t.Fatal(err)
	}
	// A test file is not read as input.
	writeFile(t, filepath.Join(api, "tables_test.go"), fixtureTest)

	got, err := os.ReadFile(filepath.Join(api, outName))
	if err != nil {
		t.Fatal(err)
	}
	src := string(got)
	clock, echo := strings.Index(src, "func ClockServiceOps("), strings.Index(src, "func EchoServiceOps(")
	if clock < 0 || echo < 0 || clock > echo {
		t.Fatalf("want ClockServiceOps then EchoServiceOps:\n%s", src)
	}
	if n := strings.Count(src, "type DecodeError struct"); n != 1 {
		t.Fatalf("DecodeError is declared %d times, want 1", n)
	}

	cmd := exec.Command("go", "test", "-count=1", "./...")
	cmd.Dir = mod
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go test of the fixture: %v\n%s", err, out)
	}
}
