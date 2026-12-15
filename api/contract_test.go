package linkchainapi_test

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/rpc"
)

// The tests build a server from the generated dispatch tables with stub
// implementations, and call it through the real HTTP transport (rpc.Server
// and rpc.Client) with the generated clients.

// tokenStub implements each TokenService operation. begin-login records its
// request.
type tokenStub struct {
	beginLogin []api.BeginLoginRequest
}

func (s *tokenStub) BeginLogin(_ context.Context, req api.BeginLoginRequest) (api.BeginLoginResponse, error) {
	s.beginLogin = append(s.beginLogin, req)
	return api.BeginLoginResponse{LoginId: "login-1", Url: "https://linkchain.example.local/login/start?t=abc", ExpiresMs: 1765000000000}, nil
}
func (s *tokenStub) PollLogin(context.Context, api.PollLoginRequest) (api.PollLoginResponse, error) {
	return api.PollLoginResponse{}, nil
}
func (s *tokenStub) Exchange(context.Context, api.ExchangeRequest) (api.ExchangeResponse, error) {
	return api.ExchangeResponse{}, nil
}
func (s *tokenStub) WhoAmI(context.Context, api.WhoAmIRequest) (api.WhoAmIResponse, error) {
	return api.WhoAmIResponse{}, nil
}
func (s *tokenStub) EndSession(context.Context, api.EndSessionRequest) (api.EndSessionResponse, error) {
	return api.EndSessionResponse{}, nil
}

// adminStub implements each AdminService operation. It records the
// operations that ran, the put-audience requests, and their callers.
type adminStub struct {
	calls       []string
	putAudience []api.PutAudienceRequest
	putCallers  []string
}

func (s *adminStub) Mint(context.Context, api.MintRequest) (api.MintResponse, error) {
	s.calls = append(s.calls, "mint")
	return api.MintResponse{}, nil
}
func (s *adminStub) StopSubject(context.Context, api.StopSubjectRequest) (api.SubjectState, error) {
	return api.SubjectState{}, nil
}
func (s *adminStub) StartSubject(context.Context, api.StartSubjectRequest) (api.SubjectState, error) {
	return api.SubjectState{}, nil
}
func (s *adminStub) ListRoles(context.Context, api.ListRolesRequest) (api.ListRolesResponse, error) {
	return api.ListRolesResponse{}, nil
}
func (s *adminStub) SetSubjectRoles(context.Context, api.SetSubjectRolesRequest) (api.ListRolesResponse, error) {
	return api.ListRolesResponse{}, nil
}
func (s *adminStub) SetRoleSubjects(context.Context, api.SetRoleSubjectsRequest) (api.ListRolesResponse, error) {
	return api.ListRolesResponse{}, nil
}
func (s *adminStub) ListUsers(context.Context, api.ListUsersRequest) (api.ListUsersResponse, error) {
	return api.ListUsersResponse{}, nil
}
func (s *adminStub) ListAudiences(context.Context, api.ListAudiencesRequest) (api.ListAudiencesResponse, error) {
	return api.ListAudiencesResponse{}, nil
}
func (s *adminStub) GetAudience(context.Context, api.GetAudienceRequest) (api.Audience, error) {
	return api.Audience{}, nil
}

// PutAudience gives the defaults and the server-assigned fields, as the
// contract specifies.
func (s *adminStub) PutAudience(ctx context.Context, req api.PutAudienceRequest) (api.Audience, error) {
	s.calls = append(s.calls, "put-audience")
	p, err := rpc.Caller(ctx)
	if err != nil {
		return api.Audience{}, err
	}
	s.putAudience = append(s.putAudience, req)
	s.putCallers = append(s.putCallers, p.Subject())
	return api.Audience{
		Name:           req.Name,
		Alg:            "ML-DSA-44",
		MaxTtlMs:       3600000,
		AllowedDomains: []string{},
		StrongScopes:   []string{},
		Owners:         []string{},
		RedirectUris:   []string{},
		CreatedMs:      1765000000000,
		CreatedBy:      p.Subject(),
	}, nil
}
func (s *adminStub) ListRoleScopes(context.Context, api.ListRoleScopesRequest) (api.ListRoleScopesResponse, error) {
	return api.ListRoleScopesResponse{}, nil
}
func (s *adminStub) SetRoleScopes(context.Context, api.SetRoleScopesRequest) (api.ListRoleScopesResponse, error) {
	return api.ListRoleScopesResponse{}, nil
}
func (s *adminStub) SetOwnerSlug(context.Context, api.SetOwnerSlugRequest) (api.OwnerSlug, error) {
	return api.OwnerSlug{}, nil
}

type principal struct{ subject, token string }

func (p principal) Subject() string { return p.subject }
func (p principal) Token() string   { return p.token }

const adminToken = "admin-token"

// verifier accepts only adminToken, as the token of service:admin.
type verifier struct{}

func (verifier) Verify(token string) (rpc.Principal, error) {
	if token != adminToken {
		return nil, errors.New("unknown token")
	}
	return principal{subject: "service:admin", token: token}, nil
}

// newServer serves both services of the contract. begin-login is the one
// anonymous operation of the test.
func newServer(t *testing.T) (*tokenStub, *adminStub, string) {
	t.Helper()
	tok, adm := &tokenStub{}, &adminStub{}
	srv := &rpc.Server{
		Verifier:  verifier{},
		Anonymous: map[string]bool{"TokenService/begin-login": true},
	}
	srv.Register("TokenService", api.TokenServiceOps(tok))
	srv.Register("AdminService", api.AdminServiceOps(adm))
	ts := httptest.NewServer(rpc.Mux(srv, nil))
	t.Cleanup(ts.Close)
	return tok, adm, ts.URL
}

func TestTokenServiceOverHTTP(t *testing.T) {
	tok, _, url := newServer(t)
	client := api.NewTokenClient(rpc.NewClient(url, nil))
	hint := "alex@example.local"
	req := api.BeginLoginRequest{Client: "magi", IdentityHint: &hint}
	resp, err := client.BeginLogin(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	want := api.BeginLoginResponse{LoginId: "login-1", Url: "https://linkchain.example.local/login/start?t=abc", ExpiresMs: 1765000000000}
	if resp != want {
		t.Fatalf("response = %+v, want %+v", resp, want)
	}
	if len(tok.beginLogin) != 1 || !reflect.DeepEqual(tok.beginLogin[0], req) {
		t.Fatalf("the server got %+v, want one %+v", tok.beginLogin, req)
	}
}

// A minimal put-audience has only the name. The defaults and the
// server-assigned fields (created_ms, created_by) come from the server.
func TestAdminServiceOverHTTP(t *testing.T) {
	_, adm, url := newServer(t)
	client := api.NewAdminClient(rpc.NewClient(url, rpc.StaticToken(adminToken)))
	req := api.PutAudienceRequest{Name: "notes"}
	got, err := client.PutAudience(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(adm.putAudience) != 1 || !reflect.DeepEqual(adm.putAudience[0], req) {
		t.Fatalf("the server got %+v, want one %+v (no defaults, no server fields)", adm.putAudience, req)
	}
	if !slices.Equal(adm.putCallers, []string{"service:admin"}) {
		t.Fatalf("callers = %v, want [service:admin]", adm.putCallers)
	}
	want := api.Audience{
		Name:           "notes",
		Alg:            "ML-DSA-44",
		MaxTtlMs:       3600000,
		AllowedDomains: []string{},
		StrongScopes:   []string{},
		Owners:         []string{},
		RedirectUris:   []string{},
		CreatedMs:      1765000000000,
		CreatedBy:      "service:admin",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("audience = %+v, want %+v", got, want)
	}
}

// mint needs linkchain:admin, so an anonymous call is refused with 401
// before the operation runs.
func TestAnonymousAdminCallIsRefused(t *testing.T) {
	_, adm, url := newServer(t)
	client := api.NewAdminClient(rpc.NewClient(url, nil))
	_, err := client.Mint(context.Background(), api.MintRequest{Subject: "service:magi", TtlMs: 60000})
	if code := rpc.CodeOf(err); code != http.StatusUnauthorized {
		t.Fatalf("code = %d (%v), want 401", code, err)
	}
	if !strings.Contains(err.Error(), "bearer token required") {
		t.Fatalf("error = %q, want the text \"bearer token required\"", err)
	}
	if len(adm.calls) != 0 {
		t.Fatalf("the operations %v ran", adm.calls)
	}
}

// The services have exactly the operations of docs/design.md section 7.2,
// with the CSIL names that go on the wire.
func TestOperationsOfTheDesign(t *testing.T) {
	cases := []struct {
		service string
		ops     map[string]rpc.Op
		want    []string
	}{
		{"TokenService", api.TokenServiceOps(&tokenStub{}), []string{
			"begin-login", "end-session", "exchange", "poll-login", "who-am-i",
		}},
		{"AdminService", api.AdminServiceOps(&adminStub{}), []string{
			"get-audience", "list-audiences", "list-role-scopes", "list-roles", "list-users",
			"mint", "put-audience", "set-owner-slug", "set-role-scopes", "set-role-subjects",
			"set-subject-roles", "start-subject", "stop-subject",
		}},
	}
	for _, tc := range cases {
		got := slices.Sorted(maps.Keys(tc.ops))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s operations = %v, want %v", tc.service, got, tc.want)
		}
	}
}

// keywords are the keywords (hard, soft, and contextual) of Python, Go,
// TypeScript, and Kotlin. A generator of one of these languages can break
// on an operation with such a name (docs/design.md section 7.2).
var keywords = strings.Fields(`
	False None True and as assert async await break case class continue def
	del elif else except finally for from global if import in is lambda match
	nonlocal not or pass raise return try type while with yield

	chan const default defer fallthrough func go goto interface map package
	range select struct switch var

	abstract any asserts boolean catch constructor debugger declare delete do
	enum export extends false function get implements infer instanceof keyof
	let module namespace never new null number object of private protected
	public readonly require set static string super symbol this throw true
	typeof unique unknown void

	actual annotation by companion crossinline data delegate dynamic expect
	external field file final fun infix init inline inner internal lateinit
	noinline open operator out override param property receiver reified
	sealed setparam suspend tailrec typealias val value vararg when where
`)

func TestNoOperationIsAKeyword(t *testing.T) {
	ops := api.TokenServiceOps(&tokenStub{})
	maps.Copy(ops, api.AdminServiceOps(&adminStub{}))
	for op := range ops {
		// The forms of the generators: snake_case (Python), camelCase
		// (TypeScript, Kotlin), and the lowercase word of a one-word name.
		words := strings.Split(op, "-")
		camel := words[0]
		for _, w := range words[1:] {
			camel += strings.ToUpper(w[:1]) + w[1:]
		}
		for _, form := range []string{strings.Join(words, "_"), camel, strings.ToLower(camel)} {
			for _, k := range keywords {
				if strings.EqualFold(form, k) {
					t.Errorf("operation %s: %s is a keyword", op, form)
				}
			}
		}
	}
}
