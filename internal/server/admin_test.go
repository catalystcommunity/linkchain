package server_test

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/store"
)

// The AdminService tests of roles, audiences, role maps, and owner slugs
// (sections 6 and 7.2), through the real HTTP transport with the generated
// client. The callers present credentials (aud linkchain). Their scopes
// come from their roles in the audience linkchain: the seeded role
// linkchain.admin gives linkchain:admin and linkchain:roles, and the role
// "rolekeeper" of the tests gives only linkchain:roles.

const (
	root   = "service:root"   // role linkchain.admin
	keeper = "service:keeper" // role rolekeeper (linkchain:roles only)
	nobody = "service:nobody" // no role
)

func ptr[T any](v T) *T { return &v }

func (e env) admin(tok string) *api.AdminClient {
	c := rpc.NewClient(e.hs.URL, rpc.StaticToken(tok))
	c.HTTP = e.hs.Client()
	return api.NewAdminClient(c)
}

// adminSetup is setup with the role rolekeeper in the role map of the
// audience linkchain, and the roles of root and keeper.
func adminSetup(t *testing.T) env { t.Helper(); return adminSetupWith(t, options{}) }

// adminSetupWith is adminSetup with the options o.
func adminSetupWith(t *testing.T, o options) env {
	t.Helper()
	e := setupWith(t, o)
	ctx := context.Background()
	if _, err := e.db.SetRoleScopes(ctx, server.Audience, "rolekeeper", []string{server.ScopeRoles}, "test", 1); err != nil {
		t.Fatal(err)
	}
	e.grant(root, "linkchain.admin")
	e.grant(keeper, "rolekeeper")
	return e
}

// grant sets the roles of subject in the database.
func (e env) grant(subject string, roles ...string) {
	e.t.Helper()
	if _, err := e.db.SetSubjectRoles(context.Background(), subject, roles, "test", 1); err != nil {
		e.t.Fatal(err)
	}
}

// cred gives a credential (aud linkchain) of subject, with scopes in the
// token. The admin operations do not read them.
func (e env) cred(subject string, scopes ...string) *api.AdminClient {
	return e.admin(e.keys.Token(e.t, public, subject, server.Audience, scopes...))
}

type grant struct {
	by string
	ms uint64
}

func roleGrants(rs []api.RoleAssignment, key func(api.RoleAssignment) string) map[string]grant {
	m := map[string]grant{}
	for _, r := range rs {
		m[key(r)] = grant{r.GrantedBy, r.GrantedMs}
	}
	return m
}

// set-subject-roles and set-role-subjects replace the whole list. Rows
// that stay keep granted_by and granted_ms; new rows get the caller and
// the time of the call.
func TestAdminReplaceAllKeepsGrants(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	const w = "service:worker"
	r1, err := e.cred(root).SetSubjectRoles(ctx, api.SetSubjectRolesRequest{Subject: w, Roles: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	first := roleGrants(r1.Assignments, func(r api.RoleAssignment) string { return r.Role })
	if len(first) != 2 || first["a"].by != root || first["b"].by != root || first["b"].ms == 0 {
		t.Fatalf("first set = %+v", r1)
	}
	e.offset.Store(5000)
	r2, err := e.cred(keeper).SetSubjectRoles(ctx, api.SetSubjectRolesRequest{Subject: w, Roles: []string{"b", "c"}})
	if err != nil {
		t.Fatal(err)
	}
	second := roleGrants(r2.Assignments, func(r api.RoleAssignment) string { return r.Role })
	if len(second) != 2 || second["b"] != first["b"] || second["c"].by != keeper || second["c"].ms < first["b"].ms+5000 {
		t.Fatalf("second set = %+v; b must keep %+v", r2, first["b"])
	}
	list, err := e.cred(keeper).ListRoles(ctx, api.ListRolesRequest{Subject: ptr(w)})
	if err != nil || !reflect.DeepEqual(list, r2) {
		t.Fatalf("list-roles = %+v, %v; want %+v", list, err, r2)
	}

	// The subjects of one role.
	const x, y, z = "runner:x", "runner:y", "bridge:z"
	s1, err := e.cred(root).SetRoleSubjects(ctx, api.SetRoleSubjectsRequest{Role: "household", Subjects: []string{x, y}})
	if err != nil {
		t.Fatal(err)
	}
	firstS := roleGrants(s1.Assignments, func(r api.RoleAssignment) string { return r.Subject })
	e.offset.Store(9000)
	s2, err := e.cred(keeper).SetRoleSubjects(ctx, api.SetRoleSubjectsRequest{Role: "household", Subjects: []string{y, z}})
	if err != nil {
		t.Fatal(err)
	}
	secondS := roleGrants(s2.Assignments, func(r api.RoleAssignment) string { return r.Subject })
	if len(secondS) != 2 || secondS[y] != firstS[y] || firstS[y].by != root || secondS[z].by != keeper {
		t.Fatalf("set-role-subjects = %+v then %+v", s1, s2)
	}
	list, err = e.cred(keeper).ListRoles(ctx, api.ListRolesRequest{Role: ptr("household")})
	if err != nil || !reflect.DeepEqual(list, s2) {
		t.Fatalf("list-roles of household = %+v, %v; want %+v", list, err, s2)
	}
	// An empty list removes all.
	s3, err := e.cred(keeper).SetRoleSubjects(ctx, api.SetRoleSubjectsRequest{Role: "household", Subjects: []string{}})
	if err != nil || len(s3.Assignments) != 0 {
		t.Fatalf("empty set = %+v, %v", s3, err)
	}

	logs := e.logs.String()
	for _, want := range []string{
		`"msg":"subject roles set","by":"service:keeper","subject":"service:worker","roles":["b","c"]`,
		`"msg":"role subjects set","by":"service:root","role":"household","subjects":["runner:x","runner:y"]`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("no log line %s in %s", want, logs)
		}
	}
}

// Bad requests of the role operations are 400 before the database.
func TestAdminRoleValidation(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	c := e.cred(keeper)
	_, err := c.ListRoles(ctx, api.ListRolesRequest{})
	wantErr(t, "list-roles with neither", err, 400, "list-roles takes one of subject or role")
	_, err = c.ListRoles(ctx, api.ListRolesRequest{Subject: ptr(root), Role: ptr("a")})
	wantErr(t, "list-roles with both", err, 400, "list-roles takes one of subject or role")
	_, err = c.ListRoles(ctx, api.ListRolesRequest{Subject: ptr("app:x")})
	wantErr(t, "list-roles of a reserved kind", err, 400, `subject: "app:x" is not a subject`)
	_, err = c.SetSubjectRoles(ctx, api.SetSubjectRolesRequest{Subject: "service:w", Roles: []string{"ok", "Not:OK"}})
	wantErr(t, "bad role", err, 400, `roles: "Not:OK" is not a role name`)
	_, err = c.SetSubjectRoles(ctx, api.SetSubjectRolesRequest{Subject: "user:alice@example.local", Roles: []string{"ok"}})
	wantErr(t, "user subject with no UUID", err, 400, `subject: "user:alice@example.local" is not a subject`)
	_, err = c.SetRoleSubjects(ctx, api.SetRoleSubjectsRequest{Role: "ok", Subjects: []string{"service:Magi"}})
	wantErr(t, "bad subject", err, 400, `subjects: "service:Magi" is not a subject`)
	if rs, _ := e.db.SubjectsOfRole(ctx, "ok"); len(rs) != 0 {
		t.Fatalf("a refused set changed the roles: %+v", rs)
	}
}

// A caller without linkchain:roles gets 403 for the role operations, and a
// caller without linkchain:admin gets 403 for put-audience and
// set-owner-slug. Scopes in the token count for nothing; a token of
// another audience is not a credential.
func TestAdminNeedsScope(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	for name, c := range map[string]*api.AdminClient{
		"no role":           e.cred(nobody),
		"scopes in a token": e.cred(nobody, server.ScopeRoles, server.ScopeAdmin),
		"no role, other":    e.cred("service:other"),
	} {
		_, err := c.ListRoles(ctx, api.ListRolesRequest{Subject: ptr(root)})
		wantErr(t, name+": list-roles", err, 403, "subject_not_permitted: list-roles needs the scope linkchain:roles")
		_, err = c.SetSubjectRoles(ctx, api.SetSubjectRolesRequest{Subject: nobody, Roles: []string{"linkchain.admin"}})
		wantErr(t, name+": set-subject-roles", err, 403, "subject_not_permitted: set-subject-roles needs the scope linkchain:roles")
		_, err = c.SetRoleSubjects(ctx, api.SetRoleSubjectsRequest{Role: "linkchain.admin", Subjects: []string{nobody}})
		wantErr(t, name+": set-role-subjects", err, 403, "subject_not_permitted: set-role-subjects needs the scope linkchain:roles")
		_, err = c.ListUsers(ctx, api.ListUsersRequest{})
		wantErr(t, name+": list-users", err, 403, "subject_not_permitted: list-users needs the scope linkchain:roles")
	}
	if rs, _ := e.db.RolesOfSubject(ctx, nobody); len(rs) != 0 {
		t.Fatalf("a refused caller changed roles: %+v", rs)
	}
	// linkchain:roles is not linkchain:admin.
	_, err := e.cred(keeper).PutAudience(ctx, api.PutAudienceRequest{Name: "magi"})
	wantErr(t, "put-audience with linkchain:roles", err, 403, "subject_not_permitted: put-audience needs the scope linkchain:admin")
	_, err = e.cred(keeper).SetOwnerSlug(ctx, api.SetOwnerSlugRequest{Subject: keeper, Slug: "home"})
	wantErr(t, "set-owner-slug with linkchain:roles", err, 403, "subject_not_permitted: set-owner-slug needs the scope linkchain:admin")

	// The role map of another audience gives nothing in linkchain.
	if _, err := e.db.SetRoleScopes(ctx, client, "app.admin", []string{server.ScopeRoles, server.ScopeAdmin}, "test", 1); err != nil {
		t.Fatal(err)
	}
	e.grant("service:other", "app.admin")
	_, err = e.cred("service:other").ListRoles(ctx, api.ListRolesRequest{Subject: ptr(root)})
	wantErr(t, "scopes of another audience", err, 403, "subject_not_permitted")

	// An audience token of root is not a credential.
	tok := e.keys.Token(t, public, root, client)
	_, err = e.admin(tok).ListRoles(ctx, api.ListRolesRequest{Subject: ptr(root)})
	wantErr(t, "audience token", err, 400, `credential_type_unsupported: the admin operations take a credential of the audience linkchain, not a token of "app"`)
	_, err = e.admin("").ListRoles(ctx, api.ListRolesRequest{Subject: ptr(root)})
	wantErr(t, "anonymous", err, 401, "bearer token required")
}

// The scopes come from the roles at the time of each call: after the role
// is removed, the next call with the same credential fails.
func TestAdminScopeFromRolesAtCallTime(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	const temp = "service:temp"
	c := e.cred(temp)
	_, err := c.ListRoles(ctx, api.ListRolesRequest{Subject: ptr(temp)})
	wantErr(t, "before the grant", err, 403, "subject_not_permitted: list-roles needs the scope linkchain:roles")
	if _, err := e.cred(root).SetSubjectRoles(ctx, api.SetSubjectRolesRequest{Subject: temp, Roles: []string{"rolekeeper"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListRoles(ctx, api.ListRolesRequest{Subject: ptr(temp)}); err != nil {
		t.Fatalf("after the grant: %v", err)
	}
	if _, err := e.cred(root).SetSubjectRoles(ctx, api.SetSubjectRolesRequest{Subject: temp, Roles: []string{}}); err != nil {
		t.Fatal(err)
	}
	_, err = c.ListRoles(ctx, api.ListRolesRequest{Subject: ptr(temp)})
	wantErr(t, "after the removal", err, 403, "subject_not_permitted: list-roles needs the scope linkchain:roles")

	// A change of the role map of linkchain also has an effect at once.
	if _, err := e.cred(root).SetSubjectRoles(ctx, api.SetSubjectRolesRequest{Subject: temp, Roles: []string{"rolekeeper"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.cred(root).SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: server.Audience, Role: "rolekeeper", Scopes: []string{}}); err != nil {
		t.Fatal(err)
	}
	_, err = c.ListRoles(ctx, api.ListRolesRequest{Subject: ptr(temp)})
	wantErr(t, "after the role map change", err, 403, "subject_not_permitted: list-roles needs the scope linkchain:roles")
}

// A person's credential works with the roles of the person; a stopped
// service is refused for a credential issued before the stop.
func TestAdminCallerKinds(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	p := e.signIn()
	alice := "user:" + aliceID + "@example.local"
	e.grant(alice, "rolekeeper")
	users, err := e.admin(*p.Credential).ListUsers(ctx, api.ListUsersRequest{})
	if err != nil || len(users.Users) != 1 || users.Users[0].Subject != alice || str(users.Users[0].Name) != "Alice" || users.Users[0].LastSeenMs == 0 {
		t.Fatalf("list-users = %+v, %v", users, err)
	}
	if _, err := e.db.PutSubject(ctx, store.Subject{Subject: root, Class: store.ClassService, CreatedMs: 1, CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	c := e.cred(root)
	if err := e.db.StopSubject(ctx, root, time.Now().Add(time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	_, err = c.ListUsers(ctx, api.ListUsersRequest{})
	wantErr(t, "stopped caller", err, 403, "subject_stopped: service:root is stopped")
}

// An owner reads and changes the role map of its own audience only;
// linkchain:admin reads and changes any.
func TestAdminOwnerRoleMap(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	const ownerA, ownerB = "service:owner-a", "service:owner-b"
	adm := e.cred(root)
	for name, owner := range map[string]string{"magi": ownerA, "nats": ownerB} {
		if _, err := adm.PutAudience(ctx, api.PutAudienceRequest{Name: name, Owners: []string{owner}}); err != nil {
			t.Fatal(err)
		}
	}
	a := e.cred(ownerA)
	got, err := a.GetAudience(ctx, api.GetAudienceRequest{Name: "magi"})
	if err != nil || got.Name != "magi" || !reflect.DeepEqual(got.Owners, []string{ownerA}) {
		t.Fatalf("owner get-audience = %+v, %v", got, err)
	}
	set, err := a.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: "magi", Role: "magi.admin", Scopes: []string{"admin:*", "x:{owner}"}})
	if err != nil || len(set.RoleScopes) != 2 || set.RoleScopes[0].GrantedBy != ownerA {
		t.Fatalf("owner set-role-scopes = %+v, %v", set, err)
	}
	first := set.RoleScopes[0] // admin:*
	e.offset.Store(4000)
	set, err = adm.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: "magi", Role: "magi.admin", Scopes: []string{"admin:*", "y:read"}})
	if err != nil || len(set.RoleScopes) != 2 || set.RoleScopes[0] != first || set.RoleScopes[1].Scope != "y:read" || set.RoleScopes[1].GrantedBy != root {
		t.Fatalf("admin set-role-scopes = %+v, %v; admin:* must keep %+v", set, err, first)
	}
	list, err := a.ListRoleScopes(ctx, api.ListRoleScopesRequest{Audience: "magi"})
	if err != nil || !reflect.DeepEqual(list, set) {
		t.Fatalf("owner list-role-scopes = %+v, %v; want %+v", list, err, set)
	}
	list, err = a.ListRoleScopes(ctx, api.ListRoleScopesRequest{Audience: "magi", Role: ptr("other")})
	if err != nil || len(list.RoleScopes) != 0 {
		t.Fatalf("list-role-scopes of another role = %+v, %v", list, err)
	}
	auds, err := a.ListAudiences(ctx, api.ListAudiencesRequest{})
	if err != nil || len(auds.Audiences) != 1 || auds.Audiences[0].Name != "magi" {
		t.Fatalf("owner list-audiences = %+v, %v", auds, err)
	}

	// The audience of another owner: 403, and its role map stays.
	_, err = a.GetAudience(ctx, api.GetAudienceRequest{Name: "nats"})
	wantErr(t, "get-audience of another", err, 403, "subject_not_permitted: get-audience of the audience nats needs an owner of it or the scope linkchain:admin")
	_, err = a.ListRoleScopes(ctx, api.ListRoleScopesRequest{Audience: "nats"})
	wantErr(t, "list-role-scopes of another", err, 403, "subject_not_permitted: list-role-scopes of the audience nats")
	_, err = a.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: "nats", Role: "nats.person", Scopes: []string{"sub:>"}})
	wantErr(t, "set-role-scopes of another", err, 403, "subject_not_permitted: set-role-scopes of the audience nats")
	_, err = a.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: server.Audience, Role: "magi.admin", Scopes: []string{server.ScopeAdmin}})
	wantErr(t, "set-role-scopes of linkchain", err, 403, "subject_not_permitted: set-role-scopes of the audience linkchain")
	// An owner does not create or change audiences.
	_, err = a.PutAudience(ctx, api.PutAudienceRequest{Name: "magi", Owners: []string{ownerA, ownerB}})
	wantErr(t, "owner put-audience", err, 403, "subject_not_permitted: put-audience needs the scope linkchain:admin")
	// An owner does not learn which audiences exist.
	_, err = a.GetAudience(ctx, api.GetAudienceRequest{Name: "none"})
	wantErr(t, "owner get of an unknown audience", err, 403, "subject_not_permitted: get-audience of the audience none")
	if rs, _ := e.db.RoleScopes(ctx, "nats", ""); len(rs) != 0 {
		t.Fatalf("a refused owner changed the role map of nats: %+v", rs)
	}
	if rs, _ := e.db.RoleScopes(ctx, server.Audience, "magi.admin"); len(rs) != 0 {
		t.Fatalf("a refused owner changed the role map of linkchain: %+v", rs)
	}

	// linkchain:admin changes any.
	nset, err := adm.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: "nats", Role: "nats.person", Scopes: []string{"sub:ev.{owner}.>"}})
	if err != nil || len(nset.RoleScopes) != 1 || nset.RoleScopes[0].Audience != "nats" {
		t.Fatalf("admin set-role-scopes of nats = %+v, %v", nset, err)
	}
	all, err := adm.ListAudiences(ctx, api.ListAudiencesRequest{})
	if err != nil || len(all.Audiences) != 4 {
		t.Fatalf("admin list-audiences = %+v, %v", all, err)
	}
	// A caller that owns nothing and is not admin sees no audience.
	none, err := e.cred(nobody).ListAudiences(ctx, api.ListAudiencesRequest{})
	if err != nil || len(none.Audiences) != 0 {
		t.Fatalf("list-audiences of nobody = %+v, %v", none, err)
	}

	// Unknown audiences are 404 for linkchain:admin.
	_, err = adm.GetAudience(ctx, api.GetAudienceRequest{Name: "none"})
	wantErr(t, "get of an unknown audience", err, 404, `unknown_audience: "none" is not an audience`)
	_, err = adm.ListRoleScopes(ctx, api.ListRoleScopesRequest{Audience: "none"})
	wantErr(t, "list-role-scopes of an unknown audience", err, 404, `unknown_audience: "none" is not an audience`)
	_, err = adm.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: "none", Role: "r", Scopes: []string{"s"}})
	wantErr(t, "set-role-scopes of an unknown audience", err, 404, `unknown_audience: "none" is not an audience`)
	// Bad names are 400.
	_, err = a.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: "magi", Role: "magi.admin", Scopes: []string{"has space"}})
	wantErr(t, "bad scope", err, 400, `scopes: "has space" is not a scope`)
	_, err = a.SetRoleScopes(ctx, api.SetRoleScopesRequest{Audience: "magi", Role: "Magi", Scopes: []string{"s"}})
	wantErr(t, "bad role", err, 400, `role: "Magi" is not a role name`)
	_, err = adm.GetAudience(ctx, api.GetAudienceRequest{Name: "Magi"})
	wantErr(t, "bad audience name", err, 400, `audience: "Magi" is not an audience name`)

	logs := e.logs.String()
	for _, want := range []string{
		`"msg":"role scopes set","by":"service:owner-a","audience":"magi","role":"magi.admin","scopes":["admin:*","x:{owner}"]`,
		`"msg":"role scopes set","by":"service:root","audience":"nats","role":"nats.person"`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("no log line %s in %s", want, logs)
		}
	}
}

// A put-audience with only the name: the production encoder sends only
// the name, and linkchain sets the defaults, created_ms, and created_by.
func TestPutAudienceMinimal(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	req := api.PutAudienceRequest{Name: "magi"}
	enc, err := api.EncodePutAudienceRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := api.DecodePutAudienceRequest(enc)
	if err != nil || !reflect.DeepEqual(dec, req) {
		t.Fatalf("decoded = %+v, %v; want only the name", dec, err)
	}
	before := time.Now().UnixMilli()
	got, err := e.cred(root).PutAudience(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	want := api.Audience{Name: "magi", Alg: "ML-DSA-44", MaxTtlMs: 3600000, AllowedDomains: []string{}, StrongScopes: []string{},
		Owners: []string{}, RedirectUris: []string{}, PolicyRef: "", CreatedMs: got.CreatedMs, CreatedBy: root}
	if !reflect.DeepEqual(got, want) || int64(got.CreatedMs) < before || int64(got.CreatedMs) > time.Now().UnixMilli() {
		t.Fatalf("put = %+v; want %+v created now", got, want)
	}
	stored, err := e.cred(root).GetAudience(ctx, api.GetAudienceRequest{Name: "magi"})
	if err != nil || !reflect.DeepEqual(stored, got) {
		t.Fatalf("get = %+v, %v; want %+v", stored, err, got)
	}

	// A replace takes the new fields, and keeps created_ms and created_by.
	e.grant("service:admin2", "linkchain.admin")
	e.offset.Store(60000)
	full := api.PutAudienceRequest{Name: "magi", Alg: ptr("EdDSA"), MaxTtlMs: ptr(uint64(86400000)),
		AllowedDomains: []string{"example.local"}, StrongScopes: []string{"admin:*"}, Owners: []string{"user:" + aliceID + "@example.local"},
		RedirectUris: []string{"https://magi.example.local", "org.example.magi:"}}
	got, err = e.cred("service:admin2").PutAudience(ctx, full)
	if err != nil {
		t.Fatal(err)
	}
	want = api.Audience{Name: "magi", Alg: "EdDSA", MaxTtlMs: 86400000, AllowedDomains: full.AllowedDomains, StrongScopes: full.StrongScopes,
		Owners: full.Owners, RedirectUris: full.RedirectUris, CreatedMs: stored.CreatedMs, CreatedBy: root}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("replace = %+v; want %+v", got, want)
	}
	logs := e.logs.String()
	for _, w := range []string{`"msg":"audience created","by":"service:root","audience":"magi"`, `"msg":"audience changed","by":"service:admin2","audience":"magi","alg":"EdDSA"`} {
		if !strings.Contains(logs, w) {
			t.Errorf("no log line %s in %s", w, logs)
		}
	}
}

// put-audience checks alg, max_ttl_ms, and the name grammars, and the
// audience linkchain stays ML-DSA-44.
func TestPutAudienceValidation(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	adm := e.cred(root)
	for name, c := range map[string]struct {
		req  api.PutAudienceRequest
		text string
	}{
		"name upper":      {api.PutAudienceRequest{Name: "Magi"}, `name: "Magi" is not an audience name`},
		"name _":          {api.PutAudienceRequest{Name: "ma_gi"}, `name: "ma_gi" is not an audience name`},
		"name empty":      {api.PutAudienceRequest{Name: ""}, `name: "" is not an audience name`},
		"name long":       {api.PutAudienceRequest{Name: strings.Repeat("a", 65)}, "is not an audience name"},
		"alg":             {api.PutAudienceRequest{Name: "x", Alg: ptr("HS256")}, `alg: "HS256" is not ML-DSA-44 or EdDSA`},
		"alg ML-DSA-65":   {api.PutAudienceRequest{Name: "x", Alg: ptr("ML-DSA-65")}, `alg: "ML-DSA-65" is not ML-DSA-44 or EdDSA`},
		"ttl over 24 h":   {api.PutAudienceRequest{Name: "x", MaxTtlMs: ptr(uint64(86400001))}, "max_ttl_ms: 86400001 is not 1 to 86400000 (24 hours)"},
		"ttl zero":        {api.PutAudienceRequest{Name: "x", MaxTtlMs: ptr(uint64(0))}, "max_ttl_ms: 0 is not 1 to 86400000"},
		"domain dot":      {api.PutAudienceRequest{Name: "x", AllowedDomains: []string{"example.local."}}, `allowed_domains: "example.local." is not a domain`},
		"domain upper":    {api.PutAudienceRequest{Name: "x", AllowedDomains: []string{"Example.local"}}, `allowed_domains: "Example.local" is not a domain`},
		"strong scope":    {api.PutAudienceRequest{Name: "x", StrongScopes: []string{"has space"}}, `strong_scopes: "has space" is not a scope`},
		"owner app":       {api.PutAudienceRequest{Name: "x", Owners: []string{"app:x"}}, `owners: "app:x" is not a subject`},
		"owner bad user":  {api.PutAudienceRequest{Name: "x", Owners: []string{"user:alice@example.local"}}, `owners: "user:alice@example.local" is not a subject`},
		"redirect path":   {api.PutAudienceRequest{Name: "x", RedirectUris: []string{"https://app.example.local/back"}}, `redirect_uris: "https://app.example.local/back" is not an https or http origin`},
		"redirect scheme": {api.PutAudienceRequest{Name: "x", RedirectUris: []string{"javascript"}}, `redirect_uris: "javascript" is not`},
		"linkchain EdDSA": {api.PutAudienceRequest{Name: server.Audience, Alg: ptr("EdDSA")}, "alg: the audience linkchain stays ML-DSA-44"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := adm.PutAudience(ctx, c.req)
			wantErr(t, name, err, 400, c.text)
		})
	}
	if _, err := e.db.GetAudience(ctx, "x"); err == nil {
		t.Fatal("a refused put-audience made the audience x")
	}
	lc, err := adm.GetAudience(ctx, api.GetAudienceRequest{Name: server.Audience})
	if err != nil || lc.Alg != "ML-DSA-44" {
		t.Fatalf("linkchain = %+v, %v", lc, err)
	}
	// The audience linkchain can change with its alg.
	lc2, err := adm.PutAudience(ctx, api.PutAudienceRequest{Name: server.Audience, MaxTtlMs: ptr(uint64(1800000))})
	if err != nil || lc2.Alg != "ML-DSA-44" || lc2.MaxTtlMs != 1800000 || lc2.CreatedBy != lc.CreatedBy {
		t.Fatalf("put of linkchain = %+v, %v", lc2, err)
	}
	// The edges of the grammars and of max_ttl_ms pass.
	ok, err := adm.PutAudience(ctx, api.PutAudienceRequest{Name: "a.b-" + strings.Repeat("c", 60), MaxTtlMs: ptr(uint64(86400000)),
		Owners: []string{"runner:r-1", "user:" + bobID + "@" + other}, StrongScopes: []string{strings.Repeat("~", 256)}})
	if err != nil || ok.MaxTtlMs != 86400000 {
		t.Fatalf("good audience = %+v, %v", ok, err)
	}
}

// The owners of put-audience: linkchain:admin assigns an eligible owner;
// a caller without linkchain:admin cannot assign one, and an ineligible
// owner is refused even for linkchain:admin. Each check refuses alone.
func TestPutAudienceOwners(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	const owner = "service:magi"
	got, err := e.cred(root).PutAudience(ctx, api.PutAudienceRequest{Name: "magi", Owners: []string{owner}})
	if err != nil || !reflect.DeepEqual(got.Owners, []string{owner}) {
		t.Fatalf("admin assigns %s: %+v, %v", owner, got, err)
	}
	// The caller check alone: an eligible owner, a caller with no
	// linkchain:admin (an owner of magi, and a holder of linkchain:roles).
	for name, c := range map[string]*api.AdminClient{"owner": e.cred(owner), "rolekeeper": e.cred(keeper)} {
		_, err = c.PutAudience(ctx, api.PutAudienceRequest{Name: "magi", Owners: []string{owner, keeper}})
		wantErr(t, name+" assigns an owner", err, 403, "subject_not_permitted: put-audience needs the scope linkchain:admin")
	}
	// The owner check alone: linkchain:admin, an ineligible owner.
	_, err = e.cred(root).PutAudience(ctx, api.PutAudienceRequest{Name: "magi", Owners: []string{owner, "app:magi"}})
	wantErr(t, "admin assigns app:magi", err, 400, `owners: "app:magi" is not a subject`)
	stored, err := e.db.GetAudience(ctx, "magi")
	if err != nil || !reflect.DeepEqual(stored.Owners, []string{owner}) {
		t.Fatalf("owners after refused puts = %+v, %v", stored.Owners, err)
	}
}

// set-owner-slug: linkchain:admin sets a slug; a slug of another subject is
// 409; a bad slug or subject is 400.
func TestSetOwnerSlug(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	adm := e.cred(root)
	alice := "user:" + aliceID + "@example.local"
	got, err := adm.SetOwnerSlug(ctx, api.SetOwnerSlugRequest{Subject: alice, Slug: "alex"})
	if err != nil || got != (api.OwnerSlug{Slug: "alex", Subject: alice}) {
		t.Fatalf("set-owner-slug = %+v, %v", got, err)
	}
	if s, err := e.db.OwnerSlug(ctx, alice); err != nil || s != "alex" {
		t.Fatalf("stored slug = %q, %v", s, err)
	}
	_, err = adm.SetOwnerSlug(ctx, api.SetOwnerSlugRequest{Subject: "bridge:mail", Slug: "alex"})
	wantErr(t, "slug of another subject", err, 409, `slug: "alex" is the owner slug of another subject`)
	_, err = adm.SetOwnerSlug(ctx, api.SetOwnerSlugRequest{Subject: "bridge:mail", Slug: "Home"})
	wantErr(t, "bad slug", err, 400, `slug: "Home" is not an owner slug`)
	_, err = adm.SetOwnerSlug(ctx, api.SetOwnerSlugRequest{Subject: "bridge:mail", Slug: strings.Repeat("h", 33)})
	wantErr(t, "long slug", err, 400, "is not an owner slug")
	_, err = adm.SetOwnerSlug(ctx, api.SetOwnerSlugRequest{Subject: "app:mail", Slug: "home"})
	wantErr(t, "bad subject", err, 400, `subject: "app:mail" is not a subject`)
	_, err = e.cred(nobody).SetOwnerSlug(ctx, api.SetOwnerSlugRequest{Subject: nobody, Slug: "home"})
	wantErr(t, "no scope", err, 403, "subject_not_permitted: set-owner-slug needs the scope linkchain:admin")
	if _, err := e.db.OwnerSlug(ctx, nobody); err == nil {
		t.Fatal("a refused set-owner-slug set a slug")
	}
	if !strings.Contains(e.logs.String(), `"msg":"owner slug set","by":"service:root","subject":"`+alice+`","slug":"alex"`) {
		t.Errorf("no log line of the slug: %s", e.logs.String())
	}
}

// list-users gives the people who signed in, newest first, at most limit.
func TestListUsers(t *testing.T) {
	e := adminSetup(t)
	ctx := context.Background()
	e.signIn()
	e.offset.Store(2000)
	r := e.begin("bob@example.local")
	_, _, page := e.login(e.browser(), r, bobID, "Bob")
	if p := e.pollCode(r.LoginId, 0, pageCodeRE.FindString(page)); p.Status != "complete" {
		t.Fatalf("bob poll = %+v", p)
	}
	users, err := e.cred(keeper).ListUsers(ctx, api.ListUsersRequest{})
	if err != nil || len(users.Users) != 2 || users.Users[0].Subject != "user:"+bobID+"@example.local" ||
		str(users.Users[0].Name) != "Bob" || users.Users[1].Subject != "user:"+aliceID+"@example.local" ||
		users.Users[0].LastSeenMs <= users.Users[1].LastSeenMs {
		t.Fatalf("list-users = %+v, %v", users, err)
	}
	one, err := e.cred(keeper).ListUsers(ctx, api.ListUsersRequest{Limit: ptr(uint64(1))})
	if err != nil || len(one.Users) != 1 || one.Users[0].Subject != users.Users[0].Subject || one.Users[0].LastSeenMs != users.Users[0].LastSeenMs {
		t.Fatalf("list-users limit 1 = %+v, %v", one, err)
	}
}
