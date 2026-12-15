package server

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/token"
)

// The AdminService operations of roles, audiences, role maps, and owner
// slugs (docs/design.md sections 6 and 7.2).
//
// The caller presents a credential (aud linkchain). Its scopes are not
// read from the token: they are the scopes that its current roles map to
// in the audience linkchain at the time of the call, so a removed role
// has an effect at the next call.

// The scopes of the audience linkchain that the admin operations need
// (section 7.2).
const (
	ScopeAdmin = "linkchain:admin"
	ScopeRoles = "linkchain:roles"
)

// Limits and defaults of the admin operations.
const (
	DefaultAudienceTTL = time.Hour      // max_ttl_ms of put-audience when it is absent
	MaxAudienceTTL     = 24 * time.Hour // the cap of max_ttl_ms (section 4.5)
	defaultUsers       = 100            // list-users with no limit
	maxUsers           = 1000           // the largest limit of list-users
)

// The name grammars of sections 3.1, 6.1, 6.2, 6.3, and 6.5. They are the
// CHECKs of the database (migration 0001), so a bad name is a 400 before
// the database sees it.
var (
	domainRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	nameRE     = regexp.MustCompile(`^(service|runner|inference|bridge):[a-z0-9-]{1,64}$`)
	roleRE     = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)
	audienceRE = regexp.MustCompile(`^[a-z0-9.-]{1,64}$`)
	scopeRE    = regexp.MustCompile(`^[!-~]{1,256}$`)
	slugRE     = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

func validDomain(d string) bool { return len(d) <= 253 && domainRE.MatchString(d) }

// validSubject reports whether s is a subject of section 3.1: user:<UUID
// in lowercase>@<domain>, or service, runner, inference, or bridge with a
// name. The kind app is reserved.
func validSubject(s string) bool {
	if rest, ok := strings.CutPrefix(s, "user:"); ok {
		i := strings.LastIndex(rest, "@")
		return i > 0 && userIDRE.MatchString(rest[:i]) && validDomain(rest[i+1:])
	}
	return nameRE.MatchString(s)
}

// CheckSubjectName gives an error when s is not a subject of section 3.1.
// The CLI grant-role uses it (and CheckRoleName) before it writes a row.
func CheckSubjectName(s string) error {
	if !validSubject(s) {
		return fmt.Errorf("subject: %q is not %s", s, subjectGrammar)
	}
	return nil
}

// CheckRoleName gives an error when r is not a role name of section 6.1.
func CheckRoleName(r string) error {
	if !roleRE.MatchString(r) {
		return fmt.Errorf("role: %q is not %s", r, roleGrammar)
	}
	return nil
}

// CheckDomain gives an error when d is not a domain of allowed_domains:
// the rule of put-audience (section 6.2). The CLI allow-domain and
// LINKCHAIN_BOOTSTRAP_DOMAINS use it.
func CheckDomain(d string) error {
	if !validDomain(d) {
		return fmt.Errorf("domain: %q is not %s", d, domainGrammar)
	}
	return nil
}

// validRedirect reports whether e is an entry of redirect_uris (section
// 8.2): an http or https origin, or a reverse-DNS scheme of an app (with
// or without its ":").
func validRedirect(e string) bool {
	if _, ok := originOf(e); ok {
		u, _ := url.Parse(e)
		return (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == "" && !u.ForceQuery
	}
	return schemeRE.MatchString(strings.TrimSuffix(e, ":"))
}

// checkAll gives a 400 error for the first element of list that is not ok.
func checkAll(field string, list []string, ok func(string) bool, grammar string) error {
	for _, v := range list {
		if !ok(v) {
			return rpc.Invalid("%s: %q is not %s", field, v, grammar)
		}
	}
	return nil
}

const (
	subjectGrammar  = "a subject (user:<uuid>@<domain>, or service, runner, inference, or bridge:<name>)"
	roleGrammar     = "a role name (1 to 64 of a-z 0-9 . _ -)"
	audienceGrammar = "an audience name (1 to 64 of a-z 0-9 . -)"
	scopeGrammar    = "a scope (1 to 256 printable ASCII characters, no space)"
	domainGrammar   = "a domain (lowercase ASCII, no trailing dot)"
	slugGrammar     = "an owner slug ([a-z0-9-]{1,32})"
	redirectGrammar = "an https or http origin, or a reverse-DNS scheme"
)

// adminCaller is the caller of an admin operation: its subject, and the
// scopes of its roles in the audience linkchain now.
type adminCaller struct {
	sub    string
	scopes []string
}

func (a adminCaller) has(scope string) bool { return slices.Contains(a.scopes, scope) }

// admin gives the caller of an admin operation. The caller presents a
// credential: a token of another audience is refused. A stopped subject
// is refused for a credential issued before its stop time (section 5.6).
// The scopes come from the roles of the caller at the time of the call,
// never from the token.
func (s *Service) admin(ctx context.Context) (adminCaller, error) {
	c, err := callerClaims(ctx)
	if err != nil {
		return adminCaller{}, err
	}
	if c.Aud != Audience {
		return adminCaller{}, rpc.Invalid("credential_type_unsupported: the admin operations take a credential of the audience %s, not a token of %q", Audience, c.Aud)
	}
	if !strings.HasPrefix(c.Sub, "user:") {
		rec, err := s.cfg.DB.GetSubject(ctx, c.Sub)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return adminCaller{}, err
		}
		if err == nil && rec.StoppedMs != nil && c.Iat*1000 < *rec.StoppedMs {
			return adminCaller{}, rpc.Denied("subject_stopped: %s is stopped", c.Sub)
		}
	}
	scopes, err := s.cfg.DB.ScopesFor(ctx, c.Sub, Audience)
	if err != nil {
		return adminCaller{}, err
	}
	return adminCaller{sub: c.Sub, scopes: scopes}, nil
}

// require gives the caller when its roles give scope in the audience
// linkchain now, and otherwise 403 subject_not_permitted.
func (s *Service) require(ctx context.Context, op, scope string) (adminCaller, error) {
	a, err := s.admin(ctx)
	if err != nil {
		return adminCaller{}, err
	}
	if !a.has(scope) {
		return adminCaller{}, rpc.Denied("subject_not_permitted: %s needs the scope %s", op, scope)
	}
	return a, nil
}

// audienceAccess gives the caller and the audience name when the caller
// is an owner of that audience or has linkchain:admin. An audience that
// does not exist is 404 unknown_audience for linkchain:admin; any other
// caller gets 403, so it does not learn which audiences exist.
func (s *Service) audienceAccess(ctx context.Context, op, name string) (adminCaller, store.Audience, error) {
	if !audienceRE.MatchString(name) {
		return adminCaller{}, store.Audience{}, rpc.Invalid("audience: %q is not %s", name, audienceGrammar)
	}
	a, err := s.admin(ctx)
	if err != nil {
		return adminCaller{}, store.Audience{}, err
	}
	aud, err := s.cfg.DB.GetAudience(ctx, name)
	if errors.Is(err, store.ErrNotFound) && a.has(ScopeAdmin) {
		return adminCaller{}, store.Audience{}, rpc.NotFound("unknown_audience: %q is not an audience", name)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return adminCaller{}, store.Audience{}, err
	}
	if err != nil || (!a.has(ScopeAdmin) && !slices.Contains(aud.Owners, a.sub)) {
		return adminCaller{}, store.Audience{}, rpc.Denied("subject_not_permitted: %s of the audience %s needs an owner of it or the scope %s", op, name, ScopeAdmin)
	}
	return a, aud, nil
}

func assignments(rs []store.RoleAssignment) api.ListRolesResponse {
	out := make([]api.RoleAssignment, 0, len(rs))
	for _, r := range rs {
		out = append(out, api.RoleAssignment{Subject: r.Subject, Role: r.Role, GrantedBy: r.GrantedBy, GrantedMs: uint64(r.GrantedMs)})
	}
	return api.ListRolesResponse{Assignments: out}
}

func roleScopes(rs []store.RoleScope) api.ListRoleScopesResponse {
	out := make([]api.RoleScope, 0, len(rs))
	for _, r := range rs {
		out = append(out, api.RoleScope{Audience: r.Audience, Role: r.Role, Scope: r.Scope, GrantedBy: r.GrantedBy, GrantedMs: uint64(r.GrantedMs)})
	}
	return api.ListRoleScopesResponse{RoleScopes: out}
}

// orEmpty makes a nil list empty: the lists of an Audience are required.
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func apiAudience(a store.Audience) api.Audience {
	return api.Audience{Name: a.Name, Alg: a.Alg, MaxTtlMs: uint64(a.MaxTTLMs),
		AllowedDomains: orEmpty(a.AllowedDomains), StrongScopes: orEmpty(a.StrongScopes),
		Owners: orEmpty(a.Owners), RedirectUris: orEmpty(a.RedirectURIs), PolicyRef: a.PolicyRef,
		CreatedMs: uint64(a.CreatedMs), CreatedBy: a.CreatedBy}
}

// ListRoles lists the roles of one subject, or the subjects of one role.
// Caller: linkchain:roles.
func (s *Service) ListRoles(ctx context.Context, req api.ListRolesRequest) (api.ListRolesResponse, error) {
	if _, err := s.require(ctx, "list-roles", ScopeRoles); err != nil {
		return api.ListRolesResponse{}, err
	}
	if (req.Subject == nil) == (req.Role == nil) {
		return api.ListRolesResponse{}, rpc.Invalid("list-roles takes one of subject or role")
	}
	var rs []store.RoleAssignment
	var err error
	if req.Subject != nil {
		if !validSubject(*req.Subject) {
			return api.ListRolesResponse{}, rpc.Invalid("subject: %q is not %s", *req.Subject, subjectGrammar)
		}
		rs, err = s.cfg.DB.RolesOfSubject(ctx, *req.Subject)
	} else {
		if !roleRE.MatchString(*req.Role) {
			return api.ListRolesResponse{}, rpc.Invalid("role: %q is not %s", *req.Role, roleGrammar)
		}
		rs, err = s.cfg.DB.SubjectsOfRole(ctx, *req.Role)
	}
	if err != nil {
		return api.ListRolesResponse{}, err
	}
	return assignments(rs), nil
}

// SetSubjectRoles replaces the roles of one subject (section 6.1). Caller:
// linkchain:roles.
func (s *Service) SetSubjectRoles(ctx context.Context, req api.SetSubjectRolesRequest) (api.ListRolesResponse, error) {
	a, err := s.require(ctx, "set-subject-roles", ScopeRoles)
	if err != nil {
		return api.ListRolesResponse{}, err
	}
	if !validSubject(req.Subject) {
		return api.ListRolesResponse{}, rpc.Invalid("subject: %q is not %s", req.Subject, subjectGrammar)
	}
	if err := checkAll("roles", req.Roles, roleRE.MatchString, roleGrammar); err != nil {
		return api.ListRolesResponse{}, err
	}
	rs, err := s.cfg.DB.SetSubjectRoles(ctx, req.Subject, req.Roles, a.sub, s.now().UnixMilli())
	if err != nil {
		return api.ListRolesResponse{}, err
	}
	s.log().Info("subject roles set", "by", a.sub, "subject", req.Subject, "roles", roleNames(rs))
	return assignments(rs), nil
}

// SetRoleSubjects replaces the subjects of one role (section 6.1). Caller:
// linkchain:roles.
func (s *Service) SetRoleSubjects(ctx context.Context, req api.SetRoleSubjectsRequest) (api.ListRolesResponse, error) {
	a, err := s.require(ctx, "set-role-subjects", ScopeRoles)
	if err != nil {
		return api.ListRolesResponse{}, err
	}
	if !roleRE.MatchString(req.Role) {
		return api.ListRolesResponse{}, rpc.Invalid("role: %q is not %s", req.Role, roleGrammar)
	}
	if err := checkAll("subjects", req.Subjects, validSubject, subjectGrammar); err != nil {
		return api.ListRolesResponse{}, err
	}
	rs, err := s.cfg.DB.SetRoleSubjects(ctx, req.Role, req.Subjects, a.sub, s.now().UnixMilli())
	if err != nil {
		return api.ListRolesResponse{}, err
	}
	subjects := make([]string, 0, len(rs))
	for _, r := range rs {
		subjects = append(subjects, r.Subject)
	}
	s.log().Info("role subjects set", "by", a.sub, "role", req.Role, "subjects", subjects)
	return assignments(rs), nil
}

func roleNames(rs []store.RoleAssignment) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Role)
	}
	return out
}

// ListUsers lists the people who signed in, newest first. Caller:
// linkchain:roles.
func (s *Service) ListUsers(ctx context.Context, req api.ListUsersRequest) (api.ListUsersResponse, error) {
	if _, err := s.require(ctx, "list-users", ScopeRoles); err != nil {
		return api.ListUsersResponse{}, err
	}
	limit := defaultUsers
	if req.Limit != nil && *req.Limit > 0 {
		limit = int(min(*req.Limit, maxUsers))
	}
	us, err := s.cfg.DB.ListUsers(ctx, limit)
	if err != nil {
		return api.ListUsersResponse{}, err
	}
	out := make([]api.KnownUser, 0, len(us))
	for _, u := range us {
		k := api.KnownUser{Subject: u.Subject, LastSeenMs: uint64(u.LastSeenMs)}
		if u.Name != "" {
			k.Name = ptr(u.Name)
		}
		out = append(out, k)
	}
	return api.ListUsersResponse{Users: out}, nil
}

// ListAudiences lists all audiences for linkchain:admin, and the audiences
// that the caller owns for any other caller.
func (s *Service) ListAudiences(ctx context.Context, _ api.ListAudiencesRequest) (api.ListAudiencesResponse, error) {
	a, err := s.admin(ctx)
	if err != nil {
		return api.ListAudiencesResponse{}, err
	}
	auds, err := s.cfg.DB.ListAudiences(ctx)
	if err != nil {
		return api.ListAudiencesResponse{}, err
	}
	out := []api.Audience{}
	for _, x := range auds {
		if a.has(ScopeAdmin) || slices.Contains(x.Owners, a.sub) {
			out = append(out, apiAudience(x))
		}
	}
	return api.ListAudiencesResponse{Audiences: out}, nil
}

// GetAudience gives one audience. Caller: an owner of it, or
// linkchain:admin.
func (s *Service) GetAudience(ctx context.Context, req api.GetAudienceRequest) (api.Audience, error) {
	_, aud, err := s.audienceAccess(ctx, "get-audience", req.Name)
	if err != nil {
		return api.Audience{}, err
	}
	return apiAudience(aud), nil
}

// PutAudience creates or replaces an audience (section 6.2). An absent
// field gets its default. Caller: linkchain:admin.
func (s *Service) PutAudience(ctx context.Context, req api.PutAudienceRequest) (api.Audience, error) {
	a, err := s.require(ctx, "put-audience", ScopeAdmin)
	if err != nil {
		return api.Audience{}, err
	}
	aud := store.Audience{Name: req.Name, Alg: token.MLDSA44, MaxTTLMs: DefaultAudienceTTL.Milliseconds(),
		AllowedDomains: req.AllowedDomains, StrongScopes: req.StrongScopes, Owners: req.Owners,
		RedirectURIs: req.RedirectUris, CreatedMs: s.now().UnixMilli(), CreatedBy: a.sub}
	if !audienceRE.MatchString(aud.Name) {
		return api.Audience{}, rpc.Invalid("name: %q is not %s", aud.Name, audienceGrammar)
	}
	if req.Alg != nil {
		aud.Alg = *req.Alg
	}
	if aud.Alg != token.MLDSA44 && aud.Alg != token.EdDSA {
		return api.Audience{}, rpc.Invalid("alg: %q is not %s or %s", aud.Alg, token.MLDSA44, token.EdDSA)
	}
	if aud.Name == Audience && aud.Alg != token.MLDSA44 {
		return api.Audience{}, rpc.Invalid("alg: the audience %s stays %s", Audience, token.MLDSA44)
	}
	if req.MaxTtlMs != nil {
		if *req.MaxTtlMs == 0 || *req.MaxTtlMs > uint64(MaxAudienceTTL.Milliseconds()) {
			return api.Audience{}, rpc.Invalid("max_ttl_ms: %d is not 1 to %d (24 hours)", *req.MaxTtlMs, MaxAudienceTTL.Milliseconds())
		}
		aud.MaxTTLMs = int64(*req.MaxTtlMs)
	}
	for _, c := range []error{
		checkAll("allowed_domains", aud.AllowedDomains, validDomain, domainGrammar),
		checkAll("strong_scopes", aud.StrongScopes, scopeRE.MatchString, scopeGrammar),
		checkAll("owners", aud.Owners, validSubject, subjectGrammar),
		checkAll("redirect_uris", aud.RedirectURIs, validRedirect, redirectGrammar),
	} {
		if c != nil {
			return api.Audience{}, c
		}
	}
	// policy_ref is not a field of the request: a replace keeps it.
	old, err := s.cfg.DB.GetAudience(ctx, aud.Name)
	created := errors.Is(err, store.ErrNotFound)
	if err != nil && !created {
		return api.Audience{}, err
	}
	aud.PolicyRef = old.PolicyRef
	stored, err := s.cfg.DB.PutAudience(ctx, aud)
	if err != nil {
		return api.Audience{}, err
	}
	msg := "audience changed"
	if created {
		msg = "audience created"
	}
	s.log().Info(msg, "by", a.sub, "audience", stored.Name, "alg", stored.Alg, "max_ttl_ms", stored.MaxTTLMs,
		"allowed_domains", stored.AllowedDomains, "strong_scopes", stored.StrongScopes, "owners", stored.Owners,
		"redirect_uris", stored.RedirectURIs)
	return apiAudience(stored), nil
}

// ListRoleScopes lists the role map of one audience. Caller: an owner of
// it, or linkchain:admin.
func (s *Service) ListRoleScopes(ctx context.Context, req api.ListRoleScopesRequest) (api.ListRoleScopesResponse, error) {
	if _, _, err := s.audienceAccess(ctx, "list-role-scopes", req.Audience); err != nil {
		return api.ListRoleScopesResponse{}, err
	}
	role := ""
	if req.Role != nil {
		role = *req.Role
		if !roleRE.MatchString(role) {
			return api.ListRoleScopesResponse{}, rpc.Invalid("role: %q is not %s", role, roleGrammar)
		}
	}
	rs, err := s.cfg.DB.RoleScopes(ctx, req.Audience, role)
	if err != nil {
		return api.ListRoleScopesResponse{}, err
	}
	return roleScopes(rs), nil
}

// SetRoleScopes replaces the scopes of one role in one audience (section
// 6.2). Caller: an owner of the audience, or linkchain:admin.
func (s *Service) SetRoleScopes(ctx context.Context, req api.SetRoleScopesRequest) (api.ListRoleScopesResponse, error) {
	a, _, err := s.audienceAccess(ctx, "set-role-scopes", req.Audience)
	if err != nil {
		return api.ListRoleScopesResponse{}, err
	}
	if !roleRE.MatchString(req.Role) {
		return api.ListRoleScopesResponse{}, rpc.Invalid("role: %q is not %s", req.Role, roleGrammar)
	}
	if err := checkAll("scopes", req.Scopes, scopeRE.MatchString, scopeGrammar); err != nil {
		return api.ListRoleScopesResponse{}, err
	}
	rs, err := s.cfg.DB.SetRoleScopes(ctx, req.Audience, req.Role, req.Scopes, a.sub, s.now().UnixMilli())
	if errors.Is(err, store.ErrNotFound) {
		return api.ListRoleScopesResponse{}, rpc.NotFound("unknown_audience: %q is not an audience", req.Audience)
	}
	if err != nil {
		return api.ListRoleScopesResponse{}, err
	}
	scopes := make([]string, 0, len(rs))
	for _, r := range rs {
		if r.Scope != "" {
			scopes = append(scopes, r.Scope)
		}
	}
	s.log().Info("role scopes set", "by", a.sub, "audience", req.Audience, "role", req.Role, "scopes", scopes)
	return roleScopes(rs), nil
}

// SetOwnerSlug sets the owner slug of a subject (section 6.5). Caller:
// linkchain:admin. A slug of another subject is 409.
func (s *Service) SetOwnerSlug(ctx context.Context, req api.SetOwnerSlugRequest) (api.OwnerSlug, error) {
	a, err := s.require(ctx, "set-owner-slug", ScopeAdmin)
	if err != nil {
		return api.OwnerSlug{}, err
	}
	if !validSubject(req.Subject) {
		return api.OwnerSlug{}, rpc.Invalid("subject: %q is not %s", req.Subject, subjectGrammar)
	}
	if !slugRE.MatchString(req.Slug) {
		return api.OwnerSlug{}, rpc.Invalid("slug: %q is not %s", req.Slug, slugGrammar)
	}
	err = s.cfg.DB.SetOwnerSlug(ctx, req.Subject, req.Slug)
	if errors.Is(err, store.ErrConflict) {
		return api.OwnerSlug{}, rpc.Conflict("slug: %q is the owner slug of another subject", req.Slug)
	}
	if err != nil {
		return api.OwnerSlug{}, err
	}
	s.log().Info("owner slug set", "by", a.sub, "subject", req.Subject, "slug", req.Slug)
	return api.OwnerSlug{Slug: req.Slug, Subject: req.Subject}, nil
}
