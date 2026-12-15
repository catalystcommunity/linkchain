package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/token"
)

// Mint, exchange, renewal, and stop (docs/design.md sections 3.2, 4.5, 5,
// 6.4, and 6.5).

// CredentialType is the only subject_token_type of slice 1 (section 5.2).
const CredentialType = "urn:linkchain:token-type:credential"

// The longest lives of credentials (sections 4.5 and 6.4).
const (
	MachineTTL = 30 * 24 * time.Hour  // a machine credential (class machine)
	ServiceTTL = 365 * 24 * time.Hour // a service credential (class service)
	StrongTTL  = 7 * 24 * time.Hour   // a credential whose subject can get a strong scope, except class service
	MinMintTTL = time.Minute          // the shortest ttl_ms of mint
)

// ownerVar is the variable of a scope template (section 6.5).
const ownerVar = "{owner}"

// refuse logs a refused exchange (section 14: code and sub) and gives its
// error. sub is "" when the credential was not verified.
func (s *Service) refuse(sub string, status int, code, format string, args ...any) error {
	s.log().Warn("exchange refused", "code", code, "sub", sub)
	return rpc.Errorf(status, "%s: %s", code, fmt.Sprintf(format, args...))
}

// Exchange turns a credential into a token for one audience (section 5.2).
// The rules of section 5.3 apply in their order. An exchange for the
// audience linkchain is a renewal (section 5.4). The subject_token is the
// proof of the caller, so the operation needs no bearer token.
func (s *Service) Exchange(ctx context.Context, req api.ExchangeRequest) (api.ExchangeResponse, error) {
	now := s.now()
	nowMs := now.UnixMilli()
	if req.SubjectTokenType != CredentialType {
		return api.ExchangeResponse{}, s.refuse("", 400, "credential_type_unsupported", "subject_token_type %q is not %s", req.SubjectTokenType, CredentialType)
	}
	if req.ActorToken != nil || req.ActorTokenType != nil {
		return api.ExchangeResponse{}, s.refuse("", 400, "credential_type_unsupported", "actor_token and actor_token_type are reserved for delegation")
	}

	// Rule 1: only a credential (aud linkchain) exchanges; never a magi1.
	// token, and never a token of another audience. The one exception is
	// the legacy renewal (section 12.3, step 5): with LINKCHAIN_LEGACY_KEYS
	// and until LINKCHAIN_LEGACY_UNTIL, a magi1. token of an imported
	// machine renews to a linkchain credential.
	legacy := strings.HasPrefix(req.SubjectToken, magi1Prefix)
	var c token.Claims
	if legacy {
		if req.Audience != Audience || len(s.cfg.LegacyKeys) == 0 {
			return api.ExchangeResponse{}, s.refuse("", 400, "credential_type_unsupported", "a magi1. token does not exchange")
		}
		if now.After(s.cfg.LegacyUntil) {
			return api.ExchangeResponse{}, s.refuse("", 400, "credential_type_unsupported", "the renewal of magi1. tokens ended at %s", s.cfg.LegacyUntil.UTC().Format(time.RFC3339))
		}
		m, err := verifyMagi1(req.SubjectToken, s.cfg.LegacyKeys, now)
		if err != nil {
			return api.ExchangeResponse{}, s.refuse("", 401, "credential_invalid", "magi1. token: %v", err)
		}
		if !legacyMachine(m.Sub) {
			return api.ExchangeResponse{}, s.refuse(m.Sub, 403, "subject_not_permitted", "a magi1. token renews only a runner or inference machine, not %q", m.Sub)
		}
		c = token.Claims{Sub: m.Sub, Name: m.Name, Iat: m.Iat, Exp: m.Exp}
	} else {
		aud, err := peekAudience(req.SubjectToken)
		if err != nil {
			return api.ExchangeResponse{}, s.refuse("", 401, "credential_invalid", "%v", err)
		}
		if aud != Audience {
			return api.ExchangeResponse{}, s.refuse("", 400, "credential_type_unsupported", "the subject_token is a token of the audience %q, not a credential of %s", aud, Audience)
		}
		c, err = token.Verify(req.SubjectToken, token.Config{Alg: token.MLDSA44, Issuer: s.cfg.PublicURL, Audience: Audience,
			Keys: s.mldsaKeys(), Now: s.now})
		if err != nil {
			return api.ExchangeResponse{}, s.refuse("", 401, "credential_invalid", "%v", err)
		}
		// The leeway of verifiers (section 4.4) is not a longer life: an
		// expired credential gives nothing.
		if c.Exp*1000 <= nowMs {
			return api.ExchangeResponse{}, s.refuse(c.Sub, 401, "credential_invalid", "the credential expired")
		}
	}

	// Rule 2: the subject is not stopped; the session of a person is
	// active.
	person := strings.HasPrefix(c.Sub, "user:")
	var rec store.Subject
	var sess store.Session
	var err error
	if person {
		if c.Sid == "" {
			return api.ExchangeResponse{}, s.refuse(c.Sub, 401, "credential_invalid", "a person's credential has no sid")
		}
		sess, err = s.cfg.DB.GetSession(ctx, c.Sid)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return api.ExchangeResponse{}, err
		}
		if err != nil || sess.Subject != c.Sub {
			return api.ExchangeResponse{}, s.refuse(c.Sub, 401, "credential_invalid", "unknown session")
		}
		if !sess.Active(nowMs) {
			return api.ExchangeResponse{}, s.refuse(c.Sub, 403, "session_ended", "the session of the credential has ended")
		}
	} else {
		rec, err = s.cfg.DB.GetSubject(ctx, c.Sub)
		if errors.Is(err, store.ErrNotFound) {
			return api.ExchangeResponse{}, s.refuse(c.Sub, 403, "subject_not_permitted", "%s has no identity record", c.Sub)
		}
		if err != nil {
			return api.ExchangeResponse{}, err
		}
		// A magi1. token renews only a machine that import-magi made. Its
		// stop time, also the one of Magi, applies as to a credential.
		if legacy && (rec.Class != store.ClassMachine || rec.CreatedBy != store.ImportedFromMagi) {
			return api.ExchangeResponse{}, s.refuse(c.Sub, 403, "subject_not_permitted", "%s is not a machine imported from Magi; a magi1. token does not renew it", c.Sub)
		}
		if rec.StoppedMs != nil && c.Iat*1000 < *rec.StoppedMs {
			return api.ExchangeResponse{}, s.refuse(c.Sub, 403, "subject_stopped", "%s is stopped", c.Sub)
		}
	}

	// Rule 3: the audience exists, and the subject is permitted in it.
	a, err := s.cfg.DB.GetAudience(ctx, req.Audience)
	if errors.Is(err, store.ErrNotFound) {
		return api.ExchangeResponse{}, s.refuse(c.Sub, 404, "unknown_audience", "%q is not an audience", req.Audience)
	}
	if err != nil {
		return api.ExchangeResponse{}, err
	}
	renewal := a.Name == Audience
	raw, permitted, err := s.permittedScopes(ctx, c.Sub, a.Name)
	if err != nil {
		return api.ExchangeResponse{}, err
	}
	// A renewal needs no role in linkchain: it gives a credential, and a
	// credential carries no scopes.
	if !renewal {
		if person {
			domain := c.Sub[strings.LastIndex(c.Sub, "@")+1:]
			if !slices.Contains(a.AllowedDomains, domain) {
				return api.ExchangeResponse{}, s.refuse(c.Sub, 403, "subject_not_permitted", "people of %s cannot get a token of %s", domain, a.Name)
			}
		}
		// A role that maps to no scopes is a role of the audience: its
		// token has an empty scope.
		if len(raw) == 0 {
			ok, err := s.cfg.DB.HasAudienceRole(ctx, c.Sub, a.Name)
			if err != nil {
				return api.ExchangeResponse{}, err
			}
			if !ok {
				return api.ExchangeResponse{}, s.refuse(c.Sub, 403, "subject_not_permitted", "%s has no role of the audience %s", c.Sub, a.Name)
			}
		}
	}
	if renewal && !person && rec.Class != store.ClassMachine {
		return api.ExchangeResponse{}, s.refuse(c.Sub, 403, "subject_not_permitted", "a %s credential does not renew; an admin mints a new one", rec.Class)
	}

	// Rule 4: the requested scopes must be permitted. With none, all
	// permitted scopes.
	scopes := permitted
	if len(req.Scope) > 0 {
		scopes = dedupe(req.Scope)
		var missing []string
		for _, sc := range scopes {
			if !slices.Contains(permitted, sc) {
				missing = append(missing, sc)
			}
		}
		if len(missing) > 0 {
			s.log().Warn("exchange refused", "code", "scope_not_allowed", "sub", c.Sub)
			e := rpc.Denied("scope_not_allowed: %s cannot get these scopes of %s: %s", c.Sub, a.Name, strings.Join(missing, " "))
			e.MissingScopes = missing
			return api.ExchangeResponse{}, e
		}
	}

	if renewal {
		return s.renew(ctx, c, rec, now, legacy)
	}

	// Rule 5: exp is the earliest of now + max_ttl of the audience, the exp
	// of the credential, and the session end. Rule 6: the session end does
	// not move.
	expMs := min(nowMs+a.MaxTTLMs, c.Exp*1000)
	if person {
		expMs = min(expMs, sess.IdleEndMs, sess.MaxEndMs)
	}
	exp := expMs / 1000
	if exp <= now.Unix() {
		return api.ExchangeResponse{}, s.refuse(c.Sub, 401, "credential_invalid", "the credential or its session ends within one second")
	}
	k, err := s.signingKey(a)
	if err != nil {
		return api.ExchangeResponse{}, err
	}
	out := token.Claims{Iss: s.cfg.PublicURL, Sub: c.Sub, Aud: a.Name, Scope: strings.Join(scopes, " "), ClientID: a.Name,
		Name: c.Name, Iat: now.Unix(), Exp: exp, Jti: randomJTI()}
	if person {
		out.Sid = c.Sid
	}
	tok, err := s.issue(out, k)
	if err != nil {
		return api.ExchangeResponse{}, err
	}
	return api.ExchangeResponse{Token: tok, Audience: a.Name, Subject: c.Sub, Scope: orEmpty(scopes), ExpiresMs: uint64(exp) * 1000}, nil
}

// renew gives a new credential for a verified credential (section 5.4): a
// machine gets a new life of MachineTTL; a person gets a credential of the
// same session, whose idle end moves, but never past its max end. The
// caller has refused a service. A credential carries no scopes. legacy
// means that the proof was a magi1. token (section 12.3, step 5); its log
// line has the subject, never the token.
func (s *Service) renew(ctx context.Context, c token.Claims, rec store.Subject, now time.Time, legacy bool) (api.ExchangeResponse, error) {
	nowMs := now.UnixMilli()
	strong, err := s.canGetStrong(ctx, c.Sub)
	if err != nil {
		return api.ExchangeResponse{}, err
	}
	out := token.Claims{Iss: s.cfg.PublicURL, Sub: c.Sub, Aud: Audience, ClientID: Audience, Name: c.Name,
		Iat: now.Unix(), Jti: randomJTI()}
	var expMs int64
	class := rec.Class
	if strings.HasPrefix(c.Sub, "user:") {
		class = "person"
		sess, err := s.cfg.DB.TouchSession(ctx, c.Sid, nowMs+s.cfg.SessionIdle.Milliseconds(), nowMs)
		if errors.Is(err, store.ErrNotFound) {
			return api.ExchangeResponse{}, s.refuse(c.Sub, 403, "session_ended", "the session of the credential has ended")
		}
		if err != nil {
			return api.ExchangeResponse{}, err
		}
		out.Sid = sess.SID
		expMs = min(sess.IdleEndMs, sess.MaxEndMs)
	} else {
		out.Iat = credentialIat(now, rec)
		expMs = nowMs + MachineTTL.Milliseconds()
	}
	if strong && class != store.ClassService {
		expMs = min(expMs, nowMs+StrongTTL.Milliseconds())
	}
	out.Exp = expMs / 1000
	if out.Exp <= out.Iat {
		return api.ExchangeResponse{}, s.refuse(c.Sub, 403, "session_ended", "the session ends within one second")
	}
	tok, err := s.issue(out, s.signing)
	if err != nil {
		return api.ExchangeResponse{}, err
	}
	if legacy {
		s.log().Info("legacy renewal", "sub", c.Sub, "class", class, "exp", out.Exp)
	}
	s.log().Info("credential renewed", "sub", c.Sub, "class", class, "sid", out.Sid, "exp", out.Exp, "strong", strong)
	return api.ExchangeResponse{Token: tok, Audience: Audience, Subject: c.Sub, Scope: []string{}, ExpiresMs: uint64(out.Exp) * 1000}, nil
}

// issue signs c with k and writes the log line of an issued token (section
// 14).
func (s *Service) issue(c token.Claims, k *token.Key) (string, error) {
	tok, err := token.Issue(c, k)
	if err != nil {
		return "", err
	}
	s.log().Info("token issued", "sub", c.Sub, "aud", c.Aud, "jti", c.Jti, "exp", c.Exp, "alg", k.Alg(), "kid", k.KID())
	return tok, nil
}

// credentialIat is the iat of a new credential of a non-user subject: now,
// but never before the stop time of its record. A stop compares iat in
// seconds with the stop time in milliseconds, so a credential minted in the
// same second after a stop needs the next whole second to work.
func credentialIat(now time.Time, rec store.Subject) int64 {
	iat := now.Unix()
	if rec.StoppedMs != nil {
		iat = max(iat, (*rec.StoppedMs+999)/1000)
	}
	return iat
}

// mldsaKeys gives the public ML-DSA-44 keys: the keys of credentials.
func (s *Service) mldsaKeys() []*token.Key {
	var out []*token.Key
	for _, k := range s.cfg.Keys {
		if k.Alg() == token.MLDSA44 {
			out = append(out, k.Public())
		}
	}
	return out
}

// signingKey gives the key that signs for the audience a (section 4.3):
// the active ML-DSA-44 key for an ML-DSA audience, and for an EdDSA
// audience the EdDSA key of that audience that LINKCHAIN_SIGNING_KIDS
// names for it. With no such key, the error is 500 and a log line names the
// audience.
func (s *Service) signingKey(a store.Audience) (*token.Key, error) {
	if a.Alg == token.MLDSA44 {
		return s.signing, nil
	}
	if a.Alg == token.EdDSA {
		if k := s.key(s.cfg.SigningKIDs[a.Name]); k != nil && k.Alg() == token.EdDSA && k.Audience() == a.Name && s.cfg.SigningKIDs[a.Name] != "" {
			return k, nil
		}
	}
	s.log().Error("no signing key for the audience: LINKCHAIN_SIGNING_KIDS names no key of its algorithm for it", "aud", a.Name, "alg", a.Alg)
	return nil, rpc.Errorf(500, "signing_key_missing: linkchain has no %s signing key for the audience %s", a.Alg, a.Name)
}

// permittedScopes gives the scopes that the current roles of subject map to
// in audience: raw as in the role map, and permitted with {owner} replaced
// by the owner slug of subject (section 6.5). A subject with no owner slug
// gets no scope that has {owner}.
func (s *Service) permittedScopes(ctx context.Context, subject, audience string) (raw, permitted []string, err error) {
	raw, err = s.cfg.DB.ScopesFor(ctx, subject, audience)
	if err != nil {
		return nil, nil, err
	}
	slug, err := s.ownerSlug(ctx, subject, raw)
	if err != nil {
		return nil, nil, err
	}
	return raw, expand(raw, slug), nil
}

// ownerSlug gives the owner slug of subject when a scope of raw needs it,
// and "" when the subject has none.
func (s *Service) ownerSlug(ctx context.Context, subject string, raw []string) (string, error) {
	if !slices.ContainsFunc(raw, func(sc string) bool { return strings.Contains(sc, ownerVar) }) {
		return "", nil
	}
	slug, err := s.cfg.DB.OwnerSlug(ctx, subject)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return slug, err
}

// expand replaces {owner} with slug in each scope of raw, and drops the
// scopes with {owner} when slug is "". The result is sorted, each scope one
// time.
func expand(raw []string, slug string) []string {
	out := make([]string, 0, len(raw))
	for _, sc := range raw {
		if strings.Contains(sc, ownerVar) {
			if slug == "" {
				continue
			}
			sc = strings.ReplaceAll(sc, ownerVar, slug)
		}
		out = append(out, sc)
	}
	return dedupe(out)
}

// dedupe gives the strings of list sorted, each one time.
func dedupe(list []string) []string {
	out := slices.Clone(list)
	slices.Sort(out)
	return slices.Compact(out)
}

// canGetStrong reports whether the current roles of subject give a strong
// scope of any audience (section 6.4): a scope of the role map, as it is or
// with {owner} replaced, that is in strong_scopes of its audience.
func (s *Service) canGetStrong(ctx context.Context, subject string) (bool, error) {
	auds, err := s.cfg.DB.ListAudiences(ctx)
	if err != nil {
		return false, err
	}
	for _, a := range auds {
		if len(a.StrongScopes) == 0 {
			continue
		}
		raw, permitted, err := s.permittedScopes(ctx, subject, a.Name)
		if err != nil {
			return false, err
		}
		for _, sc := range slices.Concat(raw, permitted) {
			if slices.Contains(a.StrongScopes, sc) {
				return true, nil
			}
		}
	}
	return false, nil
}

// classOf is the class of the record that mint makes for a subject with no
// record (section 3.2): service for the kind service, machine for runner,
// inference, and bridge.
func classOf(subject string) string {
	if strings.HasPrefix(subject, "service:") {
		return store.ClassService
	}
	return store.ClassMachine
}

// credentialCap is the longest life of a credential of the class (sections
// 4.5 and 6.4).
func credentialCap(class string, strong bool) time.Duration {
	switch {
	case class == store.ClassService:
		return ServiceTTL
	case strong:
		return StrongTTL
	default:
		return MachineTTL
	}
}

// Mint makes a credential for a service, runner, inference, or bridge
// subject (section 5.1), and its identity record when it has none. It
// takes no scopes. Caller: linkchain:admin.
func (s *Service) Mint(ctx context.Context, req api.MintRequest) (api.MintResponse, error) {
	a, err := s.require(ctx, "mint", ScopeAdmin)
	if err != nil {
		return api.MintResponse{}, err
	}
	if strings.HasPrefix(req.Subject, "user:") {
		return api.MintResponse{}, rpc.Invalid("subject: mint refuses user: subjects; a person signs in")
	}
	if !nameRE.MatchString(req.Subject) {
		return api.MintResponse{}, rpc.Invalid("subject: %q is not a service, runner, inference, or bridge subject", req.Subject)
	}
	now := s.now()
	rec, err := s.cfg.DB.GetSubject(ctx, req.Subject)
	created := errors.Is(err, store.ErrNotFound)
	if err != nil && !created {
		return api.MintResponse{}, err
	}
	if created {
		class := classOf(req.Subject)
		rec = store.Subject{Subject: req.Subject, Class: class, Renews: class == store.ClassMachine, CreatedMs: now.UnixMilli(), CreatedBy: a.sub}
	}
	strong, err := s.canGetStrong(ctx, req.Subject)
	if err != nil {
		return api.MintResponse{}, err
	}
	limit := credentialCap(rec.Class, strong)
	if req.TtlMs < uint64(MinMintTTL.Milliseconds()) {
		return api.MintResponse{}, rpc.Invalid("ttl_ms: %d is less than %d (1 minute)", req.TtlMs, MinMintTTL.Milliseconds())
	}
	if req.TtlMs > uint64(limit.Milliseconds()) {
		s.log().Warn("mint refused", "code", "ttl_exceeds_cap", "by", a.sub, "sub", req.Subject)
		why := "class " + rec.Class
		if strong && rec.Class != store.ClassService {
			why += ", and it can get a strong scope"
		}
		return api.MintResponse{}, rpc.Invalid("ttl_exceeds_cap: ttl_ms %d is over the cap %d of %s (%s)", req.TtlMs, limit.Milliseconds(), req.Subject, why)
	}
	if created {
		if rec, err = s.cfg.DB.PutSubject(ctx, rec); err != nil {
			return api.MintResponse{}, err
		}
		s.log().Info("subject created", "by", a.sub, "subject", rec.Subject, "class", rec.Class)
	}
	c := token.Claims{Iss: s.cfg.PublicURL, Sub: req.Subject, Aud: Audience, ClientID: Audience,
		Iat: credentialIat(now, rec), Exp: (now.UnixMilli() + int64(req.TtlMs)) / 1000, Jti: randomJTI()}
	credential, err := s.issue(c, s.signing)
	if err != nil {
		return api.MintResponse{}, err
	}
	s.log().Info("credential minted", "by", a.sub, "subject", req.Subject, "class", rec.Class, "exp", c.Exp)
	return api.MintResponse{Credential: credential, Subject: req.Subject, ExpiresMs: uint64(c.Exp) * 1000}, nil
}

// StopSubject sets the stop time of a subject (section 5.6). No credential
// of it issued before the stop renews or exchanges. For a person, all
// sessions end. Caller: linkchain:admin.
func (s *Service) StopSubject(ctx context.Context, req api.StopSubjectRequest) (api.SubjectState, error) {
	a, err := s.require(ctx, "stop-subject", ScopeAdmin)
	if err != nil {
		return api.SubjectState{}, err
	}
	if !validSubject(req.Subject) {
		return api.SubjectState{}, rpc.Invalid("subject: %q is not %s", req.Subject, subjectGrammar)
	}
	nowMs := s.now().UnixMilli()
	err = s.cfg.DB.StopSubject(ctx, req.Subject, nowMs)
	if errors.Is(err, store.ErrNotFound) {
		return api.SubjectState{}, rpc.NotFound("subject: %s has no identity record", req.Subject)
	}
	if err != nil {
		return api.SubjectState{}, err
	}
	s.log().Info("subject stopped", "by", a.sub, "subject", req.Subject, "stopped_ms", nowMs)
	return api.SubjectState{Subject: req.Subject, StoppedMs: ptr(uint64(nowMs))}, nil
}

// StartSubject ends the stop of a subject. A person has no stop record:
// stop-subject ended the sessions, and a new sign-in works. Caller:
// linkchain:admin.
func (s *Service) StartSubject(ctx context.Context, req api.StartSubjectRequest) (api.SubjectState, error) {
	a, err := s.require(ctx, "start-subject", ScopeAdmin)
	if err != nil {
		return api.SubjectState{}, err
	}
	if !validSubject(req.Subject) {
		return api.SubjectState{}, rpc.Invalid("subject: %q is not %s", req.Subject, subjectGrammar)
	}
	if !strings.HasPrefix(req.Subject, "user:") {
		err = s.cfg.DB.StartSubject(ctx, req.Subject)
		if errors.Is(err, store.ErrNotFound) {
			return api.SubjectState{}, rpc.NotFound("subject: %s has no identity record", req.Subject)
		}
		if err != nil {
			return api.SubjectState{}, err
		}
	}
	s.log().Info("subject started", "by", a.sub, "subject", req.Subject)
	return api.SubjectState{Subject: req.Subject}, nil
}
