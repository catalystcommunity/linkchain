package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/token"
)

// principal is the caller of an operation: the verified claims of its
// token.
type principal struct {
	claims token.Claims
	raw    string
}

func (p *principal) Subject() string { return p.claims.Sub }
func (p *principal) Token() string   { return p.raw }

// callerClaims gives the verified claims of the caller.
func callerClaims(ctx context.Context) (token.Claims, error) {
	p, err := rpc.Caller(ctx)
	if err != nil {
		return token.Claims{}, err
	}
	pr, ok := p.(*principal)
	if !ok {
		return token.Claims{}, rpc.Errorf(401, "credential_invalid: unknown caller")
	}
	return pr.claims, nil
}

// verifier is the rpc.Verifier of linkchain.
type verifier struct{ s *Service }

func (v verifier) Verify(raw string) (rpc.Principal, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := v.s.verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	return &principal{claims: c, raw: raw}, nil
}

// verify checks a token of any audience by the rules of section 4.4, with
// the issuer LINKCHAIN_PUBLIC_URL, the audience of the token, and the keys
// of the algorithm of that audience. A person's credential (aud linkchain)
// also needs an active session. The error text starts with the code of
// section 5.5. It never has the token.
func (s *Service) verify(ctx context.Context, raw string) (token.Claims, error) {
	aud, err := peekAudience(raw)
	if err != nil {
		return token.Claims{}, fmt.Errorf("credential_invalid: %w", err)
	}
	cfg := token.Config{Alg: token.MLDSA44, Issuer: s.cfg.PublicURL, Audience: aud, Now: s.now}
	if aud != Audience {
		a, err := s.cfg.DB.GetAudience(ctx, aud)
		if errors.Is(err, store.ErrNotFound) {
			return token.Claims{}, fmt.Errorf("credential_invalid: unknown audience %q", aud)
		}
		if err != nil {
			return token.Claims{}, fmt.Errorf("credential_invalid: audience %q: %w", aud, err)
		}
		cfg.Alg = a.Alg
	}
	cfg.Keys = s.audienceKeys(aud, cfg.Alg)
	c, err := token.Verify(raw, cfg)
	if err != nil {
		return token.Claims{}, fmt.Errorf("credential_invalid: %w", err)
	}
	if aud == Audience && strings.HasPrefix(c.Sub, "user:") {
		if c.Sid == "" {
			return token.Claims{}, errors.New("credential_invalid: a person's credential has no sid")
		}
		sess, err := s.cfg.DB.GetSession(ctx, c.Sid)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return token.Claims{}, fmt.Errorf("credential_invalid: session: %w", err)
		}
		if err != nil || sess.Subject != c.Sub {
			return token.Claims{}, errors.New("credential_invalid: unknown session")
		}
		if !sess.Active(s.now().UnixMilli()) {
			return token.Claims{}, errors.New("session_ended: the session of the credential has ended")
		}
	}
	return c, nil
}

// audienceKeys gives the public keys of the audience aud of the algorithm
// alg (section 4.3): for ML-DSA-44 all ML-DSA-44 keys, which sign for all
// ML-DSA audiences; for EdDSA every EdDSA key whose linkchain_aud is aud,
// the active one and the earlier ones, so a token of an earlier key still
// verifies after a rotation. The server's verifier and the JWKS of the
// audience use the same keys.
func (s *Service) audienceKeys(aud, alg string) []*token.Key {
	var out []*token.Key
	for _, k := range s.cfg.Keys {
		if k.Alg() == alg && (alg == token.MLDSA44 || k.Audience() == aud) {
			out = append(out, k.Public())
		}
	}
	return out
}

// peeked are claims read before the signature is checked.
type peeked struct {
	Aud any   `json:"aud"`
	Exp int64 `json:"exp"`
}

// peekClaims reads the claims of a token without a check of its signature.
func peekClaims(raw string) (peeked, error) {
	var c peeked
	if len(raw) > token.MaxLen {
		return c, token.ErrTooLong
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return c, token.ErrMalformed
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c, token.ErrMalformed
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, token.ErrMalformed
	}
	return c, nil
}

// peekAudience reads aud from a token before its signature is checked,
// only to choose the keys; token.Verify checks aud again.
func peekAudience(raw string) (string, error) {
	c, err := peekClaims(raw)
	if err != nil {
		return "", err
	}
	aud, ok := c.Aud.(string)
	if !ok {
		return "", fmt.Errorf("%w: aud must be one string", token.ErrAudience)
	}
	return aud, nil
}
