package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"github.com/jackc/pgx/v5"
)

// Login statuses.
const (
	LoginPending    = "pending"    // created; start link not used
	LoginStarted    = "started"    // browser bound by its cookie; at LinkKeys
	LoginCompleting = "completing" // callback taken; checks run
	LoginComplete   = "complete"   // verified; credential not yet taken
	LoginDelivered  = "delivered"  // credential taken by the poller
	LoginFailed     = "failed"
)

// Hash gives the stored form of a secret: hex SHA-256. linkchain keeps only
// hashes of login_id, the start token, lk_state, the cookie, and the poll
// code (section 8.1).
func Hash(secret string) string {
	s := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(s[:])
}

// Login is a pending sign-in. An empty hash, subject, or LinkKeys field is
// not set yet. The credential is not part of it: only TakeCredential gives
// it, one time.
type Login struct {
	LoginHash  string
	StartHash  string
	StateHash  string // lk_state
	CookieHash string
	CodeHash   string // the one-time code of poll-login
	Client     string // an audience name
	ReturnURL  string
	Status     string
	Subject    string
	CreatedMs  int64
	ExpiresMs  int64
	// Identity is the identity hint of begin-login; empty when the browser
	// gives the identity at the start. From the start on, it is the
	// identity of the LinkKeys request ("user@domain" or "domain").
	Identity string
	// ChooseIdentity is choose_identity of begin-login: the start page
	// shows an empty identity field and does not use the remembered
	// identity of the browser.
	ChooseIdentity bool
	// The LinkKeys request of the start: the identity domain that it
	// selected, its nonce, and the IDP browser base. The callback verifies
	// the assertion with them. The callback URL of the request is not
	// kept: it has lk_state.
	Domain  string
	Nonce   string
	APIBase string
	SID     string // the session of the sign-in
	// CredentialKey is the ML-KEM-768 encapsulation key of begin-login, in
	// base64url without padding; empty when begin-login had none. poll-login
	// seals the credential to it. It leaves the database when the login is
	// delivered, fails, or expires.
	CredentialKey string
}

// LoginChange gives the fields that MarkLogin sets. An empty field does not
// change.
type LoginChange struct {
	StateHash  string
	CookieHash string
	CodeHash   string
	Subject    string
	Credential string
	Domain     string
	Nonce      string
	APIBase    string
	SID        string
	Identity   string
}

const loginCols = `login_hash, start_hash, COALESCE(state_hash, ''), COALESCE(cookie_hash, ''),
  COALESCE(code_hash, ''), client, return_url, status, COALESCE(subject, ''), created_ms, expires_ms,
  identity, COALESCE(domain, ''), COALESCE(nonce, ''), COALESCE(api_base, ''), COALESCE(sid, ''),
  COALESCE(credential_key, ''), choose_identity`

func scanLogin(row pgx.Row) (Login, error) {
	var l Login
	err := row.Scan(&l.LoginHash, &l.StartHash, &l.StateHash, &l.CookieHash, &l.CodeHash,
		&l.Client, &l.ReturnURL, &l.Status, &l.Subject, &l.CreatedMs, &l.ExpiresMs,
		&l.Identity, &l.Domain, &l.Nonce, &l.APIBase, &l.SID, &l.CredentialKey, &l.ChooseIdentity)
	return l, notFound(err)
}

// CreateLogin inserts l. Its empty hashes, subject, LinkKeys fields, and
// credential key are stored as not set. A hash that exists gives ErrConflict.
func (db *DB) CreateLogin(ctx context.Context, l Login) error {
	_, err := db.pool.Exec(ctx, `INSERT INTO logins (login_hash, start_hash, state_hash, cookie_hash, code_hash,
	  client, return_url, status, subject, created_ms, expires_ms,
	  identity, domain, nonce, api_base, sid, credential_key, choose_identity)
	  VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), NULLIF($5, ''), $6, $7, $8, NULLIF($9, ''), $10, $11,
	    $12, NULLIF($13, ''), NULLIF($14, ''), NULLIF($15, ''), NULLIF($16, ''), NULLIF($17, ''), $18)`,
		l.LoginHash, l.StartHash, l.StateHash, l.CookieHash, l.CodeHash,
		l.Client, l.ReturnURL, l.Status, l.Subject, l.CreatedMs, l.ExpiresMs,
		l.Identity, l.Domain, l.Nonce, l.APIBase, l.SID, l.CredentialKey, l.ChooseIdentity)
	return conflict(err)
}

func (db *DB) loginBy(ctx context.Context, col, hash string) (Login, error) {
	return scanLogin(db.pool.QueryRow(ctx, `SELECT `+loginCols+` FROM logins WHERE `+col+` = $1`, hash))
}

// LoginByID gives the login whose login_id has the hash h.
func (db *DB) LoginByID(ctx context.Context, h string) (Login, error) {
	return db.loginBy(ctx, "login_hash", h)
}

// LoginByStart gives the login whose start token has the hash h.
func (db *DB) LoginByStart(ctx context.Context, h string) (Login, error) {
	return db.loginBy(ctx, "start_hash", h)
}

// LoginByState gives the login whose lk_state has the hash h.
func (db *DB) LoginByState(ctx context.Context, h string) (Login, error) {
	return db.loginBy(ctx, "state_hash", h)
}

// LoginByCookie gives the login whose browser cookie has the hash h.
func (db *DB) LoginByCookie(ctx context.Context, h string) (Login, error) {
	return db.loginBy(ctx, "cookie_hash", h)
}

// MarkLogin moves the login loginHash from the status from to the status
// to, and sets the non-empty fields of c. It succeeds one time for each
// from: a login in another status gives ErrNotFound. A hash that another
// login has gives ErrConflict. A move to LoginFailed removes the
// credential and the credential key from the database. It gives the login
// after the change.
func (db *DB) MarkLogin(ctx context.Context, loginHash, from, to string, c LoginChange) (Login, error) {
	l, err := scanLogin(db.pool.QueryRow(ctx, `UPDATE logins SET status = $3,
	  state_hash = COALESCE(NULLIF($4, ''), state_hash),
	  cookie_hash = COALESCE(NULLIF($5, ''), cookie_hash),
	  code_hash = COALESCE(NULLIF($6, ''), code_hash),
	  subject = COALESCE(NULLIF($7, ''), subject),
	  credential = CASE WHEN $3 = '`+LoginFailed+`' THEN NULL ELSE COALESCE(NULLIF($8, ''), credential) END,
	  domain = COALESCE(NULLIF($9, ''), domain),
	  nonce = COALESCE(NULLIF($10, ''), nonce),
	  api_base = COALESCE(NULLIF($11, ''), api_base),
	  sid = COALESCE(NULLIF($12, ''), sid),
	  identity = COALESCE(NULLIF($13, ''), identity),
	  credential_key = CASE WHEN $3 = '`+LoginFailed+`' THEN NULL ELSE credential_key END
	  WHERE login_hash = $1 AND status = $2
	  RETURNING `+loginCols, loginHash, from, to, c.StateHash, c.CookieHash, c.CodeHash, c.Subject, c.Credential,
		c.Domain, c.Nonce, c.APIBase, c.SID, c.Identity))
	return l, conflict(err)
}

// TakeCredential gives the credential of the complete login loginHash when
// codeHash is the hash of its poll code, and moves the login to delivered.
// The credential and the credential key leave the database. A second take,
// a wrong code, or a login that is not complete gives ErrNotFound.
func (db *DB) TakeCredential(ctx context.Context, loginHash, codeHash string) (string, error) {
	var credential string
	err := db.pool.QueryRow(ctx, `WITH taken AS (
	    SELECT login_hash, credential FROM logins
	    WHERE login_hash = $1 AND status = $3 AND code_hash = $2 AND credential IS NOT NULL
	    FOR UPDATE)
	  UPDATE logins l SET status = $4, credential = NULL, credential_key = NULL FROM taken
	  WHERE l.login_hash = taken.login_hash AND l.status = $3 AND l.credential IS NOT NULL
	  RETURNING taken.credential`, loginHash, codeHash, LoginComplete, LoginDelivered).Scan(&credential)
	return credential, notFound(err)
}

// ExpireLogin removes the credential key of the login loginHash when the
// login expired at nowMs (expires_ms not after nowMs). Its status and other
// fields do not change. A login that did not expire, or that has no
// credential key, does not change.
func (db *DB) ExpireLogin(ctx context.Context, loginHash string, nowMs int64) error {
	_, err := db.pool.Exec(ctx, `UPDATE logins SET credential_key = NULL
	  WHERE login_hash = $1 AND expires_ms <= $2 AND credential_key IS NOT NULL`, loginHash, nowMs)
	return err
}
