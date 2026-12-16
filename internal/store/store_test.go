package store

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	alice = "user:0190d2c1-0000-7000-8000-000000000001@example.local"
	bob   = "user:0190d2c1-0000-7000-8000-000000000002@example.local"
	magi  = "service:magi"
	runA  = "runner:a"
)

func ptr(v int64) *int64 { return &v }

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != code {
		t.Fatalf("err = %v, want SQLSTATE %s", err, code)
	}
}

func TestSubjects(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()

	if _, err := db.GetSubject(ctx, runA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get of a missing subject: %v", err)
	}
	put, err := db.PutSubject(ctx, Subject{Subject: runA, Class: ClassMachine, Renews: true, CreatedMs: 100, CreatedBy: alice})
	if err != nil {
		t.Fatal(err)
	}
	want := Subject{Subject: runA, Class: ClassMachine, Renews: true, CreatedMs: 100, CreatedBy: alice}
	if !reflect.DeepEqual(put, want) {
		t.Fatalf("put = %+v, want %+v", put, want)
	}
	got, err := db.GetSubject(ctx, runA)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("get = %+v, %v; want %+v", got, err, want)
	}

	if err := db.StopSubject(ctx, runA, 500); err != nil {
		t.Fatal(err)
	}
	got, _ = db.GetSubject(ctx, runA)
	if got.StoppedMs == nil || *got.StoppedMs != 500 {
		t.Fatalf("stopped_ms after stop = %v, want 500", got.StoppedMs)
	}
	// A put of a record that exists keeps the stop time and created_*.
	put, err = db.PutSubject(ctx, Subject{Subject: runA, Class: ClassMachine, Renews: true, CreatedMs: 900, CreatedBy: bob})
	if err != nil {
		t.Fatal(err)
	}
	if put.StoppedMs == nil || *put.StoppedMs != 500 || put.CreatedMs != 100 || put.CreatedBy != alice {
		t.Fatalf("put of an existing record = %+v", put)
	}
	if err := db.StartSubject(ctx, runA); err != nil {
		t.Fatal(err)
	}
	got, _ = db.GetSubject(ctx, runA)
	if got.StoppedMs != nil {
		t.Fatalf("stopped_ms after start = %v, want none", *got.StoppedMs)
	}

	if err := db.StopSubject(ctx, "runner:none", 500); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stop of a missing subject: %v", err)
	}
	if err := db.StartSubject(ctx, "runner:none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("start of a missing subject: %v", err)
	}

	// The record CHECKs: class, renews of the class, no user subjects.
	for _, s := range []Subject{
		{Subject: "runner:b", Class: "person", Renews: false},
		{Subject: "runner:b", Class: ClassService, Renews: true},
		{Subject: "runner:b", Class: ClassMachine, Renews: false},
		{Subject: alice, Class: ClassService, Renews: false},
	} {
		_, err := db.PutSubject(ctx, s)
		wantCode(t, err, "23514")
	}
}

// Stop of a person ends all of their sessions; the sessions of others stay.
func TestStopPersonEndsSessions(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	for _, s := range []Session{
		{SID: "s1", Subject: alice, StartedMs: 0, IdleEndMs: 1000, MaxEndMs: 5000},
		{SID: "s2", Subject: alice, StartedMs: 0, IdleEndMs: 1000, MaxEndMs: 5000},
		{SID: "s3", Subject: bob, StartedMs: 0, IdleEndMs: 1000, MaxEndMs: 5000},
	} {
		if err := db.CreateSession(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.StopSubject(ctx, alice, 10); err != nil {
		t.Fatal(err)
	}
	for sid, ended := range map[string]bool{"s1": true, "s2": true, "s3": false} {
		s, err := db.GetSession(ctx, sid)
		if err != nil {
			t.Fatal(err)
		}
		if (s.EndedMs != nil) != ended || (ended && *s.EndedMs != 10) {
			t.Errorf("session %s: ended_ms = %v, want ended %v at 10", sid, s.EndedMs, ended)
		}
	}
}

func TestSessions(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	s := Session{SID: "sid-1", Subject: alice, Name: "Alice", StartedMs: 1000, IdleEndMs: 2000, MaxEndMs: 10000}
	if err := db.CreateSession(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSession(ctx, s); !errors.Is(err, ErrConflict) {
		t.Fatalf("second create of one sid: %v, want ErrConflict", err)
	}
	got, err := db.GetSession(ctx, "sid-1")
	if err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("get = %+v, %v; want %+v", got, err, s)
	}
	if !got.Active(1500) || got.Active(2000) {
		t.Fatalf("Active: %v at 1500, %v at 2000", got.Active(1500), got.Active(2000))
	}
	if _, err := db.GetSession(ctx, "sid-none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get of a missing session: %v", err)
	}
	// Sessions are for people: a session of a service is refused.
	wantCode(t, db.CreateSession(ctx, Session{SID: "sid-svc", Subject: magi, IdleEndMs: 1, MaxEndMs: 1}), "23514")

	if err := db.EndSession(ctx, "sid-1", 1700); err != nil {
		t.Fatal(err)
	}
	if err := db.EndSession(ctx, "sid-1", 1800); err != nil {
		t.Fatal(err)
	}
	got, _ = db.GetSession(ctx, "sid-1")
	if got.EndedMs == nil || *got.EndedMs != 1700 || got.Active(1750) {
		t.Fatalf("after end: %+v", got)
	}
	if err := db.EndSession(ctx, "sid-none", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("end of a missing session: %v", err)
	}
	// A session that ended does not move.
	if _, err := db.TouchSession(ctx, "sid-1", 5000, 1750); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touch of an ended session: %v", err)
	}
}

// A touch moves the idle end, but never past max_end_ms; a session after
// its idle end or its max end does not move.
func TestTouchSessionNeverPassesMax(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if err := db.CreateSession(ctx, Session{SID: "t", Subject: alice, StartedMs: 0, IdleEndMs: 1000, MaxEndMs: 3000}); err != nil {
		t.Fatal(err)
	}
	s, err := db.TouchSession(ctx, "t", 2000, 500)
	if err != nil || s.IdleEndMs != 2000 || s.MaxEndMs != 3000 {
		t.Fatalf("touch within max = %+v, %v; want idle end 2000", s, err)
	}
	s, err = db.TouchSession(ctx, "t", 9000, 1500)
	if err != nil || s.IdleEndMs != 3000 {
		t.Fatalf("touch past max = %+v, %v; want idle end 3000", s, err)
	}
	got, _ := db.GetSession(ctx, "t")
	if got.IdleEndMs != 3000 || got.MaxEndMs != 3000 {
		t.Fatalf("stored session = %+v, want idle end 3000 and max end 3000", got)
	}
	if _, err := db.TouchSession(ctx, "t", 9000, 3000); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touch at max end: %v, want ErrNotFound", err)
	}
	if _, err := db.TouchSession(ctx, "none", 9000, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touch of a missing session: %v", err)
	}
	// The table refuses an idle end past the max end.
	wantCode(t, db.CreateSession(ctx, Session{SID: "bad", Subject: alice, IdleEndMs: 4000, MaxEndMs: 3000}), "23514")
}

func TestEndSubjectSessions(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	for _, s := range []Session{
		{SID: "a1", Subject: alice, IdleEndMs: 10, MaxEndMs: 10},
		{SID: "a2", Subject: alice, IdleEndMs: 10, MaxEndMs: 10},
		{SID: "a3", Subject: alice, IdleEndMs: 10, MaxEndMs: 10, EndedMs: ptr(3)},
		{SID: "b1", Subject: bob, IdleEndMs: 10, MaxEndMs: 10},
	} {
		if err := db.CreateSession(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	n, err := db.EndSubjectSessions(ctx, alice, 7)
	if err != nil || n != 2 {
		t.Fatalf("ended %d, %v; want 2", n, err)
	}
	for sid, want := range map[string]*int64{"a1": ptr(7), "a2": ptr(7), "a3": ptr(3), "b1": nil} {
		s, _ := db.GetSession(ctx, sid)
		if (s.EndedMs == nil) != (want == nil) || (want != nil && *s.EndedMs != *want) {
			t.Errorf("session %s: ended_ms = %v, want %v", sid, s.EndedMs, want)
		}
	}
}

// ListUsers gives each person one time, newest sign-in first, with the
// name of the newest session that has one, and at most limit of them.
func TestListUsers(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	carol := "user:0190d2c1-0000-7000-8000-000000000003@example.local"
	for _, s := range []Session{
		{SID: "a1", Subject: alice, Name: "Alice Old", StartedMs: 10, IdleEndMs: 100, MaxEndMs: 100},
		{SID: "a2", Subject: alice, Name: "Alice", StartedMs: 20, IdleEndMs: 100, MaxEndMs: 100},
		{SID: "a3", Subject: alice, StartedMs: 30, IdleEndMs: 100, MaxEndMs: 100, EndedMs: ptr(40)},
		{SID: "b1", Subject: bob, StartedMs: 50, IdleEndMs: 100, MaxEndMs: 100},
		{SID: "c1", Subject: carol, Name: "Carol", StartedMs: 5, IdleEndMs: 100, MaxEndMs: 100},
	} {
		if err := db.CreateSession(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	got, err := db.ListUsers(ctx, 10)
	want := []KnownUser{{bob, 50, ""}, {alice, 30, "Alice"}, {carol, 5, "Carol"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("ListUsers = %+v, %v; want %+v", got, err, want)
	}
	got, err = db.ListUsers(ctx, 2)
	if err != nil || !reflect.DeepEqual(got, want[:2]) {
		t.Fatalf("ListUsers(2) = %+v, %v; want %+v", got, err, want[:2])
	}
}

func newLogin() Login {
	return Login{
		LoginHash: Hash("login-id"),
		StartHash: Hash("start-token"),
		Client:    "linkchain",
		ReturnURL: "https://app.example.local/done",
		Status:    LoginPending,
		CreatedMs: 100,
		ExpiresMs: 700,
	}
}

func TestLogins(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	l := newLogin()
	if err := db.CreateLogin(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateLogin(ctx, l); !errors.Is(err, ErrConflict) {
		t.Fatalf("second create: %v, want ErrConflict", err)
	}
	got, err := db.LoginByID(ctx, Hash("login-id"))
	if err != nil || !reflect.DeepEqual(got, l) {
		t.Fatalf("by id = %+v, %v; want %+v", got, err, l)
	}
	if got, err := db.LoginByStart(ctx, Hash("start-token")); err != nil || got.LoginHash != l.LoginHash {
		t.Fatalf("by start = %+v, %v", got, err)
	}
	// Not set yet: no login has an empty state or cookie hash.
	if _, err := db.LoginByState(ctx, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("by empty state: %v", err)
	}
	if _, err := db.LoginByCookie(ctx, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("by empty cookie: %v", err)
	}

	// The start binds the browser cookie and the lk_state; it succeeds once.
	got, err = db.MarkLogin(ctx, l.LoginHash, LoginPending, LoginStarted,
		LoginChange{CookieHash: Hash("cookie"), StateHash: Hash("lk-state")})
	if err != nil || got.Status != LoginStarted || got.CookieHash != Hash("cookie") || got.StateHash != Hash("lk-state") {
		t.Fatalf("mark started = %+v, %v", got, err)
	}
	if _, err := db.MarkLogin(ctx, l.LoginHash, LoginPending, LoginStarted, LoginChange{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second mark from pending: %v, want ErrNotFound", err)
	}
	for name, by := range map[string]func(context.Context, string) (Login, error){
		"id": db.LoginByID, "start": db.LoginByStart, "state": db.LoginByState, "cookie": db.LoginByCookie,
	} {
		h := map[string]string{"id": Hash("login-id"), "start": Hash("start-token"), "state": Hash("lk-state"), "cookie": Hash("cookie")}[name]
		got, err := by(ctx, h)
		if err != nil || got.LoginHash != l.LoginHash || got.Status != LoginStarted {
			t.Errorf("by %s = %+v, %v", name, got, err)
		}
		if _, err := by(ctx, Hash("other")); !errors.Is(err, ErrNotFound) {
			t.Errorf("by %s of an unknown hash: %v", name, err)
		}
	}
	// A field that is empty in the change stays.
	got, err = db.MarkLogin(ctx, l.LoginHash, LoginStarted, LoginCompleting, LoginChange{})
	if err != nil || got.CookieHash != Hash("cookie") || got.StateHash != Hash("lk-state") {
		t.Fatalf("mark completing = %+v, %v", got, err)
	}
	// A bad status is refused.
	_, err = db.MarkLogin(ctx, l.LoginHash, LoginCompleting, "done", LoginChange{})
	wantCode(t, err, "23514")
	// A hash of another login is a conflict.
	other := newLogin()
	other.LoginHash, other.StartHash = Hash("login-2"), Hash("start-2")
	if err := db.CreateLogin(ctx, other); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkLogin(ctx, other.LoginHash, LoginPending, LoginStarted, LoginChange{CookieHash: Hash("cookie")}); !errors.Is(err, ErrConflict) {
		t.Fatalf("mark with the cookie of another login: %v, want ErrConflict", err)
	}
}

// The credential comes one time, with the right code; a second take gets
// nothing, and the credential leaves the database.
func TestTakeCredentialOnce(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	l := newLogin()
	if err := db.CreateLogin(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TakeCredential(ctx, l.LoginHash, Hash("code")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("take before complete: %v, want ErrNotFound", err)
	}
	for _, step := range []struct{ from, to string }{{LoginPending, LoginStarted}, {LoginStarted, LoginCompleting}} {
		if _, err := db.MarkLogin(ctx, l.LoginHash, step.from, step.to, LoginChange{}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := db.MarkLogin(ctx, l.LoginHash, LoginCompleting, LoginComplete,
		LoginChange{Subject: alice, Credential: "the-credential", CodeHash: Hash("code")})
	if err != nil || got.Subject != alice || got.CodeHash != Hash("code") {
		t.Fatalf("mark complete = %+v, %v", got, err)
	}

	if _, err := db.TakeCredential(ctx, l.LoginHash, Hash("wrong")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("take with a wrong code: %v, want ErrNotFound", err)
	}
	c, err := db.TakeCredential(ctx, l.LoginHash, Hash("code"))
	if err != nil || c != "the-credential" {
		t.Fatalf("first take = %q, %v", c, err)
	}
	c, err = db.TakeCredential(ctx, l.LoginHash, Hash("code"))
	if !errors.Is(err, ErrNotFound) || c != "" {
		t.Fatalf("second take = %q, %v; want nothing", c, err)
	}
	got, _ = db.LoginByID(ctx, l.LoginHash)
	if got.Status != LoginDelivered {
		t.Fatalf("status after take = %q, want delivered", got.Status)
	}
	var stored *string
	if err := db.pool.QueryRow(ctx, "SELECT credential FROM logins WHERE login_hash = $1", l.LoginHash).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != nil {
		t.Fatalf("the credential stays in the database: %q", *stored)
	}
}

// The LinkKeys state of the start and the session of the sign-in are kept
// with the login, and come back by each hash.
func TestLoginFlowState(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	l := newLogin()
	l.Identity = "alice@example.local"
	if err := db.CreateLogin(ctx, l); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoginByID(ctx, l.LoginHash)
	if err != nil || !reflect.DeepEqual(got, l) {
		t.Fatalf("by id = %+v, %v; want %+v", got, err, l)
	}
	start := LoginChange{CookieHash: Hash("cookie"), StateHash: Hash("lk-state"), Domain: "example.local",
		Nonce: "the-nonce", APIBase: "https://idp.example.local/lk"}
	if _, err := db.MarkLogin(ctx, l.LoginHash, LoginPending, LoginStarted, start); err != nil {
		t.Fatal(err)
	}
	got, err = db.LoginByState(ctx, Hash("lk-state"))
	if err != nil || got.Domain != start.Domain || got.Nonce != start.Nonce || got.APIBase != start.APIBase ||
		got.Identity != l.Identity || got.SID != "" {
		t.Fatalf("by state = %+v, %v", got, err)
	}
	got, err = db.MarkLogin(ctx, l.LoginHash, LoginStarted, LoginCompleting, LoginChange{SID: "ses_1"})
	if err != nil || got.SID != "ses_1" || got.Nonce != start.Nonce {
		t.Fatalf("mark completing = %+v, %v", got, err)
	}
}

// MarkLogin sets the identity of the start, and a change without an
// identity keeps it.
func TestLoginStartIdentity(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	l := newLogin()
	if err := db.CreateLogin(ctx, l); err != nil {
		t.Fatal(err)
	}
	got, err := db.MarkLogin(ctx, l.LoginHash, LoginPending, LoginStarted, LoginChange{Identity: "bob@example.local"})
	if err != nil || got.Identity != "bob@example.local" {
		t.Fatalf("mark started = %+v, %v", got, err)
	}
	got, err = db.MarkLogin(ctx, l.LoginHash, LoginStarted, LoginCompleting, LoginChange{})
	if err != nil || got.Identity != "bob@example.local" {
		t.Fatalf("mark completing = %+v, %v", got, err)
	}
}

// choose_identity of begin-login is kept with the login, and stays after a
// change of status. A login without it gives false.
func TestLoginChooseIdentity(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	l := newLogin()
	l.ChooseIdentity = true
	if err := db.CreateLogin(ctx, l); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoginByStart(ctx, l.StartHash)
	if err != nil || !got.ChooseIdentity {
		t.Fatalf("by start = %+v, %v", got, err)
	}
	if got, err = db.MarkLogin(ctx, l.LoginHash, LoginPending, LoginStarted, LoginChange{CookieHash: Hash("cookie")}); err != nil || !got.ChooseIdentity {
		t.Fatalf("mark started = %+v, %v", got, err)
	}
	other := newLogin()
	other.LoginHash, other.StartHash = Hash("login-2"), Hash("start-2")
	if err := db.CreateLogin(ctx, other); err != nil {
		t.Fatal(err)
	}
	if got, err := db.LoginByID(ctx, other.LoginHash); err != nil || got.ChooseIdentity {
		t.Fatalf("by id = %+v, %v", got, err)
	}
}

// A login that fails after it got its credential keeps no credential.
func TestFailedLoginDropsCredential(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	l := newLogin()
	l.Status = LoginComplete
	if err := db.CreateLogin(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkLogin(ctx, l.LoginHash, LoginComplete, LoginComplete,
		LoginChange{Credential: "cred", CodeHash: Hash("code")}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkLogin(ctx, l.LoginHash, LoginComplete, LoginFailed, LoginChange{}); err != nil {
		t.Fatal(err)
	}
	var stored *string
	if err := db.pool.QueryRow(ctx, "SELECT credential FROM logins WHERE login_hash = $1", l.LoginHash).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != nil {
		t.Fatalf("a failed login keeps its credential: %q", *stored)
	}
	if c, err := db.TakeCredential(ctx, l.LoginHash, Hash("code")); !errors.Is(err, ErrNotFound) || c != "" {
		t.Fatalf("take after fail = %q, %v; want nothing", c, err)
	}
}

// The credential key of begin-login stays with the login until the login
// is delivered, fails, or expires; then it leaves the database.
func TestCredentialKeyLeaves(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	storedKey := func(h string) *string {
		t.Helper()
		var k *string
		if err := db.pool.QueryRow(ctx, "SELECT credential_key FROM logins WHERE login_hash = $1", h).Scan(&k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	create := func(id, status string) Login {
		t.Helper()
		l := newLogin()
		l.LoginHash, l.StartHash, l.Status, l.CredentialKey = Hash(id), Hash("start-"+id), status, "the-key-"+id
		if err := db.CreateLogin(ctx, l); err != nil {
			t.Fatal(err)
		}
		got, err := db.LoginByID(ctx, l.LoginHash)
		if err != nil || got.CredentialKey != l.CredentialKey {
			t.Fatalf("by id = %+v, %v; want the key %q", got, err, l.CredentialKey)
		}
		return l
	}

	// A login with no key stores NULL.
	none := newLogin()
	if err := db.CreateLogin(ctx, none); err != nil {
		t.Fatal(err)
	}
	if k := storedKey(none.LoginHash); k != nil {
		t.Fatalf("a login with no key stores %q", *k)
	}

	// Delivered: the take removes the key.
	l := create("delivered", LoginComplete)
	if _, err := db.MarkLogin(ctx, l.LoginHash, LoginComplete, LoginComplete,
		LoginChange{Credential: "cred", CodeHash: Hash("code")}); err != nil {
		t.Fatal(err)
	}
	if k := storedKey(l.LoginHash); k == nil || *k != l.CredentialKey {
		t.Fatalf("a complete login lost its key before the take: %v", k)
	}
	if c, err := db.TakeCredential(ctx, l.LoginHash, Hash("code")); err != nil || c != "cred" {
		t.Fatalf("take = %q, %v", c, err)
	}
	if k := storedKey(l.LoginHash); k != nil {
		t.Fatalf("a delivered login keeps its key %q", *k)
	}

	// Failed: the move to failed removes the key; another move keeps it.
	l = create("failed", LoginPending)
	if _, err := db.MarkLogin(ctx, l.LoginHash, LoginPending, LoginStarted, LoginChange{CookieHash: Hash("c")}); err != nil {
		t.Fatal(err)
	}
	if k := storedKey(l.LoginHash); k == nil || *k != l.CredentialKey {
		t.Fatalf("a started login lost its key: %v", k)
	}
	if _, err := db.MarkLogin(ctx, l.LoginHash, LoginStarted, LoginFailed, LoginChange{}); err != nil {
		t.Fatal(err)
	}
	if k := storedKey(l.LoginHash); k != nil {
		t.Fatalf("a failed login keeps its key %q", *k)
	}

	// Expired: ExpireLogin removes the key at expires_ms, not before, and
	// does not change the status.
	l = create("expired", LoginPending)
	if err := db.ExpireLogin(ctx, l.LoginHash, l.ExpiresMs-1); err != nil {
		t.Fatal(err)
	}
	if k := storedKey(l.LoginHash); k == nil || *k != l.CredentialKey {
		t.Fatalf("ExpireLogin before the expiry removed the key: %v", k)
	}
	if err := db.ExpireLogin(ctx, l.LoginHash, l.ExpiresMs); err != nil {
		t.Fatal(err)
	}
	if k := storedKey(l.LoginHash); k != nil {
		t.Fatalf("an expired login keeps its key %q", *k)
	}
	if got, _ := db.LoginByID(ctx, l.LoginHash); got.Status != LoginPending || got.CredentialKey != "" {
		t.Fatalf("expired login = %+v", got)
	}
}

// Two takes at the same time: exactly one gets the credential.
func TestTakeCredentialConcurrent(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	l := newLogin()
	l.Status = LoginComplete
	if err := db.CreateLogin(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkLogin(ctx, l.LoginHash, LoginComplete, LoginComplete,
		LoginChange{Credential: "cred", CodeHash: Hash("code")}); err != nil {
		t.Fatal(err)
	}
	const n = 8
	results := make(chan string, n)
	for range n {
		go func() {
			c, _ := db.TakeCredential(ctx, l.LoginHash, Hash("code"))
			results <- c
		}()
	}
	got := 0
	for range n {
		if c := <-results; c == "cred" {
			got++
		}
	}
	if got != 1 {
		t.Fatalf("%d takes got the credential, want 1", got)
	}
}

func TestRolesList(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if _, err := db.SetSubjectRoles(ctx, alice, []string{"magi.admin", "household"}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetSubjectRoles(ctx, bob, []string{"household"}, "admin", 2); err != nil {
		t.Fatal(err)
	}
	bySubject, err := db.RolesOfSubject(ctx, alice)
	if err != nil {
		t.Fatal(err)
	}
	want := []RoleAssignment{
		{Subject: alice, Role: "household", GrantedBy: "admin", GrantedMs: 1},
		{Subject: alice, Role: "magi.admin", GrantedBy: "admin", GrantedMs: 1},
	}
	if !reflect.DeepEqual(bySubject, want) {
		t.Fatalf("roles of alice = %+v, want %+v", bySubject, want)
	}
	byRole, err := db.SubjectsOfRole(ctx, "household")
	if err != nil {
		t.Fatal(err)
	}
	want = []RoleAssignment{
		{Subject: alice, Role: "household", GrantedBy: "admin", GrantedMs: 1},
		{Subject: bob, Role: "household", GrantedBy: "admin", GrantedMs: 2},
	}
	if !reflect.DeepEqual(byRole, want) {
		t.Fatalf("subjects of household = %+v, want %+v", byRole, want)
	}
	if none, err := db.RolesOfSubject(ctx, magi); err != nil || len(none) != 0 {
		t.Fatalf("roles of a subject with none = %+v, %v", none, err)
	}
}

// grants gives name -> granted_by@granted_ms of a list of assignments.
func grants[T any](rows []T, key func(T) string, by func(T) (string, int64)) map[string]string {
	out := map[string]string{}
	for _, r := range rows {
		b, ms := by(r)
		out[key(r)] = b + "@" + strconv.FormatInt(ms, 10)
	}
	return out
}

func TestSetSubjectRolesKeepsGrants(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if _, err := db.SetSubjectRoles(ctx, alice, []string{"a", "b"}, "first", 10); err != nil {
		t.Fatal(err)
	}
	out, err := db.SetSubjectRoles(ctx, alice, []string{"b", "c", "c"}, "second", 20)
	if err != nil {
		t.Fatal(err)
	}
	got := grants(out, func(r RoleAssignment) string { return r.Role },
		func(r RoleAssignment) (string, int64) { return r.GrantedBy, r.GrantedMs })
	want := map[string]string{"b": "first@10", "c": "second@20"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("roles = %v, want %v", got, want)
	}
	stored, _ := db.RolesOfSubject(ctx, alice)
	if !reflect.DeepEqual(stored, out) {
		t.Fatalf("stored %+v, returned %+v", stored, out)
	}
	// An empty list removes all roles of the subject.
	out, err = db.SetSubjectRoles(ctx, alice, nil, "third", 30)
	if err != nil || len(out) != 0 {
		t.Fatalf("set to none = %+v, %v", out, err)
	}
}

// GrantRole adds one row and keeps the other roles; a second grant of the
// same role keeps the first row.
func TestGrantRole(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if _, err := db.SetSubjectRoles(ctx, alice, []string{"other"}, "first", 10); err != nil {
		t.Fatal(err)
	}
	r, added, err := db.GrantRole(ctx, alice, "linkchain.admin", "bootstrap", 20)
	if err != nil || !added || r != (RoleAssignment{Subject: alice, Role: "linkchain.admin", GrantedBy: "bootstrap", GrantedMs: 20}) {
		t.Fatalf("grant = %+v, %v, %v", r, added, err)
	}
	r, added, err = db.GrantRole(ctx, alice, "linkchain.admin", "again", 30)
	if err != nil || added || r != (RoleAssignment{Subject: alice, Role: "linkchain.admin", GrantedBy: "bootstrap", GrantedMs: 20}) {
		t.Fatalf("second grant = %+v, %v, %v", r, added, err)
	}
	rs, err := db.RolesOfSubject(ctx, alice)
	if err != nil {
		t.Fatal(err)
	}
	got := grants(rs, func(r RoleAssignment) string { return r.Role },
		func(r RoleAssignment) (string, int64) { return r.GrantedBy, r.GrantedMs })
	if want := map[string]string{"linkchain.admin": "bootstrap@20", "other": "first@10"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("roles = %v, want %v", got, want)
	}
	// The CHECK of the table refuses a bad name.
	_, _, err = db.GrantRole(ctx, "user:alice", "linkchain.admin", "bootstrap", 40)
	wantCode(t, err, "23514")
}

func TestSetRoleSubjectsKeepsGrants(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if _, err := db.SetRoleSubjects(ctx, "household", []string{alice, bob}, "first", 10); err != nil {
		t.Fatal(err)
	}
	// Another role of alice does not change.
	if _, err := db.SetSubjectRoles(ctx, alice, []string{"household", "other"}, "first", 10); err != nil {
		t.Fatal(err)
	}
	out, err := db.SetRoleSubjects(ctx, "household", []string{bob, magi}, "second", 20)
	if err != nil {
		t.Fatal(err)
	}
	got := grants(out, func(r RoleAssignment) string { return r.Subject },
		func(r RoleAssignment) (string, int64) { return r.GrantedBy, r.GrantedMs })
	want := map[string]string{bob: "first@10", magi: "second@20"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("subjects = %v, want %v", got, want)
	}
	rs, _ := db.RolesOfSubject(ctx, alice)
	if len(rs) != 1 || rs[0].Role != "other" {
		t.Fatalf("roles of alice = %+v, want only other", rs)
	}
}

func TestSetRoleScopesKeepsGrants(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if _, err := db.PutAudience(ctx, Audience{Name: "magi", Alg: "ML-DSA-44", MaxTTLMs: 3600000, CreatedBy: "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetRoleScopes(ctx, "magi", "magi.admin", []string{"x:*", "y:read"}, "first", 10); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetRoleScopes(ctx, "magi", "magi.user", []string{"y:read"}, "first", 10); err != nil {
		t.Fatal(err)
	}
	out, err := db.SetRoleScopes(ctx, "magi", "magi.admin", []string{"y:read", "z:write"}, "second", 20)
	if err != nil {
		t.Fatal(err)
	}
	got := grants(out, func(r RoleScope) string { return r.Scope },
		func(r RoleScope) (string, int64) { return r.GrantedBy, r.GrantedMs })
	want := map[string]string{"y:read": "first@10", "z:write": "second@20"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scopes = %v, want %v", got, want)
	}
	all, err := db.RoleScopes(ctx, "magi", "")
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, r := range all {
		rows = append(rows, r.Audience+" "+r.Role+" "+r.Scope)
	}
	wantRows := []string{"magi magi.admin y:read", "magi magi.admin z:write", "magi magi.user y:read"}
	if !reflect.DeepEqual(rows, wantRows) {
		t.Fatalf("role map = %v, want %v", rows, wantRows)
	}
	one, _ := db.RoleScopes(ctx, "magi", "magi.user")
	if len(one) != 1 || one[0].Scope != "y:read" {
		t.Fatalf("role map of magi.user = %+v", one)
	}
	if _, err := db.SetRoleScopes(ctx, "none", "magi.admin", []string{"a"}, "x", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("set in a missing audience: %v, want ErrNotFound", err)
	}
}

func TestScopesFor(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	for _, name := range []string{"magi", "nats"} {
		if _, err := db.PutAudience(ctx, Audience{Name: name, Alg: "ML-DSA-44", MaxTTLMs: 3600000, CreatedBy: "admin"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []struct {
		aud, role string
		scopes    []string
	}{
		{"magi", "magi.admin", []string{"admin:*", "read"}},
		{"magi", "household", []string{"read", "home:{owner}"}},
		{"magi", "magi.other", []string{"other"}},
		{"nats", "household", []string{"sub:ev.{owner}.>"}},
	} {
		if _, err := db.SetRoleScopes(ctx, m.aud, m.role, m.scopes, "admin", 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SetSubjectRoles(ctx, alice, []string{"magi.admin", "household", "unmapped"}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetSubjectRoles(ctx, bob, []string{"magi.other"}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		subject, audience string
		want              []string
	}{
		{alice, "magi", []string{"admin:*", "home:{owner}", "read"}},
		{alice, "nats", []string{"sub:ev.{owner}.>"}},
		{alice, "linkchain", nil},
		{bob, "magi", []string{"other"}},
		{magi, "magi", nil},
	} {
		got, err := db.ScopesFor(ctx, tc.subject, tc.audience)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(tc.want) || (len(got) > 0 && !reflect.DeepEqual(got, tc.want)) {
			t.Errorf("ScopesFor(%s, %s) = %v, want %v", tc.subject, tc.audience, got, tc.want)
		}
	}
	// The seeded role map: linkchain.admin gives the admin scopes.
	if _, err := db.SetSubjectRoles(ctx, bob, []string{"linkchain.admin"}, "admin", 2); err != nil {
		t.Fatal(err)
	}
	got, err := db.ScopesFor(ctx, bob, "linkchain")
	if err != nil || !reflect.DeepEqual(got, []string{"linkchain:admin", "linkchain:roles"}) {
		t.Fatalf("ScopesFor(bob, linkchain) = %v, %v", got, err)
	}
}

// A role that set-role-scopes maps to an empty list keeps a row in
// audience_roles, and no row in audience_role_scopes: it is a role of the
// audience with no scopes. The list shows it as one row with an empty
// scope. A role with no row is not a role of the audience.
func TestSetRoleScopesEmptyList(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if _, err := db.PutAudience(ctx, Audience{Name: "magi", Alg: "ML-DSA-44", MaxTTLMs: 3600000, CreatedBy: "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetSubjectRoles(ctx, alice, []string{"linkchain.admin"}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetSubjectRoles(ctx, bob, []string{"unmapped"}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	// rows gives the rows of linkchain.admin in magi in the two tables.
	rows := func() (roles, scopes int) {
		t.Helper()
		if err := db.pool.QueryRow(ctx, `SELECT
		  (SELECT count(*) FROM audience_roles WHERE audience = 'magi' AND role = 'linkchain.admin'),
		  (SELECT count(*) FROM audience_role_scopes WHERE audience = 'magi' AND role = 'linkchain.admin')`).Scan(&roles, &scopes); err != nil {
			t.Fatal(err)
		}
		return roles, scopes
	}
	// check checks the role map of magi, the scopes of alice, and that
	// alice has a role of magi.
	check := func(what string, out []RoleScope, want []RoleScope, wantScopes []string) {
		t.Helper()
		if !reflect.DeepEqual(out, want) {
			t.Fatalf("%s: set gives %+v, want %+v", what, out, want)
		}
		for _, role := range []string{"", "linkchain.admin"} {
			got, err := db.RoleScopes(ctx, "magi", role)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: RoleScopes(magi, %q) = %+v, %v; want %+v", what, role, got, err, want)
			}
		}
		got, err := db.ScopesFor(ctx, alice, "magi")
		if err != nil || len(got) != len(wantScopes) || (len(got) > 0 && !reflect.DeepEqual(got, wantScopes)) {
			t.Fatalf("%s: ScopesFor(alice, magi) = %v, %v; want %v", what, got, err, wantScopes)
		}
		if ok, err := db.HasAudienceRole(ctx, alice, "magi"); err != nil || !ok {
			t.Fatalf("%s: HasAudienceRole(alice, magi) = %v, %v; want true", what, ok, err)
		}
	}

	// No row: no role of magi.
	if r, s := rows(); r != 0 || s != 0 {
		t.Fatalf("before the set: %d rows of the role, %d rows of scopes; want 0 and 0", r, s)
	}
	for _, sub := range []string{alice, bob, magi} {
		if ok, err := db.HasAudienceRole(ctx, sub, "magi"); err != nil || ok {
			t.Fatalf("HasAudienceRole(%s, magi) with no row = %v, %v; want false", sub, ok, err)
		}
	}

	empty := RoleScope{Audience: "magi", Role: "linkchain.admin", Scope: "", GrantedBy: "first", GrantedMs: 10}
	out, err := db.SetRoleScopes(ctx, "magi", "linkchain.admin", []string{}, "first", 10)
	if err != nil {
		t.Fatal(err)
	}
	check("empty list", out, []RoleScope{empty}, nil)
	if r, s := rows(); r != 1 || s != 0 {
		t.Fatalf("empty list: %d rows of the role, %d rows of scopes; want 1 and 0", r, s)
	}
	for _, sub := range []string{bob, magi} {
		if ok, err := db.HasAudienceRole(ctx, sub, "magi"); err != nil || ok {
			t.Fatalf("HasAudienceRole(%s, magi) = %v, %v; want false", sub, ok, err)
		}
	}

	// The list changes to one scope, and back to empty.
	out, err = db.SetRoleScopes(ctx, "magi", "linkchain.admin", []string{"a:read"}, "second", 20)
	if err != nil {
		t.Fatal(err)
	}
	check("one scope", out, []RoleScope{{Audience: "magi", Role: "linkchain.admin", Scope: "a:read", GrantedBy: "second", GrantedMs: 20}}, []string{"a:read"})
	if r, s := rows(); r != 1 || s != 1 {
		t.Fatalf("one scope: %d rows of the role, %d rows of scopes; want 1 and 1", r, s)
	}
	out, err = db.SetRoleScopes(ctx, "magi", "linkchain.admin", nil, "third", 30)
	if err != nil {
		t.Fatal(err)
	}
	check("back to empty", out, []RoleScope{empty}, nil)
	if r, s := rows(); r != 1 || s != 0 {
		t.Fatalf("back to empty: %d rows of the role, %d rows of scopes; want 1 and 0", r, s)
	}

	// The migration gave the seeded role linkchain.admin its row in
	// linkchain.
	if ok, err := db.HasAudienceRole(ctx, alice, "linkchain"); err != nil || !ok {
		t.Fatalf("HasAudienceRole(alice, linkchain) = %v, %v; want true", ok, err)
	}
}

func TestAudiences(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	a := Audience{
		Name: "magi", Alg: "EdDSA", MaxTTLMs: 7200000,
		AllowedDomains: []string{"example.local"}, StrongScopes: []string{"admin:*"},
		Owners: []string{alice}, RedirectURIs: []string{"https://magi.example.local", "local.example.app:"},
		CreatedMs: 50, CreatedBy: alice,
	}
	put, err := db.PutAudience(ctx, a)
	if err != nil || !reflect.DeepEqual(put, a) {
		t.Fatalf("put = %+v, %v; want %+v", put, err, a)
	}
	got, err := db.GetAudience(ctx, "magi")
	if err != nil || !reflect.DeepEqual(got, a) {
		t.Fatalf("get = %+v, %v; want %+v", got, err, a)
	}
	if _, err := db.GetAudience(ctx, "none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get of a missing audience: %v", err)
	}
	// A replace keeps created_ms and created_by.
	b := a
	b.Alg, b.Owners, b.AllowedDomains, b.CreatedMs, b.CreatedBy = "ML-DSA-44", nil, nil, 99, bob
	put, err = db.PutAudience(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if put.Alg != "ML-DSA-44" || len(put.Owners) != 0 || len(put.AllowedDomains) != 0 || put.CreatedMs != 50 || put.CreatedBy != alice {
		t.Fatalf("replace = %+v", put)
	}
	all, err := db.ListAudiences(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range all {
		names = append(names, x.Name)
	}
	if !reflect.DeepEqual(names, []string{"linkchain", "magi"}) {
		t.Fatalf("audiences = %v", names)
	}

	// The CHECKs of the audience: alg, max_ttl_ms, and the grammars of the
	// name, the domains, the strong scopes, and the owners.
	for name, bad := range map[string]Audience{
		"name":          {Name: "Magi", Alg: "EdDSA", MaxTTLMs: 1},
		"name with _":   {Name: "ma_gi", Alg: "EdDSA", MaxTTLMs: 1},
		"alg":           {Name: "x", Alg: "HS256", MaxTTLMs: 1},
		"ttl over 24 h": {Name: "x", Alg: "EdDSA", MaxTTLMs: 86400001},
		"ttl zero":      {Name: "x", Alg: "EdDSA", MaxTTLMs: 0},
		"domain":        {Name: "x", Alg: "EdDSA", MaxTTLMs: 1, AllowedDomains: []string{"example.local."}},
		"strong scope":  {Name: "x", Alg: "EdDSA", MaxTTLMs: 1, StrongScopes: []string{"has space"}},
		"owner":         {Name: "x", Alg: "EdDSA", MaxTTLMs: 1, Owners: []string{"app:x"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := db.PutAudience(ctx, bad)
			wantCode(t, err, "23514")
		})
	}
}

// AddAllowedDomains adds the new domains at the end and keeps the others.
// With onlyWhenEmpty it changes only an audience with no domain.
func TestAddAllowedDomains(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	seed, err := db.GetAudience(ctx, "linkchain")
	if err != nil || len(seed.AllowedDomains) != 0 {
		t.Fatalf("seed audience = %+v, %v, want no allowed domains", seed, err)
	}
	a, added, err := db.AddAllowedDomains(ctx, "linkchain", []string{"example.local", "corp.example", "example.local"}, true)
	if err != nil || !reflect.DeepEqual(added, []string{"example.local", "corp.example"}) ||
		!reflect.DeepEqual(a.AllowedDomains, []string{"example.local", "corp.example"}) {
		t.Fatalf("add to an empty list = %+v, %v, %v", a, added, err)
	}
	// The other fields stay.
	if a.Alg != seed.Alg || a.MaxTTLMs != seed.MaxTTLMs || a.CreatedMs != seed.CreatedMs || a.CreatedBy != seed.CreatedBy {
		t.Fatalf("audience after the add = %+v, seed %+v", a, seed)
	}
	// onlyWhenEmpty and a list with a domain: nothing changes.
	a, added, err = db.AddAllowedDomains(ctx, "linkchain", []string{"other.example"}, true)
	if err != nil || len(added) != 0 || !reflect.DeepEqual(a.AllowedDomains, []string{"example.local", "corp.example"}) {
		t.Fatalf("add when not empty = %+v, %v, %v", a, added, err)
	}
	// Without onlyWhenEmpty: only the new domain, at the end.
	a, added, err = db.AddAllowedDomains(ctx, "linkchain", []string{"corp.example", "other.example"}, false)
	if err != nil || !reflect.DeepEqual(added, []string{"other.example"}) ||
		!reflect.DeepEqual(a.AllowedDomains, []string{"example.local", "corp.example", "other.example"}) {
		t.Fatalf("add of one new domain = %+v, %v, %v", a, added, err)
	}
	a, added, err = db.AddAllowedDomains(ctx, "linkchain", []string{"other.example"}, false)
	if err != nil || len(added) != 0 || len(a.AllowedDomains) != 3 {
		t.Fatalf("add of a domain that is there = %+v, %v, %v", a, added, err)
	}
	got, err := db.GetAudience(ctx, "linkchain")
	if err != nil || !reflect.DeepEqual(got, a) {
		t.Fatalf("stored = %+v, %v, want %+v", got, err, a)
	}
	if _, _, err := db.AddAllowedDomains(ctx, "none", []string{"example.local"}, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("add to a missing audience: %v, want ErrNotFound", err)
	}
	// The CHECK of the column refuses a bad domain.
	_, _, err = db.AddAllowedDomains(ctx, "linkchain", []string{"Bad.Example"}, false)
	wantCode(t, err, "23514")
}

func TestOwnerSlugs(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if _, err := db.OwnerSlug(ctx, alice); !errors.Is(err, ErrNotFound) {
		t.Fatalf("slug of a subject with none: %v", err)
	}
	if err := db.SetOwnerSlug(ctx, alice, "alex"); err != nil {
		t.Fatal(err)
	}
	if s, err := db.OwnerSlug(ctx, alice); err != nil || s != "alex" {
		t.Fatalf("slug = %q, %v", s, err)
	}
	if err := db.SetOwnerSlug(ctx, alice, "home"); err != nil {
		t.Fatal(err)
	}
	if s, err := db.OwnerSlug(ctx, alice); err != nil || s != "home" {
		t.Fatalf("slug after change = %q, %v", s, err)
	}
	if err := db.SetOwnerSlug(ctx, bob, "home"); !errors.Is(err, ErrConflict) {
		t.Fatalf("slug of another subject: %v, want ErrConflict", err)
	}
	// alex is free again after the slug of alice changed.
	if err := db.SetOwnerSlug(ctx, bob, "alex"); err != nil {
		t.Fatal(err)
	}
	wantCode(t, db.SetOwnerSlug(ctx, runA, "Bad_Slug"), "23514")
	wantCode(t, db.SetOwnerSlug(ctx, runA, strings.Repeat("a", 33)), "23514")
}

// The CHECKs of the name grammars refuse bad names, and the transaction of
// a replace-all leaves the old rows.
func TestCheckRejectsBadNames(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if _, err := db.SetSubjectRoles(ctx, alice, []string{"keep"}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"Magi.Admin", "magi admin", "magi:admin", "", strings.Repeat("r", 65)} {
		_, err := db.SetSubjectRoles(ctx, alice, []string{"ok", bad}, "admin", 2)
		wantCode(t, err, "23514")
	}
	rs, _ := db.RolesOfSubject(ctx, alice)
	if len(rs) != 1 || rs[0].Role != "keep" {
		t.Fatalf("roles after refused sets = %+v, want only keep", rs)
	}
	if _, err := db.SetSubjectRoles(ctx, alice, []string{strings.Repeat("r", 64), "a.b_c-1"}, "admin", 2); err != nil {
		t.Fatalf("good role names: %v", err)
	}

	for _, bad := range []string{
		"User:0190d2c1-0000-7000-8000-000000000001@example.local",
		"user:0190d2c1-0000-7000-8000-000000000001@example.local.",
		"user:not-a-uuid@example.local",
		"user:0190d2c1-0000-7000-8000-000000000001",
		"app:thing",
		"service:Magi",
		"service:" + strings.Repeat("m", 65),
		"magi",
	} {
		_, err := db.SetRoleSubjects(ctx, "household", []string{bad}, "admin", 1)
		wantCode(t, err, "23514")
	}
	for _, good := range []string{alice, "service:magi", "runner:r-1", "inference:gpu", "bridge:mail"} {
		if _, err := db.SetRoleSubjects(ctx, "household", []string{good}, "admin", 1); err != nil {
			t.Errorf("good subject %q: %v", good, err)
		}
	}

	if _, err := db.PutAudience(ctx, Audience{Name: "magi", Alg: "ML-DSA-44", MaxTTLMs: 1}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"has space", "", strings.Repeat("s", 257), "tab\t"} {
		_, err := db.SetRoleScopes(ctx, "magi", "r", []string{bad}, "admin", 1)
		wantCode(t, err, "23514")
	}
	if _, err := db.SetRoleScopes(ctx, "magi", "r", []string{strings.Repeat("s", 256), "sub:ev.{owner}.>"}, "admin", 1); err != nil {
		t.Fatalf("good scopes: %v", err)
	}
}
