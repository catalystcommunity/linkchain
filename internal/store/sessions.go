package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Session is the session of a person (section 8.3). EndedMs is nil while
// the session was not ended.
type Session struct {
	SID       string
	Subject   string
	Name      string // display only
	StartedMs int64
	IdleEndMs int64
	MaxEndMs  int64
	EndedMs   *int64
}

// Active reports whether the session is active at nowMs: not ended, and
// before its idle end and its max end.
func (s Session) Active(nowMs int64) bool {
	return s.EndedMs == nil && nowMs < s.IdleEndMs && nowMs < s.MaxEndMs
}

const sessionCols = `sid, subject, name, started_ms, idle_end_ms, max_end_ms, ended_ms`

func scanSession(row pgx.Row) (Session, error) {
	var s Session
	err := row.Scan(&s.SID, &s.Subject, &s.Name, &s.StartedMs, &s.IdleEndMs, &s.MaxEndMs, &s.EndedMs)
	return s, notFound(err)
}

// CreateSession inserts s. A session ID that exists gives ErrConflict.
func (db *DB) CreateSession(ctx context.Context, s Session) error {
	_, err := db.pool.Exec(ctx, `INSERT INTO sessions (`+sessionCols+`) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		s.SID, s.Subject, s.Name, s.StartedMs, s.IdleEndMs, s.MaxEndMs, s.EndedMs)
	return conflict(err)
}

// GetSession gives the session sid, active or not.
func (db *DB) GetSession(ctx context.Context, sid string) (Session, error) {
	return scanSession(db.pool.QueryRow(ctx, `SELECT `+sessionCols+` FROM sessions WHERE sid = $1`, sid))
}

// TouchSession moves the idle end of the session sid to idleEndMs, but
// never past its max end (section 5.4). Only a session that is active at
// nowMs moves; any other gives ErrNotFound. It gives the session after the
// change.
func (db *DB) TouchSession(ctx context.Context, sid string, idleEndMs, nowMs int64) (Session, error) {
	return scanSession(db.pool.QueryRow(ctx, `UPDATE sessions SET idle_end_ms = LEAST($2::bigint, max_end_ms)
	  WHERE sid = $1 AND ended_ms IS NULL AND idle_end_ms > $3 AND max_end_ms > $3
	  RETURNING `+sessionCols, sid, idleEndMs, nowMs))
}

// EndSession ends the session sid at nowMs. A session that already ended
// keeps its end time. An unknown sid gives ErrNotFound.
func (db *DB) EndSession(ctx context.Context, sid string, nowMs int64) error {
	tag, err := db.pool.Exec(ctx, `UPDATE sessions SET ended_ms = COALESCE(ended_ms, $2) WHERE sid = $1`, sid, nowMs)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// EndSubjectSessions ends all sessions of subject that did not end yet, at
// nowMs. It gives the number of sessions that it ended.
func (db *DB) EndSubjectSessions(ctx context.Context, subject string, nowMs int64) (int64, error) {
	tag, err := db.pool.Exec(ctx, `UPDATE sessions SET ended_ms = $2 WHERE subject = $1 AND ended_ms IS NULL`, subject, nowMs)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// KnownUser is a person who signed in: LastSeenMs is the start of the
// newest session of the subject, and Name the display name of the newest
// session that has one ("" when none has one).
type KnownUser struct {
	Subject    string
	LastSeenMs int64
	Name       string
}

// ListUsers lists the subjects that have a session, newest sign-in first
// (by subject when two are equal), at most limit of them.
func (db *DB) ListUsers(ctx context.Context, limit int) ([]KnownUser, error) {
	rows, err := db.pool.Query(ctx, `SELECT subject, max(started_ms),
	    coalesce((array_agg(name ORDER BY started_ms DESC, sid DESC) FILTER (WHERE name <> ''))[1], '')
	  FROM sessions GROUP BY subject ORDER BY max(started_ms) DESC, subject LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (KnownUser, error) {
		var u KnownUser
		err := r.Scan(&u.Subject, &u.LastSeenMs, &u.Name)
		return u, err
	})
}
