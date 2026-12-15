package store

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Classes of a subject record (section 3.2).
const (
	ClassService = "service"
	ClassMachine = "machine"
)

// Subject is the identity record of a non-user subject (section 3.2).
// Renews is true for a machine. StoppedMs is nil when the subject is not
// stopped.
type Subject struct {
	Subject   string
	Class     string
	Renews    bool
	StoppedMs *int64
	CreatedMs int64
	CreatedBy string
}

const subjectCols = `subject, class, renews, stopped_ms, created_ms, created_by`

func scanSubject(row pgx.Row) (Subject, error) {
	var s Subject
	err := row.Scan(&s.Subject, &s.Class, &s.Renews, &s.StoppedMs, &s.CreatedMs, &s.CreatedBy)
	return s, notFound(err)
}

// GetSubject gives the record of subject.
func (db *DB) GetSubject(ctx context.Context, subject string) (Subject, error) {
	return scanSubject(db.pool.QueryRow(ctx, `SELECT `+subjectCols+` FROM subjects WHERE subject = $1`, subject))
}

// PutSubject creates the record of s.Subject, or changes its class and
// renews. The stop time, created_ms, and created_by of a record that
// exists stay. It gives the record as stored.
func (db *DB) PutSubject(ctx context.Context, s Subject) (Subject, error) {
	return scanSubject(db.pool.QueryRow(ctx, `INSERT INTO subjects (`+subjectCols+`)
	  VALUES ($1, $2, $3, $4, $5, $6)
	  ON CONFLICT (subject) DO UPDATE SET class = EXCLUDED.class, renews = EXCLUDED.renews
	  RETURNING `+subjectCols, s.Subject, s.Class, s.Renews, s.StoppedMs, s.CreatedMs, s.CreatedBy))
}

// StopSubject stops subject at nowMs (section 5.6): it sets the stop time of
// its record and ends all its sessions, in one transaction. A user subject
// has no record; for it, only the sessions end. A non-user subject with no
// record gives ErrNotFound.
func (db *DB) StopSubject(ctx context.Context, subject string, nowMs int64) error {
	return pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE subjects SET stopped_ms = $2 WHERE subject = $1`, subject, nowMs)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 && !strings.HasPrefix(subject, "user:") {
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `UPDATE sessions SET ended_ms = $2 WHERE subject = $1 AND ended_ms IS NULL`, subject, nowMs)
		return err
	})
}

// StartSubject ends the stop of subject: its record has no stop time
// after it. A subject with no record gives ErrNotFound.
func (db *DB) StartSubject(ctx context.Context, subject string) error {
	tag, err := db.pool.Exec(ctx, `UPDATE subjects SET stopped_ms = NULL WHERE subject = $1`, subject)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
