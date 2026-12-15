package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ImportedFromMagi is the created_by of a subject record that import-magi
// made (docs/design.md section 12.3, step 3). Only a machine record with it
// renews a magi1. token (section 12.3, step 5).
const ImportedFromMagi = "import-magi"

// ErrImportCounts means that the rows of linkchain after an import do not
// match the rows read: the import rolled back.
var ErrImportCounts = errors.New("the counts read and written are not equal")

// MagiImport is the data of Magi to import: role rows, and subject
// records of machines and services.
type MagiImport struct {
	Roles    []RoleAssignment
	Machines []Subject
	Services []Subject
}

// ImportCount is the result of one table of an import. Written is the
// number of rows that linkchain has after the import that match a row read
// (Added of them are new). Mismatched names the rows read that linkchain
// does not have as read (for example a record of another class, or with
// no stop where Magi has one).
type ImportCount struct {
	Read, Written, Added int
	Mismatched           []string
}

// Equal reports whether each row read is in linkchain.
func (c ImportCount) Equal() bool { return c.Read == c.Written && len(c.Mismatched) == 0 }

// ImportResult has the counts of each table of an import.
type ImportResult struct {
	Roles, Machines, Services ImportCount
}

// Changed reports whether the import added a row.
func (r ImportResult) Changed() bool {
	return r.Roles.Added+r.Machines.Added+r.Services.Added > 0
}

// ImportMagi writes the roles and subject records of in, in one
// transaction. A row that exists stays as it is: a role row keeps its
// granted_by and granted_ms, and a subject record keeps its class, stop
// time, and creator. So a second run adds nothing. After the writes it
// counts the rows of linkchain that match the rows of in: a role by
// subject and role; a subject record by subject and class, and with a stop
// time not before the stop time of in. When a count is not equal to the
// rows of in, the transaction rolls back and the error is ErrImportCounts,
// with the result.
func (db *DB) ImportMagi(ctx context.Context, in MagiImport) (ImportResult, error) {
	var res ImportResult
	err := pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		var err error
		if res.Roles, err = importRoles(ctx, tx, in.Roles); err != nil {
			return err
		}
		if res.Machines, err = importSubjects(ctx, tx, in.Machines); err != nil {
			return err
		}
		if res.Services, err = importSubjects(ctx, tx, in.Services); err != nil {
			return err
		}
		if !res.Roles.Equal() || !res.Machines.Equal() || !res.Services.Equal() {
			return ErrImportCounts
		}
		return nil
	})
	return res, err
}

func importRoles(ctx context.Context, tx pgx.Tx, rows []RoleAssignment) (ImportCount, error) {
	c := ImportCount{Read: len(rows)}
	subjects, roles, by, ms := make([]string, len(rows)), make([]string, len(rows)), make([]string, len(rows)), make([]int64, len(rows))
	for i, r := range rows {
		subjects[i], roles[i], by[i], ms[i] = r.Subject, r.Role, r.GrantedBy, r.GrantedMs
	}
	tag, err := tx.Exec(ctx, `INSERT INTO roles (subject, role, granted_by, granted_ms)
	  SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::bigint[])
	  ON CONFLICT (subject, role) DO NOTHING`, subjects, roles, by, ms)
	if err != nil {
		return c, err
	}
	c.Added = int(tag.RowsAffected())
	q, err := tx.Query(ctx, `SELECT i.subject || ' ' || i.role, r.subject IS NOT NULL
	  FROM unnest($1::text[], $2::text[]) AS i(subject, role)
	  LEFT JOIN roles r ON r.subject = i.subject AND r.role = i.role
	  ORDER BY 1`, subjects, roles)
	if err != nil {
		return c, err
	}
	err = collectMatches(q, &c)
	return c, err
}

// importSubjects writes the records of rows; they all have one class.
func importSubjects(ctx context.Context, tx pgx.Tx, rows []Subject) (ImportCount, error) {
	c := ImportCount{Read: len(rows)}
	if len(rows) == 0 {
		return c, nil
	}
	n := len(rows)
	subjects, classes, renews, stops, created, by := make([]string, n), make([]string, n), make([]bool, n), make([]*int64, n), make([]int64, n), make([]string, n)
	for i, s := range rows {
		subjects[i], classes[i], renews[i], stops[i], created[i], by[i] = s.Subject, s.Class, s.Renews, s.StoppedMs, s.CreatedMs, s.CreatedBy
	}
	tag, err := tx.Exec(ctx, `INSERT INTO subjects (`+subjectCols+`)
	  SELECT * FROM unnest($1::text[], $2::text[], $3::boolean[], $4::bigint[], $5::bigint[], $6::text[])
	  ON CONFLICT (subject) DO NOTHING`, subjects, classes, renews, stops, created, by)
	if err != nil {
		return c, err
	}
	c.Added = int(tag.RowsAffected())
	q, err := tx.Query(ctx, `SELECT i.subject, s.subject IS NOT NULL AND s.class = i.class
	    AND (i.stop IS NULL OR (s.stopped_ms IS NOT NULL AND s.stopped_ms >= i.stop))
	  FROM unnest($1::text[], $2::text[], $3::bigint[]) AS i(subject, class, stop)
	  LEFT JOIN subjects s ON s.subject = i.subject
	  ORDER BY 1`, subjects, classes, stops)
	if err != nil {
		return c, err
	}
	err = collectMatches(q, &c)
	return c, err
}

// collectMatches counts the rows (name, matches) of q in c.
func collectMatches(q pgx.Rows, c *ImportCount) error {
	defer q.Close()
	for q.Next() {
		var name string
		var ok bool
		if err := q.Scan(&name, &ok); err != nil {
			return err
		}
		if ok {
			c.Written++
		} else {
			c.Mismatched = append(c.Mismatched, name)
		}
	}
	return q.Err()
}
