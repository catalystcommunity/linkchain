package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// RoleAssignment is one role of one subject (section 6.1).
type RoleAssignment struct {
	Subject   string
	Role      string
	GrantedBy string
	GrantedMs int64
}

// RoleScope is one row of the role map: a scope that a role gives in an
// audience (section 6.2).
type RoleScope struct {
	Audience  string
	Role      string
	Scope     string
	GrantedBy string
	GrantedMs int64
}

const roleCols = `subject, role, granted_by, granted_ms`

func scanRoles(rows pgx.Rows) ([]RoleAssignment, error) {
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (RoleAssignment, error) {
		var a RoleAssignment
		err := r.Scan(&a.Subject, &a.Role, &a.GrantedBy, &a.GrantedMs)
		return a, err
	})
}

// RolesOfSubject lists the roles of subject, by role.
func (db *DB) RolesOfSubject(ctx context.Context, subject string) ([]RoleAssignment, error) {
	rows, err := db.pool.Query(ctx, `SELECT `+roleCols+` FROM roles WHERE subject = $1 ORDER BY role`, subject)
	if err != nil {
		return nil, err
	}
	return scanRoles(rows)
}

// SubjectsOfRole lists the subjects that have role, by subject.
func (db *DB) SubjectsOfRole(ctx context.Context, role string) ([]RoleAssignment, error) {
	rows, err := db.pool.Query(ctx, `SELECT `+roleCols+` FROM roles WHERE role = $1 ORDER BY subject`, role)
	if err != nil {
		return nil, err
	}
	return scanRoles(rows)
}

// SetSubjectRoles replaces the roles of subject with roles, in one
// transaction. Rows that stay keep granted_by and granted_ms; new rows get
// grantedBy and nowMs. It gives the new roles of subject, by role.
func (db *DB) SetSubjectRoles(ctx context.Context, subject string, roles []string, grantedBy string, nowMs int64) ([]RoleAssignment, error) {
	var out []RoleAssignment
	err := pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM roles WHERE subject = $1 AND NOT (role = ANY($2::text[]))`, subject, list(roles)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO roles (subject, role, granted_by, granted_ms)
		  SELECT $1, r, $2, $3 FROM unnest($4::text[]) AS r
		  ON CONFLICT (subject, role) DO NOTHING`, subject, grantedBy, nowMs, list(roles)); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+roleCols+` FROM roles WHERE subject = $1 ORDER BY role`, subject)
		if err != nil {
			return err
		}
		out, err = scanRoles(rows)
		return err
	})
	return out, err
}

// SetRoleSubjects replaces the subjects of role with subjects, in one
// transaction. Rows that stay keep granted_by and granted_ms; new rows get
// grantedBy and nowMs. It gives the new subjects of role, by subject.
func (db *DB) SetRoleSubjects(ctx context.Context, role string, subjects []string, grantedBy string, nowMs int64) ([]RoleAssignment, error) {
	var out []RoleAssignment
	err := pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM roles WHERE role = $1 AND NOT (subject = ANY($2::text[]))`, role, list(subjects)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO roles (subject, role, granted_by, granted_ms)
		  SELECT s, $1, $2, $3 FROM unnest($4::text[]) AS s
		  ON CONFLICT (subject, role) DO NOTHING`, role, grantedBy, nowMs, list(subjects)); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+roleCols+` FROM roles WHERE role = $1 ORDER BY subject`, role)
		if err != nil {
			return err
		}
		out, err = scanRoles(rows)
		return err
	})
	return out, err
}

// GrantRole adds the role role to subject, and keeps the other roles of
// subject. A row that exists stays as it is, with its granted_by and
// granted_ms. It gives the row, and whether it is new.
func (db *DB) GrantRole(ctx context.Context, subject, role, grantedBy string, nowMs int64) (RoleAssignment, bool, error) {
	var out RoleAssignment
	added := false
	err := pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO roles (subject, role, granted_by, granted_ms) VALUES ($1, $2, $3, $4)
		  ON CONFLICT (subject, role) DO NOTHING`, subject, role, grantedBy, nowMs)
		if err != nil {
			return err
		}
		added = tag.RowsAffected() == 1
		return tx.QueryRow(ctx, `SELECT `+roleCols+` FROM roles WHERE subject = $1 AND role = $2`, subject, role).
			Scan(&out.Subject, &out.Role, &out.GrantedBy, &out.GrantedMs)
	})
	return out, added, err
}

const roleScopeCols = `audience, role, scope, granted_by, granted_ms`

func scanRoleScopes(rows pgx.Rows) ([]RoleScope, error) {
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (RoleScope, error) {
		var s RoleScope
		err := r.Scan(&s.Audience, &s.Role, &s.Scope, &s.GrantedBy, &s.GrantedMs)
		return s, err
	})
}

// RoleScopes lists the role map of audience, by role and scope. With a
// role that is not empty, only the rows of that role.
func (db *DB) RoleScopes(ctx context.Context, audience, role string) ([]RoleScope, error) {
	rows, err := db.pool.Query(ctx, `SELECT `+roleScopeCols+` FROM audience_role_scopes
	  WHERE audience = $1 AND ($2 = '' OR role = $2) ORDER BY role, scope`, audience, role)
	if err != nil {
		return nil, err
	}
	return scanRoleScopes(rows)
}

// SetRoleScopes replaces the scopes of role in audience with scopes, in one
// transaction. Rows that stay keep granted_by and granted_ms; new rows get
// grantedBy and nowMs. It gives the new rows of role in audience, by
// scope. An audience that does not exist gives ErrNotFound.
func (db *DB) SetRoleScopes(ctx context.Context, audience, role string, scopes []string, grantedBy string, nowMs int64) ([]RoleScope, error) {
	var out []RoleScope
	err := pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		// The lock keeps the audience until the commit.
		var name string
		if err := tx.QueryRow(ctx, `SELECT name FROM audiences WHERE name = $1 FOR KEY SHARE`, audience).Scan(&name); err != nil {
			return notFound(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM audience_role_scopes WHERE audience = $1 AND role = $2
		  AND NOT (scope = ANY($3::text[]))`, audience, role, list(scopes)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audience_role_scopes (audience, role, scope, granted_by, granted_ms)
		  SELECT $1, $2, s, $3, $4 FROM unnest($5::text[]) AS s
		  ON CONFLICT (audience, role, scope) DO NOTHING`, audience, role, grantedBy, nowMs, list(scopes)); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+roleScopeCols+` FROM audience_role_scopes
		  WHERE audience = $1 AND role = $2 ORDER BY scope`, audience, role)
		if err != nil {
			return err
		}
		out, err = scanRoleScopes(rows)
		return err
	})
	return out, err
}

// ScopesFor gives the scopes that the current roles of subject map to in
// audience: the union of the scopes of its roles, each scope one time, in
// order. Templates such as {owner} stay as they are.
func (db *DB) ScopesFor(ctx context.Context, subject, audience string) ([]string, error) {
	rows, err := db.pool.Query(ctx, `SELECT DISTINCT m.scope FROM roles r
	  JOIN audience_role_scopes m ON m.role = r.role
	  WHERE r.subject = $1 AND m.audience = $2 ORDER BY m.scope`, subject, audience)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
