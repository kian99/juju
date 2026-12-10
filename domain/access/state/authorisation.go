// Copyright 2026 Canonical Ltd.
// Licensed under the AGPLv3, see LICENCE file for details.

package state

import (
	"context"
	"strconv"
	"strings"

	"github.com/canonical/sqlair"

	"github.com/juju/juju/core/database"
	"github.com/juju/juju/domain"
	"github.com/juju/juju/domain/access/internal"
	"github.com/juju/juju/internal/errors"
)

const selectTupleRows = `
SELECT (t.object_type, t.object_id, t.relation, t.user_object_type, t.user_object_id, t.user_relation,
        t.condition_name, t.condition_context, t.ulid, t.inserted_at) AS (&tupleRow.*)
FROM openfga_tuple AS t`

type tupleConditions []string
type tupleObjectIDs []string

// AuthorisationState reads OpenFGA tuples from the controller database.
type AuthorisationState struct {
	*domain.StateBase
}

// NewAuthorisationState creates tuple state backed by the supplied controller
// database transaction runner.
func NewAuthorisationState(factory database.TxnRunnerFactory) *AuthorisationState {
	return &AuthorisationState{StateBase: domain.NewStateBase(factory)}
}

// GetTuples reads matching tuples. Paginated reads use ULID order and an
// inclusive continuation ULID; unpaginated reads have no ordering guarantee.
func (s *AuthorisationState) GetTuples(ctx context.Context, store string, filter internal.TupleFilter, from string, limit int) ([]internal.Tuple, error) {
	q := newTupleQuery(store)
	q.whereKey(filter.Key)
	q.whereConditions(filter.Conditions)
	if from != "" {
		q.and("t.ulid >= $M.from_ulid", "from_ulid", from)
	}
	if limit >= 0 || from != "" {
		q.orderBy("t.ulid")
	}
	if limit >= 0 {
		q.limit(limit)
	}
	return s.runTupleQuery(ctx, q)
}

// GetTuple reads a tuple with an exact key and optional condition names. A
// missing tuple is returned as nil.
func (s *AuthorisationState) GetTuple(ctx context.Context, store string, filter internal.TupleFilter, userType string) (*internal.Tuple, error) {
	key := filter.Key
	q := newTupleQuery(store)
	q.and("t.object_type = $M.object_type", "object_type", key.ObjectType)
	q.and("t.object_id = $M.object_id", "object_id", key.ObjectID)
	q.and("t.relation = $M.relation", "relation", key.Relation)
	q.and("t.user_type = $M.user_type", "user_type", userType)
	q.and("t.user_object_type = $M.user_object_type", "user_object_type", key.Subject.ObjectType)
	q.and("t.user_object_id = $M.user_object_id", "user_object_id", key.Subject.ObjectID)
	q.and("t.user_relation = $M.user_relation", "user_relation", key.Subject.Relation)
	q.whereConditions(filter.Conditions)

	rows, err := s.runTupleQuery(ctx, q)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

// GetUsersetTuples reads usersets and wildcards, optionally restricted by
// subject type and relation or by subject type and wildcard ID.
func (s *AuthorisationState) GetUsersetTuples(ctx context.Context, store string, filter internal.TupleFilter, usersets []internal.TupleSubject) ([]internal.Tuple, error) {
	key := filter.Key
	q := newTupleQuery(store)
	q.andRaw("t.user_type = 'userset'")
	q.andIfNonEmpty("object_type", key.ObjectType)
	q.andIfNonEmpty("object_id", key.ObjectID)
	q.andIfNonEmpty("relation", key.Relation)
	q.whereUsersets(usersets)
	q.whereConditions(filter.Conditions)
	return s.runTupleQuery(ctx, q)
}

// GetTuplesBySubjects reads tuples for the given subjects, object type and
// relation in ascending object ID order. A nil object ID list is unrestricted.
func (s *AuthorisationState) GetTuplesBySubjects(ctx context.Context, store, objectType, relation string, subjects []internal.TupleSubject, objectIDs, conditions []string) ([]internal.Tuple, error) {
	if len(subjects) == 0 || (objectIDs != nil && len(objectIDs) == 0) {
		return nil, ctx.Err()
	}
	q := newTupleQuery(store)
	q.and("t.object_type = $M.object_type", "object_type", objectType)
	q.and("t.relation = $M.relation", "relation", relation)
	q.whereSubjects(subjects)
	q.whereObjectIDs(objectIDs)
	q.whereConditions(conditions)
	q.orderBy("t.object_id")
	return s.runTupleQuery(ctx, q)
}

func (s *AuthorisationState) runTupleQuery(ctx context.Context, q *tupleQuery) ([]internal.Tuple, error) {
	stmt, err := q.prepare(s.Prepare)
	if err != nil {
		return nil, errors.Capture(err)
	}
	return s.readTupleRows(ctx, stmt, q.inputs...)
}

func (s *AuthorisationState) readTupleRows(ctx context.Context, stmt *sqlair.Statement, inputs ...any) ([]internal.Tuple, error) {
	db, err := s.DB(ctx)
	if err != nil {
		return nil, errors.Capture(err)
	}
	var rows []tupleRow
	err = db.Txn(ctx, func(ctx context.Context, tx *sqlair.TX) error {
		err := tx.Query(ctx, stmt, inputs...).GetAll(&rows)
		if errors.Is(err, sqlair.ErrNoRows) {
			return nil
		}
		return errors.Capture(err)
	})
	if err != nil {
		return nil, errors.Errorf("reading authorisation tuples: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	result := make([]internal.Tuple, len(rows))
	for i, row := range rows {
		result[i] = row.toTuple()
	}
	return result, nil
}

// tupleQuery builds a SELECT query over openfga_tuple together with its SQLair
// input arguments.
type tupleQuery struct {
	sql      strings.Builder
	args     sqlair.M
	inputs   []any
	uncached bool
}

func newTupleQuery(store string) *tupleQuery {
	args := sqlair.M{"store_id": store}
	q := &tupleQuery{
		args:   args,
		inputs: []any{args},
	}
	q.sql.WriteString(selectTupleRows)
	q.sql.WriteString("\nWHERE t.store_id = $M.store_id")
	return q
}

func (q *tupleQuery) andRaw(predicate string) {
	q.sql.WriteString("\nAND ")
	q.sql.WriteString(predicate)
}

func (q *tupleQuery) and(predicate, argName string, value any) {
	q.andRaw(predicate)
	q.args[argName] = value
}

func (q *tupleQuery) andIfNonEmpty(column, value string) {
	if value == "" {
		return
	}
	q.and("t."+column+" = $M."+column, column, value)
}

func (q *tupleQuery) whereKey(key internal.TupleKey) {
	q.andIfNonEmpty("object_type", key.ObjectType)
	q.andIfNonEmpty("object_id", key.ObjectID)
	q.andIfNonEmpty("relation", key.Relation)
	q.andIfNonEmpty("user_object_type", key.Subject.ObjectType)
	q.andIfNonEmpty("user_object_id", key.Subject.ObjectID)
	q.andIfNonEmpty("user_relation", key.Subject.Relation)
}

func (q *tupleQuery) whereUsersets(usersets []internal.TupleSubject) {
	if len(usersets) == 0 {
		return
	}
	q.uncached = true
	clauses := make([]string, 0, len(usersets))
	for i, subject := range usersets {
		idx := strconv.Itoa(i)
		q.args["type"+idx] = subject.ObjectType
		clause := "(t.user_object_type = $M.type" + idx
		if subject.ObjectID != "" {
			clause += " AND t.user_object_id = $M.id" + idx
			q.args["id"+idx] = subject.ObjectID
		} else {
			clause += " AND t.user_relation = $M.relation" + idx
			q.args["relation"+idx] = subject.Relation
		}
		clauses = append(clauses, clause+")")
	}
	q.andRaw("(" + strings.Join(clauses, " OR ") + ")")
}

func (q *tupleQuery) whereSubjects(subjects []internal.TupleSubject) {
	if len(subjects) == 0 {
		return
	}
	q.uncached = true
	clauses := make([]string, 0, len(subjects))
	for i, subject := range subjects {
		idx := strconv.Itoa(i)
		q.args["type"+idx] = subject.ObjectType
		q.args["id"+idx] = subject.ObjectID
		clause := "(t.user_object_type = $M.type" + idx + " AND t.user_object_id = $M.id" + idx
		if subject.Relation != "" {
			clause += " AND t.user_relation = $M.relation" + idx
			q.args["relation"+idx] = subject.Relation
		}
		clauses = append(clauses, clause+")")
	}
	q.andRaw("(" + strings.Join(clauses, " OR ") + ")")
}

func (q *tupleQuery) whereObjectIDs(objectIDs []string) {
	if len(objectIDs) == 0 {
		return
	}
	q.andRaw("t.object_id IN ($tupleObjectIDs[:])")
	q.inputs = append(q.inputs, tupleObjectIDs(objectIDs))
}

func (q *tupleQuery) whereConditions(conditions []string) {
	if len(conditions) == 0 {
		return
	}
	q.andRaw("t.condition_name IN ($tupleConditions[:])")
	q.inputs = append(q.inputs, tupleConditions(conditions))
}

func (q *tupleQuery) orderBy(column string) {
	q.sql.WriteString("\nORDER BY ")
	q.sql.WriteString(column)
}

func (q *tupleQuery) limit(n int) {
	q.sql.WriteString("\nLIMIT $M.row_limit")
	q.args["row_limit"] = n
}

func (q *tupleQuery) prepare(cached func(string, ...any) (*sqlair.Statement, error)) (*sqlair.Statement, error) {
	prepareFn := cached
	if q.uncached {
		// A variable number of userset or subject predicates produces an
		// unbounded number of query shapes, so use sqlair.Prepare instead of
		// StateBase.Prepare to avoid unbounded cache growth.
		prepareFn = sqlair.Prepare
	}
	return prepareFn(q.sql.String(), append(q.inputs, tupleRow{})...)
}

type tupleRow struct {
	ObjectType       string `db:"object_type"`
	ObjectID         string `db:"object_id"`
	Relation         string `db:"relation"`
	UserObjectType   string `db:"user_object_type"`
	UserObjectID     string `db:"user_object_id"`
	UserRelation     string `db:"user_relation"`
	ConditionName    string `db:"condition_name"`
	ConditionContext []byte `db:"condition_context"`
	ULID             string `db:"ulid"`
	InsertedAt       string `db:"inserted_at"`
}

func (r tupleRow) toTuple() internal.Tuple {
	return internal.Tuple{
		Key: internal.TupleKey{
			ObjectType: r.ObjectType, ObjectID: r.ObjectID, Relation: r.Relation,
			Subject: internal.TupleSubject{ObjectType: r.UserObjectType, ObjectID: r.UserObjectID, Relation: r.UserRelation},
		},
		ConditionName: r.ConditionName, ConditionContext: r.ConditionContext, ULID: r.ULID, InsertedAt: r.InsertedAt,
	}
}
