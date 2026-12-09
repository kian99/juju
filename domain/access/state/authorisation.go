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
	var query strings.Builder
	query.WriteString(selectTupleRows + "\nWHERE t.store_id = $M.store_id")
	args := sqlair.M{"store_id": store}
	key := filter.Key
	for _, part := range [...]struct{ column, value string }{
		{"object_type", key.ObjectType},
		{"object_id", key.ObjectID},
		{"relation", key.Relation},
		{"user_object_type", key.Subject.ObjectType},
		{"user_object_id", key.Subject.ObjectID},
		{"user_relation", key.Subject.Relation},
	} {
		if part.value != "" {
			query.WriteString("\nAND t.")
			query.WriteString(part.column)
			query.WriteString(" = $M.")
			query.WriteString(part.column)
			args[part.column] = part.value
		}
	}
	inputs := []any{args}
	if len(filter.Conditions) > 0 {
		query.WriteString("\nAND t.condition_name IN ($tupleConditions[:])")
		inputs = append(inputs, tupleConditions(filter.Conditions))
	}
	if from != "" {
		query.WriteString("\nAND t.ulid >= $M.from_ulid")
		args["from_ulid"] = from
	}
	if limit >= 0 || from != "" {
		query.WriteString("\nORDER BY t.ulid")
	}
	if limit >= 0 {
		query.WriteString("\nLIMIT $M.row_limit")
		args["row_limit"] = limit
	}
	stmt, err := s.Prepare(query.String(), append(inputs, tupleRow{})...)
	if err != nil {
		return nil, errors.Capture(err)
	}
	return s.readTupleRows(ctx, stmt, inputs...)
}

// GetTuple reads a tuple with an exact key and optional condition names. A
// missing tuple is returned as nil.
func (s *AuthorisationState) GetTuple(ctx context.Context, store string, filter internal.TupleFilter, userType string) (*internal.Tuple, error) {
	query := selectTupleRows + `
WHERE t.store_id = $M.store_id AND t.object_type = $M.object_type AND t.object_id = $M.object_id
AND t.relation = $M.relation AND t.user_type = $M.user_type
AND t.user_object_type = $M.user_object_type AND t.user_object_id = $M.user_object_id
AND t.user_relation = $M.user_relation`
	key := filter.Key
	inputs := []any{sqlair.M{
		"store_id": store, "object_type": key.ObjectType, "object_id": key.ObjectID,
		"relation": key.Relation, "user_type": userType,
		"user_object_type": key.Subject.ObjectType, "user_object_id": key.Subject.ObjectID,
		"user_relation": key.Subject.Relation,
	}}
	if len(filter.Conditions) > 0 {
		query += "\nAND t.condition_name IN ($tupleConditions[:])"
		inputs = append(inputs, tupleConditions(filter.Conditions))
	}
	stmt, err := s.Prepare(query, append(inputs, tupleRow{})...)
	if err != nil {
		return nil, errors.Capture(err)
	}
	rows, err := s.readTupleRows(ctx, stmt, inputs...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

// GetUsersetTuples reads usersets and wildcards, optionally restricted by
// subject type and relation or by subject type and wildcard ID.
func (s *AuthorisationState) GetUsersetTuples(ctx context.Context, store string, filter internal.TupleFilter, usersets []internal.TupleSubject) ([]internal.Tuple, error) {
	query := selectTupleRows + "\nWHERE t.store_id = $M.store_id AND t.user_type = 'userset'"
	args := sqlair.M{"store_id": store}
	key := filter.Key
	if key.ObjectType != "" {
		query += "\nAND t.object_type = $M.object_type"
		args["object_type"] = key.ObjectType
	}
	if key.ObjectID != "" {
		query += "\nAND t.object_id = $M.object_id"
		args["object_id"] = key.ObjectID
	}
	if key.Relation != "" {
		query += "\nAND t.relation = $M.relation"
		args["relation"] = key.Relation
	}
	if len(usersets) > 0 {
		alternatives := make([]string, 0, len(usersets))
		for i, subject := range usersets {
			idx := strconv.Itoa(i)
			args["type"+idx] = subject.ObjectType
			predicate := "(t.user_object_type = $M.type" + idx
			if subject.ObjectID != "" {
				predicate += " AND t.user_object_id = $M.id" + idx
				args["id"+idx] = subject.ObjectID
			} else {
				predicate += " AND t.user_relation = $M.relation" + idx
				args["relation"+idx] = subject.Relation
			}
			alternatives = append(alternatives, predicate+")")
		}
		query += "\nAND (" + strings.Join(alternatives, " OR ") + ")"
	}
	inputs := []any{args}
	if len(filter.Conditions) > 0 {
		query += "\nAND t.condition_name IN ($tupleConditions[:])"
		inputs = append(inputs, tupleConditions(filter.Conditions))
	}
	// A variable number of userset predicates produces an unbounded number of
	// query shapes, so use sqlair.Prepare instead of s.Prepare to avoid
	// unbounded cache growth in StateBase.
	prepare := s.Prepare
	if len(usersets) > 0 {
		prepare = sqlair.Prepare
	}
	stmt, err := prepare(query, append(inputs, tupleRow{})...)
	if err != nil {
		return nil, errors.Capture(err)
	}
	return s.readTupleRows(ctx, stmt, inputs...)
}

// GetTuplesBySubjects reads tuples for the given subjects, object type and
// relation in ascending object ID order. A nil object ID list is unrestricted.
func (s *AuthorisationState) GetTuplesBySubjects(ctx context.Context, store, objectType, relation string, subjects []internal.TupleSubject, objectIDs, conditions []string) ([]internal.Tuple, error) {
	if len(subjects) == 0 || (objectIDs != nil && len(objectIDs) == 0) {
		return nil, ctx.Err()
	}
	query := selectTupleRows + `
WHERE t.store_id = $M.store_id AND t.object_type = $M.object_type AND t.relation = $M.relation`
	args := sqlair.M{"store_id": store, "object_type": objectType, "relation": relation}
	alternatives := make([]string, 0, len(subjects))
	for i, subject := range subjects {
		idx := strconv.Itoa(i)
		args["type"+idx] = subject.ObjectType
		args["id"+idx] = subject.ObjectID
		predicate := "(t.user_object_type = $M.type" + idx + " AND t.user_object_id = $M.id" + idx
		if subject.Relation != "" {
			predicate += " AND t.user_relation = $M.relation" + idx
			args["relation"+idx] = subject.Relation
		}
		alternatives = append(alternatives, predicate+")")
	}
	query += "\nAND (" + strings.Join(alternatives, " OR ") + ")"
	inputs := []any{args}
	if len(objectIDs) > 0 {
		query += "\nAND t.object_id IN ($tupleObjectIDs[:])"
		inputs = append(inputs, tupleObjectIDs(objectIDs))
	}
	if len(conditions) > 0 {
		query += "\nAND t.condition_name IN ($tupleConditions[:])"
		inputs = append(inputs, tupleConditions(conditions))
	}
	query += "\nORDER BY t.object_id"
	// A variable number of subject predicates produces an unbounded number of
	// query shapes, so use sqlair.Prepare instead of s.Prepare to avoid
	// unbounded cache growth in StateBase.
	stmt, err := sqlair.Prepare(query, append(inputs, tupleRow{})...)
	if err != nil {
		return nil, errors.Capture(err)
	}
	return s.readTupleRows(ctx, stmt, inputs...)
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
