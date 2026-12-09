// Copyright 2026 Canonical Ltd.
// Licensed under the AGPLv3, see LICENCE file for details.

package service

import (
	"context"
	"math"
	"time"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/storage/adapter"
	"github.com/openfga/openfga/pkg/tuple"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/juju/juju/domain/access/internal"
	"github.com/juju/juju/internal/errors"
)

// AuthorisationState reads the rows used by the OpenFGA tuple reader.
type AuthorisationState interface {
	GetTuples(context.Context, string, internal.TupleFilter, string, int) ([]internal.Tuple, error)
	GetTuple(context.Context, string, internal.TupleFilter, string) (*internal.Tuple, error)
	GetUsersetTuples(context.Context, string, internal.TupleFilter, []internal.TupleSubject) ([]internal.Tuple, error)
	GetTuplesBySubjects(context.Context, string, string, string, []internal.TupleSubject, []string, []string) ([]internal.Tuple, error)
}

// AuthorisationService exposes OpenFGA tuple reads backed by the controller
// database. It does not own or close the database.
type AuthorisationService struct {
	st AuthorisationState
}

var _ storage.RelationshipTupleReader = (*AuthorisationService)(nil)

// NewAuthorisationService creates an OpenFGA reader using the supplied state.
func NewAuthorisationService(st AuthorisationState) *AuthorisationService {
	return &AuthorisationService{st: st}
}

// Querier implements [storage.RelationshipTupleReader]. It is an upcoming feature
// in OpenFGA for further optimisations to queries.
//
// We return nil so OpenFGA uses Juju's SQLair tuple readers. The upstream SQLite
// querier runs directly on a database connection and returns a live cursor.
// Supporting it would require a Juju adapter that executes the full typed query interface
// through the transaction runner without letting a live SQL cursor escape.
//
// See https://github.com/openfga/openfga/blob/v1.23.0/CHANGELOG.md#1230---2026-11-20
// "Returning nil is safe (especially for non-SQL datastores) but skips future SQL optimizations."
func (*AuthorisationService) Querier(openfgav1.ConsistencyPreference) adapter.Querier {
	return nil
}

// Read implements [storage.RelationshipTupleReader].
func (s *AuthorisationService) Read(ctx context.Context, store string, filter storage.ReadFilter, _ storage.ReadOptions) (storage.TupleIterator, error) {
	rows, err := s.st.GetTuples(ctx, store, encodeTupleFilter(filter), "", -1)
	return newTupleIterator(ctx, rows, false, err)
}

// ReadPage implements [storage.RelationshipTupleReader].
func (s *AuthorisationService) ReadPage(ctx context.Context, store string, filter storage.ReadFilter, options storage.ReadPageOptions) ([]*openfgav1.Tuple, string, error) {
	page := options.Pagination
	if page.PageSize <= 0 {
		page.PageSize = storage.DefaultPageSize
	}
	limit := page.PageSize
	if limit < math.MaxInt {
		limit++
	}
	rows, err := s.st.GetTuples(ctx, store, encodeTupleFilter(filter), page.From, limit)
	if err != nil {
		return nil, "", errors.Capture(err)
	}
	var next string
	if len(rows) > page.PageSize {
		// OpenFGA's SQLite cursor identifies the first row of the next page.
		next = rows[page.PageSize].ULID
		rows = rows[:page.PageSize]
	}
	tuples, err := decodeTuples(ctx, rows)
	if err != nil {
		return nil, "", err
	}
	return tuples, next, nil
}

// ReadUserTuple implements [storage.RelationshipTupleReader].
func (s *AuthorisationService) ReadUserTuple(ctx context.Context, store string, filter storage.ReadUserTupleFilter, _ storage.ReadUserTupleOptions) (*openfgav1.Tuple, error) {
	row, err := s.st.GetTuple(ctx, store, encodeTupleFilter(filter), string(tuple.GetUserTypeFromUser(filter.User)))
	if err != nil {
		return nil, errors.Capture(err)
	}
	if row == nil {
		return nil, storage.ErrNotFound
	}
	return decodeTuple(*row)
}

// ReadUsersetTuples implements [storage.RelationshipTupleReader].
func (s *AuthorisationService) ReadUsersetTuples(ctx context.Context, store string, filter storage.ReadUsersetTuplesFilter, _ storage.ReadUsersetTuplesOptions) (storage.TupleIterator, error) {
	var subjects []internal.TupleSubject
	for _, ref := range filter.AllowedUserTypeRestrictions {
		switch ref.GetRelationOrWildcard().(type) {
		case *openfgav1.RelationReference_Relation:
			subjects = append(subjects, internal.TupleSubject{ObjectType: ref.GetType(), Relation: ref.GetRelation()})
		case *openfgav1.RelationReference_Wildcard:
			subjects = append(subjects, internal.TupleSubject{ObjectType: ref.GetType(), ObjectID: tuple.Wildcard})
		}
	}
	if len(filter.AllowedUserTypeRestrictions) > 0 && len(subjects) == 0 {
		return newTupleIterator(ctx, nil, false, nil)
	}
	rows, err := s.st.GetUsersetTuples(ctx, store, encodeTupleFilter(storage.ReadFilter{
		Object: filter.Object, Relation: filter.Relation, Conditions: filter.Conditions,
	}), subjects)
	return newTupleIterator(ctx, rows, false, err)
}

// ReadStartingWithUser implements [storage.RelationshipTupleReader].
func (s *AuthorisationService) ReadStartingWithUser(ctx context.Context, store string, filter storage.ReadStartingWithUserFilter, _ storage.ReadStartingWithUserOptions) (storage.TupleIterator, error) {
	subjects := make([]internal.TupleSubject, len(filter.UserFilter))
	for i, ref := range filter.UserFilter {
		objType, id, rel := tuple.ToUserPartsFromObjectRelation(ref)
		subjects[i] = internal.TupleSubject{ObjectType: objType, ObjectID: id, Relation: rel}
	}
	var objectIDs []string
	if filter.ObjectIDs != nil {
		objectIDs = filter.ObjectIDs.Values()
		if len(objectIDs) == 0 {
			return newTupleIterator(ctx, nil, true, nil)
		}
	}
	rows, err := s.st.GetTuplesBySubjects(ctx, store, filter.ObjectType, filter.Relation, subjects, objectIDs, filter.Conditions)
	return newTupleIterator(ctx, rows, true, err)
}

func encodeTupleFilter(filter storage.ReadFilter) internal.TupleFilter {
	objType, objID := tuple.SplitObject(filter.Object)
	subjectType, subjectID, subjectRelation := tuple.ToUserParts(filter.User)
	return internal.TupleFilter{
		Key: internal.TupleKey{
			ObjectType: objType, ObjectID: objID, Relation: filter.Relation,
			Subject: internal.TupleSubject{ObjectType: subjectType, ObjectID: subjectID, Relation: subjectRelation},
		},
		Conditions: filter.Conditions,
	}
}

func newTupleIterator(ctx context.Context, rows []internal.Tuple, ordered bool, err error) (storage.TupleIterator, error) {
	if err != nil {
		return nil, errors.Capture(err)
	}
	tuples, err := decodeTuples(ctx, rows)
	if err != nil {
		return nil, err
	}
	return tupleIterator{TupleIterator: storage.NewStaticTupleIterator(tuples), ordered: ordered}, nil
}

// Only reverse reads are ordered by object ID; the static iterator cannot
// infer ordering from the slice it receives.
type tupleIterator struct {
	storage.TupleIterator
	ordered bool
}

func (i tupleIterator) IsOrdered() bool { return i.ordered }

func decodeTuples(ctx context.Context, rows []internal.Tuple) ([]*openfgav1.Tuple, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	tuples := make([]*openfgav1.Tuple, len(rows))
	for i, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		decoded, err := decodeTuple(row)
		if err != nil {
			return nil, err
		}
		tuples[i] = decoded
	}
	return tuples, nil
}

func decodeTuple(row internal.Tuple) (*openfgav1.Tuple, error) {
	insertedAt, err := time.Parse(time.RFC3339Nano, row.InsertedAt)
	if err != nil {
		return nil, errors.Errorf("parsing tuple timestamp: %w", err)
	}
	var conditionContext *structpb.Struct
	if row.ConditionName != "" && len(row.ConditionContext) > 0 {
		conditionContext = &structpb.Struct{}
		if err := proto.Unmarshal(row.ConditionContext, conditionContext); err != nil {
			return nil, errors.Errorf("decoding tuple condition context: %w", err)
		}
	}
	record := storage.TupleRecord{
		ObjectType: row.Key.ObjectType, ObjectID: row.Key.ObjectID, Relation: row.Key.Relation,
		UserObjectType: row.Key.Subject.ObjectType, UserObjectID: row.Key.Subject.ObjectID,
		UserRelation: row.Key.Subject.Relation, ConditionName: row.ConditionName,
		ConditionContext: conditionContext, InsertedAt: insertedAt,
	}
	return record.AsTuple(), nil
}
