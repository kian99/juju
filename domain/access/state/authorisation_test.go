// Copyright 2026 Canonical Ltd.
// Licensed under the AGPLv3, see LICENCE file for details.

package state_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/canonical/sqlair"
	"github.com/juju/tc"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/tuple"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	coredatabase "github.com/juju/juju/core/database"
	"github.com/juju/juju/domain/access/service"
	"github.com/juju/juju/domain/access/state"
	schematesting "github.com/juju/juju/domain/schema/testing"
)

const readStore = "test-store"

type authorisationReadSuite struct {
	schematesting.ControllerSuite
	reader *service.AuthorisationService
}

func TestAuthorisationReadSuite(t *testing.T) {
	tc.Run(t, &authorisationReadSuite{})
}

func (s *authorisationReadSuite) SetUpTest(c *tc.C) {
	s.ControllerSuite.SetUpTest(c)
	s.reader = service.NewAuthorisationService(state.NewAuthorisationState(s.TxnRunnerFactory()))
}

func (s *authorisationReadSuite) TestReadPartialFiltersAndIterator(c *tc.C) {
	s.insert(c, readStore, 1, "offer:a", "read", "group:ops#member", "", nil)
	s.insert(c, readStore, 2, "offer:b", "read", "group:ops#owner", "", nil)
	s.insert(c, readStore, 3, "model:b", "read", "group:ops#owner", "", nil)
	s.insert(c, readStore, 4, "offer:b", "read", "group:dev#member", "", nil)
	s.insert(c, "other-store", 1, "offer:b", "read", "group:ops#member", "", nil)

	ctx := c.Context()
	iter, err := s.reader.Read(ctx, readStore, storage.ReadFilter{Object: "offer:", User: "group:ops"}, storage.ReadOptions{})
	c.Assert(err, tc.ErrorIsNil)
	defer iter.Stop()
	head, err := iter.Head(ctx)
	c.Assert(err, tc.ErrorIsNil)
	again, err := iter.Head(ctx)
	c.Assert(err, tc.ErrorIsNil)
	c.Check(again, tc.Equals, head)
	c.Check(collectTuples(c, iter), tc.SameContents, []string{"offer:a#read@group:ops#member", "offer:b#read@group:ops#owner"})

	iter, err = s.reader.Read(ctx, readStore, storage.ReadFilter{
		Object: "offer:b", User: "group:ops#owner",
	}, storage.ReadOptions{})
	c.Assert(err, tc.ErrorIsNil)
	c.Check(collectTuples(c, iter), tc.DeepEquals, []string{"offer:b#read@group:ops#owner"})

	iter, err = s.reader.Read(ctx, readStore, storage.ReadFilter{}, storage.ReadOptions{})
	c.Assert(err, tc.ErrorIsNil)
	c.Check(collectTuples(c, iter), tc.HasLen, 4)
	iter.Stop()
	_, err = iter.Next(ctx)
	c.Check(err, tc.ErrorIs, storage.ErrIteratorDone)
}

func (s *authorisationReadSuite) TestReadParentWithSubjectTypeFilter(c *tc.C) {
	s.insert(c, readStore, 1, "offer:a", "parent_model", "model:parent", "", nil)
	s.insert(c, readStore, 2, "offer:a", "parent_model", "model:conditional", "active", nil)
	s.insert(c, readStore, 3, "offer:a", "parent_model", "controller:parent", "", nil)
	s.insert(c, readStore, 4, "offer:a", "read", "model:parent", "", nil)
	s.insert(c, readStore, 5, "offer:b", "parent_model", "model:parent", "", nil)
	s.insert(c, "other-store", 1, "offer:a", "parent_model", "model:other", "", nil)

	iter, err := s.reader.Read(c.Context(), readStore, storage.ReadFilter{
		Object: "offer:a", Relation: "parent_model", User: "model:", Conditions: []string{""},
	}, storage.ReadOptions{})
	c.Assert(err, tc.ErrorIsNil)
	c.Check(collectTuples(c, iter), tc.DeepEquals, []string{"offer:a#parent_model@model:parent"})
}

func (s *authorisationReadSuite) TestReadExactTupleAndCondition(c *tc.C) {
	ctx := c.Context()
	condition, err := structpb.NewStruct(map[string]any{"region": "test", "enabled": true})
	c.Assert(err, tc.ErrorIsNil)
	data, err := proto.Marshal(condition)
	c.Assert(err, tc.ErrorIsNil)
	s.insert(c, readStore, 1, "offer:a", "read", "group:ops#member", "active", data)
	s.insert(c, readStore, 2, "offer:a", "read", "group:ops#owner", "", nil)
	s.insert(c, readStore, 3, "offer:a", "read", "user:alice", "", nil)

	filter := storage.ReadUserTupleFilter{
		Object: "offer:a", Relation: "read", User: "group:ops#member", Conditions: []string{"active"},
	}
	got, err := s.reader.ReadUserTuple(ctx, readStore, filter, storage.ReadUserTupleOptions{})
	c.Assert(err, tc.ErrorIsNil)
	c.Check(got.GetKey().GetUser(), tc.Equals, "group:ops#member")
	c.Check(got.GetKey().GetCondition().GetName(), tc.Equals, "active")
	c.Check(got.GetKey().GetCondition().GetContext().AsMap(), tc.DeepEquals, condition.AsMap())
	c.Check(got.GetTimestamp().AsTime(), tc.DeepEquals, time.Date(2026, 12, 9, 9, 0, 0, 123000000, time.UTC))

	filter.Conditions = []string{""}
	_, err = s.reader.ReadUserTuple(ctx, readStore, filter, storage.ReadUserTupleOptions{})
	c.Check(err, tc.ErrorIs, storage.ErrNotFound)
	filter.User = "group:ops"
	_, err = s.reader.ReadUserTuple(ctx, readStore, filter, storage.ReadUserTupleOptions{})
	c.Check(err, tc.ErrorIs, storage.ErrNotFound)
	filter.User = "user:alice"
	got, err = s.reader.ReadUserTuple(ctx, readStore, filter, storage.ReadUserTupleOptions{})
	c.Assert(err, tc.ErrorIsNil)
	c.Check(got.GetKey().GetCondition(), tc.IsNil)
}

func (s *authorisationReadSuite) TestReadPageBetweenMatchingTuples(c *tc.C) {
	ctx := c.Context()
	for i, relation := range []string{"read", "write", "read", "read", "write"} {
		s.insert(c, readStore, i+1, fmt.Sprintf("offer:%d", i+1), relation, "user:*", "", nil)
	}
	s.insert(c, "other-store", 3, "offer:outside", "read", "user:*", "", nil)

	filter := storage.ReadFilter{Object: "offer:", Relation: "read", Conditions: []string{""}}
	page := storage.ReadPageOptions{Pagination: storage.PaginationOptions{PageSize: 2}}
	first, next, err := s.reader.ReadPage(ctx, readStore, filter, page)
	c.Assert(err, tc.ErrorIsNil)
	c.Assert(first, tc.HasLen, 2)
	c.Check(first[0].GetKey().GetObject(), tc.Equals, "offer:1")
	c.Check(first[1].GetKey().GetObject(), tc.Equals, "offer:3")
	c.Check(next, tc.Equals, tupleULID(4))

	page.Pagination.From = next
	last, next, err := s.reader.ReadPage(ctx, readStore, filter, page)
	c.Assert(err, tc.ErrorIsNil)
	c.Assert(last, tc.HasLen, 1)
	c.Check(last[0].GetKey().GetObject(), tc.Equals, "offer:4")
	c.Check(next, tc.Equals, "")
}

func (s *authorisationReadSuite) TestReadRejectsCorruptConditionWithoutReturningPartialResults(c *tc.C) {
	s.insert(c, readStore, 1, "offer:a", "read", "user:alice", "", nil)
	s.insert(c, readStore, 2, "offer:b", "read", "user:alice", "active", []byte{0xff})

	ctx := c.Context()
	iter, err := s.reader.Read(ctx, readStore, storage.ReadFilter{}, storage.ReadOptions{})
	c.Check(err, tc.ErrorMatches, ".*decoding tuple condition context.*")
	c.Check(iter, tc.IsNil)

	page := storage.ReadPageOptions{Pagination: storage.PaginationOptions{PageSize: 2}}
	rows, next, err := s.reader.ReadPage(ctx, readStore, storage.ReadFilter{}, page)
	c.Check(err, tc.ErrorMatches, ".*decoding tuple condition context.*")
	c.Check(rows, tc.IsNil)
	c.Check(next, tc.Equals, "")
}

func (s *authorisationReadSuite) TestReadUsersetsAndTypedWildcard(c *tc.C) {
	s.insert(c, readStore, 1, "offer:a", "read", "user:*", "", nil)
	s.insert(c, readStore, 2, "offer:a", "read", "group:ops#member", "active", nil)
	s.insert(c, readStore, 3, "offer:a", "read", "group:ops#owner", "", nil)
	s.insert(c, readStore, 4, "offer:a", "read", "group:*", "", nil)
	s.insert(c, readStore, 5, "offer:a", "read", "user:alice", "", nil)
	s.insert(c, readStore, 6, "offer:b", "read", "group:dev#member", "", nil)
	s.insert(c, readStore, 7, "model:b", "read", "group:dev#member", "", nil)

	filter := storage.ReadUsersetTuplesFilter{Object: "offer:a", Relation: "read"}
	iter, err := s.reader.ReadUsersetTuples(c.Context(), readStore, filter, storage.ReadUsersetTuplesOptions{})
	c.Assert(err, tc.ErrorIsNil)
	c.Check(collectTuples(c, iter), tc.HasLen, 4)

	filter.AllowedUserTypeRestrictions = []*openfgav1.RelationReference{
		{Type: "user", RelationOrWildcard: &openfgav1.RelationReference_Wildcard{Wildcard: &openfgav1.Wildcard{}}},
		{Type: "group", RelationOrWildcard: &openfgav1.RelationReference_Relation{Relation: "member"}},
	}
	iter, err = s.reader.ReadUsersetTuples(c.Context(), readStore, filter, storage.ReadUsersetTuplesOptions{})
	c.Assert(err, tc.ErrorIsNil)
	c.Check(collectTuples(c, iter), tc.SameContents, []string{"offer:a#read@user:*", "offer:a#read@group:ops#member"})

	filter.Conditions = []string{"active"}
	iter, err = s.reader.ReadUsersetTuples(c.Context(), readStore, filter, storage.ReadUsersetTuplesOptions{})
	c.Assert(err, tc.ErrorIsNil)
	c.Check(collectTuples(c, iter), tc.DeepEquals, []string{"offer:a#read@group:ops#member"})

	filter.Object = "offer:"
	filter.Conditions = []string{"active", ""}
	iter, err = s.reader.ReadUsersetTuples(c.Context(), readStore, filter, storage.ReadUsersetTuplesOptions{})
	c.Assert(err, tc.ErrorIsNil)
	c.Check(collectTuples(c, iter), tc.SameContents, []string{
		"offer:a#read@user:*", "offer:a#read@group:ops#member", "offer:b#read@group:dev#member",
	})
}

func (s *authorisationReadSuite) TestReadStartingWithUser(c *tc.C) {
	s.insert(c, readStore, 1, "offer:z", "read", "user:*", "", nil)
	s.insert(c, readStore, 2, "offer:b", "read", "group:ops#member", "", nil)
	s.insert(c, readStore, 3, "offer:a", "read", "user:alice@external", "", nil)
	s.insert(c, readStore, 4, "offer:a", "read", "user:*", "", nil)
	s.insert(c, readStore, 5, "offer:c", "read", "group:ops#owner", "", nil)
	s.insert(c, readStore, 6, "offer:d", "read", "user:alice@external", "conditional", nil)
	s.insert(c, readStore, 7, "model:a", "read", "user:*", "", nil)

	filter := storage.ReadStartingWithUserFilter{
		ObjectType: "offer", Relation: "read",
		UserFilter: []*openfgav1.ObjectRelation{
			{Object: "group:ops", Relation: "member"}, {Object: "user:alice@external"},
			{Object: "user:*"}, {Object: "user:*"},
		},
		ObjectIDs: storage.NewSortedSet("a", "b", "c", "d"), Conditions: []string{""},
	}
	options := storage.ReadStartingWithUserOptions{WithResultsSortedAscending: true}
	iter, err := s.reader.ReadStartingWithUser(c.Context(), readStore, filter, options)
	c.Assert(err, tc.ErrorIsNil)
	c.Check(iter.IsOrdered(), tc.IsTrue)
	got := collectTuples(c, iter)
	c.Assert(got, tc.HasLen, 3)
	c.Check(got[:2], tc.SameContents, []string{"offer:a#read@user:*", "offer:a#read@user:alice@external"})
	c.Check(got[2], tc.Equals, "offer:b#read@group:ops#member")

	filter.UserFilter = []*openfgav1.ObjectRelation{{Object: "group:ops"}}
	iter, err = s.reader.ReadStartingWithUser(c.Context(), readStore, filter, options)
	c.Assert(err, tc.ErrorIsNil)
	c.Check(collectTuples(c, iter), tc.DeepEquals, []string{"offer:b#read@group:ops#member", "offer:c#read@group:ops#owner"})

	filter.ObjectIDs = storage.NewSortedSet()
	iter, err = s.reader.ReadStartingWithUser(c.Context(), readStore, filter, options)
	c.Assert(err, tc.ErrorIsNil)
	c.Check(collectTuples(c, iter), tc.HasLen, 0)
}

func (s *authorisationReadSuite) TestReadDiscardsFailedAttempt(c *tc.C) {
	s.insert(c, readStore, 1, "offer:a", "read", "user:alice", "", nil)
	failure := errors.New("read attempt failed after filling rows")
	runner := &retryReadRunner{TxnRunner: s.TxnRunner(), afterRead: func(ctx context.Context) error {
		return s.TxnRunner().StdTxn(ctx, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "DELETE FROM openfga_tuple WHERE store_id = ?", readStore)
			return err
		})
	}, failure: failure}
	factory := func(context.Context) (coredatabase.TxnRunner, error) { return runner, nil }
	reader := service.NewAuthorisationService(state.NewAuthorisationState(factory))

	rows, token, err := reader.ReadPage(c.Context(), readStore, storage.ReadFilter{}, storage.ReadPageOptions{})
	c.Check(err, tc.ErrorIs, failure)
	c.Check(rows, tc.IsNil)
	c.Check(token, tc.Equals, "")

	runner.failure = nil
	iter, err := reader.Read(c.Context(), readStore, storage.ReadFilter{}, storage.ReadOptions{})
	c.Assert(err, tc.ErrorIsNil)
	c.Check(collectTuples(c, iter), tc.HasLen, 0)

	s.insert(c, readStore, 1, "offer:a", "read", "user:alice", "", nil)
	result, err := reader.ReadUserTuple(c.Context(), readStore, storage.ReadUserTupleFilter{
		Object: "offer:a", Relation: "read", User: "user:alice",
	}, storage.ReadUserTupleOptions{})
	c.Check(err, tc.ErrorIs, storage.ErrNotFound)
	c.Check(result, tc.IsNil)
}

type retryReadRunner struct {
	coredatabase.TxnRunner
	afterRead func(context.Context) error
	failure   error
}

func (r *retryReadRunner) Txn(ctx context.Context, fn func(context.Context, *sqlair.TX) error) error {
	if err := r.TxnRunner.Txn(ctx, fn); err != nil {
		return err
	}
	if r.failure != nil {
		return r.failure
	}
	if err := r.afterRead(ctx); err != nil {
		return err
	}
	return r.TxnRunner.Txn(ctx, fn)
}

func (s *authorisationReadSuite) insert(c *tc.C, store string, id int, object, relation, subject, condition string, data []byte) {
	c.Helper()
	objType, objID := tuple.SplitObject(object)
	userType, userID, userRelation := tuple.ToUserParts(subject)
	_, err := s.DB().ExecContext(c.Context(), `
INSERT INTO openfga_tuple (store_id, object_type, object_id, relation, user_object_type, user_object_id,
                           user_relation, user_type, condition_name, condition_context, ulid, inserted_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '2026-12-09T09:00:00.123Z')`,
		store, objType, objID, relation, userType, userID, userRelation, string(tuple.GetUserTypeFromUser(subject)),
		condition, data, tupleULID(id))
	c.Assert(err, tc.ErrorIsNil)
}

func tupleULID(id int) string { return fmt.Sprintf("%026d", id) }

func collectTuples(c *tc.C, iter storage.TupleIterator) []string {
	c.Helper()
	defer iter.Stop()
	var tuples []string
	for {
		item, err := iter.Next(c.Context())
		if errors.Is(err, storage.ErrIteratorDone) {
			return tuples
		}
		c.Assert(err, tc.ErrorIsNil)
		tuples = append(tuples, tuple.TupleKeyToString(item.GetKey()))
	}
}
