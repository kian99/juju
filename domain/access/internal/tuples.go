// Copyright 2026 Canonical Ltd.
// Licensed under the AGPLv3, see LICENCE file for details.

package internal

// TupleSubject is the subject of an OpenFGA tuple, split into its components.
type TupleSubject struct {
	ObjectType string
	ObjectID   string
	Relation   string
}

// TupleKey identifies a relationship tuple independently of its condition.
type TupleKey struct {
	ObjectType string
	ObjectID   string
	Relation   string
	Subject    TupleSubject
}

// TupleFilter filters tuple keys and optionally their condition names.
type TupleFilter struct {
	Key        TupleKey
	Conditions []string
}

// Tuple is a stored relationship tuple and its pagination and condition data.
type Tuple struct {
	Key              TupleKey
	ConditionName    string
	ConditionContext []byte
	ULID             string
	InsertedAt       string
}
