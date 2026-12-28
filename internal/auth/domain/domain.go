package domain

import (
	"context"
	"time"
)

type User struct {
	SubjectID    string
	Username     string
	PasswordSalt []byte
	PasswordHash []byte
	Active       bool
}

type ResourceContext struct {
	Namespace      string
	ResourceID     string
	OwnerSubjectID string
	TenantID       string
	Version        uint64
}

type CheckInput struct {
	RequestID    string
	DecisionID   string
	CallerURISAN string
	Action       string
	Resource     ResourceContext
	TokenDigest  []byte
}

type Decision struct {
	RequestID     string
	DecisionID    string
	CallerID      string
	SubjectID     string
	Action        string
	Resource      ResourceContext
	Outcome       string
	DenyReason    string
	PolicyVersion string
	EvaluatedAt   time.Time
}

type Repository interface {
	FindUserByUsername(context.Context, string) (User, error)
	SeedUser(context.Context, User) error
	CreateSession(context.Context, string, []byte, time.Duration, string, string) (time.Time, error)
	RecordLoginFailure(context.Context, string, string) error
	RevokeSession(context.Context, []byte, string, string) error
	CheckAndAudit(context.Context, CheckInput) (Decision, error)
}
