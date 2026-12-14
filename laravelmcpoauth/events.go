package laravelmcpoauth

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/event"
)

// GrantCreated is dispatched after a new grant commits.
type GrantCreated struct {
	// GrantID identifies the new grant.
	GrantID string
}

// GrantRevoked is dispatched after revocation or retention pruning commits.
type GrantRevoked struct {
	// GrantID identifies the affected grant.
	GrantID string
	// Reason describes why the grant was revoked.
	Reason RevocationReason
}

// RevocationReason identifies what ended an OAuth grant.
type RevocationReason string

const (
	// ReasonUser indicates a user disconnected a client.
	ReasonUser RevocationReason = "user"
	// ReasonReplay indicates a refresh token replay.
	ReasonReplay RevocationReason = "replay"
	// ReasonPrune indicates retention pruning of a revoked grant.
	ReasonPrune RevocationReason = "prune"
	// ReasonApplication indicates revocation by the host application.
	ReasonApplication RevocationReason = "application"
)

// RefreshTokenReplayed is dispatched after replay revokes the grant.
type RefreshTokenReplayed struct {
	// GrantID identifies the affected grant.
	GrantID string
	// TokenID identifies the replayed token row.
	TokenID int64
}

func dispatchAfterCommit(ctx context.Context, payload any) error {
	return db.AfterCommit(ctx, func(ctx context.Context) error {
		return event.Dispatch(ctx, payload)
	})
}
