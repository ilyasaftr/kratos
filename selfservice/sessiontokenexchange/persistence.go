// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sessiontokenexchange

import (
	"context"
	"database/sql"
	"time"

	"github.com/gofrs/uuid"
)

// Exchange code lifetimes. A code is created with the login/registration
// flow and stays pending while the user authenticates at the provider, so
// the pending window matches the default flow lifespan. Once a session is
// attached the code is a bearer credential for that session, so redemption
// must happen quickly and exactly once.
const (
	PendingTTL    = time.Hour
	RedemptionTTL = 10 * time.Minute
)

type Codes struct {
	InitCode     string
	ReturnToCode string
}

type Exchanger struct {
	ID        uuid.UUID     `db:"id"`
	NID       uuid.UUID     `db:"nid"`
	FlowID    uuid.UUID     `db:"flow_id"`
	SessionID uuid.NullUUID `db:"session_id"`

	InitCode     string `db:"init_code"`
	ReturnToCode string `db:"return_to_code"`

	// ExpiresAt bounds redemption: PendingTTL after creation while no
	// session is attached, RedemptionTTL after a session is attached.
	// NULL (rows predating the expiry migration) is treated as expired.
	ExpiresAt sql.NullTime `db:"expires_at"`

	// ConsumedAt is set atomically on the single successful redemption;
	// a consumed code can never be redeemed again.
	ConsumedAt sql.NullTime `db:"consumed_at"`

	// CreatedAt is a helper struct field for gobuffalo.pop.
	CreatedAt time.Time `db:"created_at"`

	// UpdatedAt is a helper struct field for gobuffalo.pop.
	UpdatedAt time.Time `db:"updated_at"`
}

func (Exchanger) TableName() string { return "session_token_exchanges" }

type (
	Persister interface {
		CreateSessionTokenExchanger(ctx context.Context, flowID uuid.UUID) (e *Exchanger, err error)
		GetExchangerFromCode(ctx context.Context, initCode string, returnToCode string) (*Exchanger, error)
		GetExchangerFromCodeAllowPending(ctx context.Context, initCode string, returnToCode string) (*Exchanger, error)
		UpdateSessionOnExchanger(ctx context.Context, flowID uuid.UUID, sessionID uuid.UUID) error
		CodeForFlow(ctx context.Context, flowID uuid.UUID) (codes *Codes, found bool, err error)
		MoveToNewFlow(ctx context.Context, oldFlow, newFlow uuid.UUID) error

		DeleteExpiredExchangers(context.Context, time.Time, int) error
	}

	PersistenceProvider interface {
		SessionTokenExchangePersister() Persister
	}
)
