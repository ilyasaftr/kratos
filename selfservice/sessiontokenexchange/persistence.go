// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sessiontokenexchange

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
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

	// InitCode and ReturnToCode are the plaintext exchange codes,
	// transient only: they are derived from the exchanger ID and a server
	// secret (DeriveCodes) and only their SHA-512 hashes are persisted.
	InitCode     string `db:"-"`
	ReturnToCode string `db:"-"`

	InitCodeHash     string `db:"init_code"`
	ReturnToCodeHash string `db:"return_to_code"`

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

// HashCode returns the SHA-512 hex digest under which an exchange code is
// stored.
func HashCode(code string) string {
	sum := sha512.Sum512([]byte(code))
	return hex.EncodeToString(sum[:])
}

// DeriveCodes deterministically derives the init and return-to codes for
// an exchanger from a server secret: HMAC-SHA-512 with HKDF-SHA-512
// 64-byte keys, domain-separated per code. Derivation from the exchanger
// ID (not the flow ID) keeps codes stable when the exchanger moves
// between flows.
func DeriveCodes(secret []byte, exchangerID uuid.UUID) Codes {
	derive := func(purpose string) string {
		key, err := hkdf.Key(sha512.New, secret, nil, purpose, 64)
		if err != nil {
			panic(err) // HKDF-SHA-512 with a 64-byte output cannot fail.
		}
		mac := hmac.New(sha512.New, key)
		mac.Write([]byte(exchangerID.String()))
		return hex.EncodeToString(mac.Sum(nil))[:64]
	}
	return Codes{
		InitCode:     derive("kratos/session-token-exchange/init-code"),
		ReturnToCode: derive("kratos/session-token-exchange/return-to-code"),
	}
}
