// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sql_test

import (
	"context"
	"testing"
	"time"

	"github.com/go-faker/faker/v4"
	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/driver/config"
	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/pkg"
	"github.com/ory/kratos/session"
	"github.com/ory/x/contextx"
)

func TestPersister_SessionCapAndDeactivation(t *testing.T) {
	t.Parallel()

	_, reg := pkg.NewFastRegistryWithMocks(t)
	p := reg.Persister()
	ctx := contextx.WithConfigValues(context.Background(), map[string]any{
		config.ViperKeySessionMaxActivePerIdentity: 3,
		"identity.schemas":                         []map[string]any{{"id": "default", "url": "base64://eyIkaWQiOiAiaHR0cHM6Ly9leGFtcGxlLm9yZy9zY2hlbWEuanNvbiIsICIkc2NoZW1hIjogImh0dHA6Ly9qc29uLXNjaGVtYS5vcmcvZHJhZnQtMDcvc2NoZW1hIyIsICJ0eXBlIjogIm9iamVjdCIsICJwcm9wZXJ0aWVzIjogeyJ0cmFpdHMiOiB7InR5cGUiOiAib2JqZWN0IiwgInByb3BlcnRpZXMiOiB7ImVtYWlsIjogeyJ0eXBlIjogInN0cmluZyJ9fSwgImFkZGl0aW9uYWxQcm9wZXJ0aWVzIjogdHJ1ZX19fQ=="}},
		"identity.default_schema_id":               "default",
	})

	ident := &identity.Identity{}
	require.NoError(t, faker.FakeData(ident))
	ident.State = identity.StateActive
	ident.Credentials = nil
	ident.SchemaID = "default"
	ident.Traits = identity.Traits(`{"email":"cap@example.org"}`)
	require.NoError(t, p.CreateIdentity(ctx, ident))

	mk := func(issued time.Time) *session.Session {
		s := &session.Session{
			ID: uuid.Must(uuid.NewV4()), IdentityID: ident.ID, Active: true,
			IssuedAt: issued, ExpiresAt: issued.Add(24 * time.Hour),
			AuthenticatorAssuranceLevel: identity.AuthenticatorAssuranceLevel1,
		}
		require.NoError(t, p.UpsertSession(ctx, s))
		return s
	}
	base := time.Now().UTC().Add(-time.Hour)
	s1 := mk(base)
	s2 := mk(base.Add(time.Minute))
	s3 := mk(base.Add(2 * time.Minute))
	s4 := mk(base.Add(3 * time.Minute)) // beyond cap 3: oldest evicted

	_, err := p.GetSession(ctx, s1.ID, session.ExpandNothing)
	assert.Error(t, err, "oldest session must be evicted beyond the cap")
	for _, s := range []*session.Session{s2, s3, s4} {
		got, err := p.GetSession(ctx, s.ID, session.ExpandNothing)
		require.NoError(t, err)
		assert.True(t, got.Active)
	}

	// Deactivation revokes all remaining sessions.
	ident.State = identity.StateInactive
	require.NoError(t, p.UpdateIdentity(ctx, ident))
	for _, s := range []*session.Session{s2, s3, s4} {
		got, err := p.GetSession(ctx, s.ID, session.ExpandNothing)
		require.NoError(t, err)
		assert.False(t, got.Active, "deactivation must revoke sessions")
	}
}
