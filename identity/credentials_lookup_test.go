// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package identity_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ory/x/sqlxx"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/identity"
)

func TestHashRecoveryCode(t *testing.T) {
	h := identity.HashRecoveryCode("foo")
	assert.Len(t, h, 128)
	assert.Equal(t, h, identity.HashRecoveryCode("foo"))
	assert.NotEqual(t, h, identity.HashRecoveryCode("bar"))
}

func TestPlaintextCodesToNode(t *testing.T) {
	n := identity.PlaintextCodesToNode([]string{"foo", "bar"})
	require.NotNil(t, n)
	raw, err := json.Marshal(n)
	require.NoError(t, err)
	rendered := string(raw)
	assert.Contains(t, rendered, "foo")
	assert.Contains(t, rendered, "bar")
}

func TestRemainingRecoveryCodes(t *testing.T) {
	used := sqlxx.NullTime(time.Now().UTC())
	conf := &identity.CredentialsLookupConfig{RecoveryCodes: []identity.RecoveryCode{
		{CodeHash: "a"},
		{CodeHash: "b", UsedAt: used},
		{CodeHash: "c"},
	}}
	assert.Equal(t, 2, conf.RemainingRecoveryCodes())
	assert.Equal(t, 0, (&identity.CredentialsLookupConfig{}).RemainingRecoveryCodes())
}
