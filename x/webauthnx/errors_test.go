// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package webauthnx_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/herodot"
	"github.com/ory/kratos/x/webauthnx"
)

func TestErrCreateCredential(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"invalid attestation":   {protocol.ErrInvalidAttestation.WithInfo("dev-only"), http.StatusBadRequest},
		"attestation format":    {protocol.ErrAttestationFormat.WithInfo("Credential public key algorithm not supported"), http.StatusBadRequest},
		"unsupported algorithm": {protocol.ErrUnsupportedAlgorithm, http.StatusBadRequest},
		"challenge mismatch":    {protocol.ErrChallengeMismatch, http.StatusBadRequest},
		"verification":          {protocol.ErrVerification, http.StatusBadRequest},
		"policy restriction":    {protocol.ErrPolicyRestriction, http.StatusBadRequest},
		"metadata":              {protocol.ErrMetadata, http.StatusInternalServerError},
		"not implemented":       {protocol.ErrNotImplemented, http.StatusInternalServerError},
		"spec not implemented":  {protocol.ErrNotSpecImplemented, http.StatusInternalServerError},
		"non-protocol":          {errors.New("boom"), http.StatusInternalServerError},
	} {
		t.Run("case="+name, func(t *testing.T) {
			err := webauthnx.ErrCreateCredential(tc.err)
			var carrier herodot.StatusCodeCarrier
			require.True(t, errors.As(err, &carrier))
			assert.Equal(t, tc.want, carrier.StatusCode())
			assert.NotContains(t, err.Error(), "dev-only")
		})
	}
}
