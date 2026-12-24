package idp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/require"

	"github.com/boogy/aws-oidc-warden/internal/config"
)

func TestLoaderAllOrNothing(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	good := config.IdPSigningKey{File: writeKey(t, ec, 0o600), Algorithm: "ES256", Status: "active"}
	bad := config.IdPSigningKey{File: "/does/not/exist", Algorithm: "ES256", Status: "verify_only"}

	tests := []struct {
		name    string
		keys    []config.IdPSigningKey
		wantErr bool
		wantLen int
	}{
		{"good only", []config.IdPSigningKey{good}, false, 1},
		{"good plus missing", []config.IdPSigningKey{good, bad}, true, 0},
		{"missing first", []config.IdPSigningKey{bad, good}, true, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testCfg()
			cfg.SigningKeys = tt.keys
			load := NewLoader(cfg, func(time.Duration) KMSAPI {
				t.Fatal("kms must not be used for PEM-only config")
				return nil
			}, nil)
			got, err := load(t.Context())
			if tt.wantErr {
				require.Error(t, err)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Len(t, got, tt.wantLen)
			require.Equal(t, "active", got[0].Status)
		})
	}
}

func TestLoaderKMSRotationPair(t *testing.T) {
	const signTimeout = 2 * time.Second
	newKMS := func(arn string) *fakeKMS {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		f := newFakeKMS(key, kmstypes.KeySpecEccNistP256, ecAlgs)
		f.keyID = arn
		return f
	}
	active := newKMS(testMRKARN)
	active.multiRegion = true
	active.mrc = &kmstypes.MultiRegionConfiguration{PrimaryKey: &kmstypes.MultiRegionKey{Region: aws.String("eu-west-1")}}

	pem, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cfg := testCfg()
	cfg.SignTimeout = signTimeout
	cfg.KMSAllowedRegions = []string{"eu-west-1"}
	cfg.SigningKeys = []config.IdPSigningKey{
		{KMSKeyID: testMRKARN, Algorithm: "ES256", Status: config.IdPKeyActive},
		{File: writeKey(t, pem, 0o600), Algorithm: "ES256", Status: "verify_only"},
	}
	load := NewLoader(cfg, func(got time.Duration) KMSAPI {
		require.Equal(t, signTimeout, got)
		return regionKMS{active, "eu-west-1"}
	}, nil)

	keys, err := load(t.Context())
	require.NoError(t, err)
	require.Len(t, keys, 2)
	require.Equal(t, config.IdPKeyActive, keys[0].Status)
	require.Equal(t, "verify_only", keys[1].Status)

	synctest.Test(t, func(t *testing.T) {
		active.blockSign = true
		start := time.Now()
		_, err := keys[0].Signer.Sign(t.Context(), []byte("h.p"))
		require.Error(t, err)
		require.Equal(t, signTimeout, time.Since(start))
	})
}
