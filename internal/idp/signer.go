package idp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
)

// Signer produces JOSE-format JWS signatures over a signing input.
type Signer interface {
	Algorithm() string
	KeyID() string
	Public() crypto.PublicKey
	Sign(ctx context.Context, signingInput []byte) ([]byte, error)
}

var ecCurves = map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384()}

func checkKeyMatchesAlg(alg string, pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if alg != "RS256" {
			return fmt.Errorf("RSA key does not match algorithm %s", alg)
		}
		if n := k.N.BitLen(); n < 2048 || n > maxSigBytes*8 {
			return fmt.Errorf("RSA key must be 2048 to %d bits, got %d", maxSigBytes*8, n)
		}
	case *ecdsa.PublicKey:
		want, ok := ecCurves[alg]
		if !ok {
			return fmt.Errorf("EC key does not match algorithm %s", alg)
		}
		if k.Curve != want {
			return fmt.Errorf("EC key must use curve %s for %s", want.Params().Name, alg)
		}
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
	return nil
}
