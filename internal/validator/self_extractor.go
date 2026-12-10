package validator

import (
	"context"
	"fmt"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/types"
)

// SelfExtractor validates the JWT signature and claims using the full
// TokenValidatorInterface. This is the default mode.
type SelfExtractor struct {
	v TokenValidatorInterface
}

// NewSelfExtractor creates a SelfExtractor backed by the given validator.
func NewSelfExtractor(v TokenValidatorInterface) *SelfExtractor {
	return &SelfExtractor{v: v}
}

// pinnedValidator validates against a caller-supplied config generation.
type pinnedValidator interface {
	validateWith(ctx context.Context, cfg *config.Config, tokenString string) (*types.Claims, error)
}

// Extract validates input.Token against input.Config when set and returns the verified claims.
func (s *SelfExtractor) Extract(ctx context.Context, input ExtractionInput) (*types.Claims, error) {
	if input.Token == "" {
		return nil, fmt.Errorf("token is required in self-validation mode")
	}
	if pv, ok := s.v.(pinnedValidator); ok && input.Config != nil {
		return pv.validateWith(ctx, input.Config, input.Token)
	}
	return s.v.Validate(ctx, input.Token)
}
