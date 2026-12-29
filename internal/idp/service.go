package idp

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/utils"
)

const (
	loadCooldownMin = 5 * time.Second
	loadTimeout     = 3 * time.Second
	loadTimeoutMax  = 6 * time.Second
)

// ErrUnavailable means signing keys are not loaded; IdP endpoints answer 503.
var ErrUnavailable = errors.New("idp signing keys unavailable")

// Loader builds every configured signer; it must fail if any key fails.
type Loader func(ctx context.Context) ([]LoadedKey, error)

// Service owns the frozen IdP config and the lazily loaded KeySet.
type Service struct {
	cfg      config.IdPConfig
	subj     []subjectPart
	load     Loader
	ks       atomic.Pointer[KeySet]
	sf       singleflight.Group
	mu       sync.Mutex // guards lastFail and cooldown
	lastFail time.Time
	cooldown time.Duration
	now      func() time.Time
}

// NewService freezes a deep copy of cfg and defers key loading to load.
func NewService(cfg config.IdPConfig, load Loader) *Service {
	c := cfg
	c.SigningKeys = slices.Clone(c.SigningKeys)
	c.KMSAllowedRegions = slices.Clone(c.KMSAllowedRegions)
	if c.IncludeSourceIdentity != nil {
		v := *c.IncludeSourceIdentity
		c.IncludeSourceIdentity = &v
	}
	return &Service{cfg: c, subj: compileSubjectTemplate(c.SubjectTemplate), load: load, now: time.Now}
}

// Config returns the config frozen at construction.
func (s *Service) Config() config.IdPConfig { return s.cfg }

// Warm loads keys at bootstrap, ignoring the failure cooldown.
func (s *Service) Warm(ctx context.Context) error {
	_, err := s.loadOnce(ctx)
	return err
}

// KeySet returns the loaded key set, loading it lazily outside the failure cooldown.
func (s *Service) KeySet(ctx context.Context) (*KeySet, error) {
	if ks := s.ks.Load(); ks != nil {
		return ks, nil
	}
	if s.coolingDown() {
		return nil, ErrUnavailable
	}
	ks, err := s.loadOnce(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return ks, nil
}

// Mint signs a self-verified token for req with the active key.
func (s *Service) Mint(ctx context.Context, req MintRequest) (*Token, error) {
	ks, err := s.KeySet(ctx)
	if err != nil {
		return nil, err
	}
	return mint(ctx, s.cfg, s.subj, ks, req, s.now())
}

func (s *Service) coolingDown() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.lastFail.IsZero() && !utils.PastDeadline(s.now(), s.lastFail.Add(s.cooldown))
}

func (s *Service) loadOnce(ctx context.Context) (*KeySet, error) {
	ch := s.sf.DoChan("load", func() (any, error) {
		if ks := s.ks.Load(); ks != nil {
			return ks, nil
		}
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), min(max(s.cfg.SignTimeout, loadTimeout), loadTimeoutMax))
		defer cancel()
		keys, err := s.load(lctx)
		var ks *KeySet
		if err == nil {
			ks, err = NewKeySet(s.cfg, keys)
		}
		if err != nil {
			s.mu.Lock()
			s.lastFail = s.now()
			s.cooldown = loadCooldownMin + rand.N(loadCooldownMin)
			s.mu.Unlock()
			return nil, err
		}
		s.ks.Store(ks)
		return ks, nil
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*KeySet), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
