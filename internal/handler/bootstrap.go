package handler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/cache"
	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/idp"
	"github.com/boogy/aws-oidc-warden/internal/logevent"
	s3logger "github.com/boogy/aws-oidc-warden/internal/s3logger"
	"github.com/boogy/aws-oidc-warden/internal/utils"
	"github.com/boogy/aws-oidc-warden/internal/validator"
	"github.com/boogy/aws-oidc-warden/internal/version"
)

// jwksWarmPrefetchTimeout bounds the cold-start JWKS prefetch so a slow issuer cannot eat the Lambda INIT budget.
const jwksWarmPrefetchTimeout = 3 * time.Second

// jwksWarmer is the subset of the token validator warmJWKSCache needs.
type jwksWarmer interface {
	WarmPrefetch(ctx context.Context)
}

// warmJWKS is the JWKS warm-up newBootstrap runs; a var so tests can stall it.
var warmJWKS = warmJWKSCache

// warmJWKSCache best-effort prefetches every issuer's JWKS in self mode and reports whether it ran.
func warmJWKSCache(mode string, v jwksWarmer) bool {
	if mode != "self" || v == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), jwksWarmPrefetchTimeout)
	defer cancel()
	v.WarmPrefetch(ctx)
	return true
}

// callerWarmTimeout bounds the cold-start STS caller-identity warm-up.
const callerWarmTimeout = 3 * time.Second

// warmRoleARN is a placeholder; warm-up only needs it to resolve the hub identity.
const warmRoleARN = "arn:aws:iam::000000000000:role/warm"

// warmCallerIdentity primes the cached STS caller identity; best-effort, failure is logged.
func warmCallerIdentity(logger *slog.Logger, c aws.AwsConsumerInterface) {
	ctx, cancel := context.WithTimeout(context.Background(), callerWarmTimeout)
	defer cancel()
	if _, err := c.IsTargetAccountAllowed(ctx, nil, warmRoleARN); err != nil {
		logevent.Warn(ctx, logger, logevent.AppWarmFailure, "sts caller identity not warmed at startup; retrying lazily",
			slog.String("component", "sts_caller_identity"), slog.String("error", err.Error()))
	}
}

// Bootstrap contains all the initialized components needed by handlers
type Bootstrap struct {
	Provider  *config.Provider
	Consumer  aws.AwsConsumerInterface
	Extractor validator.ClaimsExtractorInterface // used by processor
	S3Logger  *s3logger.S3Logger
	Logger    *slog.Logger
	Adapter   string
	IdP       *idp.Service
	Replay    cache.ReplayGuard // nil unless cache.type is dynamodb
}

// NewBootstrap builds the shared handler components; adapter names the binary on every log line.
func NewBootstrap(adapter string) (*Bootstrap, error) {
	versionInfo := version.Get()
	ctx := context.Background()

	logger := initializeLogger(adapter)

	logevent.Info(ctx, logger, logevent.AppStart, "starting service",
		slog.String("binName", versionInfo.BinName),
		slog.String("commit", versionInfo.Commit),
		slog.String("date", versionInfo.Date),
	)

	cfg, err := config.NewConfig()
	if err != nil {
		logevent.Error(ctx, logger, logevent.AppInitFailure, "startup failed",
			slog.String("component", "config"), slog.String("error", err.Error()))
		return nil, fmt.Errorf("failed to load configuration: %w", err)
	}

	consumer := aws.NewAwsConsumer(cfg)
	return newBootstrap(adapter, logger, cfg, consumer, DefaultIdPKMS, true)
}

// bootstrapConsumer is the AWS consumer newBootstrap wires into the provider and handlers.
type bootstrapConsumer interface {
	aws.AwsConsumerInterface
	SetConfigSource(func() *config.Config)
}

// CheckConfig runs the cold start on cfg without its network warm-ups, which never reject a config, and returns the merged config.
func CheckConfig(cfg *config.Config, consumer aws.AwsConsumerInterface, opts ...config.ProviderOption) (*config.Config, error) {
	b, err := newBootstrap("validate", slog.Default(), cfg, sourceless{consumer}, func(time.Duration) idp.KMSAPI { return nil }, false, opts...)
	if err != nil {
		return nil, err
	}
	if err := b.S3Logger.Close(); err != nil {
		return nil, err
	}
	return b.Provider.Get(), nil
}

type sourceless struct{ aws.AwsConsumerInterface }

func (sourceless) SetConfigSource(func() *config.Config) {}

// newBootstrap wires every component from the already-loaded base config and AWS consumer; warm runs the network warm-ups.
func newBootstrap(adapter string, logger *slog.Logger, cfg *config.Config, consumer bootstrapConsumer, kms func(time.Duration) idp.KMSAPI, warm bool, opts ...config.ProviderOption) (*Bootstrap, error) {
	ctx := context.Background()

	jwksCache, err := cache.NewCache(cfg)
	if err != nil {
		logevent.Error(ctx, logger, logevent.AppInitFailure, "startup failed",
			slog.String("component", "cache"), slog.String("error", err.Error()))
		return nil, fmt.Errorf("failed to initialize cache: %w", err)
	}

	provider, err := BuildConfigProvider(cfg, consumer, opts...)
	if err != nil {
		logevent.Error(ctx, logger, logevent.AppInitFailure, "startup failed",
			slog.String("component", "remote_config"), slog.String("error", err.Error()))
		return nil, fmt.Errorf("failed to load remote configuration: %w", err)
	}

	replay, err := ReplayGuardFor(provider.Get(), jwksCache)
	if err != nil {
		logevent.Error(ctx, logger, logevent.AppInitFailure, "startup failed",
			slog.String("component", "cache"), slog.String("error", err.Error()))
		return nil, err
	}
	provider.FreezeReplayStore(replay != nil)

	// Hot-reloaded account, tag-auth and spoke-role changes reach the consumer too.
	consumer.SetConfigSource(provider.Get)
	cache.FollowConfig(jwksCache, provider.Get)

	s3log := s3logger.NewS3Logger(provider.Get())
	s3log.SetConfigSource(provider.Get) // rotated log_bucket takes effect on hot reload

	tokenValidator := validator.NewTokenValidator(provider, jwksCache)

	// jwt_validation.mode is fixed at cold start.
	mode := provider.Get().JWTValidation.Mode
	extractor, err := newClaimsExtractor(mode, provider, tokenValidator)
	if err != nil {
		logevent.Error(ctx, logger, logevent.AppInitFailure, "startup failed",
			slog.String("component", "claims_extractor"), slog.String("error", err.Error()))
		return nil, fmt.Errorf("failed to create claims extractor: %w", err)
	}
	provider.FreezeJWTMode(mode)
	if mode != "self" {
		logevent.Warn(ctx, logger, logevent.ConfigJWTValidationDelegated, "jwt validation delegated to upstream",
			slog.String("mode", mode))
	}
	// Warm-ups run concurrently so their timeouts don't add up against the INIT budget.
	var wg sync.WaitGroup
	if warm {
		wg.Go(func() { warmJWKS(mode, tokenValidator) })
		wg.Go(func() { warmCallerIdentity(logger, consumer) })
	}
	idpSvc := newIdPService(provider, kms, logger, warm)
	wg.Wait()

	return &Bootstrap{
		Provider:  provider,
		Consumer:  consumer,
		Extractor: extractor,
		S3Logger:  s3log,
		Logger:    logger,
		Adapter:   adapter,
		IdP:       idpSvc,
		Replay:    replay,
	}, nil
}

// ReplayGuardFor returns the jti replay guard on c, or an error when cfg enables replay protection but c is not the DynamoDB backend.
func ReplayGuardFor(cfg *config.Config, c cache.Cache) (cache.ReplayGuard, error) {
	g := cache.NewReplayGuard(c)
	if cfg.JTIReplayProtection && g == nil {
		return nil, errors.New("jti_replay_protection requires cache.type dynamodb in the base config: the S3 overlay cannot change the cache backend")
	}
	return g, nil
}

// DefaultIdPKMS returns a KMS client for the IdP's KMS signer.
func DefaultIdPKMS(signTimeout time.Duration) idp.KMSAPI {
	return aws.NewAwsServiceWrapper().KMS(signTimeout)
}

// NewIdPService builds the frozen IdP service from the provider's post-Refresh config and warms it.
func NewIdPService(provider *config.Provider, kms func(time.Duration) idp.KMSAPI, log *slog.Logger) *idp.Service {
	return newIdPService(provider, kms, log, true)
}

func newIdPService(provider *config.Provider, kms func(time.Duration) idp.KMSAPI, log *slog.Logger, warm bool) *idp.Service {
	cfg := provider.Get().IdP
	if cfg == nil {
		provider.FreezeIdP(nil)
		return nil
	}
	svc := idp.NewService(*cfg, idp.NewLoader(*cfg, kms, log))
	frozen := svc.Config()
	provider.FreezeIdP(&frozen)
	if frozen.Enabled && warm {
		ctx := context.Background()
		if err := svc.Warm(ctx); err != nil {
			logevent.Error(ctx, log, logevent.IdPKeyLoadFailure, "idp keys not loaded at startup; retrying lazily",
				slog.String("error", err.Error()))
		}
	}
	return svc
}

// newClaimsExtractor creates the extractor for jwt_validation.mode.
func newClaimsExtractor(mode string, provider *config.Provider, v validator.TokenValidatorInterface) (validator.ClaimsExtractorInterface, error) {
	switch mode {
	case "self":
		return validator.NewSelfExtractor(v), nil
	case "apigw":
		return validator.NewAPIGWExtractor(provider), nil
	case "alb":
		return validator.NewALBExtractor(provider), nil
	default:
		return nil, fmt.Errorf("unknown jwt_validation.mode: %q", mode)
	}
}

// configLoadNotice is under Lambda's 10s init limit, so the notice is logged before a hung init is killed.
const configLoadNotice = 5 * time.Second

// BuildConfigProvider builds the config provider; any reload source triggers a fail-fast initial refresh.
func BuildConfigProvider(cfg *config.Config, consumer aws.AwsConsumerInterface, opts ...config.ProviderOption) (*config.Provider, error) {
	waiting := time.AfterFunc(configLoadNotice, func() {
		logevent.Info(context.Background(), nil, logevent.ConfigLoadWaiting, "still loading remote configuration; check network access to its sources",
			slog.Int64("waitedMs", configLoadNotice.Milliseconds()))
	})
	defer waiting.Stop()
	provider, err := buildConfigProvider(cfg, consumer, opts...)
	if err != nil {
		return nil, err
	}
	live := provider.Get()
	if live.S3SessionPolicyBucket != "" && live.SessionPolicyBucketOwner == "" {
		logevent.Warn(context.Background(), nil, logevent.PolicyS3OwnerUnpinned, "session policy bucket read without owner pin",
			slog.String("bucket", live.S3SessionPolicyBucket))
	}
	if live.AuditBucketMissing() {
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
			"log_to_s3 is set but log_bucket is not; no audit records are written to S3 (decisions still log to CloudWatch)",
			slog.String("warning", "audit_trail_inactive"))
	}
	if live.LogBucketHasSpaces() {
		logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
			"log_bucket has leading or trailing whitespace; S3 refuses every audit write",
			slog.String("warning", "log_bucket_whitespace"))
	}
	return provider, nil
}

func buildConfigProvider(cfg *config.Config, consumer aws.AwsConsumerInterface, opts ...config.ProviderOption) (*config.Provider, error) {
	ctx := context.Background()
	opts = append(opts, config.WithFragmentFetcher(s3FragmentFetcher(consumer)))
	if !cfg.HasS3Overlay() {
		if cfg.MappingsFile == "" && len(cfg.ConfigFragments) == 0 {
			return config.NewStaticProvider(cfg), nil
		}
		provider := config.NewProvider(cfg, cfg.ConfigReloadInterval, "", nil, opts...)
		if err := provider.Refresh(ctx); err != nil {
			return nil, err
		}
		if cfg.ConfigReloadInterval > 0 {
			attrs := []slog.Attr{slog.Int64("intervalMs", cfg.ConfigReloadInterval.Milliseconds())}
			if cfg.MappingsFile != "" {
				attrs = append(attrs, slog.String("mappingsFile", cfg.MappingsFile))
			}
			logevent.Info(ctx, nil, logevent.ConfigHotReloadEnabled, "configuration hot-reload enabled", attrs...)
		}
		return provider, nil
	}

	bucket, key, owner, limit := cfg.S3ConfigBucket, cfg.S3ConfigPath, cfg.S3ConfigBucketOwner, cfg.EffectiveMaxConfigBytes()
	var fetch config.FetchFunc
	if owner != "" {
		// Refreshes are serialized by the provider, so the cache needs no lock.
		var lastETag string
		var lastData []byte
		fetch = func(ctx context.Context) ([]byte, error) {
			data, etag, err := consumer.GetS3ObjectIfChanged(ctx, bucket, key, lastETag, owner)
			if err != nil {
				return nil, err
			}
			if data == nil && etag != "" && etag == lastETag {
				return lastData, nil
			}
			lastETag, lastData = etag, data
			return data, nil
		}
	} else {
		logevent.Warn(ctx, nil, logevent.ConfigS3OwnerUnpinned, "s3 config read is not pinned to a bucket owner",
			slog.String("bucket", bucket))
		fetch = func(ctx context.Context) ([]byte, error) {
			body, err := consumer.GetS3Object(ctx, bucket, key)
			if err != nil {
				return nil, err
			}
			defer func() {
				if cerr := body.Close(); cerr != nil {
					logevent.Warn(ctx, nil, logevent.AppResourceCloseFailure, "failed to close resource",
						slog.String("resource", "s3_config_object"), slog.String("error", cerr.Error()))
				}
			}()
			return utils.ReadAllCapped(body, int64(limit), fmt.Sprintf("s3://%s/%s", bucket, key))
		}
	}

	provider := config.NewProvider(cfg, cfg.ConfigReloadInterval, config.FormatFromPath(key), fetch, opts...)

	if err := provider.Refresh(ctx); err != nil {
		return nil, err
	}

	if cfg.ConfigReloadInterval > 0 {
		logevent.Info(ctx, nil, logevent.ConfigHotReloadEnabled, "configuration hot-reload enabled",
			slog.Int64("intervalMs", cfg.ConfigReloadInterval.Milliseconds()),
			slog.String("bucket", bucket),
			slog.String("key", key))
	}

	return provider, nil
}

// Cleanup flushes buffered audit records and stops the S3 logger's batch timer.
func (b *Bootstrap) Cleanup() {
	ctx := context.Background()
	if err := b.S3Logger.Close(); err != nil {
		logevent.Error(ctx, b.Logger, logevent.AuditFlushFailure, "failed to flush audit records",
			slog.String("error", err.Error()))
	}
	logevent.Info(ctx, b.Logger, logevent.AppStop, "service stopped")
}

// initializeLogger installs the adapter-stamped JSON logger as slog's default.
func initializeLogger(adapter string) *slog.Logger {
	var programLevel = new(slog.LevelVar)
	programLevel.Set(slog.LevelInfo)

	logger := logevent.Setup(os.Stdout, programLevel, adapter)

	if logLevel := os.Getenv("LOG_LEVEL"); logLevel != "" {
		if level, err := utils.ParseLogLevel(logLevel); err == nil {
			programLevel.Set(level)
		} else {
			logevent.Warn(context.Background(), logger, logevent.ConfigEnvInvalid, "invalid LOG_LEVEL, defaulting to info",
				slog.String("key", "LOG_LEVEL"), slog.String("value", logLevel), slog.String("error", err.Error()))
		}
	}

	return logger
}

// validateAdapterMode panics at startup when jwt_validation.mode is incompatible with the adapter binary.
func validateAdapterMode(bootstrap *Bootstrap, allowed ...string) {
	mode := bootstrap.Provider.Get().JWTValidation.Mode
	if slices.Contains(allowed, mode) {
		return
	}
	panic(fmt.Sprintf(
		"adapter %q requires jwt_validation.mode in %v, got %q; deploy the correct binary or update the config",
		bootstrap.Adapter, allowed, mode,
	))
}

// NewAwsApiGatewayFromBootstrap creates a new API Gateway handler using bootstrap
func NewAwsApiGatewayFromBootstrap(bootstrap *Bootstrap) *AwsApiGateway {
	validateAdapterMode(bootstrap, "self")
	return NewAwsApiGateway(bootstrap.Provider, bootstrap.Consumer, bootstrap.Extractor, bootstrap.S3Logger).WithIdP(bootstrap.IdP).WithReplayGuard(bootstrap.Replay)
}

// NewAwsLambdaUrlFromBootstrap creates a new Lambda URL handler using bootstrap
func NewAwsLambdaUrlFromBootstrap(bootstrap *Bootstrap) *AwsLambdaUrl {
	validateAdapterMode(bootstrap, "self")
	return NewAwsLambdaUrl(bootstrap.Provider, bootstrap.Consumer, bootstrap.Extractor, bootstrap.S3Logger).WithIdP(bootstrap.IdP).WithReplayGuard(bootstrap.Replay)
}

// NewAwsApplicationLoadBalancerFromBootstrap creates a new ALB handler using bootstrap
func NewAwsApplicationLoadBalancerFromBootstrap(bootstrap *Bootstrap) *AwsApplicationLoadBalancer {
	validateAdapterMode(bootstrap, "alb", "self")
	return NewAwsApplicationLoadBalancer(bootstrap.Provider, bootstrap.Consumer, bootstrap.Extractor, bootstrap.S3Logger).WithIdP(bootstrap.IdP).WithReplayGuard(bootstrap.Replay)
}

// NewAwsApiGatewayV2FromBootstrap creates a new HTTP API v2 handler using bootstrap
func NewAwsApiGatewayV2FromBootstrap(bootstrap *Bootstrap) *AwsApiGatewayV2 {
	validateAdapterMode(bootstrap, "apigw")
	return NewAwsApiGatewayV2(bootstrap.Provider, bootstrap.Consumer, bootstrap.Extractor, bootstrap.S3Logger).WithIdP(bootstrap.IdP).WithReplayGuard(bootstrap.Replay)
}
