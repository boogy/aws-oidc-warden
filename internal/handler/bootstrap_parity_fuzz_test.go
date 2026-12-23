package handler

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/spf13/viper"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/boogy/aws-oidc-warden/internal/idp"
)

type parityConsumer struct{ overlayConsumer }

func (c *parityConsumer) GetS3ObjectIfChanged(context.Context, string, string, string, string) ([]byte, string, error) {
	return c.overlay, "etag", nil
}

type failingKMS struct{}

var errNoKMS = errors.New("no kms in test")

func (failingKMS) Sign(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error) {
	return nil, errNoKMS
}

func (failingKMS) GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	return nil, errNoKMS
}

func (failingKMS) DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	return nil, errNoKMS
}

const parityIssuer = `issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: github
    audiences: ["sts.amazonaws.com"]
role_mappings:
  - subject: "acme/app"
    roles: ["arn:aws:iam::111111111111:role/app"]
`

// FuzzBootstrapAcceptsWhatValidateAccepts: hot reload runs only Validate(), so the cold start must not reject a config BuildConfigProvider accepts.
func FuzzBootstrapAcceptsWhatValidateAccepts(f *testing.F) {
	for _, s := range []string{
		parityIssuer,
		parityIssuer + "cache:\n  type: redis\n",
		parityIssuer + "cache:\n  type: dynamodb\n",
		parityIssuer + "cache:\n  type: dynamodb\n  dynamodb_table: jwks\n",
		parityIssuer + "cache:\n  type: s3\n  s3_bucket: b\n",
		parityIssuer + "cache:\n  type: s3\n  s3_bucket: b\n  s3_prefix: jwks/\n",
		parityIssuer + "jwt_validation:\n  mode: apigw\n",
		parityIssuer + "jwt_validation:\n  mode: alb\n  alb_expected_signer: arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/x/1\n",
		parityIssuer + "jwt_validation:\n  mode: nope\n",
		parityIssuer + "s3_config_bucket: cfg\ns3_config_path: overlay.yaml\n",
		parityIssuer + "s3_config_bucket_owner: \"111111111111\"\nconfig_fragments: [\"s3://cfg/team.yaml\"]\n",
	} {
		f.Add(s)
	}
	for _, p := range []string{"example-config.yaml", "cross-account/config.yaml", "multi-region/config.yaml"} {
		if b, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", p)); err == nil {
			f.Add(string(b))
		}
	}
	f.Setenv("AWS_REGION", "us-east-1")
	f.Setenv("AWS_ACCESS_KEY_ID", "AKIDTEST")
	f.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	orig := warmJWKS
	f.Cleanup(func() { warmJWKS = orig })
	warmJWKS = func(string, jwksWarmer) bool { return false }
	prev := slog.Default()
	f.Cleanup(func() { slog.SetDefault(prev) })
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))

	f.Fuzz(func(t *testing.T, body string) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		viper.Reset()
		defer viper.Reset()
		if err := config.UseConfigFile(path); err != nil {
			t.Skip()
		}
		cfg := &config.Config{}
		if err := cfg.LoadConfig(); err != nil {
			t.Skip()
		}
		consumer := &parityConsumer{overlayConsumer{overlay: []byte("default_issuer: \"https://token.actions.githubusercontent.com\"\n")}}
		if _, err := BuildConfigProvider(cfg, consumer); err != nil {
			t.Skip()
		}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		if _, err := newBootstrap("test", logger, cfg, consumer, func(time.Duration) idp.KMSAPI { return failingKMS{} }, true); err != nil {
			t.Fatalf("cold start rejects a config cmd/validate accepts: %v", err)
		}
	})
}
