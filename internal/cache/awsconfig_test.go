package cache

import (
	"testing"

	gtvaws "github.com/boogy/aws-oidc-warden/internal/aws"
)

func TestLoadAWSConfig_SDKMessagesGoThroughLogevent(t *testing.T) {
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	cfg, err := loadAWSConfig(t.Context(), "s3")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Logger.(gtvaws.SDKLogger); !ok {
		t.Fatalf("Logger = %T, want SDKLogger", cfg.Logger)
	}
}
