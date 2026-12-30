package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/smithy-go/logging"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/boogy/aws-oidc-warden/internal/aws"
	"github.com/boogy/aws-oidc-warden/internal/config"
)

const baseYAML = `issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: "github"
    audiences: ["sts.amazonaws.com"]
default_issuer: "https://token.actions.githubusercontent.com"
s3_config_bucket_owner: "111122223333"
config_fragments:
  - "s3://cfg/fragments/team-data.yaml"
`

const goodFragment = `role_mappings:
  - subject: "acme/data-pipeline"
    roles: ["arn:aws:iam::444455556666:role/data-deploy"]
`

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func loadBase(t *testing.T, body string) *config.Config {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	writeFile(t, dir, "service.yaml", body)
	t.Setenv("CONFIG_PATH", dir)
	t.Setenv("CONFIG_NAME", "service")
	c := &config.Config{}
	require.NoError(t, c.LoadConfig())
	return c
}

func TestRunOverrideFragment(t *testing.T) {
	tests := []struct {
		name     string
		fragment string
		override func(frag string) overrides
		wantErr  string
	}{
		{
			name:     "valid fragment merges",
			fragment: goodFragment,
			override: func(f string) overrides { return overrides{"s3://cfg/fragments/team-data.yaml": f} },
		},
		{
			name:     "disallowed key rejected",
			fragment: goodFragment + "issuers: []\n",
			override: func(f string) overrides { return overrides{"s3://cfg/fragments/team-data.yaml": f} },
			wantErr:  "not allowed in a config fragment",
		},
		{
			name:     "override matching no source rejected",
			fragment: goodFragment,
			override: func(f string) overrides {
				return overrides{"s3://cfg/fragments/team-data.yaml": f, "s3://cfg/typo.yaml": f}
			},
			wantErr: "override matches no configured source: s3://cfg/typo.yaml",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := loadBase(t, baseYAML)
			frag := writeFile(t, t.TempDir(), "team-data.yaml", tt.fragment)
			cfg, err := run(c, tt.override(frag), "", true, nil, "")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Len(t, cfg.RoleMappings, 1)
			assert.Equal(t, "acme/data-pipeline", cfg.RoleMappings[0].Subject[0])
		})
	}
}

func TestRunOverrideKeepsChecksumPin(t *testing.T) {
	sum := sha256.Sum256([]byte(goodFragment))
	pin := "sha256:" + hex.EncodeToString(sum[:])
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "pinned content passes", body: goodFragment},
		{name: "edited content fails pin", body: strings.Replace(goodFragment, "data-pipeline", "other", 1), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := loadBase(t, baseYAML+"config_fragment_checksums:\n  - uri: \"s3://cfg/fragments/team-data.yaml\"\n    checksum: \""+pin+"\"\n")
			frag := writeFile(t, t.TempDir(), "team-data.yaml", tt.body)
			_, err := run(c, overrides{"s3://cfg/fragments/team-data.yaml": frag}, "", true, nil, "")
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestRunOverrideOverlay(t *testing.T) {
	c := loadBase(t, baseYAML+"s3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n")
	dir := t.TempDir()
	overlay := writeFile(t, dir, "overlay.yaml", "role_session_name: \"from-overlay\"\n")
	frag := writeFile(t, dir, "team-data.yaml", goodFragment)

	cfg, err := run(c, overrides{
		"s3://cfg/overlay.yaml":             overlay,
		"s3://cfg/fragments/team-data.yaml": frag,
	}, "", true, nil, "")
	require.NoError(t, err)
	assert.Equal(t, "from-overlay", cfg.RoleSessionName)
	assert.Len(t, cfg.RoleMappings, 1)
}

func TestOverridesSet(t *testing.T) {
	o := overrides{}
	require.NoError(t, o.Set("s3://b/k.yaml=./k.yaml"))
	assert.ErrorContains(t, o.Set("s3://b/k.yaml=./other.yaml"), "overridden twice")
	assert.ErrorContains(t, o.Set("no-equals"), "want URI=PATH")
	assert.ErrorContains(t, o.Set("=./k.yaml"), "want URI=PATH")
	assert.ErrorContains(t, o.Set("./local.yaml=./k.yaml"), "scheme must be s3")
}

func TestRunOffline(t *testing.T) {
	tests := []struct {
		name    string
		base    string
		ov      func(dir string) overrides
		wantErr string
	}{
		{
			name:    "fragment without override",
			base:    baseYAML,
			ov:      func(string) overrides { return overrides{} },
			wantErr: "offline: no -override for remote source: s3://cfg/fragments/team-data.yaml",
		},
		{
			name: "overlay without override",
			base: baseYAML + "s3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n",
			ov: func(dir string) overrides {
				return overrides{"s3://cfg/fragments/team-data.yaml": writeFile(t, dir, "f.yaml", goodFragment)}
			},
			wantErr: "offline: no -override for remote source: s3://cfg/overlay.yaml",
		},
		{
			name: "mappings file with override",
			base: strings.Replace(baseYAML, "config_fragments:\n  - \"s3://cfg/fragments/team-data.yaml\"\n",
				"mappings_file: \"s3://cfg/mappings.yaml\"\n", 1),
			ov: func(dir string) overrides {
				return overrides{"s3://cfg/mappings.yaml": writeFile(t, dir, "mappings.yaml", goodFragment)}
			},
		},
		{
			name:    "mappings file without override",
			base:    strings.Replace(baseYAML, "config_fragments:\n  - \"s3://cfg/fragments/team-data.yaml\"\n", "mappings_file: \"s3://cfg/mappings.yaml\"\n", 1),
			ov:      func(string) overrides { return overrides{} },
			wantErr: "offline: no -override for remote source: s3://cfg/mappings.yaml",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := loadBase(t, tt.base)
			cfg, err := run(c, tt.ov(t.TempDir()), "", true, nil, "")
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Len(t, cfg.RoleMappings, 1)
		})
	}
}

func TestRunOverrideKeepsMappingsFilePin(t *testing.T) {
	sum := sha256.Sum256([]byte(goodFragment))
	pin := "sha256:" + hex.EncodeToString(sum[:])
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "pinned content passes", body: goodFragment},
		{name: "edited content fails pin", body: strings.Replace(goodFragment, "data-pipeline", "other", 1), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := loadBase(t, baseYAML+"mappings_file: \"s3://cfg/mappings.yaml\"\nconfig_fragment_checksums:\n  - uri: \"s3://cfg/mappings.yaml\"\n    checksum: \""+pin+"\"\n")
			dir := t.TempDir()
			_, err := run(c, overrides{
				"s3://cfg/mappings.yaml":            writeFile(t, dir, "mappings.yaml", tt.body),
				"s3://cfg/fragments/team-data.yaml": writeFile(t, dir, "team-data.yaml", "role_sets: {}\n"),
			}, "", true, nil, "")
			if tt.wantErr {
				require.ErrorContains(t, err, "failed integrity check")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestRunOverlayOverCapRejected(t *testing.T) {
	c := loadBase(t, baseYAML+"max_config_bytes: 64\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n")
	dir := t.TempDir()
	_, err := run(c, overrides{
		"s3://cfg/overlay.yaml":             writeFile(t, dir, "overlay.yaml", "role_session_name: \""+strings.Repeat("a", 60)+"\"\n"),
		"s3://cfg/fragments/team-data.yaml": writeFile(t, dir, "team-data.yaml", "role_sets: {}\n"),
	}, "", true, nil, "")
	require.ErrorContains(t, err, "override s3://cfg/overlay.yaml")
}

func TestRunOverlayCannotSetBaseOnlyKeys(t *testing.T) {
	c := loadBase(t, baseYAML+"s3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n")
	dir := t.TempDir()
	overlay := writeFile(t, dir, "overlay.yaml", "s3_config_bucket_owner: \"bogus\"\nsession_policy_bucket_owner: \"x\"\nmax_config_bytes: 999999999\n")
	cfg, err := run(c, overrides{
		"s3://cfg/overlay.yaml":             overlay,
		"s3://cfg/fragments/team-data.yaml": writeFile(t, dir, "team-data.yaml", goodFragment),
	}, "", true, nil, "")
	require.NoError(t, err)
	assert.Equal(t, "111122223333", cfg.S3ConfigBucketOwner)
	assert.Empty(t, cfg.SessionPolicyBucketOwner)
	assert.Equal(t, 1<<20, cfg.MaxConfigBytes)
}

func TestRunOverrideParsedAsURIFormat(t *testing.T) {
	c := loadBase(t, baseYAML)
	frag := writeFile(t, t.TempDir(), "team-data", goodFragment)
	cfg, err := run(c, overrides{"s3://cfg/fragments/team-data.yaml": frag}, "", true, nil, "")
	require.NoError(t, err)
	assert.Len(t, cfg.RoleMappings, 1)
}

type overlayConsumer struct {
	aws.AwsConsumerInterface
	body string
}

func (o overlayConsumer) GetS3ObjectIfChanged(_ context.Context, _, key, _, _ string) ([]byte, string, error) {
	if key != "overlay.yaml" {
		return nil, "", fmt.Errorf("unexpected fetch of %s", key)
	}
	return []byte(o.body), "etag", nil
}

func TestRunOfflineOverlayReplacesSources(t *testing.T) {
	const withOverlay = baseYAML + "s3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n"
	tests := []struct {
		name      string
		overlay   string
		overrides []string
		wantErr   string
	}{
		{
			name:      "replaced fragment needs no override",
			overlay:   "config_fragments: [\"s3://cfg/new.yaml\"]\n",
			overrides: []string{"s3://cfg/new.yaml"},
		},
		{
			name:    "every merged source without override is named",
			overlay: "mappings_file: \"s3://cfg/m.yaml\"\nconfig_fragments: [\"s3://cfg/b.yaml\", \"s3://cfg/a.yaml\"]\n",
			wantErr: "offline: no -override for remote source: s3://cfg/a.yaml, s3://cfg/b.yaml, s3://cfg/m.yaml",
		},
		{
			name:    "kept fragment without override",
			overlay: "log_level: \"info\"\n",
			wantErr: "offline: no -override for remote source: s3://cfg/fragments/team-data.yaml",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			ov := overrides{"s3://cfg/overlay.yaml": writeFile(t, dir, "overlay.yaml", tt.overlay)}
			for _, uri := range tt.overrides {
				ov[uri] = writeFile(t, dir, "f.yaml", goodFragment)
			}
			cfg, err := run(loadBase(t, withOverlay), ov, "", true, nil, "")
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Len(t, cfg.RoleMappings, 1)
		})
	}
}

func TestRunOfflineMappingsMovedToAnotherObject(t *testing.T) {
	const base = "mappings_file: \"s3://cfg/mappings.yaml\"\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n"
	tests := []struct {
		name    string
		overlay string
		wantErr string
	}{
		{"overlay moves it", "mappings_file: \"s3://cfg/moved.yaml\"\n", "-mappings: the S3 overlay moved mappings_file away from s3://cfg/mappings.yaml"},
		{"overlay keeps it", "log_level: \"info\"\n", "offline: no -override for remote source: s3://cfg/fragments/team-data.yaml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			c := loadBase(t, baseYAML+base)
			ov := overrides{"s3://cfg/overlay.yaml": writeFile(t, dir, "overlay.yaml", tt.overlay)}
			key, err := useMappings(c, ov, writeFile(t, dir, "m.yaml", goodFragment))
			require.NoError(t, err)
			_, err = run(c, ov, "", true, nil, key)
			require.EqualError(t, err, tt.wantErr)
		})
	}
}

func TestRunOfflineMissingPinnedSourceLogsNoIntegrityError(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	c := loadBase(t, baseYAML+"s3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n")
	overlay := "config_fragments: [\"s3://cfg/new.yaml\"]\nconfig_fragment_checksums:\n  - uri: \"s3://cfg/new.yaml\"\n    checksum: \"sha256:" + strings.Repeat("a", 64) + "\"\n"
	ov := overrides{"s3://cfg/overlay.yaml": writeFile(t, t.TempDir(), "overlay.yaml", overlay)}
	_, err := run(c, ov, "", true, nil, "")
	require.EqualError(t, err, "offline: no -override for remote source: s3://cfg/new.yaml")
	assert.NotContains(t, buf.String(), "integrity")
}

func TestRunOfflineUnreadableOverrideStillNamesEveryMissingSource(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	c := loadBase(t, baseYAML+"s3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n")
	dir := t.TempDir()
	ov := overrides{}
	overlay := "config_fragments:\n"
	// Enough unreadable overrides to fill every fetch slot, so the load fails before it reaches a missing source.
	for i := range 32 {
		uri := fmt.Sprintf("s3://cfg/bad%02d.yaml", i)
		overlay += "  - \"" + uri + "\"\n"
		ov[uri] = filepath.Join(dir, "absent.yaml")
	}
	var want []string
	for i := range 60 {
		uri := fmt.Sprintf("s3://cfg/f%02d.yaml", i)
		overlay += "  - \"" + uri + "\"\n"
		want = append(want, uri)
	}
	ov["s3://cfg/overlay.yaml"] = writeFile(t, dir, "overlay.yaml", overlay)
	_, err := run(c, ov, "", true, nil, "")
	require.EqualError(t, err, "offline: no -override for remote source: "+strings.Join(want, ", "))
	assert.NotContains(t, buf.String(), "configuration reloaded")
}

func TestRunOverrideWithRemoteOverlay(t *testing.T) {
	sum := sha256.Sum256([]byte(goodFragment))
	pin := "sha256:" + hex.EncodeToString(sum[:])
	tests := []struct {
		name    string
		overlay string
		ov      string
		wantErr string
	}{
		{
			name:    "overlay restates the fragment and its pin",
			overlay: "config_fragments: [\"s3://cfg/fragments/team-data.yaml\"]\nconfig_fragment_checksums:\n  - uri: \"s3://cfg/fragments/team-data.yaml\"\n    checksum: \"" + pin + "\"\n",
			ov:      "s3://cfg/fragments/team-data.yaml",
		},
		{
			name:    "overlay adds a fragment",
			overlay: "config_fragments: [\"s3://cfg/fragments/new.yaml\"]\n",
			ov:      "s3://cfg/fragments/new.yaml",
		},
		{
			name:    "overlay drops the overridden fragment",
			overlay: "config_fragments: [\"s3://cfg/fragments/new.yaml\"]\n",
			ov:      "s3://cfg/fragments/team-data.yaml",
			wantErr: "unexpected fetch of fragments/new.yaml",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := loadBase(t, baseYAML+"s3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n")
			frag := writeFile(t, t.TempDir(), "f.yaml", goodFragment)
			cfg, err := run(c, overrides{tt.ov: frag}, "", false, overlayConsumer{body: tt.overlay}, "")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Len(t, cfg.RoleMappings, 1)
		})
	}
}

func TestRunOverrideDroppedByRemoteOverlayRejected(t *testing.T) {
	c := loadBase(t, baseYAML+"s3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n")
	dir := t.TempDir()
	other := writeFile(t, dir, "other.yaml", goodFragment)
	consumer := overlayConsumer{body: "config_fragments: [\"" + other + "\"]\n"}
	_, err := run(c, overrides{"s3://cfg/fragments/team-data.yaml": writeFile(t, dir, "team-data.yaml", goodFragment)}, "", false, consumer, "")
	require.ErrorContains(t, err, "override matches no configured source: s3://cfg/fragments/team-data.yaml")
}

func TestRunOverrideMatchesFetchedObjectNotURISpelling(t *testing.T) {
	tests := []struct {
		name, configured, flag, wantErr string
	}{
		{name: "escaped key, same spelling", configured: "s3://cfg/a%2Bb.yaml", flag: "s3://cfg/a%2Bb.yaml"},
		{name: "escaped key, decoded spelling", configured: "s3://cfg/a%2Bb.yaml", flag: "s3://cfg/a+b.yaml"},
		{name: "leading-slash key", configured: "s3://cfg//k.yaml", flag: "s3://cfg//k.yaml"},
		{name: "equals in key, escaped", configured: "s3://cfg/team=data.yaml", flag: "s3://cfg/team%3Ddata.yaml"},
		{
			name: "equals in key is reported escaped", configured: "s3://cfg/team=data.yaml", flag: "s3://cfg/team.yaml",
			wantErr: "offline: no -override for remote source: s3://cfg/team%3Ddata.yaml",
		},
		{
			name: "leading-slash key is a different object", configured: "s3://cfg//k.yaml", flag: "s3://cfg/k.yaml",
			wantErr: "offline: no -override for remote source: s3://cfg//k.yaml",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := loadBase(t, strings.Replace(baseYAML, "s3://cfg/fragments/team-data.yaml", tt.configured, 1))
			ov := overrides{}
			require.NoError(t, ov.Set(tt.flag+"="+writeFile(t, t.TempDir(), "f.yaml", goodFragment)))
			cfg, err := run(c, ov, "", true, nil, "")
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Len(t, cfg.RoleMappings, 1)
		})
	}
}

func TestRunOverrideOverlayKeySpelling(t *testing.T) {
	tests := []struct {
		name, path, flag, wantErr string
	}{
		{name: "plain key", path: "overlay.yaml", flag: "s3://cfg/overlay.yaml"},
		{name: "leading-slash key", path: "/overlay.yaml", flag: "s3://cfg//overlay.yaml"},
		{
			name: "leading-slash key is a different object", path: "/overlay.yaml", flag: "s3://cfg/overlay.yaml",
			wantErr: "offline: no -override for remote source: s3://cfg//overlay.yaml",
		},
		{name: "literal percent in key", path: "100%.yaml", flag: "s3://cfg/100%25.yaml"},
		{
			name: "literal escape in key needs escaping", path: "a%2Bb.yaml", flag: "s3://cfg/a%2Bb.yaml",
			wantErr: "offline: no -override for remote source: s3://cfg/a%252Bb.yaml",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := loadBase(t, baseYAML+"s3_config_bucket: \"cfg\"\ns3_config_path: \""+tt.path+"\"\n")
			dir := t.TempDir()
			ov := overrides{}
			require.NoError(t, ov.Set(tt.flag+"="+writeFile(t, dir, "overlay.yaml", "role_session_name: \"from-overlay\"\n")))
			require.NoError(t, ov.Set("s3://cfg/fragments/team-data.yaml="+writeFile(t, dir, "f.yaml", goodFragment)))
			cfg, err := run(c, ov, "", true, nil, "")
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "from-overlay", cfg.RoleSessionName)
		})
	}
}

func TestRunOfflineReportsUnparseableURI(t *testing.T) {
	c := loadBase(t, strings.Replace(baseYAML, "s3://cfg/fragments/team-data.yaml", "s3://cfg/f.yaml?v=1", 1))
	_, err := run(c, overrides{}, "", true, nil, "")
	require.ErrorContains(t, err, "query and fragment not allowed")
}

func TestValidateRejectsUnknownCacheType(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	dir := t.TempDir()
	writeFile(t, dir, "service.yaml", baseYAML+"cache:\n  type: redis\n")
	t.Setenv("CONFIG_PATH", dir)
	t.Setenv("CONFIG_NAME", "service")
	c := &config.Config{}
	err := c.LoadConfig()
	if err == nil {
		_, err = run(c, overrides{
			"s3://cfg/fragments/team-data.yaml": writeFile(t, dir, "team-data.yaml", goodFragment),
		}, "", true, nil, "")
	}
	require.ErrorContains(t, err, "redis")
}

func TestCountWarnings(t *testing.T) {
	tests := []struct {
		name, base, overlay string
		warns               bool
	}{
		{"clean config", baseYAML, "role_session_name: \"xy\"\n", false},
		{"unknown key in base", baseYAML + "role_mapings: []\n", "role_session_name: \"xy\"\n", true},
		{"unknown key in overlay", baseYAML, "role_mapings: []\n", true},
		{"delegated jwt mode", baseYAML + "jwt_validation:\n  mode: apigw\n", "role_session_name: \"xy\"\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prev := slog.Default()
			t.Cleanup(func() { slog.SetDefault(prev) })
			slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
			n := countWarnings()

			c := loadBase(t, tt.base+"audit_required: false\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n")
			dir := t.TempDir()
			_, err := run(c, overrides{
				"s3://cfg/overlay.yaml":             writeFile(t, dir, "overlay.yaml", tt.overlay),
				"s3://cfg/fragments/team-data.yaml": writeFile(t, dir, "team-data.yaml", goodFragment),
			}, "", true, nil, "")
			require.NoError(t, err)
			assert.Equal(t, tt.warns, n.Load() > 0)
		})
	}
}

func TestCountWarnings_SkipsAWSSDKMessages(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	var out bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	n := countWarnings()

	aws.SDKLogger{}.Logf(logging.Warn, "Skipped validation of multipart checksum.")

	assert.Contains(t, out.String(), "level=WARN")
	assert.Zero(t, n.Load())
}

type noFetch struct{ aws.AwsConsumerInterface }

func TestRunSourcesDir(t *testing.T) {
	const overlayBase = baseYAML + "s3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n"
	tests := []struct {
		name, base string
		files      map[string]string
		ov         func(dir string) overrides
		wantErr    string
		wantName   string
	}{
		{name: "overlay and fragment read by key", base: overlayBase,
			files:    map[string]string{"overlay.yaml": "role_session_name: \"from-dir\"\n", "fragments/team-data.yaml": goodFragment},
			wantName: "from-dir"},
		{name: "missing file names the source", base: baseYAML,
			wantErr: "source s3://cfg/fragments/team-data.yaml"},
		{name: "override wins over the directory", base: overlayBase,
			files: map[string]string{"overlay.yaml": "role_session_name: \"from-dir\"\n", "fragments/team-data.yaml": goodFragment},
			ov: func(dir string) overrides {
				return overrides{"s3://cfg/overlay.yaml": writeFile(t, dir, "ov.yaml", "role_session_name: \"from-override\"\n")}
			},
			wantName: "from-override"},
		{name: "key outside the directory", base: strings.Replace(baseYAML, "fragments/team-data.yaml", "../team-data.yaml", 1),
			wantErr: "key does not name a file under -sources"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := loadBase(t, tt.base)
			dir := t.TempDir()
			for k, body := range tt.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, k)), 0o700))
				writeFile(t, dir, k, body)
			}
			ov := overrides{}
			if tt.ov != nil {
				ov = tt.ov(t.TempDir())
			}
			cfg, err := run(c, ov, dir, false, noFetch{}, "")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantName, cfg.RoleSessionName)
			assert.Len(t, cfg.RoleMappings, 1)
		})
	}
}

func TestRunMappingsFlag(t *testing.T) {
	sum := sha256.Sum256([]byte(goodFragment))
	pinFor := func(uri string) string {
		return "config_fragment_checksums:\n  - uri: \"" + uri + "\"\n    checksum: \"sha256:" + hex.EncodeToString(sum[:]) + "\"\n"
	}
	edited := strings.Replace(goodFragment, "data-pipeline", "other", 1)
	tests := []struct {
		name     string
		service  string
		mappings string
		override bool
		listed   bool
		listedAs string
		listedMF string
		relative bool
		env      bool
		overlay  string
		wantErr  string
	}{
		{name: "s3 mappings_file", service: "mappings_file: \"s3://cfg/mappings.yaml\"\n", mappings: goodFragment},
		{name: "s3 pin still applies", service: "mappings_file: \"s3://cfg/mappings.yaml\"\n" + pinFor("s3://cfg/mappings.yaml"), mappings: edited, wantErr: "failed integrity check"},
		{name: "s3 also overridden", service: "mappings_file: \"s3://cfg/mappings.yaml\"\n", mappings: goodFragment, override: true, wantErr: "also given with -override"},
		{name: "local mappings_file", service: "mappings_file: \"/nonexistent/mappings.yaml\"\n", mappings: goodFragment},
		{name: "local pin follows the path", service: "mappings_file: \"/nonexistent/mappings.yaml\"\n" + pinFor("/nonexistent/mappings.yaml"), mappings: goodFragment},
		{name: "local pin still applies", service: "mappings_file: \"/nonexistent/mappings.yaml\"\n" + pinFor("/nonexistent/mappings.yaml"), mappings: edited, wantErr: "failed integrity check"},
		{name: "local path also a fragment", service: "mappings_file: \"/nonexistent/mappings.yaml\"\n", mappings: goodFragment, listed: true, wantErr: "is also listed in config_fragments as "},
		{name: "local path also a fragment under another spelling", service: "mappings_file: \"/nonexistent/mappings.yaml\"\n", mappings: goodFragment, listedAs: "./mappings.yaml", wantErr: "/./mappings.yaml"},
		{name: "local path also a fragment relative to the working directory", service: "mappings_file: \"/nonexistent/mappings.yaml\"\n", mappings: goodFragment, relative: true, wantErr: "is also listed in config_fragments as "},
		{name: "mappings_file also a fragment under another spelling", service: "mappings_file: \"/nonexistent/mappings.yaml\"\n", mappings: goodFragment, listedMF: "/nonexistent/./mappings.yaml", wantErr: "-mappings: mappings_file /nonexistent/mappings.yaml is also listed in config_fragments as /nonexistent/./mappings.yaml"},
		{name: "no mappings_file", mappings: goodFragment, wantErr: "sets no mappings_file"},
		{name: "local path survives an overlay restating mappings_file", service: "mappings_file: \"/nonexistent/mappings.yaml\"\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n", mappings: "role_mappings:\n  - subject: \"acme/x\"\n", overlay: "mappings_file: \"/nonexistent/mappings.yaml\"\n", wantErr: "subject and roles are required"},
		{name: "local pin survives an overlay restating it", service: "mappings_file: \"/nonexistent/mappings.yaml\"\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n" + pinFor("/nonexistent/mappings.yaml"), mappings: goodFragment, overlay: pinFor("/nonexistent/mappings.yaml")},
		{name: "local pin restated by an overlay still applies", service: "mappings_file: \"/nonexistent/mappings.yaml\"\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n" + pinFor("/nonexistent/mappings.yaml"), mappings: edited, overlay: pinFor("/nonexistent/mappings.yaml"), wantErr: "failed integrity check"},
		{name: "local path moved by an overlay", service: "mappings_file: \"/nonexistent/mappings.yaml\"\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n", mappings: goodFragment, overlay: "mappings_file: \"/nonexistent/other.yaml\"\n", wantErr: "/nonexistent/other.yaml"},
		{name: "s3 path moved by an overlay", service: "mappings_file: \"s3://cfg/mappings.yaml\"\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n", mappings: goodFragment, overlay: "mappings_file: \"{dir}/moved.yaml\"\n", wantErr: "-mappings: the S3 overlay moved mappings_file away from s3://cfg/mappings.yaml"},
		{name: "local path moved by an overlay to a valid file", service: "mappings_file: \"/nonexistent/mappings.yaml\"\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n", mappings: goodFragment, overlay: "mappings_file: \"{dir}/moved.yaml\"\n", wantErr: "-mappings: the S3 overlay moved mappings_file away from /nonexistent/mappings.yaml"},
		{name: "local path survives an overlay restating mappings_file as an absolute path", service: "mappings_file: \"./nonexistent-mappings.yaml\"\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n", mappings: goodFragment, overlay: "mappings_file: \"{wd}/nonexistent-mappings.yaml\"\n"},
		{name: "local path survives env and overlay", service: "mappings_file: \"/nonexistent/mappings.yaml\"\ns3_config_bucket: \"cfg\"\ns3_config_path: \"overlay.yaml\"\n", mappings: goodFragment, env: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AOW_MAPPINGS_FILE", "")
			c := loadBase(t, baseYAML+tt.service)
			dir := t.TempDir()
			ov := overrides{"s3://cfg/fragments/team-data.yaml": writeFile(t, dir, "team-data.yaml", "role_sets: {}\n")}
			if tt.override {
				ov["s3://cfg/mappings.yaml"] = writeFile(t, dir, "other.yaml", goodFragment)
			}
			path := writeFile(t, dir, "mappings.yaml", tt.mappings)
			if tt.listed {
				c.ConfigFragments = append(c.ConfigFragments, path)
			}
			if tt.listedAs != "" {
				c.ConfigFragments = append(c.ConfigFragments, filepath.Join(dir, ".")+"/"+tt.listedAs)
			}
			if tt.relative {
				wd, err := os.Getwd()
				require.NoError(t, err)
				rel, err := filepath.Rel(wd, path)
				require.NoError(t, err)
				c.ConfigFragments = append(c.ConfigFragments, rel)
			}
			if tt.listedMF != "" {
				c.ConfigFragments = append(c.ConfigFragments, tt.listedMF)
			}
			if tt.env {
				t.Setenv("AOW_MAPPINGS_FILE", "/nonexistent/mappings.yaml")
				ov["s3://cfg/overlay.yaml"] = writeFile(t, dir, "overlay.yaml", "role_session_name: \"xy\"\n")
			}
			if tt.overlay != "" {
				writeFile(t, dir, "moved.yaml", goodFragment)
				wd, err := os.Getwd()
				require.NoError(t, err)
				ov["s3://cfg/overlay.yaml"] = writeFile(t, dir, "overlay.yaml", strings.NewReplacer("{dir}", dir, "{wd}", wd).Replace(tt.overlay))
			}
			key, err := useMappings(c, ov, path)
			if err == nil {
				var cfg *config.Config
				cfg, err = run(c, ov, "", true, nil, key)
				if err == nil {
					require.Len(t, cfg.RoleMappings, 1)
				}
			}
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestMainExitsWithError(t *testing.T) {
	if args := os.Getenv("TEST_MAIN_ARGS"); args != "" {
		os.Args = append([]string{"validate"}, strings.Split(args, "\n")...)
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		main()
		return
	}
	base, _, _ := strings.Cut(baseYAML, "s3_config_bucket_owner")
	cfg := writeFile(t, t.TempDir(), "config.yaml", base+goodFragment+"unknown_key: 1\n")
	for _, tc := range []struct {
		name, want string
		args       []string
		env        string
	}{
		{"flag after a positional argument", "unexpected argument", []string{"-offline", "true", "-strict"}, ""},
		{"empty -mappings", "-mappings is empty", []string{"-mappings", ""}, ""},
		{"empty -sources", "-sources is empty", []string{"-sources", ""}, ""},
		{"warning with -strict", "-strict: 2 warning(s) logged above", []string{"-offline", "-strict"}, ""},
		{"misspelled variable with -strict", "-strict: 3 warning(s) logged above", []string{"-offline", "-strict"}, "AOW_MAX_TOKEN_LIFETIM=1h"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-config", cfg}, tc.args...)
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMainExitsWithError$")
			cmd.Env = append(os.Environ(), "TEST_MAIN_ARGS="+strings.Join(args, "\n"), tc.env)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), tc.want) {
				t.Fatalf("err = %v, want exit 1 with %q; output:\n%s", err, tc.want, out)
			}
		})
	}
}
