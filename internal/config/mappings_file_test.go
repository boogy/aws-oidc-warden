package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	mapOwner    = "123456789012"
	mapIssuer   = "https://token.actions.githubusercontent.com"
	mapRoleARN  = "arn:aws:iam::123456789012:role/R"
	mapAdminARN = "arn:aws:iam::123456789012:role/Admin"
	okMappings  = "role_mappings:\n  - subject: org/repo\n    roles: [\"arn:aws:iam::123456789012:role/R\"]\n"
)

func mappingsCfg(t *testing.T, mappings string) *Config {
	t.Helper()
	c := baseConfig(t)
	c.MappingsFile = filepath.Join(t.TempDir(), "mappings.yaml")
	require.NoError(t, os.WriteFile(c.MappingsFile, []byte(mappings), 0o600))
	return c
}

func s3MappingsCfg(t *testing.T, interval time.Duration) (*Config, *fakeFragmentStore) {
	t.Helper()
	c := baseConfig(t)
	c.MappingsFile, c.S3ConfigBucketOwner, c.ConfigReloadInterval = "s3://b/m.yaml", mapOwner, interval
	st := newFakeFragmentStore()
	st.set(c.MappingsFile, []byte(okMappings))
	return c, st
}

func TestMappingsFileLoadsRoleMappings(t *testing.T) {
	tests := []struct {
		name string
		prov func(t *testing.T) *Provider
	}{
		{"local file", func(t *testing.T) *Provider {
			return NewProvider(mappingsCfg(t, okMappings), 0, "", nil)
		}},
		{"s3 file", func(t *testing.T) *Provider {
			c, st := s3MappingsCfg(t, time.Minute)
			return NewProvider(c, time.Minute, "", nil, WithFragmentFetcher(st.fetch))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.prov(t)
			require.NoError(t, p.Refresh(context.Background()))
			ok, _ := p.Get().AuthorizeRoles(mapIssuer, "org/repo", nil)
			require.True(t, ok)
		})
	}
}

func TestMappingsFileRejectsBaseOnlyKeys(t *testing.T) {
	tests := []struct{ name, content string }{
		{"issuers", "issuers:\n  - issuer: https://evil.example.com\n    provider: github\n    audiences: [x]\n"},
		{"idp max_session_duration", "idp:\n  max_session_duration: 4h\n"},
		{"idp enabled", "idp:\n  enabled: true\n"},
		{"mappings_file", "mappings_file: /etc/other.yaml\n"},
		{"mappings_max_stale", "mappings_max_stale: 1h\n"},
		{"s3_config_bucket_owner", "s3_config_bucket_owner: \"123456789012\"\n"},
		{"session_policy_bucket_owner", "session_policy_bucket_owner: \"123456789012\"\n"},
		{"config_fragments", "config_fragments: [/etc/other.yaml]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := NewProvider(mappingsCfg(t, tt.content), 0, "", nil)
			err := p.Refresh(context.Background())
			require.Error(t, err)
			require.Contains(t, err.Error(), "not allowed")
		})
	}
}

func TestMappingsFileAcceptsMappingIdPFields(t *testing.T) {
	content := "role_mappings:\n  - subject: org/repo\n    roles: [\"" + mapRoleARN + "\"]\n" +
		"    max_session_duration: 4h\n"
	c := mappingsCfg(t, content)
	c.IdP = validIdP()
	p := NewProvider(c, 0, "", nil)
	require.NoError(t, p.Refresh(context.Background()))
	require.True(t, p.Get().Authorize(c.Issuers[0].Issuer, "org/repo", mapRoleARN, map[string]any{}).IDPTokenAllowed())
}

func TestMappingsFileKeepsLastGoodOnBadReload(t *testing.T) {
	c := mappingsCfg(t, okMappings)
	p := NewProvider(c, 0, "", nil)
	require.NoError(t, p.Refresh(context.Background()))

	require.NoError(t, os.WriteFile(c.MappingsFile, []byte("idp:\n  enabled: true\n"), 0o600))
	require.Error(t, p.Refresh(context.Background()))

	ok, _ := p.Get().AuthorizeRoles(mapIssuer, "org/repo", nil)
	require.True(t, ok)
}

func TestMappingsFileMissingFailsClosed(t *testing.T) {
	c := baseConfig(t)
	c.MappingsFile = filepath.Join(t.TempDir(), "absent.yaml")
	p := NewProvider(c, 0, "", nil)
	require.Error(t, p.Refresh(context.Background()))
}

func TestMappingsFileChecksumPin(t *testing.T) {
	tests := []struct {
		pin     func(content string) string
		label   string
		wantErr string
	}{
		{func(string) string { return "sha256:deadbeef" }, "wrong pin", "integrity"},
		{func(content string) string { return etagOf([]byte(content)) }, "correct pin", ""},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			c := mappingsCfg(t, okMappings)
			c.ConfigFragmentChecksums = []FragmentChecksum{{URI: c.MappingsFile, Checksum: tt.pin(okMappings)}}
			err := NewProvider(c, 0, "", nil).Refresh(context.Background())
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestMappingsFileEnv(t *testing.T) {
	t.Setenv("AOW_MAPPINGS_FILE", "s3://b/k.yaml")
	t.Setenv("AOW_S3_CONFIG_BUCKET_OWNER", mapOwner)
	t.Setenv("AOW_MAPPINGS_MAX_STALE", "0")
	c := &Config{}
	reapplyEnvOverrides(c)
	require.Equal(t, "s3://b/k.yaml", c.MappingsFile)
	require.Equal(t, mapOwner, c.S3ConfigBucketOwner)
	require.NotNil(t, c.MappingsMaxStale)
	require.Zero(t, *c.MappingsMaxStale)
}

func TestRefreshNamesReloadWhenOverlaySplitsMappings(t *testing.T) {
	base := &Config{
		Issuers:         singleIssuer("https://a.example", "x"),
		RoleSessionName: "aow",
		MappingsFile:    "/etc/warden/mappings.yaml",
	}
	require.NoError(t, base.validateMappingsSplit())
	p := NewProvider(base, 0, "yaml", func(context.Context) ([]byte, error) {
		return []byte("role_mappings:\n  - {subject: a/b, roles: [\"arn:aws:iam::111111111111:role/R\"]}\n"), nil
	})
	err := p.Refresh(t.Context())
	require.ErrorContains(t, err, "invalid configuration after reload: mappings_file is set")
}

func TestValidateMappingsSplit(t *testing.T) {
	arn := roleEntries(mapRoleARN)
	tests := []struct {
		name    string
		mutate  func(c *Config)
		wantErr string
	}{
		{"no mappings_file", func(c *Config) { c.RoleMappings = []RoleMapping{{Roles: arn}} }, ""},
		{"inline role_mappings", func(c *Config) {
			c.MappingsFile = "/m.yaml"
			c.RoleMappings = []RoleMapping{{Roles: arn}}
		}, "mappings_file is set"},
		{"inline role_groups", func(c *Config) {
			c.MappingsFile = "/m.yaml"
			c.RoleGroups = []RoleGroup{{Subjects: []string{"a/b"}}}
		}, "mappings_file is set"},
		{"base role_sets", func(c *Config) {
			c.MappingsFile = "/m.yaml"
			c.RoleSets = map[string][]string{"other": {mapRoleARN}}
		}, "role_sets"},
		{"padded path", func(c *Config) { c.MappingsFile = " /m.yaml" }, "whitespace"},
		{"also in config_fragments", func(c *Config) {
			c.MappingsFile = "/m.yaml"
			c.ConfigFragments = []string{"/m.yaml"}
		}, "config_fragments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{}
			tt.mutate(c)
			err := c.validateMappingsSplit()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestMappingsFileExclusiveWithInlineMappings(t *testing.T) {
	c := mappingsCfg(t, okMappings)
	c.RoleMappings = []RoleMapping{{Subject: Patterns{"org/inline"}, Roles: roleEntries(mapRoleARN)}}
	err := NewProvider(c, 0, "", nil).Refresh(context.Background())
	require.ErrorContains(t, err, "mappings_file is set")
}

func TestMaxStale(t *testing.T) {
	const overlay = "config_reload_interval: 5m\n"
	tests := []struct {
		name     string
		local    bool
		interval time.Duration
		stale    *time.Duration
		overlay  bool
		want     time.Duration
		wantErr  string
	}{
		{name: "s3 unset interval 1m", interval: time.Minute, want: 3 * time.Minute},
		{name: "s3 explicit zero", interval: time.Minute, stale: new(time.Duration(0)), want: 0},
		{name: "s3 10m", interval: time.Minute, stale: new(10 * time.Minute), want: 10 * time.Minute},
		{name: "s3 unset interval 0", want: 0},
		{name: "local unset", local: true, interval: time.Minute, want: 0},
		{name: "s3 unset overlay interval 5m", interval: time.Minute, overlay: true, want: 15 * time.Minute},
		{name: "local 10m", local: true, interval: time.Minute, stale: new(10 * time.Minute), wantErr: "s3://"},
		{name: "s3 90s", interval: time.Minute, stale: new(90 * time.Second), wantErr: "at least twice"},
		{name: "s3 10m interval 0", stale: new(10 * time.Minute), wantErr: "config_reload_interval"},
		{name: "s3 negative", interval: time.Minute, stale: new(-time.Second), wantErr: "negative"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, st := s3MappingsCfg(t, tt.interval)
			if tt.local {
				c = mappingsCfg(t, okMappings)
				c.ConfigReloadInterval = tt.interval
			}
			c.MappingsMaxStale = tt.stale
			err := c.Validate()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			p := NewProvider(c, tt.interval, "yaml", nil, WithFragmentFetcher(st.fetch))
			if tt.overlay {
				p = NewProvider(c, tt.interval, "yaml", func(context.Context) ([]byte, error) { return []byte(overlay), nil },
					WithFragmentFetcher(st.fetch))
				require.NoError(t, p.Refresh(context.Background()))
			}
			require.Equal(t, tt.want, p.Get().effectiveMappingsMaxStale())
			if tt.stale != nil && *tt.stale == 0 {
				require.NoError(t, p.Refresh(context.Background()))
				p.now = func() time.Time { return time.Now().Add(100 * time.Hour) }
				_, _, stale := p.Stale()
				require.False(t, stale)
			}
		})
	}
}

func TestMaxStaleStale(t *testing.T) {
	c, st := s3MappingsCfg(t, time.Minute)
	c.MappingsMaxStale = new(10 * time.Minute)
	require.NoError(t, c.Validate())

	now := time.Now()
	p := NewProvider(c, time.Minute, "", nil, WithFragmentFetcher(st.fetch))
	p.now = func() time.Time { return now }

	age, limit, stale := p.Stale()
	require.Equal(t, time.Duration(0), age)
	require.Equal(t, 10*time.Minute, limit)
	require.True(t, stale)

	require.NoError(t, p.Refresh(context.Background()))
	_, _, stale = p.Stale()
	require.False(t, stale)

	st.delete(c.MappingsFile)
	now = now.Add(11 * time.Minute)
	require.Error(t, p.Refresh(context.Background()))

	age, limit, stale = p.Stale()
	require.Equal(t, 11*time.Minute, age)
	require.Equal(t, 10*time.Minute, limit)
	require.True(t, stale)
}

func TestMaxStaleStaticProviderNeverStale(t *testing.T) {
	_, _, stale := NewStaticProvider(&Config{MappingsMaxStale: new(10 * time.Minute)}).Stale()
	require.False(t, stale)
}

func TestMaxStaleRemoteSources(t *testing.T) {
	tests := []struct {
		name      string
		overlay   bool
		fragment  string
		wantLimit time.Duration
		explicit  string
	}{
		{name: "s3 overlay", overlay: true, wantLimit: 3 * time.Minute},
		{name: "s3 fragment", fragment: "s3://b/f.yaml", wantLimit: 3 * time.Minute},
		{name: "local fragment", fragment: "local", wantLimit: 0, explicit: "s3://"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := baseConfig(t)
			c.ConfigReloadInterval = time.Minute
			st := newFakeFragmentStore()
			broken := false
			var fetch FetchFunc
			if tt.overlay {
				c.S3ConfigBucket, c.S3ConfigPath = "b", "k.yaml"
				fetch = func(context.Context) ([]byte, error) {
					if broken {
						return nil, errors.New("s3 unavailable")
					}
					return []byte("role_session_name: overlay\n"), nil
				}
			}
			frag := tt.fragment
			if frag == "local" {
				frag = filepath.Join(t.TempDir(), "f.yaml")
			}
			setFragment := func(ok bool) {
				switch {
				case frag == "":
				case !isS3URI(frag) && ok:
					require.NoError(t, os.WriteFile(frag, []byte(okMappings), 0o600))
				case !isS3URI(frag):
					require.NoError(t, os.Remove(frag))
				case ok:
					st.set(frag, []byte(okMappings))
				default:
					st.delete(frag)
				}
			}
			if frag != "" {
				setFragment(true)
				c.ConfigFragments = []string{frag}
			}
			require.NoError(t, c.Validate())

			explicit := *c
			explicit.MappingsMaxStale = new(10 * time.Minute)
			if tt.explicit != "" {
				require.ErrorContains(t, explicit.Validate(), tt.explicit)
			} else {
				require.NoError(t, explicit.Validate())
			}

			now := time.Now()
			p := NewProvider(c, time.Minute, "yaml", fetch, WithFragmentFetcher(st.fetch), WithClock(func() time.Time { return now }))
			require.NoError(t, p.Refresh(context.Background()))
			require.Equal(t, tt.wantLimit, p.Get().effectiveMappingsMaxStale())

			broken = true
			setFragment(false)
			now = now.Add(4 * time.Minute)
			require.Error(t, p.Refresh(context.Background()))
			_, _, stale := p.Stale()
			require.Equal(t, tt.wantLimit > 0, stale)

			broken = false
			setFragment(true)
			require.NoError(t, p.Refresh(context.Background()))
			_, _, stale = p.Stale()
			require.False(t, stale)
		})
	}
}

func TestS3BucketOwnerRequired(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(c *Config)
		wantErr string
	}{
		{"s3 mappings_file without owner", func(c *Config) { c.MappingsFile = "s3://b/k" }, "s3_config_bucket_owner"},
		{"s3 fragment without owner", func(c *Config) { c.ConfigFragments = []string{"s3://b/k"} }, "s3_config_bucket_owner"},
		{"overlay without owner", func(c *Config) { c.S3ConfigBucket, c.S3ConfigPath = "b", "k.yaml" }, ""},
		{"overlay with short owner", func(c *Config) {
			c.S3ConfigBucket, c.S3ConfigPath, c.S3ConfigBucketOwner = "b", "k.yaml", "12345"
		}, "12 digits"},
		{"mappings_file with short owner", func(c *Config) {
			c.MappingsFile, c.S3ConfigBucketOwner = "s3://b/k", "12345"
		}, "12 digits"},
		{"local only without owner", func(c *Config) { c.MappingsFile = "/m.yaml" }, ""},
		{"log_bucket_owner not 12 digits", func(c *Config) { c.LogBucketOwner = "12345" }, "log_bucket_owner must be exactly 12 digits"},
		{"log_bucket_owner valid", func(c *Config) { c.LogBucketOwner = mapOwner }, ""},
		{"s3 with valid owner", func(c *Config) { c.MappingsFile, c.S3ConfigBucketOwner = "s3://b/k", mapOwner }, ""},
		{"uppercase scheme mappings_file", func(c *Config) { c.MappingsFile = "S3://b/k" }, "lowercase s3://"},
		{"mixed-case scheme fragment", func(c *Config) { c.ConfigFragments = []string{"s3://b/a", "S3://b/k"} }, "config_fragments[1]"},
		{"non-s3 remote fragment", func(c *Config) { c.ConfigFragments = []string{"https://b/k"} }, "lowercase s3://"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := baseConfig(t)
			c.S3ConfigBucketOwner = ""
			tt.mutate(c)
			err := c.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestSessionPolicyBucketOwnerValidate(t *testing.T) {
	tests := []struct {
		name    string
		owner   string
		wantErr string
	}{
		{"unset", "", ""},
		{"12 digits", "123456789012", ""},
		{"too short", "12345678901", "session_policy_bucket_owner must be exactly 12 digits"},
		{"too long", "1234567890123", "session_policy_bucket_owner must be exactly 12 digits"},
		{"non-digit", "12345678901a", "session_policy_bucket_owner must be exactly 12 digits"},
		{"padded", " 123456789012", "session_policy_bucket_owner must be exactly 12 digits"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := baseConfig(t)
			c.S3SessionPolicyBucket, c.SessionPolicyBucketOwner = "policies", tt.owner
			err := c.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestSessionPolicyBucketOwnerEnv(t *testing.T) {
	t.Setenv("AOW_SESSION_POLICY_BUCKET_OWNER", "444455556666")
	c := &Config{}
	reapplyEnvOverrides(c)
	require.Equal(t, "444455556666", c.SessionPolicyBucketOwner)
}

func TestMaxStaleMaybeRefreshWaitsOnInFlightRefresh(t *testing.T) {
	c, st := s3MappingsCfg(t, time.Minute)
	c.MappingsMaxStale = new(10 * time.Minute)
	require.NoError(t, c.Validate())

	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	fetch := func(ctx context.Context, uri, prev, owner string) ([]byte, string, error) {
		once.Do(func() { close(entered); <-release })
		return st.fetch(ctx, uri, prev, owner)
	}
	p := NewProvider(c, time.Minute, "", nil, WithFragmentFetcher(fetch))

	var first sync.WaitGroup
	first.Go(func() { p.MaybeRefresh(context.Background()) })
	<-entered

	done := make(chan struct{})
	go func() { p.MaybeRefresh(context.Background()); close(done) }()
	select {
	case <-done:
		t.Fatal("stale MaybeRefresh returned before the in-flight refresh finished")
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	<-done
	first.Wait()
	_, _, stale := p.Stale()
	require.False(t, stale)
}

func TestMaxStaleMaybeRefreshWaitHonoursContext(t *testing.T) {
	c, st := s3MappingsCfg(t, time.Minute)
	c.MappingsMaxStale = new(10 * time.Minute)
	require.NoError(t, c.Validate())

	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	fetch := func(ctx context.Context, uri, prev, owner string) ([]byte, string, error) {
		once.Do(func() { close(entered); <-release })
		return st.fetch(ctx, uri, prev, owner)
	}
	p := NewProvider(c, time.Minute, "", nil, WithFragmentFetcher(fetch))

	var first sync.WaitGroup
	first.Go(func() { p.MaybeRefresh(context.Background()) })
	defer first.Wait()
	<-entered
	defer close(release)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.MaybeRefresh(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stale MaybeRefresh ignored a cancelled context")
	}
}

func TestOverlayZeroReloadIntervalKeepsStaleGate(t *testing.T) {
	c, st := s3MappingsCfg(t, time.Minute)
	overlay := func(context.Context) ([]byte, error) { return []byte("config_reload_interval: 0\n"), nil }
	p := NewProvider(c, time.Minute, "yaml", overlay, WithFragmentFetcher(st.fetch))
	require.NoError(t, p.Refresh(context.Background()))
	require.Equal(t, 3*time.Minute, p.Get().effectiveMappingsMaxStale())
}

func TestLoadConfigRejectsInlineMappingsWithMappingsFile(t *testing.T) {
	dir := t.TempDir()
	body := "issuers:\n  - issuer: " + mapIssuer + "\n    provider: github\n    audiences: [sts.amazonaws.com]\n" +
		"mappings_file: /m.yaml\n" + okMappings
	require.NoError(t, os.WriteFile(filepath.Join(dir, "split.yaml"), []byte(body), 0o600))
	t.Setenv("CONFIG_PATH", dir)
	t.Setenv("CONFIG_NAME", "split")
	require.ErrorContains(t, (&Config{}).LoadConfig(), "mappings_file is set")
}
