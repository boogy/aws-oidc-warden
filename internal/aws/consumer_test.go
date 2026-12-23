package aws

// The AWS consumer: construction, config source, cross-account spoke hop, transitive session tags.
import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	gtvcfg "github.com/boogy/aws-oidc-warden/internal/config"
	gtypes "github.com/boogy/aws-oidc-warden/internal/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestAwsConsumer_SessionName(t *testing.T) {
	consumer := NewAwsConsumer(&gtvcfg.Config{})

	tests := []struct {
		name        string
		inputName   string
		expectedOut string
	}{
		{
			name:        "Valid session name",
			inputName:   "github-actions-workflow",
			expectedOut: "github-actions-workflow",
		},
		{
			name:        "Session name with invalid characters",
			inputName:   "github/actions*workflow$",
			expectedOut: "github=actions=workflow=",
		},
		{
			name:        "Session name exceeding 64 characters",
			inputName:   strings.Repeat("abcdefghij", 7),
			expectedOut: strings.Repeat("abcdefghij", 7)[:47] + "+09c5762716987437",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := consumer.SessionName(context.Background(), tt.inputName)
			assert.Equal(t, tt.expectedOut, result)
		})
	}
}

func TestAwsConsumer_AssumeRole(t *testing.T) {
	mockAWS := new(MockAwsServiceWrapper)
	consumer := &AwsConsumer{
		AWS:    mockAWS,
		Config: &gtvcfg.Config{},
	}

	testRoleArn := "arn:aws:iam::123456789012:role/test-role"
	testSessionName := "test-session"
	testPolicy := aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}]}`)
	testDuration := int32(3600)

	mockAWS.On("GetCallerIdentityInfo", mock.Anything).Return("123456789012", false, nil)

	mockAWS.On("AssumeRole", mock.Anything, mock.MatchedBy(func(input *sts.AssumeRoleInput) bool {
		return *input.RoleArn == testRoleArn && *input.RoleSessionName == testSessionName
	})).Return(&sts.AssumeRoleOutput{
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String("AKIATEST"),
			SecretAccessKey: aws.String("SECRET"),
			SessionToken:    aws.String("TOKEN"),
			Expiration:      nil,
		},
	}, nil).Once()

	creds, err := consumer.AssumeRole(context.Background(), testRoleArn, testSessionName, nil, &testDuration, nil, false)
	assert.NoError(t, err)
	assert.NotNil(t, creds)
	assert.Equal(t, "AKIATEST", *creds.AccessKeyId)

	creds, err = consumer.AssumeRole(context.Background(), "", testSessionName, nil, &testDuration, nil, false)
	assert.Error(t, err)
	assert.Nil(t, creds)
	assert.Contains(t, err.Error(), "roleArn cannot be empty")

	// Test case: Empty session name
	creds, err = consumer.AssumeRole(context.Background(), testRoleArn, "", nil, &testDuration, nil, false)
	assert.Error(t, err)
	assert.Nil(t, creds)
	assert.Contains(t, err.Error(), "sessionName cannot be empty")

	// Test case: With session policy
	mockAWS.On("AssumeRole", mock.Anything, mock.MatchedBy(func(input *sts.AssumeRoleInput) bool {
		return *input.RoleArn == testRoleArn && *input.Policy == *testPolicy
	})).Return(&sts.AssumeRoleOutput{
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String("AKIATEST2"),
			SecretAccessKey: aws.String("SECRET2"),
			SessionToken:    aws.String("TOKEN2"),
			Expiration:      nil,
		},
	}, nil).Once()

	creds, err = consumer.AssumeRole(context.Background(), testRoleArn, testSessionName, testPolicy, &testDuration, nil, false)
	assert.NoError(t, err)
	assert.NotNil(t, creds)
	assert.Equal(t, "AKIATEST2", *creds.AccessKeyId)

	// Test case: Short duration (less than minimum)
	shortDuration := int32(500) // Less than minimum 900
	mockAWS.On("AssumeRole", mock.Anything, mock.MatchedBy(func(input *sts.AssumeRoleInput) bool {
		return *input.DurationSeconds == 900 // Should be adjusted to minimum
	})).Return(&sts.AssumeRoleOutput{
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String("AKIATEST3"),
			SecretAccessKey: aws.String("SECRET3"),
			SessionToken:    aws.String("TOKEN3"),
			Expiration:      nil,
		},
	}, nil).Once()

	creds, err = consumer.AssumeRole(context.Background(), testRoleArn, testSessionName, nil, &shortDuration, nil, false)
	assert.NoError(t, err)
	assert.NotNil(t, creds)

	// Test case: Long duration (more than maximum)
	longDuration := int32(50000) // More than maximum 43200 (12 hours)
	mockAWS.On("AssumeRole", mock.Anything, mock.MatchedBy(func(input *sts.AssumeRoleInput) bool {
		return *input.DurationSeconds == 43200 // Should be adjusted to maximum
	})).Return(&sts.AssumeRoleOutput{
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String("AKIATEST4"),
			SecretAccessKey: aws.String("SECRET4"),
			SessionToken:    aws.String("TOKEN4"),
			Expiration:      nil,
		},
	}, nil).Once()

	creds, err = consumer.AssumeRole(context.Background(), testRoleArn, testSessionName, nil, &longDuration, nil, false)
	assert.NoError(t, err)
	assert.NotNil(t, creds)

	// Test case: AWS service error
	mockAWS.On("AssumeRole", mock.Anything, mock.MatchedBy(func(input *sts.AssumeRoleInput) bool {
		return *input.RoleArn == "arn:aws:iam::123456789012:role/nonexistent"
	})).Return(nil, errors.New("access denied")).Once()

	creds, err = consumer.AssumeRole(context.Background(), "arn:aws:iam::123456789012:role/nonexistent", testSessionName, nil, &testDuration, nil, false)
	assert.Error(t, err)
	assert.Nil(t, creds)
	assert.Contains(t, err.Error(), "access denied")

	for name, cr := range map[string]*ststypes.Credentials{
		"nil":              nil,
		"no_session_token": {AccessKeyId: aws.String("ASIA"), SecretAccessKey: aws.String("s")},
	} {
		role := "arn:aws:iam::123456789012:role/creds-" + name
		mockAWS.On("AssumeRole", mock.Anything, mock.MatchedBy(func(input *sts.AssumeRoleInput) bool {
			return *input.RoleArn == role
		})).Return(&sts.AssumeRoleOutput{Credentials: cr}, nil).Once()

		creds, err = consumer.AssumeRole(context.Background(), role, testSessionName, nil, &testDuration, nil, false)
		assert.Nil(t, creds, name)
		assert.ErrorContains(t, err, "incomplete credentials", name)
	}

	// Verify all expectations were met
	mockAWS.AssertExpectations(t)
}

func TestAwsConsumer_AssumeRole_WithSessionTags(t *testing.T) {
	mockAWS := new(MockAwsServiceWrapper)
	consumer := &AwsConsumer{
		AWS:    mockAWS,
		Config: &gtvcfg.Config{},
	}

	testRoleArn := "arn:aws:iam::123456789012:role/test-role"
	testSessionName := "test-session"
	testDuration := int32(3600)

	testClaims := &gtypes.Claims{
		Repository: "owner/repo",
		Actor:      "testuser",
		Ref:        "refs/heads/main",
		Raw: map[string]any{
			"repository": "owner/repo",
			"actor":      "testuser",
			"ref":        "refs/heads/main",
		},
	}
	testSpec := map[string]string{
		"repo":  "repository",
		"actor": "actor",
		"ref":   "ref",
	}

	mockAWS.On("GetCallerIdentityInfo", mock.Anything).Return("123456789012", false, nil)

	// Caller-built tags are attached as given.
	mockAWS.On("AssumeRole", mock.Anything, mock.MatchedBy(func(input *sts.AssumeRoleInput) bool {
		if *input.RoleArn != testRoleArn || *input.RoleSessionName != testSessionName {
			return false
		}
		tagMap := make(map[string]string)
		for _, tag := range input.Tags {
			if tag.Key != nil && tag.Value != nil {
				tagMap[*tag.Key] = *tag.Value
			}
		}
		return tagMap["repo"] == "owner/repo" &&
			tagMap["actor"] == "testuser" &&
			tagMap["ref"] == "refs/heads/main"
	})).Return(&sts.AssumeRoleOutput{
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String("AKIATEST"),
			SecretAccessKey: aws.String("SECRET"),
			SessionToken:    aws.String("TOKEN"),
			Expiration:      nil,
		},
	}, nil).Once()

	creds, err := consumer.AssumeRole(context.Background(), testRoleArn, testSessionName, nil, &testDuration, mustBuildTags(t, testClaims.Raw, testSpec), false)
	assert.NoError(t, err)
	assert.NotNil(t, creds)
	assert.Equal(t, "AKIATEST", *creds.AccessKeyId)

	// No tags passed: none attached.
	mockAWS.On("AssumeRole", mock.Anything, mock.MatchedBy(func(input *sts.AssumeRoleInput) bool {
		return input.Tags == nil && *input.RoleArn == testRoleArn
	})).Return(&sts.AssumeRoleOutput{
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String("AKIATEST2"),
			SecretAccessKey: aws.String("SECRET2"),
			SessionToken:    aws.String("TOKEN2"),
			Expiration:      nil,
		},
	}, nil).Once()

	creds, err = consumer.AssumeRole(context.Background(), testRoleArn, testSessionName, nil, &testDuration, nil, false)
	assert.NoError(t, err)
	assert.NotNil(t, creds)
	assert.Equal(t, "AKIATEST2", *creds.AccessKeyId)

	// Verify all expectations were met
	mockAWS.AssertExpectations(t)
}

func TestAwsConsumer_AssumeRole_TransitiveSessionTags(t *testing.T) {
	mockAWS := new(MockAwsServiceWrapper)
	consumer := &AwsConsumer{
		AWS:    mockAWS,
		Config: &gtvcfg.Config{},
	}

	testRoleArn := "arn:aws:iam::123456789012:role/test-role"
	testSessionName := "test-session"
	testDuration := int32(3600)

	testClaims := &gtypes.Claims{
		Raw: map[string]any{
			"repository": "owner/repo",
			"project_id": "my-project",
		},
	}
	// A custom-named tag ("project") alongside the well-known ones: all of
	// them are operator-configured identity tags and must be marked
	// transitive, not just the historical repo/ref/actor set.
	testSpec := map[string]string{
		"repo":    "repository",
		"project": "project_id",
	}

	mockAWS.On("GetCallerIdentityInfo", mock.Anything).Return("123456789012", false, nil)

	mockAWS.On("AssumeRole", mock.Anything, mock.MatchedBy(func(input *sts.AssumeRoleInput) bool {
		return *input.RoleArn == testRoleArn &&
			len(input.TransitiveTagKeys) == 2 &&
			assert.ElementsMatch(t, []string{"repo", "project"}, input.TransitiveTagKeys)
	})).Return(&sts.AssumeRoleOutput{
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String("AKIATEST"),
			SecretAccessKey: aws.String("SECRET"),
			SessionToken:    aws.String("TOKEN"),
			Expiration:      nil,
		},
	}, nil).Once()

	creds, err := consumer.AssumeRole(context.Background(), testRoleArn, testSessionName, nil, &testDuration, mustBuildTags(t, testClaims.Raw, testSpec), true)
	assert.NoError(t, err)
	assert.NotNil(t, creds)

	mockAWS.On("AssumeRole", mock.Anything, mock.MatchedBy(func(input *sts.AssumeRoleInput) bool {
		return *input.RoleArn == testRoleArn && input.TransitiveTagKeys == nil && len(input.Tags) == 2
	})).Return(&sts.AssumeRoleOutput{
		Credentials: &ststypes.Credentials{
			AccessKeyId:     aws.String("AKIATEST2"),
			SecretAccessKey: aws.String("SECRET2"),
			SessionToken:    aws.String("TOKEN2"),
			Expiration:      nil,
		},
	}, nil).Once()

	creds, err = consumer.AssumeRole(context.Background(), testRoleArn, testSessionName, nil, &testDuration, mustBuildTags(t, testClaims.Raw, testSpec), false)
	assert.NoError(t, err)
	assert.NotNil(t, creds)

	mockAWS.AssertExpectations(t)
}

func TestTransitiveKeys(t *testing.T) {
	tests := []struct {
		name string
		tags []ststypes.Tag
		want []string
	}{
		{
			name: "no tags",
			tags: nil,
			want: []string{},
		},
		{
			name: "well-known and custom-named tags are all included",
			tags: []ststypes.Tag{
				{Key: aws.String("repo"), Value: aws.String("owner/repo")},
				{Key: aws.String("ref"), Value: aws.String("refs/heads/main")},
				{Key: aws.String("actor"), Value: aws.String("testuser")},
				{Key: aws.String("project"), Value: aws.String("my-project")},
			},
			want: []string{"repo", "ref", "actor", "project"},
		},
		{
			name: "nil keys are skipped",
			tags: []ststypes.Tag{
				{Key: nil, Value: aws.String("ignored")},
				{Key: aws.String("project"), Value: aws.String("my-project")},
			},
			want: []string{"project"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := TransitiveKeys(tt.tags)
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

func mustBuildTags(t *testing.T, raw map[string]any, spec map[string]string) []ststypes.Tag {
	t.Helper()
	tags, err := BuildSessionTags(context.Background(), raw, spec, true)
	require.NoError(t, err)
	return tags
}

// A present claim STS cannot hold denies with no tags, never a missing, truncated or sanitized tag an ABAC policy could misread.
func TestBuildSessionTags(t *testing.T) {
	sixty := func() (map[string]any, map[string]string) {
		raw, spec := map[string]any{}, map[string]string{}
		for i := range 60 {
			claim := fmt.Sprintf("claim%02d", i)
			raw[claim] = fmt.Sprintf("value%02d", i)
			spec[fmt.Sprintf("tag%02d", i)] = claim
		}
		return raw, spec
	}
	bigRaw, bigSpec := sixty()
	tests := []struct {
		name    string
		raw     map[string]any
		spec    map[string]string
		want    map[string]string
		wantErr string
	}{
		{"valid values and an integral number", map[string]any{"repository": "owner/repo", "actor": "testuser", "ref": "refs/heads/main", "run_number": 7},
			map[string]string{"repo": "repository", "actor": "actor", "ref": "ref", "run": "run_number"},
			map[string]string{"repo": "owner/repo", "actor": "testuser", "ref": "refs/heads/main", "run": "7"}, ""},
		{"largest exact number", map[string]any{"ok": float64(9007199254740991)}, map[string]string{"ok": "ok"}, map[string]string{"ok": "9007199254740991"}, ""},
		{"absent, nil or empty claim is skipped", map[string]any{"repository": "owner/repo", "actor": "", "nilclaim": nil},
			map[string]string{"repo": "repository", "actor": "actor", "ref": "ref", "nil": "nilclaim"}, map[string]string{"repo": "owner/repo"}, ""},
		{"nil claims", nil, map[string]string{"repo": "repository"}, nil, ""},
		{"nil spec", map[string]any{"repository": "owner/repo"}, nil, nil, ""},
		{"value at the 256 limit", map[string]any{"c": strings.Repeat("a", maxSessionTagValLen)}, map[string]string{"t": "c"}, map[string]string{"t": strings.Repeat("a", maxSessionTagValLen)}, ""},
		{"key at the 128 limit", map[string]any{"c": "v"}, map[string]string{strings.Repeat("k", 128): "c"}, map[string]string{strings.Repeat("k", 128): "v"}, ""},
		{"hash in branch denies", map[string]any{"repository": "owner/repo", "ref": "refs/heads/dev#1"}, map[string]string{"repo": "repository", "ref": "ref"}, nil, `tag "ref" from claim "ref": invalid_value`},
		{"bot actor denies for a generic issuer", map[string]any{"actor": "dependabot[bot]"}, map[string]string{"actor": "actor"}, nil, `tag "actor" from claim "actor": invalid_value`},
		{"charset outside STS denies", map[string]any{"actor": "bad;actor$value"}, map[string]string{"actor": "actor"}, nil, "invalid_value"},
		{"newline denies", map[string]any{"c": "a\n"}, map[string]string{"t": "c"}, nil, "invalid_value"},
		{"over-length value denies", map[string]any{"c": strings.Repeat("a", maxSessionTagValLen+1)}, map[string]string{"t": "c"}, nil, "invalid_value"},
		{"list claim denies", map[string]any{"c": []any{"a", "b"}}, map[string]string{"t": "c"}, nil, "invalid_value"},
		{"number at 2^53 denies", map[string]any{"id": float64(9007199254740993)}, map[string]string{"id": "id"}, nil, "inexact_number"},
		{"negative number at 2^53 denies", map[string]any{"neg": float64(-(1 << 53))}, map[string]string{"neg": "neg"}, nil, "inexact_number"},
		{"invalid key denies", map[string]any{"c": "v"}, map[string]string{"bad key!": "c"}, nil, "invalid_key"},
		{"key over 128 denies", map[string]any{"c": "v"}, map[string]string{strings.Repeat("k", 129): "c"}, nil, "invalid_key"},
		{"more than 50 tags denies", bigRaw, bigSpec, nil, "limit_reached"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tags, err := BuildSessionTags(context.Background(), tt.raw, tt.spec, false)
			if tt.wantErr != "" {
				require.ErrorIs(t, err, ErrSessionTagUnrepresentable)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.Nil(t, tags, "a denied build must not return a partial tag set")
				return
			}
			require.NoError(t, err)
			if tt.want == nil {
				assert.Nil(t, tags)
				return
			}
			got := map[string]string{}
			for _, tag := range tags {
				got[*tag.Key] = *tag.Value
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// Only a GitHub actor-family claim of the exact shape X[Y] becomes X:Y; ":" is not in a GitHub login, so no real actor shares the tag.
func TestBuildSessionTagsGitHubBotActor(t *testing.T) {
	tests := []struct {
		name    string
		claim   string
		value   string
		want    string
		wantErr bool
	}{
		{"dependabot", "actor", "dependabot[bot]", "dependabot:bot", false},
		{"github-actions", "actor", "github-actions[bot]", "github-actions:bot", false},
		{"triggering_actor", "triggering_actor", "renovate[bot]", "renovate:bot", false},
		{"plain login unchanged", "actor", "octocat", "octocat", false},
		{"rewrite at the 256 limit", "actor", strings.Repeat("a", 252) + "[bot]", strings.Repeat("a", 252) + ":bot", false},
		{"rewrite over the 256 limit", "actor", strings.Repeat("a", 253) + "[bot]", "", true},
		{"rewrite still fails the charset", "actor", "a#b[bot]", "", true},
		{"non-actor claim not rewritten", "ref", "x[bot]", "", true},
		{"text after the group", "actor", "a[b]c", "", true},
		{"empty name", "actor", "[bot]", "", true},
		{"empty group", "actor", "a[]", "", true},
		{"nested", "actor", "a[[b]]", "", true},
		{"two groups", "actor", "a[b][c]", "", true},
		{"unbalanced open", "actor", "a[b", "", true},
		{"unbalanced close", "actor", "a]b[c]", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tags, err := BuildSessionTags(context.Background(), map[string]any{tt.claim: tt.value}, map[string]string{"actor": tt.claim}, true)
			if tt.wantErr {
				require.ErrorIs(t, err, ErrSessionTagUnrepresentable)
				assert.Nil(t, tags)
				return
			}
			require.NoError(t, err)
			require.Len(t, tags, 1)
			assert.Equal(t, tt.want, *tags[0].Value)
		})
	}
}

func TestAwsConsumer_GetS3Object(t *testing.T) {
	mockAWS := new(MockAwsServiceWrapper)
	consumer := &AwsConsumer{
		AWS:    mockAWS,
		Config: &gtvcfg.Config{MaxConfigBytes: 4096},
	}

	bucket := "test-bucket"
	key := "test-key"
	content := "test content"

	// Success case
	mockAWS.On("GetS3Object", mock.Anything, bucket, key, 4096).Return(
		NewMockReadCloser(content), nil,
	).Once()

	reader, err := consumer.GetS3Object(context.Background(), bucket, key)
	assert.NoError(t, err)
	assert.NotNil(t, reader)

	data, err := io.ReadAll(reader)
	assert.NoError(t, err)
	assert.Equal(t, content, string(data))

	// Error case - empty bucket
	reader, err = consumer.GetS3Object(context.Background(), "", key)
	assert.Error(t, err)
	assert.Nil(t, reader)
	assert.Contains(t, err.Error(), "bucket name cannot be empty")

	// Error case - empty key
	reader, err = consumer.GetS3Object(context.Background(), bucket, "")
	assert.Error(t, err)
	assert.Nil(t, reader)
	assert.Contains(t, err.Error(), "object key cannot be empty")

	// Error case - AWS error
	mockAWS.On("GetS3Object", mock.Anything, bucket, "error-key", 4096).Return(
		nil, errors.New("access denied"),
	).Once()

	reader, err = consumer.GetS3Object(context.Background(), bucket, "error-key")
	assert.Error(t, err)
	assert.Nil(t, reader)
	assert.Contains(t, err.Error(), "access denied")

	mockAWS.AssertExpectations(t)
}

func TestAwsConsumer_GetS3ObjectIfChanged(t *testing.T) {
	const owner = "111122223333"
	tests := []struct {
		name, bucket, key, owner, wantErr string
		call                              bool
	}{
		{name: "delegates", bucket: "b", key: "k", owner: owner, call: true},
		{name: "empty bucket", key: "k", owner: owner, wantErr: "bucket name cannot be empty"},
		{name: "empty key", bucket: "b", owner: owner, wantErr: "object key cannot be empty"},
		{name: "empty owner", bucket: "b", key: "k", wantErr: "expected bucket owner cannot be empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockAWS := new(MockAwsServiceWrapper)
			consumer := &AwsConsumer{AWS: mockAWS, Config: &gtvcfg.Config{MaxConfigBytes: 4096}}
			if tt.call {
				mockAWS.On("GetS3ObjectIfChanged", mock.Anything, "b", "k", "e1", owner, 4096).Return([]byte("d"), "e2", nil).Once()
			}

			data, etag, err := consumer.GetS3ObjectIfChanged(context.Background(), tt.bucket, tt.key, "e1", tt.owner)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				mockAWS.AssertNotCalled(t, "GetS3ObjectIfChanged", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "d", string(data))
			assert.Equal(t, "e2", etag)
			mockAWS.AssertExpectations(t)
		})
	}
}

// ---------- config source ----------

// TestConfigSource_ReflectsLiveConfig verifies the consumer enforces the
// currently active configuration (e.g. after hot-reload) rather than the
// construction-time snapshot. Without this, tightening allowed_accounts or
// toggling tag-auth via reload would silently fail to take effect.
func TestConfigSource_ReflectsLiveConfig(t *testing.T) {
	member := "arn:aws:iam::222222222222:role/app"

	// Construction-time config allows the member account.
	base := &gtvcfg.Config{CrossAccount: &gtvcfg.CrossAccount{
		Enabled: true, SpokeRoleName: "aow-spoke",
		AllowedAccounts: []string{"222222222222"},
	}}

	// Live config (post-reload) removes the member account.
	live := &gtvcfg.Config{CrossAccount: &gtvcfg.CrossAccount{
		Enabled: true, SpokeRoleName: "aow-spoke",
		AllowedAccounts: []string{"333333333333"},
	}}

	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)

	c := NewAwsConsumer(base)
	c.AWS = m

	// Before wiring a source, the base config governs: member allowed.
	ok, err := c.IsTargetAccountAllowed(context.Background(), nil, member)
	require.NoError(t, err)
	assert.True(t, ok, "base config should allow the member account")

	// Wire a live-config getter that returns the reloaded (tighter) config.
	c.SetConfigSource(func() *gtvcfg.Config { return live })

	ok, err = c.IsTargetAccountAllowed(context.Background(), nil, member)
	require.NoError(t, err)
	assert.False(t, ok, "live config removed the member account; must be rejected")

	m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", false, nil)
	_, err = c.AssumeRole(context.Background(), member, "s", nil, nil, nil, false)
	require.ErrorIs(t, err, ErrAccountNotAllowed)
	m.AssertNotCalled(t, "AssumeRole", mock.Anything, mock.Anything)
}

// TestConfigSource_ToggleEnabled verifies enabling/disabling cross-account via
// the live getter is reflected by the consumer's cross-account gate.
func TestConfigSource_ToggleEnabled(t *testing.T) {
	member := "arn:aws:iam::222222222222:role/app"

	disabled := &gtvcfg.Config{CrossAccount: &gtvcfg.CrossAccount{Enabled: false}}
	enabled := &gtvcfg.Config{CrossAccount: &gtvcfg.CrossAccount{
		Enabled: true, SpokeRoleName: "aow-spoke",
		AllowedAccounts: []string{"333333333333"},
	}}

	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)

	current := disabled
	c := NewAwsConsumer(&gtvcfg.Config{})
	c.AWS = m
	c.SetConfigSource(func() *gtvcfg.Config { return current })

	// Disabled: no cross-account path exists, so a member-account target is
	// rejected (fail closed; only the hub account is reachable).
	ok, err := c.IsTargetAccountAllowed(context.Background(), nil, member)
	require.NoError(t, err)
	assert.False(t, ok)

	// Reload enables cross-account with an allow-list excluding the member.
	current = enabled
	ok, err = c.IsTargetAccountAllowed(context.Background(), nil, member)
	require.NoError(t, err)
	assert.False(t, ok, "after enabling cross-account, member not in allow-list must be rejected")
}

// TestConfigSource_FallsBackToConfig verifies that with no source wired the
// consumer behaves exactly as before (uses the construction-time Config).
func TestConfigSource_FallsBackToConfig(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)

	c := consumerWithAllowed(m, []string{"333333333333"})
	// nil configSource → fall back to a.Config.
	ok, err := c.IsTargetAccountAllowed(context.Background(), nil, "arn:aws:iam::222222222222:role/app")
	require.NoError(t, err)
	assert.False(t, ok)
}

// ---------- cross-account accounts ----------

func consumerWithAllowed(m *MockAwsServiceWrapper, allowed []string) *AwsConsumer {
	cfg := &gtvcfg.Config{
		TagAuth:      &gtvcfg.TagAuth{Enabled: true, TagPrefix: "aow/"},
		CrossAccount: &gtvcfg.CrossAccount{Enabled: true, SpokeRoleName: "aow-spoke", AllowedAccounts: allowed},
	}
	c := NewAwsConsumer(cfg)
	c.AWS = m
	return c
}

func TestIsTargetAccountAllowed(t *testing.T) {
	cases := []struct {
		name    string
		allowed []string
		denied  []string
		arn     string
		want    bool
	}{
		{"hub always allowed", []string{"222222222222"}, nil, "arn:aws:iam::111111111111:role/app", true},
		{"member in list", []string{"222222222222"}, nil, "arn:aws:iam::222222222222:role/app", true},
		{"member not in list", []string{"333333333333"}, nil, "arn:aws:iam::222222222222:role/app", false},
		{"empty list allows any", nil, nil, "arn:aws:iam::222222222222:role/app", true},
		{"denied with empty allow-list", nil, []string{"222222222222"}, "arn:aws:iam::222222222222:role/app", false},
		{"other account with denied list", nil, []string{"333333333333"}, "arn:aws:iam::222222222222:role/app", true},
		{"hub never denied", nil, []string{"111111111111"}, "arn:aws:iam::111111111111:role/app", true},
		{"denied in another partition", nil, []string{"222222222222"}, "arn:aws-us-gov:iam::222222222222:role/app", false},
		{"hub account number denied in another partition", nil, []string{"111111111111"}, "arn:aws-us-gov:iam::111111111111:role/app", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
			c := consumerWithAllowed(m, tc.allowed)
			c.cfg().CrossAccount.DeniedAccounts = tc.denied
			ok, err := c.IsTargetAccountAllowed(context.Background(), nil, tc.arn)
			require.NoError(t, err)
			assert.Equal(t, tc.want, ok)
		})
	}
}

func TestIsTargetAccountAllowed_GivenConfigOverridesLive(t *testing.T) {
	member := "arn:aws:iam::222222222222:role/app"
	cases := []struct {
		name         string
		live, pinned []string
		want         bool
	}{
		{"pinned denies, live allows", []string{"222222222222"}, []string{"333333333333"}, false},
		{"pinned allows, live denies", []string{"333333333333"}, []string{"222222222222"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
			c := consumerWithAllowed(m, tc.live)
			pinned := consumerWithAllowed(m, tc.pinned).cfg()
			ok, err := c.IsTargetAccountAllowed(context.Background(), pinned, member)
			require.NoError(t, err)
			assert.Equal(t, tc.want, ok)
		})
	}
}

func TestIsTargetAccountAllowed_EmptyListFailsOpen(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	c := consumerWithAllowed(m, nil) // enabled, empty allow-list
	ok, err := c.IsTargetAccountAllowed(context.Background(), nil, "arn:aws:iam::222222222222:role/anything")
	require.NoError(t, err)
	assert.True(t, ok, "empty allowed_accounts must fail open (any account allowed)")
}

// TestIsTargetAccountAllowedDisabled locks in the new fail-closed semantics:
// with cross-account transport disabled, only the hub account is allowed
// (there is no spoke path to reach any other account).
func TestIsTargetAccountAllowedDisabled(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	c := NewAwsConsumer(&gtvcfg.Config{}) // CrossAccount nil
	c.AWS = m

	ok, err := c.IsTargetAccountAllowed(context.Background(), nil, "arn:aws:iam::111111111111:role/app")
	require.NoError(t, err)
	assert.True(t, ok, "hub account must be allowed even when cross-account is disabled")

	ok, err = c.IsTargetAccountAllowed(context.Background(), nil, "arn:aws:iam::222222222222:role/app")
	require.NoError(t, err)
	assert.False(t, ok, "member account must be disallowed when cross-account is disabled")
}

func TestIsTargetAccountAllowed_BadARN(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c := consumerWithAllowed(m, []string{"222222222222"})
	ok, err := c.IsTargetAccountAllowed(context.Background(), nil, "not-an-arn")
	require.Error(t, err) // ParseRoleARN error propagated
	assert.False(t, ok)
}

func TestSpokeCredsFor_BlockedAccount(t *testing.T) {
	cfg := &gtvcfg.Config{CrossAccount: &gtvcfg.CrossAccount{
		Enabled: true, SpokeRoleName: "aow-spoke", AllowedAccounts: []string{"333333333333"},
		SpokeSessionDuration: 15 * time.Minute,
	}}

	// Hub account is always allowed → (nil, nil), no spoke assume.
	mHub := new(MockAwsServiceWrapper)
	mHub.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	cHub := NewAwsConsumer(cfg)
	cHub.AWS = mHub
	creds, err := cHub.spokeCredsFor(context.Background(), "aws", "111111111111")
	require.NoError(t, err)
	assert.Nil(t, creds)

	// Non-hub account not in the allow-list → defense-in-depth guard errors.
	mBlocked := new(MockAwsServiceWrapper)
	mBlocked.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	cBlocked := NewAwsConsumer(cfg)
	cBlocked.AWS = mBlocked
	creds, err = cBlocked.spokeCredsFor(context.Background(), "aws", "222222222222")
	require.ErrorIs(t, err, ErrAccountNotAllowed)
	assert.Nil(t, creds)

	// Allowed member proceeds to assume the spoke role.
	mAllowed := new(MockAwsServiceWrapper)
	mAllowed.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	exp := time.Now().Add(time.Hour)
	mAllowed.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
		return *in.RoleArn == "arn:aws:iam::333333333333:role/aow-spoke"
	})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"),
		SessionToken: aws.String("ST"), Expiration: &exp,
	}}, nil).Once()
	cAllowed := NewAwsConsumer(cfg)
	cAllowed.AWS = mAllowed
	creds, err = cAllowed.spokeCredsFor(context.Background(), "aws", "333333333333")
	require.NoError(t, err)
	require.NotNil(t, creds)
	mAllowed.AssertExpectations(t)
}

// ---------- spoke hop ----------

func newTagAuthConsumer(m *MockAwsServiceWrapper) *AwsConsumer {
	cfg := &gtvcfg.Config{
		TagAuth: &gtvcfg.TagAuth{Enabled: true, TagPrefix: "aow/"},
		CrossAccount: &gtvcfg.CrossAccount{
			Enabled: true, SpokeRoleName: "aow-spoke",
			SpokeSessionDuration: 15 * time.Minute,
		},
	}
	c := NewAwsConsumer(cfg)
	c.AWS = m
	return c
}

func TestSpokeCredsFor_SameAccount_ReturnsNil(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	c := newTagAuthConsumer(m)
	creds, err := c.spokeCredsFor(context.Background(), "aws", "111111111111")
	require.NoError(t, err)
	assert.Nil(t, creds)
}

func TestSpokeCredsFor_CrossAccount_AssumesSpokeAndCaches(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	exp := time.Now().Add(time.Hour)
	m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
		return *in.RoleArn == "arn:aws:iam::222222222222:role/aow-spoke"
	})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"),
		SessionToken: aws.String("ST"), Expiration: &exp,
	}}, nil).Once()

	c := newTagAuthConsumer(m)
	creds1, err := c.spokeCredsFor(context.Background(), "aws", "222222222222")
	require.NoError(t, err)
	require.NotNil(t, creds1)
	// Second call served from cache → AssumeRole still called Once.
	creds2, err := c.spokeCredsFor(context.Background(), "aws", "222222222222")
	require.NoError(t, err)
	require.NotNil(t, creds2)
	m.AssertExpectations(t)
}

func TestSpokeCredsFor_Disabled_ReturnsNil(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c := NewAwsConsumer(&gtvcfg.Config{}) // CrossAccount nil
	c.AWS = m
	creds, err := c.spokeCredsFor(context.Background(), "aws", "222222222222")
	require.NoError(t, err)
	assert.Nil(t, creds)
}

func TestSpokeCredsFor_CrossAccountOnly_TagAuthDisabled(t *testing.T) {
	// The spoke transport must work with tag-auth off: explicit role_mappings
	// can target member accounts without enabling the tag-auth fallback.
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	exp := time.Now().Add(time.Hour)
	m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
		return *in.RoleArn == "arn:aws:iam::222222222222:role/aow-spoke"
	})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"),
		SessionToken: aws.String("ST"), Expiration: &exp,
	}}, nil).Once()

	c := NewAwsConsumer(&gtvcfg.Config{
		CrossAccount: &gtvcfg.CrossAccount{
			Enabled: true, SpokeRoleName: "aow-spoke",
			SpokeSessionDuration: 15 * time.Minute,
		},
	})
	c.AWS = m
	creds, err := c.spokeCredsFor(context.Background(), "aws", "222222222222")
	require.NoError(t, err)
	require.NotNil(t, creds)
	m.AssertExpectations(t)
}

// TestAssumeRole_CrossAccount_DirectTransport verifies that a cross-account
// assume (enabled + allowed) goes directly from hub to target with hub creds
// in a single STS AssumeRole call — the spoke role is never involved in
// AssumeRole, only in GetRoleTags reads.
func TestAssumeRole_CrossAccount_DirectTransport(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", false, nil)

	var captured *sts.AssumeRoleInput
	targetExp := time.Now().Add(time.Hour)
	m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
		captured = in
		return *in.RoleArn == "arn:aws:iam::222222222222:role/app"
	})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("AK2"), SecretAccessKey: aws.String("SK2"),
		SessionToken: aws.String("ST2"), Expiration: &targetExp,
	}}, nil).Once()

	c := newTagAuthConsumer(m)
	creds, err := c.AssumeRole(context.Background(), "arn:aws:iam::222222222222:role/app", "sess", nil, nil, nil, false)
	require.NoError(t, err)
	assert.Equal(t, "AK2", *creds.AccessKeyId)
	require.NotNil(t, captured)
	assert.Equal(t, "arn:aws:iam::222222222222:role/app", *captured.RoleArn, "no spoke-role ARN should ever appear in an AssumeRole input")
	m.AssertExpectations(t) // exactly one AssumeRole call (Once()), so no spoke-role assume happened
}

// TestAssumeRoleCrossAccountDisabledFailsClosed verifies that AssumeRole hard-
// errors on a non-hub-account target when cross-account transport is
// disabled (or unconfigured) — it must never fall through to a direct assume.
func TestAssumeRoleCrossAccountDisabledFailsClosed(t *testing.T) {
	for name, cfg := range map[string]*gtvcfg.Config{
		"CrossAccount nil":            {},
		"CrossAccount explicit false": {CrossAccount: &gtvcfg.CrossAccount{Enabled: false}},
	} {
		t.Run(name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", false, nil)
			c := NewAwsConsumer(cfg)
			c.AWS = m

			_, err := c.AssumeRole(context.Background(), "arn:aws:iam::222222222222:role/app", "sess", nil, nil, nil, false)
			require.Error(t, err)
			m.AssertNotCalled(t, "AssumeRole", mock.Anything)
		})
	}
}

// TestAssumeRoleUnparseableARNFailsClosed verifies a malformed role ARN is
// rejected before any STS call is made.
func TestAssumeRoleUnparseableARNFailsClosed(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	c := NewAwsConsumer(&gtvcfg.Config{})
	c.AWS = m

	_, err := c.AssumeRole(context.Background(), "not-an-arn", "sess", nil, nil, nil, false)
	require.Error(t, err)
	m.AssertNotCalled(t, "AssumeRole", mock.Anything)
	m.AssertNotCalled(t, "GetCallerIdentityInfo")
}

// TestSpokeCredsFor_ClampsDurationOver1h verifies the hub->spoke assume never
// requests more than 3600s: the spoke hop is role chaining on Lambda and STS
// fails (not clamps) chained sessions over 1h, which would silently break
// cross-account tag-auth.
func TestSpokeCredsFor_ClampsDurationOver1h(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	exp := time.Now().Add(time.Hour)
	var captured *sts.AssumeRoleInput
	m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
		captured = in
		return *in.RoleArn == "arn:aws:iam::222222222222:role/aow-spoke"
	})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"),
		SessionToken: aws.String("ST"), Expiration: &exp,
	}}, nil).Once()

	c := NewAwsConsumer(&gtvcfg.Config{
		CrossAccount: &gtvcfg.CrossAccount{
			Enabled: true, SpokeRoleName: "aow-spoke",
			SpokeSessionDuration: 2 * time.Hour,
		},
	})
	c.AWS = m
	_, err := c.spokeCredsFor(context.Background(), "aws", "222222222222")
	require.NoError(t, err)
	require.NotNil(t, captured)
	assert.Equal(t, int32(3600), *captured.DurationSeconds)
}

// TestAssumeRoleCrossAccountNotAllowedFailsClosed verifies the consumer-level
// defense-in-depth allow-list check: enabled cross-account with a target
// account outside allowed_accounts must error before any STS call, even
// though the processor guards the same condition upstream.
func TestAssumeRoleCrossAccountNotAllowedFailsClosed(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", true, nil)
	c := NewAwsConsumer(&gtvcfg.Config{
		CrossAccount: &gtvcfg.CrossAccount{
			Enabled: true, SpokeRoleName: "aow-spoke",
			SpokeSessionDuration: 15 * time.Minute,
			AllowedAccounts:      []string{"333333333333"},
		},
	})
	c.AWS = m

	_, err := c.AssumeRole(context.Background(), "arn:aws:iam::222222222222:role/app", "sess", nil, nil, nil, false)
	require.Error(t, err)
	m.AssertNotCalled(t, "AssumeRole", mock.Anything)
}

// TestAssumeRoleClampBoundary pins the clamp threshold: with role-session
// creds, exactly 3600 passes through untouched and 3601 clamps to 3600.
func TestAssumeRoleClampBoundary(t *testing.T) {
	for name, tc := range map[string]struct {
		requested int32
		want      int32
	}{
		"exactly 3600 not clamped": {requested: 3600, want: 3600},
		"3601 clamped":             {requested: 3601, want: 3600},
	} {
		t.Run(name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", true, nil)
			exp := time.Now().Add(time.Hour)
			var captured *sts.AssumeRoleInput
			m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
				captured = in
				return true
			})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
				AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"),
				SessionToken: aws.String("ST"), Expiration: &exp,
			}}, nil).Once()

			c := NewAwsConsumer(&gtvcfg.Config{})
			c.AWS = m
			dur := tc.requested
			_, err := c.AssumeRole(context.Background(), "arn:aws:iam::111111111111:role/app", "sess", nil, &dur, nil, false)
			require.NoError(t, err)
			require.NotNil(t, captured)
			assert.Equal(t, tc.want, *captured.DurationSeconds)
		})
	}
}

func TestGetRoleTagsCrossAccountDisabledFailsClosed(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	c := NewAwsConsumer(&gtvcfg.Config{}) // CrossAccount nil
	c.AWS = m

	_, err := c.GetRoleTags(context.Background(), "arn:aws:iam::222222222222:role/app")
	require.ErrorIs(t, err, ErrAccountNotAllowed)
	_, err = c.GetRoleTags(context.Background(), "arn:aws:iam::222222222222:role/app")
	require.ErrorIs(t, err, ErrAccountNotAllowed)

	m.AssertNotCalled(t, "GetRole", mock.Anything)
	m.AssertNotCalled(t, "GetRoleAs", mock.Anything, mock.Anything)
}

// ---------- transitive tags ----------

func TestAssumeRole_TransitiveTags_SameAccount(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", false, nil)
	var captured *sts.AssumeRoleInput
	m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
		captured = in
		return true
	})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"),
	}}, nil).Once()

	cfg := &gtvcfg.Config{TagAuth: &gtvcfg.TagAuth{Enabled: true, TagPrefix: "aow/"}}
	c := NewAwsConsumer(cfg)
	c.AWS = m
	claims := &gtypes.Claims{
		Repository: "acme/api", Actor: "deploy-bot", Ref: "refs/heads/main", EventName: "push",
		Raw: map[string]any{"repository": "acme/api", "actor": "deploy-bot", "ref": "refs/heads/main", "event_name": "push"},
	}

	_, err := c.AssumeRole(context.Background(), "arn:aws:iam::111111111111:role/app", "sess", nil, nil, mustBuildTags(t, claims.Raw, defaultGitHubSessionTagsForTest), true)
	require.NoError(t, err)
	require.NotNil(t, captured)
	// All configured session tags are marked transitive, not just repo/ref/actor:
	// key names are operator-defined per issuer (repo-owner/ref-type are absent
	// here only because their source claims are empty on this test's Claims).
	assert.ElementsMatch(t, []string{"repo", "ref", "actor", "event-name"}, captured.TransitiveTagKeys)
}

// defaultGitHubSessionTagsForTest mirrors config.defaultGitHubIssuer's
// SessionTags spec (STS tag key -> raw claim name), used by tests that need
// BuildSessionTags to actually produce repo/ref/actor tags.
var defaultGitHubSessionTagsForTest = map[string]string{
	"repo":       "repository",
	"repo-owner": "repository_owner",
	"ref":        "ref",
	"ref-type":   "ref_type",
	"actor":      "actor",
	"event-name": "event_name",
}

func TestAssumeRole_TransitiveTags_DisabledByDefault(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", false, nil)
	var captured *sts.AssumeRoleInput
	m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
		captured = in
		return true
	})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"),
	}}, nil).Once()

	cfg := &gtvcfg.Config{TagAuth: &gtvcfg.TagAuth{Enabled: true, TagPrefix: "aow/"}} // transitive off
	c := NewAwsConsumer(cfg)
	c.AWS = m
	claims := &gtypes.Claims{
		Repository: "acme/api", Actor: "deploy-bot", Ref: "refs/heads/main",
		Raw: map[string]any{"repository": "acme/api", "actor": "deploy-bot", "ref": "refs/heads/main"},
	}

	_, err := c.AssumeRole(context.Background(), "arn:aws:iam::111111111111:role/app", "sess", nil, nil, mustBuildTags(t, claims.Raw, defaultGitHubSessionTagsForTest), false)
	require.NoError(t, err)
	require.NotNil(t, captured)
	assert.Empty(t, captured.TransitiveTagKeys)
}

// TestAssumeRoleClampRoleSession verifies that when the warden's own creds
// are a role session, a requested duration over 1h is clamped to 3600 —
// regardless of whether the target account is the hub or a cross-account
// member. Role chaining is a property of the source creds, not the target
// account: AssumeRole always goes direct hub -> target (1 hop) with hub
// creds, so the clamp must apply the same way in both cases.
func TestAssumeRoleClampRoleSession(t *testing.T) {
	t.Run("same account", func(t *testing.T) {
		m := new(MockAwsServiceWrapper)
		m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", true, nil)
		var captured *sts.AssumeRoleInput
		m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
			captured = in
			return true
		})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
			AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"),
		}}, nil).Once()

		cfg := &gtvcfg.Config{TagAuth: &gtvcfg.TagAuth{Enabled: true, TagPrefix: "aow/"}}
		c := NewAwsConsumer(cfg)
		c.AWS = m

		var requested int32 = 7200
		_, err := c.AssumeRole(context.Background(), "arn:aws:iam::111111111111:role/app", "sess", nil, &requested, nil, false)
		require.NoError(t, err)
		require.NotNil(t, captured)
		require.NotNil(t, captured.DurationSeconds)
		assert.Equal(t, int32(3600), *captured.DurationSeconds)
	})

	t.Run("cross account", func(t *testing.T) {
		m := new(MockAwsServiceWrapper)
		m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", true, nil)
		var captured *sts.AssumeRoleInput
		m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
			captured = in
			return *in.RoleArn == "arn:aws:iam::222222222222:role/app"
		})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
			AccessKeyId: aws.String("AK2"), SecretAccessKey: aws.String("SK2"), SessionToken: aws.String("ST2"),
		}}, nil).Once()

		cfg := &gtvcfg.Config{
			TagAuth: &gtvcfg.TagAuth{Enabled: true, TagPrefix: "aow/"},
			CrossAccount: &gtvcfg.CrossAccount{
				Enabled: true, SpokeRoleName: "aow-spoke",
				SpokeSessionDuration: 15 * time.Minute,
			},
		}
		c := NewAwsConsumer(cfg)
		c.AWS = m

		var requested int32 = 7200 // > 1h; must be clamped
		_, err := c.AssumeRole(context.Background(), "arn:aws:iam::222222222222:role/app", "sess", nil, &requested, nil, false)
		require.NoError(t, err)
		require.NotNil(t, captured)
		require.NotNil(t, captured.DurationSeconds)
		assert.Equal(t, int32(3600), *captured.DurationSeconds)
	})
}

// TestAssumeRoleNoClampIAMUser verifies the clamp does not apply when the
// warden's own creds are an IAM user (local mode, not role-chained): the
// requested duration is preserved for both same-account and cross-account
// (enabled+allowed) targets.
func TestAssumeRoleNoClampIAMUser(t *testing.T) {
	t.Run("same account", func(t *testing.T) {
		m := new(MockAwsServiceWrapper)
		m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", false, nil)
		var captured *sts.AssumeRoleInput
		m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
			captured = in
			return true
		})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
			AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"),
		}}, nil).Once()

		cfg := &gtvcfg.Config{TagAuth: &gtvcfg.TagAuth{Enabled: true, TagPrefix: "aow/"}}
		c := NewAwsConsumer(cfg)
		c.AWS = m

		var requested int32 = 7200
		_, err := c.AssumeRole(context.Background(), "arn:aws:iam::111111111111:role/app", "sess", nil, &requested, nil, false)
		require.NoError(t, err)
		require.NotNil(t, captured)
		require.NotNil(t, captured.DurationSeconds)
		assert.Equal(t, int32(7200), *captured.DurationSeconds)
	})

	t.Run("cross account", func(t *testing.T) {
		m := new(MockAwsServiceWrapper)
		m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", false, nil)
		var captured *sts.AssumeRoleInput
		m.On("AssumeRole", mock.Anything, mock.MatchedBy(func(in *sts.AssumeRoleInput) bool {
			captured = in
			return *in.RoleArn == "arn:aws:iam::222222222222:role/app"
		})).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
			AccessKeyId: aws.String("AK2"), SecretAccessKey: aws.String("SK2"), SessionToken: aws.String("ST2"),
		}}, nil).Once()

		cfg := &gtvcfg.Config{
			TagAuth: &gtvcfg.TagAuth{Enabled: true, TagPrefix: "aow/"},
			CrossAccount: &gtvcfg.CrossAccount{
				Enabled: true, SpokeRoleName: "aow-spoke",
				SpokeSessionDuration: 15 * time.Minute,
			},
		}
		c := NewAwsConsumer(cfg)
		c.AWS = m

		var requested int32 = 7200
		_, err := c.AssumeRole(context.Background(), "arn:aws:iam::222222222222:role/app", "sess", nil, &requested, nil, false)
		require.NoError(t, err)
		require.NotNil(t, captured)
		require.NotNil(t, captured.DurationSeconds)
		assert.Equal(t, int32(7200), *captured.DurationSeconds)
	})
}

func TestSpokeCredsFor_ReloadDuringAssumeIsNotCached(t *testing.T) {
	base := gtvcfg.CrossAccount{Enabled: true, SpokeRoleName: "aow-spoke", ExternalID: "ext-1", SpokeSessionDuration: 15 * time.Minute}
	ca := base
	live := &gtvcfg.Config{CrossAccount: &ca}

	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	exp := time.Now().Add(time.Hour)
	m.On("AssumeRole", mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		reloaded := base
		reloaded.ExternalID = "ext-2"
		live = &gtvcfg.Config{CrossAccount: &reloaded}
	}).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"),
		SessionToken: aws.String("ST"), Expiration: &exp,
	}}, nil).Once()

	c := NewAwsConsumer(live)
	c.AWS = m
	c.SetConfigSource(func() *gtvcfg.Config { return live })

	p, err := c.spokeCredsFor(context.Background(), "aws", "222222222222")
	require.NoError(t, err)
	assert.NotNil(t, p, "the in-flight caller still gets its credentials")
	assert.Empty(t, c.spokeCache, "credentials assumed under a superseded config are not cached")
}

func TestSpokeCredsFor_ReloadedSpokeSettingsReassume(t *testing.T) {
	base := gtvcfg.CrossAccount{Enabled: true, SpokeRoleName: "aow-spoke", ExternalID: "ext-1", SpokeSessionDuration: 15 * time.Minute}
	cases := []struct {
		name       string
		reload     func(*gtvcfg.CrossAccount)
		wantRole   string
		wantExtID  string
		wantAssume int
	}{
		{"unchanged settings reuse the cache", func(*gtvcfg.CrossAccount) {}, "aow-spoke", "ext-1", 1},
		{"new spoke role name reassumes", func(ca *gtvcfg.CrossAccount) { ca.SpokeRoleName = "aow-spoke-v2" }, "aow-spoke-v2", "ext-1", 2},
		{"new external id reassumes", func(ca *gtvcfg.CrossAccount) { ca.ExternalID = "ext-2" }, "aow-spoke", "ext-2", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
			exp := time.Now().Add(time.Hour)
			var calls []*sts.AssumeRoleInput
			m.On("AssumeRole", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
				calls = append(calls, args.Get(1).(*sts.AssumeRoleInput))
			}).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
				AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"),
				SessionToken: aws.String("ST"), Expiration: &exp,
			}}, nil)

			ca := base
			live := &gtvcfg.Config{CrossAccount: &ca}
			c := NewAwsConsumer(live)
			c.AWS = m
			c.SetConfigSource(func() *gtvcfg.Config { return live })

			_, err := c.spokeCredsFor(context.Background(), "aws", "333333333333")
			require.NoError(t, err)
			_, err = c.spokeCredsFor(context.Background(), "aws", "222222222222")
			require.NoError(t, err)
			calls = calls[1:]

			reloaded := base
			tc.reload(&reloaded)
			live = &gtvcfg.Config{CrossAccount: &reloaded}
			_, err = c.spokeCredsFor(context.Background(), "aws", "222222222222")
			require.NoError(t, err)

			require.Len(t, calls, tc.wantAssume)
			last := calls[len(calls)-1]
			assert.Equal(t, "arn:aws:iam::222222222222:role/"+tc.wantRole, *last.RoleArn)
			assert.Equal(t, tc.wantExtID, *last.ExternalId)
			assert.Len(t, c.spokeCache, 2)
			assert.Contains(t, c.spokeCache, "aws\x00333333333333")
		})
	}
}

func TestCrossAccountChecksUseOneConfigSnapshot(t *testing.T) {
	allow := func(acct string) *gtvcfg.Config {
		return &gtvcfg.Config{CrossAccount: &gtvcfg.CrossAccount{
			Enabled: true, SpokeRoleName: "aow-spoke", SpokeSessionDuration: 15 * time.Minute,
			AllowedAccounts: []string{acct},
		}}
	}
	cases := []struct {
		name string
		call func(*AwsConsumer) error
	}{
		{"spokeCredsFor", func(c *AwsConsumer) error {
			_, err := c.spokeCredsFor(context.Background(), "aws", "222222222222")
			return err
		}},
		{"IsTargetAccountAllowed", func(c *AwsConsumer) error {
			ok, err := c.IsTargetAccountAllowed(context.Background(), nil, "arn:aws:iam::222222222222:role/app")
			if err == nil && !ok {
				return errors.New("not allowed")
			}
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
			exp := time.Now().Add(time.Hour)
			m.On("AssumeRole", mock.Anything, mock.Anything).Return(&sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
				AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"),
				SessionToken: aws.String("ST"), Expiration: &exp,
			}}, nil)

			c := NewAwsConsumer(allow("222222222222"))
			c.AWS = m
			reads := 0
			c.SetConfigSource(func() *gtvcfg.Config {
				reads++
				if reads == 1 {
					return allow("222222222222")
				}
				return allow("333333333333")
			})

			require.NoError(t, tc.call(c))
		})
	}
}

func TestAssumeRoleRefusesAnotherPartition(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerIdentityInfo", mock.Anything).Return("111111111111", false, nil)
	c := newTagAuthConsumer(m)
	_, err := c.AssumeRole(context.Background(), "arn:aws-cn:iam::111111111111:role/app", "sess", nil, nil, nil, false)
	require.ErrorIs(t, err, ErrAccountNotAllowed)
	require.ErrorIs(t, err, ErrOtherPartition)
	m.AssertNotCalled(t, "AssumeRole", mock.Anything, mock.Anything)
}

func TestIsTargetAccountAllowedAnotherPartition(t *testing.T) {
	cases := []struct {
		name    string
		enabled bool
		allowed []string
		account string
		want    bool
	}{
		{"cross-account disabled, hub account number", false, nil, "111111111111", false},
		{"cross-account disabled", false, nil, "222222222222", false},
		{"listed", true, []string{"222222222222"}, "222222222222", true},
		{"not listed", true, []string{"333333333333"}, "222222222222", false},
		{"hub account number not listed", true, []string{"222222222222"}, "111111111111", false},
		{"empty list admits any", true, nil, "222222222222", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := new(MockAwsServiceWrapper)
			m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
			c := consumerWithAllowed(m, tc.allowed)
			c.cfg().CrossAccount.Enabled = tc.enabled
			ok, err := c.IsTargetAccountAllowed(context.Background(), nil, "arn:aws-us-gov:iam::"+tc.account+":role/app")
			require.NoError(t, err)
			assert.Equal(t, tc.want, ok)
		})
	}
}

func TestGetRoleTagsCrossAccountDisabledRefusesHubAccountInAnotherPartition(t *testing.T) {
	m := new(MockAwsServiceWrapper)
	m.On("GetCallerAccount", mock.Anything).Return("111111111111", nil)
	c := NewAwsConsumer(&gtvcfg.Config{TagAuth: &gtvcfg.TagAuth{Enabled: true, TagPrefix: "aow/"}})
	c.AWS = m
	_, err := c.GetRoleTags(context.Background(), "arn:aws-us-gov:iam::111111111111:role/app")
	require.Error(t, err)
	m.AssertNotCalled(t, "GetRole", mock.Anything, mock.Anything)
}
