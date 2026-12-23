package config_test

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/stretchr/testify/require"
)

// TestDocumentedYAMLLoadsAndValidates runs every configuration example in the
// prose documentation through the real loader.
//
// example-config.yaml has TestExampleConfigLoadsAndValidates, but the YAML in
// README.md and docs/*.md — which is what a reader actually copies while
// following a guide — was checked by nothing. A key renamed in the engine, a
// pattern that Validate() now rejects, or an example carried forward from v2
// would sit there indefinitely: the suite would stay green and the docs would
// be wrong. Documentation accuracy is only durable if it is enforced.
//
// Blocks that are not warden configuration (GitHub Actions workflows, the
// deliberately-obsolete v1 example in MIGRATION_V2.md) are skipped by looking
// at their top-level keys, and the known-key set is derived by reflection from
// config.Config itself so it cannot drift from the struct.
func TestDocumentedYAMLLoadsAndValidates(t *testing.T) {
	known := topLevelConfigKeys()
	require.NotEmpty(t, known)

	files := docFiles(t)
	require.NotEmpty(t, files, "no documentation found to check")

	checked := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		for _, b := range yamlBlocks(string(src)) {
			body, kind := classifyBlock(b.body, known)
			if kind == blockSkip {
				continue
			}
			checked++
			name := fmt.Sprintf("%s:%d", filepath.Base(f), b.line)
			t.Run(name, func(t *testing.T) {
				if kind == blockUnknownKey {
					t.Fatalf("documented example at %s:%d has top-level key(s) %s "+
						"that config.Config does not define; the loader ignores "+
						"unknown keys silently, so this example would appear to "+
						"work and configure nothing", f, b.line, body)
				}
				cfg := baseConfig(t)
				require.NoError(t, cfg.MergeBytes([]byte(body), "yaml"),
					"documented example at %s:%d does not load", f, b.line)
			})
		}
	}
	// A refactor that broke extraction would silently check nothing and pass.
	require.GreaterOrEqual(t, checked, 15, "expected the doc set to yield config examples; extraction is probably broken")
}

// baseConfig is the surrounding config a documentation fragment is read
// against: the issuers the guides refer to, plus the globals a bare
// role_mappings block needs to validate. A block that declares its own
// issuers replaces these (MergeBytes clears c.Issuers when the payload
// declares the key).
//
// The role_sets are the ones the guides define once near the top of a page
// and then reference by name in later snippets: a fenced block is extracted
// on its own, so it legitimately depends on context earlier in its document.
// Seeding them here keeps the test measuring "is this example correct" rather
// than "is this example self-contained", which is not a property the docs
// claim or should have to.
func baseConfig(t *testing.T) *config.Config {
	t.Helper()
	const base = `
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: "github"
    audiences: ["sts.amazonaws.com"]
  - issuer: "https://gitlab.com"
    provider: "generic"
    audiences: ["https://gitlab.com"]
    claim_mappings:
      subject: "project_path"
default_issuer: "https://token.actions.githubusercontent.com"
role_session_name: "aws-oidc-warden"
role_sets:
  readonly: ["arn:aws:iam::123456789012:role/DocReadonly"]
  deployers: ["arn:aws:iam::123456789012:role/DocDeployers"]
`
	cfg := &config.Config{}
	require.NoError(t, cfg.MergeBytes([]byte(base), "yaml"), "the test's own base fixture must be valid")
	return cfg
}

type blockKind int

const (
	blockSkip blockKind = iota
	blockConfig
	blockUnknownKey
)

// nonConfigMarkers name top-level keys that positively identify a block as
// something other than warden configuration: GitHub Actions workflow YAML, and
// the deliberately-obsolete v1 shape quoted in MIGRATION_V2.md.
//
// Skipping is driven off THIS list rather than off "any key I do not
// recognize". The old rule made a single unknown key hide the whole block, so
// an example carrying one stale or misspelled key — precisely what this test
// exists to catch — was silently skipped and reported as a pass. The loader
// cannot backstop it either: an unknown top-level key is ignored, not
// rejected, so `repo_role_mappings` parses to zero mappings without error.
var nonConfigMarkers = map[string]bool{
	"name": true, "on": true, "jobs": true, "steps": true,
	"runs-on": true, "permissions": true, "uses": true, "with": true,
	"repo_role_mappings": true, "repo_role_groups": true, "constraints": true,
}

// classifyBlock decides whether a fenced yaml block is warden configuration,
// and normalizes a bare `conditions:` fragment into the role_mappings entry it
// is written to live inside.
func classifyBlock(body string, known map[string]bool) (string, blockKind) {
	top := map[string]bool{}
	for line := range strings.SplitSeq(body, "\n") {
		if line == "" || line[0] == ' ' || line[0] == '\t' || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		k, _, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		top[strings.TrimSpace(k)] = true
	}
	if len(top) == 0 {
		return "", blockSkip
	}
	if len(top) == 1 && top["conditions"] {
		var b strings.Builder
		b.WriteString("role_mappings:\n  - subject: \"org/repo\"\n    roles: [\"arn:aws:iam::123456789012:role/DocExample\"]\n")
		for line := range strings.SplitSeq(strings.TrimRight(body, "\n"), "\n") {
			if line == "" {
				b.WriteString("\n")
				continue
			}
			b.WriteString("    " + line + "\n")
		}
		return b.String(), blockConfig
	}
	for k := range top {
		if nonConfigMarkers[k] {
			return "", blockSkip
		}
	}
	var knownCount int
	var unknown []string
	for k := range top {
		if known[k] {
			knownCount++
		} else {
			unknown = append(unknown, k)
		}
	}
	if knownCount == 0 {
		return "", blockSkip
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return strings.Join(unknown, ", "), blockUnknownKey
	}
	return body, blockConfig
}

// topLevelConfigKeys reads the mapstructure tags off config.Config, so the
// skip heuristic tracks the struct instead of a hand-maintained list.
func topLevelConfigKeys() map[string]bool {
	out := map[string]bool{}
	ty := reflect.TypeFor[config.Config]()
	for field := range ty.Fields() {
		tag, _, _ := strings.Cut(field.Tag.Get("mapstructure"), ",")
		if tag != "" && tag != "-" {
			out[tag] = true
		}
	}
	return out
}

type yamlBlock struct {
	body string
	line int
}

var yamlFence = regexp.MustCompile("(?s)```yaml\n(.*?)```")

func yamlBlocks(src string) []yamlBlock {
	var out []yamlBlock
	for _, m := range yamlFence.FindAllStringSubmatchIndex(src, -1) {
		out = append(out, yamlBlock{
			body: src[m[2]:m[3]],
			line: strings.Count(src[:m[0]], "\n") + 1,
		})
	}
	return out
}

func docFiles(t *testing.T) []string {
	t.Helper()
	files := []string{"../../README.md"}
	// docs/*.md is the bulk of the prose, but a reader following the
	// cross-account example copies YAML out of docs/examples/ too, and that
	// tree was outside the sweep. Glob both levels rather than naming files,
	// so a new guide is covered the day it is added.
	for _, pat := range []string{"../../docs/*.md", "../../docs/examples/*/*.md"} {
		entries, err := filepath.Glob(pat)
		require.NoError(t, err)
		files = append(files, entries...)
	}
	return files
}

// The config loader case-folds every map KEY it reads and splits it on ".".
// Operator-supplied strings that must survive verbatim therefore cannot be
// written as config keys. These tests pin the two places that got it wrong,
// through the YAML path — the struct-literal tests that already covered both
// features could not see the problem, because they never went through the
// loader at all.

// TestFragmentChecksumPinsDottedPath is the regression that motivated moving
// config_fragment_checksums from a map to a list: as a map keyed by URI, the
// loader split "/…/team.yaml" at the dot into a nested map and failed to
// decode. Since every fragment path ends in .yaml or .yml, the integrity pin
// could not be applied to any fragment that actually existed.
func TestFragmentChecksumPinsDottedPath(t *testing.T) {
	dir := t.TempDir()
	frag := filepath.Join(dir, "team-platform.yaml")
	require.NoError(t, os.WriteFile(frag, []byte("role_mappings: []\n"), 0o600))

	cfg := baseConfig(t)
	src := `
config_fragments:
  - "` + frag + `"
config_fragment_checksums:
  - uri: "` + frag + `"
    checksum: "sha256:a1b2c3"
`
	require.NoError(t, cfg.MergeBytes([]byte(src), "yaml"))
	require.Len(t, cfg.ConfigFragmentChecksums, 1)
	// The URI is a value now, so it arrives byte-for-byte as written:
	// full path, dot intact, case intact.
	require.Equal(t, frag, cfg.ConfigFragmentChecksums[0].URI)
	require.Equal(t, "sha256:a1b2c3", cfg.ConfigFragmentChecksums[0].Checksum)
}

// TestFragmentChecksumRejectsInertPin: a pin naming a URI no config_fragments
// entry lists is never consulted, so the fragment is unpinned while the config
// reads as though it were pinned. That is the one state the pin exists to
// prevent, so it must not boot.
func TestFragmentChecksumRejectsInertPin(t *testing.T) {
	cfg := baseConfig(t)
	src := `
config_fragment_checksums:
  - uri: "/etc/aws-oidc-warden/fragments/never-listed.yaml"
    checksum: "sha256:a1b2c3"
`
	err := cfg.MergeBytes([]byte(src), "yaml")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not listed in config_fragments")
}

func TestFragmentChecksumRejectsDuplicatePin(t *testing.T) {
	cfg := baseConfig(t)
	src := `
config_fragments: ["/etc/aws-oidc-warden/fragments/a.yaml"]
config_fragment_checksums:
  - {uri: "/etc/aws-oidc-warden/fragments/a.yaml", checksum: "sha256:a1b2c3"}
  - {uri: "/etc/aws-oidc-warden/fragments/a.yaml", checksum: "sha256:d4e5f6"}
`
	require.ErrorContains(t, cfg.MergeBytes([]byte(src), "yaml"), "duplicate pin")
}

// TestRoleSetReferenceIsCaseInsensitive: a role_set NAME is a config key and
// is folded on load; the "@name" reference is a config value and is not. A
// mixed-case name therefore could not be referenced from the same file that
// defined it.
func TestRoleSetReferenceIsCaseInsensitive(t *testing.T) {
	cfg := baseConfig(t)
	src := `
role_sets:
  ProdDeployers:
    - "arn:aws:iam::123456789012:role/Deploy"
role_mappings:
  - subject: "octo-org/api"
    roles: ["@ProdDeployers"]
`
	require.NoError(t, cfg.MergeBytes([]byte(src), "yaml"))
	ok, roles := cfg.AuthorizeRoles(
		"https://token.actions.githubusercontent.com",
		"octo-org/api",
		map[string]any{},
	)
	require.True(t, ok)
	require.Equal(t, []string{"arn:aws:iam::123456789012:role/Deploy"}, roles)
}

// exampleConfigPath is the file shipped at the repo root and pointed at by the
// README, `make run`, and every deployment guide.
const exampleConfigPath = "../../docs/examples/example-config.yaml"

// TestExampleConfigLoadsAndValidates guards the one config an operator is most
// likely to copy. Nothing else in the suite reads it, so a key renamed in the
// engine could leave the shipped example rejecting at boot — or, worse,
// loading with a different meaning — and every test would still pass.
func TestExampleConfigLoadsAndValidates(t *testing.T) {
	data, err := os.ReadFile(exampleConfigPath)
	require.NoError(t, err)

	cfg := &config.Config{}
	require.NoError(t, cfg.MergeBytes(data, "yaml"), "example-config.yaml must load and validate")

	require.NotEmpty(t, cfg.Issuers)
	require.NotEmpty(t, cfg.RoleMappings)

	// Spot-check the mappings whose conditions carry the v3 semantics, through
	// the real authorization path. Each pair is the same subject with and
	// without the claim the example gates on, so a mapping that silently
	// stopped gating (or started denying) shows up here.
	const gh = "https://token.actions.githubusercontent.com"
	cases := []struct {
		name    string
		subject string
		claims  map[string]any
		want    bool
	}{
		{
			name:    "deployment environment gates prod",
			subject: "org/prod-repo",
			claims: map[string]any{
				"ref": "refs/tags/v1.2.3", "ref_type": "tag",
				"environment": "production", "runner_environment": "github-hosted",
				"actor": "release-bot", "sha": "0123456789abcdef0123456789abcdef01234567",
			},
			want: true,
		},
		{
			name:    "runner type is not the deployment environment",
			subject: "org/prod-repo",
			claims: map[string]any{
				"ref": "refs/tags/v1.2.3", "ref_type": "tag",
				"environment": "github-hosted", "runner_environment": "github-hosted",
				"actor": "release-bot", "sha": "0123456789abcdef0123456789abcdef01234567",
			},
			want: false,
		},
		{
			name:    "pull-request gate needs every claim",
			subject: "org/pr-checks",
			claims: map[string]any{
				"event_name": "pull_request", "base_ref": "main",
				"repository_visibility": "public", "ref_protected": "true",
			},
			want: true,
		},
		{
			name:    "pull-request gate denies an unprotected ref",
			subject: "org/pr-checks",
			claims: map[string]any{
				"event_name": "pull_request", "base_ref": "main",
				"repository_visibility": "public", "ref_protected": "false",
			},
			want: false,
		},
		{
			name:    "none_of members veto independently",
			subject: "org/guarded-repo",
			claims:  map[string]any{"ref": "refs/heads/main"},
			want:    true,
		},
		{
			name:    "a self-hosted runner alone is vetoed",
			subject: "org/guarded-repo",
			claims:  map[string]any{"ref": "refs/heads/main", "runner_environment": "self-hosted"},
			want:    false,
		},
		{
			name:    "a dispatched run alone is vetoed",
			subject: "org/guarded-repo",
			claims:  map[string]any{"ref": "refs/heads/main", "event_name": "workflow_dispatch"},
			want:    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, roles := cfg.AuthorizeRoles(gh, tc.subject, tc.claims)
			require.Equal(t, tc.want, ok)
			if tc.want {
				require.NotEmpty(t, roles)
			}
		})
	}
}

func TestExampleConfigScalePatterns(t *testing.T) {
	data, err := os.ReadFile(exampleConfigPath)
	require.NoError(t, err)
	cfg := &config.Config{}
	require.NoError(t, cfg.MergeBytes(data, "yaml"))

	const (
		gh       = "https://token.actions.githubusercontent.com"
		arn      = "arn:aws:iam::123456789012:role/"
		ownerID  = "987654"
		deployWF = "org/payments-ui/.github/workflows/deploy.yml@refs/heads/main"
	)
	cases := []struct {
		name    string
		subject string
		claims  map[string]any
		role    string
		want    bool
	}{
		{"alternation matches a member", "org/invoicing-service", map[string]any{"ref": "refs/heads/main"}, "github-actions-payments-deploy", true},
		{"alternation is anchored", "org/shipping-service", map[string]any{"ref": "refs/heads/main"}, "github-actions-payments-deploy", false},
		{"org workflow from main", "org/payments-ui", map[string]any{"repository_owner_id": ownerID, "workflow_ref": deployWF}, "github-actions-ecr-push", true},
		{"org workflow other file", "org/payments-ui", map[string]any{"repository_owner_id": ownerID, "workflow_ref": "org/payments-ui/.github/workflows/ci.yml@refs/heads/main"}, "github-actions-ecr-push", false},
		{"org workflow other branch", "org/payments-ui", map[string]any{"repository_owner_id": ownerID, "workflow_ref": "org/payments-ui/.github/workflows/deploy.yml@refs/heads/dev"}, "github-actions-ecr-push", false},
		{"org workflow other owner id", "org/payments-ui", map[string]any{"repository_owner_id": "1", "workflow_ref": deployWF}, "github-actions-ecr-push", false},
		{"staging env gets staging", "org/web", map[string]any{"environment": "staging"}, "github-actions-deploy-staging", true},
		{"staging env not production", "org/web", map[string]any{"environment": "staging", "ref": "refs/heads/main"}, "github-actions-deploy-production", false},
		{"production env on main", "org/web", map[string]any{"environment": "production", "ref": "refs/heads/main"}, "github-actions-deploy-production", true},
		{"production env off main", "org/web", map[string]any{"environment": "production", "ref": "refs/heads/feature"}, "github-actions-deploy-production", false},
		{"org baseline", "org/anything", map[string]any{"repository_owner_id": ownerID, "event_name": "push"}, "github-actions-org-readonly", true},
		{"org baseline vetoes pull_request_target", "org/anything", map[string]any{"repository_owner_id": ownerID, "event_name": "pull_request_target"}, "github-actions-org-readonly", false},
		{"org baseline vetoes self-hosted", "org/anything", map[string]any{"repository_owner_id": ownerID, "runner_environment": "self-hosted"}, "github-actions-org-readonly", false},
		{"team group member", "org/data-ml", map[string]any{"ref": "refs/heads/main"}, "data-warehouse-load", true},
		{"team group non-member", "org/web", map[string]any{"ref": "refs/heads/main"}, "data-warehouse-load", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, roles := cfg.AuthorizeRoles(gh, tc.subject, tc.claims)
			require.Equal(t, tc.want, slices.Contains(roles, arn+tc.role), "roles: %v", roles)
		})
	}
}

// TestExampleConfigGenericIssuer exercises the GitLab (`provider: generic`)
// half of the shipped example through the same authorization path.
//
// TestExampleConfigLoadsAndValidates only drives the GitHub issuer, so every
// generic-issuer line in the example — the claim-native condition keys that
// name GitLab's own claims, the list-valued `groups` claim, and the issuer
// binding that keeps the two issuers' subject namespaces apart — was shipped
// unexercised. That is the half of the config a non-GitHub operator copies.
func TestExampleConfigGenericIssuer(t *testing.T) {
	data, err := os.ReadFile(exampleConfigPath)
	require.NoError(t, err)

	cfg := &config.Config{}
	require.NoError(t, cfg.MergeBytes(data, "yaml"))

	const (
		gitlab = "https://gitlab.com"
		gh     = "https://token.actions.githubusercontent.com"
		subj   = "mygroup/myproject"
	)

	// The canonical subject for this issuer comes from claim_mappings.subject,
	// so the example must map it — a generic issuer without it is a Validate()
	// error, and the mapping below could never be reached.
	var gitlabSpec *config.IssuerConfig
	for i := range cfg.Issuers {
		if cfg.Issuers[i].Issuer == gitlab {
			gitlabSpec = &cfg.Issuers[i]
		}
	}
	require.NotNil(t, gitlabSpec, "the example must keep a generic issuer")
	require.Equal(t, "generic", gitlabSpec.Provider)
	require.NotEmpty(t, gitlabSpec.ClaimMappings["subject"])

	base := func() map[string]any {
		return map[string]any{
			"ref":          "main",
			"project_path": subj,
			"groups":       []any{"platform-team", "docs"},
		}
	}

	cases := []struct {
		name    string
		issuer  string
		subject string
		mutate  func(map[string]any)
		want    bool
	}{
		{name: "every claim-native condition satisfied", issuer: gitlab, subject: subj, want: true},
		{
			name: "list claim matches on any element", issuer: gitlab, subject: subj,
			mutate: func(c map[string]any) { c["groups"] = []any{"unrelated", "sre"} },
			want:   true,
		},
		{
			name: "no group matches", issuer: gitlab, subject: subj,
			mutate: func(c map[string]any) { c["groups"] = []any{"contractors"} },
			want:   false,
		},
		{
			name: "the groups claim is absent", issuer: gitlab, subject: subj,
			mutate: func(c map[string]any) { delete(c, "groups") },
			want:   false,
		},
		{
			name: "a GitLab-named claim still gates", issuer: gitlab, subject: subj,
			mutate: func(c map[string]any) { c["project_path"] = "other/project" },
			want:   false,
		},
		{
			name: "the ref condition still gates", issuer: gitlab, subject: subj,
			mutate: func(c map[string]any) { c["ref"] = "feature/x" },
			want:   false,
		},
		// Issuer binding: the same subject string presented by the other
		// configured issuer must not reach this mapping.
		{name: "same subject, wrong issuer", issuer: gh, subject: subj, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := base()
			if tc.mutate != nil {
				tc.mutate(claims)
			}
			ok, roles := cfg.AuthorizeRoles(tc.issuer, tc.subject, claims)
			require.Equal(t, tc.want, ok)
			if tc.want {
				require.NotEmpty(t, roles)
			}
		})
	}
}

func TestSplitConfigExamplesLoad(t *testing.T) {
	const dir = "../../docs/examples/split-config/"
	service, err := os.ReadFile(dir + "service.yaml")
	require.NoError(t, err)
	mappings, err := filepath.Abs(dir + "mappings.yaml")
	require.NoError(t, err)

	t.Run("service.yaml loads as written", func(t *testing.T) {
		require.NoError(t, (&config.Config{}).MergeBytes(service, "yaml"))
	})

	t.Run("mappings.yaml authorizes through a provider", func(t *testing.T) {
		const uri = "s3://octo-aow-config-111122223333/mappings.yaml"
		require.Contains(t, string(service), uri)
		local := strings.Replace(string(service), uri, mappings, 1)
		local = strings.Replace(local, "config_reload_interval: 60s\n", "", 1)

		cfg := &config.Config{}
		require.NoError(t, cfg.MergeBytes([]byte(local), "yaml"))
		p := config.NewProvider(cfg, 0, "yaml", nil)
		require.NoError(t, p.Refresh(t.Context()))

		const (
			gh     = "https://token.actions.githubusercontent.com"
			gl     = "https://gitlab.com"
			acct   = "arn:aws:iam::111122223333:role/"
			main   = "refs/heads/main"
			branch = "refs/heads/feature"
		)
		tests := []struct {
			name, issuer, subject string
			claims                map[string]any
			roles                 []string
		}{
			{"api on main", gh, "octo-org/api", map[string]any{"ref": main}, []string{acct + "ApiDeploy", acct + "ApiMigrate"}},
			{"api off main", gh, "octo-org/api", map[string]any{"ref": branch}, nil},
			{"web any branch", gh, "octo-org/web", map[string]any{"ref": branch}, []string{acct + "ReadOnly"}},
			{"pipeline on main", gh, "octo-org/data-pipeline", map[string]any{"ref": main}, []string{acct + "LongDeploy"}},
			{"reports any branch", gh, "octo-org/reports", map[string]any{"ref": branch}, []string{acct + "ReportsReader"}},
			{"terraform on main", gh, "octo-org/terraform", map[string]any{"ref": main}, []string{acct + "TerraformApply"}},
			{"terraform off main", gh, "octo-org/terraform", map[string]any{"ref": branch}, nil},
			{"gitlab infra on main", gl, "platform/infra", map[string]any{"ref": "main"}, []string{acct + "ReadOnly"}},
			{"gitlab subject under github", gh, "platform/infra", map[string]any{"ref": "main"}, nil},
			{"group tool on push", gh, "octo-org/tool-a", map[string]any{"event_name": "push"}, []string{acct + "ReadOnly"}},
			{"group tool on pull_request", gh, "octo-org/tool-a", map[string]any{"event_name": "pull_request"}, nil},
			{"unlisted repo", gh, "octo-org/other", map[string]any{"ref": main}, nil},
			{"batch any branch", gh, "octo-org/batch", map[string]any{"ref": branch}, []string{acct + "BatchRunner"}},
			{"backup on schedule", gh, "octo-org/nightly-backup", map[string]any{"event_name": "schedule"}, []string{acct + "BackupRunner", acct + "BackupVerify"}},
			{"backup on push", gh, "octo-org/nightly-backup", map[string]any{"event_name": "push"}, nil},
			{"etl group on main", gh, "octo-org/etl-orders", map[string]any{"ref": main}, []string{acct + "EtlExtract", acct + "EtlLoad"}},
			{"etl group off main", gh, "octo-org/etl-billing", map[string]any{"ref": branch}, nil},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				ok, roles := p.Get().AuthorizeRoles(tt.issuer, tt.subject, tt.claims)
				require.Equal(t, tt.roles != nil, ok)
				if tt.roles != nil {
					require.ElementsMatch(t, tt.roles, roles)
				}
			})
		}

		idpTests := []struct {
			name, subject, role string
			claims              map[string]any
			idp                 bool
			ceiling             time.Duration
			sessionName         string
		}{
			{"api uses AssumeRole", "octo-org/api", acct + "ApiDeploy", map[string]any{"ref": main}, false, time.Hour, ""},
			{"batch uses the IdP at 1h", "octo-org/batch", acct + "BatchRunner", map[string]any{"ref": main}, true, time.Hour, ""},
			{"pipeline uses the IdP up to 4h", "octo-org/data-pipeline", acct + "LongDeploy", map[string]any{"ref": main}, true, 4 * time.Hour, ""},
			{"backup up to 12h, forced name", "octo-org/nightly-backup", acct + "BackupVerify", map[string]any{"event_name": "schedule"}, true, 12 * time.Hour, "nightly-backup"},
			{"etl group up to 6h", "octo-org/etl-billing", acct + "EtlLoad", map[string]any{"ref": main}, true, 6 * time.Hour, ""},
			{"terraform forced name", "octo-org/terraform", acct + "TerraformApply", map[string]any{"ref": main}, false, time.Hour, "terraform-apply"},
		}
		for _, tt := range idpTests {
			t.Run(tt.name, func(t *testing.T) {
				cfg := p.Get()
				d := cfg.Authorize(gh, tt.subject, tt.role, tt.claims)
				require.True(t, d.Matched)
				require.Equal(t, tt.idp, d.IDPTokenAllowed())
				require.Equal(t, tt.ceiling, d.MaxSessionDuration())
				require.Equal(t, tt.sessionName, d.RoleSessionName())
			})
		}

		policyTests := []struct {
			name, subject, role, file string
			inline                    bool
		}{
			{"reports gets the inline policy", "octo-org/reports", acct + "ReportsReader", "", true},
			{"terraform gets the policy file", "octo-org/terraform", acct + "TerraformApply", "session-policies/octo-org/terraform.json", false},
			{"api has no session policy", "octo-org/api", acct + "ApiDeploy", "", false},
		}
		for _, tt := range policyTests {
			t.Run(tt.name, func(t *testing.T) {
				inline, file := p.Get().FindSessionPolicy(gh, tt.subject, tt.role, map[string]any{"ref": main})
				require.Equal(t, tt.inline, inline != nil)
				if tt.inline {
					require.Contains(t, *inline, "arn:aws:s3:::octo-reports/*")
				}
				if tt.file == "" {
					require.Nil(t, file)
				} else {
					require.Equal(t, tt.file, *file)
				}
			})
		}
	})
}

func TestCrossAccountExampleLoads(t *testing.T) {
	data, err := os.ReadFile("../../docs/examples/cross-account/config.yaml")
	require.NoError(t, err)
	cfg := &config.Config{}
	require.NoError(t, cfg.MergeBytes(data, "yaml"))

	ok, roles := cfg.AuthorizeRoles("https://token.actions.githubusercontent.com", "acme/api",
		map[string]any{"ref": "refs/tags/v1.2.3", "ref_type": "tag"})
	require.True(t, ok)
	require.Equal(t, []string{"arn:aws:iam::333333333333:role/aow/deploy-production"}, roles)
}

func TestIaCExampleLoads(t *testing.T) {
	data, err := os.ReadFile("../../docs/examples/iac/config.yaml")
	require.NoError(t, err)
	cfg := &config.Config{}
	require.NoError(t, cfg.MergeBytes(data, "yaml"))

	const (
		iss   = "https://token.actions.githubusercontent.com"
		plan  = "arn:aws:iam::111122223333:role/TerraformPlan"
		apply = "arn:aws:iam::111122223333:role/TerraformApply"
	)
	tests := []struct {
		name    string
		subject string
		claims  map[string]any
		want    []string
	}{
		{"pull request gets plan only", "octo-org/infra", map[string]any{"event_name": "pull_request", "ref": "refs/pull/7/merge"}, []string{plan}},
		{"pull_request_target on main still denied apply", "octo-org/infra", map[string]any{"event_name": "pull_request_target", "ref": "refs/heads/main", "environment": "production",
			"workflow_ref": "octo-org/infra/.github/workflows/apply.yml@refs/heads/main"}, nil},
		{"main push in production gets both", "octo-org/infra", map[string]any{
			"event_name": "push", "ref": "refs/heads/main", "environment": "production",
			"workflow_ref": "octo-org/infra/.github/workflows/apply.yml@refs/heads/main",
		}, []string{plan, apply}},
		{"main push without environment denied apply", "octo-org/infra", map[string]any{
			"event_name": "push", "ref": "refs/heads/main",
			"workflow_ref": "octo-org/infra/.github/workflows/apply.yml@refs/heads/main",
		}, []string{plan}},
		{"other workflow denied apply", "octo-org/infra", map[string]any{
			"event_name": "push", "ref": "refs/heads/main", "environment": "production",
			"workflow_ref": "octo-org/infra/.github/workflows/pr.yml@refs/heads/main",
		}, []string{plan}},
		{"pull request declaring production denied apply", "octo-org/infra", map[string]any{"event_name": "pull_request", "ref": "refs/pull/7/merge", "environment": "production"}, []string{plan}},
		{"feature push declaring production denied apply", "octo-org/infra", map[string]any{
			"event_name": "push", "ref": "refs/heads/feature", "environment": "production",
			"workflow_ref": "octo-org/infra/.github/workflows/apply.yml@refs/heads/feature",
		}, []string{plan}},
		{"main dispatch gets apply only", "octo-org/infra", map[string]any{
			"event_name": "workflow_dispatch", "ref": "refs/heads/main", "environment": "production",
			"workflow_ref": "octo-org/infra/.github/workflows/apply.yml@refs/heads/main",
		}, []string{apply}},
		{"feature dispatch gets nothing", "octo-org/infra", map[string]any{
			"event_name": "workflow_dispatch", "ref": "refs/heads/feature", "environment": "production",
			"workflow_ref": "octo-org/infra/.github/workflows/apply.yml@refs/heads/feature",
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, got := cfg.AuthorizeRoles(iss, tc.subject, tc.claims)
			require.ElementsMatch(t, tc.want, got)
		})
	}
}

func TestMultiRegionExampleLoads(t *testing.T) {
	const dir = "../../docs/examples/multi-region/"
	data, err := os.ReadFile(dir + "config.yaml")
	require.NoError(t, err)

	for _, region := range []string{"eu-west-1", "us-east-1"} {
		t.Run(region, func(t *testing.T) {
			env, err := os.ReadFile(dir + region + ".env")
			require.NoError(t, err)
			for line := range strings.Lines(string(env)) {
				line = strings.TrimSpace(line)
				if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
					t.Setenv(k, v)
				}
			}

			cfg := &config.Config{}
			require.NoError(t, cfg.MergeBytes(data, "yaml"))
			require.Equal(t, "s3://octo-aow-config-111122223333-"+region+"/mappings.yaml", cfg.MappingsFile)
			require.Equal(t, "octo-aow-audit-111122223333-"+region, cfg.LogBucket)
			require.Equal(t, "octo-aow-session-policies-111122223333-"+region, cfg.S3SessionPolicyBucket)
			require.Equal(t, "aow-jwks-cache", cfg.Cache.DynamoDBTable)
		})
	}
}

func TestFragmentsExampleLoads(t *testing.T) {
	const (
		dir    = "../../docs/examples/fragments/"
		prefix = "s3://octo-aow-config-111122223333/fragments/"
		gh     = "https://token.actions.githubusercontent.com"
		gl     = "https://gitlab.com"
		acct   = "arn:aws:iam::111122223333:role/"
	)
	service, err := os.ReadFile(dir + "service.yaml")
	require.NoError(t, err)
	abs, err := filepath.Abs(dir)
	require.NoError(t, err)

	load := func(t *testing.T, fragDir string) (*config.Provider, error) {
		t.Helper()
		require.Contains(t, string(service), prefix)
		local := strings.ReplaceAll(string(service), prefix, fragDir+"/")
		local = strings.Replace(local, "config_reload_interval: 60s", "config_reload_interval: 0s", 1)
		cfg := &config.Config{}
		require.NoError(t, cfg.MergeBytes([]byte(local), "yaml"))
		p := config.NewProvider(cfg, 0, "yaml", nil)
		return p, p.Refresh(t.Context())
	}

	t.Run("service.yaml loads as written", func(t *testing.T) {
		require.NoError(t, (&config.Config{}).MergeBytes(service, "yaml"))
	})

	t.Run("fragments authorize through a provider", func(t *testing.T) {
		p, err := load(t, abs)
		require.NoError(t, err)
		prod := map[string]any{
			"ref": "refs/heads/main", "environment": "production", "event_name": "push",
			"workflow_ref": "octo-org/platform-api/.github/workflows/deploy.yml@refs/heads/main",
		}
		with := func(m map[string]any, k string, v any) map[string]any {
			out := maps.Clone(m)
			out[k] = v
			return out
		}
		tests := []struct {
			name, issuer, subject string
			claims                map[string]any
			roles                 []string
		}{
			{"base grant", gh, "octo-org/warden-config", map[string]any{"ref": "refs/heads/main"}, []string{acct + "ReadOnly"}},
			{"platform on main", gh, "octo-org/platform-api", map[string]any{"ref": "refs/heads/main"}, []string{acct + "PlatformDeploy", acct + "PlatformMigrate", acct + "PlatformStaging"}},
			{"platform off main gets staging only", gh, "octo-org/platform-api", map[string]any{"ref": "refs/heads/feature"}, []string{acct + "PlatformStaging"}},
			{"platform group uses base set", gh, "octo-org/tool-b", map[string]any{"ref": "refs/heads/x"}, []string{acct + "ReadOnly"}},
			{"data etl bound to gitlab", gl, "data/etl", map[string]any{"ref": "main"}, []string{acct + "EtlExtract", acct + "EtlLoad"}},
			{"data etl under github denied", gh, "data/etl", map[string]any{"ref": "main"}, nil},
			{"data explicit github issuer", gh, "octo-org/dashboards", map[string]any{"ref": "refs/heads/x"}, []string{acct + "ReadOnly"}},
			{"platform subject under gitlab denied", gl, "octo-org/platform-api", map[string]any{"ref": "refs/heads/main"}, nil},
			{"platform worker staging any branch", gh, "octo-org/platform-worker", map[string]any{"ref": "refs/heads/x"}, []string{acct + "PlatformStaging"}},
			{"platform prod deploy", gh, "octo-org/platform-api", prod, []string{acct + "PlatformDeploy", acct + "PlatformMigrate", acct + "PlatformStaging", acct + "PlatformProd"}},
			{"platform prod from pull_request_target denied prod", gh, "octo-org/platform-api", with(prod, "event_name", "pull_request_target"), []string{acct + "PlatformDeploy", acct + "PlatformMigrate", acct + "PlatformStaging"}},
			{"platform prod other workflow denied prod", gh, "octo-org/platform-api", with(prod, "workflow_ref", "octo-org/platform-api/.github/workflows/ci.yml@refs/heads/main"), []string{acct + "PlatformDeploy", acct + "PlatformMigrate", acct + "PlatformStaging"}},
			{"platform cli release tag", gh, "octo-org/platform-cli", map[string]any{"ref": "refs/tags/v1.2.3"}, []string{acct + "PlatformRelease"}},
			{"platform cli prerelease tag denied", gh, "octo-org/platform-cli", map[string]any{"ref": "refs/tags/v1.2.3-rc1"}, nil},
			{"infra plan on pull_request", gh, "octo-org/infra-dns", map[string]any{"event_name": "pull_request"}, []string{acct + "TerraformPlan"}},
			{"infra push denied", gh, "octo-org/infra-dns", map[string]any{"event_name": "push"}, nil},
			{"data protected release tag", gl, "data/etl", map[string]any{"ref": "v2.0.1", "ref_type": "tag", "ref_protected": "true"}, []string{acct + "EtlRelease"}},
			{"data unprotected tag denied", gl, "data/etl", map[string]any{"ref": "v2.0.1", "ref_type": "tag", "ref_protected": "false"}, nil},
			{"data notebooks analytics", gl, "data/notebooks", map[string]any{"ref": "feature"}, []string{acct + "AnalyticsReader"}},
			{"data exports analytics", gl, "data/exports", map[string]any{"ref": "feature"}, []string{acct + "AnalyticsReader"}},
			{"security scheduled scan", gh, "octo-org/security-scans", map[string]any{"ref": "refs/heads/main", "event_name": "schedule"}, []string{acct + "SecurityScan", acct + "ReadOnly"}},
			{"security push denied", gh, "octo-org/security-scans", map[string]any{"ref": "refs/heads/main", "event_name": "push"}, nil},
			{"security gitlab scanner", gl, "security/scanner", map[string]any{"ref": "main"}, []string{acct + "SecurityScan"}},
			{"compliance group gitlab", gl, "compliance/reports", map[string]any{"ref": "x"}, []string{acct + "AuditReader"}},
			{"compliance group under github denied", gh, "compliance/reports", map[string]any{"ref": "x"}, nil},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				ok, roles := p.Get().AuthorizeRoles(tt.issuer, tt.subject, tt.claims)
				require.Equal(t, tt.roles != nil, ok)
				if tt.roles != nil {
					require.ElementsMatch(t, tt.roles, roles)
				}
			})
		}
	})

	t.Run("data exports policy comes from s3", func(t *testing.T) {
		p, err := load(t, abs)
		require.NoError(t, err)
		cfg := p.Get()
		require.Equal(t, "octo-aow-policies-111122223333", cfg.S3SessionPolicyBucket)
		inline, file := cfg.Authorize(gl, "data/exports", acct+"AnalyticsReader", map[string]any{"ref": "main"}).SessionPolicy()
		require.Nil(t, inline)
		require.NotNil(t, file)
		require.Equal(t, "session-policies/data-exports.json", *file)
	})

	platform, err := os.ReadFile(dir + "team-platform.yaml")
	require.NoError(t, err)
	rejected := []struct {
		name, data, want string
	}{
		{"base-only key", string(platform) + "tag_auth:\n  enabled: true\n", `key "tag_auth" is not allowed in a config fragment`},
		{"role_sets collision", strings.Replace(string(platform), "platform-deployers:", "readonly:", 1), `role_sets "readonly" collides with an already-defined role_set`},
		{"issuer-less entry without default_issuer", strings.Replace(string(platform), `default_issuer: "https://token.actions.githubusercontent.com"`, "", 1), "issuer must be set explicitly (or via default_issuer) when multiple issuers are configured"},
		{"unknown default_issuer", strings.Replace(string(platform), `default_issuer: "https://token.actions.githubusercontent.com"`, `default_issuer: "https://example.com"`, 1), `default_issuer "https://example.com" is not a base-defined issuer`},
	}
	for _, tt := range rejected {
		t.Run("rejects "+tt.name, func(t *testing.T) {
			tmp := t.TempDir()
			for _, f := range []string{"team-data.yaml", "team-security.yaml"} {
				data, err := os.ReadFile(dir + f)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(tmp, f), data, 0o600))
			}
			require.NoError(t, os.WriteFile(filepath.Join(tmp, "team-platform.yaml"), []byte(tt.data), 0o600))
			_, err = load(t, tmp)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestPullRequestsExampleTable(t *testing.T) {
	src, err := os.ReadFile("../../docs/PULL_REQUESTS.md")
	require.NoError(t, err)
	blocks := yamlBlocks(string(src))
	require.Len(t, blocks, 3)
	load := func(t *testing.T, i int) *config.Config {
		t.Helper()
		cfg := baseConfig(t)
		require.NoError(t, cfg.MergeBytes([]byte(blocks[i].body), "yaml"))
		return cfg
	}
	const (
		gh    = "https://token.actions.githubusercontent.com"
		gl    = "https://gitlab.com"
		plan  = "arn:aws:iam::123456789012:role/InfraPlan"
		apply = "arn:aws:iam::123456789012:role/InfraApply"
		mainW = "octo-org/infra/.github/workflows/apply.yml@refs/heads/main"
	)
	tests := []struct {
		name   string
		block  int
		issuer string
		claims map[string]any
		roles  []string
	}{
		{"pull_request", 0, gh, map[string]any{"event_name": "pull_request", "ref": "refs/pull/7/merge", "workflow_ref": "octo-org/infra/.github/workflows/apply.yml@refs/pull/7/merge"}, []string{plan}},
		{"push main production", 0, gh, map[string]any{"event_name": "push", "ref": "refs/heads/main", "environment": "production", "workflow_ref": mainW}, []string{plan, apply}},
		{"pull_request_target on main", 0, gh, map[string]any{"event_name": "pull_request_target", "ref": "refs/heads/main", "environment": "production", "workflow_ref": mainW}, nil},
		{"dispatch on feature branch", 0, gh, map[string]any{"event_name": "workflow_dispatch", "ref": "refs/heads/f", "environment": "production", "workflow_ref": "octo-org/infra/.github/workflows/apply.yml@refs/heads/f"}, nil},
		{"push feature branch production", 0, gh, map[string]any{"event_name": "push", "ref": "refs/heads/f", "environment": "production", "workflow_ref": "octo-org/infra/.github/workflows/apply.yml@refs/heads/f"}, []string{plan}},
		{"any_of pull_request", 1, gh, map[string]any{"event_name": "pull_request", "ref": "refs/pull/7/merge"}, []string{plan}},
		{"any_of push main", 1, gh, map[string]any{"event_name": "push", "ref": "refs/heads/main"}, []string{plan}},
		{"any_of push feature denied", 1, gh, map[string]any{"event_name": "push", "ref": "refs/heads/f"}, nil},
		{"gitlab merge request", 2, gl, map[string]any{"pipeline_source": "merge_request_event", "ref": "f", "ref_protected": "false"}, []string{plan}},
		{"gitlab protected main", 2, gl, map[string]any{"pipeline_source": "push", "ref": "main", "ref_protected": "true", "environment_protected": "true"}, []string{plan, apply}},
		{"gitlab main without environment", 2, gl, map[string]any{"pipeline_source": "push", "ref": "main", "ref_protected": "true"}, []string{plan}},
		{"gitlab unprotected main", 2, gl, map[string]any{"pipeline_source": "push", "ref": "main", "ref_protected": "false", "environment_protected": "true"}, []string{plan}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, roles := load(t, tt.block).AuthorizeRoles(tt.issuer, "octo-org/infra", tt.claims)
			require.Equal(t, tt.roles != nil, ok)
			if tt.roles != nil {
				require.ElementsMatch(t, tt.roles, roles)
			}
		})
	}
}

var inlineSessionPolicy = regexp.MustCompile(`session_policy: >\n\s+(\{.*\})`)

func TestDocumentedSessionPoliciesAllow(t *testing.T) {
	files := append(docFiles(t),
		"../../docs/examples/example-config.yaml",
		"../../docs/examples/cross-account/config.yaml",
		"../../docs/examples/split-config/mappings.yaml",
		"../../docs/examples/fragments/team-data.yaml",
	)
	checked := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		for _, m := range inlineSessionPolicy.FindAllStringSubmatch(string(src), -1) {
			checked++
			require.Contains(t, strings.ReplaceAll(m[1], " ", ""), `"Effect":"Allow"`, "%s: a session policy with no Allow leaves the session no permissions", f)
		}
	}
	require.GreaterOrEqual(t, checked, 6)
}

func TestExampleConfigRolePattern(t *testing.T) {
	data, err := os.ReadFile(exampleConfigPath)
	require.NoError(t, err)
	cfg := &config.Config{}
	require.NoError(t, cfg.MergeBytes(data, "yaml"))

	const gh = "https://token.actions.githubusercontent.com"
	main := map[string]any{"ref": "refs/heads/main"}
	tests := []struct {
		name   string
		role   string
		claims map[string]any
		want   bool
	}{
		{"listed account", "arn:aws:iam::222222222222:role/github-deploy", main, true},
		{"unlisted account", "arn:aws:iam::333333333333:role/github-deploy", main, false},
		{"path and name prefix on main", "arn:aws:iam::123456789012:role/platform/deploy-web", main, true},
		{"path and name prefix off main", "arn:aws:iam::123456789012:role/platform/deploy-web", nil, false},
		{"missing path", "arn:aws:iam::123456789012:role/deploy-web", main, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, cfg.Authorize(gh, "org/platform-deploy", tc.role, tc.claims).Allows())
		})
	}
}
