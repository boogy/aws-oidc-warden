package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/boogy/aws-oidc-warden/internal/logevent"
	"github.com/boogy/aws-oidc-warden/internal/utils"
)

const (
	IdPKeyActive     = "active"
	IdPKeyVerifyOnly = "verify_only"

	IdPDefaultSubjectTemplate = "{role_arn}"
	IdPDefaultSourceIdentity  = "{issuer}:{subject}"

	IdPDefaultMaxSessionDuration = time.Hour

	IdPOverflowTruncate = "truncate"
	IdPOverflowReject   = "reject"

	IdPAudienceStatic  = "static"
	IdPAudienceRoleARN = "role_arn"

	idpMaxKeys       = 5
	idpMinTTL        = time.Minute
	idpMaxTTL        = 5 * time.Minute
	idpDiscoverySufx = "/.well-known/openid-configuration"
	idpJWKSSufx      = "/.well-known/jwks.json"
)

var idpKMSKeyARN = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/(?:[0-9a-f-]{36}|mrk-[0-9a-f]{32})$`)

var idpRegion = regexp.MustCompile(`^([a-z]+-){2,3}\d+$`)

// IsMultiRegionKMSKey reports whether a KMS key ARN names a multi-region key.
func IsMultiRegionKMSKey(arn string) bool {
	return strings.Contains(arn, ":key/mrk-")
}

// mrkIdentity is a multi-region key ARN without its region, shared by every replica.
func mrkIdentity(arn string) string {
	p := strings.Split(arn, ":")
	return "mrk:" + p[1] + ":" + p[4] + ":" + p[5]
}

// IdPConfig configures the optional token-minting identity provider.
type IdPConfig struct {
	Enabled                bool            `mapstructure:"enabled"                  json:"enabled"`
	Only                   bool            `mapstructure:"only"                     json:"only,omitempty"`
	Issuer                 string          `mapstructure:"issuer"                   json:"issuer"`
	Audience               string          `mapstructure:"audience"                 json:"audience"`
	AudienceMode           string          `mapstructure:"audience_mode"            json:"audience_mode,omitempty"`
	TokenTTL               time.Duration   `mapstructure:"token_ttl"                json:"token_ttl,omitempty"`
	IncludeSourceIdentity  *bool           `mapstructure:"include_source_identity"  json:"include_source_identity,omitempty"`
	SourceIdentity         string          `mapstructure:"source_identity"          json:"source_identity,omitempty"`
	SourceIdentityOverflow string          `mapstructure:"source_identity_overflow" json:"source_identity_overflow,omitempty"`
	SubjectTemplate        string          `mapstructure:"subject_template"         json:"subject_template,omitempty"`
	JWKSURI                string          `mapstructure:"jwks_uri"                 json:"jwks_uri,omitempty"`
	Paths                  IdPPaths        `mapstructure:"paths"                    json:"paths"`
	SignTimeout            time.Duration   `mapstructure:"sign_timeout"             json:"sign_timeout,omitempty"`
	JWKSCacheMaxAge        time.Duration   `mapstructure:"jwks_cache_max_age"       json:"jwks_cache_max_age,omitempty"`
	SigningKeys            []IdPSigningKey `mapstructure:"signing_keys"             json:"signing_keys"`
	KMSAllowedRegions      []string        `mapstructure:"kms_allowed_regions"      json:"kms_allowed_regions,omitempty"`
}

// IdPPaths are the exact request paths the IdP endpoints answer on.
type IdPPaths struct {
	Discovery string `mapstructure:"discovery" json:"discovery,omitempty"`
	JWKS      string `mapstructure:"jwks"      json:"jwks,omitempty"`
}

// IdPSigningKey is one signing key: KMS (production) or PEM file (dev only).
type IdPSigningKey struct {
	KMSKeyID  string `mapstructure:"kms_key_id" json:"kms_key_id,omitempty"`
	File      string `mapstructure:"file"       json:"file,omitempty"`
	Algorithm string `mapstructure:"algorithm"  json:"algorithm"`
	Status    string `mapstructure:"status"     json:"status"`
}

// Source identifies the key's backing store for logs and duplicate detection.
func (k IdPSigningKey) Source() string {
	if k.KMSKeyID != "" {
		return "kms:" + k.KMSKeyID
	}
	return "file:" + k.File
}

// IncludeSourceIdentityClaim reports whether minted tokens carry the AWS source_identity claim.
func (c IdPConfig) IncludeSourceIdentityClaim() bool {
	return c.IncludeSourceIdentity == nil || *c.IncludeSourceIdentity
}

// Fingerprint identifies the cold-start-frozen settings (everything but the live fields).
func (c IdPConfig) Fingerprint() string {
	c.Enabled, c.Only = false, false
	v := c.IncludeSourceIdentityClaim()
	c.IncludeSourceIdentity = &v
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (c *IdPConfig) applyDefaults() {
	if c.TokenTTL == 0 {
		c.TokenTTL = 2 * time.Minute
	}
	if c.SourceIdentity == "" {
		c.SourceIdentity = IdPDefaultSourceIdentity
	}
	if c.SourceIdentityOverflow == "" {
		c.SourceIdentityOverflow = IdPOverflowTruncate
	}
	if c.AudienceMode == "" {
		c.AudienceMode = IdPAudienceStatic
	}
	if c.SubjectTemplate == "" {
		c.SubjectTemplate = IdPDefaultSubjectTemplate
	}
	if c.SignTimeout == 0 {
		c.SignTimeout = 2 * time.Second
	}
	if c.JWKSCacheMaxAge == 0 {
		c.JWKSCacheMaxAge = 5 * time.Minute
	}
	base := ""
	if u, err := url.Parse(c.Issuer); err == nil {
		base = strings.TrimSuffix(u.Path, "/")
	}
	if c.Paths.Discovery == "" {
		c.Paths.Discovery = base + idpDiscoverySufx
	}
	if c.Paths.JWKS == "" {
		c.Paths.JWKS = base + idpJWKSSufx
	}
	if c.JWKSURI == "" && c.Issuer != "" {
		c.JWKSURI = c.derivedJWKSURI()
	}
}

// derivedJWKSURI is the default jwks_uri: the issuer's origin plus paths.jwks.
func (c *IdPConfig) derivedJWKSURI() string {
	u, err := url.Parse(c.Issuer)
	if err != nil {
		return c.Paths.JWKS
	}
	return u.Scheme + "://" + u.Host + c.Paths.JWKS
}

func (c *IdPConfig) validate(allowInsecure bool, inbound []IssuerConfig) error {
	if err := validateIdPURL("idp.issuer", c.Issuer, allowInsecure); err != nil {
		return err
	}
	if strings.Contains(c.Issuer, "%") {
		return fmt.Errorf("idp.issuer must not contain percent-escapes: routes are matched on the raw request path")
	}
	if err := validateIdPURL("idp.jwks_uri", c.JWKSURI, allowInsecure); err != nil {
		return err
	}
	if err := c.checkInbound(inbound); err != nil {
		return err
	}
	if strings.TrimSpace(c.Audience) == "" {
		return errors.New("idp.audience is required")
	}
	if c.AudienceMode != IdPAudienceStatic && c.AudienceMode != IdPAudienceRoleARN {
		return fmt.Errorf("idp.audience_mode must be %s or %s", IdPAudienceStatic, IdPAudienceRoleARN)
	}
	if c.TokenTTL < idpMinTTL || c.TokenTTL > idpMaxTTL {
		return fmt.Errorf("idp.token_ttl must be between %s and %s", idpMinTTL, idpMaxTTL)
	}
	if c.SignTimeout <= 0 {
		return errors.New("idp.sign_timeout must be > 0")
	}
	if c.JWKSCacheMaxAge < time.Second {
		return errors.New("idp.jwks_cache_max_age must be at least 1s")
	}
	if err := validateSubjectTemplate(c.SubjectTemplate); err != nil {
		return err
	}
	if c.SourceIdentityOverflow != IdPOverflowTruncate && c.SourceIdentityOverflow != IdPOverflowReject {
		return fmt.Errorf("idp.source_identity_overflow must be %s or %s", IdPOverflowTruncate, IdPOverflowReject)
	}
	if err := c.validatePaths(); err != nil {
		return err
	}
	c.warnEncodedPaths()
	return c.validateKeys(allowInsecure)
}

// warnEncodedPaths flags IdP paths that clients request percent-encoded; only front ends that decode the path match them.
func (c *IdPConfig) warnEncodedPaths() {
	for _, e := range []struct{ key, p string }{
		{"idp.paths.discovery", c.Paths.Discovery}, {"idp.paths.jwks", c.Paths.JWKS},
	} {
		if (&url.URL{Path: e.p}).EscapedPath() != e.p {
			logevent.Warn(context.Background(), nil, logevent.ConfigWarning,
				"IdP path needs percent-encoding, so a front end that does not decode paths never serves it; check that the URL is reachable",
				slog.String("warning", "idp_path_needs_encoding"),
				slog.String("key", e.key),
				slog.String("path", e.p))
		}
	}
}

// checkInbound rejects inbound issuers that collide with the IdP issuer, break the # sub separator, or render the same {issuer}.
func (c *IdPConfig) checkInbound(inbound []IssuerConfig) error {
	renderIssuer := c.IncludeSourceIdentityClaim() && strings.Contains(c.SourceIdentity, idpIssuerPlaceholder)
	rendered := make(map[string]string, len(inbound))
	for _, in := range inbound {
		if in.Issuer == c.Issuer {
			return fmt.Errorf("idp.issuer %q must differ from every inbound issuer (issuers[])", c.Issuer)
		}
		if strings.Contains(in.Issuer, "#") {
			return fmt.Errorf("issuers[] %q must not contain # when idp is configured", in.Issuer)
		}
		if !renderIssuer {
			continue
		}
		key, ok := SourceIdentityIssuer(in.Issuer)
		if !ok {
			continue
		}
		if prev, dup := rendered[key]; dup {
			return fmt.Errorf("issuers[] %q and %q render the same {issuer} in idp.source_identity", prev, in.Issuer)
		}
		rendered[key] = in.Issuer
	}
	n := len(inbound)
	if !c.IncludeSourceIdentityClaim() {
		n = 0
	}
	return validateSourceIdentityTemplate(c.SourceIdentity, n)
}

func (c *IdPConfig) validatePaths() error {
	seen := map[string]bool{}
	for _, e := range []struct{ name, p string }{
		{"discovery", c.Paths.Discovery}, {"jwks", c.Paths.JWKS},
	} {
		if !strings.HasPrefix(e.p, "/") || path.Clean(e.p) != e.p {
			return fmt.Errorf("idp.paths.%s %q must start with / and be clean", e.name, e.p)
		}
		if lower := strings.ToLower(e.p); path.Base(lower) == "verify" {
			return fmt.Errorf("idp.paths.%s conflicts with /verify", e.name)
		}
		if seen[e.p] {
			return errors.New("idp.paths must be distinct")
		}
		seen[e.p] = true
	}
	if !strings.HasSuffix(c.Paths.Discovery, idpDiscoverySufx) {
		return fmt.Errorf("idp.paths.discovery must end with %s", idpDiscoverySufx)
	}
	u, err := url.Parse(c.Issuer)
	if err != nil {
		return fmt.Errorf("idp.issuer %q must be an absolute URL", c.Issuer)
	}
	issuerPath := strings.TrimSuffix(u.Path, "/")
	if c.Paths.Discovery != issuerPath+idpDiscoverySufx || !strings.HasPrefix(c.Paths.JWKS, issuerPath+"/") {
		return fmt.Errorf("idp.paths must be under the issuer path %q", issuerPath)
	}
	return nil
}

func (c *IdPConfig) validateKeys(allowInsecure bool) error {
	if len(c.SigningKeys) > idpMaxKeys {
		return fmt.Errorf("idp.signing_keys: at most %d keys", idpMaxKeys)
	}
	if err := c.validateAllowedRegions(); err != nil {
		return err
	}
	active := 0
	seen := map[string]bool{}
	for i, k := range c.SigningKeys {
		if (k.KMSKeyID == "") == (k.File == "") {
			return fmt.Errorf("idp.signing_keys[%d]: exactly one of kms_key_id or file", i)
		}
		if k.KMSKeyID != "" && !idpKMSKeyARN.MatchString(k.KMSKeyID) {
			return fmt.Errorf("idp.signing_keys[%d]: kms_key_id must be a full key ARN (aliases and bare IDs are rejected)", i)
		}
		if err := c.checkKeyRegion(i, k.KMSKeyID); err != nil {
			return err
		}
		if k.File != "" && utils.OnLambda() && !allowInsecure {
			return fmt.Errorf("idp.signing_keys[%d]: file keys are not allowed on Lambda (the key would ship in the deployment package); use kms_key_id", i)
		}
		if k.Algorithm != "RS256" && k.Algorithm != "ES256" && k.Algorithm != "ES384" {
			return fmt.Errorf("idp.signing_keys[%d]: algorithm must be RS256, ES256 or ES384", i)
		}
		switch k.Status {
		case IdPKeyActive:
			active++
		case IdPKeyVerifyOnly:
		default:
			return fmt.Errorf("idp.signing_keys[%d]: status must be %s or %s", i, IdPKeyActive, IdPKeyVerifyOnly)
		}
		if seen[k.Source()] {
			return fmt.Errorf("idp.signing_keys[%d]: duplicate key %s", i, k.Source())
		}
		seen[k.Source()] = true
		if IsMultiRegionKMSKey(k.KMSKeyID) {
			id := mrkIdentity(k.KMSKeyID)
			if seen[id] {
				return fmt.Errorf("idp.signing_keys[%d]: %s is a replica of an earlier multi-region key; list it once", i, k.KMSKeyID)
			}
			seen[id] = true
		}
	}
	if active != 1 {
		return errors.New("idp.signing_keys: exactly one active key is required")
	}
	return nil
}

func (c *IdPConfig) validateAllowedRegions() error {
	seen := map[string]bool{}
	for _, r := range c.KMSAllowedRegions {
		if !idpRegion.MatchString(r) || strings.HasPrefix(r, "fips-") {
			return fmt.Errorf("idp.kms_allowed_regions: %q is not a valid region", r)
		}
		if seen[r] {
			return fmt.Errorf("idp.kms_allowed_regions: duplicate region %q", r)
		}
		seen[r] = true
	}
	return nil
}

func (c *IdPConfig) checkKeyRegion(i int, arn string) error {
	if arn == "" {
		return nil
	}
	if IsMultiRegionKMSKey(arn) && len(c.KMSAllowedRegions) == 0 {
		return fmt.Errorf("idp.signing_keys[%d]: multi-region key %s requires idp.kms_allowed_regions", i, arn)
	}
	if len(c.KMSAllowedRegions) == 0 {
		return nil
	}
	region := strings.Split(arn, ":")[3]
	if !slices.Contains(c.KMSAllowedRegions, region) {
		return fmt.Errorf("idp.signing_keys[%d]: key %s region %q is not in idp.kms_allowed_regions", i, arn, region)
	}
	return nil
}

func validateIdPURL(field, raw string, allowInsecure bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s %q must be an absolute URL", field, raw)
	}
	if u.Scheme != "https" && (!allowInsecure || u.Scheme != "http") {
		return fmt.Errorf("%s must use https", field)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain userinfo", field)
	}
	if u.Port() != "" && !allowInsecure {
		return fmt.Errorf("%s must not contain a port", field)
	}
	if u.Host != strings.ToLower(u.Host) {
		return fmt.Errorf("%s host must be lowercase", field)
	}
	if strings.ContainsAny(raw, "?#") {
		return fmt.Errorf("%s must not contain a query or fragment", field)
	}
	if strings.HasSuffix(raw, "/") {
		return fmt.Errorf("%s must not have a trailing slash", field)
	}
	return nil
}
