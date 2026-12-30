# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- With `log_claim_values` on, audit records of IdP requests now include the claims `idp.source_identity` uses, so a shortened or hashed source identity can be traced to its original value.
- Audit records of refused requests now always include `requestedDurationSeconds` when the caller sent a duration.
- Replay denials on IdP requests now record `tokenId` and `sourceIdentity`.
- An overlay that changes `cache.type`, `cache.dynamodb_table` or a `cache.s3_*` key now logs a `config.warning` (`overlay_base_only_keys_ignored`) instead of being ignored silently.
- An `idp.paths.*` or `idp.issuer` path that needs percent-encoding now logs a `config.warning` (`idp_path_needs_encoding`), since some front ends may never serve it.

## [5.3.0] - 2026-12-30

Misspelled `AOW_*` variables and rewritten YAML values now warn, audit records name the role tags behind a decision, and token and key-load edge cases are closed.

**Migration:** the new warnings can fail `validate -strict` for a config that passed on 5.2.0; run it from 5.3.0 before upgrading.

### Added

- Audit records and `authz.decision` lines now carry `tagAuthKeys`, the role tag keys that applied to the request, on allow and deny.

### Changed

- A set `AOW_*` variable that names no setting read from the environment now logs a `config.warning` (`unknown_env`), so a misspelled restriction is no longer ignored silently and fails `validate -strict`.
- An unquoted YAML number or boolean in a condition or subject that is read as different text (`007123` as `3667`, `True` as `true`) now logs a `config.warning` (`pattern_value_rewritten`), so a `none_of` entry cannot silently miss.
- An AWS `InvalidToken` error on a role tag or session policy read is now final (`403` or `500`) instead of a retryable `503`, since a retry cannot clear it.

### Fixed

- The retry pause after a failed JWKS, ALB key or IdP key load now ends on either clock, so a suspended host cannot extend it.
- A token whose `nbf` is too large to be a date is now rejected as not yet valid; the value overflowed and was read as a past date.
- In `apigw` mode a subject or required claim that arrives as the text `<nil>`, how a null may be forwarded, is now rejected as missing.
- Messages from the AWS SDK are now JSON log events (`aws.sdk.message`) instead of plain text on stderr.

### Dependencies

- **AWS SDK for Go v2 bumps.**
  - `github.com/aws/aws-sdk-go-v2` 1.51.3 → 1.51.4
  - `github.com/aws/aws-sdk-go-v2/config` 1.34.4 → 1.34.5
  - `github.com/aws/aws-sdk-go-v2/credentials` 1.22.4 → 1.22.5
  - `github.com/aws/aws-sdk-go-v2/service/dynamodb` 1.76.4 → 1.76.5
  - `github.com/aws/aws-sdk-go-v2/service/iam` 1.72.4 → 1.72.5
  - `github.com/aws/aws-sdk-go-v2/service/kms` 1.66.1 → 1.66.2
  - `github.com/aws/aws-sdk-go-v2/service/s3` 1.119.4 → 1.119.5
  - `github.com/aws/aws-sdk-go-v2/service/sts` 1.57.4 → 1.57.5
- **Docs site build bumps.**
  - `markdown` 3.11.4 → 3.11.5
  - `pymdown-extensions` 14.0.1 → 14.1
  - `zensical` 0.1.7 → 0.1.8

## [5.2.0] - 2026-12-29

Configs whose restrictions were silently dropped now fail to load or warn, hung AWS connections are retried within the request, and signing-key rotation and release publishing are more robust.

**Migration:** several configs that loaded on 5.1.x now fail to load (empty booleans, valueless or empty conditions, keys repeated or differing only in case, content after a second `---`, `max_token_age` without a unit), and undocumented `AOW_*` overrides of file-only settings are ignored; run `validate -strict` from 5.2.0 against your config before upgrading.

### Security

- A boolean set to `""`, such as `audit_required: ""` from an unset template variable, now fails the load; it was read as `false`. Run `validate` before upgrading.
- A `role_sets` member that is not a role ARN now logs a `role_set_not_arn` warning, which catches a setting indented under `role_sets` and fails `validate -strict`.
- `session_policy`, `session_policy_file`, `session_duration`, `max_session_duration`, `role_session_name`, `allow_session_name`, `idp_token` and `allowed_accounts` are now rejected as per-mapping `session_tags` keys; a mis-indented one dropped its setting.
- `required_claims` is now rejected as an issuer `session_tags` key; indented there with a single claim name, it became a tag and the claim was not required. Run `validate` before upgrading.
- `required_claims` is now rejected as a `claim_mappings` key too; indented there, the claim was recorded for audit but not required.
- `tag_prefix` or `jwks_uri` as an issuer `session_tags` or `claim_mappings` key logs the `issuer_setting_in_session_tags` or `issuer_setting_in_claim_mappings` warning, which fails `validate -strict`; indented there by mistake, the setting is not applied.
- An audit deny reason taken from an error is now cut to 1024 bytes; an unauthenticated token could add many kilobytes to its log line and S3 record.
- The `error` and `reason` log attributes are now cut to 8 KiB; an issuer's oversized `jwks_uri` or redirect could write megabytes per request.
- `default_issuer`, `role_sets`, `idp.paths` and other file-only settings can no longer be overridden by an undocumented `AOW_*` variable: `AOW_ROLE_SETS_<NAME>` replaced a role set's grants. Setting one now logs a `file_only_env` warning, which fails `validate -strict`; move its value into the config file before upgrading. `AOW_IDP_SIGN_TIMEOUT`, `AOW_IDP_JWKS_CACHE_MAX_AGE` and `AOW_IDP_KMS_ALLOWED_REGIONS` are now documented and also win over the S3 overlay.
- A `role_mappings` or `role_groups` entry written as a single map (a missing `-`) no longer drops an empty `conditions`, or an empty predicate inside it, and grants without that check. It now fails to load like the list form, as does any other empty or unknown field the list form rejects; run `validate` before upgrading.
- Two keys of one map that differ only in case, such as `conditions` and `Conditions`, now fail the load, as does a key repeated in a JSON config or a dotted key (`cross_account.enabled`) that conflicts with its parent. One was silently dropped, along with the restriction it held.
- A YAML config with content after a second `---` (or a `...`) now fails the load; everything after it was silently ignored, including restrictions such as `cross_account: {enabled: false}`. Run `validate` before upgrading.
- An empty value in a role entry written only with dotted keys, such as `role_mappings.conditions: {}`, now fails the load; an empty condition was dropped and the role granted without it.
- After a failed config load, a second load in the same process returns the error again instead of the rejected config; no shipped binary makes that second call.
- `AOW_CROSS_ACCOUNT_ALLOWED_ACCOUNTS` or `AOW_CROSS_ACCOUNT_DENIED_ACCOUNTS` holding only commas or spaces can no longer clear the list an S3 overlay sets, which for the allow-list admitted any account; the refresh is refused.
- An `all_of`, `any_of`, `none_of` or `claims` key written with no value now fails the load; it was dropped, so the role was granted without that check. Run `validate` before upgrading.
- An unquoted `true` or `false` in a condition now matches the claim; it was read as `1` or `0`, so `none_of: [{ref_protected: false}]` never blocked anything.

### Changed

- A release now publishes only after the full CI run passes, and an image gets its version tag only once it is scanned, signed and attested. `latest` moves only for the highest version.
- The release workflow passes the tag name to its scripts as a variable, so a crafted tag name can no longer run commands in them.
- `.ko.yaml` names the container base image, `cgr.dev/chainguard/static:latest-tzdata`; it named `provided:al2023` under a key ko ignores, so the ko version chose the base. The published base does not change.
- Releases build from the committed `go.mod` and `go.sum`: CI now fails when they are not tidy, and the release no longer rewrites them. The Makefile installs `ko` and `goreleaser` by commit SHA.
- Container images are stamped with the commit date instead of the build time, so rebuilding a commit with the same base and toolchain gives the same digest, and the GHCR and Docker Hub images of a release now match.
- `make ko-publish` no longer moves the `latest` tags and refuses a tree with uncommitted changes, or an invalid image name such as one built from a git `user.name` with a space.
- `FuzzLiteralEdgeComesFromLiterals` keeps its replacement character out of character classes as well as literals, so `make fuzz` no longer fails on a pattern the parser folds into a class (`\x01|0`).
- `FuzzParseFragmentOnlyAllowedKeys` accepts an object holding only empty objects and a dotted key such as `role_sets.x`, both of which the fragment check allows, so `make fuzz` no longer stops there.
- `FuzzIsUniversalIsSound` skips patterns with an anchor inside a group or alternative, such as `.|.^.*`, which the universal-pattern check refuses on purpose, so `make fuzz` no longer stops there.
- `make fuzz` stops with an error when a package's tests do not compile; it skipped that package and exited 0.
- Release notes leave out scoped `docs`, `test`, `ci` and `build` commits and list breaking `feat!:` and `fix!:` commits under their own headings.
- A startup still waiting on a remote config source after 5s logs `config.load.waiting`, so a blocked network path is visible before Lambda stops the init.
- In `self` mode, an issuer whose `jwks_uri` (or `issuer`, when discovery is used) is malformed or not HTTPS logs the `issuer_url_insecure` warning at load, which fails `validate -strict`; its tokens were already denied.
- An inline `session_policy` over the 2,048 characters STS accepts logs the `session_policy_too_long` warning at load, which fails `validate -strict`; requests through it already failed.
- A duration written without a unit, which is read as nanoseconds, now fails the load for `max_token_age` and `max_token_lifetime` (under `1s`); `max_token_age: 3600` rejected nearly every token. For `jwt_leeway`, `jwks_refetch_cooldown`, `cache.ttl` and `idp.sign_timeout` (under `1ms`) it logs the `duration_without_unit` warning, which fails `validate -strict`.
- An empty name in `required_claims` logs the `required_claim_empty` warning, which fails `validate -strict`; every token of that issuer was already denied.
- A `session_tags` entry that names no claim, such as `ref:`, logs the `session_tag_without_claim` warning, which fails `validate -strict`; the tag was silently left off.
- An empty string for `allowed_accounts`, `denied_accounts`, `required_claims` or `kms_allowed_regions` logs the `restriction_list_empty_string` warning, which fails `validate -strict`; it is read as an empty list, which restricts nothing. A list set by its environment variable is not reported.
- An `idp.jwks_cache_max_age` over `24h` logs the `jwks_cache_max_age_long` warning, which fails `validate -strict`: caches may keep serving a removed signing key for that long.
- A negative `config_reload_interval`, which is ignored, logs the `reload_interval_negative` warning, which fails `validate -strict`.
- A config directory the service may not search, such as `/etc/aws-oidc-warden/`, logs the `config_dir_unreadable` warning before the next directory is used; it was skipped silently.
- A `role_sets` name containing a dot, which never worked, now fails with an error that says so.
- `log_to_s3: true` without a `log_bucket` now logs the `audit_trail_inactive` warning when `audit_required` is `false` too, which fails `validate -strict`, and when a reload causes it; the S3 audit records were dropped silently.
- With `log_to_s3: true`, a `log_bucket` with leading or trailing whitespace now logs the `log_bucket_whitespace` warning, which fails `validate -strict`; S3 refused every audit write.

### Fixed

- An S3 audit write takes its bucket and prefix from one config; a reload changing both at that moment could file the record under the new prefix in the old bucket.
- An STS or IAM call, or an S3 read of the config or a session policy, whose connection hangs is retried after about 4s instead of using up the whole 10s request.
- An audit write to S3 whose connection hangs is retried the same way; it used up its whole 10s and, with `audit_required`, denied the request.
- An instance that starts while a multi-region KMS signing key's primary region is being changed can load the key; it answered 503 on the IdP path until the change finished.
- With `jti_replay_protection`, a DynamoDB replay write whose connection hangs is retried after 1s; it used up its whole 2s and the request got a 503. Calls to DynamoDB that take over 1s to answer on every attempt now fail.
- An S3 JWKS cache call whose connection hangs is retried after 1s; it used up its whole 2s and counted as a miss. S3 calls that take over 1s to answer on every attempt now count as a miss.
- A KMS call for the IdP signing key whose connection hangs is retried after half of `idp.sign_timeout` (at least 1s, at most 4s); at the default it got a 503. Raise `sign_timeout` if KMS regularly takes over 1s to answer; 1s or less leaves no room for a retry.
- An IdP key file written by `openssl ecparam -genkey` now loads; its leading `EC PARAMETERS` block was taken for the key.
- A request that waits for the IdP signing keys to load now stops at its own 10s limit; a hung KMS could hold it up to 6s longer.
- With `idp.sign_timeout` at `6s` or more, loading the signing keys also retries a hung KMS connection; the load gave up after 3s and the IdP path answered 503. A load may now take as long as `sign_timeout`, between 3s and 6s.
- A JWKS, discovery or ALB key fetch no longer reuses a connection idle for over 90s; one the network had silently dropped made the fetch hang for 5s and answer 503.
- On the IdP path, an STS token refusal is no longer reported as a retryable `503` because the issuer URL contains `fetch` or `retrieve`; it answers `403`.
- When IAM rejects the cached credentials of a spoke role, for example after its sessions were revoked, the warden assumes the role again and repeats the read, at most once a minute per account; tag-auth for that account was denied until they expired, up to 55 minutes.
- When a reload removes a `log_bucket` that was also set by a reload, audit writes now fail and the batch stays queued; they went to S3 with the start of the object key as the bucket name.
- With `audit_required`, the audit record of a denied request whose S3 write fails is queued for retry; it was missing from the S3 trail.
- Behind an ALB that adds the client port to `X-Forwarded-For`, logs and audit records now include `sourceIp`; it was left out.
- The audit record of a refused web identity exchange now includes `sourceIdentity` and `sourceIdentityTruncated`, so a role trust policy that rejected the source identity can be diagnosed.
- A request whose mappings are replaced by a concurrent refresh while its token is being verified now uses the new ones; the old ones could still grant a revoked role.
- Cached signing keys, `jwks_uri` values and role tags now also expire by the wall clock, which limits how long a suspended host can keep them past their limit.
- `validate -offline` passes when an overridden S3 overlay replaces the base `mappings_file` or `config_fragments`; it demanded an override for the replaced source, then rejected it as unused.
- `validate`, `idp-export` and the local server now exit with an error on a stray argument; every flag after it was ignored, so `validate -offline true -strict` never applied `-strict`.
- A directory given to `-config` whose name contains a `$` is used as written; the part after the `$` was expanded as a variable, so another directory's config could be loaded.
- `validate` rejects an empty `-mappings` or `-sources`, such as an unset CI variable; it checked the deployed S3 files instead of the local ones.
- The local server's `app.start` log line has the `version` key once; it was written twice, which strict JSON parsers reject.
- With `LOG_LEVEL` (or `-log-level`) at `warn` or `error`, messages from libraries, such as a recovered panic and its stack, are logged at that level; they were dropped.
- A session policy that S3 could not serve because of throttling, a server fault or the network now answers `503 session_policy_unavailable`, which clients may retry, instead of `500 policy_error`, which they treat as final.
- Config fragments are fetched up to 16 at a time instead of one after another, so many fragments or a slow S3 no longer keep a refresh from finishing until every request gets `503 config_stale`.
- A stalled STS or IAM call that several requests share (hub identity, spoke role, role tags) is dropped after 15s instead of 30s, so later requests recover sooner.
- `policy.s3_owner_unpinned` is also logged when a reload sets or changes `session_policy_bucket` without `session_policy_bucket_owner`; only startup logged it.
- A condition on the GitHub claim `environment_node_id` no longer logs `condition_unknown_claim`, which failed `validate -strict`.
- `docs/LOGGING.md` now says `matchedVia` also appears on requests denied after authorization; an alert on tag-auth credentials must also filter on `decision = "allow"`.
- `docs/ARCHITECTURE.md` now gives a minimum Lambda timeout of 25s; with less, a stalled AWS call can end the function before it answers or writes a deny audit record.
- The split-config example said to drop the `idp` block when running without AWS access, which fails to load; it now says to keep it.
- Release zips hold one root-level binary; the binary was packed twice (`bootstrap/bootstrap` and `bootstrap`), so `unzip` failed.
- Tokens carrying a JWS `crit` header are denied in `self` and `alb` modes, as RFC 7515 requires of a recipient that understands no extensions.
- A slow DynamoDB or S3 cache read no longer replaces a newer JWKS that a concurrent refetch stored in the local tier.
- A DynamoDB or S3 cache `Get` that races a concurrent `Set` now returns the newer local entry instead of the stale remote value.
- After a JWKS prefetch that fails at startup without hanging, the first request fetches the keys again; it was refused with `503` for up to 5s.
- A failed JWKS refetch no longer denies a newly rotated `kid` for the full `jwks_refetch_cooldown`; the key is retried once the 5s failure memo expires.
- A space after a comma in `AOW_CONFIG_FRAGMENTS` or `AOW_IDP_KMS_ALLOWED_REGIONS` no longer fails the load.
- A list setting written as one comma-separated string, such as `audiences: 'a, b'`, no longer keeps the space after the comma, which made the later entries never match. An S3 overlay now also trims `config_fragments` and `idp.kms_allowed_regions`, as the base file does.
- Concurrent requests with a newly rotated `kid` wait for the refetch already running instead of being denied; they never start one.
- A `kid` published while an older JWKS fetch was running is fetched once more instead of being denied for the full `jwks_refetch_cooldown`.
- A request that has already timed out no longer uses up the JWKS refetch for a newly rotated `kid`, which denied other callers' valid tokens for a few seconds.
- Requests waiting on a JWKS refetch that is cancelled or times out before it starts now get a retryable `503 issuer_keys_unavailable` instead of a 401.
- A condition on a mixed-case claim that the issuer or mapping declares no longer logs a false `condition_unknown_claim` warning, which failed `validate -strict`.
- An overlay that writes `issuers`, `role_mappings`, `role_groups`, `config_fragment_checksums` or `idp.signing_keys` as a single map no longer inherits fields such as `roles` or `jwks_uri` from the base entry it replaces; `{}` now clears the list like `[]`.
- An S3 overlay that adds role mappings next to `mappings_file` is now reported as an invalid configuration after reload; the error blamed the base configuration.
- `AOW_MAX_TOKEN_BYTES` and `AOW_CACHE_MAX_LOCAL_SIZE` written in hex or octal keep their startup value once an overlay is merged; hex was skipped, so the overlay won, and `010000` turned from 4096 into 10000.
- `AOW_IDP_*` variables, including `AOW_IDP_ENABLED=false`, now also apply to an `idp` block written only with dotted keys (`idp.enabled: true`); they were ignored at startup without a warning.
- An overlay's `idp.issuer` that `AOW_IDP_ISSUER` overrides no longer resets a custom `idp.jwks_uri` and `idp.paths`, and an overlay that sets only `idp.paths.jwks` now updates a default `jwks_uri` to match.
- A hung config source now backs off instead of blocking one request every reload interval: a refresh of fresh mappings cut off by the request's deadline counts as a failure.
- A hung log bucket holds a request that uploads the audit batch for at most 3s instead of 10s; the records stay queued, and timer and shutdown uploads keep the 10s limit.
- The in-memory JWKS cache now makes room for issuers added by the S3 overlay, at startup or on a reload; it was sized from the base config, so with more issuers than `cache.max_local_size` keys were evicted and fetched again.
- With `audit_required` enforced but no audit sink (`cmd/local`), a request is refused before its `jti` is spent or STS is called, not after.
- An issuer discovery, JWKS or ALB key response that breaks off mid-body now returns a retryable `503 issuer_keys_unavailable` instead of a 401, as does a request deadline that expires while waiting for an ALB key.
- A `jwks_uri` that returns 404 while re-discovery is down now returns a retryable `503 issuer_keys_unavailable` instead of a 401.
- A discovered `jwks_uri` that returns 403 or 410 is re-discovered once, as on 404, so an issuer that moves its keys is no longer denied for up to `cache.ttl`.
- A discovered `jwks_uri` whose host cannot be reached is re-discovered on the next fetch, so an issuer that moves its keys and shuts the old host down is no longer denied for up to `cache.ttl`.
- The same applies to a discovered `jwks_uri` that answers 200 without a usable key set, such as an HTML page or an empty key list.
- The warning for a misspelled claim under a `none_of` inside another `none_of` no longer says the mapping over-grants; the misspelled claim can never match, so the mapping grants less.
- `fragment_checksums_pins_dropped` is now also logged when an overlay drops a pin and spells the fragment path differently, such as `./frag.yaml` for `frag.yaml`.
- Cross-account `GetRole` calls and owner-pinned S3 reads now log their documented success, failure and oversize events.
- An ALB key endpoint outage with no cached key now logs `jwks.alb_key.failure` at Error; only a failed refresh of a cached key was logged, so an alert on it missed an outage.
- `alb` mode works in AWS China (Beijing) and the EU Sovereign Cloud: `cn-north-1` and `eusc-de-east-1` fetch keys from AWS's documented endpoints instead of failing every request.
- An S3 read that breaks off mid-body logs `aws.s3.get.failure` instead of `aws.s3.get.success`.
- The local server reads the request body before it applies `-latency`; with a latency over 30s a request could fail with a 400.

### Dependencies

- **AWS SDK for Go v2 bumps.**
  - `github.com/aws/aws-sdk-go-v2` 1.51.0 → 1.51.3
  - `github.com/aws/aws-sdk-go-v2/config` 1.34.1 → 1.34.4
  - `github.com/aws/aws-sdk-go-v2/credentials` 1.22.1 → 1.22.4
  - `github.com/aws/aws-sdk-go-v2/service/dynamodb` 1.76.1 → 1.76.4
  - `github.com/aws/aws-sdk-go-v2/service/iam` 1.72.1 → 1.72.4
  - `github.com/aws/aws-sdk-go-v2/service/kms` 1.65.1 → 1.66.1
  - `github.com/aws/aws-sdk-go-v2/service/s3` 1.119.1 → 1.119.4
  - `github.com/aws/aws-sdk-go-v2/service/sts` 1.57.1 → 1.57.4
  - `github.com/aws/smithy-go` 1.31.2 → 1.33.1
- **Go module bumps.**
  - `github.com/go-viper/mapstructure/v2` 2.5.0 → 2.6.0
  - `github.com/rogpeppe/go-internal` 1.14.1 → 1.16.0 (tests only)
  - `github.com/spf13/cast` 1.10.0 → 1.11.0
  - `github.com/stretchr/objx` 0.5.3 → 0.9.0 (tests only)
- golangci-lint (CI) 2.14.0 → 2.16.0, pinned by commit SHA.
- **Docs site build bumps.**
  - `pygments` 2.21.0 → 2.21.1
  - `pymdown-extensions` 14.0 → 14.0.1
  - `pyyaml` 6.0.4 → 6.0.5

## [5.1.0] - 2026-12-18

Opt-in jti replay protection, `role_pattern` grants, `cross_account.denied_accounts`, stricter `validate` (`-strict`, `-sources`, `-mappings`), and a broad security and fail-closed hardening pass.

**Migration:** several configs that loaded on 5.0.x now fail to load or behave differently (empty session policies, optional-prefix universal patterns, unknown `aow/` tag keys, `+` in tag values, unrepresentable session tags); run `validate -strict` against your config before upgrading.

### Security

- `log_bucket_owner` pins the audit bucket owner: audit writes fail rather than land in a bucket re-created by another account.
- **An empty or whitespace-only `session_policy` or `session_policy_file` (`""`, `" "`) on a mapping or in `role_groups[].defaults` loaded as no policy, so the role was issued unscoped.** Such a key now fails to load, as it already did on a role object; `null` or an omitted key still means no policy. Migration: remove the empty key or give it a policy.
- **The S3 JWKS cache sent no `ExpectedBucketOwner`, so a deleted cache bucket re-created by another account could plant signing keys.** Optional `cache.s3_bucket_owner` pins every cache call; unset logs `cache.s3_owner_unpinned` (Warn).
- **Tag-auth role lookups were cached per raw ARN with no cap, so path or case variants of one role grew memory and IAM `GetRole` calls without bound.** The caches key by partition, account and lowercase name, are capped without mass eviction, and concurrent lookups share one IAM call.
- **A `.` in a subject, condition value or `role_pattern` name or path matches any character, so `acme/billing.api` also authorized `acme/billing-api`, with no load-time hint.** `Validate()` now logs the `pattern_unescaped_dot` warning for a pattern that is literal apart from bare dots, which fails `validate -strict`; write `\.` for a literal dot.
- The universal-pattern gate rejects patterns that match everything through an optional prefix or suffix (`x?.*`, `a*.*`) or spell `.+` as `..*` or `.*.`, in subjects, conditions and role paths; a config using one now fails to load. Migration: make the prefix required (`x.*`, `a.*`) or list the values, and run `validate` against the config before upgrading.
- Tag-auth denies a role carrying a key under the tag prefix that names no dimension or `claim.<name>` (`aow/Branch`, `aow/brnach`, even beside an issuer prefix `aow/b`) or under the prefix in another case (`AOW/branch`, or `aow/GL/branch` beside a nested prefix `aow/gl/`), instead of skipping that narrowing tag, and logs it as `authz.tag_auth.unknown_key`. Migration: rename or remove such tags before upgrading.
- `alb` mode requires the ALB-signed header fields `iss`, `client` and `exp` and rejects a token missing any of them, so IdP userinfo values can no longer stand in for the issuer, audience or expiry the ALB attests.
- **Tag-auth read IAM `GetRole` for every new role name a caller sent, so a flood of names could spend the account's IAM quota.** Uncached reads share a per-instance budget (burst 20, then 5/s); over it, the request fails 503 `role_tags_unavailable`.
- Under `audit_required`, synchronous audit writes for post-authentication denies share a per-instance budget (burst 20, then 10/s); excess denies are batched, so a deny flood cannot throttle the audit prefix and fail allows closed.
- JWKS RSA keys over 16384 bits are rejected, bounding the cost of each signature check.
- An unverified `iss`, ALB `kid` or `signer`, a rejected role ARN, and the request path, user agent and other front-end metadata bound to request log lines are cut to 256 bytes, so a caller can no longer write kilobytes of its own text into every log line and audit `reason`.
- **`aow/branch` matched a branch named `refs/heads/main` against the tag value `refs/heads/main`, granting a main-only role to an unprotected branch.** A short branch name starting with `refs/` now matches only through its full ref.
- Tag-auth values OR on `+` as well as spaces (`main+release`). Migration: a tag value relying on a literal `+` (e.g. an email claim) now matches each `+`-separated piece instead of itself.
- **A session tag whose claim value STS cannot hold (a branch `dev#1`, over 256 characters, a list, a 2^53+ number) was silently left off, so a tag-keyed `Deny` without a `Null` check stopped matching.** The request is now denied with 403 `session_tag_invalid` and logged as `sts.session_tag.rejected` (replaces `sts.session_tag.dropped`); an absent or empty claim still skips its tag. Migration: workflows on such branches or with such claim values now get a denial instead of credentials without the tag; GitHub bot actors (`dependabot[bot]`) are tagged as `dependabot:bot` instead of being denied.

### Added

- AssumeRole audit records carry `accessKeyId`, as IdP grants already did, so CloudTrail activity joins the record that issued it.
- IdP signing keys accept `ES384` (KMS `ECC_NIST_P384`); switch by an ordinary key rotation.
- `validate -strict` exits 1 on any warning (ignored unknown key, shadowed grant, inactive audit trail), for CI gating.
- `validate -sources DIR` reads every `s3://` source from `DIR/KEY`, so a config repo validates without S3 access.
- `role_pattern` grants roles by regex on account, path and name, with an optional `allowed_accounts` list; a pattern no valid role name can match fails to load.
- `validate -mappings PATH` validates a local copy of the split config's `mappings_file`.
- `jti_replay_protection` (`AOW_JTI_REPLAY_PROTECTION`, off by default) spends each token's `jti` once with a conditional write to the DynamoDB cache table: a reused token answers `401 token_replayed`, a store failure `503 replay_check_unavailable`. It requires `cache.type: dynamodb` in the base config (an S3 overlay cannot change the cache backend: cold start fails, a reload is rejected), is refused in `alb` mode, and needs no new IAM action; a client must request a fresh token per call.
- `cross_account.denied_accounts` (`AOW_CROSS_ACCOUNT_DENIED_ACCOUNTS`) refuses the listed accounts, even with an empty allow-list; an account in both lists fails to load.

### Changed

- `cross_account` is enabled by default; an empty `allowed_accounts` admits any account, and load no longer warns about it. Set `cross_account.enabled: false` to keep cross-account blocked.
- `config_fragments` and `mappings_file` entries naming one file under different spellings (`./m.yaml`, `m.yaml` and its absolute path, `%20` and a space in an S3 key) fail to load as duplicates.
- `mappings_max_stale` also bounds the S3 config overlay and `s3://` `config_fragments`, with the same 3x-interval default, so a revoked mapping no longer stays grantable while those reloads keep failing. Migration: deployments on an S3 overlay or S3 fragments now return `503 config_stale` once reloads have failed for longer than the bound; set `mappings_max_stale: 0` to opt out.
- An invalid `cache` block (unknown `type`, missing table, bucket or prefix) is a `Validate()` error, so `cmd/validate` catches it instead of the Lambda cold start.
- `cmd/validate` runs the service's cold start itself, minus network warm-ups, so it rejects exactly what the Lambda rejects; `cache.NewCache` reuses `Cache.Validate`.
- `cache.ttl` is capped at `24h`, bounding how long a signing key the issuer has withdrawn keeps verifying tokens from cache, and an explicit `0` now means the documented `1h` default instead of `10m`. Migration: a config with a larger or negative `cache.ttl` now fails to load; fix it and run `validate` before upgrading.
- Config loads decode `role_mappings` and `role_groups` without reflection, falling back to mapstructure for non-canonical values: about 2.6x faster and 3x less memory at 10k mappings.
- `make fmt` applies `go fix` modernizers; CI fails when `go fix` would still rewrite code.
- A requested role ARN IAM cannot hold is refused with 400 `invalid_request` at entry, not 403 or an STS error; a config granting one warns `role_unrequestable`.
- Role ARNs and `role_pattern` accept every official AWS partition, including `aws-eusc` and the `aws-iso` family.

### Fixed

- A JWKS cache item, in memory or in DynamoDB/S3, expiring later than the live `cache.ttl` (overlay and hot reload included) allows is a miss, so lowering the TTL takes effect at once instead of serving keys until the old expiry.
- An inline `session_policy` that is not a JSON object, `null` included, is a load error, so a bad reload keeps the previous config instead of failing every request through that mapping. A `session_policy_file` that is not a JSON object fails 500 `policy_error` instead of reaching STS.
- A request deadline spent waiting on a slow issuer's JWKS returns 503 `issuer_keys_unavailable` instead of 401 `token_invalid`.
- Setting only one of `s3_config_bucket` / `s3_config_path` is a load error instead of silently skipping the S3 overlay.
- Credential responses also send `Pragma: no-cache` and `X-Content-Type-Options: nosniff`; cacheable IdP discovery/JWKS responses omit `Pragma`.
- An `idp.issuer` with percent-escapes in its path is a load error instead of loading with discovery and JWKS routes STS can never reach.
- An invalid `cross_account.spoke_role_name` or `external_id`, or a `spoke_session_duration` outside 15m–1h, logs `cross_account_spoke_invalid` (Warn) at load instead of failing or clamping on every spoke assume.
- The local JWKS cache tier holds at least one entry per configured issuer, so more issuers than `cache.max_local_size` no longer evict each other on every request.
- A forced JWKS refetch rewrites the cache when it holds a different key set (another instance's older write), instead of keeping it and denying the new `kid`.
- A token `kid` over 256 bytes is denied without a JWKS refetch or a log line carrying it.
- A scalar `role_groups[].subjects` is one pattern, as `role_mappings[].subject` is, instead of being split on commas inside regex quantifiers (`{2,8}`).
- A `session_policy_file` with no `session_policy_bucket` logs `session_policy_bucket_unset` (Warn) at load instead of surfacing only as request 5xx.
- Under `audit_required`, the audit write gets its own 10s deadline instead of the request's remainder, so a slow STS call no longer loses the record and fails 500.
- `s3_cleanup` deletes an expired JWKS object only if it is still the version read (`If-Match` ETag), so it never removes a fresh copy another instance just wrote.
- On API Gateway and Lambda URL, the audit `sourceIp` never falls back to the caller's `X-Forwarded-For` header when the platform IP is unparseable.
- `jwks_refetch_cooldown` changes take effect on hot reload instead of only at cold start.
- The target-account allow-list check uses the config the request was authorized under, so a mid-request hot reload cannot combine one generation's mappings with another's allow-list.
- DynamoDB and S3 JWKS cache calls time out after 2s instead of 10s, so a hung cache falls back to the issuer within the request budget.
- A JWKS read back from the DynamoDB or S3 cache with no keys or more than 20 is refetched from the issuer instead of being used.
- `apigw` mode rejects non-finite `exp`/`iat`/`nbf` values such as `Inf` or `NaN` instead of relying on platform-specific conversion.
- A token whose `kid` appears more than once in a JWKS verifies against every usable key with that `kid`, not only the first.
- Session-tag transitivity on `AssumeRole` follows the config the request was authorized under, not one hot-reloaded mid-request.
- Audit object keys no longer start with `/` when `log_prefix` is empty.
- GitHub conditions on `check_run_id` or a `repo_property_*` custom property no longer warn as unknown claims or fail `validate -strict`.
- An S3 JWKS cache object with no `value` is a miss, not a nil hit that kept a key-rotation refetch from rewriting the cache.
- `alb` mode works in GovCloud: `us-gov-west-1` and `us-gov-east-1` fetch keys from AWS's documented S3 endpoints instead of failing every request.
- Audit objects follow a hot-reloaded `log_prefix`, as they already followed `log_bucket`, instead of keeping the boot prefix.
- An unreachable ALB key endpoint, or one answering 429/5xx, returns 503 `issuer_keys_unavailable` instead of 401 `token_invalid`.
- Concurrent first requests share one `GetCallerIdentity` call, and each waiter honors its own deadline instead of queuing behind the lock.
- A flood of role names no longer starves tag-auth for roles it grants: a role tag-auth granted in the last hour refreshes from its own `GetRole` budget.
- An unreachable issuer discovery or JWKS endpoint, or one answering 429/5xx, answers `503 issuer_keys_unavailable` instead of `401 token_invalid`, so clients retry an outage.
- The universal-pattern gate no longer rejects patterns needing two or more characters, such as `.+.+`.
- An issuer configured with a trailing `/` fetches discovery from `<issuer>/.well-known/openid-configuration`, not `<issuer>//.well-known/…`, which most providers answer 404.
- An omitted `durationSeconds` is capped at 1h when the `idp` block was added after startup, instead of failing 503 `idp_signing_unavailable` for a `session_duration` over 1h.
- A literal `role` ARN with surrounding spaces is trimmed like `role_pattern`, instead of loading but never matching.
- A role in another partition than the warden is minted through the IdP with an STS client in that partition; `AssumeRole` refuses it, and it needs `cross_account` to allow the account.
- Cross-account tag-auth for a warden outside the `aws` partition assumes the spoke role in its own partition, not `arn:aws`.
- A tag read refused for a disallowed account, including after a reload turns `cross_account` off, is audited as an account refusal, not a failed tag lookup.
- A role with its own settings beside the same role name and account in another partition no longer fails to load as a duplicate, and no longer warns `role_arn_alias`.
- `jwt_validation.mode: alb` rejected every real ALB token; the padded base64url `x-amzn-oidc-data` JWT now verifies.
- `alb` mode denied every userinfo payload, which carries no `aud` or `iat`. The signed ALB header now decides audience (`client`), issuer and the earlier `exp`, and `iat` is optional, with `max_token_lifetime` bounding `exp` from now.

### Documentation

- `docs/CONFIGURATION.md` states that an overlay `null` keeps a nested list such as `cross_account.denied_accounts`; `[]` clears it.
- The example IAM policy grants the DynamoDB cache only `GetItem` and `PutItem`.
- `idp.only` notes that target roles need only the IdP trust, while the cross-account spoke role keeps its hub trust.
- Patterns-at-scale guide: many repositories per role, org-wide grants limited to one workflow, shared role sets, team groups, per-environment roles, ABAC isolation, multi-account and tag-based self-service; mirrored in `example-config.yaml`.
- The annotated example config renders on the docs site with syntax highlighting.
- Docs site content is wider, still centered (68rem).
- Config fragments guide: a base and three team fragments, common fragment patterns, fragments vs `mappings_file`, rejected fragments, validation and per-team bucket policy.
- Security pages: pull requests vs `main` (which trigger gets which role) and session policies (intersection semantics, inline vs S3).
- The Deny-only session policies in `example-config.yaml` and the cross-account example allowed nothing; they now `Allow *` before the `Deny`.
- `docs/PERFORMANCE.md` re-measured under Lambda CPU shares (1,769/512/128 MB) with full YAML load time and per-tier sizing.
- Write access to the JWKS cache table or bucket is documented as equivalent to impersonating every issuer, with writes restricted to the warden's role and operators.

### Dependencies

- Go 1.27.4 → 1.27.5 (fixes `net/http` and `encoding/json` GO-2026-7038, GO-2026-7049, GO-2026-7051, GO-2026-7052).
- **AWS SDK for Go v2 bumps** (govulncheck clean, `-race` suite green).
  - `github.com/aws/aws-sdk-go-v2` 1.48.2 → 1.51.0
  - `github.com/aws/aws-sdk-go-v2/config` 1.33.23 → 1.34.1
  - `github.com/aws/aws-sdk-go-v2/credentials` 1.21.5 → 1.22.1
  - `github.com/aws/aws-sdk-go-v2/service/dynamodb` 1.74.3 → 1.76.1
  - `github.com/aws/aws-sdk-go-v2/service/iam` 1.68.2 → 1.72.1
  - `github.com/aws/aws-sdk-go-v2/service/kms` 1.63.2 → 1.65.1
  - `github.com/aws/aws-sdk-go-v2/service/s3` 1.117.0 → 1.119.1
  - `github.com/aws/aws-sdk-go-v2/service/sts` 1.53.2 → 1.57.1
  - `github.com/aws/smithy-go` 1.28.11 → 1.31.2
- `pymdown-extensions` 13.1.2 → 14.0 (docs site build).

## [5.0.4] - 2026-11-30

SourceIdentity refuses whitespace-only claims, an `apigw` bracketed `aud` reaches conditions as its split values, and `required_claims` is documented precisely.

### Fixed

- A `{claim:…}` SourceIdentity whose claim is whitespace only, or a list of whitespace-only values, is refused as empty in every mode.
- An `apigw` bracketed `aud` reaches conditions, audit records and `{claim:aud}` SourceIdentity as its split values, as in `self` mode; a `none_of` on it still fails closed.

### Documentation

- `required_claims` documented as rejecting a missing, null or empty-string claim; an empty list or object still satisfies it.

## [5.0.3] - 2026-11-30

SourceIdentity refuses list claims holding only empty values, a documentation site with re-measured performance figures, and dependency bumps.

### Added

- Documentation site on GitHub Pages, built with Zensical.
- Measured speed figures on the docs homepage; `docs/PERFORMANCE.md` re-measured, with a committed memory benchmark and a per-mapping-regex worst case.

### Fixed

- A `{claim:…}` SourceIdentity whose list claim holds only empty or null values is refused as empty, in `self` and `apigw` modes.

### Dependencies

- **Go module bumps.**
  - `github.com/aws/aws-sdk-go-v2/service/s3` 1.116.2 → 1.117.0
  - `github.com/golang-jwt/jwt/v5` 5.3.1 → 5.4.0
- **CI action bumps.**
  - `github/codeql-action` (`init`/`autobuild`/`analyze`) 4.39.3 → 4.39.5
  - `sigstore/cosign-installer` 4.1.3 → 4.1.4

## [5.0.2] - 2026-11-28

ALB public-key fetch hardening against forged `kid` floods, a tag-auth 503 for transient role-tag reads, exact handling of large numeric claims, and AWS SDK bumps.

### Fixed

- `alb` public-key downloads are rate-limited per instance across `kid`s (burst 8, then one per 2s), so forged `kid`s can no longer force one outbound fetch per request. A `kid` that verified a token refreshes outside that budget. Any cached `kid` keeps its expired key for up to one more TTL on a transient or rate-limited refresh, but not after a 404/403.
- A tag-auth role tag read that fails on throttling, a server fault or the network answers `503 role_tags_unavailable` instead of `403 permission_denied`.
- A numeric claim at or above 2^53 is dropped from session tags and fails a `{claim:…}` SourceIdentity (also inside a list or object), instead of carrying a rounded neighbour.
- An `alb` lookup racing a failed fetch of the same `kid` returns the memoized failure instead of fetching again.
- An `alb` key failure memo at its 128-entry cap no longer wipes every other memo when an already-memoized `kid` fails again.
- An `alb` key or failure cache at its 128-entry cap prunes before clearing: the failure memo drops expired entries, and the key cache drops expired then live unverified keys, clearing only when every entry verified a token.
- An `alb` 404/403 key error reads "does not serve this kid" instead of "no longer serves", since a forged `kid` was never served.
- An `alb` key refetch that fails while its cached key is still served logs `jwks.alb_key.failure` at Warn.

### Dependencies

- **AWS SDK for Go v2 bumps.**
  - `github.com/aws/aws-sdk-go-v2` 1.48.0 → 1.48.2
  - `github.com/aws/aws-sdk-go-v2/config` 1.33.21 → 1.33.23
  - `github.com/aws/aws-sdk-go-v2/credentials` 1.21.3 → 1.21.5
  - `github.com/aws/aws-sdk-go-v2/service/dynamodb` 1.74.1 → 1.74.3
  - `github.com/aws/aws-sdk-go-v2/service/iam` 1.68.0 → 1.68.2
  - `github.com/aws/aws-sdk-go-v2/service/kms` 1.63.0 → 1.63.2
  - `github.com/aws/aws-sdk-go-v2/service/s3` 1.116.0 → 1.116.2
  - `github.com/aws/aws-sdk-go-v2/service/sts` 1.53.0 → 1.53.2
  - `github.com/aws/smithy-go` 1.28.10 → 1.28.11
  - transitive `aws/protocol/eventstream`, `feature/ec2/imds`, `internal/*`, `service/internal/*`, `signin`, `sso`, `ssooidc` bumps

### Tests

- Concurrent `alb` public-key lookups of one `kid` are tested to share a single fetch and return the key, and one caller's cancellation is tested not to fail it for the others.
- Audit redaction, the audit-write-failure deny error, the session tag key length cap and the literal condition caps are tested.
- Validator gates are tested: the delegated lifetime cap measured from `iat`, ALB `kid` and ES256-only checks, https-only JWKS and discovery URLs, token alg vs key type, the discovery body bound, the exact redirect cap and EC coordinate width.

## [5.0.1] - 2026-11-27

Fixes across the handler, ALB validator, config matching and cross-account spoke credential cache.

### Changed

- With `idp.enabled: false`, an omitted `durationSeconds` over a `session_duration` above 1h gets 1h through `AssumeRole` instead of 503.

### Fixed

- An `idp.signing_keys[].file` that is a named pipe is rejected instead of hanging key load.
- Two regional ARNs of the same multi-region key in `idp.signing_keys` are a load error instead of a 503 on every key load.
- Base64-encoded request bodies (`isBase64Encoded`) from Lambda URL, API Gateway and ALB are decoded instead of rejected as invalid JSON.
- A tag-auth role tag read failure is recorded as such in the audit `reason` instead of as a subject mismatch.
- Cross-account allow-list checks read one config snapshot, so a hot reload mid-check cannot mix `allowed_accounts` from one version with spoke settings from another.
- Lambda URL and API Gateway responses carry their own copy of the default headers, as ALB already did, instead of the shared map.
- A numeric claim at or above 2^53 no longer matches a condition or tag-auth pattern and fires a `none_of` veto, instead of matching a rounded neighbour.
- In `alb` mode a failed public-key lookup is memoized for 5s and concurrent lookups share one fetch, instead of one outbound request per request carrying an unknown `kid`.
- The `alb` extractor itself rejects a token when `alb_expected_signer` is unset, instead of relying on `Validate()` alone.
- Cached spoke credentials are keyed by account, `spoke_role_name` and `external_id`, so a reload that changes either assumes the new spoke role instead of reusing old credentials.
- The spoke credential cache holds one entry per account, so superseded credentials are replaced on the account's next lookup instead of kept for the process lifetime, and an assume that a reload overtakes is not cached.

### Documentation

- Architecture, request-pipeline, JWKS cache and IdP flow diagrams replace the Mermaid diagrams; all doc images live in `docs/img/`.

## [5.0.0] - 2026-11-25

Roles in a mapping can carry their own settings, `idp.only` routes every credential through the IdP, and `session_duration` sets the default session length.

**Breaking:** tag-auth no longer grants a role any mapping names (configs that logged `tag_auth_bypasses_mapping_scoping` on 4.0.0 are affected), and `tag_auth.transitive_session_tags` is removed (a true value fails to load; use `session_tags_transitive`).

### Added

- **Per-role settings** in `role_mappings` and `role_groups`: a `roles` item can override any entry setting except `subject` and `issuer`. A role object without a `role` key is a load error.
- **`idp.only`** (`AOW_IDP_ONLY`): issue every credential through the IdP, never `AssumeRole`. A reload that flips it logs `config.idp.only_changed`; one that leaves it without a startup-built IdP is rejected.
- **`session_duration`** per mapping, group defaults and role: the default length when the caller omits `durationSeconds`; `max_session_duration` stays the limit.
- **`docs/IAC.md`** and `docs/examples/iac/`: plan from pull requests, apply only from trusted runs.
- **`example-config.yaml`** shows per-role settings, `session_duration` and `idp.only`; per-issuer `tag_prefix` stays commented out so tag-auth keeps `aow/`.
- **Docs diagrams** for per-role precedence, authorization, conditions, IdP routing and IaC; existing SVGs redrawn and corrected.
- **`config.warning` code `unconditional_role_beside_conditioned`.**
- **`config.warning` code `role_override_shadowed`**: an earlier mapping granting the same role hides a later role object's settings.
- **`config.warning` code `role_arn_alias`**: one issuer grants the same IAM role under ARNs differing in path or case.

### Changed

- **Breaking: tag-auth never grants a role a mapping names** (matched by account and name, any path).
- **Faster config load and reload**: an overlay reload skips a redundant config copy and literal subjects are parsed once.
- **Audit stage `idp_unavailable`** replaces `duration` on `503 idp_signing_unavailable` refusals from the kill switch or a late-added `idp` block.
- **Audit `durationSeconds`** also appears on denies after duration resolution, as the effective value refused.
- **Audit deny `reason`** says when tag-auth was not consulted because a mapping names the role.

### Removed

- **Breaking: `tag_auth.transitive_session_tags` / `AOW_TAG_AUTH_TRANSITIVE_SESSION_TAGS`**: use `session_tags_transitive`; a true or unparseable value fails the load, `false` warns.
- **`config.warning` code `tag_auth_bypasses_mapping_scoping`**, obsolete now that tag-auth skips mapped roles.

### Fixed

- **`docs/ARCHITECTURE.md`**: core pipeline sequence diagram renders on GitHub again.
- **`condition_unknown_claim`** is no longer repeated per role when roles differ only in session-tag claims the condition does not name.
- **`unscoped_mapping_outranks_scoped`** fires only when the unscoped subject can match the scoped one, and checks every scoped grant.
- **`mappings_bound_to_default_issuer`** counts entry subjects, not the per-role settings each one expands to.
- **Boolean `AOW_` env values are no longer trimmed** on reload, so a padded value (`" true"`) is rejected on every path, as it already was at boot.

### Dependencies

- Go 1.27.3 → 1.27.4 (fixes `net/http` GO-2026-6859).
- **AWS SDK for Go v2 bumps.**
  - `github.com/aws/aws-sdk-go-v2` 1.47.5 → 1.48.0
  - `github.com/aws/aws-sdk-go-v2/config` 1.33.13 → 1.33.21
  - `github.com/aws/aws-sdk-go-v2/credentials` 1.20.13 → 1.21.3
  - `github.com/aws/aws-sdk-go-v2/service/dynamodb` 1.72.3 → 1.74.1
  - `github.com/aws/aws-sdk-go-v2/service/iam` 1.64.6 → 1.68.0
  - `github.com/aws/aws-sdk-go-v2/service/kms` 1.62.2 → 1.63.0
  - `github.com/aws/aws-sdk-go-v2/service/s3` 1.114.6 → 1.116.0
  - `github.com/aws/aws-sdk-go-v2/service/sts` 1.51.6 → 1.53.0
  - `github.com/aws/smithy-go` 1.28.7 → 1.28.10
  - transitive `aws/protocol/eventstream`, `feature/ec2/imds`, `internal/*`, `service/internal/*`, `signin`, `sso`, `ssooidc` bumps
- **Other module bumps.**
  - `golang.org/x/sync` 0.24.0 → 0.25.0
  - transitive `golang.org/x/sys` 0.49.0 → 0.50.0
  - transitive `golang.org/x/text` 0.43.0 → 0.44.0
  - transitive `github.com/spf13/pflag` 1.0.10 → 1.1.0
- **CI action bumps.**
  - `actions/setup-go` 7.0.0 → 7.1.0
  - `docker/login-action` 4.7.0 → 4.8.0
  - `github/codeql-action` (`init`/`autobuild`/`analyze`) 4.39.1 → 4.39.3
  - `sigstore/cosign-installer` 4.1.2 → 4.1.3

## [4.0.0] - 2026-11-02

Warden-as-IdP mode lifts the 1h role-chaining cap, and role mappings can live in a separate hot-reloaded file.

**Breaking:** config loading is stricter (unknown nested keys, conflicting mapping fields, out-of-range limits and invalid session tags now fail to load), `-config` no longer searches other paths or extensions, and the local server requires `jwt_validation.mode: self`. Run the new `validate` command against your config before upgrading.

### Added

- **IdP mode (`idp`, optional)**: the warden mints a KMS-signed OIDC token and exchanges it via unsigned `AssumeRoleWithWebIdentity`, lifting the 1h role-chaining cap. `/verify` routes a mapping through it when its `max_session_duration` is over 1h or it sets `idp_token`; no role list; over-1h requests it cannot serve get 503 `idp_signing_unavailable`, 403 `idp_not_permitted` or 400 `duration_exceeds_cap`. See `docs/IDP.md`.
- **Multi-region KMS keys** for `idp.signing_keys`: one issuer across regions, each signing with its local replica; replicas are confined to `idp.kms_allowed_regions`.
- **`idp.source_identity`** (default `{issuer}:{subject}`) sets the minted `aws:SourceIdentity`; inbound issuers rendering the same `{issuer}` (scheme or trailing-`/` twins) fail to load; a hash tail keeps distinct inputs distinct.
- **`config.idp.enabled_changed`** (Warn) logs each reload that flips the live `idp.enabled` kill switch of an IdP built at startup, counting a missing `idp` block as disabled (`blockPresent:false` marks a removal that flips it); the cold-start build never logs it.
- **IdP discovery and JWKS paths** answer 404 while `idp.enabled` is false, refresh config without waiting, and match `requestContext.path` on REST API (v1).
- **`validate` command** checks the merged config (overlay, mappings file, fragments) without starting a server; `-override URI=PATH` tests a local file in place of the `s3://` object the URI names, and `-offline` fails instead of fetching one.
- **`idp-export` command** writes the discovery and JWKS documents for S3/CloudFront hosting, with overlay and fragments applied.
- **`max_session_duration`** on a mapping bounds `durationSeconds` (15m–12h, default 1h); over 1h, like `idp_token`, needs an `idp` block.
- **Audit fields**: `action`, `tokenId`, `durationSeconds`, `requestedDurationSeconds`, `sessionNameSource`, `requestedSessionName`; new deny stages `duration`, `session_name`, `idp_mint`, `idp_exchange`.
- **13 IdP error codes**, documented in the README and `GITHUB_ACTIONS.md` retry tables.
- **`mappings_file`** loads hot-reloaded role mappings from a separate local or `s3://` file. See `docs/CONFIGURATION.md` § Split configuration.
- **`mappings_max_stale`** answers 503 `config_stale` once mappings are older than this (default 3x `config_reload_interval` for `s3://`).
- **`allow_session_name`** on a mapping lets callers name their STS session; otherwise a requested `sessionName` is ignored.
- **`s3_config_bucket_owner`** pins the expected owner on S3 config reads; required for `s3://` mappings and fragments; base-only.
- **`session_policy_bucket_owner`** pins the expected owner on session-policy S3 reads (base-only); startup warns (`policy.s3_owner_unpinned`) when a policy bucket is set without it.
- **Local dev server `-host` flag**, defaulting to `127.0.0.1` instead of all interfaces.
- **`max_config_bytes`** sets the size cap for config objects, fragments and session policies (default 1 MiB, max 64 MiB); base-only, so an overlay changing it (or either owner pin, `s3_config_bucket` or `s3_config_path`) is ignored with a warning.

### Changed

- **AssumeRole session-name fallback cleaning matches the audit record**: disallowed characters become `=` instead of `-`, and names over 64 chars get a hash suffix instead of keeping the last 64. Only reachable for a name that skipped boot/request validation.
- **Failed config refreshes back off exponentially** (up to 8x the interval), and requests no longer wait on an in-flight refresh unless mappings are past `mappings_max_stale` (max 5s). Stale mappings retry every 10s.
- **`/verify` accepts `durationSeconds` (900–3600) and `sessionName`**, like `aws-actions/configure-aws-credentials`.
- **The `s3_config_bucket` overlay uses a conditional GET** when `s3_config_bucket_owner` is set.
- **A mapping setting both `session_policy` and `session_policy_file`, or `allow_session_name` with `role_session_name`, fails to load** instead of silently ignoring one.
- **Stricter config loading**: unknown nested keys (e.g. a misspelled `conditions`, which silently made a grant unconditional), malformed role entries, duplicate `config_fragments` entries, `config_reload_interval` under 1s, `max_token_bytes` over 16384 (the handler never accepted a longer token), and session tags STS would refuse (`aws:` prefix, case-insensitive duplicates, over 50) fail to load; unknown top-level keys only warn.
- **The wildcard guard rejects every match-everything pattern** (`.*.*`, `(?s).*`, `[\s\S]*`, `(.*)`, …), not just `.*` and `.+`.
- **A fragment's `default_issuer` binds only that fragment's own mappings.**
- **Unauthenticated (extract-stage) denies are always batched to the audit bucket**, so junk tokens cannot throttle the synchronous audit writes allows depend on.
- **Stale requests fail fast once a refresh has failed** instead of waiting up to 5s each.
- **`-config` loads exactly the named file, or the single `config.{yaml,yml,json,toml}` in a named directory** (new `CONFIG_FILE`), and fails if it is missing, ambiguous or unsupported, instead of searching `/etc/aws-oidc-warden/` and other extensions.
- **The local server refuses to start unless `jwt_validation.mode` is `self`** instead of ignoring the mode.
- **Audit S3 keys are partitioned by UTC date**, not the host's local time.
- **Request bodies are capped at ~40 KiB**, derived from the token and role limits, instead of 1 MiB.
- **JWKS cache entries carry a hash of the issuer's `jwks_uri` override**, so deployments sharing a cache table with different overrides no longer share keys; failed fetches are remembered for 5s and the discovered `jwks_uri` expires with the cache TTL.
- **Outbound JWKS/discovery fetches check every address actually dialed** and also block CGNAT, benchmarking, documentation and reserved ranges.
- **Tag-auth caches IAM `NoSuchEntity` for 30s** per role, so unknown role names cannot burn the IAM quota.
- **Audit `sessionTagKeys` lists the tags actually attached**, and a dropped tag warns once per request.
- **Hot-path performance**: literal subjects and conditions skip regex, non-one-pass subject patterns are owner-bucketed, unchanged config refreshes skip the rebuild, audit gzip writers are pooled, the issuer peek allocates less, the key memo no longer allocates, session tags are built once per request, session policy JSON is validated without decoding, concurrent spoke `AssumeRole` calls per account are coalesced, and the STS caller identity is warmed at cold start.

### Fixed

- **A config reload can no longer switch `jwt_validation.mode`**: the cold-start mode is kept (warns `config.jwt_validation.reload_ignored`) and the reload re-validated against it, so an overlay setting `mode: self` with an empty `alb_expected_signer` no longer disables the ALB signer check. Predates this release.
- **alb mode with other than one issuer is rejected by config validation** (cold start and reload) instead of a reload being applied and denying every ALB request.
- **The adapter startup check, delegated-mode warning and JWKS warm-up read `jwt_validation.mode` with the overlay applied**, matching the claims extractor; an overlay switching the mode no longer passes the check on the wrong binary.
- **STS responses missing the access key, secret or session token are rejected** on every AssumeRole path; a partial spoke response previously crashed the request.
- **SSRF guard blocks Teredo (`2001::/32`), 6to4 (`2002::/16`) and local-use NAT64 (`64:ff9b:1::/48`)**, IPv6 forms that can carry an internal IPv4 destination.
- **SSRF guard blocks SIIT-translated (`::ffff:0:0:0/96`) and deprecated site-local (`fec0::/10`) IPv6.**
- **`idp.paths` rejects a JWKS/discovery path that shadows `/verify`** in any case or at any depth (`/prod/verify`), which previously passed validation but broke credential issuance.
- **`s3://` entries in `config_fragments` are fetched** instead of failing every refresh.
- **The local dev server caps request bodies, sets read timeouts** and serves only its known paths.
- **Remote `mappings_file` and fragment URIs must use lowercase `s3://`**; `S3://` skipped the owner and staleness checks.
- **Config objects and S3 session policies over `max_config_bytes` are rejected** instead of silently truncated.
- **A `cross_account` refusal during role exchange** returns 403 `permission_denied`, audited at stage `account_check`.
- **ALB responses set `multiValueHeaders`**, so credential and error responses keep `Content-Type` and security headers on multi-value target groups.
- **Patterns that close the auto-anchor group early (`main)|(x`) are rejected**; they escaped `^(?:…)$` and matched unanchored.
- **A newline in a claim value no longer slips past a `none_of` veto.**
- **ALB mode honors `jwt_leeway`**, and the ALB adapter picks the token source from `jwt_validation.mode`, so self mode behind an ALB OIDC action works.
- **EC JWKS keys must match the token's curve.**
- **Issuer routing reads only the exact `iss` key**; `ISS`, `Iss` or `iſs` no longer route a token to a trusted issuer's JWKS fetch.
- **A GitHub claim sent as a number or bool (e.g. `run_id`) no longer rejects the token**; the log-only typed fields are copied as text instead of JSON-decoded into strings.
- **JWKS warm-up and fetches honor the caller's deadline**; issuers warm concurrently, and the JWKS, STS caller-identity and IdP key warm-ups run in parallel, so a hung dependency no longer stalls cold start.
- **Session policies read from S3 are fully read before their request context is cancelled**; large objects could truncate.
- **The audit batch no longer grows without bound or blocks requests during an S3 outage**; past 5000 records the oldest are dropped (`audit.batch.dropped`).
- **The local dev server drains in-flight requests on shutdown** and bounds write time and header size.
- **The local dev server exits on an invalid flag** instead of continuing; an invalid `-log-level` fell back to `info`.
- **The default config search (`/etc/aws-oidc-warden/`, then `CONFIG_PATH`) fails on two yaml/yml/json/toml candidates or only an unsupported one**, as `-config` and `validate` do, instead of silently loading the first of viper's extensions.
- **A zero-byte config overlay, `mappings_file` or `config_fragments` entry fails the refresh and keeps the last good config** (startup fails at cold start), pinned or not; a comment-only overlay still resets to the base. An unpinned empty read no longer surfaces as S3's `InvalidRange`.
- **An IdP mint failure's audit `reason` names its cause** (subject invalid, token too large, source identity rejected, keys unavailable, signing failed) instead of a generic "token minting failed".
- **`HEAD` on an IdP document path never carries a body**, including its 404 and 503 errors.
- **The wildcard guard no longer rejects patterns that only look universal**, such as `.*^` or `$.*`, which match only the empty string.
- **A key-rotation refetch skipped by the 5s JWKS failure cooldown no longer spends that `kid`'s 60s refetch slot**, so its tokens validate once the issuer recovers.

### Removed

- Unused `RefreshClients` (and its `aws.clients.refresh.*` events), `AwsConsumer.GetRole`, `cache.WithAWSConfig`/`WithDynamoDBAWSConfig`, s3logger `WriteSingleLog`/`LoggerInterface`, and the unread JWK `x5c`/`x5u` fields.

### Dependencies

- **Go toolchain** 1.27.1 → 1.27.3 (`go` directive in `go.mod`), fixing 10 standard-library vulnerabilities (GO-2026-6603 to GO-2026-6617, GO-2026-6809).
- **AWS SDK for Go v2 bumps.**
  - `github.com/aws/aws-sdk-go-v2` 1.47.1 → 1.47.5
  - `github.com/aws/aws-sdk-go-v2/config` 1.33.6 → 1.33.13
  - `github.com/aws/aws-sdk-go-v2/credentials` 1.20.6 → 1.20.13
  - `github.com/aws/aws-sdk-go-v2/service/dynamodb` 1.69.1 → 1.72.3
  - `github.com/aws/aws-sdk-go-v2/service/iam` 1.64.1 → 1.64.6
  - `github.com/aws/aws-sdk-go-v2/service/kms` 1.62.2 (new)
  - `github.com/aws/aws-sdk-go-v2/service/s3` 1.113.4 → 1.114.6
  - `github.com/aws/aws-sdk-go-v2/service/sts` 1.51.1 → 1.51.6
  - `github.com/aws/smithy-go` 1.28.2 → 1.28.7
  - transitive `aws/protocol/eventstream`, `feature/ec2/imds`, `internal/*`, `service/internal/*`, `signin`, `sso`, `ssooidc` bumps
- `golang.org/x/sync` 0.23.0 → 0.24.0; transitive `golang.org/x/sys` 0.48.0 → 0.49.0, `golang.org/x/text` 0.42.0 → 0.43.0, `go.yaml.in/yaml/v3` 3.0.5 → 3.0.6.
- CI action bumps: `github/codeql-action` (`init`/`autobuild`/`analyze`) 4.38.1 → 4.39.1, `docker/login-action` 4.6.0 → 4.7.0, `goreleaser/goreleaser-action` 7.2.3 → 7.3.0, `securego/gosec` 2.29.0 → 2.30.0.

### Documentation

- `docs/IDP.md` setup guide, plus IdP references in `CONFIGURATION.md`, `ARCHITECTURE.md` and `example-config.yaml`.
- `docs/examples/split-config/`: annotated service and mappings files with per-caller outcomes.
- `GITHUB_ACTIONS.md`: the composite action gains `duration-seconds` and `session-name` inputs.
- `example-config.yaml` moved to `docs/examples/`; the split-config and cross-account examples are production-shaped.
- `docs/examples/multi-region/` and `ARCHITECTURE.md` § Multi-region: shared config, per-region resources via `AOW_*` env.

### Tests

- Removed mock-only, getter and always-skipped tests; table-driven the fragment base-only key rejections; merged the provider test files.
- Stale-config and JWKS warm-up tests use a fake clock (`config.WithClock`) and `testing/synctest` instead of sleeping (~15s faster).
- `make test` runs with `-race`; new `make fuzz` target.
- Fuzz targets for `isUniversal` soundness, index vs linear-scan authorization, fragment key allow-listing and issuer peeking.

## [3.5.2] - 2026-09-26

### Fixed

- **A role ARN that is not an IAM role returns `400 invalid_request`**, not a retryable `500 assume_role_failed`.
- **ALB: an oversized `x-amzn-oidc-data` header returns `400 invalid_request`**, not `400 internal_error`.
- **`audit_required` with no audit sink (`make run` with `log_to_s3` set) logs `audit.write.failure`** alongside the existing `500 audit_write_failed`.

### Documentation

- **`ARCHITECTURE.md` Required IAM Permissions** covers every bucket: the audit bucket needs `s3:PutObject` and `s3:PutObjectTagging`; adds the config bucket (`s3:GetObject`) and S3 cache bucket; drops unused `s3:PutObject` on session policies.
- **`500 policy_error` and `500 audit_write_failed` are deterministic, not retryable.** `GITHUB_ACTIONS.md` failover examples (JS, `curl`, composite action) stop on these `errorCode`s; a persistent `assume_role_failed` with `stsErrorCode = MalformedPolicyDocument` is non-transient.
- README quick-start and `SESSION_TAGGING.md` example check `res.ok` and show status and `errorCode` on refusal.
- `README.md` troubleshooting names `s3:PutObjectTagging` and the no-sink case; `GITHUB_ACTIONS.md` `400 invalid_request` lists the same causes; `github-script@v9` needs Actions Runner v2.327.1+.

## [3.5.1] - 2026-09-26

### Dependencies

- **Go toolchain** 1.26.7 → 1.27.1 (`go` directive in `go.mod`).
- golangci-lint (CI) 2.12.2 → 2.14.0.
- **AWS SDK for Go v2 patch bumps.** No API changes.
  - `github.com/aws/aws-lambda-go` 1.55.0 → 1.55.1
  - `github.com/aws/aws-sdk-go-v2` 1.47.0 → 1.47.1
  - `github.com/aws/aws-sdk-go-v2/config` 1.33.5 → 1.33.6
  - `github.com/aws/aws-sdk-go-v2/credentials` 1.20.5 → 1.20.6
  - `github.com/aws/aws-sdk-go-v2/service/dynamodb` 1.69.0 → 1.69.1
  - `github.com/aws/aws-sdk-go-v2/service/iam` 1.64.0 → 1.64.1
  - `github.com/aws/aws-sdk-go-v2/service/s3` 1.113.1 → 1.113.4
  - `github.com/aws/aws-sdk-go-v2/service/sts` 1.51.0 → 1.51.1
  - `github.com/aws/smithy-go` 1.28.1 → 1.28.2
  - transitive `feature/ec2/imds`, `internal/*`, `service/internal/*`, `signin`, `sso`, `ssooidc` patch bumps

### Documentation

- **Fixed every `github-script` example** (README, `GITHUB_ACTIONS.md`, `SESSION_TAGGING.md`): removed the `require('@actions/core')` line that caused `SyntaxError`; moved to `actions/github-script@v9`.
- Status-code tables in README and `GITHUB_ACTIONS.md` list `400 invalid_request`, `500 policy_error`, `500 audit_write_failed`.
- `MULTI_ISSUER.md`: `claim_mappings.subject` may target `sub`; `ARCHITECTURE.md`: `TokenValidatorInterface.Validate` takes a `context.Context`.

## [3.5.0] - 2026-09-25

### Added

- **Structured, typed log events (`internal/logevent`) replace ad hoc `slog` calls.** Every line carries `eventType`, `eventCategory` and `outcome`; see [docs/LOGGING.md](docs/LOGGING.md#event-catalog).

  - `service`, `version`, `adapter`, `schemaVersion` appear on every line.
  - `requestId`, `frontendRequestId`, `sourceIp`, `sourceIpFrom` reach every line of a request, including `internal/validator`, `internal/cache`, `internal/aws`.
  - New `sts.assume_role.success` (Info) logs `roleArn`, `durationMs`, `assumedRoleId`.
  - `docs_sync_test.go` in `internal/logevent` fails CI if a registered event lacks a `docs/LOGGING.md` catalog row.
  - `forbidigo` bans direct `slog` calls outside `internal/logevent` and tests.

### Changed

- **Client-caused denials log at Warn, never Error.** `authz.decision` with `outcome = "deny"` and `request.rejected` are Warn; Error is for server-side faults.
- **Exactly one terminal log line per request:** `authz.decision` or `request.rejected`; `request.response` is a separate Debug line.
- **`msg` text changed on every migrated line; query on `eventType` instead.**
- **Role ARNs are logged as `roleArn`, never `role`** (pipeline `request` group, `unscoped_mapping_outranks_scoped` / `tag_auth_bypasses_mapping_scoping` warnings).
- **`handler.NewBootstrap(adapter string)`** takes the frontend adapter name.
- **`aws.BuildSessionTags(ctx, rawClaims, tagSpec)`** takes a `context.Context` first.
- `internal/cache`, `internal/validator`, `internal/aws` and `internal/s3logger` I/O paths are context-aware.

### Fixed

- **Unbounded log buffer in warm Lambda containers.** Logs now go to stdout (CloudWatch) only; S3 keeps the audit record.
- **Buffered audit records lost at container shutdown.** Lambda mains use `lambda.WithEnableSIGTERM(bootstrap.Cleanup)` to flush the batch; best-effort (~500 ms), `audit_required` remains the durable path.

## [3.4.1] - 2026-09-18

Maintenance release: dependency updates only. Nothing to do on upgrade.

### Changed

- **Dependency updates.**

  - `github.com/aws/aws-sdk-go-v2/config` 1.33.4 → 1.33.5
  - `github.com/aws/aws-sdk-go-v2/credentials` 1.20.4 → 1.20.5
  - `github.com/aws/aws-sdk-go-v2/service/dynamodb` 1.66.0 → 1.69.0
  - `github.com/aws/aws-sdk-go-v2/service/iam` 1.62.0 → 1.64.0
  - `github.com/aws/aws-sdk-go-v2/service/s3` 1.110.0 → 1.113.1
  - `github.com/aws/aws-sdk-go-v2/service/sts` 1.50.0 → 1.51.0
  - `golang.org/x/sync` 0.22.0 → 0.23.0
  - `golang.org/x/sys` 0.47.0 → 0.48.0 (indirect)
  - `golang.org/x/text` 0.41.0 → 0.42.0 (indirect)
  - Transitive AWS SDK modules: `service/internal/checksum` 1.11.1 → 1.11.3, `service/internal/endpoint-discovery` 1.13.1 → 1.13.3, `service/internal/s3shared` 1.20.1 → 1.20.3

## [3.4.0] - 2026-09-11

### Added

- **`issuers[].tag_prefix` sets a per-issuer tag-auth tag namespace**, overriding global `tag_auth.tag_prefix` (default `aow/`; `AOW_TAG_AUTH_TAG_PREFIX`). A prefix outside `[A-Za-z0-9_.:/=+@-]{1,64}` is a boot-time error. See [docs/TAG_BASED_AUTHORIZATION.md § Per-issuer tag prefixes](docs/TAG_BASED_AUTHORIZATION.md#per-issuer-tag-prefixes).

### Removed

- **All infrastructure-as-code left this repo:** `deploy/` (OpenTofu module, CloudFormation quick-start, `build.sh`, deployment guide) and `docs/examples/cross-account/member-account-roles.yaml`.

  **Migrating:** the application is unchanged. Deployment requirements are in [docs/ARCHITECTURE.md § Infrastructure as code](docs/ARCHITECTURE.md#infrastructure-as-code). Keep your own copy of the OpenTofu module (see git history). [docs/examples/cross-account/README.md](docs/examples/cross-account/README.md) now carries every trust policy, permissions policy, role path and `aow/*` tag inline.

## [3.3.0] - 2026-09-09

### Added

- **`role_mappings[].session_tags` (and `role_groups[].defaults.session_tags`) attach extra STS session tags to the roles that mapping grants.** Additive only: a key the issuer already defines is rejected by `Validate()` at boot.

### Changed

- **STS `AccessDenied` returns `403 assume_role_denied`, not `500 assume_role_failed`.** Throttling, expired credentials and policy-document faults stay retryable 500. Clients branching on status must update: a trust-policy refusal is not retryable.
- The `Error assuming role` log line carries `stsErrorCode`.
- **CI integration moved to [docs/GITHUB_ACTIONS.md](docs/GITHUB_ACTIONS.md); the README is now an overview** with one minimal snippet. The new document has the request/response contract, retry column per status, `github-script` and `curl` variants, failover, composite action, and a GitLab example. Security material stays in the README; no document renamed.
- **Documented a resilient two-region deployment** in `deploy/README.md` (**Multi-region deployment (resilience)**). It uses two independent stacks with caller failover and one shared region-free `aws-oidc-warden-exec` role. Per-region `name_prefix`, audit-bucket layout, revocation and IAM quotas are covered there.
- **Multi-region failover for callers, in shell and JavaScript** ([docs/GITHUB_ACTIONS.md](docs/GITHUB_ACTIONS.md#multi-region-failover)): one token reused, `400`/`401`/`403` final, only unreachable or transient failures fail over. `curl` abandons a blackholed region in about two seconds; `fetch` with `AbortSignal.timeout` spends the full budget.
- **`docs/GITHUB_ACTIONS.md` gained "Ship it as a composite action"**: a complete `action.yml` owning endpoints, failover, retry predicate and timeouts. The action sees the OIDC token, so protect its repository.
- **The `apigw` invoke restriction is a prominent warning** in `deploy/README.md`: `lambda:InvokeFunction` is equivalent to credential minting, since the application rejects only empty claims. It lists what never to grant and a `get-policy` audit command.
- **Documentation restructured for readability and accuracy** across `README.md`, `docs/ARCHITECTURE.md` (removed the nonexistent Dockerfile and duplicate Terraform), `docs/LOGGING.md` (incl. `log_level` callout: `AOW_LOG_LEVEL` is never wired to the running handler), `docs/CONFIGURATION.md`, `docs/TOKEN_VALIDATION.md`, `docs/TAG_BASED_AUTHORIZATION.md` and `docs/SESSION_TAGGING.md`; no file renamed. `deploy/README.md` lists the `config.yaml`-only features: `role_groups`, list-valued `subject`, boolean condition groups, `role_mappings[].session_tags`.
- **Dependencies: `smithy-go` promoted to a direct requirement, `testify` 1.11.1 → 1.12.1.** `github.com/aws/smithy-go` is imported directly by `internal/aws/stserr.go`.

## [3.2.0] - 2026-09-03

### Added

- **`role_mappings[].subject` accepts a list of patterns.** Elements are OR'd and validated alone; empty, bare `.*`/`.+` or repeated elements fail to load.

### Fixed

- **`compileAnchoredSubject` lacked an empty-pattern guard**, so `subject: ["", "org/repo"]` compiled `""` to `^(?:)$`. The guard now lives in the compile helper.

## [3.1.0] - 2026-08-31

### Fixed

- **A remote config overlay that failed validation left `role_mappings` half-merged while the old authorization index kept serving.** `MergeBytes` now merges into a copy and swaps it in only after `Validate()` succeeds.

### Changed

- One authorization traversal per request instead of three: `Config.Authorize` returns a `Decision` (2000 mappings: 1556 ns to 514 ns).
- `Validate()` compiles each distinct anchored pattern once (5000 mappings: 76.6 ms to 20.7 ms).
- `parseECKey` uses `ecdsa.ParseUncompressedPublicKey`; keys with stripped leading zeros are still accepted.
- Go directive raised to 1.26.7.
- `MergeBytes` slice clears are driven by a `clearOnDeclare` table, guarded by a reflection test.
- A merge that drops a `config_fragment_checksums` pin for a still-listed fragment logs `WARN`.
- Behavior-preserving deduplication across `internal/handler`, `internal/cache`, `internal/config` and `internal/aws`; no exported or config change.
- DynamoDB and S3 cache backends emit the `Evicting LRU cache item` debug line on local-tier eviction.
- S3 cache AWS-config load failure logs `Failed to load AWS config for S3 cache`.

### Removed

- Unused `AwsConsumer.RoleHasTag` and its test.

### Documentation

- `docs/PERFORMANCE.md` records measured scale behaviour and Lambda memory sizing.
- **`docs/CONFIGURATION.md` wrongly called `role_mappings: null` in an overlay deny-all.** Revoking all grants needs both `role_mappings: null` and `role_groups: null`.
- Documented that `role_sets` merge by name and an overlay cannot narrow or delete one.
- Documented that restating `config_fragment_checksums` unpins omitted fragments and a rejected overlay is never partially applied.

### Tests

- Fixed four misnamed or non-failing cases in `TestMergeBytesDeclaredSlicesReplaceRatherThanIndexMerge`.
- Added `internal/config/scale_bench_test.go` benchmarks.
- Tests needing transitive tags use top-level `session_tags_transitive`.
- Added `TestMergeBytesFragmentChecksumsReplaceWholesale`, `TestLostFragmentPins` and `TestMergeBytesRoleSetsMergeByKey`.
- Added tag-auth fallback tests `TestProcessRequest_TagAuthReadFailureDenies` and `TestProcessRequest_TagAuthAuditRecordsMatchedVia`.

## [3.0.2] - 2026-08-28

### Security

- **A remote config overlay merged `role_mappings` by slice index, so an entry omitting `roles` inherited the displaced mapping's roles (and `conditions`).** A declared slice now replaces wholesale, so an overlay relying on the old merge fails to load. See [docs/CONFIGURATION.md](docs/CONFIGURATION.md#overlay-merge-semantics).

## [3.0.1] - 2026-08-28

### Security

- **`apigw` mode: a `none_of` deny-list never fired on list- or object-valued claims, authorizing the caller it should refuse.** Such claims are now undecidable under negation, so the veto fires; a scalar claim shaped like `[x]` also vetoes.
- **Known limitation: positive conditions on list-valued claims still diverge.** `conditions: {groups: "deployers"}` grants in `self` but denies in `apigw` (fail-closed). Use `self`/`alb` mode or a scalar claim behind an API Gateway JWT Authorizer.

### Fixed

- **An integral claim above 2^53 rendered in scientific notation, so conditions written in decimal could not match.** `utils.FormatClaimValue` now renders every finite integral `float64` with `strconv.FormatFloat(f, 'f', -1, 64)`. Distinct integers above 2^53 can still collide in `float64`.

### Changed

- Internal comment cleanup; no behavior change.

## [3.0.0] - 2026-08-26

Conditions become claim-native: every `conditions:` key names the claim it checks, for any issuer, takes one pattern or a list, and `all_of`/`any_of`/`none_of` compose them. The top level stays an implicit AND.

**Breaking:** `branch` is removed in favor of `ref`, `actor_matches` of `actor`, and `environment` of `runner_environment`. Rename the keys; an unrenamed `branch:`/`actor_matches:` stops authorizing (fail-open inside `none_of`) and logs a startup warning. An unrenamed `environment:` silently checks the deployment-environment claim. The `aow/environment` role tag follows the rename. See [docs/MIGRATION_V3.md](docs/MIGRATION_V3.md).

### Added

- **Condition keys are claim names, for every issuer.** Named fields (`ref`, `ref_type`, `event_name`, `workflow_ref`) are sugar over the same generic path.
- **Every condition value accepts a list of alternatives.** Patterns for one claim are OR-ed, separate claims AND-ed; a list-valued claim matches when any element matches.
- **`all_of`, `any_of` and `none_of` in `conditions`.** Groups nest, evaluate without per-request allocation, and `none_of` is exact negation; existing configs keep their meaning.
- **Load-time guards on condition complexity.** `Validate()` rejects empty groups, members gating nothing, and blocks compiling to no predicate; nesting is capped at 5 levels and 64 nodes, and errors name the node path.
- **Tag-based authorization can constrain any claim: `aow/claim.<name>`.** It narrows but never grants, compares the claim value (case-sensitive name, list claims match any element), and leaves existing roles unaffected.

### Fixed

- **A condition on a list-valued claim could never match.** A list claim now matches when any string element matches.
- **A `none_of` veto on a mixed-case claim never fired.** Claim lookup is now collision-first, then exact, then case-folded; ambiguous case collisions deny the whole mapping.
- **A hot reload could split one request across two config generations.** `ExtractionInput.Config` now carries the request's pinned config to every extractor.
- **A hot reload could hand a request another config's issuer registry.** Registry and provenance are now published as one atomic snapshot.
- **A condition on a bool or numeric claim is decided on its value in both directions.** `none_of: [{email_verified: "false"}]` now vetoes the JSON bool `false`; objects and object-bearing lists veto, absent claims stay excluded. Behavior change: a positive condition on a bool or numeric claim that never matched now matches, so review non-GitHub `conditions:` on such claims.
- **`claim_mappings` was validated on the wrong side.** `claim_mappings.subject` may no longer target `iss`, `aud`, `exp`, `nbf` or `iat`; `sub` stays allowed.
- **Log lines for non-GitHub issuers showed four empty GitHub fields.** Logs always carry `subject` and add GitHub fields only when populated; the deny reason is now provider-neutral.
- **A non-GitHub audit record omitted deciding claims.** It now carries every claim the issuer's `claim_mappings`, `required_claims`, `session_tags` and conditions reference; `provider: github` is unchanged.
- **BREAKING: `config_fragment_checksums` is a list of `{uri, checksum}` entries**, because as a map no real fragment path could be pinned. `Validate()` rejects a pin whose `uri` matches no `config_fragments` entry.
- **A `role_sets` name containing an upper-case letter could not be referenced.** References now resolve exact-first, then case-folded.
- **Documented `session_tags` keys as lower-case-only**, matching loader behavior; no code change.
- **Documentation corrected against v3 behaviour.** `TestDocumentedYAMLLoadsAndValidates` now also covers `docs/examples/` and no longer skips blocks with unknown keys.
- **A second line-by-line documentation pass.** Fixed `docs/MIGRATION_V2.md`, `README.md`, `docs/MIGRATION_V3.md`, `docs/CONFIGURATION.md`, `docs/LOGGING.md`, `docs/ARCHITECTURE.md`, the `CLAUDE.md` files, `example-config.yaml` and a `internal/cache/dynamodb.go` comment.
- **`utils.RedactToken` panicked on negative or overflowing counts.** Counts are now clamped, and `internal/utils` coverage is 100%.
- **`example-config.yaml` no longer emits an unscoped-grant warning at boot.**
- **The `internal/config` suite passed only in declaration order.** Leaked `CONFIG_NAME` and viper state made two `none_of` guards pass vacuously; the suite now passes under `-shuffle`.

### Changed

- **BREAKING: `branch`, `actor_matches` and `environment` are removed; `environment` now checks the deployment-environment claim.** Rename `branch:` → `ref:`, `actor_matches:` → `actor:`, `environment:` → `runner_environment:`; stale keys deny. See [docs/MIGRATION_V3.md](docs/MIGRATION_V3.md).
- **A condition key naming a claim GitHub does not issue warns at load** (`provider: github` only; advisory).
- **An empty condition pattern (`ref: ""`, `ref: []`) is rejected at load.**
- **A condition key naming no claim is rejected, and compile errors are deterministic** (sorted order).
- **`all_of`, `any_of`, `none_of` and `claims` are reserved keys under `conditions:`.** `claims:` keys are always raw claim names.
- **BREAKING: the `aow/environment` role tag checks the deployment-environment claim and `aow/runner-environment` the runner type.** Retag roles still using `aow/environment: github-hosted` as `aow/runner-environment`; list them with `aws resourcegroupstaggingapi get-resources --tag-filters Key=aow/environment`.
- **A condition key with no value is rejected**, as is `conditions:` with nothing under it; omit the key for an unconditional mapping.
- **A typo inside a `none_of` warns in stronger terms**; `docs/CONFIGURATION.md` documents that a two-key `none_of` member is a negated AND.
- **The condition engine moved to `internal/config/condition.go`.** No behavior change.
- **Code cleanup and multi-issuer tests.** Fixed stale doc comments and `TODO`s, replaced `context.TODO()` with `context.Background()`, added `IssuerSessionTags` and provider-rule tests, and consolidated `internal/` tests into fewer files.
- **Dependencies updated, and `mapstructure` promoted to a direct requirement.**
  - `aws-sdk-go-v2` 1.43.5 → 1.43.7
  - `config` 1.32.36 → 1.32.38
  - `credentials` 1.19.35 → 1.19.37
  - `dynamodb` 1.63.2 → 1.63.4
  - `iam` 1.59.0 → 1.59.2
  - `s3` 1.107.1 → 1.107.3
  - `sts` 1.45.5 → 1.45.7
  - `smithy-go` 1.27.7 → 1.28.0
  - `github.com/go-viper/mapstructure/v2` moved from indirect to direct

## [2.4.1] - 2026-08-22

Follow-up to the 2.4.0 audit hardening, fixing defects in the audit path.

### Added

- **A boot warning when `tag_auth` can bypass a mapping's scoping.** `Validate()` warns per role whose mapping `session_policy` or `role_session_name` does not apply to tag-authorized sessions.

### Fixed

- **A hot reload enabling `log_to_s3` + `log_bucket` bricked credential issuance until cold start.** `WriteRecord` now builds the S3 client on demand.
- **Boolean `AOW_` environment variables parsed differently at boot and on reload.** Both paths use `strconv.ParseBool`; an unparseable value warns and keeps the current value. Covers `log_to_s3`, `log_claim_values`, `audit_required`, `allow_insecure_issuers`, `session_tags_transitive`, `cache.s3_cleanup`, `tag_auth.enabled`, `tag_auth.transitive_session_tags` and `cross_account.enabled`.
- **The ALB adapter read no request header on a multi-value target group.** It now reads `multiValueHeaders` too, folding repeated values on `", "`.
- **Header lookups picked a random value when the same header arrived in different cases.** The exact canonical key now wins, else the lexicographically smallest variant.
- **The deny `reason` ignored `log_claim_values`.** Error-derived reasons are replaced with a claim-free summary when the gate is off.
- **A claim alias could overwrite a different claim in the audit record.** The alias applies only when the target name is not already emitted.
- **The batch-flush timer never started when S3 logging was enabled by hot reload.**
- **Best-effort S3 write paths gated on the boot config.** `WriteLogToS3` and `WriteSingleLog` now read the live config.
- **The enforced audit write ran on the logger's background context.** It now uses the request's context.
- **S3 object tags were not URL-encoded.** The tagging string is now `url.Values`-encoded.
- **`FormatClaimValue` rendered 2^53 in scientific notation.** The exact-integer guard now includes 2^53.

## [2.4.0] - 2026-08-21

Audit and observability hardening: durable S3 audit trail on by default, requester and source IP in every record, machine-queryable decision log line.

### Added

- **`claims` in the durable audit record.** Identifying claims on allow and deny, gated by `log_claim_values`; GitHub reports `repository`/`repository_id` as `repo`/`repo_id`. See [docs/LOGGING.md](docs/LOGGING.md).
- **Top-level `session_tags_transitive`** (env `AOW_SESSION_TAGS_TRANSITIVE`). Replaces the deprecated `tag_auth.transitive_session_tags`; recommended, since tags otherwise drop on role chaining. See [docs/TAG_BASED_AUTHORIZATION.md](docs/TAG_BASED_AUTHORIZATION.md#role-chaining--transitive-session-tags).
- **`sourceIp` and `sourceIpFrom` on the audit record.** `sourceIpFrom` is `frontend` or `x-forwarded-for` (ALB); authorization never uses the IP. See [Source IP trust model](docs/LOGGING.md#source-ip-trust-model).
- **`frontendRequestId` on the decision log line and audit record.** Join key to API Gateway access logs; absent on ALB.
- **`Config.AuditEnforced()`.** Audit enforcement is derived per config snapshot, so enabling `log_to_s3` + `log_bucket` by hot reload engages fail-closed without restart.
- **Per-mapping `role_session_name`.** `role_mappings[].role_session_name` and `role_groups[].defaults.role_session_name` override the global value. See [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
- **`sessionName` on the audit record and decision log line.** Not suppressed by `log_claim_values=false`.

### Changed

- **`audit_required` now defaults to `true`.** Takes effect only with `log_to_s3=true` + `log_bucket`; otherwise a boot warning. Set `audit_required: false` to opt out.

  **Behavior change on upgrade.** Deployments with `log_to_s3` + `log_bucket` move to fail-closed: a failed audit write returns `ErrAuditWriteFailed` (HTTP 500). Before upgrading, confirm the Lambda role has `s3:PutObject` and `s3:PutObjectTagging` on `log_bucket` and alert on `errorCode=audit_write_failed`.

  **OpenTofu.** The module provisions the audit-log bucket when `enable_s3_logs || audit_required`, so `tofu apply` creates it unless `audit_required = false`. See [deploy/README.md](deploy/README.md).

- **`log_claim_values` now defaults to `true`.** Logs and audit records carry canonical subject, `jwtSub`, audience, session-tag values and `claims`.

  **Privacy note.** YAML/env deployments that never set it will record identifying values (GitHub `actor` plus `sourceIp`). Review retention and access, or set `log_claim_values: false`. OpenTofu deployments are unaffected.

- **`requestId` is now the Lambda invocation UUID in every frontend mode.** The frontend's own ID moves to `frontendRequestId`.
- **Decision log line no longer duplicates `sourceIp`, `sourceIpFrom`, `frontendRequestId`.**
- **Decision log line omits empty attributes.** Timings are millisecond integers `validationMs`/`totalMs`/`durationMs`.
- **`role_session_name` is validated at boot.** `Validate()` rejects values outside STS's 2-64 characters of `[\w+=,.@-]`.

  **Behavior change on upgrade.** A global name with a space or `/` previously booted with the character stripped and now refuses to boot; fix it first. Hot reload keeps the last-good config. The runtime sanitizer now substitutes `-` instead of deleting, and warns on truncation.

### Fixed

- **`audit_required` disabled itself permanently.** `Validate()` no longer mutates it; enforcement comes from `AuditEnforced()`.
- **Audit-log writes failed with `AccessDenied` in both deployment templates.** Both now grant `s3:PutObject` and `s3:PutObjectTagging`.
- **ALB logged the target-group ARN as `sourceIp`.** Every frontend now logs a validated IP or nothing; ALB uses the rightmost `X-Forwarded-For` hop.
- **Durable S3 audit record carried no source IP.**
- **Lambda URL logged `rawPath` instead of `path`.**
- **`requestMeta` minted its own request ID** when the context value was empty.
- **Claim-extraction debug line logged `mode` instead of `jwtMode`.**
- **`"Assuming role"` and `"Successfully assumed role"` were logged twice per request.** Uncorrelated duplicates removed; the processor line is now `Info`.
- **Requested role ARN was repeated three times in one log line.**
- **Numeric claims were recorded in scientific notation.** Integral values now render as integers in audit records and session tags (`utils.FormatClaimValue`).
- **A claim rename could silently drop a verified claim.** A rename is skipped when the token already has the alias target.
- **Unused or over-broad IAM permissions in both deployment templates.** Removed `iam:ListRoleTags`/`iam:ListRole*`; enumerated S3 actions instead of `s3:PutObject*`, `s3:DeleteObject*`, `s3:GetObject*`.

## [2.3.0] - 2026-08-12

Multi-issuer support in `apigw` validation mode, end to end, with one OpenTofu authorizer and route per issuer. `alb` mode still requires exactly one issuer. Single-issuer configs boot unchanged; existing `apigw` OpenTofu deployments need a state migration (see Breaking Changes).

### Added

- **Multi-issuer `apigw` mode.** Each `issuers[]` entry gets its own JWT Authorizer and route, resolved by the authorizer-verified `iss`.
- **`issuers` Terraform variable** (`deploy/opentofu/variables.tf`). Map of issuer name to `issuer`/`provider`/`audiences`/`session_tags`/`route_key` (plus optional `claim_mappings`/`required_claims`/`jwks_uri`); drives `config.yaml` and per-issuer authorizers/routes.
- **`config.yaml` rendered from `templates/config.yaml.tftpl`** with unquoted keys; a plan-time precondition catches template drift.

### Fixed

- **`aws_iam_role_policy` count** (`874ea91`) is known at plan time, so `tofu plan` works on a fresh account.
- **Multi-issuer + `role_mappings` rendered a config that failed cold start.** Added `issuer` to `var.role_mappings` and `var.default_issuer`, plus a plan-time precondition.
- **Zero-config GitHub seed leaked `required_claims`/`session_tags` into other issuers.** `MergeBytes` now replaces `Issuers` when the payload declares `issuers`; `config_fragments` are unaffected.
- **A backslash in a rendered config value broke `tofu plan`.** Interpolated scalars go through `jsonencode`; `claim_mappings`/`session_tags` keys are now quoted.
- **Mismatched Lambda binary variant panicked on every invocation.** `build.sh` writes `dist/variant`; `modules/lambda` checks it at plan time; a missing marker passes.
- **`jwt_authorizer_issuer` could diverge and deny every request.** Plan-time precondition rejects issuer divergence; `jwt_authorizer_audiences` may still narrow.
- **`var.route_key` accepted `null` and any string.** Now `nullable = false` with `"<METHOD> <path>"` validation.
- **`var.role_mappings` accepted an empty `roles` list.** Validation requires at least one role.
- **Lambda-variant guard broke `tofu test` after `build.sh`.** Added `var.check_lambda_variant` (default `true`); `hardening.tftest.hcl` sets it `false`.
- **`roles = null` / `audiences = null` gave an opaque `length()` error.** Added `!= null` guards on `var.role_mappings[*].roles` and `var.issuers[*].audiences`.
- **Precondition did not check `issuer`/`default_issuer` membership.** New preconditions on `aws_s3_object.config` check `var.default_issuer` and every `role_mappings[*].issuer` against the configured issuers; the hardcoded mapping `issuer` in `terraform.tfvars.example` is commented out.

### Breaking Changes

- **Existing `apigw`-mode deploys need a manual state migration.** Run `tofu state mv` for the authorizer and route (`aws_apigatewayv2_authorizer.jwt[0]`, `aws_apigatewayv2_route.this`) before the first `tofu apply`, or they are recreated. Self-mode needs no action.
- **CloudFormation `apigw` deploys with `JWTAuthorizerIssuer` differing from `config.yaml`'s issuer now return 401 on every request** (`ErrUnknownIssuer`). Verify the two match before upgrading. See [deploy/README.md](deploy/README.md).
- **A remote config with `issuers: null` now fails to boot** instead of silently trusting the GitHub Actions issuer (fail-open). Affects hand-written S3 configs only.

### Changed

- **Dependencies.** AWS SDK for Go v2 patch bumps (`aws-sdk-go-v2` 1.43.4 → 1.43.5, `config` 1.32.35 → 1.32.36, `credentials` 1.19.34 → 1.19.35, `dynamodb` 1.63.1 → 1.63.2, `iam` 1.58.1 → 1.58.2, `s3` 1.106.5 → 1.107.1, `sts` 1.45.4 → 1.45.5, `smithy-go` 1.27.6 → 1.27.7, plus transitive `internal/*` modules) and `golang.org/x/text` 0.40.0 → 0.41.0.
- **Go toolchain** 1.26.5 → 1.26.6, fixing 6 stdlib vulnerabilities; `govulncheck ./...` is clean.

## [2.2.2] - 2026-08-06

Follow-up review of 2.2.0 areas. No authorization bypass; reachable only from the local dev server or with `log_level: debug`.

### Security

- **`audit_required` no longer fails open when no audit sink is wired.** A missing sink now returns `ErrAuditWriteFailed`. Reachable only via `cmd/local`.
- **`log_claim_values: false` now holds in `getSessionPolicy` debug logs.** Subject goes through the request-scoped logger and a shared `subjectAttr` gate.

### Added

- Regression test `TestHotReload_AuthorizationDecisionFollowsRemoteConfig`: a reload changes the `ProcessRequest` authorization outcome, and an invalid config keeps the last-good grants.

### Removed

- Dead code: `AwsConsumer.GetSessionPolicyFromS3` and the four unused `(*S3Logger).With…` builders. `utils.RedactToken` and `config.WithFragmentFetcher` were audited and kept.

### Changed

- AWS SDK v2 dependency bumps (`aws-sdk-go-v2` 1.43.2 → 1.43.4, `config` 1.32.33 → 1.32.35, `credentials` 1.19.32 → 1.19.34, `dynamodb` 1.62.2 → 1.63.1, `iam` 1.57.0 → 1.58.1, `s3` 1.106.2 → 1.106.5, `sts` 1.45.2 → 1.45.4, `smithy-go` 1.27.5 → 1.27.6, plus transitive `// indirect` updates).

## [2.2.1] - 2026-07-30

Maintenance release: dependency and CI-action updates only; nothing to do on upgrade.

### Changed

- AWS SDK v2 and transitive dependency bumps (`go.mod`/`go.sum`).
- CI action bumps: `actions/checkout` 7.0.0 → 7.0.1, `docker/login-action` 4.4.0 → 4.5.1, and `github/codeql-action` (`init`/`autobuild`/`analyze`) 4.37.1 → 4.37.3.

## [2.2.0] - 2026-07-22

Fixes from a security review of `internal/cache`, `internal/s3logger`, the SSRF/JWKS fetch path, fragment integrity and the AWS spoke/tag caches. No authorization bypass found; three behavior changes (see Upgrade notes).

### Upgrade notes

- **Enable `audit_required` by redeploy, not hot reload.** A reload enabling it from a boot config with `log_to_s3: false` now fails every request closed until a cold start.
- **SSRF guard blocks more ranges.** Hosts resolving into `100.64.0.0/10`, `0.0.0.0/8` or the NAT64 well-known prefix are refused; `allow_insecure_issuers` still relaxes loopback only.
- **`iam:GetRole` rejects role names over 64 characters** instead of truncating.

### Security

- **`audit_required` no longer fails open after a hot reload.** `WriteRecord` never no-ops; durability depends on an S3 client existing.
- **S3 writes follow a hot-reloaded `log_bucket`.** `S3Logger.SetConfigSource` resolves the bucket per write on every path.

  **Known residuals.** Enabling `audit_required` by reload from `log_to_s3: false` refuses requests until a cold start. Best-effort `BufferRecord` still reads the boot snapshot and never gates credentials.

- **`config_fragments` checksum pins are enforced on every refresh**, including cache hits.
- **`iam:GetRole` no longer truncates over-long role names.** The 64-character cap applies to the name after the last `/`.
- **`ExternalId` is no longer logged.**
- **`Cache-Control: no-store` on all API responses.**
- **SSRF guard covers IPv6 carrier forms and more reserved IPv4 ranges.** Adds IPv4-compatible `::x.x.x.x`, NAT64 `64:ff9b::/96`, `100.64.0.0/10` and `0.0.0.0/8`.
- **`GetRoleTags` authorizes the target account before consulting its cache.** Revocation applies on the next request.
- **`GetRoleAs` rejects a nil credentials provider.**
- **`GetRoleTags` returns a copy of its cached tag map.**

### Added

- **Config-load warning for implicit issuer binding.** `Validate()` warns when mappings without `issuer` bind to `default_issuer` and a second issuer exists.
- **Config-load warning for unscoped role grants.** `Validate()` warns when the lowest-`order` mapping granting a role has no `session_policy` but a higher-order one does; selection rule unchanged.
- **Regression tests** for JWKS cache isolation, SSRF dial-time and redirect blocking, role-tag/spoke-credential caches, fragment integrity, and the `audit_required` contract.

## [2.1.1] - 2026-07-21

Hardening release from an independent verification sweep of the 2.1.0 authorization layer. One behavior change: a bare-wildcard `subject` now fails to load.

### Security

- **Bare wildcard `subject` patterns are now rejected.** `Validate()` refuses `.*`/`.+` in `role_mapping.subject` and `role_groups.subjects`, sharing the `bareWildcards` guard with conditions. The check is literal; equivalent patterns such as `(.*)` still compile.

### Added

- **Adversarial authorization test suite.** 36 mutation-verified tests:
  - `internal/config/authz_adversarial_test.go` — differential fuzz of the owner-bucketed index against a linear scan.
  - `internal/validator/trust_boundary_test.go` — key confusion, `alg:none`, algorithm confusion, payload splicing, time bounds, no network request for an unconfigured `iss`.
  - `internal/aws/assume_adversarial_test.go` — cross-account fail-closed, malformed ARNs, session-tag limits, transitive tags, duration clamping.
  - `internal/handler/pipeline_e2e_test.go` — session policy reaches STS, deny paths stop before STS, failed session-policy file denies.

### Upgrade notes

- **A config with `subject: ".*"` (or `.+`) now fails to load.** Replace it with a scoped pattern such as `myorg/.*`; patterns merely containing a wildcard are unaffected.

## [2.1.0] - 2026-07-21

Security-hardening release: three authorization-layer fixes. No config-schema or deployment changes, but authorization is stricter; review before upgrading.

### Security

- **Session policy scoping bound to the granting role.** `FindSessionPolicy(issuer, subject, role, claims)` now takes the policy from the mapping that authorized the role; previously a broad policy-less mapping could cause an unscoped assumption.
- **Hot-reload condition race fixed (authorization bypass).** Fragment and role-group conditions are cloned per snapshot. Affected `config_reload_interval` + `config_fragments` with `conditions`.
- **Correct index bucketing for quantified-slash subject patterns.** Bucketing uses `regexp.LiteralPrefix`, so patterns like `owner/?repo-.*` are no longer dropped from the index.

### Upgrade notes

- **Tag-authorized roles now receive no session policy.** If `tag_auth` runs alongside `role_mappings` with `session_policy`, confirm those roles are least-privilege in IAM. `tag_auth.enabled` defaults to `false`.
- **`session_policy` selection stays order-sensitive among mappings granting the same role.** A broad policy-less mapping declared first wins and the role is assumed unscoped; declare the scoped mapping first. See `docs/CONFIGURATION.md`.

### Performance

- **JWKS warm prefetch on cold start.** `NewBootstrap()` prefetches every issuer's JWKS during INIT (self mode, 3s bound).

## [2.0.1] - 2026-07-08

### Security

- **Go 1.26.5.** Fixes GO-2026-5856 (`crypto/tls` Encrypted Client Hello privacy leak).

### Fixed

- **OpenTofu `api_endpoint` output.** Trailing slash trimmed, fixing the `//verify` 404.

### Changed

- **OpenTofu quick-setup guardrails.** A missing `dist/function.zip` fails `plan` with a clear precondition; the `apigw` authorizer defaults to `var.issuer`/`var.audiences` (`jwt_authorizer_issuer`/`jwt_authorizer_audiences` remain as overrides).

## [2.0.0] - 2026-07-02

Multi-issuer, any-provider release with provider-neutral canonical **subject** authorization. Breaking: see `docs/MIGRATION_V2.md`.

### Breaking Changes

- **Multi-issuer config model**: top-level `issuer` / `audience` / `audiences` keys and `AOW_ISSUER` / `AOW_AUDIENCE` / `AOW_AUDIENCES` env vars removed. Declare issuers under `issuers[]`.
- **Authorization renames**: `repo_role_mappings` → `role_mappings` (`repo:` → `subject:`, `constraints:` → `conditions:`), `repo_role_groups` → `role_groups`. Old keys rejected.
- **Canonical `subject`**: derived per issuer (GitHub default = `repository` claim). Non-`github` providers must set `claim_mappings.subject`.
- **Session tags are per-issuer**: set via each issuer's `session_tags`. The GitHub `repo` tag is now the full `owner/repo`; update ABAC policies matching a bare name. Invalid tag values are skipped and logged, never sanitized.
- **Delegated modes (`apigw` / `alb`)**: require exactly one configured issuer; fail closed otherwise.
- **Tag-based authorization is issuer-bound**: set `aow/issuer` on the role; identity tag is `aow/subject`. `aow/repo` / `aow/repo-owner` remain aliases during the migration window.
- **Go API**: `types.GithubClaims` → `types.Claims`; `CreateSessionTags` → `BuildSessionTags(rawClaims, tagSpec)`; `MatchRolesToRepoWithConstraints` → `AuthorizeRoles(issuer, subject, claims)`; `FindSessionPolicyForRepo` → `FindSessionPolicy(issuer, subject)`; `AwsConsumer.AssumeRole` gains `sessionTags`. `MatchRolesToRepo` removed.
- **S3/JSON config files must use `snake_case` keys**; migrate `PascalCase` configs before upgrading (#230).
- **`workflow_ref` condition regex is auto-anchored** (`^(?:...)$`); update partial-match patterns (#237).

### Added

- **Multi-issuer registry routing**: per-issuer audiences, `claim_mappings`, `required_claims`.
- **Any-provider support**: `provider: generic` maps raw claims to the canonical `subject`.
- **Generic `conditions`**: gate a mapping on any verified claim (named fields plus arbitrary `claim: regex`).
- **Config scaling**: `default_issuer`, `role_sets` (`@name`), `role_groups`, `config_fragments` (local paths, optional `config_fragment_checksums`), owner-bucketed authorization index.
- **Token hardening knobs**: `jwt_leeway` (≤120s), `max_token_lifetime`, `max_token_age`, `max_token_bytes`, `jwks_refetch_cooldown`, `allow_insecure_issuers`.
- **Structured audit trail**: one JSON record per decision via `internal/s3logger`; `audit_required` makes it durable and fail-closed; `log_level` and `log_claim_values` knobs.
- **Cross-account role assumption**: `cross_account` block (`enabled`, `spoke_role_name`, `external_id`, `spoke_session_duration`, `allowed_accounts`; `AOW_CROSS_ACCOUNT_*`); the warden assumes member-account roles directly and `enabled: false` hard-denies. Tag-based authorization uses a spoke role (default `aow-spoke`, `iam:GetRole` only) with `spoke_session_duration` capped at 1h. Example under `docs/examples/cross-account/` (#236).
- `tag_auth.transitive_session_tags` marks session tags transitive (#233).
- `tag_auth.default_org` strips the org prefix from `aow`/`repo` tag values (#234).
- EC key support restored (ES256/384/512) (#230).
- Hot-reload reaches the AWS consumer: `allowed_accounts`, tag-auth, spoke role, and external-id changes apply without a cold start (#237).
- Validator reads issuer/audiences live; revoked audiences apply after S3 reload (#230).
- `jwt_validation.mode` (`self` / `apigw` / `alb`) delegates JWT verification to API Gateway v2 JWT Authorizer or ALB OIDC.
- `ClaimsExtractorInterface` with `SelfExtractor`, `APIGWExtractor`, `ALBExtractor`.
- `AwsApiGatewayV2` adapter and `cmd/apigatewayv2/` entry point.
- `ParseRoleOnlyRequestBody` for delegated modes.
- `AOW_JWT_VALIDATION_MODE` and `AOW_JWT_VALIDATION_ALB_EXPECTED_SIGNER` env vars.
- In-memory ALB public key cache (5-minute TTL).
- OpenTofu deployment (`deploy/opentofu/`) (#243).
- CloudFormation quick-start (`deploy/cloudformation/quickstart.yaml`) and `deploy/README.md` (#243).

### Security

- **Algorithm/key pinning**: RS/ES 256–512 only (never `none`/HS\*); keys pinned by `kid` + `alg` + `use=sig`; RSA ≥2048; EC verified on its curve.
- **RSA public exponent validated**: `parseRSAKey` rejects oversized, `< 3`, or even `e`.
- **`max_token_lifetime` / `max_token_age` default to 1h** instead of unbounded; negative values rejected.
- **Bounded time and size in all modes**: `exp`/`iat` required, leeway ≤120s, optional lifetime/age caps, token-length cap, shared claim-check path.
- **SSRF-hardened JWKS/discovery fetch**: private/loopback/link-local/metadata IPs blocked at dial time; discovery `issuer` validated; refetches rate-limited per `(issuer, kid)`.
- **ALB key cache bounded** at 128 `kid` entries.
- **`TokenValidatorInterface` narrowed to `Validate`**.
- **Fragments cannot weaken security**: only `role_mappings` / `role_groups` / `role_sets` / `default_issuer` allowed; the rest is base-only.
- **Reload fails safe**: invalid reload keeps last-good config.
- **Secret-safe logging**: no raw JWT or credential logged; `log_claim_values=false` (default) suppresses claim values.
- **`apigw` trust boundary documented**: `lambda:InvokeFunction` equals identity impersonation; see `docs/TOKEN_VALIDATION.md` §2.2 and `docs/ARCHITECTURE.md`.

### Removed

- Top-level `issuer` / `audience` / `audiences` keys and `AOW_ISSUER` / `AOW_AUDIENCE` / `AOW_AUDIENCES` env vars (use `issuers[]`).
- `repo_role_mappings` / `repo_role_groups` keys (use `role_mappings` / `role_groups`).
- Exported `types.GithubClaims`, `CreateSessionTags`, `MatchRolesToRepo`.

### Fixed

- `config_fragments` are merged when no S3 config source is set; an invalid fragment fails startup.
- Error responses no longer include raw internal errors (`errorDetails` removed); use `requestId` to find them in logs.
- `apigw` mode decodes bracketed multi-value `aud` (`"[aud1 aud2]"`).
- Decision log line no longer duplicates `requestId`.
- Request-body parse failures no longer log a body preview.
- Adapters fail fast at startup when `jwt_validation.mode` is incompatible.
- ALB key cache data race fixed; expired entries evicted on read.
- ALB and API Gateway modes enforce `exp` and reject future `iat`.
- RSA JWKS keys <2048 bits rejected; EC keys validated on curve.
- Malformed role ARNs return `ErrInvalidRoleFormat` (HTTP 400).
- Adapters share `classifyError`.
- Invalid `LOG_LEVEL` logs a structured warning; full claims log at Debug.
- JWT validation failures return HTTP 401, not 500 (#230).
- S3 hot-reload does one fetch per interval (#230).
- `AOW_*` env overrides preserved across S3 hot-reloads (#230).
- S3Logger initialises after the config provider so remote `log_bucket`/`log_prefix` apply (#230).
- Authorization uses verified raw claims (`claims.Raw`); `generic`/custom-claim requests no longer wrongly denied.
- `transitive_session_tags` marks every configured session tag transitive.
- **deploy: OpenTofu stack rendered a v1 config.** Now renders the v2 schema; variable renamed `repo_role_mappings` → `role_mappings`. Removed the unusable `jwt_validation_mode = "alb"` option and `alb_expected_signer` variable from OpenTofu and CloudFormation.
- deploy: CloudFormation quickstart dropped removed `AOW_ISSUER`/`AOW_AUDIENCES` and the `Issuer`/`Audiences` parameters; `ConfigBucket`/`ConfigKey` effectively required.
- docs: `TAG_BASED_AUTHORIZATION.md` updated to the v2 model.
- docs: `SESSION_TAGGING.md` workflow example fixed (`core.getIDToken()` → `POST /verify` → `.data`).
- docs: `ARCHITECTURE.md` drift corrected (precedence order, cache diagram, interfaces, `alb_expected_signer`).
- docs: added `MULTI_ISSUER.md` "Delegated modes are single-issuer only" and cross-issuer tag-auth sections; README lists all four Lambda variants; `CLAUDE.md` files updated.
- docs: per-mode request contract added to `README.md` and `docs/TOKEN_VALIDATION.md` §2.1.
- docs: fixed mermaid JWKS label in the token-validation diagram.
- Audit records batch by default; synchronous S3 write only when `audit_required=true`.
- Required-audit write failure surfaces as `audit_write_failed`/500.
- Explicit `jwt_leeway: 0` is honored.
- `FindSessionPolicy` runs once per allow decision.
- CI: `build.yml` image-pull retry now fails after the last attempt.
- CI: `apigatewayv2` image is scanned and listed in the release summary.
- **cache: DynamoDB/S3 writes are synchronous**, no longer lost on Lambda freeze.
- cache: S3 item size limit unified to 512KB on read and write.
- cache: memory backend honors `cache.ttl` and `cache.max_local_size`.
- cache: `cache.s3_cleanup` now gates deletion of expired objects.
- cache: fixed local-tier `Get`/`Set` races.
- cache: DynamoDB items with missing or malformed `Expiration` are treated as expired.
- cache: local tiers keep the real expiration when repopulated.
- cache: no spurious LRU eviction when overwriting a key at capacity.

### Changed

- **Session durations are clamped to 1 hour** whenever the warden's credentials are a role session (always on Lambda); only `local` mode with IAM user credentials can exceed 1 hour.
- CI: `build.yml` merged into `release.yml` (single tag-triggered workflow).
- CI: `release.yml` and `make ko-publish` pass `--tags` per module (`<module>-<tag>` / `<module>-latest`, bare `<tag>` / `latest` for `apigateway`).
- CI: lint is blocking, `golangci-lint` pinned to `v2.12.2`, shared `.golangci.yml`.
- CI: blocking `govulncheck` job and `make vuln`; Trivy/gosec stay advisory.
- CI: `concurrency` groups on all workflows.
- Moved `pkg/` to `internal/`.
- `ProcessRequest` accepts `validator.ExtractionInput`.
- `RequestProcessor` holds `ClaimsExtractorInterface` instead of `TokenValidatorInterface`.
- `jwt_leeway` / `max_token_lifetime` / `max_token_age` / `max_token_bytes` and delegated extractor settings are read live; hot-reload applies without restart.
- `normalizeClaims` populates raw `sub` for every provider, so `jwtSub` is present for generic issuers.
- cache internals: removed unused `RefreshClient`/`Cleanup`/`GetStats`; AWS clients behind `dynamoDBAPI`/`s3API`; added tests.

### Dependencies

- actions/checkout 6.0.3 → 7.0.0
- securego/gosec 2.26.1 → 2.27.1
- codecov/codecov-action 6.0.1 → 7.0.0
- github/codeql-action 4.36.0 → 4.36.2
- docker/login-action 4.1.0 → 4.2.0
- golangci/golangci-lint-action 9.2.0 → 9.2.1
- goreleaser/goreleaser-action 7.2.1 → 7.2.2
- aquasecurity/trivy-action 0.35.0 → 0.36.0
- securego/gosec 2.25.0 → 2.26.1

---

## [1.3.6] - 2026-01-25

### Changed

- Updated dependencies and documentation (#125)

### Dependencies

- actions/setup-go 6.1.0 → 6.2.0
- golangci/golangci-lint-action 9.1.0 → 9.2.0
- github/codeql-action 4.31.4 → 4.31.11
- actions/checkout 6.0.0 → 6.0.1
- codecov/codecov-action 5.5.1 → 5.5.2
- securego/gosec 2.22.10 → 2.22.11

---

## [1.3.5] - 2025-11-30

### Dependencies

- Updated Go dependencies (#109)
- actions/setup-go 6.0.0 → 6.1.0
- golangci/golangci-lint-action 8.0.0 → 9.1.0
- github/codeql-action 4.31.2 → 4.31.4
- actions/checkout 5.0.0 → 6.0.0

---

## [1.3.4] - 2025-11-06

### Dependencies

- Updated Go dependencies (#98)
- github/codeql-action 3.30.5 → 4.31.2
- docker/login-action 3.5.0 → 3.6.0

---

## [1.3.3] - 2025-09-19

### Dependencies

- Updated Go version and dependencies (#71)
- actions/setup-go 5.5.0 → 6.0.0
- aquasecurity/trivy-action 0.32.0 → 0.33.1
- github/codeql-action 3.29.11 → 3.30.3

---

## [1.3.2] - 2025-08-29

### Dependencies

- Bumped golang module (#60)
- github.com/aws/aws-sdk-go-v2/service/sts
- actions/checkout 4.2.2 → 5.0.0
- goreleaser/goreleaser-action 6.3.0 → 6.4.0

---

## [1.3.1] - 2025-08-18

### Fixed

- Replaced deprecated `builds` with `ids` in goreleaser archives (#25)
- Fixed goreleaser configuration issues (#53)

### Dependencies

- Bumped golang modules (#53)
- docker/login-action 3.4.0 → 3.5.0
- aquasecurity/trivy-action 0.31.0 → 0.32.0
- github/codeql-action 3.29.0 → 3.29.8

---

## [1.3.0] - 2025-07-14

### Performance

- Faster Lambda cold starts: AWS client construction moved out of the hot path (#24)

### Dependencies

- github/codeql-action 3.28.19 → 3.29.0

---

## [1.2.0] - 2025-06-10

### Added

- Multi-audience support: `audience` accepts a list, all checked against `aud` (#6)
- CodeQL security analysis workflow and badge

### Changed

- Improved example configuration
- Updated GoReleaser archive format

---

## [1.1.0] - 2025-06-07

### Added

- `make build` command and improved CI workflow (#5)

---

## [1.0.0] - 2025-06-07

### Added

- Initial release: Lambda (API Gateway, ALB, Lambda URL) and local HTTP server targets
- OIDC JWT validation with JWKS signature verification
- AWS STS AssumeRole with ABAC session tagging from token claims
- Repository + constraint matching with anchored regex
- Multi-tier JWKS cache (memory / DynamoDB / S3)
- Container image published to GHCR and Docker Hub
- CodeQL, Trivy, and gosec security scanning in CI

[Unreleased]: https://github.com/boogy/aws-oidc-warden/compare/v5.3.0...HEAD
[5.3.0]: https://github.com/boogy/aws-oidc-warden/compare/v5.2.0...v5.3.0
[5.2.0]: https://github.com/boogy/aws-oidc-warden/compare/v5.1.0...v5.2.0
[5.1.0]: https://github.com/boogy/aws-oidc-warden/compare/v5.0.4...v5.1.0
[5.0.4]: https://github.com/boogy/aws-oidc-warden/compare/v5.0.3...v5.0.4
[5.0.3]: https://github.com/boogy/aws-oidc-warden/compare/v5.0.2...v5.0.3
[5.0.2]: https://github.com/boogy/aws-oidc-warden/compare/v5.0.1...v5.0.2
[5.0.1]: https://github.com/boogy/aws-oidc-warden/compare/v5.0.0...v5.0.1
[5.0.0]: https://github.com/boogy/aws-oidc-warden/compare/v4.0.0...v5.0.0
[4.0.0]: https://github.com/boogy/aws-oidc-warden/compare/v3.5.2...v4.0.0
[3.5.2]: https://github.com/boogy/aws-oidc-warden/compare/v3.5.1...v3.5.2
[3.5.1]: https://github.com/boogy/aws-oidc-warden/compare/v3.5.0...v3.5.1
[3.5.0]: https://github.com/boogy/aws-oidc-warden/compare/v3.4.1...v3.5.0
[3.4.1]: https://github.com/boogy/aws-oidc-warden/compare/v3.4.0...v3.4.1
[3.4.0]: https://github.com/boogy/aws-oidc-warden/compare/v3.3.0...v3.4.0
[3.3.0]: https://github.com/boogy/aws-oidc-warden/compare/v3.2.0...v3.3.0
[3.2.0]: https://github.com/boogy/aws-oidc-warden/compare/v3.1.0...v3.2.0
[3.1.0]: https://github.com/boogy/aws-oidc-warden/compare/v3.0.2...v3.1.0
[3.0.2]: https://github.com/boogy/aws-oidc-warden/compare/v3.0.1...v3.0.2
[3.0.1]: https://github.com/boogy/aws-oidc-warden/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/boogy/aws-oidc-warden/compare/v2.4.1...v3.0.0
[2.4.1]: https://github.com/boogy/aws-oidc-warden/compare/v2.4.0...v2.4.1
[2.4.0]: https://github.com/boogy/aws-oidc-warden/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/boogy/aws-oidc-warden/compare/v2.2.2...v2.3.0
[2.2.2]: https://github.com/boogy/aws-oidc-warden/compare/v2.2.1...v2.2.2
[2.2.1]: https://github.com/boogy/aws-oidc-warden/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/boogy/aws-oidc-warden/compare/v2.1.1...v2.2.0
[2.1.1]: https://github.com/boogy/aws-oidc-warden/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/boogy/aws-oidc-warden/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/boogy/aws-oidc-warden/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/boogy/aws-oidc-warden/compare/v1.3.6...v2.0.0
[1.3.6]: https://github.com/boogy/aws-oidc-warden/compare/v1.3.5...v1.3.6
[1.3.5]: https://github.com/boogy/aws-oidc-warden/compare/v1.3.4...v1.3.5
[1.3.4]: https://github.com/boogy/aws-oidc-warden/compare/v1.3.3...v1.3.4
[1.3.3]: https://github.com/boogy/aws-oidc-warden/compare/v1.3.2...v1.3.3
[1.3.2]: https://github.com/boogy/aws-oidc-warden/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/boogy/aws-oidc-warden/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/boogy/aws-oidc-warden/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/boogy/aws-oidc-warden/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/boogy/aws-oidc-warden/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/boogy/aws-oidc-warden/releases/tag/v1.0.0
