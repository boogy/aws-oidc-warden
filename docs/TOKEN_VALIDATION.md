# Token Validation

How AWS OIDC Warden turns an incoming OIDC token into a set of verified, canonical claims that authorization can trust. This is the security core of the service: every credential issuance depends on the guarantees described here.

- **Package:** `internal/validator/`
- **Entry point:** `TokenValidatorInterface.Validate()` (self mode) or a `ClaimsExtractorInterface` implementation (delegated modes)
- **Output:** a `*types.Claims` with a **canonical `Subject`** plus the full verified raw-claims map, or an error (fail-closed — no partial result)

For where validation sits in the wider request pipeline see [ARCHITECTURE.md](ARCHITECTURE.md); for the config keys referenced here see [CONFIGURATION.md](CONFIGURATION.md); for adding a new issuer/provider see [MULTI_ISSUER.md](MULTI_ISSUER.md).

**On this page**

|     | Section                                                                | Contents                                                                           |
| --- | ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| 1   | [Trust model](#1-trust-model)                                          | The two rules everything else follows from                                         |
| 2   | [Validation modes](#2-validation-modes)                                | `self` / `apigw` / `alb`, the request contract, **and the `apigw` trust boundary** |
| 3   | [The self-mode pipeline](#3-the-self-mode-pipeline)                    | Step-by-step, in order                                                             |
| 4   | [Key selection & crypto hardening](#4-key-selection--crypto-hardening) | Algorithm allow-list, `kid` pinning, key-strength floors                           |
| 5   | [JWKS retrieval](#5-jwks-retrieval)                                    | Discovery, caching, forced refetch and its cooldown                                |
| 6   | [Claim checks](#6-claim-checks)                                        | Audience, time bounds, `required_claims`                                           |
| 7   | [Canonical subject normalization](#7-canonical-subject-normalization)  | How `Subject` is derived, and why it can't be self-asserted                        |
| 8   | [SSRF hardening](#8-ssrf-hardening-of-outbound-fetches)                | What outbound JWKS fetches may reach                                               |
| 9   | [Hardening knobs](#9-hardening-knobs)                                  | Tunables and their defaults                                                        |
| 10  | [Failure modes → HTTP status](#10-failure-modes--http-status)          | The sentinel → status → `errorCode` table                                          |
| 11  | [Sequence (self mode)](#11-sequence-self-mode)                         | Diagram                                                                            |
| 12  | [Security invariants](#12-security-invariants-summary)                 | The summary checklist                                                              |
| 13  | [Source map](#13-source-map)                                           | Where each guarantee lives in the code                                             |

![Token validation pipeline (self mode)](img/token-validation.svg)

---

## 1. Trust model

Validation answers one question: **can these claims be trusted to describe the caller?** Two rules govern everything below.

1. **Issuer authenticity comes before identity.** The token's `iss` is read _unverified_ only to route to a configured issuer's spec. No identity or authorization decision uses any claim until the signature is verified and the issuer is re-asserted against that spec.
2. **A token can never self-assert its canonical identity.** The authorization key (`Subject`) is derived by the service from a configured mapping (`claim_mappings.subject`, or the GitHub `repository` claim by default) — never read directly from an attacker-influenced field.

Any failure — unknown issuer, bad signature, expired token, missing claim, type mismatch — **denies**. There is no partial-credential path.

---

## 2. Validation modes

`jwt_validation.mode` selects how claims enter the pipeline. All three converge on the **same claim-check-and-normalize path** (`checkAndNormalizeClaims`), so a delegated mode can never be a weaker validator than self mode.

| Mode             | Who verifies the signature             | Multi-issuer?         | Adapter          | Use when                                                         |
| ---------------- | -------------------------------------- | --------------------- | ---------------- | ---------------------------------------------------------------- |
| `self` (default) | This service                           | **Yes**               | `SelfExtractor`  | Direct token submission (API Gateway REST, Lambda URL, ALB body) |
| `apigw`          | API Gateway HTTP API v2 JWT Authorizer | **Yes** (per-route)   | `APIGWExtractor` | You front the service with an API Gateway JWT Authorizer         |
| `alb`            | Application Load Balancer OIDC         | No (exactly 1 issuer) | `ALBExtractor`   | You front the service with ALB OIDC (`x-amzn-oidc-data`)         |

**Delegated modes trust an upstream for _signature verification only_.** They still independently re-validate issuer, audience, expiry, `nbf`, `iat`, lifetime/age caps, and `required_claims`, and still derive the canonical subject themselves. `alb` requires **exactly one** configured issuer and fails closed otherwise — the ALB has exactly one OIDC IdP configured and cannot tell this service _which_ issuer it checked. The `alb` payload is the IdP's userinfo, so the signed ALB header is authoritative and its `iss`, `client` and `exp` fields are required (a token missing any of them is rejected): its `client` is the audience (list the IdP client ID in `audiences`), its `iss` must agree with any payload `iss`, and the earlier of header and payload `exp` applies. `iat` is optional in `alb`; without it `max_token_lifetime` bounds `exp` from now and `max_token_age` is not checked. `apigw` has no such restriction: each route's JWT Authorizer pins that route to its issuer and forwards the upstream-verified `iss` claim, so the service resolves the matching issuer spec per request from that claim instead.

> **Bypass guard:** in a delegated mode, if the upstream injects no claims, the extractor returns an error wrapping `ErrTokenValidationFailed` rather than treating "no claims" as "anonymous allow".

### 2.1 Request contract per mode

The mode also changes **what the caller sends on the wire** — because it changes _who receives the token_. The role ARN is always in the JSON body; only the token's location differs.

| Mode             | `Authorization` header                | Request body                      | Token consumed by              |
| ---------------- | ------------------------------------- | --------------------------------- | ------------------------------ |
| `self` (default) | none                                  | `{"token": "...", "role": "..."}` | This service (`SelfExtractor`) |
| `apigw`          | `Authorization: Bearer <token>`       | `{"role": "..."}`                 | API Gateway JWT Authorizer     |
| `alb`            | none — ALB injects `x-amzn-oidc-data` | `{"role": "..."}`                 | ALB OIDC                       |

- **The token is never sent both in the header and the body.** In `apigw` mode the token lives **only** in the `Authorization: Bearer` header, where API Gateway's JWT Authorizer reads it. This service's Lambda never sees the raw token — it receives the authorizer's decoded claims from `event.requestContext.authorizer.jwt.claims`.
- Delegated adapters parse the body with `ParseRoleOnlyRequestBody`, which reads **only** `role`. A `token` field sent in the body in `apigw`/`alb` mode is silently ignored.
- Omitting the `Authorization` header in `apigw` mode makes **API Gateway** reject the request (before this service runs); the bypass guard above only covers the case where API Gateway forwards a request carrying no claims.
- In `apigw` mode the token's `aud` must satisfy **both** the API Gateway JWT Authorizer's configured audience **and** this service's issuer `audiences` (re-checked here as defense in depth — see [§6](#6-claim-checks)).
  API Gateway forwards an array `aud` as one space-joined string (`[a b]`), which the warden splits on spaces, so an audience containing a space cannot be told apart from separate audiences. Keep audience values free of spaces; the authorizer's audience check stays authoritative.

### 2.2 Trust boundary: `lambda:InvokeFunction` is identity impersonation in `apigw` mode

<!-- prettier-ignore -->
> [!WARNING]
> **This is the most important thing to understand about delegated modes.** In `apigw` (and `alb`) mode, the Lambda **fully trusts** the claims handed to it by the upstream — it never sees, and never verifies, the original OIDC token's signature. **Anyone who can invoke the function directly (`lambda:InvokeFunction`) bypasses the upstream entirely** and can hand the function whatever claims they like.
>
> - The **only** guard against a direct invoke is "claims must be non-empty" (`apigw_extractor.go`, the bypass-guard check in [§2](#2-validation-modes) above). This guard catches an **empty** direct-invoke payload. **It cannot detect a direct invoke that supplies forged, non-empty claims** — a crafted `event.requestContext.authorizer.jwt.claims` with an arbitrary `iss`/`aud`/`exp`/`sub` sails straight through, because there is no signature to check it against.
> - Therefore, in `apigw` mode, **`lambda:InvokeFunction` permission on this function is equivalent to full identity impersonation** — anyone who holds it can obtain AWS credentials for any spoofed subject the `role_mappings`/`role_groups`/`tag_auth` config would authorize.
> - **`alb` mode has an asymmetry in its favor:** the Lambda itself verifies the ALB's ES256 signature over `x-amzn-oidc-data` ([§4](#4-key-selection--crypto-hardening) applies identically there). A direct invoke supplying a forged `x-amzn-oidc-data` value fails that signature check and is rejected. **`apigw` mode has no equivalent cryptographic backstop** — API Gateway's JWT Authorizer verification happens entirely upstream of the Lambda, so IAM is the _only_ line of defense.
>
> **Required mitigation:** lock down the function's resource-based (invoke) policy so that **only the fronting API Gateway's execution/service principal** can call `lambda:InvokeFunction` — never grant it broadly (e.g. to a wildcard principal, an entire account, or an over-broad IAM role/group). See [ARCHITECTURE.md](ARCHITECTURE.md#jwt-validation-modes) for the same invariant framed against the request pipeline, and [CONFIGURATION.md](CONFIGURATION.md#jwt-validation-mode-settings) for the `jwt_validation.mode` config reference.

---

## 3. The self-mode pipeline

`Validate(ctx, tokenString)` runs these steps in order. Each is fail-closed.

```
0. Length guard        reject tokens larger than max_token_bytes (default 8 KB) before ANY parsing
1. Unverified iss peek  parse without verifying, read iss — for ROUTING ONLY
2. Registry lookup      exact-match iss against the issuer registry; unknown issuer denies (no JWKS fetch)
3. Scoped parser        build a parser pinned to this issuer: alg allow-list, exp required, iat, leeway
4. Signature verify     fetch this issuer's JWKS (cache-first), select the key by kid+alg+type, verify
4b. Re-assert issuer    the verified iss must still equal the spec used (guards a mid-call hot reload)
6–9. Claim checks        sub, iat, exp, nbf, lifetime/age caps, audience ANY-match, required_claims
10. Normalize           derive canonical Subject + raw-claims map via the provider adapter
```

(Steps are numbered to match the code comments; 5/7 are the crypto/time hardening woven into 3–4 and 6.)

### Step 0 — Length guard

The raw token string is rejected if it exceeds `max_token_bytes` (default 8192) **before any parsing**, so an oversized token can never reach the JSON/JWT decoders. Returns `ErrTokenTooLarge`, answered as 401 `token_invalid`.

### Step 1 — Unverified issuer peek (routing only)

The token is parsed with `ParseUnverified` purely to read `iss`. This value is **never** used for identity or authorization — only to pick which issuer spec to verify against. A missing/empty `iss` denies (`ErrUnknownIssuer`).

### Step 2 — Registry lookup

The unverified `iss` is looked up by **exact string match** (no normalization, no trailing-slash fixups) in the issuer registry. An unknown issuer denies **before any JWKS fetch is attempted** — an unrecognized issuer cannot make the service emit an outbound request.

The registry is an immutable snapshot behind an `atomic.Pointer`, rebuilt lock-free when the config hot-reloads (new/removed issuer, audience, or mapping) — picked up on the next `Validate()` call, no restart.

### Step 3 — Issuer-scoped parser

A per-call `jwt.Parser` is built, pinned to the matched issuer:

- **Algorithm allow-list:** `RS256/384/512`, `ES256/384/512` only. `none`, `HS*` (HMAC), and every other algorithm are rejected — this is the primary defense against alg-confusion.
- `WithIssuer(spec.Issuer)` — the verified `iss` must equal the spec's issuer.
- `WithExpirationRequired()` — a token with no `exp` is rejected.
- `WithIssuedAt()` and `WithLeeway(leeway)` — `iat` parsed, clock-skew leeway applied (default 30s, hard max 120s).

`leeway`, `max_token_lifetime`, `max_token_age`, and `max_token_bytes` are read **live from config on every call**, so a hot-reloaded change takes effect without a restart.

### Step 4 — Signature verification

The issuer's JWKS is fetched (cache-first — see [§5](#5-jwks-retrieval)), and the signing key is selected and the signature verified (see [§4](#4-key-selection--crypto-hardening)). If the key ID is not present in the cached JWKS (`ErrKeyNotFound`), the service performs **one** cache-bypassing refetch to recover from key rotation, subject to a per-`(issuer, kid)` rate limiter, then retries once.

### Step 4b — Issuer re-assertion

After verification, the **verified** `iss` is compared again to the spec used for this call. This closes the small window between the step-2 lookup and step-4 verification in which a concurrent hot reload could have swapped the registry. Mismatch denies.

### Steps 6–10 — Claim checks and normalization

Handed off to `checkAndNormalizeClaims` — the **same** function the delegated extractors call — so self and delegated modes cannot drift apart. See [§6](#6-claim-checks) and [§7](#7-canonical-subject-normalization).

---

## 4. Key selection & crypto hardening

Signature verification is more than a `kid` lookup. For a JWKS key to be used it must satisfy **all** of:

- **`kid` match** — the JWKS entry's key ID equals the token header `kid` (missing `kid` in the token denies).
- **`use` is `sig` or unset** — encryption-only keys are skipped.
- **`alg` match** — if the JWKS entry declares an `alg`, it must equal the token's `alg`.
- **key-type ↔ alg-family match** — RSA keys only for `RS*`, EC keys only for `ES*`.

If a `kid` matches but fails these checks, scanning **continues** (a duplicate `kid` with one matching and one non-matching key still resolves to the correct key). This blocks alg-confusion and duplicate-`kid`-different-type key selection. The key memo is scoped by issuer, so the same `kid` string from two different issuers is never conflated.

**Key material is validated defensively** (a compromised JWKS source must not enable offline forgery):

- **RSA:** modulus **2048–16384 bits** or the key is rejected.
- **EC:** the point must lie on its declared curve (`P-256`/`P-384`/`P-521`); off-curve or identity points are rejected. Unsupported curves are rejected.

---

## 5. JWKS retrieval

```
issuer ──► cache hit? ──► yes ─► use cached JWKS
              │
              no
              ▼
        singleflight (per issuer) ──► resolve jwks_uri ──► fetch ──► validate ──► cache
```

- **Discovery:** unless the issuer sets an explicit `jwks_uri`, the service fetches `<issuer>/.well-known/openid-configuration` and uses its `jwks_uri`. The discovery document's own `issuer` field **must equal** the configured issuer (RFC 8414) — a compromised/misconfigured discovery endpoint cannot redirect trust to a different issuer. Discovered URIs are memoized.
- **Caching:** JWKS are cached per issuer with `cache.ttl`, across the memory, DynamoDB, or S3 backend ([cache docs](https://github.com/boogy/aws-oidc-warden/blob/main/internal/cache/CLAUDE.md)).
- **Singleflight:** concurrent cold fetches for one issuer collapse into a single upstream call, so cold-start or rotation storms make exactly one request per issuer.
- **Rotation recovery:** a `kid` miss forces one cache-bypassing refetch (rate-limited per `(issuer, kid)` via `jwks_refetch_cooldown`, default 60s; a `kid` over 256 bytes never refetches); a discovery-driven `jwks_uri` that returns 403, 404 or 410 is re-discovered once, and one whose host cannot be reached, or that answers 200 without a usable key set, is re-discovered on the next fetch.
- **Bounds:** discovery and JWKS responses are read with `io.LimitReader` (1 MB), and a JWKS is rejected if it has **zero** keys or **more than 20**. Rejected JWKS are never cached.

---

## 6. Claim checks

`checkAndNormalizeClaims` applies these to the trusted raw claims (all fail-closed):

| Check                | Rule                                                                                                                           |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `sub`                | present and non-empty                                                                                                          |
| `iat`                | present; not in the future beyond `leeway`                                                                                     |
| `exp`                | present; not expired beyond `leeway`                                                                                           |
| `nbf`                | if present, not in the future beyond `leeway`                                                                                  |
| `max_token_lifetime` | `exp - iat` must not exceed it (default 1h; `0`/unset applies the default, not "disabled")                                     |
| `max_token_age`      | `now - iat` must not exceed it (default 1h; `0`/unset applies the default, not "disabled")                                     |
| **audience**         | **ANY-match** — at least one token `aud` equals one of the issuer's configured `audiences`; an empty set on either side denies |
| `required_claims`    | every configured claim name is present and (if a string) non-empty, checked on the raw claims                                  |

In `apigw` mode a subject or required claim that arrives as the text `<nil>` is rejected as missing. Any other claim keeps that text, so a `none_of` can still match it.

Audiences are **per-issuer isolated**: a token's `aud` is only ever checked against the audience set of _its own_ verified issuer — no cross-issuer leakage.

---

## 7. Canonical subject normalization

`normalizeClaims` converts verified raw claims into `types.Claims`:

1. Copy the standard registered claims (`iss`, `aud`, `exp`, `iat`, `nbf`, `jti`) for every provider.
2. Dispatch to the provider adapter for provider-specific population.
3. **Always** set `Subject` from `adapter.subject(...)` — never from raw JSON.

Two providers ship; the seam is open/closed (add a provider by implementing `providerAdapter` and registering it — no core edits):

- **`github`** — native unmarshal of the full GitHub Actions claim set into the typed struct. Canonical `Subject` defaults to the `repository` claim, overridable via `claim_mappings.subject`.
- **`generic`** — no native struct. Canonical `Subject` **must** come from `claim_mappings.subject` (enforced at config load, re-checked here).

`types.Claims.Subject` is the canonical identity authorization reads. `types.Claims.Raw` (JSON-excluded) carries every verified raw claim, used for condition matching, session-tag mapping, and `required_claims` against provider-native claim names.

---

## 8. SSRF hardening of outbound fetches

Discovery and JWKS fetches are the only outbound requests validation makes. They go through a single hardened `http.Client`, built once at construction:

- **Dial-time IP blocking** — every address the dialer actually connects to is checked _before_ the connection opens (a `net.Dialer` `Control` hook); private, loopback, link-local (covers the `169.254.169.254` cloud-metadata address), unspecified, multicast, CGNAT, benchmarking, documentation and reserved ranges are refused, as is any IPv4-compatible or NAT64 (`64:ff9b::/96`) address whose embedded IPv4 is, and every Teredo (`2001::/32`), 6to4 (`2002::/16`) and local-use NAT64 (`64:ff9b:1::/48`) address. Applied on the original request **and every redirect hop**.
- **DNS-rebinding safe** — the check runs on the connect address itself, so no DNS answer can reach the socket unvalidated.
- **TLS 1.2+** enforced; **HTTPS required** (plain `http://` allowed only for loopback and only under `allow_insecure_issuers`, a dev/test escape hatch).
- **Redirects** capped at 5 hops, each re-validated (scheme + host).

---

## 9. Hardening knobs

All optional, top-level, hot-reloadable (except `allow_insecure_issuers`, which configures the HTTP client built at construction). Full reference in [CONFIGURATION.md](CONFIGURATION.md).

| Key                      | Default | Effect                                                          |
| ------------------------ | ------- | --------------------------------------------------------------- |
| `jwt_leeway`             | `30s`   | Clock-skew allowance for `exp`/`iat`/`nbf`; hard max `120s`     |
| `max_token_lifetime`     | `1h`    | Reject if `exp - iat` exceeds it; `0`/unset applies the default |
| `max_token_age`          | `1h`    | Reject if `now - iat` exceeds it; `0`/unset applies the default |
| `max_token_bytes`        | `8192`  | Pre-parse token length cap; at most `16384`                     |
| `jwks_refetch_cooldown`  | `60s`   | Min interval between forced JWKS refetches per `(issuer,kid)`   |
| `allow_insecure_issuers` | `false` | Dev-only: permit `http://` loopback issuer/`jwks_uri`           |

---

## 10. Failure modes → HTTP status

Validation failures propagate as sentinel errors mapped to HTTP status by the frontend adapters (`internal/handler/errors.go`):

| Condition                                                                                                                | Sentinel                      | HTTP | `errorCode`                   |
| ------------------------------------------------------------------------------------------------------------------------ | ----------------------------- | ---- | ----------------------------- |
| Empty token, token or `x-amzn-oidc-data` over 16384 bytes, bad role, malformed JSON                                      | `ErrTokenTooLarge`, …         | 400  | `invalid_request`             |
| Token over `max_token_bytes`, unknown issuer, bad signature, expired, missing claim, audience mismatch                   | `ErrTokenValidationFailed`    | 401  | `token_invalid`               |
| Issuer discovery, JWKS or ALB key endpoint unreachable, interrupted mid-response or answering 429/5xx (retryable)        | `ErrIssuerKeysUnavailable`    | 503  | `issuer_keys_unavailable`     |
| Role not permitted / account not allowed                                                                                 | `ErrRoleNotPermitted`         | 403  | `permission_denied`           |
| Session policy read error                                                                                                | `ErrSessionPolicyAccess`      | 500  | `policy_error`                |
| Session policy not readable because of S3 throttling, a server fault or the network (retryable)                          | `ErrSessionPolicyUnavailable` | 503  | `session_policy_unavailable`  |
| AssumeRole refused by AWS (`AccessDenied`)                                                                               | `ErrAssumeRoleDenied`         | 403  | `assume_role_denied`          |
| A present claim mapped to a session tag holds a value STS cannot accept (charset, length, list, 2^53+ number)            | `ErrSessionTagInvalid`        | 403  | `session_tag_invalid`         |
| AssumeRole failed for any other reason                                                                                   | `ErrAssumeRoleFailed`         | 500  | `assume_role_failed`          |
| Required audit write failed (`audit_required=true`)                                                                      | `ErrAuditWriteFailed`         | 500  | `audit_write_failed`          |
| Role mappings older than `mappings_max_stale` (retryable)                                                                | `ErrConfigStale`              | 503  | `config_stale`                |
| Tag-auth could not read the role's IAM tags on throttling, a server fault or the network                                 | `ErrRoleTagsUnavailable`      | 503  | `role_tags_unavailable`       |
| `jti_replay_protection`: the issuer and `jti` already obtained credentials; request a fresh token                       | `ErrTokenReplayed`            | 401  | `token_replayed`              |
| `jti_replay_protection`: the replay store could not be written (fails closed); request a fresh token                    | `ErrReplayCheckUnavailable`   | 503  | `replay_check_unavailable`    |
| IdP mode: over 1h for a mapping with neither `idp_token` nor `max_session_duration` over 1h (not under `idp.only`)       | `ErrIdPNotPermitted`          | 403  | `idp_not_permitted`           |
| IdP mode: `subject_template` rendered an unusable `sub` (over 255 bytes or outside ASCII `!`–`~`)                        | `ErrIdPSubjectInvalid`        | 403  | `idp_subject_invalid`         |
| IdP mode: the source identity could not be derived (missing or unusable claim) or overflowed with `reject`               | `ErrIdPSourceIdentityInvalid` | 403  | `idp_source_identity_invalid` |
| IdP mode: STS refused the minted token: fix the role trust policy or the IAM OIDC provider                               | `ErrIdPExchangeDenied`        | 403  | `idp_exchange_denied`         |
| IdP mode: `durationSeconds` outside 900..43200                                                                           | `ErrInvalidDuration`          | 400  | `invalid_duration`            |
| `durationSeconds` above the mapping's `max_session_duration` (1h for `AssumeRole`), or over 1h with no `idp` block       | `ErrDurationExceedsCap`       | 400  | `duration_exceeds_cap`        |
| IdP mode: `durationSeconds` or `session_duration` above the role's `MaxSessionDuration`                                  | `ErrDurationExceedsRoleMax`   | 400  | `duration_exceeds_role_max`   |
| IdP mode: `sessionName` is not 2-64 characters of `[\w+=,.@-]`                                                           | `ErrInvalidSessionName`       | 400  | `invalid_session_name`        |
| IdP mode: a near miss of a configured discovery/JWKS path, or either path while `idp.enabled` is false                   | `ErrIdPPathNotFound`          | 404  | `idp_path_not_found`          |
| IdP mode: not `GET`/`HEAD` on a discovery/JWKS path                                                                      | `ErrMethodNotAllowed`         | 405  | `method_not_allowed`          |
| IdP mode: minted token or packed policy over the STS limit; reduce session tags or the session policy                    | `ErrIdPTokenTooLarge`         | 500  | `idp_token_too_large`         |
| IdP mode: KMS signing unavailable or throttled; also the kill-switch answer over 1h, or for any request under `idp.only` | `ErrIdPUnavailable`           | 503  | `idp_signing_unavailable`     |
| IdP mode: STS could not reach the IdP discovery or JWKS document, or reported the minted token expired                   | `ErrIdPExchangeUnavailable`   | 503  | `idp_exchange_unavailable`    |

---

## 11. Sequence (self mode)

The end-to-end pipeline is the diagram under the table of contents. Key lookup and rotation recovery ([§5](#5-jwks-retrieval)):

![JWKS cache and key rotation](img/jwks-cache.svg)

---

## 12. Security invariants (summary)

1. Unverified `iss` is used for **routing only**; identity/authz use verified, re-asserted claims.
2. Canonical `Subject` is always **derived**, never self-asserted.
3. Algorithm allow-list is **RS/ES 256–512** — never `none`/`HS*`.
4. Key selection pins `kid` + `alg` + `use` + key-type↔alg-family; RSA 2048–16384 bits; EC verified on-curve.
5. Audience is **per-issuer isolated**, ANY-match, empty ⇒ deny.
6. Delegated modes re-validate everything except signature and route through the **same** claim-check path as self mode.
7. Outbound JWKS/discovery fetches are **SSRF-hardened** and bounded.
8. **Fail-closed throughout** — any error denies; no partial credentials.

---

## 13. Source map

| Concern                                          | File                                                                   |
| ------------------------------------------------ | ---------------------------------------------------------------------- |
| Self-mode pipeline, key selection, normalization | `internal/validator/validator.go`                                      |
| Shared claim-check-and-normalize path            | `internal/validator/delegated_claims.go`                               |
| JWKS fetch, discovery, caching, rotation         | `internal/validator/jwks_fetch.go`                                     |
| SSRF-hardened HTTP client                        | `internal/validator/ssrf.go`                                           |
| Forced-refetch rate limiter                      | `internal/validator/refetch_limiter.go`                                |
| Issuer-scoped key memoization                    | `internal/validator/keymemo.go`                                        |
| Extractor interface + self/apigw/alb             | `internal/validator/extractor.go`, `internal/validator/*_extractor.go` |
| Canonical claim struct                           | `internal/types/github.go`                                             |

See also: [ARCHITECTURE.md](ARCHITECTURE.md) · [CONFIGURATION.md](CONFIGURATION.md) · [MULTI_ISSUER.md](MULTI_ISSUER.md) · [LOGGING.md](LOGGING.md) · `internal/validator/CLAUDE.md` (contributor notes).
