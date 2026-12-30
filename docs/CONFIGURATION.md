# AWS OIDC Warden Configuration

The complete configuration reference. If you are setting the service up for the first time, start with [`example-config.yaml`](examples/example-config.md) — a full annotated reference config — and use this document to look up individual keys.

**On this page**

| Section                                                                   | Contents                                                                                         |
| ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| [Configuration Methods](#configuration-methods)                           | Precedence: env vars > file > defaults                                                           |
| [The issuer model](#the-issuer-model)                                     | `issuers[]`, per-issuer fields, the zero-config seed                                             |
| [Authorization](#authorization-role_mappings-role_groups-role_sets)       | `role_mappings`, `role_groups`, `role_sets`, conditions, boolean logic                           |
| [How a grant resolves](#how-a-grant-its-policy-and-its-overrides-resolve) | Session policies, `role_session_name`, per-mapping `session_tags`, **and the ordering foot-gun** |
| [IdP](#idp-optional-identity-provider)                                    | Optional identity-provider mode: `idp` keys, per-mapping `idp_token`, request fields             |
| [Environment Variable Reference](#environment-variable-reference)         | Every `AOW_*` variable, by area                                                                  |
| [Config fragments](#config-fragments)                                     | Splitting mappings across files                                                                  |
| [Validating a config](#validating-a-config)                               | `validate` command for CI: single file, mappings file, fragments                                 |
| [Hot-reloading](#hot-reloading)                                           | S3 refresh and overlay merge semantics                                                           |

## Configuration Methods

Three sources, in **increasing** precedence:

| Source                | Notes                                           |
| --------------------- | ----------------------------------------------- |
| Defaults              | Built in; listed in the tables below            |
| Configuration file    | YAML, JSON or TOML — local path or an S3 object |
| Environment variables | `AOW_` prefix; **overrides the file**           |

<!-- prettier-ignore -->
> [!IMPORTANT]
> The service config file and S3 overlay **ignore unknown top-level keys** with only a `config.warning` (`warning=unknown_config_key`); unknown nested keys are rejected, except the removed `tag_auth.transitive_session_tags: false` (ignored, `warning=removed_config_key`) and the user-chosen keys of map-valued fields (`role_sets` names, claim names under `conditions:`, `session_tags`, `claim_mappings`); `config_fragments`/`mappings_file` reject any top-level key other than `default_issuer`, `role_sets`, `role_mappings`, `role_groups`. A typo'd or renamed top-level key configures nothing while appearing to work, and [`cmd/validate`](#validating-a-config) exits 0 on it unless run with `-strict`.

Keys are case-insensitive. Two keys of one map that differ only in case, such as `conditions` and `Conditions`, fail the load, because only one of them could apply. So does the same key written twice, or a dotted key (`cross_account.enabled: true`) beside a parent that already sets it, is not a map, or is `role_mappings` or `role_groups`.

## The issuer model

> **Breaking change from v1**: the single top-level `issuer` / `audience` / `audiences` scalars are gone. Every trusted OIDC issuer — GitHub Actions, GitLab CI/CD, a custom IdP, or several of each — is declared as an entry in `issuers`. See [MIGRATION_V2.md](MIGRATION_V2.md) for the exact rename table and upgrade steps, and [MULTI_ISSUER.md](MULTI_ISSUER.md) for a walkthrough of onboarding a new provider.

```yaml
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: "github" # native claim struct; canonical subject = "repository" claim
    audiences:
      - "sts.amazonaws.com"
    required_claims:
      - "repository"
    session_tags:
      repo: "repository"
      repo-owner: "repository_owner"

  - issuer: "https://gitlab.com"
    provider: "generic" # mapped-only; must declare claim_mappings.subject
    audiences:
      - "sts.amazonaws.com"
    claim_mappings:
      subject: "project_path"
    required_claims:
      - "project_path"
    session_tags:
      project: "project_path"
```

### `issuers[]` fields

| Config File Key   | Description                                                                                                                                                                                | Default      |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------ |
| `issuer`          | Exact `iss` claim value trusted for this entry. No trailing-slash or case normalization — must match byte-for-byte.                                                                        | (required)   |
| `provider`        | `"github"` (native `types.Claims` struct unmarshal) or `"generic"` (mapped-only via `claim_mappings`).                                                                                     | `"generic"`  |
| `audiences`       | Accepted `aud` values for this issuer; ANY-match. At least one required.                                                                                                                   | (required)   |
| `jwks_uri`        | Explicit JWKS URI; when set, skips OIDC discovery (`<issuer>/.well-known/openid-configuration`).                                                                                           | (discovered) |
| `claim_mappings`  | Canonical field name → raw verified claim name (e.g. `subject: project_path`). `subject` is the only field read; see below.                                                                | (empty)      |
| `required_claims` | Raw verified claim names that must be present, not null and not an empty string, for a token from this issuer.                                                                             | (empty)      |
| `session_tags`    | STS session tag key → raw verified claim name, applied at `AssumeRole` time.                                                                                                               | (empty)      |
| `tag_prefix`      | Tag-auth tag key prefix for this issuer, overriding `tag_auth.tag_prefix` (e.g. `"gh/"` → `gh/subject`). Charset `[A-Za-z0-9_.:/=+@-]{1,64}`; the trailing separator is part of the value. | (global)     |

An entry's **key** is a canonical field name and its **value** is a raw claim name. `subject` is the only field the validator reads, and it is the only one `Validate()` constrains:

- `claim_mappings.subject` may **never** target `iss`, `aud`, `exp`, `nbf`, or `iat`. Each is identical across every token the issuer mints, or carries no identity at all, so making one the canonical subject collapses every caller from that issuer into a single subject — any authenticated caller would then satisfy any other caller's subject pattern.
- `sub` **is** allowed and is the normal mapping for most non-GitHub IdPs. `claim_mappings` is a read-only projection over claims the validator has already verified; naming a claim there cannot shadow or override it.

Keys other than `subject` are accepted rather than rejected: the validator ignores them, but every entry's **value** joins this issuer's auditable-claim set, so `pipeline: pipeline_id` is a supported way to say "also record this claim". `required_claims` is rejected as a key, because the setting would not be enforced from here. The trade-off is that a misspelled `subject` key is not caught — on a `generic` issuer the missing `claim_mappings.subject` is still a load error, but a `github` issuer silently keeps its `repository` default.

`session_tags` keys must match the STS tag-key charset `^[A-Za-z0-9 _.:/=+@-]{1,128}$`; a key that doesn't is a config validation error. Keys may not start with `aws:` (any case, reserved by STS), may not differ from another key only by case (STS compares keys case-insensitively), and the issuer's tags plus the authorizing mapping's may not exceed 50 (the STS limit). **Write them lower-case.** The config loader lower-cases every key before the spec is unmarshalled, so `CostCenter: cost_center` reaches STS as `costcenter` — the case is gone before validation could object, and no error is raised. If an ABAC policy needs a mixed-case tag key, the warden cannot produce one.

**Provider-specific behavior**: `provider: "github"` unmarshals the token into the native `types.Claims` struct (all of GitHub's OIDC claims — `repository`, `ref`, `actor`, `workflow_ref`, etc. — are available for `conditions` without any `claim_mappings`), and its canonical `subject` defaults to the `repository` claim (`owner/repo`) unless overridden. Every other `provider` value is `"generic"`: only the claims listed in `claim_mappings` are given canonical names, and `claim_mappings.subject` **must** be set — `Validate()` rejects a non-`github` issuer that omits it.

### Zero-config seed

If no config file is found, `LoadConfig()` seeds a single default GitHub Actions issuer equivalent to:

```yaml
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: "github"
    audiences: ["sts.amazonaws.com"]
    required_claims: ["repository"]
    session_tags:
      repo: "repository"
      repo-owner: "repository_owner"
      ref: "ref"
      ref-type: "ref_type"
      actor: "actor"
      event-name: "event_name"
```

This only happens when no config file is found. An env-only S3 overlay starts from the seed, so declare `issuers` in the overlay to replace it. If a config file (or S3 object) _is_ present but declares an empty `issuers` list, `Validate()` hard-fails — the seed never masks a misconfigured file.

An `issuers` key declared anywhere — a config file, or a hot-reloaded S3/remote payload — is authoritative: it replaces the existing `issuers` list outright rather than merging onto it entry-by-entry. This matters for hand-written or remotely served configs, since it means a payload's own issuer entries are never silently backfilled with the zero-config seed's GitHub defaults.

> **Breaking change**: the seeded `repo` session tag now carries the **full `owner/repo`** string (the raw `repository` claim, unmodified), not the bare repo name v1 produced by stripping the owner. See [SESSION_TAGGING.md](SESSION_TAGGING.md) and [MIGRATION_V2.md](MIGRATION_V2.md).

## Authorization: role_mappings, role_groups, role_sets

v2 renames the repo-centric `repo_role_mappings` to the provider-neutral `role_mappings`, matched on `(issuer, subject)` instead of `(repo)`. Two DRY conveniences sit on top: `role_groups` (expand one set of role/condition defaults across many subjects) and `role_sets` (named, reusable ARN lists).

```yaml
default_issuer: "https://token.actions.githubusercontent.com" # only needed with >1 issuer

role_sets:
  readonly:
    - "arn:aws:iam::123456789012:role/github-actions-readonly"
  deployers:
    - "arn:aws:iam::123456789012:role/github-actions-deploy"
    - "arn:aws:iam::123456789012:role/github-actions-deploy-secondary"

role_mappings:
  # one pattern, or a list of them sharing everything else
  - subject:
      - "octo-org/frontend"
      - "octo-org/backend"
    roles: ["@readonly"]
    conditions:
      ref: "refs/heads/main"

  - subject: "octo-org/api"
    issuer: "https://token.actions.githubusercontent.com" # explicit; overrides default_issuer
    roles: ["@deployers"]
    conditions:
      ref: "refs/heads/main"
      event_name: "push"

  - subject: "group/project" # GitLab project_path
    issuer: "https://gitlab.com"
    roles: ["@readonly"]

role_groups:
  - issuer: "https://token.actions.githubusercontent.com"
    subjects:
      - "octo-org/service-a"
      - "octo-org/service-b"
      - "octo-org/service-c"
    defaults:
      roles: ["@readonly"]
      conditions:
        event_name: "push"
```

| Concept         | Replaces (v1)        | Notes                                                                                                                                                                                                 |
| --------------- | -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `role_mappings` | `repo_role_mappings` | `subject` replaces `repo`; each entry binds to one `issuer` (explicit, `default_issuer`, or the sole configured issuer).                                                                              |
| `conditions`    | `constraints`        | Any raw claim name as the key (`ref`, `event_name`, `repository`, `project_path`, …), with one pattern or a list of patterns as the value, plus the `all_of`/`any_of`/`none_of` boolean groups below. |
| `role_sets`     | (new)                | Named `[]string` ARN lists; reference as `"@name"` inside any `roles` list. Resolved once at `Validate()`, before the requested-role gate.                                                            |
| `role_groups`   | (new)                | Expands to one `role_mappings` entry per `subjects[]` entry, sharing `issuer` + `defaults` (roles/conditions/session_policy). Re-expanded on every `Validate()`.                                      |
| `subject`       | `repo`               | One anchored pattern or a **list** of them. A list expands to one internal mapping per element, each anchored and validated independently, all sharing the entry's roles/conditions/policies.         |

`subject` is matched with the same auto-anchored-regex semantics `repo` used (`^(?:pattern)$`) — **keep patterns specific.**

<!-- prettier-ignore -->
> [!WARNING]
> **A pattern that matches every string (`.*`, `.+`, `(?s).*`, `[\s\S]*`, `(.*)`, `^.*$`, `a|.*`) is rejected by `Validate()`** wherever it gates an authorization decision — in `conditions` fields and as a `subject`, including every element of a `subject` list and of `role_groups.subjects`. A wildcard subject would grant its roles to every subject of the bound issuer.
>
> **The check reads the pattern's parse tree.** It rejects "any character, repeated" however it is spelled, but it is not a proof of specificity: a pattern that happens to match everything by another route may still compile, so keep patterns specific.

The other per-element rules are checked at **every** position, not only the first. All three are load errors:

| Rejected                                |                                             |
| --------------------------------------- | ------------------------------------------- |
| An empty list                           | `subject: []`                               |
| An empty-string element                 | `subject: ["octo-org/api", ""]`             |
| A repeated element **within one entry** | `subject: ["octo-org/api", "octo-org/api"]` |

Repeating a subject across _different_ entries stays legal — that is how distinct roles, conditions or policies are layered onto one subject.

### Condition keys are claim names

There is one condition mechanism, and it works the same for every issuer: **the key is the raw verified claim to check, and the value is one anchored regex or a list of them.**

```yaml
conditions:
  repository: "octo-org/api" # a single pattern
  actor: ["release-bot", "release-manager"] # a list: ANY may match
  ref: 'refs/tags/v[0-9]+\.[0-9]+\.[0-9]+'
  project_path: "mygroup/myproject" # non-GitHub claims need no special field
  groups: ["platform-team", "sre"]
```

- **Patterns within one claim are OR-ed; separate claims are AND-ed.** So the block above reads: this repository, AND one of those two actors, AND a release tag, AND …
- **Any claim the token carries can be used**, whether or not this project models it — nothing about the key list is GitHub-specific. Use the claim name your provider mints (`project_path`, `groups`, `sub`, `oid`, …).
- Values are auto-anchored (`^(?:pattern)$`), so a string with no regex metacharacters behaves like `==`. A `.` is a metacharacter that matches any character: `acme/billing.api` also matches `acme/billing-api`, so write `acme/billing\.api` for a literal dot. A `subject` or condition value that is literal apart from bare dots logs the `pattern_unescaped_dot` warning, which fails `validate -strict`.
- A claim whose value is itself a list matches when any element matches (see "List-valued claims" below).

Three keys that predated this were spelled differently from the claim they checked. **v3 removes them** — write the claim name instead:

| Removed key (≤ v2) | Write instead        | Claim checked        |
| ------------------ | -------------------- | -------------------- |
| `branch`           | `ref`                | `ref`                |
| `environment`      | `runner_environment` | `runner_environment` |
| `actor_matches`    | `actor`              | `actor`              |

`environment` is the one to look at twice: it is now a claim key like any other, and it checks GitHub's **deployment-environment** claim — the `environment:` a job declares — not the runner type. A v2 config carrying `environment: "github-hosted"` will not error; it will gate on a deployment environment named `github-hosted`, which no job declares, and deny. Rename it to `runner_environment` when upgrading. See [MIGRATION_V3.md](MIGRATION_V3.md).

Four keys are **reserved** and are not read as claim names: `all_of`, `any_of`, `none_of`, and `claims`. A claim that happens to be named like one of them is still gateable — nest it under `claims:`, whose keys are always raw claim names:

```yaml
conditions:
  ref: "refs/heads/main" # ordinary key
  claims:
    all_of: "a-claim-really-named-all_of"
    environment: "production" # identical to writing it at the top level
```

Entries under `claims:` are AND-ed with everything else on the node — it is a spelling, not a separate evaluation mode.

For an issuer configured with `provider: github`, `Validate()` warns when a condition names a claim GitHub does not issue (`reposiory`, `event-name`) — a misspelled claim can never match, so the mapping would silently stop authorizing. It is a warning, not an error: the issuer's own `claim_mappings` / `required_claims` / `session_tags` claims count as known, and generic issuers are never warned about, since their claim vocabulary is whatever their provider mints. The same typo inside a `none_of` is warned about in stronger terms — there it removes a veto rather than adding one; see [Semantics to know](#boolean-logic-in-conditions) below.

### Boolean logic in conditions

Entries at the same level are AND-ed — that has always been true and still is. Three group keys add the rest of boolean logic:

| Key       | Holds when                                            |
| --------- | ----------------------------------------------------- |
| `all_of`  | every listed condition holds                          |
| `any_of`  | at least one listed condition holds                   |
| `none_of` | no listed condition holds (one entry = a plain "not") |

Each group takes a **list of conditions**, and each entry is a full condition block — claim predicates and further groups. On one node, the claim predicates and all three groups are AND-ed together.

```yaml
role_mappings:
  - subject: "octo-org/api"
    roles: ["@deployers"]
    conditions:
      ref_type: "tag" # AND'd with both groups below
      any_of:
        - ref: 'refs/tags/v[0-9]+\.[0-9]+\.[0-9]+'
        - all_of:
            - ref: "refs/tags/hotfix-.+"
            - actor: ["release-bot"]
      none_of:
        - runner_environment: "sandbox"
```

Reads as: a tag build, from either a release tag or a bot-driven hotfix tag, never on the sandbox runner.

![Condition tree for the example above, with traced runs](img/condition-logic.svg)

There is deliberately no `not`, `xor`, or `n_of` operator: `all_of` / `any_of` / `none_of` with nesting is functionally complete — every boolean expression can be written as nested `any_of`-of-`all_of` — and a one-entry `none_of` already is `not`.

**Rules `Validate()` enforces at load time** (never at request time — nothing here costs a request anything):

- Nesting is capped at **5 levels** (the top-level `conditions:` block is level 1).
- One mapping's condition tree is capped at **64 nodes** total.
- An empty group (`any_of: []`) is rejected — it reduces the gate to a constant. A group or `claims` key written with no value (`none_of:`) is rejected too, even beside other predicates.
- A group member that gates nothing (`- {}`) is rejected — an always-true member makes an `any_of` always pass and a `none_of` always fail. The whole block is checked the same way: `conditions: {}`, `conditions:` with nothing under it (an explicit `conditions: null` included — YAML cannot tell the two apart), or a block whose every key was written with no value, is rejected — each would authorize every request that reaches the mapping. Omit `conditions` entirely for an unconditional mapping.
- The match-everything rejection (`.*`, `.+`, `(?s).*`, `[\s\S]*`, `(.*)`, `^.*$`, `a|.*`) applies at every nesting level, exactly as it does at the top.
- A key that names no claim (`"": "pattern"`) is rejected — it reads as a gate but can never match any claim.
- Errors name the offending node by path, e.g. `conditions.any_of[1].all_of[0]: invalid pattern for "ref"`. When a block has more than one bad entry, the reported one is stable across restarts (claim keys are compiled in sorted order).

**Semantics to know:**

- **`none_of` is exact negation.** A member naming a claim the token does not carry, or carries as JSON `null`, cannot match, so its negation holds and the `none_of` **passes**. If you need the claim to be present, add it as a flat predicate alongside the group, or list it in that issuer's `required_claims`.
- **`none_of` is the one place a typo fails open.** Everywhere else a key that can never match makes the mapping stop authorizing; inside a `none_of` it makes a veto that can never fire, so the mapping authorizes what you wrote it to refuse. `Validate()` warns about this specifically for `provider: github` (with different wording from the ordinary typo warning), but a generic issuer has no vocabulary to check against — spell claim names in a `none_of` against the token you actually receive.
- **A `none_of` member with two keys is a negated AND, not two vetoes.** `none_of: [{actor: mallory, event_name: pull_request}]` denies only a run that is both, so `mallory` on a `push` is still authorized. Write one member per thing you want to refuse:

  ```yaml
  none_of:
    - actor: "mallory"
    - event_name: "pull_request"
  ```

- **A claim is matched on its VALUE, not its JSON type.** Patterns are regexes and a regex needs text, so every scalar claim is rendered to its canonical text before matching — the same rendering the audit record and the session tag use. Strings pass through unchanged; a JSON bool reads as `true`/`false`; a JSON number reads as its integer form (`42`, not `4.2e+01`) below 2^53 in magnitude; larger numbers are unreadable (see below). So `email_verified: "true"` matches whether the issuer mints the string `"true"` or the bool `true`, and `run_id: "42"` matches the number `42`. This matters only for issuers that mint non-string claims — every GitHub Actions claim is a string. Before v3.0.0 a positive predicate on a bool or number could never match, so a mapping gated on one silently authorized nobody.
- **A missing or unreadable claim never satisfies a positive predicate.** Absent, `null`, and object-valued claims have no text to compare, so a positive condition on one denies.
- **Under `none_of`, an unreadable claim fires the veto.** Inside a `none_of`, "cannot be compared" must not become "the veto does not fire", or `none_of: [{profile: "gold"}]` on an object-valued `profile` would authorize the very caller it names. So under an odd number of `none_of` groups a member whose claim has no readable text — or whose text contains a newline, which `.` cannot match — counts as **satisfied**, firing the veto and denying. Readable values are judged on their merits in both directions: `none_of: [{email_verified: "false"}]` vetoes the JSON bool `false` and does **not** veto `true`. Absence, a `null` claim included, is _not_ this case and keeps its exact-negation meaning (bullet above).
- **The two polarities are exact complements.** Both read the claim the same way, so for any readable claim without a newline a bare predicate authorizes exactly when the matching `none_of` denies. Polarity toggles per `none_of` rather than latching: a `none_of` nested inside a `none_of` is positive again and means what the bare predicate means. (Before v3.0.0 this identity did not hold for non-string claims — the negated path read values while the positive path read types.)
- **A number at or above 2^53 in magnitude is unreadable.** JSON numbers decode as float64, so such a value may be a rounded neighbour of the real one; it never matches a pattern, fires a `none_of` veto, denies the request 403 `session_tag_invalid` when a session tag maps it, and fails a `{claim:…}` SourceIdentity. Have the issuer mint large ids as strings.
- **List-valued claims match on ANY element.** A claim like `groups: ["team-a", "team-b"]` satisfies `groups: "team-a"`. Each element is read through its canonical text just like a scalar, so a numeric element matches on its own value in both polarities. This makes `any_of`/`none_of` work directly against group, scope, and role lists from GitLab, Okta, or Entra. Under `none_of`, a list carrying an unreadable element is undecidable and fires the veto. Note the two lists are independent: a list of _patterns_ is satisfied when any pattern matches, and a list-valued _claim_ is matched when any element matches.
- **An empty pattern (`ref: ""`), an empty list (`ref: []`), or a key written with no value at all (`ref:`) is rejected at load time.** All three read as a predicate but gate nothing; before v3.0.0 an empty string was silently ignored and a valueless key was indistinguishable from an omitted one, which quietly widened the gate.
- **A mixed-case claim name is gateable, and matching is collision-first.** The config loader folds every key to lower case before it is read, so `emailVerified:` reaches the matcher as `emailverified`. Claim lookup compensates, in this order: **collision, then exact, then case-folded**. Write the claim name in whatever case the issuer mints — `isContractor`, `emailVerified`, `groupIds` all work. The one case that denies is genuine ambiguity: if a token carries two claims that differ only in case (`Role` and `role`), the lookup refuses to guess. Two details of that deny are deliberate and worth knowing before you reason about a `none_of` veto:

  - **An exact match does not settle a collision.** The key reaching the matcher has already been lower-cased, so `role` is equally consistent with an operator who wrote `Role`; an exact hit sitting beside a differently-cased twin is still two candidate claims for one key, with nothing to say which was meant. The collision check therefore runs first and is _not_ skipped when the exact lookup would succeed.
  - **Ambiguity denies the whole mapping, not just the predicate.** A leaf that merely fails to match is polarity-dependent: under `none_of`, a veto that cannot resolve its claim cannot fire, so the group passes and the mapping authorizes exactly the caller the veto was written to exclude. Evaluation therefore denies the entire mapping once the walk finishes, independently of where the collision sat in the tree or how many negations enclose it.

  Absence and ambiguity are deliberately different: an absent claim genuinely gives a veto nothing to fire on, while an ambiguous one means the gate cannot determine the value it was told to gate on — and a gate that cannot know must deny. Before v3.0.0 a mixed-case key could never match at all, which was safe under a plain AND but not under `none_of`, for the same reason.

- **Pattern values are coerced to strings.** A YAML scalar written unquoted (`ref: 123`, `ref_protected: true`) is decoded as the pattern `123` / `true`, not rejected. Always quote patterns: some values are rewritten first, so `1.10` becomes `1.1`, `007123` becomes `3667`, `True` becomes `true`, and a `none_of` entry written that way blocks nobody. In YAML, a number or boolean in a condition or subject whose text changes logs the `pattern_value_rewritten` warning, which fails `validate -strict`; JSON and TOML get no warning.
- **`all_of`, `any_of`, `none_of`, and `claims` are reserved keys** under `conditions:`. A raw claim with one of those exact names can no longer be matched by writing it at the top level — it parses as a boolean group (or as the `claims:` block), and a leftover string value (`any_of: "some-pattern"`) fails to load with a decode error rather than changing meaning silently. Nest it under `claims:` instead, whose keys are always claim names. Nothing else changes about generic claim predicates.

### How a grant, its policy, and its overrides resolve

`Config.AuthorizeRoles(issuer, subject, claims)` unions the roles of every `(issuer, subject)`-matching, condition-satisfying mapping.

Everything else a mapping can specify — session policy, `role_session_name`, extra `session_tags` — then resolves through the **same** `(issuer, subject, role, conditions)` match. That is the point: a role's scoping always travels with the grant that authorized it, and can never be supplied by an unrelated mapping that merely shares the subject. Where several mappings qualify, the first-declared (config order) wins. The same rule picks `max_session_duration`, `session_duration` and `idp_token`, so an earlier broad mapping can cap a later narrow one; a load that hides a later role object's settings this way warns `role_override_shadowed`. An earlier unconditional mapping with the same subject, or a pattern matching a literal subject, ends the comparison: nothing declared after it can win. Neither this nor `unscoped_mapping_outranks_scoped` fires between two different literal subjects, or between a literal subject and a pattern that does not match it: neither pair can match the same token. Literal roles match by exact ARN, so one IAM role granted under two spellings (path or case, e.g. `role/Deploy` and `role/ci/deploy`) is two separate grants; once a `role_pattern` matches the request, the earliest of them decides ([Role patterns](#role-patterns)). The load warns `role_arn_alias`. The same name in another account or partition is another role: no warning, no shared settings. A literal role IAM cannot hold (account not 12 digits, name over 64 characters or outside IAM's charset, region set, unofficial partition) warns `role_unrequestable`: requests for it get 400.

![How a role is authorized: union of mappings, then tags for an unmapped role, then 403](img/authorization-resolution.svg)

The target account gate runs first: a refused account gets 403 `permission_denied` whatever the mappings say.

<!-- prettier-ignore -->
> [!WARNING]
> **Ordering foot-gun.** "First-declared wins" applies only among mappings that actually grant the requested role. If a broad mapping grants a role with **no** `session_policy`, and a later narrower mapping grants that *same* role *with* one, the broad mapping wins on order and the role is assumed **unscoped** — the narrow mapping's policy never applies.
>
> This follows from the union semantics of `AuthorizeRoles` (the broad entry did explicitly grant the role), but it is rarely what you intend. **Declare the scoped mapping first**, or don't grant a policy-scoped role from a broader policy-less entry.
>
> Before v2.1.0 this lookup ignored both the requested role and conditions, so an unrelated broad mapping sharing only the *subject* could strip a privileged role's session policy. See the [2.1.0 changelog](https://github.com/boogy/aws-oidc-warden/blob/main/CHANGELOG.md).

#### Per-mapping `role_session_name`

`role_mappings[].role_session_name` and `role_groups[].defaults.role_session_name` override the global `role_session_name` for roles granted by that mapping, so CloudTrail can name the requester instead of the service.

|                    |                                                                                                                                                        |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Precedence**     | Per-mapping wins; then the caller `sessionName` if the mapping sets `allow_session_name: true` (else it is ignored); global is the fallback            |
| **Empty value**    | Indistinguishable from absent                                                                                                                          |
| **Valid charset**  | STS accepts 2–64 chars from `[\w+=,.@-]`. **`/` is excluded**, so a GitHub `owner/repo` subject cannot be used verbatim                                |
| **Invalid value**  | Fails the service at boot, rather than being silently reshaped by the runtime sanitizer                                                                |
| **Not a template** | A `subject` regex matching many repos (or a subject list, or a `role_groups` entry) gets **one** name for the whole set — the field is a static string |

`allow_session_name: true` (on `role_mappings[]` or `role_groups[].defaults`) lets a caller name its own session for roles granted by that mapping. Off by default: another mapping's caller could otherwise reuse a name CloudTrail attributes to someone else. A role granted by tag-based authorization has no mapping, so its caller's `sessionName` is always ignored. A mapping that sets both `allow_session_name: true` and `role_session_name` fails to load.

#### Per-mapping `session_tags`

`role_mappings[].session_tags` and `role_groups[].defaults.session_tags` attach STS session tags **in addition to** the issuer's `session_tags`, for roles granted by that mapping. The keys `session_policy`, `session_policy_file`, `session_duration`, `max_session_duration`, `role_session_name`, `allow_session_name`, `idp_token` and `allowed_accounts` are rejected here, because they are mapping or role settings indented one level too deep.

- **Additive only.** A key the issuer already defines is **rejected at boot**, not silently overridden — the tag feeds ABAC conditions in the target role, and an ignored override would read as applied.
- **No global spec.** Session tags stay per-issuer: different issuers mint different claims, so a global tag spec could not be satisfied by all of them. A mapping adds to whatever its issuer already sets.
- **Tag-auth grants get the issuer spec alone**, since there is no authorizing mapping to add to.

See [SESSION_TAGGING.md](SESSION_TAGGING.md#a-mapping-can-add-tags-never-redefine-them).

#### Per-mapping IdP fields

`role_mappings[]` and `role_groups[].defaults` accept three per-mapping fields. Only `idp_token` and a `max_session_duration` over 1h need an `idp` block ([IdP mode](IDP.md)). Each applies only to roles granted by that mapping (group defaults apply to the expanded mappings).

| Field                  | Default | Notes                                                                                                                                      |
| ---------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `idp_token`            | `false` | Issue this mapping's roles through the IdP while `idp.enabled`, even at 1h. Needs an `idp` block. Implied by over-1h ceilings              |
| `max_session_duration` | `1h`    | The **limit** on the caller's `durationSeconds`, 15m to 12h. Over 1h routes through the IdP                                                |
| `session_duration`     | unset   | The **default** length when the caller omits `durationSeconds`: 15m to 12h, not above the limit. See [Session lifetime](#session-lifetime) |

With `role_sets`, the lowest-order mapping that grants the role decides.

#### Session lifetime

Two keys, one job each:

- `max_session_duration` is the **limit**: the longest session a caller may ask for. A request above it is refused, never shortened.
- `session_duration` is the **default**: the length used when the caller sends no `durationSeconds`. A caller who asks for a length gets it, up to the limit. Over 1h it must not exceed the role's IAM `MaxSessionDuration`.

Both work per entry (`role_mappings`), in `role_groups[].defaults` and per `roles` item, where a role's value replaces the entry's. What a caller gets, by what the effective mapping sets and what the caller sends:

| Mapping sets                                        | Caller sends nothing | Caller asks 30m | Caller asks 6h      |
| --------------------------------------------------- | -------------------- | --------------- | ------------------- |
| nothing                                             | 1h                   | 30m             | refused (limit 1h)  |
| `max_session_duration: 30m`                         | 30m                  | 30m             | refused (limit 30m) |
| `max_session_duration: 12h`                         | 1h                   | 30m             | 6h, through the IdP |
| `max_session_duration: 12h`, `session_duration: 2h` | 2h                   | 30m             | 6h, through the IdP |

With `idp.enabled: false`, a `session_duration` over 1h applies as 1h through `AssumeRole` (logged as `idp.default_duration.capped`); a caller asking over 1h is refused.

```yaml
idp:
  enabled: true
  issuer: "https://idp.example.com"
  audience: "idp-audience-example"
  signing_keys:
    - kms_key_id: "arn:aws:kms:eu-west-1:123456789012:key/00000000-0000-0000-0000-000000000000"
      algorithm: ES256
      status: active

role_mappings:
  - issuer: "https://token.actions.githubusercontent.com"
    subject: "octo-org/long-job"
    max_session_duration: 12h # limit
    session_duration: 2h # default when the caller sends no durationSeconds
    roles:
      - "arn:aws:iam::123456789012:role/LongDeploy"
      - role: "arn:aws:iam::123456789012:role/NightlyBackup"
        session_duration: 6h # this role's default; the limit stays 12h
```

Rules:

- `session_duration` is 15m to 12h in whole seconds and may not exceed the limit (1h when `max_session_duration` is unset). The error names both keys. Validation uses the effective values after a role's overrides.
- A role that sets only one of the two inherits the other from its entry.
- The path follows the effective default: a request that sends nothing against a default over 1h goes through the IdP. With `idp.enabled: false` it gets 1h through `AssumeRole` instead; under [`idp.only`](IDP.md#idp-only-mode) it answers 503 `idp_signing_unavailable`.
- Unset, an omitted request gets `min(1h, limit)`.
- The audit record keeps `requestedDurationSeconds` as the caller sent it.
- Under [`idp.only`](IDP.md#idp-only-mode) the limit is still `max_session_duration` (1h when unset).

#### Per-role settings

A `roles` item is a string or an object. In an object, every key except `role` replaces the entry's value for that role only. `subject` and `issuer` stay entry-level and are rejected on a role. Worked guide: [IAC.md](IAC.md).

```yaml
idp: # required by max_session_duration over 1h
  enabled: true
  issuer: "https://idp.example.com"
  audience: "idp-audience-example"
  signing_keys:
    - kms_key_id: "arn:aws:kms:eu-west-1:123456789012:key/00000000-0000-0000-0000-000000000000"
      algorithm: ES256
      status: active

role_mappings:
  - issuer: "https://token.actions.githubusercontent.com"
    subject: "octo-org/infra"
    conditions:
      event_name: "push"
      ref: "refs/heads/main"
    allow_session_name: true
    session_tags:
      triggered-by: "actor"
    roles:
      - "arn:aws:iam::111122223333:role/InfraAudit" # inherits everything
      - role: "arn:aws:iam::111122223333:role/TerraformPlan"
        conditions:
          event_name: ["pull_request", "push"]
        session_policy_file: "session-policies/terraform-plan.json"
      - role: "arn:aws:iam::111122223333:role/TerraformApply"
        conditions:
          event_name: ["push", "workflow_dispatch"]
          ref: "refs/heads/main"
          environment: "production"
        role_session_name: "terraform-apply"
        max_session_duration: 2h
```

![What each role in the example above resolves to: role setting, then entry setting, then built-in default](img/per-role-precedence.svg)

| Key                                       | Rule                                                                                                           |
| ----------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `role`                                    | An ARN or `@set`; the block applies to every member of the set. Exactly one of `role` or `role_pattern`        |
| `role_pattern`, `allowed_accounts`        | A regex grant; see [Role patterns](#role-patterns)                                                             |
| `conditions`                              | Full condition tree, same limits. Replaces the entry's conditions                                              |
| `session_policy`, `session_policy_file`   | Setting either replaces both                                                                                   |
| `role_session_name`, `allow_session_name` | Setting either replaces both; `allow_session_name: false` is valid and clears an inherited `role_session_name` |
| `max_session_duration`                    | Replaces (the limit)                                                                                           |
| `session_duration`                        | Replaces (the default); the other key is inherited when unset                                                  |
| `idp_token`                               | Replaces; `false` is valid                                                                                     |
| `session_tags`                            | Replaces the entry's tags as a whole; issuer tags still apply                                                  |

Overrides replace and never intersect, so a role can be granted more widely than its entry. They apply inside one entry; other entries matching the same subject still add grants.

These fail to load:

- an empty `conditions`, `session_policy`, `session_policy_file`, `role_session_name`, `session_tags: {}`, `max_session_duration: 0` or `session_duration: 0` on a role (a role cannot set an inherited setting to empty; move it off the entry or use a second entry);
- a role with its own settings listed twice in one entry (same account and name, any path), including through a `@set`;
- an entry-level setting that every role overrides;
- `idp_token: false` on a role with an effective duration over 1h;
- `idp_token: false` on a role while `idp.only` is true;
- a `session_duration` above the effective `max_session_duration` (1h when unset);
- anything the entry-level rules already reject, applied to the effective values.

`config.warning` code: `unconditional_role_beside_conditioned` (a role with no conditions beside conditioned roles).

#### Role patterns

`role_pattern` grants every role whose ARN matches a regex, for example one role name in many accounts. It is a `roles` object key in place of `role` and takes the same per-role settings.

```yaml
roles:
  - role_pattern: 'arn:aws:iam::\d{12}:role/github-deploy'
    allowed_accounts: ["111111111111", "222222222222"] # checked before the regex
  - role_pattern: "arn:aws:iam::123456789012:role/ci-.+"
  - role_pattern: "arn:aws:iam::(111111111111|222222222222):role/team-a/deploy-.+"
    conditions:
      ref: "refs/heads/main"
```

Grammar: `arn:<partition>:iam::<account-regex>:role/[<path-regex>/]<name-regex>`. Each field is matched on its own and anchored:

- The partition is literal, one of the official AWS partitions (`aws`, `aws-cn`, `aws-eusc`, `aws-iso`, `aws-iso-b`, `aws-iso-e`, `aws-iso-f`, `aws-us-gov`).
- The account is a 12-digit ID or a regex with no `:` or `/` (outside `(?:`).
- The name is the text after the last `/`.
- Name and path match case-insensitively. AWS documents role names as unique per account and not distinguished by case.
- A `.` in the name or path matches any character, since IAM allows `.` in both: write `deploy\.prod` for a literal dot. A name or path that is literal apart from bare dots logs the `pattern_unescaped_dot` warning.
- A pattern without a path matches only a request without one. With a path, the request path must match too. To match any path, the root path included, use a class that can match nothing, such as `role/[^ ]*/deploy-.+`; `.*` and `.+` fail to load, and `[^ ]+` skips roles without a path.

A request is checked in this order: the global [`cross_account`](#cross-account-settings) deny- and allow-lists, then the pattern's `allowed_accounts` when set, then the account, path and name regexes. Without `allowed_accounts` the account regex alone decides.

The path narrows a pattern but is not a security boundary. AWS documents role names as unique per account, independent of path, so the name regex must be specific on its own. A request whose name is outside IAM's documented charset (`[A-Za-z0-9_+=,.@-]`, at most 64 characters) or whose path has a character outside `!` to DEL (U+0021–U+007F) is denied before any regex runs. Role trust policies stay the last gate.

These fail to load:

- both `role` and `role_pattern`, or `allowed_accounts` without `role_pattern`;
- a name regex whose matches do not all start or end with at least 3 characters taken from its literals (`.+`, `\w+`, `.*-.*`, `qa.+`, `(a|bb)(c|dd)(e|ff).*`: an alternation counts its shortest branch and ends the count; one class of up to 8 characters counts as one character); `ci-.+`, `(build|deploy)-.+`, `(app|apx)-.+` and `.*-deployer` load;
- a path regex that matches every string (`.*`, `.+`, `(?s).*`); narrow it (`ci/.*`). Other broad paths load: the path is not a security boundary;
- unbalanced parentheses in the path or name regex;
- a path or name regex that turns case folding off (`(?-i)`, `(?-i:…)`);
- a name regex that can match no name in IAM's charset (`$deploy.*`, `deploy .*`); length is checked per request;
- a `/` inside a regex (`deploy-[^/]+`): the last `/` always ends the path;
- a pattern with no regex in any field (use `role:`);
- a regex partition or one not official, a service other than `iam`, an empty path or name;
- an `allowed_accounts` list that is empty, has a duplicate or non-12-digit entry, or lists an account the account regex cannot match;
- when either has its own settings: the same pattern with the same `allowed_accounts` twice in one entry (a plain repeat is ignored), a pattern covering a `role` of the same entry, or a second pattern that may cover the same roles (patterns count as separate only with different partitions, disjoint accounts, different fixed paths, or conflicting literal name prefixes or suffixes).

When a pattern grants a request, literal `role`s naming the same role (same partition, account and name, in any case or path) compete with it by mapping order: the earliest decides the request's settings unless the earliest granting mapping lists the exact spelling. A literal IAM cannot hold (`role_unrequestable`, e.g. one with a region) never competes. A pattern covering a literal role's name under another path warns `role_arn_alias`.

Shadowed-grant warnings compare a pattern with literal roles and with the same pattern in other mappings, not with different overlapping patterns.

A role name any pattern covers in an account is never tag-authorized there, under any path ([Tag-based authorization](TAG_BASED_AUTHORIZATION.md#precedence-mappings--tags-together)). A pattern deny logs the pattern list as `rolePatterns`, each with its `allowed_accounts` when set.

#### Multi-subject entries share one policy

This is the question a multi-subject entry usually raises: the entry's session policy, inline `session_policy` or S3 `session_policy_file`, applies to **every** subject the entry lists. An entry sets one or the other; setting both fails to load, and so does an empty or whitespace-only `session_policy` or `session_policy_file` (`""`, `" "`) on an entry or on `role_groups[].defaults`; `null` or omitting the key still means no policy. The S3 key is a literal string with no subject interpolation, so one entry cannot vary the policy per subject. If you need per-subject policies, declare separate entries.

A session policy only narrows: it must contain an `Allow`, and a Deny-only policy leaves the session with no permissions. See [SESSION_POLICIES.md](SESSION_POLICIES.md).

### Owner-bucketed index

Internally, `Validate()` builds a per-issuer index (`exact` subject / `byOwner` prefix / `any` fallback bucket) so a request only re-checks the mappings that could plausibly match its subject, instead of scanning the whole list. This is a pure performance optimization, and it stays that way because of **two** properties working together: every candidate is re-verified against its compiled pattern (so the index can never authorize something a linear scan wouldn't), and a mapping is only filed in a narrower bucket when every subject it could possibly match provably hashes to that same bucket (so the index can never _miss_ something a linear scan would find). The second half is the subtle one — a mapping filed in a bucket the lookup never consults is simply never seen, and re-verification cannot rescue it.

Bucketing happens per resolved subject, so each element of a `subject` list is classified on its own: `["octo-org/api", "octo-org/svc-.*"]` files one mapping in `exact` and one in `byOwner`. Note that a list is a spelling convenience, not an optimization — N subjects cost the same as N separate entries.

Concretely, a mapping is `byOwner`-bucketed only when its compiled pattern's guaranteed literal prefix contains a `/`. So `"octo-org/(api|web)"` is owner-scoped (every match starts `octo-org/`), while `"octo-org/api|other-org/web"` — whose top-level alternation spans two owners — falls into `any`, where it is checked against every subject, just not via the fast path. (Its branches do share the literal prefix `"o"`, but a prefix with no `/` in it cannot pin down an owner, so the fast path is correctly declined.) The same rule covers patterns whose first slash is quantified (`"octo-org/?api"`, which also matches the slash-less `octo-orgapi`): no guaranteed `/` in the prefix means `any`, never a wrong owner bucket. Before v2.1.0 the owner was inferred from the raw pattern text before its first `/`, which mis-filed exactly those quantified-slash patterns and could drop a mapping the authorize path should have seen.

## `idp` (optional identity provider)

Absent leaves the service unchanged; so does `enabled: false`, except under `idp.only` (all requests 503). Full guide: [IDP.md](IDP.md).

| Key                        | Default                                              | Bounds / values                                                                                                         | Notes                                                                                                                                        |
| -------------------------- | ---------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `only`                     | `false`                                              |                                                                                                                         | Live. Issue every credential through the IdP; see [IDP.md](IDP.md#idp-only-mode)                                                             |
| `enabled`                  | `false`                                              |                                                                                                                         | Live. Kill switch                                                                                                                            |
| `issuer`                   |                                                      | https URL, lowercase host; no port, userinfo, query, fragment or trailing slash                                         | Must differ from every `issuers[]` entry; none of those may contain `#`                                                                      |
| `audience`                 |                                                      | required                                                                                                                | Token `aud` (`audience_mode: static`)                                                                                                        |
| `audience_mode`            | `static`                                             | `static`, `role_arn`                                                                                                    | `role_arn` sets `aud` to the target role ARN                                                                                                 |
| `token_ttl`                | `2m`                                                 | 1m to 5m                                                                                                                | Lifetime of the minted token only, not of the credentials                                                                                    |
| `jwks_uri`                 | issuer origin + `paths.jwks`                         | https URL                                                                                                               | Advertised in discovery                                                                                                                      |
| `paths.discovery`          | `<idp.issuer path>/.well-known/openid-configuration` | must end with that suffix                                                                                               |                                                                                                                                              |
| `paths.jwks`               | `<idp.issuer path>/.well-known/jwks.json`            |                                                                                                                         |                                                                                                                                              |
| `subject_template`         | `{role_arn}`                                         | must end with `{role_arn}`; also `{account_id}`, `{role_name}`, `{source_issuer}`, `{source_subject}`                   | `{source_subject}` needs `{source_issuer}#` before it                                                                                        |
| `include_source_identity`  | `true`                                               |                                                                                                                         | Adds the AWS source-identity claim to the minted token                                                                                       |
| `source_identity`          | `{issuer}:{subject}`                                 | placeholders `{request_id}`, `{subject}`, `{issuer}` (inbound issuer host and path, not `idp.issuer`), `{claim:<name>}` | Must contain `{issuer}` with more than one issuer, and no two issuers may render the same `{issuer}`, when `include_source_identity` is true |
| `source_identity_overflow` | `truncate`                                           | `truncate`, `reject`                                                                                                    | Over 64 characters                                                                                                                           |
| `sign_timeout`             | `2s`                                                 | > 0                                                                                                                     | Per KMS `Sign` call; a hung call is retried after half of it (at least 1s, at most 4s), so 1s or less leaves no retry                        |
| `jwks_cache_max_age`       | `5m`                                                 | ≥ 1s                                                                                                                    | `Cache-Control` max-age of served documents; 0 uses the default; over `24h` logs the `jwks_cache_max_age_long` warning                                                                              |
| `kms_allowed_regions`      | empty                                                |                                                                                                                         | Regions allowed for MRK primary and replicas; required with an MRK key ARN (`key/mrk-…`); when set, every key ARN's region must be listed    |
| `signing_keys[]`           |                                                      | at most 5, exactly one `active`                                                                                         | `kms_key_id` (full key ARN) **or** `file` (dev only, refused on Lambda), `algorithm` (`ES384`/`ES256`/`RS256`), `status` (`active`/`verify_only`) |

`idp` is rejected in config fragments. Two traps:

- `idp.paths` must match the path the front end delivers. An HTTP API v2 with a named stage includes it (`/prod/.well-known/jwks.json`), which returns 404 unless configured that way.
- `idp-export` builds the config like the warden (overlay, mappings file, fragments) and exports the effective `idp` block; see [IDP.md](IDP.md#exporting-the-documents-idp-export).

### Request and response

Every request goes to `/verify`. The body takes `token` and `role`, plus:

| Field             | Notes                                                                                                                                                                                                                                            |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `durationSeconds` | 900..43200, up to the limit (`max_session_duration`), never clamped. Omitted = the mapping's `session_duration` (1h while `idp.enabled: false`), else `min(3600, limit)`. `AssumeRole` roles: limit 3600 ([Session lifetime](#session-lifetime)) |
| `sessionName`     | `^[\w+=,.@-]{2,64}$`. Used only with the mapping's `allow_session_name: true`, else ignored; a `role_session_name` overrides it                                                                                                                  |

A mapping with `max_session_duration` over 1h or `idp_token: true` is issued through the IdP while `idp.enabled`; any other uses `AssumeRole`, capped at 1h, unless `idp.only` sends every request through the IdP ([IDP.md § When the IdP is used](IDP.md#when-the-idp-is-used)). The response `data` is the STS credentials (`AccessKeyId`, `SecretAccessKey`, `SessionToken`, `Expiration`); an IdP-issued session adds `issuer`, `roleArn`, `sessionName`, `sourceIdentity`, `durationSeconds`, `tokenId`. The minted token is never returned.

## Environment Variable Reference

### Core Settings

| Environment Variable              | Config File Key               | Description                                                                                                                    | Default                           |
| --------------------------------- | ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | --------------------------------- |
| `AOW_ROLE_SESSION_NAME`           | `role_session_name`           | AWS STS role session name; overridable per-mapping (see [role_mappings](#authorization-role_mappings-role_groups-role_sets))   | `aws-oidc-warden`                 |
| `AOW_S3_CONFIG_BUCKET`            | `s3_config_bucket`            | S3 bucket holding the remote config object                                                                                     | (empty)                           |
| `AOW_S3_CONFIG_PATH`              | `s3_config_path`              | Key/path of the remote config object in that bucket                                                                            | (empty)                           |
| `AOW_CONFIG_RELOAD_INTERVAL`      | `config_reload_interval`      | Hot-reload the S3 config at most this often (e.g. `5m`, at least `1s`); `0` disables                                           | `0` (disabled)                    |
| `AOW_CONFIG_FRAGMENTS`            | `config_fragments`            | Comma-separated fragment sources merged onto base config (local paths or `s3://` — see [Config fragments](#config-fragments))  | (empty)                           |
| `AOW_MAPPINGS_FILE`               | `mappings_file`               | Local path or `s3://` URI of the role-mappings file (see [Split configuration](#split-configuration))                          | (empty)                           |
| `AOW_MAPPINGS_MAX_STALE`          | `mappings_max_stale`          | Refuse requests with `503 config_stale` once mappings are older than this; `0` disables                                        | 3x reload interval (S3 only)      |
| `AOW_S3_CONFIG_BUCKET_OWNER`      | `s3_config_bucket_owner`      | 12-digit account ID sent as `ExpectedBucketOwner` on S3 config reads; required for `s3://` mappings or fragments               | (empty)                           |
| `AOW_SESSION_POLICY_BUCKET`       | `session_policy_bucket`       | S3 bucket for `session_policy_file` lookups; unset with any `session_policy_file` logs `session_policy_bucket_unset` (Warn) | (empty)                           |
| `AOW_SESSION_POLICY_BUCKET_OWNER` | `session_policy_bucket_owner` | 12-digit account ID sent as `ExpectedBucketOwner` on `session_policy_file` reads; unset logs `policy.s3_owner_unpinned` (Warn) | (empty)                           |

`issuers`, `default_issuer`, `role_sets`, `role_mappings`, `role_groups`, and `config_fragment_checksums` are structured values with no flat env-var equivalent — set them in the config file (or a fragment).

### Cache Settings

| Environment Variable        | Config File Key         | Description                                                                                                           | Default  |
| --------------------------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------- | -------- |
| `AOW_CACHE_TYPE`            | `cache.type`            | Cache type (memory, dynamodb, s3)                                                                                     | `memory` |
| `AOW_CACHE_TTL`             | `cache.ttl`             | JWKS cache lifetime, and so the key-revocation window; at most `24h`, larger fails `Validate()`                       | `1h`     |
| `AOW_CACHE_MAX_LOCAL_SIZE`  | `cache.max_local_size`  | Max entries in the local cache tier; raised to the issuer count when lower                                            | `10`     |
| `AOW_CACHE_DYNAMODB_TABLE`  | `cache.dynamodb_table`  | DynamoDB table name                                                                                                   |          |
| `AOW_CACHE_S3_BUCKET`       | `cache.s3_bucket`       | S3 bucket name                                                                                                        |          |
| `AOW_CACHE_S3_PREFIX`       | `cache.s3_prefix`       | S3 key prefix                                                                                                         |          |
| `AOW_CACHE_S3_CLEANUP`      | `cache.s3_cleanup`      | Clean up old cache objects                                                                                            | `false`  |
| `AOW_CACHE_S3_BUCKET_OWNER` | `cache.s3_bucket_owner` | 12-digit account ID sent as `ExpectedBucketOwner` on every S3 cache call; unset logs `cache.s3_owner_unpinned` (Warn) | (empty)  |

`cache.ttl` bounds how long a signing key the issuer has withdrawn keeps verifying tokens: a JWKS is refetched only on a `kid` miss, so a cached key stays trusted until its entry expires, in the local tier and in the shared DynamoDB/S3 store. Keep it short; it cannot exceed `24h`.

Set `cache.s3_bucket_owner` with `cache.type: s3`: the cached JWKS verifies token signatures, so a deleted cache bucket re-created by another account could serve forged keys. A malformed value fails `Validate()`.

Write access to the cache table or bucket is equivalent to impersonating every configured issuer; restrict it as described in [ARCHITECTURE.md § Required IAM Permissions](ARCHITECTURE.md#required-iam-permissions).

### Hardening Knobs

Top-level, apply across every configured issuer and every `jwt_validation.mode`.

| Environment Variable         | Config File Key          | Description                                                                                                          | Default            |
| ---------------------------- | ------------------------ | -------------------------------------------------------------------------------------------------------------------- | ------------------ |
| `AOW_JWT_LEEWAY`             | `jwt_leeway`             | Clock-skew leeway applied to `exp`/`iat`/`nbf` checks                                                                | `30s` (max `120s`) |
| `AOW_MAX_TOKEN_LIFETIME`     | `max_token_lifetime`     | Reject if `exp - iat` exceeds this                                                                                   | `1h`               |
| `AOW_MAX_TOKEN_AGE`          | `max_token_age`          | Reject if `now - iat` exceeds this                                                                                   | `1h`               |
| `AOW_MAX_TOKEN_BYTES`        | `max_token_bytes`        | Raw token length cap enforced before any parsing; at most `16384`                                                    | `8192` (8 KB)      |
| `AOW_MAX_CONFIG_BYTES`       | `max_config_bytes`       | Size cap for the S3 overlay, `mappings_file`, each fragment and each session policy; larger is an error (max 64 MiB) | `1048576` (1 MiB)  |
| `AOW_JWKS_REFETCH_COOLDOWN`  | `jwks_refetch_cooldown`  | Minimum interval between forced JWKS refetches per `(issuer, kid)` — bounds the cost of an unknown-`kid` DoS attempt | `60s`              |
| `AOW_ALLOW_INSECURE_ISSUERS` | `allow_insecure_issuers` | Dev-only: permit `http://` issuer/`jwks_uri` for loopback hosts only (`127.0.0.1`, `::1`, `localhost`)               | `false`            |
| `AOW_JTI_REPLAY_PROTECTION`  | `jti_replay_protection`  | Spend each token's `jti` once, in the DynamoDB cache table; requires `cache.type: dynamodb`, not `alb` mode          | `false`            |

`max_config_bytes` is base-only (file or env): the overlay cannot change the cap that bounds its own read, and one that sets it (or `s3_config_bucket_owner` / `session_policy_bucket_owner` / `log_bucket_owner` / `s3_config_bucket` / `s3_config_path`) to a different value logs an `overlay_base_only_keys_ignored` warning. The same warning names `cache` keys an overlay cannot change (see [Hot-reloading](#hot-reloading)). `max_token_bytes: 0`, `max_config_bytes: 0`, `max_token_lifetime: 0`, and `max_token_age: 0` mean "use the default", not "disable". `jwt_leeway: 0` is honored as zero leeway; only an unset `jwt_leeway` gets the `30s` default. There is currently no way to opt out of the `max_token_lifetime`/`max_token_age` caps entirely; set them to a large duration instead. A number without a unit is read as nanoseconds, so a non-zero `max_token_lifetime` or `max_token_age` under `1s` is a config validation error, and a `jwt_leeway`, `jwks_refetch_cooldown`, `cache.ttl` or `idp.sign_timeout` under `1ms` logs a `duration_without_unit` warning. A negative value for any of these knobs is a config validation error; `jwt_leeway` above `120s` and `max_token_bytes` above `16384` (the handler's fixed token cap) are also rejected.

`jti_replay_protection: true` denies a token without a `jti` (`401 token_invalid`) and a second use of the same issuer and `jti` (`401 token_replayed`); a store failure fails closed (`503 replay_check_unavailable`). It costs one DynamoDB write per issued credential and needs no new IAM action. A client must request a fresh token per role request. Enabling it with `cache.type` `memory` or `s3`, or with `jwt_validation.mode: alb`, fails `Validate()`. See [ARCHITECTURE.md — Token Replay](ARCHITECTURE.md#5-token-replay).

### Logging & Audit Settings

| Environment Variable           | Config File Key           | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | Default |
| ------------------------------ | ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------- |
| `AOW_LOG_TO_S3`                | `log_to_s3`               | Enable logging to S3 (in addition to CloudWatch)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | `false` |
| `AOW_LOG_BUCKET`               | `log_bucket`              | S3 bucket for logs                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | (empty) |
| `AOW_LOG_BUCKET_OWNER` | `log_bucket_owner` | 12-digit account ID sent as `ExpectedBucketOwner` on audit writes to `log_bucket`; base-only | (empty) |
| `AOW_LOG_PREFIX`               | `log_prefix`              | S3 key prefix for logs                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | (empty) |
| `AOW_LOG_LEVEL`                | `log_level`               | Must be one of `debug`/`info`/`warn`/`error` — validated at config load. **Not currently wired to the slog handler's verbosity**; see the gotcha below.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | `info`  |
| `AOW_LOG_CLAIM_VALUES`         | `log_claim_values`        | Include claim VALUES (canonical subject, raw `sub`, audience, session tag values) in structured logs and the audit record. On by default so each record identifies who made the request; set `false` to suppress claim values in both the log stream and audit records.                                                                                                                                                                                                                                                                                                                                                                    | `true`  |
| `AOW_AUDIT_REQUIRED`           | `audit_required`          | Make the audit-record write a hard, fail-closed dependency: an allow decision only returns credentials after the audit record is durably written; requires `log_to_s3=true` + `log_bucket` set. Default `true`, but stays a no-op (decisions still logged to CloudWatch, warning logged at boot) until `log_to_s3`+`log_bucket` are also configured — so zero-dependency startup still works with no S3 bucket configured; **set `false`** to opt out of the fail-closed guarantee once S3 logging is configured. See [LOGGING.md](LOGGING.md#production-hardening-recommendation).                                                        | `true`  |
| `AOW_SESSION_TAGS_TRANSITIVE`  | `session_tags_transitive` | **RECOMMENDED: set to `true`.** Marks every session tag attached to `AssumeRole` transitive, so the requester's identity survives further role chaining by the target role and cannot be altered downstream. Without it, a session tag is dropped at the first role hop, and any ABAC policy past that hop can no longer see who the original caller was. Default `false` only for upgrade safety — transitive tags are immutable downstream, so turning this on breaks a target role that re-tags with the same keys while chaining. See [TAG_BASED_AUTHORIZATION.md](TAG_BASED_AUTHORIZATION.md#role-chaining--transitive-session-tags). | `false` |
| `LOG_LEVEL` (no `AOW_` prefix) | N/A                       | Sets the initial `slog` handler level at process bootstrap, **before** config is loaded (`internal/handler/bootstrap.go`). This is the env var that actually controls verbosity in the Lambda deployments.                                                                                                                                                                                                                                                                                                                                                                                                                                 | `info`  |

> **Gotcha**: `log_level`/`AOW_LOG_LEVEL` is validated (rejects an unknown level name) but is **not** currently applied to the running `slog` handler — the handler's level is set once, at bootstrap, from the bare `LOG_LEVEL` env var (Lambda) or the `-log-level` CLI flag (`cmd/local`). If you need to change verbosity, set `LOG_LEVEL` (Lambda) or `-log-level` (local), not `AOW_LOG_LEVEL`. See [LOGGING.md](LOGGING.md).

See [LOGGING.md](LOGGING.md) for the full audit-record schema and the standardized decision log line.

### Tag-Based Authorization Settings

Optional, disabled by default. When enabled, a role may be assumed via its IAM tags even if it's not listed in `role_mappings`/`role_groups`. See [TAG_BASED_AUTHORIZATION.md](TAG_BASED_AUTHORIZATION.md) for the tag reference and IAM setup, and [MULTI_ISSUER.md](MULTI_ISSUER.md) for the v2 canonical `subject`/`issuer` tags.

| Environment Variable       | Config File Key        | Description                                                                                                     | Default |
| -------------------------- | ---------------------- | --------------------------------------------------------------------------------------------------------------- | ------- |
| `AOW_TAG_AUTH_ENABLED`     | `tag_auth.enabled`     | Enable tag-based authorization                                                                                  | `false` |
| `AOW_TAG_AUTH_TAG_PREFIX`  | `tag_auth.tag_prefix`  | Default namespace prefix for authorization tag keys (per-issuer `issuers[].tag_prefix` overrides it; file-only) | `aow/`  |
| `AOW_TAG_AUTH_DEFAULT_ORG` | `tag_auth.default_org` | Org prefix for bare `aow/repo` tokens (e.g. `"api"` → `"<org>/api"`); must not contain `/` or whitespace        | (empty) |

`tag_auth`'s identity gate now accepts the canonical `<prefix>subject` tag (any issuer's subject) in addition to the legacy `<prefix>repo`/`<prefix>repo-owner` tags (GitHub-shaped subjects only). With more than one issuer configured, `Authorize()` also requires a matching `<prefix>issuer` tag on the role — a role with no `<prefix>issuer` tag cannot be reached via tag-auth once a second issuer is added, preventing a role scoped to one issuer's subjects from being reachable by another issuer's identically-shaped subject. See [MULTI_ISSUER.md](MULTI_ISSUER.md).

### Cross-Account Settings

Enabled by default, and a **policy gate**: `false` hard-blocks every cross-account operation — both role assumption and, for `tag_auth`, IAM tag reads — regardless of `role_mappings` or `tag_auth` settings. Role assumption is always **direct**, hub → target, one hop, using the warden's own credentials; the per-account spoke role is used only so `tag_auth` can read a target role's IAM tags cross-account (`iam:GetRole`) — it never assumes the target role itself. Cross-account sessions are capped at 1h whenever the warden's own credentials are a role session (always true on Lambda, same-account assumes included) — see [Session Security](ARCHITECTURE.md#3-aws-integration-security). See [TAG_BASED_AUTHORIZATION.md](TAG_BASED_AUTHORIZATION.md#cross-account) and the worked example in [examples/cross-account/](examples/cross-account/).

| Environment Variable                       | Config File Key                        | Description                                                                                                                                                  | Default     |
| ------------------------------------------ | -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------- |
| `AOW_CROSS_ACCOUNT_ENABLED`                | `cross_account.enabled`                | Policy gate: required `true` for any cross-account operation (assumes and tag reads); `false` fails closed                                                   | `true`      |
| `AOW_CROSS_ACCOUNT_SPOKE_ROLE_NAME`        | `cross_account.spoke_role_name`        | Role assumed in each member account, used only for cross-account tag reads (`tag_auth`)                                                                      | `aow-spoke` |
| `AOW_CROSS_ACCOUNT_EXTERNAL_ID`            | `cross_account.external_id`            | Optional external ID for the hub→spoke trust; never sent on the hub→target assume                                                                            |             |
| `AOW_CROSS_ACCOUNT_SPOKE_SESSION_DURATION` | `cross_account.spoke_session_duration` | Hub→spoke session length; capped at `1h` (the spoke hop is a chained session, which AWS limits to 1 h)                                                       | `15m`       |
| `AOW_CROSS_ACCOUNT_ALLOWED_ACCOUNTS`       | `cross_account.allowed_accounts`       | Comma-separated member account IDs allowed as assume targets (must be 12 digits; hub always allowed; empty = any account in any partition)                   | (empty)     |
| `AOW_CROSS_ACCOUNT_DENIED_ACCOUNTS`        | `cross_account.denied_accounts`        | Comma-separated account IDs never assumed into, even with an empty allow-list (12 digits; never the hub; not also allowed)                                   | (empty)     |

### IdP Settings

Applied only when the config file or S3 object already carries an `idp:` block; env alone never creates it. `AOW_IDP_ONLY=true` without a block fails the load; an unparseable `AOW_IDP_ONLY` fails the load or reload with or without one. `signing_keys` and `paths` are file/S3 only. Env beats S3 on every reload, including `AOW_IDP_ENABLED`.

| Environment Variable               | Config File Key                | Default                          |
| ---------------------------------- | ------------------------------ | -------------------------------- |
| `AOW_IDP_ENABLED`                  | `idp.enabled`                  | `false`                          |
| `AOW_IDP_ONLY`                     | `idp.only`                     | `false`                          |
| `AOW_IDP_ISSUER`                   | `idp.issuer`                   |                                  |
| `AOW_IDP_AUDIENCE`                 | `idp.audience`                 |                                  |
| `AOW_IDP_AUDIENCE_MODE`            | `idp.audience_mode`            | `static`                         |
| `AOW_IDP_TOKEN_TTL`                | `idp.token_ttl`                | `2m` (1m to 5m)                  |
| `AOW_IDP_JWKS_URI`                 | `idp.jwks_uri`                 | issuer origin + `idp.paths.jwks` |
| `AOW_IDP_SUBJECT_TEMPLATE`         | `idp.subject_template`         | `{role_arn}`                     |
| `AOW_IDP_INCLUDE_SOURCE_IDENTITY`  | `idp.include_source_identity`  | `true`                           |
| `AOW_IDP_SOURCE_IDENTITY`          | `idp.source_identity`          | `{issuer}:{subject}`             |
| `AOW_IDP_SOURCE_IDENTITY_OVERFLOW` | `idp.source_identity_overflow` | `truncate`                       |
| `AOW_IDP_SIGN_TIMEOUT`             | `idp.sign_timeout`             | `2s`                             |
| `AOW_IDP_JWKS_CACHE_MAX_AGE`       | `idp.jwks_cache_max_age`       | `5m`                             |
| `AOW_IDP_KMS_ALLOWED_REGIONS`      | `idp.kms_allowed_regions`      | empty (comma-separated)          |

### JWT Validation Mode Settings

| Environment Variable                     | Config File Key                      | Description                                                                           | Default                                     |
| ---------------------------------------- | ------------------------------------ | ------------------------------------------------------------------------------------- | ------------------------------------------- |
| `AOW_JWT_VALIDATION_MODE`                | `jwt_validation.mode`                | JWT validation mode (`"self"`, `"apigw"`, or `"alb"`)                                 | `"self"`                                    |
| `AOW_JWT_VALIDATION_ALB_EXPECTED_SIGNER` | `jwt_validation.alb_expected_signer` | ARN of the trusted ALB; **required** in ALB mode to prevent cross-ALB token injection | (empty, startup fails if unset in alb mode) |

> **Multi-issuer restriction**: `alb` mode trusts an upstream (ALB OIDC) that has already verified the token against a single issuer, so it requires **exactly one** entry in `issuers` — `Validate()` fails otherwise, at cold start and on reload (`jwt_validation.mode alb requires exactly one configured issuer, got %d`). `apigw` mode has no such restriction: each route's JWT Authorizer pins its own issuer, and `APIGWExtractor` resolves the matching `issuers` entry per request from the authorizer-verified `iss` claim, so `issuers` may hold any number of entries in `apigw` mode. See [MULTI_ISSUER.md](MULTI_ISSUER.md#alb-mode-is-single-issuer-only).

> **Trust boundary warning**: in `apigw` mode, `lambda:InvokeFunction` on this function is equivalent to full identity impersonation — the service trusts upstream-injected claims with no signature check, and the only bypass guard rejects empty claims, not forged ones. Restrict the function's invoke/resource policy to the fronting API Gateway only. See [TOKEN_VALIDATION.md §2.2](TOKEN_VALIDATION.md#22-trust-boundary-lambdainvokefunction-is-identity-impersonation-in-apigw-mode).

### Other Settings

| Environment Variable | Description                                                                                | Default  |
| -------------------- | ------------------------------------------------------------------------------------------ | -------- |
| `CONFIG_NAME`        | Config file name (without extension)                                                       | `config` |
| `CONFIG_PATH`        | Config file directory                                                                      | `.`      |
| `CONFIG_FILE`        | Exact config file; overrides `CONFIG_NAME`/`CONFIG_PATH` and skips `/etc/aws-oidc-warden/` | (empty)  |

`/etc/aws-oidc-warden/` is searched first, then `CONFIG_PATH`. The first of those directories holding a `<CONFIG_NAME>.{yaml,yml,json,toml}` file wins; two such files there is an error, as is a directory holding only another viper format (e.g. `config.hcl`). `$HOME` and `$VAR` in `CONFIG_PATH` are expanded; an empty `CONFIG_PATH` searches only `/etc/aws-oidc-warden/`. A directory the service may not search is skipped with the `config_dir_unreadable` warning.

## Split configuration

`mappings_file` moves `role_mappings`, `role_groups` and `role_sets` out of the service config into a separate file. The platform team owns `service.yaml` (issuers, hardening, `idp`); workload owners own `mappings.yaml`. The two are reviewed and deployed separately, and a bucket policy scopes who may write the mappings. Worked example, with both files annotated, the access each caller gets, rejected files and the stale timeline: [`docs/examples/split-config/README.md`](examples/split-config/README.md).

```yaml
s3_config_bucket_owner: "111122223333"
mappings_file: "s3://EXAMPLE-BUCKET/mappings.yaml"
config_reload_interval: 60s
# mappings_max_stale: 180s   # default: 3x config_reload_interval; 0 disables
```

| Key                      | Env                          | Notes                                                               |
| ------------------------ | ---------------------------- | ------------------------------------------------------------------- |
| `mappings_file`          | `AOW_MAPPINGS_FILE`          | Local path or `s3://bucket/key`. `-mappings` sets it on `cmd/local` |
| `mappings_max_stale`     | `AOW_MAPPINGS_MAX_STALE`     | See [Freshness](#freshness)                                         |
| `s3_config_bucket_owner` | `AOW_S3_CONFIG_BUCKET_OWNER` | Exactly 12 digits; never auto-resolved                              |

With `mappings_file` set, the service config may not carry inline `role_mappings`, `role_groups` or `role_sets`.

### What the mappings file may contain

Only `default_issuer`, `role_sets`, `role_mappings` and `role_groups`. A `role_mappings` entry may carry the IdP fields `idp_token`, `max_session_duration` and `session_duration`, but the file can never set `idp.*`, `issuers`, `mappings_file`, `mappings_max_stale`, `s3_config_bucket_owner`, `session_policy_bucket_owner` or `config_fragments`: those are rejected as "not allowed in a config fragment".

The mappings file is a layer beside the base config and the S3 overlay (`s3_config_bucket`/`s3_config_path`). It merges first, then `config_fragments` in order; fragments are rejected inside it. A `role_sets` name defined twice across layers is an error.

### Bucket owner

`s3_config_bucket_owner` is sent as `ExpectedBucketOwner` on config reads only: the mappings file, `s3://` fragments and the S3 overlay. JWKS-cache (pinned by `cache.s3_bucket_owner`) and audit S3 calls do not use it. Only the service config (env or file) sets it: an S3 overlay can neither set nor change it, so an overlay that adds an `s3://` mappings file or fragment needs the pin in the service config.

- Required for an `s3://` `mappings_file` or `s3://` fragment; a missing value fails `Validate()`.
- Recommended for the S3 overlay. Unset, the overlay still loads and startup logs `config.s3_owner_unpinned` (Warn).

### Session policy bucket owner

`session_policy_bucket_owner` pins `session_policy_file` reads the same way, as a separate key because the policy bucket may live in another account. Exactly 12 digits; service config only (env or file), never an S3 overlay or fragment. Unset, the read is unpinned and `policy.s3_owner_unpinned` (Warn) is logged at startup, and when a reload changes the bucket, if `session_policy_bucket` is set.

### Reload

With `config_reload_interval` > 0, the mappings are re-read lazily at most once per interval, with a conditional GET: a 304 means no re-parse. A failed or invalid refresh keeps the last good config; a zero-byte overlay, mappings file or fragment counts as invalid, while a comment-only one resets to the base config. A refresh whose overlay bytes and fragment etags are unchanged keeps the running config without rebuilding it. A refresh that fails backs off: the next attempt waits 2x, 4x, then 8x the interval, resetting on success; a refresh that times out counts as a failure. A refresh a request triggers runs for at most 30s or until the request's deadline, whichever is sooner. Requests do not wait on a refresh in progress, except once mappings are stale: then backoff pauses, refreshes retry every 10s (or the interval, if shorter), and a request waits for the refresh in progress, up to 5s or its own deadline, whichever is sooner, rather than failing at once (unless the last refresh failed: then it does not wait). While stale, a refresh cut off by the request's deadline is not a failure. A missing, invalid or zero-byte file at cold start fails startup.

### Freshness

`mappings_max_stale` bounds how old the last successful refresh may be.

- Unset with any S3 reload source (the S3 overlay, an `s3://` `mappings_file` or an `s3://` fragment) and `config_reload_interval` > 0: 3x the interval. A failure of any source keeps the clock running; only a fully successful refresh resets it.
- Explicit `0` disables the check.
- An explicit value must be at least 2x `config_reload_interval`.
- With only local sources, any value > 0 is rejected: local files never go stale.

Past the limit every request gets `503 config_stale`, audited with `stage: config` and logged as `config.mappings_stale`. This covers `/verify` and the IdP mint path; the IdP discovery and JWKS documents keep serving. Static providers are never stale. The status is transient: retry with backoff or fail over ([GITHUB_ACTIONS.md](GITHUB_ACTIONS.md#request--response-contract)).

### Integrity

`config_fragment_checksums` pins (`sha256:<hex>` of the content) are impractical for a hot-reloaded mappings file, because every legitimate edit invalidates the pin. Use them for rarely-changing fragments. For the mappings file rely on bucket policy, versioning and object lock. Never use S3 ETags as pins.

### Blast radius

One invalid fragment or mappings file fails the whole refresh for every tenant. The last good config keeps serving until `mappings_max_stale`, then requests fail closed. Validate every change in CI before upload; see [Validating a config](#validating-a-config).

### Revocation

Deleting or breaking the file is not revocation: the last good config keeps granting until it goes stale. To revoke, publish a file without the grant.

### Security

Whoever writes the mappings can grant roles and route them through the IdP (`idp_token`, `max_session_duration`, `session_duration`), but never set `idp.*` or `issuers`. The target role's trust policy (in IdP mode, the `sub` pin on the warden's IAM OIDC provider) and IAM `MaxSessionDuration` remain the final gate.

## Config fragments

`config_fragments` lists additional sources merged on top of the base config's `default_issuer`, `role_sets`, `role_mappings`, and `role_groups` (and _only_ those four keys; anything else in a fragment is a hard error). This lets teams own their own role-mapping fragment without touching the base config that defines `issuers`/hardening knobs/`tag_auth`. Each source may be listed once; a duplicate entry fails `Validate()`. Worked example with a base and three team fragments, each caller's outcome, rejected fragments, CI validation and a per-team bucket policy: [`docs/examples/fragments/README.md`](examples/fragments/README.md).

Use fragments when several teams each own their grants; use [`mappings_file`](#split-configuration) when one file holds all of them. Unlike `mappings_file`, fragments allow inline `role_mappings`/`role_sets` in the base; `s3://` fragments get the same `mappings_max_stale` bound.

`s3://` fragments are fetched with the same conditional, owner-pinned read as the mappings file (`max_config_bytes` cap, `s3_config_bucket_owner` required; see [Split configuration](#split-configuration)).

Fragments do **not** require an S3 config overlay: they are merged once at startup (an invalid fragment fails startup) and re-resolved per `config_reload_interval` when it is > 0, whether they are local paths or `s3://` objects.

```yaml
config_fragments:
  - "/etc/aws-oidc-warden/fragments/team-platform.yaml"
  - "/etc/aws-oidc-warden/fragments/team-data.yaml"

# Optional: pin an expected content hash per fragment. A fetched value that
# doesn't match exactly is rejected. `uri` must match its config_fragments
# entry exactly; a pin naming a URI that is not listed above is a boot error,
# because it would look like a pinned fragment while checking nothing.
config_fragment_checksums:
  - uri: "/etc/aws-oidc-warden/fragments/team-platform.yaml"
    checksum: "sha256:a1b2c3d4e5f6..."
```

A fragment file holds only grants:

```yaml
# team-data.yaml
default_issuer: "https://gitlab.com" # must be a base issuer; binds only this file's entries
role_sets:
  etl: ["arn:aws:iam::111122223333:role/EtlExtract"]
role_mappings:
  - subject: "data/etl"
    roles: ["@etl", "@readonly"] # its own sets and the base's
    conditions:
      ref: "main"
```

Merge order: base config, S3 overlay, `mappings_file`, then `config_fragments` in list order. `AOW_CONFIG_FRAGMENTS` sets the list comma-separated. A local path is opened relative to the process working directory (`/var/task` in Lambda); use absolute paths.

Rules enforced on every merge:

- **Allowlist**: a fragment may only set `default_issuer`, `role_sets`, `role_mappings`, `role_groups`. Any other top-level key is rejected.
- **`default_issuer`**: a fragment's `default_issuer` must already be a base-defined issuer, and cannot conflict with the base's own `default_issuer` if both set one. It binds only that fragment's own `role_mappings`/`role_groups` entries that name no `issuer`; it is never applied to the base or to other fragments, so an issuer-less entry elsewhere still needs the base's `default_issuer` (or a sole issuer).
- **`role_sets`**: merged by name; a fragment defining a `role_sets` name the base (or another already-merged fragment) already defined is rejected.
- **`role_mappings`/`role_groups`**: appended.
- Each fragment is capped at `max_config_bytes` (default 1 MiB); fetch failures (and re-validation failures after merge) fall back to the last-known-good config rather than serving a partial/invalid merge.
- Local-path fragments are content-hashed (sha256) for change detection; `s3://` fragments use a conditional GET (an unchanged object is not re-parsed). Either can be pinned via `config_fragment_checksums`.
- One invalid fragment fails the whole refresh for every tenant; see [Blast radius](#blast-radius).

## Validating a config

`cmd/validate` (`make build-validate`) runs the service's own cold start (service config, then S3 overlay, mappings file and fragments merged, then cache, claims extractor, audit logger and IdP wiring) and exits 1 on any error. Only the network warm-ups are skipped (JWKS prefetch, STS caller identity, IdP key load); they log and never reject a config. A check added to the service's startup therefore runs in `validate` with no change to it. It starts no server. Run it in CI on every change to the service config, the mappings file or a fragment, before deploying or uploading.

| Flag                 | Meaning                                                                                                                                                                                                                                                          |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-config PATH`       | Service config file. Required; a missing file is an error, never a silent fallback to defaults                                                                                                                                                                   |
| `-override URI=PATH` | Serve a local file wherever the service reads the `s3://` URI (S3 overlay, `mappings_file` or a fragment, including ones the overlay adds), parsed by the URI's extension. Repeatable; checksum pins still apply; an override the build never reads is an error  |
| `-mappings PATH`     | Local copy of the service config's `mappings_file`, validated in its place. An `s3://` mappings file keeps its URI (same as `-override URI=PATH`); a local one is read in its place, checksum pin unchanged. Fails if an overlay moves `mappings_file`. Requires `mappings_file` |
| `-sources DIR`       | Read every `s3://BUCKET/KEY` source from `DIR/KEY` instead of S3, whatever the bucket, so a config repo laid out like the bucket validates with no AWS access. A missing file is an error; `-override` still wins                                                |
| `-offline`           | Fail, naming each one, if any remote source has no `-override`, instead of fetching it. Needs no AWS credentials                                                                                                                                                 |
| `-strict`            | Exit 1 if loading logs any warning (`config.warning` and other warn-level events, but not AWS SDK messages): an ignored unknown or removed key or `AOW_*` variable, a shadowed role grant, an inactive audit trail, an unpinned bucket owner. The `apigw`/`alb` delegation notice is not counted. Use it in CI |

The check covers the merged result, not each file alone: a `role_sets` name defined in two layers, or a fragment `default_issuer` that is not a base issuer, only fails once every layer is loaded. A source without an override is fetched from S3, which needs read access; with every source in git, use `-sources` or `-offline`.

### In CI

Gate every change to the config repo on `validate -strict`, so a config that fails or warns never reaches S3 or a deploy. For a config that runs on Lambda, set `AWS_LAMBDA_FUNCTION_NAME` to any value when you run it, so Lambda-only checks such as the refusal of file-backed `signing_keys` apply. Build `validate` at the warden version you run in production; a newer validator may accept keys the deployed service rejects.

```yaml
# .github/workflows/validate-config.yml in the config repo
name: validate-config
on:
  pull_request:
  push:
    branches: [main]
jobs:
  validate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          repository: boogy/aws-oidc-warden
          ref: v5.3.0 # the deployed version
          path: .warden
      - uses: actions/setup-go@v5
        with:
          go-version-file: .warden/go.mod
      - run: cd .warden && go build -o "$RUNNER_TEMP/validate" ./cmd/validate
      - run: $RUNNER_TEMP/validate -strict -sources . -config service.yaml
```

Make this job a required status check, and let only the deploy or upload job that `needs: validate` write to the config bucket. `-sources .` reads each `s3://` source from the repo path equal to its key, so the repo mirrors the bucket's layout.

#### Multi-region

`validate` applies `AOW_*` env vars as the service does, so settings a deployment sets in the Lambda environment (per-region bucket or table names) must be set here too, or the checked config is not the deployed one. Run one job per region with that region's env:

```yaml
jobs:
  validate:
    strategy:
      matrix:
        include:
          - region: us-east-1
            config_bucket: acme-warden-config-us-east-1
            cache_table: warden-jwks-us-east-1
          - region: eu-west-1
            config_bucket: acme-warden-config-eu-west-1
            cache_table: warden-jwks-eu-west-1
    env:
      AWS_REGION: ${{ matrix.region }}
      AOW_S3_CONFIG_BUCKET: ${{ matrix.config_bucket }}
      AOW_CACHE_DYNAMODB_TABLE: ${{ matrix.cache_table }}
    # steps as above
```

Copy the env from the deployment's IaC, not by hand, so CI and the Lambda cannot drift.

### Single config file

Mappings inline in the service config; nothing remote, so `-offline` holds trivially:

```sh
validate -offline -config config.yaml
```

### Mappings file

The service config sets `mappings_file`. A local path is read as is:

```sh
validate -offline -config service.yaml   # mappings_file: "./mappings.yaml"
```

An `s3://` mappings file is checked from the copy in the repo before upload:

```sh
# service.yaml: mappings_file: "s3://acme-warden-config/mappings.yaml"
validate -offline -config service.yaml -mappings ./mappings.yaml
aws s3 cp ./mappings.yaml s3://acme-warden-config/mappings.yaml
```

`-mappings ./mappings.yaml` is shorthand for `-override s3://acme-warden-config/mappings.yaml=./mappings.yaml`. An explicit override URI must name the same S3 object as `mappings_file` (`%2B` and `+` are the same key; `s3://b//k` and `s3://b/k` are not). Write `=` in a key as `%3D`, since the first `=` ends the URI. The overlay's `s3_config_path` is a raw key, so percent-encode it in the override URI (`a%2Bb.yaml` → `s3://cfg/a%252Bb.yaml`); an unmatched source is reported in that form. Upload only after `validate` succeeds: the running service picks the file up within `config_reload_interval`, and an invalid one fails every refresh (see [Blast radius](#blast-radius)).

### Fragments

Each team checks its edited fragment against the live base config and the other teams' fragments:

```sh
validate -config service.yaml \
  -override s3://acme-warden-config/fragments/team-data.yaml=./team-data.yaml
```

This fetches the other fragments, so it needs S3 read access. When all fragments live in one repo, override every source and add `-offline`.

## Hot-reloading

When `s3_config_bucket`/`s3_config_path` are set (setting only one is a load error), the process fetches and overlays that object at startup (failing fast if it's unreachable or invalid). If `config_reload_interval` is also > 0, the running service re-fetches the object at most once per that interval — checked lazily, once per request, via `Provider.RefreshIfDue` — and atomically swaps in a re-validated config; an invalid or unreachable reload is logged and the previous config is kept. `config_fragments` are re-resolved on the same cadence. Everything read per-request off the live `*config.Config` (issuers, `role_mappings`/`role_groups`/`role_sets`, `tag_auth`, session tags, ...) picks up a reload immediately with no restart; the `jwt_validation.mode`-selected extractor is fixed at cold start, so a reload changing the mode keeps the frozen one with a warning, and the reload is validated under the frozen mode only, rejected whole if invalid there (an unknown mode value is still rejected). The cache backend and the AWS clients are built once from the base config, so an overlay that changes `cache.type`, `cache.dynamodb_table` or a `cache.s3_*` key has no effect on the running cache and logs an `overlay_base_only_keys_ignored` warning. `cache.ttl` and `cache.max_local_size` are read live; `cache.ttl` applies to the next JWKS write and every cache lookup.

A reload that keeps failing leaves the previous config in place only until `mappings_max_stale` (see [Freshness](#freshness)); after that, requests fail with `503 config_stale`.

### Overlay merge semantics

The S3 object is an **overlay**, not a replacement: a key it does not mention keeps its base value, and a key it does mention wins (an `AOW_` env var still outranks both). Three rules matter for authorization, one per shape:

- **Scalars and struct keys merge field-wise.** `cross_account: {enabled: true}` keeps the base's `allowed_accounts`, `tag_auth: {enabled: true}` keeps the base's `tag_prefix`. Restate a field in the overlay to change it. A list inside a struct key (`cross_account.denied_accounts`) is replaced by `[]` but kept by `null`. A boolean set to `""` fails to load, in the base file or the overlay.
- **A declared list of objects replaces that list wholesale.** `issuers`, `role_mappings`, `role_groups`, and `config_fragment_checksums` are replaced entirely when the overlay declares them — entries are never merged element-by-element onto the base's, so an overlay entry never inherits a field (roles, conditions, session policy) from the base entry it displaces. Each replacement entry must therefore be complete: a `role_mappings` entry with no `roles` is a validation error, not an inherited grant. A single map written where a list belongs (a missing `-`) is read as a one-element list and follows the same rule (an empty `conditions` in it is rejected, not dropped), and `{}` clears like `[]`. An explicit `null` counts as declared, so `role_mappings: null` clears the base's `role_mappings` and `issuers: null` is rejected by the zero-issuers check. A `subject` list follows the same rule one level down: it is a list, so an overlay entry declaring `subject: ["org/a"]` replaces the base entry's list outright rather than merging into it — the base's other subjects stop authorizing.
- **A map key merges by name, and cannot be narrowed.** `role_sets` is a map: an overlay restating `admins` replaces that one alias and leaves every alias it does not mention exactly as the base defined it. An overlay cannot delete a `role_set` — `role_sets: null` does not clear the map either — so a mapping referencing `@dev` still resolves to the base's ARNs no matter what the overlay says. Remove a `role_set` in the base config, not in the overlay.

Two consequences worth stating plainly:

- **`role_mappings: null` is not deny-all.** It clears the literal mappings only; every `role_groups` grant stays live, because the two keys are cleared independently. To revoke all grants in an overlay, set **both** `role_mappings: null` and `role_groups: null`.
- **Restating `config_fragment_checksums` unpins every fragment it omits.** Wholesale replacement fails closed for grants — a dropped `role_mappings` entry authorizes nothing — but fails open here: a dropped pin leaves that fragment fetched with etag change-detection only, and nothing rejects the incomplete list, since a partially pinned `config_fragments` set is a valid configuration. An overlay that rotates one pin must restate **all** of them. A merge that drops a pin on a still-listed fragment is logged at `WARN` (`overlay replaced config_fragment_checksums and dropped pins`).

An overlay that fails validation is never served, and never partially applied: the merge runs on a copy and is swapped in only after `Validate()` succeeds, so a rejected overlay leaves the running config — and the authorization index serving requests — byte-for-byte as it was. Startup fails fast; a hot reload logs the error and keeps the last-known-good config.

## Configuration File Format

AWS OIDC Warden supports YAML, JSON, and TOML configuration files (format auto-detected from the file extension via `FormatFromPath`; anything other than `.yaml`/`.yml`/`.toml` is treated as JSON). See [example-config.yaml](examples/example-config.md) for a complete annotated example covering a two-issuer (GitHub + GitLab) setup, `role_sets`/`role_groups`/`default_issuer`, `tag_auth`, `jwt_validation`, and hardening/logging knobs.
