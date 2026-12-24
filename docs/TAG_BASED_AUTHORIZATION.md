# Tag-Based Authorization & Cross-Account

Tag-based authorization lets a workload assume an IAM role whose **tags** authorize the request, without listing the role in `role_mappings`. The feature is opt-in (`tag_auth.enabled`, default `false`) and limited to **unmapped roles**: explicit `role_mappings` are evaluated first, and tag-based authorization is consulted only for a role that no `role_mappings` or `role_groups` entry names.

Serving roles from **other AWS accounts** is configured separately via the top-level `cross_account` block. `cross_account.enabled` is a policy gate, on by default: `false` hard-blocks every cross-account operation — both role assumption and tag reads fail closed. The assume itself is always **direct**, hub → target, one hop, using the warden's own credentials; a convention-named per-account spoke role exists only to read a target role's IAM tags cross-account (`iam:GetRole`), since IAM has no resource-based policies. It works with plain `role_mappings`, with tag-auth, or both — see [Cross-account](#cross-account) and the full worked example in [examples/cross-account/](examples/cross-account/).

<!-- prettier-ignore -->
> [!CAUTION]
> **Read [Security model & foot-guns](#security-model--foot-guns) before enabling this in production.** A tag-authorized role is scoped by its IAM tags and permissions alone: no session policy, no mapping conditions.

**On this page**

| Section                                                                            | Contents                                                                        |
| ---------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| [How it works](#how-it-works)                                                      | The request flow, end to end                                                    |
| [Conditions](#conditions-multi-dimensional-matching)                               | Multi-dimensional matching, and its equivalence with `role_mappings.conditions` |
| [Tag reference](#tag-reference)                                                    | Every `aow/*` tag, with examples and `default_org` short forms                  |
| [Precedence](#precedence-mappings--tags-together)                                  | What happens when mappings and tags both apply                                  |
| [`aow/claim.<name>`](#constraining-any-claim-aowclaimname)                         | Constraining any claim the issuer publishes                                     |
| [Corner cases](#corner-cases)                                                      | The complete list of denies, caching windows and charset limits                 |
| **[Security model & foot-guns](#security-model--foot-guns)**                       | **The three behaviours that are easy to misjudge**                              |
| [Session tags & ABAC](#session-tags--abac)                                         | Tags on the resulting STS session                                               |
| [Role chaining & transitive session tags](#role-chaining--transitive-session-tags) | When identity survives a second hop, and when it doesn't                        |
| [Target account allow-list](#target-account-allow-list)                            | `allowed_accounts` semantics — **including the empty-list case**                |
| [Cross-account](#cross-account)                                                    | The hub/spoke model                                                             |
| [IAM setup](#iam-setup)                                                            | Hub, spoke and target role policies                                             |
| [Configuration](#configuration)                                                    | The `tag_auth` / `cross_account` keys                                           |

---

## How it works

![Authorization decision flow](img/tag-auth-decision.svg)

1. The workflow requests a role ARN as usual.
2. The warden validates the OIDC token, derives the canonical **subject** (GitHub: the `repository` claim), and extracts the verified raw claims (`ref`, `actor`, …).
3. **Explicit mappings first.** `role_mappings` is evaluated. If a mapping matches the (issuer, subject), passes its conditions, and lists the requested role, the role is authorized and tag-auth is **skipped entirely**. The mapping's session policy (if any) is applied.
4. **Tag-auth fallback.** Only if step 3 did _not_ authorize the role, `tag_auth.enabled` is `true`, and no mapping names the role (any issuer, any subject), the warden reads the requested role's IAM tags (`iam:GetRole`) and checks them against the verified issuer, subject, and claims (see [Conditions](#conditions-multi-dimensional-matching)). If they pass, the role is authorized. Tag-authorized assumptions use **no inline session policy**.
5. If neither path authorizes the role, the request is denied (`ErrRoleNotPermitted`).

The account ID is parsed from the requested role ARN. If the role lives in a different account than the warden (the _hub_), `cross_account.enabled` must be `true` (and the account allow-listed) or the request fails closed. When tag-auth needs to read that role's tags, the warden assumes a convention-named **spoke** role in that account for the `iam:GetRole` call only. The final `sts:AssumeRole` on the target role is always **direct**, using the warden's own (hub) credentials — the spoke is never part of the assume path. Same-account requests need no spoke at all. See [Cross-account](#cross-account).

`tag_auth` is independent of how `role_mappings` spells its subjects: it matches the caller's canonical subject against the **role's** IAM tags, never against a mapping. A multi-subject `role_mappings` entry therefore changes nothing here — including the caveat above that a tag-auth grant carries no session policy and no `role_session_name`, which still applies to a role scoped by a multi-subject entry.

---

## Conditions (multi-dimensional matching)

Yes — tag-auth supports conditions equivalent to `role_mappings.conditions`. A role can require, for example, **`subject == acme/api` AND `ref == refs/heads/main`** by carrying both tags:

```
aow/subject: "acme/api"
aow/ref:     "refs/heads/main"
```

The combining rules:

![Tag matching: AND across tags, OR within a tag](img/tag-auth-matching.svg)

- **AND across tags** — every `aow/*` tag present on the role must match its corresponding claim. Add more tags to narrow access.
- **OR within a tag** — a tag value is a single value or a list separated by **spaces or `+`** (`main+release`, `main release`); the claim must equal one of them.
- **Identity gate** — the role must carry at least one identity tag — the canonical `aow/subject`, or the legacy `aow/repo` / `aow/repo-owner` aliases (GitHub-shaped subjects, retained through the v2 migration window) — and match it. A role with no identity tag is never assumable via tag-auth (prevents an untagged role from being broadly assumable).
- **Issuer gate (multi-issuer)** — once **more than one** issuer is configured, a role must also carry a matching `aow/issuer` tag or tag-auth fails closed for it: without the tag, tag-auth cannot tell which issuer's identity namespace the role trusts, and one issuer's subject could collide with another's. With a single issuer the tag is optional, but still checked if present.
- **Exact matching** — unlike `role_mappings` (which compile anchored regex), tag values are matched **exactly**. AWS tag values allow only letters, digits, spaces, and `_ . : / = + - @` — no regex metacharacters. Use a value list (spaces or `+`) for several specific values, or `aow/repo-owner` for a whole org.
- **Any claim, any issuer** — every named suffix below (`ref`, `actor`, `workflow-ref`, …) spells a GitHub Actions claim. `aow/claim.<name>` reaches any other verified claim by its raw name, so a non-GitHub issuer is not limited to `aow/subject`: `aow/claim.project_path: acme/api` for GitLab, `aow/claim.groups: platform` for an OIDC provider that mints group lists. It ANDs with everything else and, because it is not an identity tag, it can only narrow access. See [Constraining any claim](#constraining-any-claim-aowclaimname).

### Equivalence with `role_mappings.conditions`

Every tag suffix is its claim name with underscores written as dashes, so a tag and a condition on the same claim are spelled the same way. Tags match exactly; conditions compile anchored regex.

| `conditions` key       | Tag (default prefix)     | Claim                | Matching difference                                |
| ---------------------- | ------------------------ | -------------------- | -------------------------------------------------- |
| `ref` (regex)          | `aow/ref`                | `ref`                | exact full ref                                     |
| —                      | `aow/branch`             | `ref`                | tag-only convenience: full `ref` **or** short name |
| `ref_type`             | `aow/ref-type`           | `ref_type`           | exact                                              |
| `event_name`           | `aow/event-name`         | `event_name`         | exact                                              |
| `workflow_ref` (regex) | `aow/workflow-ref`       | `workflow_ref`       | exact                                              |
| `environment`          | `aow/environment`        | `environment`        | exact; the deployment environment a job declares   |
| `runner_environment`   | `aow/runner-environment` | `runner_environment` | exact; `github-hosted` / `self-hosted`             |
| `actor` (regex list)   | `aow/actor`              | `actor`              | exact; value list = OR                             |
| _any claim name_       | `aow/claim.<name>`       | `<name>`             | exact; issuer-agnostic; **new in 3.0.0**           |

> **Changed in 3.0.0** — `aow/environment` checked `runner_environment` in v2, while `conditions.environment` checked it too; both now check the deployment-environment claim, and the runner type has its own key on each side. A role still tagged `aow/environment: github-hosted` no longer matches (fail-closed) — retag it `aow/runner-environment`. There is no `aow/branch` equivalent under `conditions:`; write `ref` with a regex.

---

## Tag reference

Tag keys use a configurable prefix (`tag_auth.tag_prefix`, default `aow/`). An issuer may override it with its own `issuers[].tag_prefix`, so each issuer gets its own tag namespace — see [Per-issuer tag prefixes](#per-issuer-tag-prefixes).

| Tag (default prefix)     | Claim checked                    | Notes                                                              |
| ------------------------ | -------------------------------- | ------------------------------------------------------------------ |
| `aow/subject`            | canonical subject (any issuer)   | **canonical identity tag**; exact or value list                    |
| `aow/issuer`             | verified `iss`                   | **required with >1 configured issuer**; optional with a single one |
| `aow/repo`               | `repository` (e.g. `acme/api`)   | legacy identity alias (GitHub); exact or value list                |
| `aow/repo-owner`         | `repository_owner` (e.g. `acme`) | legacy identity alias; whole org; OR with `aow/repo`/`aow/subject` |
| `aow/branch`             | `ref` **or** short branch name   | `main` or `refs/heads/main`                                        |
| `aow/ref`                | `ref`                            | exact full ref                                                     |
| `aow/ref-type`           | `ref_type` (`branch`/`tag`)      | exact or value list                                                |
| `aow/event-name`         | `event_name` (`push`, …)         | exact or value list                                                |
| `aow/workflow-ref`       | `workflow_ref`                   | exact full `owner/repo/.github/workflows/x.yml@ref`                |
| `aow/environment`        | `environment`                    | deployment environment a job declares; **changed in 3.0.0**        |
| `aow/runner-environment` | `runner_environment`             | `github-hosted` / `self-hosted`; **new in 3.0.0**                  |
| `aow/actor`              | `actor`                          | exact or value list                                                |
| `aow/claim.<name>`       | the raw claim `<name>`           | any issuer, any claim; exact or value list; **new in 3.0.0**       |

### Example

A role tagged:

```
aow/subject:     "acme/api acme/web"
aow/ref:         "refs/heads/main"
aow/event-name:  "push"
```

is assumable by `acme/api` **or** `acme/web`, only on a `push` whose ref is exactly `refs/heads/main`. (`aow/repo` works the same way as a legacy alias for GitHub-shaped subjects.)

### Short-form repo tags (`default_org`)

By default, every token in `aow/repo` must be a full `owner/repo` path — a bare name like `api` (no `/`) never matches the `repository` claim (which is always `owner/repo`).

Set `tag_auth.default_org` to an org name to enable expansion: bare tokens are prefixed with `<default_org>/` before matching. Full `owner/repo` tokens are **not** expanded and continue to work as-is — they may name any org (multi-org use case).

**Example** — with `tag_auth.default_org: acme`:

```
aow/repo: "api web"          # expands to acme/api and acme/web
aow/repo: "beta/service api" # beta/service stays as-is; api expands to acme/api
```

Rules:

- A token is "bare" if it contains no `/` character.
- Expansion applies **only** to `aow/repo`. `aow/workflow-ref` always requires the full `owner/repo/.github/workflows/x.yml@ref` form.
- Matching remains **case-sensitive**. `default_org` must match the `repository` claim's owner casing exactly (GitHub usernames and org names are case-preserving).
- Without `default_org` (empty string, the default), bare tokens never match — the behavior is unchanged from before this feature was introduced.
- Benefit: single-org fleets can use short names in role tags, staying well within the AWS 256-character tag-value limit.

**Token expansion examples** (`default_org: acme`):

| Tag token  | Comparison form | Matches claim `acme/api`? | Matches claim `beta/web`? |
| ---------- | --------------- | ------------------------- | ------------------------- |
| `api`      | `acme/api`      | yes                       | no                        |
| `acme/api` | `acme/api`      | yes                       | no                        |
| `beta/web` | `beta/web`      | no                        | yes                       |
| `acme/`    | `acme/`         | no (exact, not a repo)    | no                        |

---

## Precedence: mappings + tags together

When `tag_auth.enabled` is `true` **and** `role_mappings` is also configured, both are consulted in this order for the requested role:

![Precedence: mapping first, then tags for unmapped roles](img/tag-auth-precedence.svg)

```
explicitlyAllowed = mapping matches subject AND passes conditions AND lists the requested role
mapped            = any role_mappings / role_groups entry names the requested role
allowed           = explicitlyAllowed
                    OR (tag_auth.enabled AND NOT mapped AND requested role's tags authorize the claims)
deny if not allowed
```

A mapped role is **explicit-only**; tags are read only for a role no mapping names:

| Requested role                                         | `tag_auth.enabled` | Role tags authorize? | Outcome   | Session policy   |
| ------------------------------------------------------ | ------------------ | -------------------- | --------- | ---------------- |
| A mapping authorizes it                                | (any)              | (not read)           | **Allow** | from the mapping |
| A mapping names it but does not authorize this request | (any)              | (not read)           | **Deny**  | —                |
| No mapping names it                                    | `false`            | (not read)           | **Deny**  | —                |
| No mapping names it                                    | `true`             | yes                  | **Allow** | none             |
| No mapping names it                                    | `true`             | no                   | **Deny**  | —                |

Key consequences:

- A mapping that **authorizes** the role always wins and supplies the session policy. Tag-auth never overrides or tightens a mapping. The policy comes from the mapping that authorized _this role_ (subject match + conditions satisfied + grants the role); if several qualify, the first-declared wins — see the ordering foot-gun in [CONFIGURATION.md](CONFIGURATION.md#authorization-role_mappings-role_groups-role_sets).
- A role that **any** mapping names is explicit-only: a subject or condition that fails is a hard deny and the role's tags are never read. The check compares account and role name case-insensitively, ignoring the ARN path and partition (the tag lookup reads by account and name), across every issuer, after `@role_set` and `role_groups` expansion. To hand a role to tag-auth, remove it from every mapping. A role a [`role_pattern`](CONFIGURATION.md#role-patterns) covers is explicit-only in the same way: account and case-insensitive name, any path; with `allowed_accounts`, only in the listed accounts.

---

<a id="constraining-any-claim-aowclaimname"></a>

## Constraining any claim: `aow/claim.<name>`

The named suffixes above are GitHub Actions claim names. Any other issuer — GitLab, Okta, an internal provider — reaches its own claims through `aow/claim.<name>`, where `<name>` is the raw verified claim, spelled exactly as the issuer mints it:

```
aow/issuer            = https://gitlab.example.com
aow/subject           = project_path:acme/api:ref_type:branch:ref:main
aow/claim.project_path = acme/api
aow/claim.namespace_path = acme platform
```

That role is assumable only by a GitLab identity whose canonical subject matches **and** whose `project_path` is `acme/api` **and** whose `namespace_path` is `acme` or `platform`.

Rules:

- **AND with everything else.** Each `aow/claim.*` tag is one more condition on top of the issuer gate, the identity gate, and any named dimension tags.
- **Never grants, only narrows.** `aow/claim.*` is not an identity tag: a role carrying only `aow/claim.*` tags and no `aow/subject` / `aow/repo` / `aow/repo-owner` is denied by the identity gate before these are read.
- **Exact match, list = OR** (spaces or `+`) — same as every other tag.
- **List claims match any element**; scalars (string, bool, number) compare by their canonical text; objects, `null` and absent claims never match.
- **Case-sensitive**, because IAM preserves tag-key case.

It also works for GitHub, for claims with no named suffix — e.g. `aow/claim.job_workflow_ref`.

---

## Per-issuer tag prefixes

`tag_auth.tag_prefix` is the default for every issuer. An issuer that sets `tag_prefix` reads its tags only under that prefix and stops reading the global one, giving each issuer an isolated tag namespace:

```yaml
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: github
    audiences: ["sts.amazonaws.com"]
    tag_prefix: "gh/" # gh/issuer, gh/subject, gh/repo, gh/claim.<name>, …

  - issuer: "https://gitlab.com"
    audiences: ["aws-oidc-warden"]
    claim_mappings:
      subject: "project_path"
    tag_prefix: "gl/" # gl/issuer, gl/subject, gl/claim.project_path, …

  - issuer: "https://token.example.buildkite.com"
    audiences: ["aws-oidc-warden"]
    claim_mappings:
      subject: "pipeline_slug"
    # no tag_prefix -> falls back to tag_auth.tag_prefix

tag_auth:
  enabled: true
  tag_prefix: "aow/" # default for issuers that declare none
```

With that config a role tagged `gh/subject` is reachable only by a GitHub token, and one tagged `aow/subject` only by the Buildkite token.

- The trailing separator is part of the value: `tag_prefix: "gh"` produces `ghsubject`, not `gh/subject`. Charset `[A-Za-z0-9_.:/=+@-]`, max 64 chars; anything else is a boot-time error.
- The dimension suffixes (`issuer`, `subject`, `repo`, `claim.<name>`, …) are fixed — only the prefix is configurable.
- **The prefix is a namespace, not a trust boundary.** The `<prefix>issuer` tag is still required once more than one issuer is configured, even when every issuer has its own prefix.
- Two issuers may share a prefix; the `<prefix>issuer` tag keeps them apart.
- There is no per-issuer environment variable (`issuers` is file-only); `AOW_TAG_AUTH_TAG_PREFIX` still sets the global default.

---

## Corner cases

- **No identity tag → deny.** A role with none of `aow/subject`, `aow/repo`, or `aow/repo-owner` is never tag-authorized, even if other `aow/*` tags match.
- **Multi-issuer without `aow/issuer` → deny.** Once a second issuer is configured, a role with no `aow/issuer` tag is unreachable via tag-auth (fails closed) — add the tag when you add the issuer.
- **Tag read fails → deny (logged, not fatal).** If `iam:GetRole` errors (role missing, no permission, spoke assume denied), tag-auth treats the role as not authorized and logs a warning; the explicit-mapping result still stands.
- **Empty claim never matches.** If a claim is absent/empty (e.g. no `environment`), a role requiring that tag is denied. Don't tag dimensions the workflow won't present.
- **`aow/claim.` names are case-sensitive.** IAM stores tag keys verbatim, so `aow/claim.isContractor` reads the claim `isContractor` exactly — unlike `conditions:` keys, which viper lower-cases on the way in and which therefore fall back to a case-folded lookup. Spell the claim the way the issuer mints it. A bare `aow/claim.` tag names no claim, so it never matches and the role is denied.
- **`aow/claim.<name>` on a list claim matches any element.** A claim holding `["platform","sre"]` satisfies `aow/claim.groups: sre`.
- **The tag is compared to the claim VALUE, not its JSON type.** A scalar claim is rendered to its canonical text first — the same rendering conditions, audit records, and session tags use — so `aow/claim.email_verified = true` matches whether the issuer mints the bool `true` or the string `"true"`, and `aow/claim.seats = 42` matches the JSON number `42`. List elements are read the same way. A shape with no readable text — an object, `null`, or an absent claim — still never matches; since `aow/claim.*` can only narrow, that is fail-closed. Before v3.0.0 this form read strings only, so a tag naming a bool or numeric claim silently denied every caller instead of narrowing as written.
- **Unknown key under the prefix → deny.** Every tag under the prefix must name a dimension or `claim.<name>`, a value the issuer sets in the token; a miscased or misspelled key (`aow/Branch`, `aow/brnach`), or one under the prefix in another case (`AOW/branch`), denies instead of being skipped, logged as `authz.tag_auth.unknown_key` with the offending `tagKey`. Keys under another issuer's longer, nested prefix (`aow/gh/…` beside `aow/`) are that issuer's and are not counted.
- **Prefix collisions.** Only keys under the prefix in force for the verifying issuer are inspected; unrelated tags (cost-center, team, …) are ignored. A prefix without a trailing separator (`gh`) also claims unrelated keys that start with it (`ghost-team`), which now deny. Changing a prefix changes which keys are read — keep it consistent with how roles are tagged.
- **Tag charset.** `*`, `(`, `)`, `[`, `]`, `|`, `^`, `$`, `\`, `?`, `,` are rejected by AWS in tag values. Lists are separated by spaces or `+`, not comma, so a value containing `+` or a space cannot be matched literally.
- **`aow/branch` vs `aow/ref`.** `aow/branch` is forgiving (matches the full ref _or_ the short name, unless the short name itself starts with `refs/`); `aow/ref` is strict (full ref only). Prefer `aow/ref` when you need an exact ref including tags like `refs/tags/v1.2.3`.
- **A transient tag read failure is 503, not 403.** Throttling, an AWS server fault, a network error or a timeout answers `503 role_tags_unavailable`; access denied, a missing role or spoke, or an account `cross_account` refuses stays `403 permission_denied`.
- **Caching.** Spoke credentials are cached until ~5 min before expiry, or until IAM rejects a read with credentials over 1 min old; role tags are cached ~60 s. A tag change can take up to ~60 s to take effect.
- **Read budget.** Uncached `iam:GetRole` reads share a per-instance budget (burst 20, then 5/s) so a flood of role names cannot spend the account's IAM quota; a read over it answers `503 role_tags_unavailable`. Cached roles are unaffected, and a role tag-auth granted in the last hour refreshes from a separate budget of the same size, so a flood of other names, existing or not, cannot starve it.
- **`cross_account.enabled` gates everything cross-account.** It defaults to `true`; `false` hard-blocks a cross-account tag read with an error — it does not silently deny only that role, it fails the request. With it `true`, a cross-account tag read additionally fails closed if the `aow-spoke` role is missing or untrusted in the target account. The final `AssumeRole` on the target role never uses the spoke — see [Cross-account](#cross-account).

---

## Security model & foot-guns

Three behaviors are intentional but easy to misjudge. Review them before enabling tag-auth in production:

1. **Tag-auth never grants a mapped role.** A role named by any `role_mappings` or `role_groups` entry is explicit-only, so tags cannot widen its subject, conditions, session policy or duration limit. Under `idp.only` a tag grant is issued through the IdP like every other role, capped at 1h. See [Precedence](#precedence-mappings--tags-together).

2. **`cross_account.enabled: false` hard-blocks all cross-account use** — both assumes and tag reads fail closed with an error; it is not a silent no-op. It defaults to `true` with an **empty `allowed_accounts`**, so the warden may assume into **any** account that a mapping or tag grants. Populate `allowed_accounts` to restrict it. See [Target account allow-list](#target-account-allow-list).

3. **Tag-authorized roles receive no session policy.** Session policies come only from `role_mappings`; a role authorized via tags is scoped solely by its own IAM permissions. Keep tag-authorized roles least-privilege at the IAM level — there is no session-policy backstop. A mapping's `max_session_duration` and `session_duration` do not apply either: the limit on this path is 1h.

---

## Session tags & ABAC

Authorization tags decide **whether** a role may be assumed; **session tags** then travel with the issued credentials so downstream resources can restrict access by the calling subject/ref (ABAC). The warden attaches session tags on **every** `AssumeRole` — both the explicit-mapping path and the tag-auth path — via `sts:TagSession`. The tag set is **per-issuer and spec-driven**: each issuer's `session_tags` map (STS tag key ← raw claim name) decides what is attached (see [SESSION_TAGGING.md](SESSION_TAGGING.md)).

![Session tags enable ABAC downstream](img/tag-auth-abac.svg)

The standard GitHub `session_tags` spec produces:

| Session tag  | Source claim                     | Example           |
| ------------ | -------------------------------- | ----------------- |
| `repo`       | `repository` (full `owner/repo`) | `acme/api`        |
| `repo-owner` | `repository_owner`               | `acme`            |
| `ref`        | `ref`                            | `refs/heads/main` |
| `ref-type`   | `ref_type`                       | `branch`          |
| `event-name` | `event_name`                     | `push`            |
| `actor`      | `actor`                          | `deploy-bot`      |

> **v2 note:** the `repo` session tag carries the **full `owner/repo`** value (the raw `repository` claim) — the same shape the `aow/repo` authorization tag matches. v1 stripped the owner to a bare name; update any ABAC condition still written against a bare repo name (see [SESSION_TAGGING.md](SESSION_TAGGING.md)).

Use these in downstream IAM policies, S3 bucket policies, KMS key policies, or SCPs via `aws:PrincipalTag/<key>`:

```json
{
  "Effect": "Allow",
  "Action": "s3:GetObject",
  "Resource": "arn:aws:s3:::shared-artifacts/*",
  "Condition": {
    "StringEquals": {
      "aws:PrincipalTag/repo": "acme/api",
      "aws:PrincipalTag/repo-owner": "acme"
    }
  }
}
```

For the target role's **own** trust or boundary, you can also gate the assume itself with `aws:RequestTag/...` (defense-in-depth alongside the warden's tag checks):

```json
{
  "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::<HUB_ACCOUNT>:role/<warden-exec-role>" },
  "Action": "sts:AssumeRole",
  "Condition": { "StringEquals": { "aws:RequestTag/repo-owner": "acme" } }
}
```

> Requires `sts:TagSession` on the target role's trust policy for the hub execution role — the assuming principal, same account or cross-account alike (the spoke role is never the assuming principal for a target role).

---

## Role chaining & transitive session tags

![Role chaining and transitive session tags](img/tag-auth-transitive.svg)

> **RECOMMENDED.** Enable this even if you don't use tag-based authorization — it's a top-level setting (`session_tags_transitive`, independent of `tag_auth.enabled`) documented here because role chaining is where it matters most. Every session tag the warden attaches is dropped the instant the target role assumes another role: `sts:AssumeRole` does not propagate the calling principal's session tags to the next hop unless they were explicitly marked transitive on _this_ hop. So without it, any ABAC policy written against `aws:PrincipalTag/repo` (or any other identity tag) silently stops seeing who the original caller was as soon as the chain goes one role deep — and so does your audit trail. The service defaults this to `false` only for upgrade safety, not because it's a weaker posture: see "When NOT to use" below for the one failure mode this default protects against.

When a workflow assumes a target role that **itself chains to further roles** (via `sts:AssumeRole` in the target's permissions), the warden can mark the attached session tags as **transitive**, making them immutable and propagated to every downstream assumption in the chain.

Enable with the top-level `session_tags_transitive: true` — it applies to every `AssumeRole` call regardless of whether `tag_auth` is enabled.

### How the chain works

```
Warden (hub credentials, itself a role session)
    → Target role, DIRECT (issuer's session tags set here, transitive=true)
        → Further role (tags propagate, immutable)
```

(If `tag_auth` needed to read the target's tags cross-account, a separate, untagged `aow-spoke` assumption happened first for that `iam:GetRole` call — it is not part of this chain and carries no session tags of its own, cached per account and reused across repos. All per-repo tagging happens at the `AssumeRole` into the target role.)

When `session_tags_transitive` is enabled, the warden marks **every session tag it attaches** (the issuer's whole `session_tags` spec — e.g. `repo`, `ref`, `actor`, … for the standard GitHub spec) transitive via `TransitiveTagKeys` in the `AssumeRole` call to the target. The key set follows the issuer's configured `session_tags`; there is no separate transitive-key list.

The **chained session duration is capped at 1 hour** regardless of the target role's configured maximum. This follows from the warden's own credentials always being a role session (true on every Lambda deployment, same-account assumes included) — AWS fails, rather than clamps, a chained `AssumeRole`'s `DurationSeconds` over 3600. A longer session requires IdP mode ([IDP.md](IDP.md)).

### When to use

- The target role chains further and repo ABAC (`aws:PrincipalTag/repo`) must hold at the deepest role.
- You want the calling identity cryptographically bound and tamper-proof across the entire chain.

### When NOT to use

- The target role does **not** chain further — there is no benefit and transitive tags add rigidity.
- The target role (or something downstream) legitimately re-tags any of the attached session-tag keys (`repo`, `ref`, `actor`, …) when assuming other roles. Transitive tags cannot be overridden; the downstream `AssumeRole` call will fail with `AccessDenied`.

### Example: shared target role with ABAC

One target role, many repos — each repo can only access its own resources:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::shared-artifacts/${aws:PrincipalTag/repo}/*",
      "Condition": {
        "StringEquals": {
          "aws:PrincipalTag/repo-owner": "acme"
        }
      }
    }
  ]
}
```

With `session_tags_transitive: true`, even if the target role chains to another role, the `repo` tag remains bound to the original GitHub repository.

> **IAM note:** to use transitive tags, the target role's trust policy must grant `sts:TagSession` to the hub execution role — the sole assuming principal for any target role, same-account or cross-account.

---

## Target account allow-list

![Target account allow-list gate](img/tag-auth-accounts.svg)

By default (`cross_account.enabled: true`, no `allowed_accounts`), the warden may assume roles in **any** AWS account. In production, restrict this to a known set of member accounts with `cross_account.allowed_accounts`.

```yaml
cross_account:
  allowed_accounts:
    - "111111111111"
    - "222222222222"
```

Or as a comma-separated environment variable: `AOW_CROSS_ACCOUNT_ALLOWED_ACCOUNTS=111111111111,222222222222`

### Semantics

- **Hub account** is always implicitly allowed, regardless of the list.
- **Empty list** (default) permits any account — equivalent to no restriction.
- **Non-empty list** — only the listed account IDs plus the hub are allowed; attempts to assume into any other account return `403 ErrAccountNotAllowed`.
- **Account ID** is parsed from the requested role ARN (`arn:aws:iam::<ACCOUNT>:role/…`); there is no separate field in the token request.
- **Malformed IDs** (not 12 digits) are rejected at config load time.
- **`denied_accounts`** are refused, even with an empty allow-list; an account in both lists fails to load. The hub is never denied in its own partition. Env: `AOW_CROSS_ACCOUNT_DENIED_ACCOUNTS`.

```yaml
cross_account:
  denied_accounts: ["999999999999"] # any account except this one
```

> **Production recommendation:** always populate `allowed_accounts` to prevent the warden from being used as a pivot into unintended accounts in the event of a misconfigured target-role (or spoke) trust policy.

---

## Cross-account

![Cross-account hub/spoke flow](img/tag-auth-crossaccount.svg)

Gated by the top-level `cross_account` block. `cross_account.enabled: true` (the default) is **required** for any cross-account operation — `false` hard-blocks both role assumption and tag reads with an error. Once enabled, it applies independent of `tag_auth`; explicit `role_mappings` targeting member-account ARNs are gated the same way. A full worked example (config + IAM roles + StackSets template) lives in [examples/cross-account/](examples/cross-account/).

- **Hub** = the account running the warden (Lambda/local). The warden's own credentials are always used for the target assume.
- **Spoke** = a small role (`cross_account.spoke_role_name`, default `aow-spoke`) deployed once per member account, used **only** for cross-account `iam:GetRole` tag reads (tag-auth). Not needed if you authorize exclusively through `role_mappings`.
- **Target** = the role the workflow actually assumes.

For a target role in account `222…`:

1. Warden parses `222…` from the requested ARN.
2. **Policy gate:** if `cross_account` is disabled or absent, the request is rejected immediately with an error — there is no fallback path.
3. **Account gate:** unless `222…` is the hub account, the request is rejected with `403 ErrAccountNotAllowed` when it is in `denied_accounts`, or `allowed_accounts` is non-empty and does not list it.
4. _(tag-auth only, and only if step 3's explicit mapping didn't already authorize the role)_ Warden (hub identity) assumes `arn:aws:iam::222…:role/aow-spoke` (with the optional external ID) and, with those credentials, calls `iam:GetRole` to read the target's tags and checks them against the claims.
5. Warden (its own hub identity — **not** spoke credentials) calls `sts:AssumeRole` directly on the target role, one hop, attaching the session tags (and transitive keys if enabled). Because the warden's own credentials are a role session (always true on Lambda), the resulting session is clamped to 1 hour regardless of the target role's configured maximum — this is a property of chained credentials, not of being cross-account. A longer session requires IdP mode.
6. The target's temporary credentials are returned to the workflow.

Same-account requests (`target account == hub account`) skip the policy gate, allow-list check, and spoke entirely.

---

## IAM setup

### Hub (the account running the warden)

The warden's execution role needs:

- `sts:GetCallerIdentity` (to learn its own account and whether its own credentials are a role session, which drives the 1h chaining clamp).
- `iam:GetRole`, `sts:AssumeRole`, `sts:TagSession` on same-account target roles.
- `sts:AssumeRole` + `sts:TagSession` directly on member-account **target** roles (prefer per-account patterns like `arn:aws:iam::<member>:role/<prefix>*` over `arn:aws:iam::*:role/*`).
- Only if `tag_auth` reads roles cross-account: `sts:AssumeRole` on `arn:aws:iam::*:role/<spoke_role_name>` (default `aow-spoke`).

### Spoke role (one per member account, tag-auth only)

Needed only when `tag_auth` reads role tags cross-account; skip entirely for `role_mappings`-only setups. Create a role named `<spoke_role_name>` (default `aow-spoke`) in each member account.

- **Trust policy:** trusts the hub execution role, under `idp.only` too: the spoke is never assumed through the IdP. Optionally require `sts:ExternalId` matching `cross_account.external_id` — this ID applies only to this hub→spoke hop, never to the hub→target assume.
- **Permissions:** `iam:GetRole` only (read target tags). It has no `sts:AssumeRole` permissions — it is never used to assume anything.

Example spoke trust policy (external ID optional):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::<HUB_ACCOUNT>:role/<warden-exec-role>"
      },
      "Action": "sts:AssumeRole",
      "Condition": { "StringEquals": { "sts:ExternalId": "<external_id>" } }
    }
  ]
}
```

### Target role (the role workflows assume)

- **Trust policy:** trust the hub execution role **directly** — same account or cross-account, there is only one trust edge. No `sts:ExternalId` condition: the warden sends none on this direct assume. Optionally add `aws:RequestTag/...` conditions as defense-in-depth alongside the warden's tag checks.
- **Tags:** the `aow/*` tags from the [reference](#tag-reference).

---

## Configuration

```yaml
tag_auth:
  enabled: true
  tag_prefix: "aow/" # default prefix; an issuer may override it with issuers[].tag_prefix
  default_org: "" # if set, bare aow/repo tags (e.g. "api") expand to "<default_org>/api"

# RECOMMENDED: top-level, independent of tag_auth — mark every session tag
# transitive so the requester's identity survives role chaining instead of
# being dropped at the first hop. Off by default only for upgrade safety
# (transitive tags are immutable, so a target role that re-tags with the same
# keys while chaining would start failing). See "Role chaining & transitive
# session tags" above.
session_tags_transitive: true

# Cross-account policy gate. Required (enabled: true) for ANY cross-account
# operation — assumes (which are always direct hub->target) and tag reads
# alike; false/omitted hard-blocks both. spoke_role_name/external_id apply
# only to the separate hub->spoke hop used for cross-account tag reads.
cross_account:
  enabled: true
  spoke_role_name: "aow-spoke" # only used for cross-account tag reads (tag_auth)
  external_id: "" # optional; hub->spoke trust only, never sent on the target assume
  spoke_session_duration: "15m"
  allowed_accounts: [] # restrict target accounts; hub always allowed; empty = any (once enabled)
  denied_accounts: [] # never assumed into, even with an empty allow-list; hub never denied
```

Or via environment variables: `AOW_TAG_AUTH_ENABLED`, `AOW_TAG_AUTH_TAG_PREFIX`, `AOW_TAG_AUTH_DEFAULT_ORG`, `AOW_SESSION_TAGS_TRANSITIVE`, `AOW_CROSS_ACCOUNT_ENABLED`, `AOW_CROSS_ACCOUNT_SPOKE_ROLE_NAME`, `AOW_CROSS_ACCOUNT_EXTERNAL_ID`, `AOW_CROSS_ACCOUNT_SPOKE_SESSION_DURATION`, `AOW_CROSS_ACCOUNT_ALLOWED_ACCOUNTS`, `AOW_CROSS_ACCOUNT_DENIED_ACCOUNTS` (comma-separated account IDs).
