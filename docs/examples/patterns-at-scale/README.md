# Authorization patterns at scale

Recipes for granting roles to many repositories, teams and accounts without one mapping per repository. Each recipe is a complete, loadable snippet; the same patterns appear in [`example-config.yaml`](../example-config.md). Key reference: [CONFIGURATION.md § Authorization](../../CONFIGURATION.md#authorization-role_mappings-role_groups-role_sets).

The examples use GitHub Actions and the org `octo-org`. For GitHub the subject is the `repository` claim (`owner/repo`); for other issuers it is the claim named in `claim_mappings.subject`.

| Building block                                              | Use it to                                                               |
| ----------------------------------------------------------- | ----------------------------------------------------------------------- |
| `subject` list                                              | Give several named repositories the same roles and conditions           |
| `subject` regex                                             | Match a family of repositories (`octo-org/svc-.+`)                      |
| `role_groups`                                               | Same as a list, with the shared settings under `defaults`               |
| `role_sets`                                                 | Name a list of role ARNs once, reference it as `@name` everywhere       |
| Per-role `conditions`                                       | Give each role in one entry its own gate (environment, branch)          |
| `conditions` on `workflow_ref` / `job_workflow_ref`         | Restrict a grant to one workflow file                                   |
| [Session tags](../../SESSION_TAGGING.md)                    | Share one role and isolate repositories inside it with ABAC             |
| [Tag-based authorization](../../TAG_BASED_AUTHORIZATION.md) | Let role owners grant access by tagging the role, with no config change |

Three rules hold for every recipe:

- **Patterns are anchored.** `octo-org/api` matches only `octo-org/api`; `octo-org/.+` matches every repository in the org. A pattern that matches everything (`.*`) is rejected at load.
- **Grants are a union.** A request gets every role from every mapping whose subject and conditions match. Adding a mapping never removes access another mapping grants.
- **Patterns within one claim are OR-ed; separate claims are AND-ed.**

Check a config before deploying it: `validate -offline -config config.yaml` ([Validating a config](../../CONFIGURATION.md#validating-a-config)).

---

## Many repositories, one role

Three spellings, same result. Pick by how the set changes.

```yaml
role_mappings:
  # 1. A list: named repositories, reviewed one by one.
  - subject:
      - "octo-org/frontend"
      - "octo-org/backend"
      - "octo-org/mobile-api"
    roles:
      - "arn:aws:iam::123456789012:role/artifact-publisher"
    conditions:
      ref: "refs/heads/main"

  # 2. A regex: every repository that follows a naming convention.
  - subject: "octo-org/(billing|invoicing|payments)-service"
    roles:
      - "arn:aws:iam::123456789012:role/payments-deploy"
    conditions:
      ref: "refs/heads/main"
```

```yaml
# 3. A role group: the list form, with the shared settings in `defaults`.
role_groups:
  - issuer: "https://token.actions.githubusercontent.com"
    subjects:
      - "octo-org/frontend"
      - "octo-org/backend"
      - "octo-org/mobile-api"
    defaults:
      roles:
        - "arn:aws:iam::123456789012:role/artifact-publisher"
      conditions:
        ref: "refs/heads/main"
```

| Spelling   | Choose it when                                                                                                     |
| ---------- | ------------------------------------------------------------------------------------------------------------------ |
| List       | The set is explicit and each addition should be a reviewed one-line change                                         |
| Regex      | The set is defined by a naming convention. A new repository matching the pattern gets access with no config change |
| Role group | Several teams each own a list; one group per team keeps ownership visible                                          |

A regex grants access to repositories that do not exist yet. Anyone who can create a repository in the org with a matching name gets the role, so prefer a list when that is not acceptable.

---

## Every repository in an org, from one workflow only

Allow any repository in `octo-org` to assume a role, but only when the job runs a specific workflow.

### A workflow file in each repository: `workflow_ref`

`workflow_ref` names the workflow file that started the run: `octo-org/api/.github/workflows/deploy.yml@refs/heads/main`.

```yaml
role_mappings:
  - subject: "octo-org/.+"
    roles:
      - "arn:aws:iam::123456789012:role/ecr-push"
    conditions:
      repository_owner_id: "987654" # survives an org rename; the name does not
      workflow_ref: 'octo-org/[^/]+/\.github/workflows/deploy\.yml@refs/heads/main'
```

Each repository owns its `deploy.yml`, so anyone who can push to `main` controls what the role is used for. Protect `main` in every repository this grant covers.

### A central reusable workflow: `job_workflow_ref`

`job_workflow_ref` names the reusable workflow the job runs: `octo-org/ci-workflows/.github/workflows/deploy.yml@refs/tags/v3`. Repositories call it; only the owners of `octo-org/ci-workflows` can change it.

```yaml
role_mappings:
  - subject: "octo-org/.+"
    roles:
      - "arn:aws:iam::123456789012:role/ecr-push"
    conditions:
      repository_owner_id: "987654"
      job_workflow_ref: 'octo-org/ci-workflows/\.github/workflows/deploy\.yml@refs/tags/v[0-9]+'
      runner_environment: "github-hosted"
```

The caller side:

```yaml
jobs:
  deploy:
    permissions:
      id-token: write
      contents: read
    uses: octo-org/ci-workflows/.github/workflows/deploy.yml@v3
```

This is the stronger option: the role runs only code the platform team reviewed. Pin `job_workflow_ref` to a tag or a commit SHA (`@[0-9a-f]{40}`), never to a branch. A tag can be moved by anyone who can push tags to `ci-workflows`; a SHA cannot.

---

## The same roles for many repositories: `role_sets`

Name a set of roles once. Every mapping that references `@name` gets the whole set, and editing the set updates every grant.

```yaml
role_sets:
  ecr-publish:
    - "arn:aws:iam::123456789012:role/ecr-push"
    - "arn:aws:iam::123456789012:role/ecr-scan"
  static-site:
    - "arn:aws:iam::123456789012:role/s3-site-sync"
    - "arn:aws:iam::123456789012:role/cloudfront-invalidate"

role_mappings:
  - subject: ["octo-org/api", "octo-org/worker", "octo-org/scheduler"]
    roles: ["@ecr-publish"]
    conditions:
      ref: "refs/heads/main"

  - subject: ["octo-org/docs", "octo-org/marketing-site"]
    roles: ["@static-site"]
    conditions:
      ref: "refs/heads/main"

  # One repository can draw from several sets.
  - subject: "octo-org/web"
    roles: ["@ecr-publish", "@static-site"]
    conditions:
      ref: "refs/heads/main"
```

The caller still names one role per request (`role`); the sets decide which ARNs it may name.

---

## One group per team

`role_groups` scales the list form to an organization: each team owns one entry, listing its repositories and its roles.

```yaml
role_sets:
  data-team:
    - "arn:aws:iam::123456789012:role/data-etl"
    - "arn:aws:iam::123456789012:role/data-warehouse-load"
  platform-team:
    - "arn:aws:iam::123456789012:role/platform-terraform"

role_groups:
  - issuer: "https://token.actions.githubusercontent.com"
    subjects:
      - "octo-org/data-ingest"
      - "octo-org/data-warehouse"
      - "octo-org/data-ml"
    defaults:
      roles: ["@data-team"]
      conditions:
        ref: "refs/heads/main"
      role_session_name: "data-team"

  - issuer: "https://token.actions.githubusercontent.com"
    subjects:
      - "octo-org/infra"
      - "octo-org/network"
    defaults:
      roles: ["@platform-team"]
      conditions:
        ref: "refs/heads/main"
        environment: "production"
      role_session_name: "platform-team"
```

When each team should edit its own entries, move them to [config fragments](../../CONFIGURATION.md#config-fragments) or a [mappings file](../split-config/README.md).

---

## One role per environment, shared by many repositories

Per-role `conditions` replace the entry's, so one entry can give each environment's role its own gate.

```yaml
role_mappings:
  - subject: ["octo-org/api", "octo-org/web", "octo-org/worker"]
    roles:
      - role: "arn:aws:iam::123456789012:role/deploy-staging"
        conditions:
          environment: "staging"
      - role: "arn:aws:iam::123456789012:role/deploy-production"
        conditions:
          environment: "production"
          ref: "refs/heads/main"
          runner_environment: "github-hosted"
```

`environment` is the deployment environment the job declares (`environment: production`). Pair it with a GitHub environment protection rule (required reviewers, branch policy) so the claim means "a reviewer approved this run".

---

## A baseline for the whole org, more for a few

Grants are a union, so layer them: a read-only role for every repository, and deploy roles for the few that need them.

```yaml
role_mappings:
  - subject: "octo-org/.+"
    roles:
      - "arn:aws:iam::123456789012:role/org-readonly"
    conditions:
      repository_owner_id: "987654"

  - subject: ["octo-org/api", "octo-org/web"]
    roles: ["@deployers"]
    conditions:
      ref: "refs/heads/main"
      environment: "production"
```

`octo-org/api` on `main` in `production` may assume `org-readonly` or either deployer; any other repository only `org-readonly`.

<!-- prettier-ignore -->
> [!WARNING]
> When two mappings grant the **same** role, the first-declared one supplies its session policy. Keep a policy-scoped role out of broad policy-less mappings, or declare the scoped mapping first ([ordering foot-gun](../../CONFIGURATION.md#how-a-grant-its-policy-and-its-overrides-resolve)).

---

## Org-wide guardrails with `none_of`

Conditions belong to a mapping; there is no global veto. Add the same `none_of` to each broad mapping it should cover, one member per thing to refuse.

```yaml
role_mappings:
  - subject: "octo-org/.+"
    roles:
      - "arn:aws:iam::123456789012:role/org-readonly"
    conditions:
      repository_owner_id: "987654"
      none_of:
        - event_name: "pull_request_target" # fork-triggered, runs with base-repo privileges
        - runner_environment: "self-hosted"
```

A `none_of` member with two keys refuses only a run matching both. See [Boolean logic in conditions](../../CONFIGURATION.md#boolean-logic-in-conditions).

---

## One shared role, isolated per repository (ABAC)

Instead of one role per repository, grant one role to the whole org and let the role's IAM policy scope each session by its session tags. The issuer's `session_tags` put the calling repository on the session as `aws:PrincipalTag/repo`.

```yaml
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: "github"
    audiences: ["sts.amazonaws.com"]
    session_tags:
      repo: "repository" # "octo-org/api"
      ref: "ref"

session_tags_transitive: true # keep the tags if the role chains further

role_mappings:
  - subject: "octo-org/.+"
    roles:
      - "arn:aws:iam::123456789012:role/ci-artifacts"
    conditions:
      repository_owner_id: "987654"
      ref: "refs/heads/main"
```

The role's policy limits each repository to its own prefix:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::octo-org-ci-artifacts/${aws:PrincipalTag/repo}/*"
    }
  ]
}
```

The role's trust policy must allow `sts:TagSession` from the warden. One role, any number of repositories, no cross-repository access. More in [SESSION_TAGGING.md](../../SESSION_TAGGING.md).

---

## The same role in many accounts

List each account's ARN in a set. A role in another account needs `cross_account.enabled`; pin the accounts with `allowed_accounts`.

```yaml
role_sets:
  deploy-every-account:
    - "arn:aws:iam::222222222222:role/aow/deploy"
    - "arn:aws:iam::333333333333:role/aow/deploy"
    - "arn:aws:iam::444444444444:role/aow/deploy"

role_mappings:
  - subject: ["octo-org/api", "octo-org/web"]
    roles: ["@deploy-every-account"]
    conditions:
      ref: "refs/heads/main"

cross_account:
  enabled: true
  allowed_accounts: ["222222222222", "333333333333", "444444444444"]
```

Each target role trusts the warden's execution role. Full setup: [cross-account example](../cross-account/README.md).

---

## Self-service: let role owners grant access with tags

With `tag_auth.enabled`, a role that no mapping names is authorized by its own IAM tags. Teams grant access by tagging the role in their account; the warden config does not change.

```yaml
tag_auth:
  enabled: true
  tag_prefix: "aow/"
  default_org: "octo-org" # lets aow/repo list bare repository names
```

Role tags for "these three repositories, on `main`":

```
aow/repo:  "api web worker"
aow/ref:   "refs/heads/main"
```

Role tags for "every repository in the org, from the central deploy workflow":

```
aow/repo-owner:            "octo-org"
aow/claim.job_workflow_ref: "octo-org/ci-workflows/.github/workflows/deploy.yml@refs/tags/v3"
```

Tag values match exactly (no regex); spaces separate alternatives. A role that any mapping names is never tag-authorized. With more than one issuer configured, the role also needs `aow/issuer`. Full reference: [TAG_BASED_AUTHORIZATION.md](../../TAG_BASED_AUTHORIZATION.md).
