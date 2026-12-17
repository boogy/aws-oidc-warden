# Session Tagging

AWS OIDC Warden attaches STS session tags when assuming a role, for ABAC, audit trails, and cost allocation. Tags come from **verified claims only**, and are declared **per issuer**.

**On this page**

| Section                                                                              | Contents                                                    |
| ------------------------------------------------------------------------------------ | ----------------------------------------------------------- |
| [Per-issuer and spec-driven](#session-tags-are-per-issuer-and-spec-driven)           | The `session_tags` map, and **the key case-folding gotcha** |
| [A mapping can add tags](#a-mapping-can-add-tags-never-redefine-them)                | Per-mapping additive tags                                   |
| [Security benefits](#security-benefits)                                              | Audit trail, IAM policy conditions, cost allocation         |
| [Example workflow](#example-github-workflow) & [CloudTrail](#cloudtrail-log-example) | What it looks like end to end                               |
| [Monitoring and alerting](#monitoring-and-alerting)                                  | Queries worth having                                        |
| [Best practices](#best-practices)                                                    |                                                             |
| [Surviving a role chain](#surviving-a-role-chain-session_tags_transitive)            | `session_tags_transitive`                                   |
| [Limitations](#limitations)                                                          | **What to watch out for**                                   |

## Session tags are per-issuer and spec-driven

Each issuer declares its own `session_tags` map — **STS tag key ← raw claim name** — and only those tags are attached for that issuer's tokens. There is no hard-coded GitHub tag set; a tag's value is the verified claim's value, taken verbatim.

```yaml
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: "github"
    audiences: ["sts.amazonaws.com"]
    session_tags:
      repo: "repository" # NOTE: full "owner/repo" (see below)
      repo-owner: "repository_owner"
      ref: "ref"
      ref-type: "ref_type"
      actor: "actor"
      event-name: "event_name"
```

Tag **keys** must be written lower-case; values are capped at 256 chars.

<!-- prettier-ignore -->
> [!IMPORTANT]
> **Write the key in the case you want STS to receive — it will be lower-cased.** A `session_tags` key is a *config key*, and the config loader case-folds every key it reads. `CostCenter: cost_center` is attached as `costcenter`, and the original case is gone before validation could object. **Key your ABAC policies on the lower-case form.**
>
> The validation pattern (`^[A-Za-z0-9 _.:/=+@-]{1,128}$`) accepts both cases — the lower-case restriction is a loader behaviour, not something the regex enforces.
>
> This applies to the tag **key** only. The tag **value** is a config value and is passed through with the claim's case untouched.

**An invalid key fails config load; a present claim value STS cannot hold denies the request — never sanitized, truncated or dropped.** Key checks: STS charset, at most 128 characters, no `aws:` prefix, no case-insensitive duplicates. A value outside `[A-Za-z0-9 _.:/=+@-]` (for example a branch `dev#1`), over 256 characters, a list or object claim, or a number at or above 2^53 in magnitude (float64 decoding may have rounded it) fails with `403 session_tag_invalid` and no credentials, logged as `sts.session_tag.rejected` with the `tagKey` and `rejectReason`; an ABAC condition can therefore trust that every configured tag carrying a value carries the exact claim value. A claim that is absent, null or empty is still skipped: the tag is absent from the session, and a `Deny` whose `StringLike`/`StringEquals` test sees no key does not match, so pair every tag-keyed `Deny` with `"Null": {"aws:PrincipalTag/<key>": "true"}` (or grant with `Allow` conditions instead).

**One exception: GitHub bot actors.** For a `provider: github` issuer, an `actor` or `triggering_actor` claim of the exact shape `name[suffix]` (`dependabot[bot]`, `github-actions[bot]`) is tagged as `name:suffix`; no other claim, provider or bracket shape is rewritten, and the rewritten value is validated like any other. A GitHub login cannot contain `:`, so no real user shares the tag: match `aws:PrincipalTag/actor` against `dependabot:bot`. Tag-auth `aow/actor` compares the raw claim instead, so it cannot match a bot actor.

> **Breaking change from v1:** the default `repo` tag now carries the **full `owner/repo`** (the raw `repository` claim). v1 stripped the owner to a bare repo name. If an ABAC policy matched a bare repo name, update it — or map `repo` to a claim that is already bare.

### Example tags for the mapping above

| Tag Key      | Source claim       | Example Value      |
| ------------ | ------------------ | ------------------ |
| `repo`       | `repository`       | `my-org/repo-name` |
| `repo-owner` | `repository_owner` | `my-org`           |
| `ref`        | `ref`              | `refs/heads/main`  |
| `ref-type`   | `ref_type`         | `branch`           |
| `actor`      | `actor`            | `username`         |
| `event-name` | `event_name`       | `push`             |

For a non-GitHub (`generic`) issuer, key the tags on that provider's raw claim names (e.g. GitLab `project_path`, `ref`). See [MULTI_ISSUER.md](MULTI_ISSUER.md).

## A mapping can add tags, never redefine them

Session tags are declared **per issuer** — different IdPs mint different claims, so there is no global spec to inherit. The issuer's `session_tags` is the contract: every token from that issuer carries those tags, on every role. A `role_mappings` entry may declare its own `session_tags` to attach **extra** tags to the roles it grants:

```yaml
issuers:
  - issuer: "https://token.actions.githubusercontent.com"
    provider: "github"
    audiences: ["sts.amazonaws.com"]
    session_tags:
      repo: "repository"
      actor: "actor"

role_mappings:
  # Gets repo + actor + tier.
  - subject: "my-org/payments-api"
    roles: ["arn:aws:iam::123456789012:role/payments"]
    session_tags:
      tier: "environment"

  # Gets repo + actor.
  - subject: "my-org/docs-site"
    roles: ["arn:aws:iam::123456789012:role/docs"]
```

The merge is **additive only**. A mapping key that the issuer already defines is a **boot-time configuration error**, not a silent override:

```
role_mappings[0] (my-org/payments-api): session_tags key "repo" is already
defined by issuer "https://token.actions.githubusercontent.com"; a mapping may
only add tags, never redefine one
```

That is deliberate. A silently-ignored override reads as applied, and the tag it names feeds ABAC conditions in the target role — so the config is rejected instead of drifting from what its author believes it says.

Three consequences worth knowing:

- **`role_groups` defaults carry `session_tags` too**, applied to every subject the group expands to, under the same additive-only rule.
- **A [`roles` item](CONFIGURATION.md#per-role-settings)'s `session_tags` replaces the entry's extra tags as a whole**; issuer tags still apply.
- **A role granted by [tag-based authorization](TAG_BASED_AUTHORIZATION.md) gets the issuer spec only.** There is no authorizing mapping in that path, so there is no mapping layer to apply. If an ABAC policy depends on a tag, keep that tag at issuer level whenever tag-auth can also grant the role.

> **Session tagging vs. tag-based authorization.** This page covers the STS session tags attached to every assumed-role session (for ABAC policy conditions, audit, and cost allocation). A separate, opt-in mechanism — [tag-based authorization](TAG_BASED_AUTHORIZATION.md) — lets a role's own IAM tags _grant_ the authorization decision itself (in place of `role_mappings`), which is the recommended path once you're managing authorization for hundreds/thousands of roles or need cross-account hub/spoke delegation. The two compose: an IAM-tag-authorized role still gets the same per-issuer `session_tags` attached on assumption.

## Security Benefits

### 1. Enhanced Audit Trail

Session tags provide detailed information about the source of AWS API calls:

```json
{
  "awsRegion": "us-east-1",
  "eventName": "AssumeRole",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA...:GitHubActions-owner-repo-1234567890",
    "sessionContext": {
      "sessionIssuer": {
        "tags": {
          "repo": "my-org/repo-name",
          "actor": "username",
          "ref": "refs/heads/main",
          "event-name": "push",
          "repo-owner": "my-org",
          "ref-type": "branch"
        }
      }
    }
  }
}
```

### 2. IAM Policy Conditions

You can use session tags in IAM policies to restrict access based on GitHub context:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::my-bucket/*",
      "Condition": {
        "StringEquals": {
          "aws:PrincipalTag/repo": "my-org/repo-name",
          "aws:PrincipalTag/ref": "refs/heads/main",
          "aws:PrincipalTag/repo-owner": "my-org",
          "aws:ResourceTag/owner": "${aws:PrincipalTag/repo}"
        }
      }
    },
    {
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "StringNotEquals": {
          "aws:PrincipalTag/event-name": ["push", "release"]
        }
      }
    }
  ]
}
```

### 3. Cost Allocation

Session tags can be used for cost allocation and billing:

- Track costs by repository or organization
- Allocate infrastructure costs to specific projects
- Monitor resource usage patterns by workflow type

## Example GitHub Workflow

```yaml
name: Deploy to AWS
on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read

    steps:
      - name: Get AWS credentials
        uses: actions/github-script@v9
        with:
          script: |
            // Request an OIDC ID token with the audience configured on the issuer.
            // (github.token is NOT an OIDC token and will not validate.)
            const token = await core.getIDToken('sts.amazonaws.com');

            const response = await fetch('https://your-warden-endpoint.com/verify', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                token: token,
                role: 'arn:aws:iam::123456789012:role/GitHubActionsRole'
              })
            });

            if (!response.ok) {
              core.setFailed(`warden request failed: ${response.status} ${await response.text()}`);
              return;
            }

            const { data } = await response.json();
            core.setSecret(data.AccessKeyId);
            core.setSecret(data.SecretAccessKey);
            core.setSecret(data.SessionToken);
            core.exportVariable('AWS_ACCESS_KEY_ID', data.AccessKeyId);
            core.exportVariable('AWS_SECRET_ACCESS_KEY', data.SecretAccessKey);
            core.exportVariable('AWS_SESSION_TOKEN', data.SessionToken);

      - name: Deploy application
        run: |
          # Your deployment commands here
          aws s3 sync ./dist s3://my-app-bucket/
```

## CloudTrail Log Example

When the above workflow runs, CloudTrail will show detailed session information:

```json
{
  "eventVersion": "1.08",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA...:GitHubActions-owner-repo-1234567890",
    "arn": "arn:aws:sts::123456789012:assumed-role/GitHubActionsRole/GitHubActions-owner-repo-1234567890",
    "accountId": "123456789012",
    "sessionContext": {
      "sessionIssuer": {
        "type": "Role",
        "principalId": "AROA...",
        "arn": "arn:aws:iam::123456789012:role/GitHubActionsRole",
        "accountId": "123456789012",
        "userName": "GitHubActionsRole",
        "tags": {
          "repo": "my-org/repo-name",
          "actor": "username",
          "ref": "refs/heads/main",
          "event-name": "push",
          "repo-owner": "my-org",
          "ref-type": "branch"
        }
      },
      "attributes": {
        "creationDate": "2025-05-24T10:30:00Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2025-05-24T10:30:15Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutObject",
  "resources": [
    {
      "accountId": "123456789012",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::my-app-bucket"
    }
  ]
}
```

## Monitoring and Alerting

You can create CloudWatch alarms and alerts based on session tags:

### Unusual Repository Access

Alert when an unexpected repository tries to access your AWS resources:

```sql
SELECT *
FROM cloudtrail_logs
WHERE userIdentity.sessionContext.sessionIssuer.tags.repo NOT IN ('my-org/repo1', 'my-org/repo2')
  AND userIdentity.sessionContext.sessionIssuer.tags."repo-owner" NOT IN ('trusted-org1', 'trusted-org2')
  AND eventSource = 'iam.amazonaws.com'
  AND eventName = 'AssumeRole'
```

### Production Access from Non-Main Branch

Alert when production resources are accessed from non-main branches:

```sql
SELECT *
FROM cloudtrail_logs
WHERE userIdentity.sessionContext.sessionIssuer.tags.ref != 'refs/heads/main'
  AND resources[0].ARN LIKE '%production%'
```

## Best Practices

1. **Use session tags in IAM policies** to enforce GitHub-based access controls
2. **Monitor CloudTrail logs** for unusual patterns in session tag values
3. **Set up alerts** for access from unexpected repositories or branches
4. **Use cost allocation tags** to track spending by repository or team
5. **Regularly audit** which repositories have access to which roles
6. **Implement least privilege** by combining session tags with restrictive policies

## Surviving a role chain (`session_tags_transitive`)

A session tag is attached to the session the warden issues. By default it is dropped the moment that session assumes another role, so any ABAC policy past that hop can no longer see who the original caller was. The top-level `session_tags_transitive: true` (**RECOMMENDED**, default `false`) marks every attached tag transitive, so it propagates immutably through subsequent role chaining.

It defaults off only for upgrade safety: a transitive tag cannot be changed downstream, so enabling it breaks a target role that re-tags with the same keys while chaining. If yours does not (the common case), turn it on. See [TAG_BASED_AUTHORIZATION.md](TAG_BASED_AUTHORIZATION.md#role-chaining--transitive-session-tags).

## Limitations

- Session tags are limited to 50 per session — config load rejects an issuer spec, or a **merged** issuer + mapping spec, over 50
- Each tag key and value has character and length restrictions
- Session tags only apply to the assumed role session, not the underlying IAM role
- An invalid tag key fails config load; a present claim value STS cannot hold **denies the request** (`403 session_tag_invalid`), never sanitized or truncated; only an absent, null or empty claim skips its tag (see the note above)
