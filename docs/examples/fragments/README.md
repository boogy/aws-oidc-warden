# Config fragments example

One base config, one fragment per team:

| File                                       | Owner         | Holds                                                                          |
| ------------------------------------------ | ------------- | ------------------------------------------------------------------------------ |
| [`service.yaml`](service.yaml)             | Platform team | Issuers, hardening, shared `role_sets`, platform grants, the list of fragments |
| [`team-platform.yaml`](team-platform.yaml) | Platform team | GitHub grants for platform repositories                                        |
| [`team-data.yaml`](team-data.yaml)         | Data team     | GitLab grants for data projects, plus one GitHub grant                         |
| [`team-security.yaml`](team-security.yaml) | Security team | Grants across both issuers, each entry naming its issuer                       |

The warden loads `service.yaml`, then reads each source in `config_fragments`, in order, and appends its grants. With `config_reload_interval` > 0 it re-reads changed fragments at most once per interval; a team changes access by uploading its own file, no redeploy. Reference: [CONFIGURATION.md § Config fragments](../../CONFIGURATION.md#config-fragments).

## Fragments or a mappings file

|                           | `mappings_file`                                    | `config_fragments`                                                                                             |
| ------------------------- | -------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Files                     | One                                                | Any number, one per owner                                                                                      |
| Inline grants in the base | Rejected                                           | Allowed; fragments append to them                                                                              |
| `role_sets` in the base   | Rejected                                           | Allowed; every fragment can reference them                                                                     |
| Staleness bound           | `mappings_max_stale` (default 3x the interval)     | Same for `s3://` fragments; local-only fragments have none                                                     |
| Typical use               | Platform owns service config, workloads own grants | Several teams, each with its own file and write permission                                                     |

Both can be combined: the mappings file merges first, then fragments in order. A fragment may not appear in both lists.

## service.yaml

```yaml
config_fragments:
  - "s3://octo-aow-config-111122223333/fragments/team-platform.yaml"
  - "s3://octo-aow-config-111122223333/fragments/team-data.yaml"
  - "s3://octo-aow-config-111122223333/fragments/team-security.yaml"
s3_config_bucket_owner: "111122223333"
config_reload_interval: 60s
session_policy_bucket: "octo-aow-policies-111122223333"
session_policy_bucket_owner: "111122223333"
```

| Key                           | Meaning                                                                                                          |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `config_fragments`            | Local paths or `s3://bucket/key`, merged in list order. Each source at most once.                                |
| `s3_config_bucket_owner`      | Required for any `s3://` fragment. The read fails unless the bucket belongs to this account.                     |
| `config_reload_interval`      | Re-read fragments at most once per interval (conditional GET; unchanged object = no re-parse). 0 = startup only. |
| `role_sets`                   | Shared names (`@readonly`) every fragment can use. A fragment may not redefine them.                             |
| `session_policy_bucket`       | Bucket every `session_policy_file` is read from, fragments included. A fragment cannot set it.                   |
| `session_policy_bucket_owner` | Sent as `ExpectedBucketOwner` on policy reads; unset logs a warning at startup.                                  |
| `default_issuer`              | Left unset here so each fragment can pick its own. Set in both, the values must be equal.                        |

`AOW_CONFIG_FRAGMENTS` sets the list as a comma-separated string. A local path is opened as written, relative to the process working directory (`/var/task` in Lambda), so use absolute paths.

## A fragment

```yaml
default_issuer: "https://gitlab.com" # binds only the entries in this file

role_sets:
  etl:
    - "arn:aws:iam::111122223333:role/EtlExtract"
    - "arn:aws:iam::111122223333:role/EtlLoad"

role_mappings:
  - subject: "data/etl" # issuer: https://gitlab.com
    roles: ["@etl"]
    conditions:
      ref: "main"
```

A fragment cannot define issuers: `issuers` is base-only. `default_issuer` and an entry's `issuer` only select an issuer the base defines, so a fragment can never trust a new identity provider.

A fragment may set only these four keys:

- **`default_issuer`**: must be an issuer defined in the base. It fills `issuer` on this fragment's entries that omit it, and nowhere else. An entry with an explicit `issuer` keeps it.
- **`role_sets`**: new names only. This fragment's entries can use them alongside the base's sets.
- **`role_mappings`**, **`role_groups`**: appended after the base's and the earlier fragments' entries. Same schema as in the base config.

## Fragment patterns

Each snippet is a complete fragment file. Every mapping field of the base config works in a fragment; full field reference: [CONFIGURATION.md](../../CONFIGURATION.md#authorization-role_mappings-role_groups-role_sets).

### Several repositories, one grant

A `subject` list, or a `role_groups` entry with shared `defaults`:

```yaml
default_issuer: "https://token.actions.githubusercontent.com"

role_mappings:
  - subject: ["octo-org/platform-api", "octo-org/platform-worker"]
    roles: ["arn:aws:iam::111122223333:role/PlatformStaging"]

role_groups:
  - subjects: ["octo-org/tool-a", "octo-org/tool-b"]
    defaults:
      roles: ["@readonly"] # a role_set from the base
```

### Production deploys only

Main branch, the `production` environment, one workflow file, never from a pull request:

```yaml
default_issuer: "https://token.actions.githubusercontent.com"

role_mappings:
  - subject: "octo-org/platform-api"
    roles: ["arn:aws:iam::111122223333:role/PlatformProd"]
    conditions:
      ref: "refs/heads/main"
      environment: "production"
      workflow_ref: 'octo-org/platform-api/\.github/workflows/deploy\.yml@refs/heads/main'
      none_of:
        event_name: ["pull_request", "pull_request_target"]
```

### Release tags only

Conditions are anchored regexes: `v1.2.3` matches, `v1.2.3-rc1` does not.

```yaml
default_issuer: "https://token.actions.githubusercontent.com"

role_mappings:
  - subject: "octo-org/platform-cli"
    roles: ["arn:aws:iam::111122223333:role/PlatformRelease"]
    conditions:
      ref: 'refs/tags/v[0-9]+\.[0-9]+\.[0-9]+'
```

GitLab carries `ref` without the `refs/tags/` prefix, plus `ref_type` and `ref_protected`:

```yaml
default_issuer: "https://gitlab.com"

role_mappings:
  - subject: "data/etl"
    roles: ["arn:aws:iam::111122223333:role/EtlRelease"]
    conditions:
      ref_type: "tag"
      ref_protected: "true"
      ref: 'v[0-9]+\.[0-9]+\.[0-9]+'
```

### Plan on pull requests for a fleet

```yaml
default_issuer: "https://token.actions.githubusercontent.com"

role_groups:
  - subjects: ["octo-org/infra-network", "octo-org/infra-dns"]
    defaults:
      roles: ["arn:aws:iam::111122223333:role/TerraformPlan"]
      conditions:
        event_name: "pull_request"
```

### One broad role, narrowed per caller

The session gets the intersection of the role's permissions and the inline policy:

```yaml
default_issuer: "https://gitlab.com"

role_sets:
  analytics: ["arn:aws:iam::111122223333:role/AnalyticsReader"]

role_mappings:
  - subject: ["data/reports", "data/notebooks"]
    roles: ["@analytics"]
    session_policy: >
      {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::octo-analytics","arn:aws:s3:::octo-analytics/*"]}]}
```

### A session policy stored in S3

`session_policy_file` names a key in the base's `session_policy_bucket`. The policy lives outside the fragment, so it can be long, reviewed separately, or shared by several entries:

```yaml
default_issuer: "https://gitlab.com"

role_sets:
  analytics: ["arn:aws:iam::111122223333:role/AnalyticsReader"]

role_mappings:
  - subject: "data/exports"
    roles: ["@analytics"]
    session_policy_file: "session-policies/data-exports.json"
```

`s3://octo-aow-policies-111122223333/session-policies/data-exports.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::octo-analytics/exports/*"
    }
  ]
}
```

- An entry sets `session_policy` or `session_policy_file`, not both; both fails to load.
- The key is a literal: no subject interpolation. Per-subject policies need separate entries.
- The object is read on every request. A missing object or invalid JSON fails the request (HTTP 500) instead of issuing unscoped credentials.
- The warden's role needs `s3:GetObject` on the policy keys. Whoever can write a key controls that entry's scope, so restrict writes like the fragments themselves.

### A team on several issuers

Leave out `default_issuer` and name the issuer on every entry. With several base issuers and no `default_issuer` anywhere, an entry without `issuer` is rejected.

```yaml
role_sets:
  scanners: ["arn:aws:iam::111122223333:role/SecurityScan"]

role_mappings:
  - issuer: "https://token.actions.githubusercontent.com"
    subject: "octo-org/security-scans"
    roles: ["@scanners", "@readonly"]
    conditions:
      event_name: "schedule"
      ref: "refs/heads/main"
  - issuer: "https://gitlab.com"
    subject: "security/scanner"
    roles: ["@scanners"]
    conditions:
      ref: "main"

role_groups:
  - issuer: "https://gitlab.com"
    subjects: ["compliance/evidence", "compliance/reports"]
    defaults:
      roles: ["arn:aws:iam::111122223333:role/AuditReader"]
```

## What each caller gets

| Caller (issuer, subject, claims)                                       | Source                 | Roles                                                  |
| ---------------------------------------------------------------------- | ---------------------- | ------------------------------------------------------ |
| GitHub `octo-org/warden-config`                                        | `service.yaml`         | `ReadOnly`                                             |
| GitHub `octo-org/platform-api`, `refs/heads/main`                      | `team-platform.yaml`   | `PlatformDeploy`, `PlatformMigrate`, `PlatformStaging` |
| GitHub `octo-org/platform-api`, main, `production`, `deploy.yml`, push | `team-platform.yaml`   | the above plus `PlatformProd`                          |
| Same, from `pull_request_target` or another workflow                   | `team-platform.yaml`   | no `PlatformProd`                                      |
| GitHub `octo-org/platform-api`, other ref                              | `team-platform.yaml`   | `PlatformStaging` only                                 |
| GitHub `octo-org/platform-worker`, any ref                             | `team-platform.yaml`   | `PlatformStaging`                                      |
| GitHub `octo-org/platform-cli`, `refs/tags/v1.2.3`                     | `team-platform.yaml`   | `PlatformRelease`                                      |
| GitHub `octo-org/platform-cli`, `refs/tags/v1.2.3-rc1`                 | none                   | denied                                                 |
| GitHub `octo-org/infra-dns`, `pull_request`                            | `team-platform.yaml`   | `TerraformPlan`                                        |
| GitHub `octo-org/infra-dns`, `push`                                    | none                   | denied                                                 |
| GitHub `octo-org/tool-b`, any ref                                      | `team-platform.yaml`   | `ReadOnly` (base `@readonly`)                          |
| GitLab `data/etl`, `ref=main`                                          | `team-data.yaml`       | `EtlExtract`, `EtlLoad`                                |
| GitHub token claiming `data/etl`                                       | none (bound to GitLab) | denied                                                 |
| GitLab `data/etl`, protected tag `v2.0.1`                              | `team-data.yaml`       | `EtlRelease`                                           |
| GitLab `data/etl`, unprotected tag                                     | none                   | denied                                                 |
| GitLab `data/notebooks`, any ref                                       | `team-data.yaml`       | `AnalyticsReader`, scoped by the session policy        |
| GitLab `data/exports`, any ref                                         | `team-data.yaml`       | `AnalyticsReader`, scoped by `data-exports.json`       |
| GitHub `octo-org/dashboards`                                           | `team-data.yaml`       | `ReadOnly` (explicit `issuer`)                         |
| GitHub `octo-org/security-scans`, main, `schedule`                     | `team-security.yaml`   | `SecurityScan`, `ReadOnly`                             |
| GitHub `octo-org/security-scans`, `push`                               | none                   | denied                                                 |
| GitLab `security/scanner`, `ref=main`                                  | `team-security.yaml`   | `SecurityScan`                                         |
| GitLab `compliance/reports`                                            | `team-security.yaml`   | `AuditReader`                                          |
| GitHub token claiming `compliance/reports`                             | none (bound to GitLab) | denied                                                 |
| GitLab token claiming `octo-org/platform-api`                          | none (bound to GitHub) | denied                                                 |

## What a fragment cannot do

Any of these rejects the whole merge. At startup the warden fails to start; on reload it keeps serving the last good config and logs the error.

A base-only key (`issuers`, `tag_auth`, `idp`, `cross_account`, `config_fragments`, ...):

```text
config fragment ".../team-platform.yaml": key "tag_auth" is not allowed in a config fragment (only role_mappings, role_groups, role_sets, default_issuer may be set here; issuers/hardening knobs/tag_auth/allow_insecure_issuers are base-only)
```

A `role_sets` name already defined by the base or another fragment:

```text
config fragment ".../team-platform.yaml": role_sets "readonly" collides with an already-defined role_set
```

A `default_issuer` the base does not define:

```text
config fragment ".../team-platform.yaml": default_issuer "https://example.com" is not a base-defined issuer
```

An entry with no `issuer`, in a fragment with no `default_issuer`, while the base defines several issuers and no `default_issuer`:

```text
invalid configuration after fragment merge: role_mappings[1] (octo-org/platform-api): issuer must be set explicitly (or via default_issuer) when multiple issuers are configured
```

Every pattern rule of the base applies too: a match-everything `subject` or condition is rejected.

## Blast radius and revocation

One invalid fragment fails the refresh for every team, not just its owner. The last good config keeps serving until `mappings_max_stale` (`s3://` fragments only), then requests get `503 config_stale`. Deleting or breaking a fragment therefore revokes nothing: to remove a grant, upload a valid fragment without it. Validate every fragment in CI before upload.

## Validating in CI

Each team checks its edited fragment against the live base and the other teams' fragments (needs S3 read access):

```sh
validate -config service.yaml \
  -override s3://octo-aow-config-111122223333/fragments/team-data.yaml=./team-data.yaml
```

With every file in one repo, override each source and run offline:

```sh
validate -offline -config service.yaml \
  -override s3://octo-aow-config-111122223333/fragments/team-platform.yaml=./team-platform.yaml \
  -override s3://octo-aow-config-111122223333/fragments/team-data.yaml=./team-data.yaml \
  -override s3://octo-aow-config-111122223333/fragments/team-security.yaml=./team-security.yaml
```

See [CONFIGURATION.md § Validating a config](../../CONFIGURATION.md#validating-a-config).

## Pinning a fragment

`config_fragment_checksums` rejects a fragment whose content hash differs from the pin. Use it for fragments that rarely change; every legitimate edit needs a new pin in the base.

```sh
printf 'sha256:%s\n' "$(shasum -a 256 team-platform.yaml | cut -d' ' -f1)"
```

```yaml
config_fragments:
  - "s3://octo-aow-config-111122223333/fragments/team-platform.yaml"
  - "s3://octo-aow-config-111122223333/fragments/team-data.yaml" # unpinned
  - "s3://octo-aow-config-111122223333/fragments/team-security.yaml" # unpinned
s3_config_bucket_owner: "111122223333"
config_fragment_checksums:
  - uri: "s3://octo-aow-config-111122223333/fragments/team-platform.yaml" # byte-for-byte the config_fragments entry
    checksum: "sha256:<hex from the command above>"
```

## Deploying

1. One versioned bucket in the account named by `s3_config_bucket_owner`, one key per team under `fragments/`.
2. The warden's Lambda role gets `s3:GetObject` on `arn:aws:s3:::octo-aow-config-111122223333/fragments/*` (plus `kms:Decrypt` for SSE-KMS). No `s3:ListBucket`.
3. Each team's deploy role may write only its own key:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Sid": "OnlyDataTeamWritesItsFragment",
         "Effect": "Deny",
         "Principal": "*",
         "Action": ["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion"],
         "Resource": "arn:aws:s3:::octo-aow-config-111122223333/fragments/team-data.yaml",
         "Condition": {
           "ArnNotEquals": {
             "aws:PrincipalArn": "arn:aws:iam::111122223333:role/DataFragmentDeployer"
           }
         }
       }
     ]
   }
   ```

4. Alarm on `PutObject`/`DeleteObject` for `fragments/*` (CloudTrail data events).

A fragment's writer can grant any role the warden can assume to any subject of a base issuer. The target role's trust policy remains the final gate; scope each team's roles accordingly.

## Running locally

Point the list at the local files with the env var, which overrides `service.yaml`:

```sh
F="$PWD/docs/examples/fragments"
AOW_CONFIG_FRAGMENTS="$F/team-platform.yaml,$F/team-data.yaml,$F/team-security.yaml" \
AOW_CACHE_TYPE=memory AOW_LOG_TO_S3=false \
  go run ./cmd/local -config docs/examples/fragments/service.yaml
```
