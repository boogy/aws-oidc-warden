# Config fragments example

One base config, one fragment per team:

| File                                       | Owner         | Holds                                                                          |
| ------------------------------------------ | ------------- | ------------------------------------------------------------------------------ |
| [`service.yaml`](service.yaml)             | Platform team | Issuers, hardening, shared `role_sets`, platform grants, the list of fragments |
| [`team-platform.yaml`](team-platform.yaml) | Platform team | GitHub grants for platform repositories                                        |
| [`team-data.yaml`](team-data.yaml)         | Data team     | GitLab grants for data projects, plus one GitHub grant                         |

The warden loads `service.yaml`, then reads each source in `config_fragments`, in order, and appends its grants. With `config_reload_interval` > 0 it re-reads changed fragments at most once per interval; a team changes access by uploading its own file, no redeploy. Reference: [CONFIGURATION.md § Config fragments](../../CONFIGURATION.md#config-fragments).

All three files load in CI: `TestFragmentsExampleLoads` (`internal/config/docs_yaml_test.go`) asserts every outcome below.

## Fragments or a mappings file

|                           | `mappings_file`                                    | `config_fragments`                                               |
| ------------------------- | -------------------------------------------------- | ---------------------------------------------------------------- |
| Files                     | One                                                | Any number, one per owner                                        |
| Inline grants in the base | Rejected                                           | Allowed; fragments append to them                                |
| `role_sets` in the base   | Rejected                                           | Allowed; every fragment can reference them                       |
| Staleness bound           | `mappings_max_stale` (default 3x the interval)     | None unless an `s3://` `mappings_file` is also set: a failing fragment keeps the last good config indefinitely |
| Typical use               | Platform owns service config, workloads own grants | Several teams, each with its own file and write permission       |

Both can be combined: the mappings file merges first, then fragments in order. A fragment may not appear in both lists.

## service.yaml

```yaml
config_fragments:
  - "s3://octo-aow-config-111122223333/fragments/team-platform.yaml"
  - "s3://octo-aow-config-111122223333/fragments/team-data.yaml"
s3_config_bucket_owner: "111122223333"
config_reload_interval: 60s
```

| Key                      | Meaning                                                                                                          |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| `config_fragments`       | Local paths or `s3://bucket/key`, merged in list order. Each source at most once.                                |
| `s3_config_bucket_owner` | Required for any `s3://` fragment. The read fails unless the bucket belongs to this account.                     |
| `config_reload_interval` | Re-read fragments at most once per interval (conditional GET; unchanged object = no re-parse). 0 = startup only. |
| `role_sets`              | Shared names (`@readonly`) every fragment can use. A fragment may not redefine them.                             |
| `default_issuer`         | Left unset here so each fragment can pick its own. Set in both, the values must be equal.                        |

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

A fragment may set only these four keys:

- **`default_issuer`**: must be an issuer defined in the base. It fills `issuer` on this fragment's entries that omit it, and nowhere else. An entry with an explicit `issuer` keeps it.
- **`role_sets`**: new names only. This fragment's entries can use them alongside the base's sets.
- **`role_mappings`**, **`role_groups`**: appended after the base's and the earlier fragments' entries. Same schema as in the base config.

## What each caller gets

| Caller (issuer, subject, claims)                  | Source                 | Roles                               |
| ------------------------------------------------- | ---------------------- | ----------------------------------- |
| GitHub `octo-org/warden-config`                   | `service.yaml`         | `ReadOnly`                          |
| GitHub `octo-org/platform-api`, `refs/heads/main` | `team-platform.yaml`   | `PlatformDeploy`, `PlatformMigrate` |
| GitHub `octo-org/platform-api`, other ref         | none                   | denied                              |
| GitHub `octo-org/tool-b`, any ref                 | `team-platform.yaml`   | `ReadOnly` (base `@readonly`)       |
| GitLab `data/etl`, `ref=main`                     | `team-data.yaml`       | `EtlExtract`, `EtlLoad`             |
| GitHub token claiming `data/etl`                  | none (bound to GitLab) | denied                              |
| GitHub `octo-org/dashboards`                      | `team-data.yaml`       | `ReadOnly` (explicit `issuer`)      |
| GitLab token claiming `octo-org/platform-api`     | none (bound to GitHub) | denied                              |

## What a fragment cannot do

Any of these rejects the whole merge. At startup the warden fails to start; on reload it keeps serving the last good config and logs the error.

A base-only key (`issuers`, `tag_auth`, `idp`, `cross_account`, `config_fragments`, ...):

```text
config fragment ".../team-platform.yaml": key "tag_auth" is not allowed in a config fragment (only role_mappings, role_groups, role_sets, default_issuer may be set here; issuers/hardening knobs/tag_auth/allow_insecure_issuers are base-only)
```

A `role_sets` name already defined by the base or an earlier fragment:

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

One invalid fragment fails the refresh for every team, not just its owner. The last good config keeps serving; without an `s3://` `mappings_file` there is no staleness limit. Deleting or breaking a fragment therefore revokes nothing: to remove a grant, upload a valid fragment without it. Validate every fragment in CI before upload.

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
  -override s3://octo-aow-config-111122223333/fragments/team-data.yaml=./team-data.yaml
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
AOW_CONFIG_FRAGMENTS="$PWD/docs/examples/fragments/team-platform.yaml,$PWD/docs/examples/fragments/team-data.yaml" \
AOW_CACHE_TYPE=memory AOW_LOG_TO_S3=false \
  go run ./cmd/local -config docs/examples/fragments/service.yaml
```
