# Pull requests and main

A pull request runs code its author wrote. A run on a protected `main` runs reviewed code. Grant roles to match: read-only, narrowed roles for pull requests, and privileged roles only for trusted runs of `main`.

## Rules

1. **Gate every role on `event_name`.** Use an allow-list rather than a `none_of`, so a trigger GitHub adds later is denied by default. `ref` alone is not enough: several triggers report `main` while running pull request code (table below).
2. **Privileged roles need all of these:** `event_name` allow-list, `ref: "refs/heads/main"`, and a protected `environment`. Optionally pin `workflow_ref`, or `job_workflow_ref` when the logic lives in a reusable workflow.
3. **Pull request roles are read-only.** Anyone who can open a pull request from a branch in the repository can rewrite the workflow and use the session however they like. Narrow the role with a [session policy](SESSION_POLICIES.md) and a short `max_session_duration`.
4. **Never grant to `pull_request_target`, `workflow_run` or `issue_comment`** unless the workflow never checks out or runs pull request code. These run with the base repository's identity, fork pull requests included.
5. **Protect `main` and the environment.** Conditions trust the claim; GitHub settings make the claim mean something. Require review on `main`, block force-pushes, and give the environment a deployment-branch policy (`main` only) and required reviewers.

## What a GitHub token carries

| Trigger                                  | `ref`                                   | Code that runs is controlled by                                                       |
| ---------------------------------------- | --------------------------------------- | ------------------------------------------------------------------------------------- |
| `push` to `main`                         | `refs/heads/main`                       | whoever can merge to `main`                                                           |
| `push` to another branch                 | `refs/heads/<branch>`                   | anyone with write access                                                              |
| `pull_request` from a branch in the repo | `refs/pull/<n>/merge`                   | the pull request author                                                               |
| `pull_request` from a fork               | none                                    | no token: GitHub withholds `id-token: write` from fork runs (do not rely on it alone) |
| `pull_request_target`                    | the base branch, e.g. `refs/heads/main` | the base workflow, plus pull request code if it checks it out (fork authors included) |
| `workflow_run`, `issue_comment`          | the default branch                      | same as `pull_request_target`                                                         |
| `workflow_dispatch`                      | the ref it was started on               | anyone with write access, on any branch                                               |
| `schedule`                               | the default branch                      | whoever can merge to `main`                                                           |

- `workflow_ref` ends in `@<ref>` of the run: `@refs/pull/<n>/merge` for a pull request. Pinning `@refs/heads/main` rejects `pull_request` runs, but not `pull_request_target`; the `event_name` allow-list does that.
- `environment` is set only when the job declares one. A job on a branch the environment's deployment-branch policy excludes fails before it can request a token.
- `base_ref` and `head_ref` carry a pull request's target and source branch. The author chooses both, so they select, never authorize.

## Example: plan on pull requests, apply from main

```yaml
role_mappings:
  - subject: "octo-org/infra"
    roles:
      - role: "arn:aws:iam::123456789012:role/InfraPlan"
        conditions:
          event_name: ["pull_request", "push"]
        max_session_duration: 15m
        session_policy: >
          {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket","dynamodb:GetItem","ec2:Describe*"],"Resource":"*"}]}
      - role: "arn:aws:iam::123456789012:role/InfraApply"
        conditions:
          event_name: "push"
          ref: "refs/heads/main"
          environment: "production"
          workflow_ref: 'octo-org/infra/\.github/workflows/apply\.yml@refs/heads/main'
```

| Run                                                                | `InfraPlan` | `InfraApply` |
| ------------------------------------------------------------------ | ----------- | ------------ |
| `pull_request` from a branch                                       | yes         | no           |
| `push` to `main`, `apply.yml`, job declares `production`           | yes         | yes          |
| `pull_request_target` (`ref` is `main`)                            | no          | no           |
| `workflow_dispatch` of `apply.yml` on a feature branch             | no          | no           |
| `push` to a feature branch whose `apply.yml` declares `production` | yes         | no           |

The last row reaches `InfraPlan` because `push` from any branch qualifies. To allow plan only on pull requests and `main`:

```yaml
role_mappings:
  - subject: "octo-org/infra"
    roles:
      - role: "arn:aws:iam::123456789012:role/InfraPlan"
        conditions:
          any_of:
            - event_name: "pull_request"
            - event_name: "push"
              ref: "refs/heads/main"
```

More variants: [IAC.md](IAC.md).

## GitLab

GitLab's ID token carries `ref_protected` and `pipeline_source`; gate on both.

| Pipeline                     | `ref`             | `ref_protected`                                 | `pipeline_source`     |
| ---------------------------- | ----------------- | ----------------------------------------------- | --------------------- |
| push to protected `main`     | `main`            | `"true"`                                        | `push`                |
| merge request pipeline       | the source branch | `"false"` unless the source branch is protected | `merge_request_event` |
| scheduled pipeline on `main` | `main`            | `"true"`                                        | `schedule`            |

```yaml
role_mappings:
  - issuer: "https://gitlab.com"
    subject: "octo-org/infra"
    roles:
      - role: "arn:aws:iam::123456789012:role/InfraPlan"
        conditions:
          pipeline_source: ["merge_request_event", "push"]
        max_session_duration: 15m
      - role: "arn:aws:iam::123456789012:role/InfraApply"
        conditions:
          ref: "main"
          ref_protected: "true"
          pipeline_source: "push"
          environment_protected: "true"
```

- A merge request from a fork runs in the fork by default, so `project_path` is the fork's and the parent's mappings do not match. A maintainer can run it in the parent project instead; treat that like `pull_request_target`.
- `environment_protected` is present only when the job declares an environment; the positive predicate then denies jobs that declare none.
- Protect `main` so only maintainers can push or merge. `ref_protected` is only as strong as that setting.
