# Session policies

A session policy narrows one mapping's credentials. One broad role can then serve several callers, each with a smaller scope. Set `session_policy` (inline JSON) or `session_policy_file` (a key in `session_policy_bucket`) on a mapping, a role object or a group's `defaults`.

## How AWS evaluates them

The session may do only what **both** the role's identity-based policies and the session policy allow ([AWS: session policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session)).

- A session policy never grants. An `Allow` the role lacks does nothing.
- A session policy with **no `Allow`** leaves the session with no permissions. A Deny-only policy does not mean "the role minus these actions"; it means nothing at all.
- An explicit `Deny` in either policy wins.

## Two ways to write one

**Allow-list (preferred).** List only what the caller needs. Anything new added to the role later stays out of the session.

```yaml
role_mappings:
  - subject: "octo-org/reports"
    roles: ["@readonly"]
    session_policy: >
      {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::octo-reports","arn:aws:s3:::octo-reports/*"]}]}
```

**Subtract.** Keep the role's permissions and remove a few. The `Allow *` statement is required; without it the `Deny` leaves nothing. Anything added to the role later is included automatically, so prefer the allow-list for privileged roles.

```yaml
role_mappings:
  - subject: "octo-org/service-api"
    roles: ["@deployers"]
    session_policy: >
      {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":["iam:*","organizations:*"],"Resource":"*"}]}
```

## What a session policy does not limit

- **Resource-based policies naming the session.** A same-account resource policy whose principal is the session ARN (`arn:aws:sts::<account>:assumed-role/<role>/<session-name>`) or `*` grants access the session policy cannot remove. A policy naming the role ARN or the account is limited as usual.
- **Another mapping's grant.** The policy travels with the mapping that authorized the role. An earlier mapping granting the same role without a policy wins and the session is unscoped: see the [ordering foot-gun](CONFIGURATION.md#how-a-grant-its-policy-and-its-overrides-resolve).
- **Tag-based authorization.** A role granted through tags has no mapping, so no session policy. Put the restriction in the role's own policy.

## Inline or S3

|                        | `session_policy`                                             | `session_policy_file`                                                                |
| ---------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------ |
| Lives in               | the mapping                                                  | `s3://<session_policy_bucket>/<key>`                                                 |
| Read                   | with the config                                              | on every request                                                                     |
| Failure                | not a JSON object: fails to load; STS checks the grammar     | missing object or invalid JSON fails the request (HTTP 500); no unscoped credentials |
| Who controls the scope | whoever edits the config                                     | whoever can write the key: restrict writes like the config itself                    |

- Set one or the other on an entry; both fails to load.
- The S3 key is a literal, with no subject interpolation. Per-subject policies need separate entries.
- Set `session_policy_bucket_owner` so reads fail unless the bucket belongs to your account; unset logs a warning at startup and when a reload changes the bucket.
- STS caps an inline session policy at 2,048 characters, and the policy plus session tags at a packed size. A policy over either limit fails the request at STS. An inline `session_policy` over 2,048 characters also logs the `session_policy_too_long` warning at load, which fails `validate -strict`; `session_policy_file` is not checked until a request reads it.

Worked examples: [config fragments](examples/fragments/README.md#a-session-policy-stored-in-s3), [split configuration](examples/split-config/README.md).
