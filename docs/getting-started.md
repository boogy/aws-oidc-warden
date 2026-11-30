# Quick start

Write a config, run the warden locally, then deploy it and call it from CI.

## 1. Write a config

`config.yaml`:

```yaml
issuers:
  - issuer: https://token.actions.githubusercontent.com
    provider: github
    audiences:
      - sts.amazonaws.com
    session_tags: # attached to every STS session, for ABAC and audit
      repo: repository
      ref: ref

role_mappings:
  - subject: "my-org/my-repo"
    roles:
      - arn:aws:iam::123456789012:role/github-actions-role
    conditions:
      ref: "refs/heads/main"
```

Every key is documented in the [configuration reference](CONFIGURATION.md). A fully annotated config is in [`examples/example-config.yaml`](examples/example-config.yaml).

<!-- prettier-ignore -->
> [!CAUTION]
> Gate access only on claims that cannot be influenced by an attacker. Check each claim against [PaloAltoNetworks/github-oidc-utils](https://github.com/PaloAltoNetworks/github-oidc-utils).

## 2. Run it locally

Check that the config loads and authorizes what you expect:

```bash
make run   # local server on 127.0.0.1:8080 with docs/examples/example-config.yaml
# or: go run cmd/local/main.go -port 9090 -config config.yaml -log-level debug
```

Endpoints: `POST /verify` (same behaviour as the Lambda) and `GET /health`. The server listens on loopback only; pass `-host 0.0.0.0` in a container.

## 3. Deploy

Infrastructure is not shipped with the service. The contract your IaC must meet (packaging, config delivery, IAM, front-end wiring) is in [Architecture § Infrastructure as code](ARCHITECTURE.md#infrastructure-as-code).

Pick a Lambda variant by image tag:

| Variant             | Image tag                                 | When to use                                                                                      |
| ------------------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------ |
| API Gateway HTTP v2 | `apigatewayv2-latest`                     | **Recommended**: `apigw` mode puts a JWT Authorizer in front; the source IP is platform-attested |
| API Gateway REST v1 | `apigateway-latest` (also plain `latest`) | `self` mode; the only flavour AWS WAF can attach to                                              |
| Lambda URL          | `lambdaurl-latest`                        | Simple setups, no gateway                                                                        |
| ALB                 | `alb-latest`                              | High traffic                                                                                     |

Images: `ghcr.io/boogy/aws-oidc-warden` and `docker.io/boogy/aws-oidc-warden`, multi-arch (arm64 + amd64).

<!-- prettier-ignore -->
> [!IMPORTANT]
> The target IAM role must trust the warden's execution role, with both `sts:AssumeRole` and `sts:TagSession`.

## 4. Call it from CI

The job needs `id-token: write`. It requests an OIDC token, POSTs it with the role ARN, and exports the returned credentials:

```yaml
- uses: actions/github-script@v9
  with:
    script: |
      const token = await core.getIDToken('sts.amazonaws.com');
      const res = await fetch(process.env.WARDEN_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, role: process.env.ROLE_ARN }),
      });
      if (!res.ok) {
        core.setFailed(`warden request failed: ${res.status} ${await res.text()}`);
        return;
      }
      const { data } = await res.json();
      core.setSecret(data.SecretAccessKey);   // mask before exporting
      core.setSecret(data.SessionToken);
      // ...export as AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN
```

<!-- prettier-ignore -->
> [!IMPORTANT]
> **Mask the credentials before exporting them.** Without `core.setSecret` (or `::add-mask::` in shell) any later step can print live AWS credentials into the job log.

The full request/response contract, retryable status codes, a `curl` variant and multi-region failover are in [Call it from CI](GITHUB_ACTIONS.md).

## Common errors

| Symptom                  | Likely cause                                                                                         |
| ------------------------ | ---------------------------------------------------------------------------------------------------- |
| `401 token_invalid`      | Workflow missing `id-token: write`; issuer or audience mismatch; clock skew beyond `jwt_leeway`      |
| `403 permission_denied`  | Subject matches no mapping, or a condition failed. The audit record's `stage` and `reason` say which |
| `403 assume_role_denied` | The target role's trust policy, or the execution role lacks `sts:AssumeRole`/`sts:TagSession`        |
| `503 config_stale`       | Role mappings are older than `mappings_max_stale`. Transient; retry with backoff                     |

Every status code is listed in [Token validation § Failure modes](TOKEN_VALIDATION.md#10-failure-modes--http-status). Every denial writes one audit record naming the refusing `stage`; see [Logging & audit](LOGGING.md).
