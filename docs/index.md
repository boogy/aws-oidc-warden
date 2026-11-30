---
title: AWS OIDC Warden
template: home.html
hide:
  - navigation
  - toc
  - path
---

<!-- prettier-ignore-start -->

<h1 class="aow-visually-hidden">AWS OIDC Warden</h1>

<div class="aow-steps" markdown>

<div markdown>
<span class="aow-steps__n">1</span>
**Request a token.** The CI job asks its platform for an OIDC token. On GitHub Actions this needs `id-token: write`.
</div>

<div markdown>
<span class="aow-steps__n">2</span>
**Verify and authorize.** The warden checks the signature, issuer, audience and lifetime, then matches the verified subject and claims against your role mappings.
</div>

<div markdown>
<span class="aow-steps__n">3</span>
**Receive credentials.** The warden assumes the role and returns short-lived STS credentials. Every decision, allowed or denied, is written to the audit log.
</div>

</div>

> [!CAUTION]
> **Not all OIDC claims can be trusted.** Some GitHub claims are attacker-influenced. Before you gate access on a claim, check it against [PaloAltoNetworks/github-oidc-utils](https://github.com/PaloAltoNetworks/github-oidc-utils), which classifies every GitHub OIDC claim by how trustworthy it is.

## Features

<div class="grid cards" markdown>

-   :lucide-shield-check:{ .lg .middle } **Hardened validation**

    ---

    RS/ES 256–512 only, key pinning, SSRF-safe JWKS fetching, bounded time and size. Fail-closed at every step.

    [:lucide-arrow-right: Token validation](TOKEN_VALIDATION.md)

-   :lucide-layers:{ .lg .middle } **Multi-issuer, any provider**

    ---

    Trust many issuers at once. GitHub is native; `provider: generic` onboards any OIDC IdP by mapping its claims.

    [:lucide-arrow-right: Multi-issuer](MULTI_ISSUER.md)

-   :lucide-list-checks:{ .lg .middle } **Claim-based conditions**

    ---

    Auto-anchored regex on any verified claim, nestable with `all_of` / `any_of` / `none_of`.

    [:lucide-arrow-right: Configuration](CONFIGURATION.md)

-   :lucide-tags:{ .lg .middle } **Session tags & ABAC**

    ---

    Verified claims become STS session tags, so a few shared roles can serve thousands of repositories.

    [:lucide-arrow-right: Session tagging](SESSION_TAGGING.md)

-   :lucide-key-round:{ .lg .middle } **Tag-based authorization**

    ---

    Authorize from tags on the IAM role itself, across accounts via a hub/spoke model.

    [:lucide-arrow-right: Tag-based authorization](TAG_BASED_AUTHORIZATION.md)

-   :lucide-badge-check:{ .lg .middle } **Warden as an IdP**

    ---

    Mint its own tokens for `AssumeRoleWithWebIdentity` and sessions longer than one hour.

    [:lucide-arrow-right: IdP mode](IDP.md)

-   :lucide-file-search:{ .lg .middle } **Structured audit trail**

    ---

    One JSON record per decision, secret-safe, with an optional fail-closed `audit_required`.

    [:lucide-arrow-right: Logging & audit](LOGGING.md)

-   :lucide-cloud:{ .lg .middle } **Runs anywhere on Lambda**

    ---

    API Gateway REST and HTTP, Lambda URL or ALB front-ends, multi-arch images, hot config reload from S3.

    [:lucide-arrow-right: Architecture](ARCHITECTURE.md)

</div>

## How a request flows

Every request passes the same gates in order. The first one that refuses ends the request with the status shown, and writes one audit record.

![AWS OIDC Warden request pipeline](img/request-pipeline.svg)

## Where to start

<div class="grid" markdown>

[**Quick start** :lucide-arrow-right:<br><span>Write a config and run it locally.</span>](getting-started.md){ .aow-tile }

[**Configuration reference** :lucide-arrow-right:<br><span>Every key, condition and environment variable.</span>](CONFIGURATION.md){ .aow-tile }

[**Deploy** :lucide-arrow-right:<br><span>The contract your IaC must meet.</span>](ARCHITECTURE.md#infrastructure-as-code){ .aow-tile }

[**Call it from CI** :lucide-arrow-right:<br><span>Request credentials from a workflow.</span>](GITHUB_ACTIONS.md){ .aow-tile }

[**Token validation** :lucide-arrow-right:<br><span>What is actually guaranteed, step by step.</span>](TOKEN_VALIDATION.md){ .aow-tile }

[**Upgrading** :lucide-arrow-right:<br><span>Migration guides for each major version.</span>](MIGRATION_V3.md){ .aow-tile }

</div>

<!-- prettier-ignore-end -->
