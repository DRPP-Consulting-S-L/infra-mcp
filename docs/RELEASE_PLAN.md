# Infra MCP — public product roadmap

Infra MCP is a self-hosted MCP control plane for AI-assisted infrastructure administration. Its core design centers on owner-approved, host-specific, time-limited privileges and least-privilege execution.

## Current candidate

Version 0.9.0rc1 is a source preview for development evaluation. The gateway, owner portal, enrolled SSH agent, setup wizard and Linux installer preflight are implemented. The candidate is not a certified production deployment.

The setup wizard generates private configuration locally. The gateway and agent installers use an independently reviewed, offline dependency wheelhouse and SHA-256 manifest. The one-command bootstrap is disabled until release artifacts and deployment procedures are validated.

## Milestones

| Milestone | Target |
|---|---|
| Secure fresh Linux installation | Test a gateway, owner portal and enrolled agent on disposable machines; verify external OIDC, HTTPS, SSH host keys, authorization and rollback. |
| Host onboarding | Add secure enrollment, connection verification, role-specific identities and explicit optional sudo provisioning. |
| Permission and security validation | Test grants, expiration, revocation, per-host separation, managed operations and unrestricted command execution; independently review security and privacy. |
| Supply-chain integrity | Produce a reviewed SBOM, signed artifacts, pinned dependencies and reproducible build provenance. |
| Cross-platform support | Validate native installation, credential storage, ACL behavior and rollback on Windows and macOS. |
| Operator experience | Document diagnostics, deployment, upgrades, recovery and multi-host administration. |
| External evaluation | Gather reproducible feedback using fictional infrastructure; agree commercial licensing and support terms separately. |

Do not deploy the preview on existing infrastructure. See [release gates](../RELEASE-GATES.md) for the full verification requirements and [licensing](../COMMERCIAL-LICENSE.md) for the commercial licensing model.
