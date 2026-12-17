# Production release gates — Infra MCP 0.9.0rc1 source preview

**Do not publish production artifacts or deploy to existing servers.** This public source preview is for inspection and development evaluation. A generic runtime wheel and offline dependency wheelhouse can be built, but neither a production release nor end-to-end installation has been certified.

1. Review every source file and the **complete history of every branch/tag**
   intended to be visible. Export a fresh, allowlisted, history-free source
   tree. Never copy a personal operations Git repository or its metadata.
2. Run the owner-supplied private marker gate, generic secret/IP/email scanner,
   release-wheel/archive scanner and independent security code review. No
   matched private values may appear in CI logs or release manifests.
3. Review all 3rd-party packages, license notices, SBOM, signatures and
   verifiable build provenance. Confirm the maintaining entity can license
   all original code and artwork under PolyForm Noncommercial, preserve
   applicable third-party notices, and verify that no prior license snapshot
   is present in any ref of the public distribution repository.
   Use a separately trusted SHA-256 manifest.
4. Confirm parity of approved permissions (observe/managed/admin/unrestricted,
   SSH identities, Docker, files, jobs, terminal, transfer, audited approval,
   revocation and any expressly authorized sudo) before and after upgrades.
5. Perform actual **fresh Ubuntu VM** end-to-end installation: gateway + owner
   portal + an independent agent, real OIDC login, HTTPS ingress, authenticated
   MCP client, SSH host key verification and role-specific operations.
6. Inject failures and verify full rollback of service creation, accounts,
   credentials and systemd state. Existing installs must remain untouched.
7. Verify real Windows/macOS service installation, credential and ACL behavior,
   not only portable Python unit tests.
8. Finish add-host enrollment, owner-approved optional sudo, diagnostics,
   upgrades, disaster recovery and reproducible installer lifecycle.
9. Pin reviewed GitHub Actions/dependencies by immutable digest and validate
   release assets; no unapproved download or execute-as-root behavior.
10. Obtain independent human approval of privacy, security, product/license
    terms and target repository visibility before publishing a signed production release.

The one-command `install.sh` remains intentionally **fail-closed** until
these criteria are met. Source exports and successful CI are review evidence,
not permission to distribute production artifacts. All production and personal infrastructure is out
of scope for testing this candidate.
