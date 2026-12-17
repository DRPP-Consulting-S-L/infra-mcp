<p align="center">
  <img src="assets/infra-mcp-logo.png" alt="Infra MCP — secure AI server management logo" width="128">
</p>

# Infra MCP — AI server management with fine-grained permissions

**Let AI help manage your servers. Keep control over what it can do.**

[Source-available license](LICENSE) · [Commercial licensing](COMMERCIAL-LICENSE.md) · [Request a commercial license](https://drppconsulting.com/en/contact/) · [Security policy](SECURITY.md)

Infra MCP is a self-hosted **Model Context Protocol (MCP) server for remote server administration**. It connects MCP-compatible AI assistants and agents to your own Linux, Windows and macOS infrastructure through an OAuth-protected gateway and SSH agents, with a separate owner-approval portal.

Instead of giving an AI agent permanent shell access or sharing administrator credentials, you can grant a specific identity access to a specific server, at a specific permission level, for a limited time. Inspect first, escalate only when necessary, and revoke access when the job is done.

> **Status: 0.9.0rc1 — public source preview.** The generic runtime and installer preflight are present. This is not a production-ready release or a certified installation. End-to-end deployment, independent security review and signed distribution are pending. See [release gates](RELEASE-GATES.md).

## What can you do with Infra MCP?

Use natural language in an MCP-compatible AI assistant to investigate and administer remote machines, with your authorization policy enforced outside the model.

| Use case | Example |
|---|---|
| Linux server monitoring | Inspect CPU, memory, disk usage, processes and service status without granting write access. |
| Docker troubleshooting | Inspect container status and permitted service logs; investigate a failed deployment before making changes. |
| Remote server maintenance | Execute an owner-provisioned recovery recipe or request elevated privileges for a specific host. |
| File and configuration management | Read, search, edit and transfer files within the configured permissions. |
| Remote SSH terminal | Request a temporary unrestricted grant for interactive troubleshooting and command execution, if explicitly provisioned. |
| AI-assisted DevOps and homelabs | Inspect several servers while keeping host inventories, execution identities and authorization decisions separate. |

Infra MCP is designed for infrastructure operators, system administrators, DevOps teams, IT support and people maintaining a home server, VPS or self-hosted applications. It is not a chatbot or a hosted server-management SaaS: it is the control plane that lets a compatible AI client use infrastructure tools.

## Fine-grained access control: the core design

An authorization decision is not simply “AI allowed” or “AI blocked.” Every privilege grant is tied to:

| Dimension | What the owner controls |
|---|---|
| **Who** | The authenticated principal requesting access. |
| **Where** | The specific host in the inventory. A grant for one host does not grant access to another. |
| **What** | The permission mode and its corresponding permitted operation categories. Host-side identities and policies further determine what the operation can actually do. |
| **How long** | The lifetime of the approved grant. Expired or revoked grants stop authorizing subsequent calls. |
| **Approval** | The owner reviews the requested host, principal, mode, reason and duration in a separate OIDC-authenticated portal. The AI cannot approve its own privilege request. |

### Four levels of access

| Mode | Intended access | Example |
|---|---|---|
| `observe` | Read-only diagnostic operations | Check server health, list processes and inspect allowed logs or files. |
| `managed` | Owner-provisioned operations and managed workflows | Run an approved recipe or work within an enrolled managed workspace. |
| `admin` | Administrative operations permitted by the host configuration | Manage allowed services, processes and files. |
| `unrestricted` | General command execution using a separately provisioned SSH identity | Open an interactive terminal to resolve an unusual problem. |

The levels are cumulative for general policy decisions, but actual tool availability depends on host enrollment, configured SSH identities and operation-specific rules. **Unrestricted is not automatically root or sudo.** Root access requires a separate explicit provisioning decision. Unrestricted command execution has no command allowlist and therefore deserves particular caution.

Approval is scoped to a **time-limited privilege grant**, not a new confirmation dialog for every individual command. Operations inside an active grant may proceed without another owner approval. Do not select a broader mode or longer lifetime than necessary.

### Example: diagnose a server without giving the AI write access

Suppose an application running on a remote server has become slow. You ask your AI assistant:

> Inspect the health of the application server for 15 minutes. Read CPU, memory, disk and relevant service logs. Do not change files, restart services or execute shell commands. If you need higher permissions, ask me first.

The assistant can submit a request to the MCP tool:

```json
{
  "host_id": "app-server",
  "mode": "observe",
  "lifetime_seconds": 900,
  "reason": "Diagnose application performance without making changes"
}
```

This is an illustrative request to `request_privileges`, not a grant. The workflow is:

1. **Request.** The authenticated assistant requests `observe` for `app-server` for 15 minutes.
2. **Review.** You inspect the exact host, identity, requested mode, reason and duration in the Owner Portal.
3. **Approve or deny.** Only the verified owner can approve. The assistant can check the result using `privilege_request_status`.
4. **Inspect.** With the approved grant, tools such as `resource_usage`, `list_processes`, `service_logs` and `docker_status` can collect permitted diagnostic evidence.
5. **Escalate only if needed.** If the fix requires a service restart or a different permission mode, the assistant must obtain sufficient authorization before proceeding.
6. **Revoke or expire.** End the grant when the work is finished. A grant for another host or another principal does not authorize this activity.

The example uses a fictional host ID. There are no production endpoints, credentials or customer configurations in the example.

## Architecture

```mermaid
flowchart TD
    A["AI assistant / MCP client"] -->|"Authenticated MCP request"| G["Self-hosted MCP gateway"]
    G --> P["Authorization and audit"]
    P -->|"Allowed operation"| S["SSH agent on enrolled host"]
    G -->|"Privilege request"| O["Separate Owner Portal"]
    U["Infrastructure owner"] -->|"Approve / deny / revoke"| O
    O -->|"Scoped, expiring grant"| P
    I["External OAuth / OIDC provider"] --> G
    I --> O
```

The gateway verifies external OAuth tokens and checks authorization before remote execution. The separate Owner Portal uses OIDC to verify the owner's identity, and SSH agents use distinct enrolled identities where configured. The runtime includes HMAC-protected audit records.

This separation matters for AI security: the model requests an operation, but the infrastructure owner and the server-side policy determine whether it is authorized. Prompt instructions are not a security boundary. Restrict granted permissions, host paths and underlying SSH accounts, and treat AI-generated commands and untrusted tool output with caution.

## Supported features

| Capability | Current implementation |
|---|---|
| **Remote MCP server** | OAuth-protected Streamable HTTP gateway; no anonymous MCP access. |
| **Human-in-the-loop authorization** | Separate Owner Portal, pending requests, timed grants, approval, denial and revocation. |
| **Role-based access control (RBAC)** | Four permission modes, principal- and host-specific grants, operation-specific authorization. |
| **SSH-based administration** | Distinct execution identities and forced-command agent provisioning. |
| **System monitoring** | Host information, CPU, memory, disks, processes, services, bounded logs and Docker status. |
| **File operations** | Read, search, edit, metadata, chunked upload/download and applicable path checks. |
| **Terminal and command execution** | Persistent POSIX PTY / PowerShell sessions, one-shot commands and job operations under appropriate authorization. |
| **Automation** | Managed recipes and workspace/Git operations where configured and independently provisioned. |
| **Self-hosting** | Your own gateway, host inventory, identity provider and SSH infrastructure. |
| **Audit** | HMAC-protected event records and installation receipts. |

## Compatibility

- **Linux:** fresh gateway and agent installation candidates with offline package validation; real end-to-end activation remains a release gate.
- **Windows and macOS:** runtime modules and setup tooling are present; native service installation and end-to-end verification are not certified.
- **AI clients:** designed for MCP-compatible clients, including the remote MCP integration patterns used by ChatGPT, Claude and other AI agents. Each client's authentication, transport, availability and tool support must be verified; no vendor-specific integration is claimed to be certified.
- **Python:** 3.11 or newer.

Infra MCP does not require the AI client to receive server SSH credentials. The gateway and enrolled host identities must still be secured by the operator. Self-hosting does not imply that all data stays local: permitted tool results can be sent to the AI client according to how that client is configured.

## Try the source in a disposable development environment

The following commands build and test the preview from an existing checkout. They do not activate privileged services.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install ".[gateway,dev]"
.venv/bin/python -m pytest -q tests
.venv/bin/infra-mcp-setup
```

The interactive setup wizard prepares a new owner-private configuration bundle. It does **not** install or activate services. A real deployment requires a separately provisioned HTTPS ingress, an external OAuth/OIDC identity provider, SSH identities and an independently reviewed release artifact.

### Optional: prepare an offline runtime wheelhouse

```sh
mkdir -m 700 wheels
.venv/bin/python -m pip wheel --wheel-dir wheels ".[gateway]"
.venv/bin/python scripts/build_offline_manifest.py \
  --wheelhouse wheels \
  --runtime infra_mcp-0.9.0rc1-py3-none-any.whl \
  --output offline-runtime-manifest.json
```

The gateway and agent installers consume an owner-provisioned wheelhouse and independently approved SHA-256 manifest. Use `--check` for fresh-install preflight. Privileged `--apply` activation is not yet certified by end-to-end, identity, SSH and rollback testing. The bootstrap `install.sh` intentionally refuses to run without a published, hash-pinned artifact. Do not run this preview on production or existing installations.

Entry points: `infra-mcp-setup`, `infra-mcp-http`, `infra-mcp-owner-web`, `infra-mcp-agent`, `infra-mcp-owner`, `infra-mcp-local`, `infra-mcp-activate-linux`, `infra-mcp-agent-install-linux`.

## Frequently asked questions

**Can AI manage my Linux server remotely?**  
Infra MCP provides MCP tools for remote diagnostics and administration over SSH, subject to your host configuration and owner-approved grants. The current candidate is for development evaluation.

**How can I give ChatGPT or Claude SSH access safely?**  
Rather than providing raw SSH keys or a permanent root session, use a self-hosted gateway with dedicated SSH identities and narrowly scoped temporary grants. Infra MCP implements that architecture; actual client integration and secure deployment must be verified before use.

**Can I give an AI read-only access and then approve a specific maintenance task?**  
Yes: the authorization model separates observation, managed workflows, administration and unrestricted command execution. You can approve time-limited, host-specific privileges and provision recipes. Approval is at grant level; a grant may permit multiple operations.

**Is Infra MCP a remote desktop tool, a monitoring dashboard or a replacement for SSH?**  
No. It exposes infrastructure operations to AI clients using MCP and relies on SSH for enrolled host access. It complements monitoring, incident response and remote administration tools rather than replacing them.

**Does Infra MCP prevent all unsafe AI actions or prompt injection?**  
No. It provides server-side authorization controls, independent approval and role-specific execution. An authorized operation can still do harm, especially with unrestricted or root privileges. Operators must use least privilege, secure provisioning, backups and independent validation.

**Can I use Infra MCP for free?**  
Infra MCP is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Personal homelabs, noncommercial research and other permitted uses are free under its terms. Commercial use outside those terms requires a separate paid commercial license from DRPP Consulting. See [commercial licensing](COMMERCIAL-LICENSE.md). This is not an OSI-approved open-source license; the source can be inspected, modified and shared within the license terms. The public source preview is intended for evaluation in disposable development environments; production release is still pending.

## Project documentation and security

- [Release plan](docs/RELEASE_PLAN.md) — implementation status and roadmap.
- [Release gates](RELEASE-GATES.md) — security, deployment, supply-chain and distribution requirements.
- [Security policy](SECURITY.md) — responsible private vulnerability reporting.
- [Commercial licensing](COMMERCIAL-LICENSE.md) — permitted noncommercial use and how to request a paid commercial license.
- [Source code](src/infra_mcp) and [tests](tests) — inspect the implementation and validate the authorization model.

The publication export is explicitly allowlisted, excludes Git history and requires an external owner-controlled privacy marker file and independent review. A passing scanner does not certify publication or security.

Infra MCP is developed by **[DRPP Consulting](https://drppconsulting.com/en/)**. If the project is relevant to your infrastructure, follow its progress and provide reproducible feedback using fictional or sanitized host configurations. Never share real server secrets in public issues.
