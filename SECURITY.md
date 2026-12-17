# Security policy

Infra MCP can authorize sensitive remote operations. Treat its privileged
capabilities as security-critical, even during the public source preview.

Please report suspected vulnerabilities **privately** through the GitHub
Security Advisory / private vulnerability reporting interface when enabled,
rather than opening a public issue containing exploit details, tokens or
customer infrastructure. Never attach server configuration or production logs.

The 0.9.0rc1 runtime candidate is **not a production runtime**. Its bootstrap
template intentionally refuses installation until a reviewed, hash-pinned
artifact is published. No vendor-operated data collection is implemented by
the setup wizard.
