# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities in Vanta Desk.

Report security issues privately via GitHub Security Advisories on `smfworks/vanta-desk` or by contacting the SMF Works maintainers directly. Include:

- A description of the vulnerability and affected component/crate
- Minimal reproduction steps or proof of concept
- Any suggested mitigation or patch

We aim to acknowledge reports within 48 hours and provide a remediation plan or fix promptly.

## Security Design Principles

- **Deny-by-default:** All 14 capability scopes start `Off`.
- **No secret leakage:** Credentials stay in the OS keychain and are never passed to target processes or written to audit logs.
- **Fail closed:** Observation staleness, sensitive surfaces (password fields, protected apps, secure desktop), invalid approvals, or audit-chain tampering immediately refuse execution.
- **Permissive supply chain:** Dependencies are gated via `deny.toml` to permissive licenses only.
