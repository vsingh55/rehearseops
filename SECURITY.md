# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Private Vulnerability Reporting:
https://github.com/vsingh55/rehearseops/security/advisories/new

Include:
- Affected version or commit SHA
- Clear steps to reproduce (or a minimal proof-of-concept)
- Expected vs. actual behavior and potential impact (especially anything affecting air-gap isolation, orphan cleanup safety, or proof signature verification)

## Security Design Principles

- **Zero production data leaves your cluster** — RehearseOps runs locally against your Virtax API.
- **Fail-closed air-gap isolation** — clones are attached to an isolated eBPF network with `egress=False`, empirically verified before running any canary command or probe.
- **Strict ephemeral scoping** — automated cleanup only touches resources labeled `rehearseops.ephemeral=true`.
- **Offline-verifiable evidence** — proof bundles are canonical JSON hashed with SHA-256 and signed with Ed25519; private signing keys are stored with `0600` permissions and ignored by Git.
- **Local dashboard by default** — `rehearseops serve` binds to `127.0.0.1` only.
