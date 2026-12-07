# Security

Glassbox runs a Hermes Agent's terminal and file-tool commands inside a generated macOS
Seatbelt (`sandbox-exec`) profile and records what the kernel refused.

## What Glassbox is

- An **OS kernel sandbox** around agent commands: the system stays readable, the
  workspace is writable, the rest of your home is hidden, and network is off by default.
- An **audit trail** of blocked reads, writes and network attempts, kept locally.

## What it is not

- Not a VM or a separate user: commands run as your user under `sandbox-exec`.
- Not a defense against a kernel exploit, or against processes you launch outside the sandbox.
- macOS only. If a future macOS removes `sandbox-exec`, the backend reports itself
  unavailable rather than running unconfined.

## Supported versions

| Version | Supported |
|---|---|
| 1.1.x | ✅ |
| < 1.1 | ❌ |

## Reporting a vulnerability

Please **do not open a public issue**. Open a
[private security advisory](https://github.com/rkfshakti/hermes-glassbox/security/advisories/new)
or email the maintainer listed in `plugin.yaml`. Include the Glassbox and Hermes
versions, your macOS version, and a minimal reproduction. Do not include real secrets.

You can expect an acknowledgement within 7 days. Fixes ship as a new patch release;
released tags are never rewritten.
