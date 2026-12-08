# Security policy

hookverify is security-sensitive: a bug could let a forged webhook through.
Reports are taken seriously and handled privately.

## Reporting a vulnerability

Please **don't open a public issue**. Instead, report it privately through
GitHub: **Security → Report a vulnerability** on
[the repository](https://github.com/rockeykotwal/hookverify/security/advisories/new).

Include what you found, how to reproduce it, and the affected version. You can
expect a first reply within 3 days. Once a fix is released, the advisory is
published with credit to you, unless you prefer otherwise.

## Supported versions

Until 1.0, only the latest `0.x` release receives security fixes.

## Scope

Examples of what counts as a vulnerability:

- A webhook with an invalid signature, or one outside the tolerance window, is accepted
- Signature comparison that isn't constant-time
- A crash (panic) that can be triggered by request headers or body
