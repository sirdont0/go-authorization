# Security policy

This repository is an educational, local-only implementation. It is not a production authentication provider and must not receive real credentials or personal data.

## Reporting a vulnerability

Do not publish secrets, live session tokens, personal data, or exploitable details in a public issue. Until a private repository security contact is configured, report findings to the project owner through the repository's private communication channel. Include the affected commit/version, a minimal synthetic reproduction, impact, and suggested mitigation. Do not test against systems that you do not own or have explicit permission to assess.

## Handling

1. Reproduce only in an isolated local environment with synthetic users and test certificates.
2. Preserve a sanitized report and test case; remove tokens, keys, IPs tied to real people, and protected payloads.
3. Triage severity and reachability, fix the root cause, add a regression test, and rerun affected security checks.
4. Record the fix and retest against the exact source/tool versions. Do not claim a vulnerability is resolved solely because a scanner is quiet.
