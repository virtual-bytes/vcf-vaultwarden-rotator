# Security policy

This tool changes and stores privileged infrastructure passwords. Please report
security problems **privately**: on GitHub, use **Security → Report a vulnerability**
(private vulnerability reporting); on GitLab, open a confidential issue. Don't open a
public issue.

Include the version (git tag or commit), what you found, and how to reproduce it.
**Never include real passwords, API keys, tokens or `bw.env` contents**, not even
redacted ones.

In scope: secret exposure (logs, argv, alerts, files), rotation logic that can lose or
desynchronise a password, TLS verification gaps, and the install scripts' file
permissions.

The security model and its known limits are described in [docs/design.md](docs/design.md).
