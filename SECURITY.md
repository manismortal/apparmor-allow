# Security Policy

## Privilege Separation Model

**AppArmor Allow** follows strict least-privilege separation:

1. **The GTK4 GUI never runs as root.** Log reading (`journalctl -k`), `/etc/apparmor.d/` scanning, `/proc/sys/kernel/apparmor*` inspection, and AI/CLI tool discovery all execute under the standard user session.
2. **Scoped PolicyKit elevation (`pkexec`).** Privileged mutations invoke `pkexec` on `apparmor_allow/helper.py` with a single JSON payload on `stdin`.
3. **Strict input validation.**
   - Profile filenames are validated against `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` with path-traversal and reserved-directory checks (`abi`, `abstractions`, `cache`, `disable`, `force-complain`, `local`, `tunables`, `README`).
   - `sysctl` updates are strictly allowlisted to `kernel.apparmor_restrict_unprivileged_userns` and `kernel.apparmor_restrict_unprivileged_unconfined` with values `0` or `1`.
   - Subprocess calls never use `shell=True`.
4. **Automatic rollback.** Before writing or modifying `/etc/apparmor.d/<name>` or `/etc/apparmor.d/local/<name>`, `helper.py` snapshots the previous file content and restores/cleans up automatically if `apparmor_parser` rejects the change.

## Reporting a Vulnerability

If you discover a security issue (such as a path-validation bypass, argument injection, or privilege-escalation vector), please report it privately via GitHub Security Advisories (`manismortal/apparmor-allow`) instead of opening a public issue.
