# Changelog

All notable changes to **AppArmor Allow** are documented here.

## [1.0.0] - 2026-12-07

### Added
- **Denials Tab**: Unprivileged `journalctl -k` / `dmesg` AppArmor denial scanner with grouping, search, `UserNS Only` filter, executable path resolution, and 1-click **Allow / Fix…** dialogs.
- **AI & CLI Tab**: Auto-discovery of installed AI & CLI tools (`agy`/Antigravity, `claude`, `gemini`, `codex`, `ollama`, FreeLLMAPI, Strata, AppImages, `~/.local/bin`, npm/nvm/bun/cargo/pipx bins) with single-`pkexec`-prompt batch allow (`apply-profiles-batch`).
- **Allow App Tab**: Interactive profile generator supporting exact binaries, AppImages (`{/path/AppImage,/tmp/.mount_*}`), folder wildcards, and complain-mode templates, plus management of custom profiles.
- **Profiles Tab**: Browse `/etc/apparmor.d/`, optionally query live `aa-status --json`, switch profiles between Enforce / Complain / Disable, and edit `/etc/apparmor.d/local/<profile>` overrides.
- **System Tab**: Inspect AppArmor module status, latest ABI, and toggle `kernel.apparmor_restrict_unprivileged_userns` / `kernel.apparmor_restrict_unprivileged_unconfined` with optional `/etc/sysctl.d/99-apparmor-allow.conf` persistence.
- **Packaging**: Added `install.sh`, `uninstall.sh`, and `packaging/build_deb.sh` for building `.deb` releases.
