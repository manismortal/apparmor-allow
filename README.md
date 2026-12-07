<p align="center">
  <img src="assets/banner.png" alt="AppArmor Allow — Fix Ubuntu Sandbox & UserNS Denials in One Click" width="100%">
</p>

<p align="center">
  <a href="https://github.com/manismortal/apparmor-allow/releases"><img src="https://img.shields.io/github/v/release/manismortal/apparmor-allow?style=for-the-badge&color=E95420" alt="Latest Release"></a>
  <a href="https://github.com/manismortal/apparmor-allow/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/manismortal/apparmor-allow/ci.yml?style=for-the-badge&label=CI" alt="CI Status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/Ubuntu-24.04%20%7C%2025.04%20%7C%2026.04-E95420?style=for-the-badge&logo=ubuntu&logoColor=white" alt="Ubuntu">
  <img src="https://img.shields.io/badge/GTK4-Libadwaita-4A86CF?style=for-the-badge&logo=gnome&logoColor=white" alt="GTK4 + Libadwaita">
</p>

<h3 align="center">
  Stop fighting Ubuntu's <code>unprivileged_userns</code>, AppImage, Electron, and AI CLI AppArmor denials in the terminal.
</h3>

<p align="center">
  <strong>AppArmor Allow</strong> is a native GTK4 / Libadwaita desktop app for Ubuntu that reads kernel AppArmor logs in plain English, discovers installed AI &amp; CLI tools, and creates safe per-app profiles in <strong>one click</strong>—no <code>apparmor-utils</code> required.
</p>

---

## Hitting One of These Ubuntu Errors?

If an app, AppImage, or AI tool refuses to open or crashes on Ubuntu 24.04+ / 26.04+ with errors like:

```text
FATAL:sandbox/linux/suid/client/setuid_sandbox_host.cc:166] The SUID sandbox helper binary was found,
but is not configured correctly. You need to make sure that .../chrome-sandbox is owned by root and has mode 4755.
```

```text
kernel: audit: apparmor="DENIED" operation="capable" class="cap" profile="unprivileged_userns" pid=... capname="sys_admin"
```

```text
kernel: audit: apparmor="DENIED" operation="mount" class="mount" profile="fusermount3" ...
```

**AppArmor Allow fixes these cleanly** by generating a targeted per-app profile in `/etc/apparmor.d/` (matching Ubuntu's official `code` / `chrome` / `Discord` pattern with `flags=(unconfined)` + `userns,`) or adding scoped local override rules—instead of forcing you to turn off AppArmor security across your entire system.

---

## Screenshots

### 1. Recent Denials — Plain-English Diagnosis & 1-Click Fix
Reads `journalctl -k` unprivileged, resolves truncated 15-character `comm` names back to real binaries, groups repeated errors, and opens a tailored fix dialog.

<p align="center">
  <img src="assets/screenshot-denials.png" alt="AppArmor Allow Denials Tab" width="88%">
</p>

### 2. AI & CLI Tools — Auto-Discovery & Single-Prompt Batch Allow
Automatically detects installed AI desktop/CLI tools (`agy`, `claude`, `gemini`, `codex`, `ollama`, FreeLLMAPI, Strata, AppImages, `~/.local/bin`, npm/nvm/bun/cargo/pipx bins) and lets you allow multiple tools in a **single** PolicyKit password prompt.

<p align="center">
  <img src="assets/screenshot-ai-cli.png" alt="AppArmor Allow AI and CLI Tools Tab" width="88%">
</p>

### 3. Allow Any App or AppImage — Live Editable Profile Preview
Pick an executable, `.AppImage` (automatically matches `/tmp/.mount_<App>*/**`), or `.desktop` file, inspect the generated profile, and load it safely via `apparmor_parser`.

<p align="center">
  <img src="assets/screenshot-allow.png" alt="AppArmor Allow App Tab" width="88%">
</p>

---

## Features

| Feature | Details |
| :--- | :--- |
| **Denials Inspector** | Unprivileged `journalctl -k` / `dmesg` parser with duplicate grouping, `UserNS Only` filter, executable path resolution, and copyable audit details. |
| **AI & CLI Batch Allow** | Auto-discovers installed AI tools, AppImages, and user CLI tools (`PATH`, `~/.local/bin`, `nvm`, `bun`, `cargo`, `pipx`, `/opt`) and applies selected profiles in one `pkexec` prompt. |
| **AppImage & `.desktop` Support** | Parses `.desktop` `Exec=` commands, resolves symlinks with `realpath`, detects `#!` script interpreters, and builds `/tmp/.mount_*` rules for AppImages. |
| **Profile Manager** | Lists `/etc/apparmor.d/` profiles, loads live `aa-status --json` kernel state on demand, switches between **Enforce / Complain / Disable**, and edits `/etc/apparmor.d/local/<profile>`. |
| **System Controls** | Inspects AppArmor module status, auto-detects the system's latest policy ABI (e.g. `abi/5.0`), and optionally toggles `kernel.apparmor_restrict_unprivileged_userns` / `unprivileged_unconfined` with `/etc/sysctl.d/` persistence. |
| **Zero Extra AppArmor Deps** | Uses Ubuntu's built-in `apparmor_parser`, `aa-status`, and `aa-enabled`—works out of the box even without `apparmor-utils`. |

---

## Installation

### Option 1: Install via APT Repository (Recommended — Automatic Updates)

```bash
curl -fsSL https://manismortal.github.io/apparmor-allow/apparmor-allow.gpg | sudo tee /usr/share/keyrings/apparmor-allow.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/apparmor-allow.gpg] https://manismortal.github.io/apparmor-allow stable main" | sudo tee /etc/apt/sources.list.d/apparmor-allow.list
sudo apt update && sudo apt install apparmor-allow
```

### Option 2: Download `.deb` Package

Download the latest `.deb` from [**GitHub Releases**](https://github.com/manismortal/apparmor-allow/releases) and install:

```bash
sudo apt install ./apparmor-allow_*.deb
```

### Option 3: Install from Source

```bash
git clone https://github.com/manismortal/apparmor-allow.git
cd apparmor-allow
./install.sh          # User install (~/.local/bin & App Grid)
# OR:
sudo ./install.sh --system   # System-wide install (/usr/bin & /usr/share)
```

Launch **AppArmor Allow** from your Ubuntu Applications menu or run:

```bash
apparmor-allow
```

To uninstall:

```bash
./uninstall.sh              # or: sudo ./uninstall.sh --system
```

### Dependencies
Pre-installed on standard Ubuntu Desktop (24.04 / 25.04 / 26.04):
`python3`, `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1`, `apparmor`, `pkexec` (`policykit-1`).

---

## Security & Architecture

<p align="center">
  <img src="assets/architecture.svg" alt="Privilege-Separated Architecture" width="95%">
</p>

- **GUI never runs as root** — avoids running GTK/Wayland widgets with elevated privileges.
- **Scoped `pkexec` elevation** — only `apparmor_allow/helper.py` runs as root when applying a change, receiving a validated JSON payload over `stdin`.
- **Automatic rollback** — if `apparmor_parser` rejects a generated profile or local override edit, the previous file is restored (or the new file deleted) automatically.
- See [SECURITY.md](SECURITY.md) for the full privilege model.

---

## Development & Building `.deb`

```bash
# Run unit tests
python3 -m unittest discover -s tests -v

# Build a .deb package into dist/
./packaging/build_deb.sh
```

`debian/` source packaging is also included for Launchpad PPA / `dpkg-buildpackage`.

---

## Contributing & License

Contributions, AI/CLI tool hints, and bug reports are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).

Licensed under the [MIT License](LICENSE) — © 2026 [Tanvir Mahdi](https://github.com/manismortal).
