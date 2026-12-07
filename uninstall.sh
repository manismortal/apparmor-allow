#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--system" ]]; then
  if [[ "$EUID" -ne 0 ]]; then
    echo "System uninstall requires root. Re-run with: sudo ./uninstall.sh --system" >&2
    exit 1
  fi
  rm -rf /usr/share/apparmor-allow
  rm -f /usr/bin/apparmor-allow
  rm -f /usr/share/applications/apparmor-allow.desktop
  rm -f /usr/share/icons/hicolor/scalable/apps/apparmor-allow.svg
  echo "Removed system installation of AppArmor Allow."
else
  rm -rf "${HOME}/.local/share/apparmor-allow"
  rm -f "${HOME}/.local/bin/apparmor-allow"
  rm -f "${HOME}/.local/share/applications/apparmor-allow.desktop"
  rm -f "${HOME}/.local/share/icons/hicolor/scalable/apps/apparmor-allow.svg"
  echo "Removed user installation of AppArmor Allow."
fi
