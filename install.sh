#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="user"
if [[ "${1:-}" == "--system" ]]; then
  MODE="system"
fi

if [[ "$MODE" == "system" ]]; then
  if [[ "$EUID" -ne 0 ]]; then
    echo "System install requires root. Re-run with: sudo ./install.sh --system" >&2
    exit 1
  fi
  APP_DIR="/usr/share/apparmor-allow"
  BIN_PATH="/usr/bin/apparmor-allow"
  DESKTOP_PATH="/usr/share/applications/apparmor-allow.desktop"
  ICON_PATH="/usr/share/icons/hicolor/scalable/apps/apparmor-allow.svg"
else
  APP_DIR="${HOME}/.local/share/apparmor-allow"
  BIN_PATH="${HOME}/.local/bin/apparmor-allow"
  DESKTOP_PATH="${HOME}/.local/share/applications/apparmor-allow.desktop"
  ICON_PATH="${HOME}/.local/share/icons/hicolor/scalable/apps/apparmor-allow.svg"
fi

mkdir -p "$APP_DIR" "$(dirname "$BIN_PATH")" "$(dirname "$DESKTOP_PATH")" "$(dirname "$ICON_PATH")"

rm -rf "$APP_DIR/apparmor_allow"
cp -r "$ROOT_DIR/apparmor_allow" "$APP_DIR/"
cp "$ROOT_DIR/main.py" "$APP_DIR/main.py"
chmod +x "$APP_DIR/main.py"

cat > "$BIN_PATH" <<EOF
#!/usr/bin/env bash
exec /usr/bin/python3 "$APP_DIR/main.py" "\$@"
EOF
chmod +x "$BIN_PATH"

cp "$ROOT_DIR/assets/apparmor-allow.svg" "$ICON_PATH"

cat > "$DESKTOP_PATH" <<EOF
[Desktop Entry]
Name=AppArmor Allow
Comment=Inspect AppArmor denials and allow restricted apps, AppImages, and AI CLI tools
Exec=$BIN_PATH
Icon=apparmor-allow
Terminal=false
Type=Application
Categories=System;Security;Settings;GTK;
Keywords=apparmor;security;sandbox;userns;permission;profile;ai;cli;
StartupNotify=true
EOF
chmod +x "$DESKTOP_PATH"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$(dirname "$DESKTOP_PATH")" 2>/dev/null || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "$(dirname "$(dirname "$(dirname "$ICON_PATH")")")" 2>/dev/null || true
fi

echo "Installed AppArmor Allow ($MODE mode):"
echo "  App files : $APP_DIR"
echo "  Launcher  : $BIN_PATH"
echo "  Desktop   : $DESKTOP_PATH"
echo "Run 'apparmor-allow' or open 'AppArmor Allow' from your Applications menu."
