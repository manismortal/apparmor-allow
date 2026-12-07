#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 -c "import re; text=open('${ROOT_DIR}/apparmor_allow/__init__.py').read(); print(re.search(r'__version__\s*=\s*\"([^\"]+)\"', text).group(1))")"
PKG_NAME="apparmor-allow"
STAGE_DIR="${ROOT_DIR}/build/deb/${PKG_NAME}_${VERSION}_all"
DIST_DIR="${ROOT_DIR}/dist"

rm -rf "$STAGE_DIR"
mkdir -p \
  "$STAGE_DIR/DEBIAN" \
  "$STAGE_DIR/usr/share/${PKG_NAME}/apparmor_allow" \
  "$STAGE_DIR/usr/bin" \
  "$STAGE_DIR/usr/share/applications" \
  "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps" \
  "$DIST_DIR"

cp -r "${ROOT_DIR}/apparmor_allow/"*.py "$STAGE_DIR/usr/share/${PKG_NAME}/apparmor_allow/"
cp "${ROOT_DIR}/main.py" "$STAGE_DIR/usr/share/${PKG_NAME}/main.py"
chmod 0755 "$STAGE_DIR/usr/share/${PKG_NAME}/main.py"

cat > "$STAGE_DIR/usr/bin/${PKG_NAME}" <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/python3 /usr/share/apparmor-allow/main.py "$@"
EOF
chmod 0755 "$STAGE_DIR/usr/bin/${PKG_NAME}"

cp "${ROOT_DIR}/assets/apparmor-allow.svg" \
  "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps/${PKG_NAME}.svg"

cat > "$STAGE_DIR/usr/share/applications/${PKG_NAME}.desktop" <<'EOF'
[Desktop Entry]
Name=AppArmor Allow
Comment=Inspect AppArmor denials and allow restricted apps, AppImages, and AI CLI tools
Exec=/usr/bin/apparmor-allow
Icon=apparmor-allow
Terminal=false
Type=Application
Categories=System;Security;Settings;GTK;
Keywords=apparmor;security;sandbox;userns;permission;profile;ai;cli;
StartupNotify=true
EOF
chmod 0644 "$STAGE_DIR/usr/share/applications/${PKG_NAME}.desktop"

cat > "$STAGE_DIR/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: all
Maintainer: Tanvir Mahdi <manismortal@users.noreply.github.com>
Homepage: https://github.com/manismortal/apparmor-allow
Depends: python3 (>= 3.10), python3-gi, gir1.2-gtk-4.0, gir1.2-adw-1, apparmor, pkexec | policykit-1
Description: Native Ubuntu GTK4 GUI to resolve AppArmor restrictions
 AppArmor Allow inspects recent kernel AppArmor denials, creates safe per-app
 user-namespace allow profiles for Electron apps, AppImages, and AI/CLI tools,
 and lets you manage /etc/apparmor.d/ profile modes without apparmor-utils.
EOF

cat > "$STAGE_DIR/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "$STAGE_DIR/DEBIAN/postinst"

OUT_DEB="${DIST_DIR}/${PKG_NAME}_${VERSION}_all.deb"
dpkg-deb --build --root-owner-group "$STAGE_DIR" "$OUT_DEB"
echo "Built Debian package: $OUT_DEB"
