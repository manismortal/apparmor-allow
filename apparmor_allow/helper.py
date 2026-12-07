"""Privileged helper executed via pkexec to perform validated AppArmor changes."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

APPARMOR_DIR = Path("/etc/apparmor.d")
LOCAL_DIR = APPARMOR_DIR / "local"
DISABLE_DIR = APPARMOR_DIR / "disable"
FORCE_COMPLAIN_DIR = APPARMOR_DIR / "force-complain"
SYSCTL_CONF_PATH = Path("/etc/sysctl.d/99-apparmor-allow.conf")

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ALLOWED_SYSCTL_KEYS = {
    "kernel.apparmor_restrict_unprivileged_userns",
    "kernel.apparmor_restrict_unprivileged_unconfined",
}


def validate_name(name: str) -> Path:
    """Validate profile filename and return its safe path under /etc/apparmor.d."""
    if not isinstance(name, str) or not _SAFE_NAME_RE.match(name) or ".." in name:
        raise ValueError(f"Invalid profile filename: {name!r}")
    if name in {"abi", "abstractions", "cache", "disable", "force-complain", "local", "tunables", "README"}:
        raise ValueError(f"Reserved AppArmor name: {name!r}")
    target = (APPARMOR_DIR / name).resolve()
    if target.parent != APPARMOR_DIR.resolve():
        raise ValueError(f"Path escaped AppArmor directory: {target}")
    return target


def _run_parser(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["/usr/sbin/apparmor_parser", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _unlink_if_exists(path: Path) -> None:
    try:
        if path.is_symlink() or path.exists():
            path.unlink()
    except OSError:
        pass


def cmd_status(_payload: dict[str, Any]) -> dict[str, Any]:
    proc = subprocess.run(
        ["/usr/sbin/aa-status", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return {"ok": False, "error": proc.stderr.strip() or proc.stdout.strip() or "aa-status failed"}
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": f"Failed to parse aa-status JSON: {exc}"}
    return {"ok": True, "status": data}


def cmd_apply_profile(payload: dict[str, Any]) -> dict[str, Any]:
    name = payload.get("name", "")
    content = payload.get("content", "")
    mode = payload.get("mode", "enforce")
    if not isinstance(content, str) or not content.strip():
        return {"ok": False, "error": "Profile content cannot be empty."}

    target = validate_name(name)
    backup: str | None = target.read_text(encoding="utf-8", errors="replace") if target.exists() else None

    if not content.endswith("\n"):
        content += "\n"

    target.write_text(content, encoding="utf-8")
    os.chmod(target, 0o644)

    _unlink_if_exists(DISABLE_DIR / name)
    if mode == "complain":
        FORCE_COMPLAIN_DIR.mkdir(parents=True, exist_ok=True)
        fc_link = FORCE_COMPLAIN_DIR / name
        _unlink_if_exists(fc_link)
        fc_link.symlink_to(target)
        res = _run_parser(["-C", "-r", str(target)])
    else:
        _unlink_if_exists(FORCE_COMPLAIN_DIR / name)
        res = _run_parser(["-r", str(target)])

    if res.returncode != 0:
        # Roll back on syntax/parser failure
        if backup is not None:
            target.write_text(backup, encoding="utf-8")
        else:
            _unlink_if_exists(target)
            _unlink_if_exists(FORCE_COMPLAIN_DIR / name)
        err = res.stderr.strip() or res.stdout.strip() or f"apparmor_parser failed ({res.returncode})"
        return {"ok": False, "error": err}

    return {"ok": True, "path": str(target), "message": f"Loaded profile '{name}'."}


def cmd_remove_profile(payload: dict[str, Any]) -> dict[str, Any]:
    name = payload.get("name", "")
    target = validate_name(name)
    if not target.exists():
        return {"ok": False, "error": f"Profile '{name}' does not exist."}

    _run_parser(["-R", str(target)])
    _unlink_if_exists(DISABLE_DIR / name)
    _unlink_if_exists(FORCE_COMPLAIN_DIR / name)
    target.unlink()
    return {"ok": True, "message": f"Removed profile '{name}'."}


def cmd_set_mode(payload: dict[str, Any]) -> dict[str, Any]:
    name = payload.get("name", "")
    mode = payload.get("mode", "")
    if mode not in {"enforce", "complain", "disable", "reload"}:
        return {"ok": False, "error": f"Unsupported mode: {mode!r}"}

    target = validate_name(name)
    if not target.is_file():
        return {"ok": False, "error": f"Profile file not found: {target}"}

    if mode == "enforce":
        _unlink_if_exists(DISABLE_DIR / name)
        _unlink_if_exists(FORCE_COMPLAIN_DIR / name)
        res = _run_parser(["-r", str(target)])
    elif mode == "complain":
        _unlink_if_exists(DISABLE_DIR / name)
        FORCE_COMPLAIN_DIR.mkdir(parents=True, exist_ok=True)
        fc_link = FORCE_COMPLAIN_DIR / name
        _unlink_if_exists(fc_link)
        fc_link.symlink_to(target)
        res = _run_parser(["-C", "-r", str(target)])
    elif mode == "disable":
        _unlink_if_exists(FORCE_COMPLAIN_DIR / name)
        DISABLE_DIR.mkdir(parents=True, exist_ok=True)
        dis_link = DISABLE_DIR / name
        _unlink_if_exists(dis_link)
        dis_link.symlink_to(target)
        res = _run_parser(["-R", str(target)])
        # Ignore failure if profile was not loaded in kernel yet
        if res.returncode != 0 and "not loaded" not in (res.stderr + res.stdout).lower():
            # Still keep disabled symlink, just report if unexpected
            return {
                "ok": True,
                "message": f"Disabled '{name}' on disk (kernel unload note: {res.stderr.strip() or 'not active'}).",
            }
        return {"ok": True, "message": f"Disabled profile '{name}'."}
    else:  # reload
        if (DISABLE_DIR / name).exists():
            return {"ok": False, "error": f"Profile '{name}' is disabled. Enable/Enforce it first."}
        flags = ["-C", "-r", str(target)] if (FORCE_COMPLAIN_DIR / name).exists() else ["-r", str(target)]
        res = _run_parser(flags)

    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip() or f"apparmor_parser failed ({res.returncode})"
        return {"ok": False, "error": err}
    return {"ok": True, "message": f"Profile '{name}' set to {mode}."}


def cmd_update_local_rule(payload: dict[str, Any]) -> dict[str, Any]:
    name = payload.get("name", "")
    rule_text = payload.get("rule", "")
    replace = bool(payload.get("replace", False))

    target = validate_name(name)
    if not target.is_file():
        return {"ok": False, "error": f"Main profile file not found: {target}"}

    LOCAL_DIR.mkdir(parents=True, exist_ok=True)
    local_file = (LOCAL_DIR / name).resolve()
    if local_file.parent != LOCAL_DIR.resolve():
        return {"ok": False, "error": "Invalid local override path."}

    backup = local_file.read_text(encoding="utf-8", errors="replace") if local_file.exists() else None
    if replace:
        new_content = rule_text
        if new_content and not new_content.endswith("\n"):
            new_content += "\n"
    else:
        existing = backup or ""
        addition = rule_text.strip()
        if not addition:
            return {"ok": False, "error": "Rule text cannot be empty."}
        if existing and not existing.endswith("\n"):
            existing += "\n"
        new_content = existing + addition + "\n"

    local_file.write_text(new_content, encoding="utf-8")
    os.chmod(local_file, 0o644)

    # Ensure main profile includes local/<name>; if not, inform user cleanly
    main_text = target.read_text(encoding="utf-8", errors="replace")
    if f"<local/{name}>" not in main_text:
        if backup is not None:
            local_file.write_text(backup, encoding="utf-8")
        else:
            _unlink_if_exists(local_file)
        return {
            "ok": False,
            "error": (
                f"Profile '{name}' does not include <local/{name}>. "
                "Use 'Complain' mode or edit the main profile directly."
            ),
        }

    flags = ["-C", "-r", str(target)] if (FORCE_COMPLAIN_DIR / name).exists() else ["-r", str(target)]
    res = _run_parser(flags)
    if res.returncode != 0:
        if backup is not None:
            local_file.write_text(backup, encoding="utf-8")
        else:
            _unlink_if_exists(local_file)
        err = res.stderr.strip() or res.stdout.strip() or f"apparmor_parser failed ({res.returncode})"
        return {"ok": False, "error": err}

    return {"ok": True, "path": str(local_file), "message": f"Updated local rules for '{name}' and reloaded."}


def cmd_set_sysctl(payload: dict[str, Any]) -> dict[str, Any]:
    key = payload.get("key", "")
    value = str(payload.get("value", ""))
    persist = bool(payload.get("persist", True))

    if key not in ALLOWED_SYSCTL_KEYS:
        return {"ok": False, "error": f"Disallowed sysctl key: {key!r}"}
    if value not in {"0", "1"}:
        return {"ok": False, "error": f"Invalid sysctl value (expected 0 or 1): {value!r}"}

    proc = subprocess.run(
        ["/usr/sbin/sysctl", "-w", f"{key}={value}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return {"ok": False, "error": proc.stderr.strip() or proc.stdout.strip() or "sysctl failed"}

    if persist:
        values: dict[str, str] = {}
        if SYSCTL_CONF_PATH.is_file():
            for line in SYSCTL_CONF_PATH.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                k, v = stripped.split("=", 1)
                k = k.strip()
                if k in ALLOWED_SYSCTL_KEYS:
                    values[k] = v.strip()
        values[key] = value
        lines = [
            "# Managed by AppArmor Allow GUI",
            *(f"{k} = {v}" for k, v in sorted(values.items())),
            "",
        ]
        SYSCTL_CONF_PATH.parent.mkdir(parents=True, exist_ok=True)
        SYSCTL_CONF_PATH.write_text("\n".join(lines), encoding="utf-8")
        os.chmod(SYSCTL_CONF_PATH, 0o644)

    return {"ok": True, "message": f"Set {key} = {value}" + (" (persistent)" if persist else " (temporary)")}


def cmd_apply_profiles_batch(payload: dict[str, Any]) -> dict[str, Any]:
    items = payload.get("profiles", [])
    if not isinstance(items, list) or not items:
        return {"ok": False, "error": "No profiles provided."}

    applied: list[str] = []
    errors: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            errors.append("Invalid profile entry.")
            continue
        res = cmd_apply_profile(item)
        name = str(item.get("name", "?"))
        if res.get("ok"):
            applied.append(name)
        else:
            errors.append(f"{name}: {res.get('error', 'failed')}")

    if not applied:
        return {"ok": False, "error": "\n".join(errors) or "All profiles failed to load."}
    if errors:
        return {
            "ok": True,
            "applied": applied,
            "errors": errors,
            "message": f"Loaded {len(applied)} profile(s); {len(errors)} failed: {'; '.join(errors)}",
        }
    return {
        "ok": True,
        "applied": applied,
        "message": f"Allowed and loaded {len(applied)} profile(s): {', '.join(applied)}.",
    }


COMMANDS = {
    "status": cmd_status,
    "apply-profile": cmd_apply_profile,
    "apply-profiles-batch": cmd_apply_profiles_batch,
    "remove-profile": cmd_remove_profile,
    "set-mode": cmd_set_mode,
    "update-local-rule": cmd_update_local_rule,
    "set-sysctl": cmd_set_sysctl,
}


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print(json.dumps({"ok": False, "error": f"Unknown command. Expected one of: {', '.join(COMMANDS)}"}))
        return 2

    cmd = sys.argv[1]
    raw_input = sys.stdin.read().strip()
    try:
        payload = json.loads(raw_input) if raw_input else {}
    except json.JSONDecodeError as exc:
        print(json.dumps({"ok": False, "error": f"Invalid JSON payload: {exc}"}))
        return 2

    try:
        result = COMMANDS[cmd](payload)
    except Exception as exc:  # noqa: BLE001
        result = {"ok": False, "error": str(exc)}

    print(json.dumps(result))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
