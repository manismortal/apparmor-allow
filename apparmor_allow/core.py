"""Core logic for AppArmor Allow: log parsing, path resolution, profile generation."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import MANAGED_MARKER

APPARMOR_DIR = Path("/etc/apparmor.d")
LOCAL_DIR = APPARMOR_DIR / "local"
DISABLE_DIR = APPARMOR_DIR / "disable"
FORCE_COMPLAIN_DIR = APPARMOR_DIR / "force-complain"
ABI_DIR = APPARMOR_DIR / "abi"
SYSCTL_CONF_PATH = Path("/etc/sysctl.d/99-apparmor-allow.conf")

IGNORED_APPARMOR_ENTRIES = {
    "abi",
    "abstractions",
    "cache",
    "disable",
    "force-complain",
    "local",
    "tunables",
    "libvirt",
    "README",
}

SYSCTL_KEYS = {
    "userns": "kernel.apparmor_restrict_unprivileged_userns",
    "unconfined": "kernel.apparmor_restrict_unprivileged_unconfined",
}

_KV_RE = re.compile(r'([A-Za-z0-9_]+)=("([^"]*)"|([^\s]+))')
_JOURNAL_PREFIX_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*)\s+\S+\s+kernel:\s*(.*)$"
)
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


@dataclass
class DenialEvent:
    timestamp: str
    apparmor_status: str
    operation: str
    cls: str
    profile: str
    pid: str
    comm: str
    name: str = ""
    capname: str = ""
    requested_mask: str = ""
    denied_mask: str = ""
    info: str = ""
    flags: str = ""
    exec_path: Optional[str] = None
    raw_line: str = ""
    count: int = 1
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def is_userns_restriction(self) -> bool:
        return (
            self.profile == "unprivileged_userns"
            or "userns" in self.operation
            or self.cls == "userns"
        )

    @property
    def category_label(self) -> str:
        if self.is_userns_restriction:
            return "User Namespace"
        mapping = {
            "cap": "Capability",
            "file": "File Access",
            "mount": "Mount",
            "net": "Network",
            "dbus": "D-Bus",
            "signal": "Signal",
            "ptrace": "Ptrace",
            "unix": "Unix Socket",
        }
        return mapping.get(self.cls, self.cls.title() if self.cls else "Other")

    @property
    def summary(self) -> str:
        app_label = os.path.basename(self.exec_path) if self.exec_path else (self.comm or "Unknown process")
        if self.is_userns_restriction:
            return (
                f"Ubuntu blocked '{app_label}' from creating a user namespace / sandbox "
                f"(profile={self.profile}, cap={self.capname or self.operation})."
            )
        if self.cls == "cap" and self.capname:
            return (
                f"Profile '{self.profile}' denied capability '{self.capname}' "
                f"for '{app_label}'."
            )
        if self.cls == "mount":
            target = self.name or "/"
            return (
                f"Profile '{self.profile}' denied mount on '{target}' "
                f"for '{app_label}' ({self.info or self.operation})."
            )
        if self.cls == "file" and self.name:
            mask = self.denied_mask or self.requested_mask or self.operation
            return (
                f"Profile '{self.profile}' denied file access ({mask}) to '{self.name}' "
                f"for '{app_label}'."
            )
        detail = self.name or self.info or self.operation
        return f"Profile '{self.profile}' denied {self.operation} ({detail}) for '{app_label}'."

    @property
    def group_key(self) -> tuple[str, ...]:
        return (
            self.profile,
            self.operation,
            self.cls,
            self.comm,
            self.capname,
            self.name,
            self.denied_mask or self.requested_mask,
        )


def is_valid_profile_filename(name: str) -> bool:
    """Validate that a profile filename is safe for /etc/apparmor.d/."""
    return bool(_SAFE_NAME_RE.match(name)) and ".." not in name


def sanitize_profile_name(raw: str) -> str:
    """Turn an app name or executable path into a safe AppArmor profile filename."""
    base = os.path.basename(raw.strip())
    for suffix in (".AppImage", ".appimage", ".desktop", ".sh", ".bin"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip(".-_")
    if not cleaned:
        cleaned = "custom-app"
    if not cleaned[0].isalnum():
        cleaned = f"app-{cleaned}"
    return cleaned[:100]


def detect_latest_abi() -> str:
    """Detect the highest numeric ABI file in /etc/apparmor.d/abi/."""
    versions: list[tuple[tuple[int, ...], str]] = []
    try:
        for entry in ABI_DIR.iterdir():
            if entry.is_file() and re.fullmatch(r"\d+(?:\.\d+)+", entry.name):
                nums = tuple(int(p) for p in entry.name.split("."))
                versions.append((nums, entry.name))
    except OSError:
        pass
    if versions:
        versions.sort()
        return versions[-1][1]
    return "5.0"


def parse_desktop_file(path: str | Path) -> Optional[dict[str, str]]:
    """Parse a .desktop file's [Desktop Entry] section to extract Name, Exec, Comment."""
    try:
        content = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    in_entry = False
    data: dict[str, str] = {"path": str(path)}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            in_entry = line == "[Desktop Entry]"
            continue
        if not in_entry or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key in {"Name", "Exec", "Comment", "Icon", "Type", "NoDisplay"} and key not in data:
            data[key] = val

    if data.get("Type") and data["Type"] != "Application":
        return None

    exec_raw = data.get("Exec", "")
    if exec_raw:
        exec_path = extract_exec_path(exec_raw)
        if exec_path:
            data["exec_path"] = exec_path
    return data if "Name" in data or "exec_path" in data else None


def extract_exec_path(exec_line: str) -> Optional[str]:
    """Extract the executable path from a .desktop Exec= line."""
    try:
        tokens = shlex.split(exec_line)
    except ValueError:
        tokens = exec_line.split()
    if not tokens:
        return None

    # Skip env wrappers like `env VAR=1 /path/to/bin`
    idx = 0
    if os.path.basename(tokens[0]) == "env":
        idx = 1
        while idx < len(tokens) and ("=" in tokens[idx] or tokens[idx].startswith("-")):
            idx += 1

    if idx >= len(tokens):
        return None
    candidate = tokens[idx]
    if candidate.startswith("%"):
        return None
    if os.path.isabs(candidate):
        return candidate
    resolved = shutil_which(candidate)
    return resolved or candidate


def shutil_which(cmd: str) -> Optional[str]:
    """Resolve a command name on PATH without importing shutil at module top."""
    for directory in os.environ.get("PATH", "/usr/bin:/bin:/usr/local/bin").split(os.pathsep):
        if not directory:
            continue
        full = os.path.join(directory, cmd)
        if os.path.isfile(full) and os.access(full, os.X_OK):
            return full
    return None


def build_executable_index() -> tuple[dict[str, str], list[dict[str, str]]]:
    """Build a mapping from process comm (including 15-char truncated) -> executable path."""
    comm_map: dict[str, str] = {}
    apps: list[dict[str, str]] = []

    desktop_dirs = [
        Path.home() / ".local" / "share" / "applications",
        Path("/usr/share/applications"),
        Path("/usr/local/share/applications"),
    ]
    seen_execs: set[str] = set()

    for ddir in desktop_dirs:
        if not ddir.is_dir():
            continue
        try:
            entries = sorted(ddir.glob("*.desktop"))
        except OSError:
            continue
        for entry in entries:
            parsed = parse_desktop_file(entry)
            if not parsed:
                continue
            exec_path = parsed.get("exec_path")
            if exec_path and os.path.isabs(exec_path):
                base = os.path.basename(exec_path)
                comm_map.setdefault(base, exec_path)
                comm_map.setdefault(base[:15], exec_path)
                if parsed.get("NoDisplay", "").lower() != "true" and exec_path not in seen_execs:
                    seen_execs.add(exec_path)
                    apps.append(
                        {
                            "name": parsed.get("Name", base),
                            "exec_path": exec_path,
                            "comment": parsed.get("Comment", ""),
                            "source": str(entry),
                        }
                    )

    # Also scan ~/Applications and ~/.local/bin and /opt for AppImages / binaries
    extra_dirs = [
        Path.home() / "Applications",
        Path.home() / ".local" / "bin",
        Path("/opt"),
    ]
    for base_dir in extra_dirs:
        if not base_dir.is_dir():
            continue
        try:
            for root, dirs, files in os.walk(base_dir):
                depth = len(Path(root).relative_to(base_dir).parts)
                if depth > 2:
                    dirs[:] = []
                    continue
                for fname in files:
                    full = os.path.join(root, fname)
                    if fname.endswith((".AppImage", ".appimage")) or os.access(full, os.X_OK):
                        comm_map.setdefault(fname, full)
                        comm_map.setdefault(fname[:15], full)
                        if fname.endswith((".AppImage", ".appimage")) and full not in seen_execs:
                            seen_execs.add(full)
                            apps.append(
                                {
                                    "name": fname,
                                    "exec_path": full,
                                    "comment": "AppImage executable",
                                    "source": full,
                                }
                            )
        except OSError:
            continue

    apps.sort(key=lambda a: a["name"].lower())
    return comm_map, apps


def _live_pid_exe_map() -> dict[str, str]:
    """Map currently running PIDs to their executable paths via /proc/<pid>/exe."""
    pid_map: dict[str, str] = {}
    try:
        for entry in os.scandir("/proc"):
            if entry.name.isdigit():
                try:
                    exe = os.readlink(os.path.join(entry.path, "exe"))
                    if exe and not exe.endswith(" (deleted)"):
                        pid_map[entry.name] = exe
                except OSError:
                    pass
    except OSError:
        pass
    return pid_map


def parse_denial_line(line: str) -> Optional[DenialEvent]:
    """Parse a single kernel/journal line containing apparmor="DENIED"."""
    if 'apparmor="DENIED"' not in line and "apparmor='DENIED'" not in line:
        return None

    timestamp = ""
    body = line.strip()
    m_prefix = _JOURNAL_PREFIX_RE.match(body)
    if m_prefix:
        timestamp = m_prefix.group(1)
        body = m_prefix.group(2)

    fields: dict[str, str] = {}
    for match in _KV_RE.finditer(body):
        key = match.group(1)
        val = match.group(3) if match.group(3) is not None else match.group(4)
        fields[key] = val

    if fields.get("apparmor") != "DENIED":
        return None

    known_keys = {
        "apparmor",
        "operation",
        "class",
        "profile",
        "pid",
        "comm",
        "name",
        "capname",
        "requested_mask",
        "denied_mask",
        "info",
        "flags",
    }
    extra = {k: v for k, v in fields.items() if k not in known_keys}

    return DenialEvent(
        timestamp=timestamp,
        apparmor_status=fields.get("apparmor", "DENIED"),
        operation=fields.get("operation", ""),
        cls=fields.get("class", ""),
        profile=fields.get("profile", ""),
        pid=fields.get("pid", ""),
        comm=fields.get("comm", ""),
        name=fields.get("name", ""),
        capname=fields.get("capname", ""),
        requested_mask=fields.get("requested_mask", ""),
        denied_mask=fields.get("denied_mask", ""),
        info=fields.get("info", ""),
        flags=fields.get("flags", ""),
        raw_line=line.strip(),
        extra=extra,
    )


def resolve_exec_path(
    event: DenialEvent,
    comm_map: Optional[dict[str, str]] = None,
    pid_map: Optional[dict[str, str]] = None,
) -> Optional[str]:
    """Best-effort resolution of full executable path for a DenialEvent."""
    if pid_map and event.pid in pid_map:
        return pid_map[event.pid]
    if event.name and os.path.isabs(event.name) and os.path.isfile(event.name):
        # For exec operations, name may be the target binary itself
        if "exec" in event.operation:
            return event.name
    comm_clean = event.comm.strip("()")
    if comm_map:
        if comm_clean in comm_map:
            return comm_map[comm_clean]
        if comm_clean[:15] in comm_map:
            return comm_map[comm_clean[:15]]
        # Prefix match when comm is truncated at 15 chars
        if len(comm_clean) >= 8:
            for key, path in comm_map.items():
                if key.startswith(comm_clean):
                    return path
    resolved = shutil_which(comm_clean)
    if resolved:
        return resolved
    return None


def fetch_recent_denials(limit: int = 300) -> tuple[list[DenialEvent], Optional[str]]:
    """Fetch recent AppArmor DENIED events from journalctl (or dmesg fallback)."""
    lines: list[str] = []
    err_msg: Optional[str] = None

    cmds = [
        ["journalctl", "-k", "-g", 'apparmor="DENIED"', "-n", str(limit), "--no-pager"],
        ["dmesg", "-T"],
    ]
    for cmd in cmds:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0 or proc.stdout.strip():
                lines = proc.stdout.splitlines()
                err_msg = None
                break
            err_msg = proc.stderr.strip() or f"{cmd[0]} exited with {proc.returncode}"
        except (OSError, subprocess.TimeoutExpired) as exc:
            err_msg = str(exc)

    if not lines and err_msg:
        # Also try /var/log/kern.log if readable
        kern_log = Path("/var/log/kern.log")
        if kern_log.is_file():
            try:
                lines = kern_log.read_text(encoding="utf-8", errors="replace").splitlines()[-2000:]
                err_msg = None
            except OSError:
                pass

    comm_map, _ = build_executable_index()
    pid_map = _live_pid_exe_map()

    events: list[DenialEvent] = []
    for line in lines:
        ev = parse_denial_line(line)
        if ev is not None:
            ev.exec_path = resolve_exec_path(ev, comm_map=comm_map, pid_map=pid_map)
            events.append(ev)

    events.reverse()  # newest first
    return events, err_msg


def group_denials(events: list[DenialEvent]) -> list[DenialEvent]:
    """Deduplicate identical denial events while preserving occurrence count."""
    grouped: dict[tuple[str, ...], DenialEvent] = {}
    ordered: list[DenialEvent] = []
    for ev in events:
        key = ev.group_key
        if key not in grouped:
            clone = DenialEvent(
                timestamp=ev.timestamp,
                apparmor_status=ev.apparmor_status,
                operation=ev.operation,
                cls=ev.cls,
                profile=ev.profile,
                pid=ev.pid,
                comm=ev.comm,
                name=ev.name,
                capname=ev.capname,
                requested_mask=ev.requested_mask,
                denied_mask=ev.denied_mask,
                info=ev.info,
                flags=ev.flags,
                exec_path=ev.exec_path,
                raw_line=ev.raw_line,
                count=1,
                extra=dict(ev.extra),
            )
            grouped[key] = clone
            ordered.append(clone)
        else:
            grouped[key].count += 1
            if not grouped[key].exec_path and ev.exec_path:
                grouped[key].exec_path = ev.exec_path
    return ordered


def _format_attachment_path(exec_path: str, match_mode: str) -> str:
    """Format the AppArmor profile attachment path expression."""
    exec_path = exec_path.strip()
    if match_mode == "dir_wild":
        parent = os.path.dirname(exec_path) or "/"
        expr = f"{parent.rstrip('/')}/**"
    elif match_mode == "appimage":
        base = os.path.basename(exec_path)
        stem = re.sub(r"[^A-Za-z0-9._-]", "*", os.path.splitext(base)[0])
        prefix = re.sub(r"[^A-Za-z0-9]", "", stem)[:6] or "*"
        expr = f"{{{exec_path},/tmp/.mount_{prefix}*/**}}"
        if " " in exec_path:
            expr = f'{{"{exec_path}",/tmp/.mount_{prefix}*/**}}'
        return expr
    else:
        expr = exec_path

    if any(ch in expr for ch in (" ", "\t")):
        return f'"{expr}"'
    return expr


def generate_userns_allow_profile(
    profile_name: str,
    exec_path: str,
    match_mode: str = "exact",
    abi: Optional[str] = None,
    template: str = "unconfined_userns",
) -> str:
    """Generate an AppArmor profile granting user namespace / unconfined access."""
    abi_ver = abi or detect_latest_abi()
    attachment = _format_attachment_path(exec_path, match_mode)
    safe_prof = re.sub(r"[^A-Za-z0-9._-]+", "_", profile_name.strip()) or "custom_app"

    if template == "complain_minimal":
        return (
            f"{MANAGED_MARKER}\n"
            f"# Complain-mode profile allowing user namespaces and logging accesses.\n\n"
            f"abi <abi/{abi_ver}>,\n"
            f"include <tunables/global>\n\n"
            f"profile {safe_prof} {attachment} flags=(complain) {{\n"
            f"  include <abstractions/base>\n"
            f"  userns,\n"
            f"  @{{exec_path}} mr,\n\n"
            f"  # Site-specific additions and overrides.\n"
            f"  include if exists <local/{safe_prof}>\n"
            f"}}\n"
        )

    return (
        f"{MANAGED_MARKER}\n"
        f"# This profile allows everything and only exists to give the\n"
        f"# application a name instead of having the label \"unconfined\"\n\n"
        f"abi <abi/{abi_ver}>,\n"
        f"include <tunables/global>\n\n"
        f"profile {safe_prof} {attachment} flags=(unconfined) {{\n"
        f"  userns,\n"
        f"  @{{exec_path}} mr,\n\n"
        f"  # Site-specific additions and overrides. See local/README for details.\n"
        f"  include if exists <local/{safe_prof}>\n"
        f"}}\n"
    )


def suggest_local_rule(event: DenialEvent) -> str:
    """Generate a suggested AppArmor local rule snippet for a DenialEvent."""
    if event.is_userns_restriction:
        return "userns,"
    if event.cls == "cap" and event.capname:
        return f"capability {event.capname},"
    if event.cls == "file" and event.name:
        raw_mask = event.denied_mask or event.requested_mask or "r"
        # Map audit masks into valid AppArmor file permissions
        perms = ""
        for ch in ("r", "w", "a", "m", "k", "l"):
            if ch in raw_mask:
                perms += ch
        if "x" in raw_mask:
            perms += "ix"
        if not perms:
            perms = "r"
        path_expr = f'"{event.name}"' if " " in event.name else event.name
        return f"{path_expr} {perms},"
    if event.cls == "mount":
        target = event.name or "/"
        target_expr = f'"{target}"' if " " in target else target
        if event.operation == "umount":
            return f"umount {target_expr},"
        if event.flags:
            opts = ",".join(f.strip() for f in event.flags.split(",") if f.strip())
            return f"mount options=({opts}) -> {target_expr},"
        return f"mount -> {target_expr},"
    if event.cls in ("net", "network"):
        return "network,"
    if event.cls == "dbus":
        return "dbus,"
    if event.cls == "signal":
        return "signal,"
    if event.cls == "ptrace":
        return "ptrace,"
    if event.cls == "unix":
        return "unix,"
    return f"# Review denial: operation={event.operation} class={event.cls} name={event.name}"


def detect_chrome_sandbox_issue(exec_path: str) -> Optional[str]:
    """Check if an Electron app has an unconfigured chrome-sandbox binary nearby."""
    if not exec_path:
        return None
    parent = os.path.dirname(exec_path)
    sandbox = os.path.join(parent, "chrome-sandbox")
    if not os.path.isfile(sandbox):
        return None
    try:
        st = os.stat(sandbox)
        is_root_suid = st.st_uid == 0 and (st.st_mode & 0o4000) != 0
        if not is_root_suid:
            return sandbox
    except OSError:
        pass
    return None


def list_profile_files() -> list[dict[str, str | bool]]:
    """List AppArmor profile files in /etc/apparmor.d/ with local mode metadata."""
    profiles: list[dict[str, str | bool]] = []
    if not APPARMOR_DIR.is_dir():
        return profiles

    try:
        entries = sorted(APPARMOR_DIR.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return profiles

    for entry in entries:
        name = entry.name
        if (
            name in IGNORED_APPARMOR_ENTRIES
            or name.startswith(".")
            or name.endswith((".dpkg-dist", ".dpkg-old", ".dpkg-new", "~"))
            or not entry.is_file()
        ):
            continue

        is_disabled = (DISABLE_DIR / name).exists()
        is_force_complain = (FORCE_COMPLAIN_DIR / name).exists()
        is_managed = False
        is_unconfined_tpl = False
        try:
            head = entry.read_text(encoding="utf-8", errors="replace")[:2048]
            is_managed = MANAGED_MARKER in head
            is_unconfined_tpl = "flags=(unconfined)" in head and "userns," in head
        except OSError:
            pass

        if is_disabled:
            disk_mode = "disabled"
        elif is_force_complain:
            disk_mode = "complain"
        elif is_unconfined_tpl:
            disk_mode = "unconfined"
        else:
            disk_mode = "enforce"

        profiles.append(
            {
                "filename": name,
                "path": str(entry),
                "disk_mode": disk_mode,
                "kernel_mode": "",
                "is_managed": is_managed,
                "is_unconfined_tpl": is_unconfined_tpl,
                "local_path": str(LOCAL_DIR / name),
            }
        )
    return profiles


def read_sysctl_value(key: str) -> Optional[str]:
    """Read a kernel sysctl value directly from /proc/sys/ without root."""
    rel = key.replace(".", "/")
    proc_path = Path("/proc/sys") / rel
    try:
        return proc_path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def read_system_status() -> dict[str, str]:
    """Collect current AppArmor kernel and sysctl status without requiring root."""
    enabled = "unknown"
    try:
        res = subprocess.run(["aa-enabled", "--quiet"], capture_output=True, timeout=3, check=False)
        enabled = "enabled" if res.returncode == 0 else "disabled"
    except OSError:
        if Path("/sys/kernel/security/apparmor").exists():
            enabled = "enabled"

    return {
        "apparmor_enabled": enabled,
        "abi": detect_latest_abi(),
        "restrict_unprivileged_userns": read_sysctl_value(SYSCTL_KEYS["userns"]) or "unavailable",
        "restrict_unprivileged_unconfined": read_sysctl_value(SYSCTL_KEYS["unconfined"]) or "unavailable",
    }


AI_TOOL_HINTS: dict[str, str] = {
    "agy": "Antigravity CLI (agy)",
    "antigravity": "Antigravity",
    "claude": "Claude Code (claude)",
    "claude-desktop": "Claude Desktop",
    "freellmapi-desktop": "FreeLLMAPI Desktop",
    "freellmapi": "FreeLLMAPI",
    "strata": "Strata AI",
    "gemini": "Gemini CLI",
    "codex": "OpenAI Codex CLI",
    "ollama": "Ollama",
    "cursor": "Cursor Editor",
    "windsurf": "Windsurf Editor",
    "aider": "Aider AI",
    "opencode": "OpenCode CLI",
    "goose": "Goose AI CLI",
    "cline": "Cline CLI",
    "lm-studio": "LM Studio",
    "lmstudio": "LM Studio",
    "jan": "Jan AI",
    "gpt4all": "GPT4All",
    "copilot": "GitHub Copilot CLI",
    "cody": "Sourcegraph Cody",
    "tabby": "Tabby AI",
    "llama-cli": "llama.cpp CLI",
    "llama-server": "llama.cpp Server",
    "vllm": "vLLM",
    "sgpt": "ShellGPT",
    "llm": "LLM CLI",
    "mods": "Mods AI CLI",
    "openclaw": "OpenClaw",
}

AI_KEYWORDS = (
    "antigravity",
    "agy",
    "claude",
    "freellmapi",
    "strata",
    "gemini",
    "codex",
    "ollama",
    "cursor",
    "windsurf",
    "aider",
    "opencode",
    "lm-studio",
    "lmstudio",
    "gpt4all",
    "copilot",
    "llama",
    "vllm",
    "openai",
    "anthropic",
    "llm",
    "cline",
    "goose",
)

_PROFILE_ATTACH_RE = re.compile(r"^\s*profile\s+\S+\s+(\S+)", re.MULTILINE)


@dataclass
class DiscoveredTool:
    name: str
    exec_path: str
    real_path: str
    category: str  # "ai" | "cli" | "app"
    binary_kind: str  # "elf" | "appimage" | "script" | "unknown"
    interpreter: Optional[str] = None
    match_mode: str = "exact"
    profile_name: str = ""
    already_allowed: bool = False
    covered_by_profile: Optional[str] = None
    source: str = ""

    @property
    def target_exec_for_profile(self) -> str:
        """Return the real executable path AppArmor should attach to."""
        if self.binary_kind == "appimage":
            return self.exec_path
        if self.real_path and os.path.isabs(self.real_path):
            return self.real_path
        return self.exec_path


def detect_binary_kind(path: str) -> tuple[str, Optional[str]]:
    """Classify an executable as appimage, elf, script (with interpreter), or unknown."""
    lower = path.lower()
    if lower.endswith(".appimage"):
        return "appimage", None
    real = os.path.realpath(path)
    try:
        with open(real, "rb") as fh:
            head = fh.read(160)
    except OSError:
        return "unknown", None

    if head.startswith(b"\x7fELF"):
        return "elf", None
    if head.startswith(b"#!"):
        first_line = head.splitlines()[0][2:].decode("utf-8", errors="replace").strip()
        parts = first_line.split()
        if parts:
            if os.path.basename(parts[0]) == "env" and len(parts) > 1:
                interp = parts[1] if not parts[1].startswith("-") else (parts[2] if len(parts) > 2 else "env")
                return "script", interp
            return "script", parts[0]
        return "script", None
    return "unknown", None


def scan_existing_profile_attachments() -> list[tuple[str, str]]:
    """Return (filename, attachment_expr) pairs for active profiles in /etc/apparmor.d/."""
    attachments: list[tuple[str, str]] = []
    if not APPARMOR_DIR.is_dir():
        return attachments
    try:
        entries = list(APPARMOR_DIR.iterdir())
    except OSError:
        return attachments

    for entry in entries:
        if (
            entry.name in IGNORED_APPARMOR_ENTRIES
            or entry.name.startswith(".")
            or not entry.is_file()
            or (DISABLE_DIR / entry.name).exists()
        ):
            continue
        try:
            text = entry.read_text(encoding="utf-8", errors="replace")[:4096]
        except OSError:
            continue
        for match in _PROFILE_ATTACH_RE.finditer(text):
            attachments.append((entry.name, match.group(1).strip('"')))
    return attachments


def is_path_covered_by_existing_profile(
    exec_path: str,
    attachments: Optional[list[tuple[str, str]]] = None,
) -> Optional[str]:
    """Check if exec_path (or its realpath) matches an active AppArmor profile attachment."""
    if attachments is None:
        attachments = scan_existing_profile_attachments()
    candidates = {exec_path, os.path.realpath(exec_path)}
    for fname, attach in attachments:
        if attach in candidates:
            return fname
        if attach.startswith("{") and attach.endswith("}"):
            parts = [p.strip().strip('"') for p in attach[1:-1].split(",")]
            if any(c in parts for c in candidates):
                return fname
        if attach.endswith("/**"):
            prefix = attach[:-3].rstrip("/")
            if any(c.startswith(prefix + "/") for c in candidates):
                return fname
    return None


def _friendly_tool_info(exec_path: str, real_path: str, desktop_name: Optional[str] = None) -> tuple[str, str]:
    """Determine (display_name, category) for an executable or desktop app."""
    base = os.path.basename(exec_path)
    stem = os.path.splitext(base)[0].lower()
    real_stem = os.path.splitext(os.path.basename(real_path))[0].lower()

    for key in (stem, real_stem):
        if key in AI_TOOL_HINTS:
            return AI_TOOL_HINTS[key], "ai"

    combined = f"{desktop_name or ''} {exec_path} {real_path}".lower()
    if any(kw in combined for kw in AI_KEYWORDS):
        label = desktop_name or base
        return label, "ai"

    if desktop_name:
        return desktop_name, "app"
    return base, "cli"


def _recommended_match_mode(exec_path: str, real_path: str, binary_kind: str) -> str:
    if binary_kind == "appimage":
        return "appimage"
    if real_path.startswith("/opt/"):
        parts = Path(real_path).parts
        if len(parts) >= 4:  # /opt/<AppDir>/<binary>
            return "dir_wild"
    if "/.local/share/claude/versions/" in real_path:
        return "dir_wild"
    return "exact"


def build_discovered_tool(
    exec_path: str,
    desktop_name: Optional[str] = None,
    source: str = "",
    attachments: Optional[list[tuple[str, str]]] = None,
) -> Optional[DiscoveredTool]:
    """Construct a DiscoveredTool record for an executable path."""
    if not exec_path or not os.path.isabs(exec_path) or not os.path.isfile(exec_path):
        return None
    real_path = os.path.realpath(exec_path)
    binary_kind, interp = detect_binary_kind(exec_path)
    name, category = _friendly_tool_info(exec_path, real_path, desktop_name=desktop_name)
    match_mode = _recommended_match_mode(exec_path, real_path, binary_kind)
    target = exec_path if binary_kind == "appimage" else real_path
    covered_by = is_path_covered_by_existing_profile(target, attachments=attachments)
    prof_name = covered_by or sanitize_profile_name(
        os.path.basename(exec_path) if os.path.basename(exec_path) in AI_TOOL_HINTS else target
    )

    return DiscoveredTool(
        name=name,
        exec_path=exec_path,
        real_path=real_path,
        category=category,
        binary_kind=binary_kind,
        interpreter=interp,
        match_mode=match_mode,
        profile_name=prof_name,
        already_allowed=covered_by is not None,
        covered_by_profile=covered_by,
        source=source,
    )


def resolve_command_or_path(raw: str) -> Optional[DiscoveredTool]:
    """Resolve a CLI command name, executable path, or .desktop file into a DiscoveredTool."""
    text = raw.strip()
    if not text:
        return None
    expanded = os.path.expanduser(text)
    if expanded.endswith(".desktop") and os.path.isfile(expanded):
        parsed = parse_desktop_file(expanded)
        if parsed and parsed.get("exec_path"):
            return build_discovered_tool(
                parsed["exec_path"],
                desktop_name=parsed.get("Name"),
                source=expanded,
            )
    if os.path.isabs(expanded):
        return build_discovered_tool(expanded, source="Custom path")

    found = shutil_which(text)
    if found:
        return build_discovered_tool(found, source="PATH")

    # Search common user CLI dirs not always in GUI session PATH
    home = Path.home()
    extra_bins = [
        home / ".local" / "bin",
        home / ".npm-global" / "bin",
        home / ".bun" / "bin",
        home / ".cargo" / "bin",
        home / "go" / "bin",
        Path("/usr/local/bin"),
    ]
    extra_bins.extend(sorted((home / ".nvm" / "versions" / "node").glob("*/bin")) if (home / ".nvm").is_dir() else [])
    for d in extra_bins:
        candidate = d / text
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return build_discovered_tool(str(candidate), source=str(d))
    return None


def discover_ai_and_cli_tools() -> list[DiscoveredTool]:
    """Discover installed AI tools, user CLI binaries, AppImages, and desktop apps."""
    attachments = scan_existing_profile_attachments()
    tools: list[DiscoveredTool] = []
    seen_targets: set[str] = set()

    def _add(exec_path: str, desktop_name: Optional[str] = None, source: str = "") -> None:
        tool = build_discovered_tool(exec_path, desktop_name=desktop_name, source=source, attachments=attachments)
        if not tool:
            return
        # Avoid listing ourselves in the user's allow list
        if os.path.basename(tool.exec_path) == "apparmor-allow":
            return
        dedup_key = tool.target_exec_for_profile
        if dedup_key in seen_targets:
            return
        seen_targets.add(dedup_key)
        tools.append(tool)

    home = Path.home()

    # 1. Known AI tools via PATH lookup
    for cmd in AI_TOOL_HINTS:
        found = shutil_which(cmd)
        if found:
            _add(found, source="PATH")

    # 2. User CLI directories & package-manager bin dirs
    cli_dirs: list[Path] = [
        home / ".local" / "bin",
        home / ".npm-global" / "bin",
        home / ".bun" / "bin",
        home / ".cargo" / "bin",
        home / "go" / "bin",
        Path("/usr/local/bin"),
    ]
    if (home / ".nvm" / "versions" / "node").is_dir():
        cli_dirs.extend(sorted((home / ".nvm" / "versions" / "node").glob("*/bin")))
    if (home / ".local" / "share" / "pipx" / "venvs").is_dir():
        cli_dirs.extend(sorted((home / ".local" / "share" / "pipx" / "venvs").glob("*/bin")))
    if (home / ".local" / "share" / "claude" / "versions").is_dir():
        cli_dirs.append(home / ".local" / "share" / "claude" / "versions")

    for d in cli_dirs:
        if not d.is_dir():
            continue
        try:
            for entry in sorted(d.iterdir()):
                if entry.is_file() and os.access(entry, os.X_OK):
                    _add(str(entry), source=str(d))
        except OSError:
            continue

    # 3. ~/Applications AppImages
    apps_dir = home / "Applications"
    if apps_dir.is_dir():
        try:
            for entry in sorted(apps_dir.iterdir()):
                if entry.is_file() and (
                    entry.name.lower().endswith(".appimage") or os.access(entry, os.X_OK)
                ):
                    _add(str(entry), source=str(apps_dir))
        except OSError:
            pass

    # 4. Desktop applications (.desktop)
    for ddir in (
        home / ".local" / "share" / "applications",
        Path("/usr/share/applications"),
        Path("/usr/local/share/applications"),
    ):
        if not ddir.is_dir():
            continue
        try:
            for entry in sorted(ddir.glob("*.desktop")):
                parsed = parse_desktop_file(entry)
                if not parsed or parsed.get("NoDisplay", "").lower() == "true":
                    continue
                ep = parsed.get("exec_path")
                if ep:
                    _add(ep, desktop_name=parsed.get("Name"), source=str(entry))
        except OSError:
            continue

    # Sort: AI tools first, then CLI tools, then Desktop apps; unallowed before allowed
    cat_rank = {"ai": 0, "cli": 1, "app": 2}
    tools.sort(key=lambda t: (cat_rank.get(t.category, 3), t.already_allowed, t.name.lower()))
    return tools
