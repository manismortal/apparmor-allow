"""GTK4 + Libadwaita GUI for AppArmor Allow."""

from __future__ import annotations

import json
import os
import subprocess
import threading
from pathlib import Path
from typing import Any, Callable, Optional

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from . import APP_ID, APP_NAME, __version__
from .core import (
    APPARMOR_DIR,
    LOCAL_DIR,
    SYSCTL_KEYS,
    DenialEvent,
    DiscoveredTool,
    build_executable_index,
    detect_chrome_sandbox_issue,
    discover_ai_and_cli_tools,
    fetch_recent_denials,
    generate_userns_allow_profile,
    group_denials,
    is_valid_profile_filename,
    list_profile_files,
    parse_desktop_file,
    read_system_status,
    resolve_command_or_path,
    sanitize_profile_name,
    suggest_local_rule,
)

HELPER_PATH = Path(__file__).resolve().parent / "helper.py"

CSS_DATA = """
.pill-badge {
    border-radius: 999px;
    padding: 2px 9px;
    font-size: 0.8em;
    font-weight: 700;
}
.badge-userns {
    background-color: alpha(@warning_color, 0.18);
    color: @warning_color;
}
.badge-cap {
    background-color: alpha(@error_color, 0.16);
    color: @error_color;
}
.badge-mount, .badge-file {
    background-color: alpha(@accent_color, 0.16);
    color: @accent_color;
}
.badge-other {
    background-color: alpha(@window_fg_color, 0.12);
    color: @window_fg_color;
}
.badge-enforce {
    background-color: alpha(@success_color, 0.18);
    color: @success_color;
}
.badge-complain {
    background-color: alpha(@warning_color, 0.18);
    color: @warning_color;
}
.badge-disabled {
    background-color: alpha(@error_color, 0.15);
    color: @error_color;
}
.badge-unconfined {
    background-color: alpha(@accent_color, 0.18);
    color: @accent_color;
}
.badge-ai {
    background-color: alpha(@accent_color, 0.22);
    color: @accent_color;
}
.badge-cli {
    background-color: alpha(@warning_color, 0.18);
    color: @warning_color;
}
.code-frame {
    border: 1px solid alpha(@window_fg_color, 0.16);
    border-radius: 8px;
    background-color: alpha(@window_fg_color, 0.04);
}
.code-view {
    font-family: monospace;
    font-size: 0.92em;
    padding: 8px;
    background: transparent;
}
"""


def run_in_background(work_fn: Callable[[], Any], on_done: Callable[[Any], None]) -> None:
    """Run blocking work in a daemon thread and deliver result on the GTK main loop."""

    def _worker() -> None:
        result = work_fn()
        GLib.idle_add(lambda: (on_done(result), False)[1])

    threading.Thread(target=_worker, daemon=True).start()


def run_privileged(
    command: str,
    payload: dict[str, Any],
    on_done: Callable[[dict[str, Any]], None],
) -> None:
    """Invoke helper.py via pkexec without blocking the GTK main thread."""

    def _work() -> dict[str, Any]:
        try:
            proc = subprocess.run(
                ["pkexec", "/usr/bin/python3", str(HELPER_PATH), command],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except OSError as exc:
            return {"ok": False, "error": f"Failed to start pkexec: {exc}"}
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "Authentication or operation timed out."}

        stdout = proc.stdout.strip()
        stderr = proc.stderr.strip()
        if stdout:
            try:
                return json.loads(stdout)
            except json.JSONDecodeError:
                pass
        if proc.returncode in (126, 127) or "dismissed" in stderr.lower():
            return {"ok": False, "cancelled": True, "error": "Authentication cancelled."}
        return {
            "ok": False,
            "error": stderr or stdout or f"Helper exited with code {proc.returncode}.",
        }

    run_in_background(_work, on_done)


def make_badge(text: str, css_class: str) -> Gtk.Label:
    lbl = Gtk.Label(label=text)
    lbl.add_css_class("pill-badge")
    lbl.add_css_class(css_class)
    lbl.set_valign(Gtk.Align.CENTER)
    return lbl


def create_code_editor(initial_text: str = "", editable: bool = True, height: int = 200) -> tuple[Gtk.Frame, Gtk.TextView]:
    frame = Gtk.Frame()
    frame.add_css_class("code-frame")
    scrolled = Gtk.ScrolledWindow()
    scrolled.set_min_content_height(height)
    scrolled.set_vexpand(True)
    text_view = Gtk.TextView()
    text_view.set_editable(editable)
    text_view.set_monospace(True)
    text_view.set_wrap_mode(Gtk.WrapMode.NONE)
    text_view.add_css_class("code-view")
    text_view.get_buffer().set_text(initial_text)
    scrolled.set_child(text_view)
    frame.set_child(scrolled)
    return frame, text_view


def get_buffer_text(text_view: Gtk.TextView) -> str:
    buf = text_view.get_buffer()
    return buf.get_text(buf.get_start_iter(), buf.get_end_iter(), True)


def choose_executable_dialog(parent: Gtk.Window, on_selected: Callable[[str], None]) -> None:
    dialog = Gtk.FileDialog(title="Select Application, Binary, AppImage, or .desktop File")
    home_apps = Path.home() / "Applications"
    if home_apps.is_dir():
        dialog.set_initial_folder(Gio.File.new_for_path(str(home_apps)))

    def _on_finish(dlg: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
        try:
            gfile = dlg.open_finish(res)
        except GLib.Error:
            return
        if gfile:
            path = gfile.get_path()
            if path:
                on_selected(path)

    dialog.open(parent, None, _on_finish)


class InstalledAppsDialog(Adw.Dialog):
    """Searchable picker for installed .desktop apps and ~/Applications/*.AppImage."""

    def __init__(self, on_pick: Callable[[str, str], None]) -> None:
        super().__init__(title="Pick Installed Application", content_width=520, content_height=520)
        self._on_pick = on_pick

        toolbar_view = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar_view.add_top_bar(header)

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        content.set_margin_top(12)
        content.set_margin_bottom(12)
        content.set_margin_start(12)
        content.set_margin_end(12)

        self._search = Gtk.SearchEntry(placeholder_text="Filter applications by name or path…")
        self._search.connect("search-changed", self._on_filter_changed)
        content.append(self._search)

        scrolled = Gtk.ScrolledWindow(vexpand=True)
        self._listbox = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self._listbox.add_css_class("boxed-list")
        scrolled.set_child(self._listbox)
        content.append(scrolled)

        toolbar_view.set_content(content)
        self.set_child(toolbar_view)

        _, self._apps = build_executable_index()
        self._populate("")

    def _on_filter_changed(self, _entry: Gtk.SearchEntry) -> None:
        self._populate(self._search.get_text().strip().lower())

    def _populate(self, query: str) -> None:
        while child := self._listbox.get_first_child():
            self._listbox.remove(child)

        shown = 0
        for app in self._apps:
            haystack = f"{app['name']} {app['exec_path']} {app['comment']}".lower()
            if query and query not in haystack:
                continue
            row = Adw.ActionRow(
                title=GLib.markup_escape_text(app["name"]),
                subtitle=GLib.markup_escape_text(app["exec_path"]),
            )
            row.set_activatable(True)
            btn = Gtk.Button(label="Select", valign=Gtk.Align.CENTER)
            btn.connect("clicked", self._select_app, app)
            row.add_suffix(btn)
            row.connect("activated", lambda _r, a=app: self._select_app(None, a))
            self._listbox.append(row)
            shown += 1
            if shown >= 150:
                break

        if shown == 0:
            empty = Adw.ActionRow(title="No matching applications found")
            self._listbox.append(empty)

    def _select_app(self, _btn: Optional[Gtk.Button], app: dict[str, str]) -> None:
        self.close()
        self._on_pick(app["exec_path"], app["name"])


class FixDenialDialog(Adw.Dialog):
    """Guided fix dialog tailored to a specific AppArmor DenialEvent."""

    def __init__(
        self,
        parent_win: "MainWindow",
        event: DenialEvent,
        on_applied: Callable[[], None],
    ) -> None:
        title = "Allow User Namespace" if event.is_userns_restriction else f"Fix Denial ({event.profile})"
        super().__init__(title=title, content_width=640, content_height=600)
        self._win = parent_win
        self._event = event
        self._on_applied = on_applied

        toolbar_view = Adw.ToolbarView()
        header = Adw.HeaderBar()
        toolbar_view.add_top_bar(header)

        scrolled = Gtk.ScrolledWindow(vexpand=True)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(14)
        box.set_margin_bottom(14)
        box.set_margin_start(16)
        box.set_margin_end(16)

        summary_group = Adw.PreferencesGroup(title="Blocked Event")
        summary_row = Adw.ActionRow(
            title=GLib.markup_escape_text(event.summary),
            subtitle=GLib.markup_escape_text(
                f"Process: {event.comm} (PID {event.pid}) • Profile: {event.profile}"
            ),
        )
        summary_group.add(summary_row)
        box.append(summary_group)

        if event.is_userns_restriction:
            self._build_userns_ui(box)
        else:
            self._build_profile_fix_ui(box)

        scrolled.set_child(box)
        toolbar_view.set_content(scrolled)
        self.set_child(toolbar_view)

    def _build_userns_ui(self, box: Gtk.Box) -> None:
        group = Adw.PreferencesGroup(
            title="Create Per-App AppArmor Allow Profile",
            description=(
                "Ubuntu restricts unprivileged user namespaces by default. Creating a named "
                "profile with 'userns,' lets this app run its sandbox safely without disabling "
                "protection system-wide."
            ),
        )

        self._exec_entry = Adw.EntryRow(title="Executable Path")
        if self._event.exec_path:
            self._exec_entry.set_text(self._event.exec_path)
        self._exec_entry.connect("changed", lambda _e: self._refresh_userns_preview())

        browse_btn = Gtk.Button(icon_name="document-open-symbolic", tooltip_text="Browse file…", valign=Gtk.Align.CENTER)
        browse_btn.connect("clicked", self._on_browse_exec)
        pick_btn = Gtk.Button(icon_name="view-grid-symbolic", tooltip_text="Pick installed app…", valign=Gtk.Align.CENTER)
        pick_btn.connect("clicked", self._on_pick_app)
        self._exec_entry.add_suffix(browse_btn)
        self._exec_entry.add_suffix(pick_btn)
        group.add(self._exec_entry)

        self._name_entry = Adw.EntryRow(title="Profile Filename (/etc/apparmor.d/…)")
        initial_name = sanitize_profile_name(self._event.exec_path or self._event.comm or "custom-app")
        self._name_entry.set_text(initial_name)
        self._name_entry.connect("changed", lambda _e: self._refresh_userns_preview())
        group.add(self._name_entry)

        self._match_row = Adw.ComboRow(title="Path Matching")
        self._match_row.set_model(
            Gtk.StringList.new(
                [
                    "Exact executable path (Recommended)",
                    "AppImage (+ /tmp/.mount_* runtime)",
                    "Parent folder wildcard (dir/**)",
                ]
            )
        )
        if self._event.exec_path and self._event.exec_path.lower().endswith(".appimage"):
            self._match_row.set_selected(1)
        self._match_row.connect("notify::selected", lambda *_a: self._refresh_userns_preview())
        group.add(self._match_row)

        self._sandbox_banner = Adw.Banner(revealed=False)
        box.append(self._sandbox_banner)
        box.append(group)

        preview_lbl = Gtk.Label(label="Generated Profile Preview (Editable)", xalign=0)
        preview_lbl.add_css_class("heading")
        box.append(preview_lbl)

        frame, self._preview_tv = create_code_editor("", editable=True, height=210)
        box.append(frame)

        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.END)
        cancel_btn = Gtk.Button(label="Cancel")
        cancel_btn.connect("clicked", lambda _b: self.close())
        self._apply_btn = Gtk.Button(label="Apply & Allow App")
        self._apply_btn.add_css_class("suggested-action")
        self._apply_btn.connect("clicked", self._on_apply_userns)
        btn_box.append(cancel_btn)
        btn_box.append(self._apply_btn)
        box.append(btn_box)

        self._refresh_userns_preview()

    def _on_browse_exec(self, _btn: Gtk.Button) -> None:
        choose_executable_dialog(self._win, self._apply_picked_path)

    def _on_pick_app(self, _btn: Gtk.Button) -> None:
        dlg = InstalledAppsDialog(lambda path, _name: self._apply_picked_path(path))
        dlg.present(self._win)

    def _apply_picked_path(self, path: str) -> None:
        if path.endswith(".desktop"):
            parsed = parse_desktop_file(path)
            if parsed and parsed.get("exec_path"):
                path = parsed["exec_path"]
        self._exec_entry.set_text(path)
        self._name_entry.set_text(sanitize_profile_name(path))
        if path.lower().endswith(".appimage"):
            self._match_row.set_selected(1)
        self._refresh_userns_preview()

    def _refresh_userns_preview(self) -> None:
        exec_path = self._exec_entry.get_text().strip() or "/path/to/executable"
        prof_name = self._name_entry.get_text().strip() or sanitize_profile_name(exec_path)
        modes = ["exact", "appimage", "dir_wild"]
        mode = modes[self._match_row.get_selected()]
        text = generate_userns_allow_profile(prof_name, exec_path, match_mode=mode)
        self._preview_tv.get_buffer().set_text(text)

        sandbox = detect_chrome_sandbox_issue(exec_path)
        if sandbox:
            self._sandbox_banner.set_title(
                f"Detected {sandbox} (not root SUID). Allowing userns lets Chromium/Electron use "
                "the modern unprivileged sandbox instead."
            )
            self._sandbox_banner.set_revealed(True)
        else:
            self._sandbox_banner.set_revealed(False)

    def _on_apply_userns(self, _btn: Gtk.Button) -> None:
        exec_path = self._exec_entry.get_text().strip()
        prof_name = self._name_entry.get_text().strip()
        if not exec_path or not os.path.isabs(exec_path):
            self._win.show_toast("Please enter an absolute executable path (starting with /).")
            return
        if not is_valid_profile_filename(prof_name):
            self._win.show_toast("Invalid profile filename. Use letters, digits, '.', '_' or '-'.")
            return

        content = get_buffer_text(self._preview_tv)
        self._apply_btn.set_sensitive(False)
        self._apply_btn.set_label("Applying…")

        def _done(res: dict[str, Any]) -> None:
            self._apply_btn.set_sensitive(True)
            self._apply_btn.set_label("Apply & Allow App")
            if res.get("ok"):
                self._win.show_toast(res.get("message", f"Allowed '{prof_name}'."))
                self.close()
                self._on_applied()
            elif not res.get("cancelled"):
                self._win.show_error_dialog("Failed to Apply Profile", res.get("error", "Unknown error"))

        run_privileged("apply-profile", {"name": prof_name, "content": content, "mode": "enforce"}, _done)

    def _build_profile_fix_ui(self, box: Gtk.Box) -> None:
        prof = self._event.profile
        prof_exists = (APPARMOR_DIR / prof).is_file()

        group = Adw.PreferencesGroup(
            title=f"Choose How to Allow '{prof}'",
            description=(
                "You can add a targeted rule to the profile's local overrides, switch the "
                "profile to Complain mode (logs without blocking), or disable it."
            ),
        )

        self._fix_mode_row = Adw.ComboRow(title="Action")
        options = [
            f"Add local allow rule (/etc/apparmor.d/local/{prof})",
            f"Switch '{prof}' to Complain mode",
            f"Disable '{prof}' profile",
        ]
        self._fix_mode_row.set_model(Gtk.StringList.new(options))
        if not prof_exists:
            self._fix_mode_row.set_selected(1)
        self._fix_mode_row.connect("notify::selected", lambda *_a: self._sync_profile_fix_visibility())
        group.add(self._fix_mode_row)
        box.append(group)

        if not prof_exists:
            note = Adw.Banner(
                title=f"Note: Profile file '/etc/apparmor.d/{prof}' was not found by exact filename. Check the Profiles tab if the file has a different name.",
                revealed=True,
            )
            box.append(note)

        self._rule_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        lbl = Gtk.Label(label="Suggested Local Rule (Editable)", xalign=0)
        lbl.add_css_class("heading")
        self._rule_box.append(lbl)
        frame, self._rule_tv = create_code_editor(suggest_local_rule(self._event), editable=True, height=130)
        self._rule_box.append(frame)
        box.append(self._rule_box)

        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.END)
        cancel_btn = Gtk.Button(label="Cancel")
        cancel_btn.connect("clicked", lambda _b: self.close())
        self._apply_btn = Gtk.Button(label="Apply Fix")
        self._apply_btn.add_css_class("suggested-action")
        self._apply_btn.connect("clicked", self._on_apply_profile_fix)
        btn_box.append(cancel_btn)
        btn_box.append(self._apply_btn)
        box.append(btn_box)
        self._sync_profile_fix_visibility()

    def _sync_profile_fix_visibility(self) -> None:
        self._rule_box.set_visible(self._fix_mode_row.get_selected() == 0)

    def _on_apply_profile_fix(self, _btn: Gtk.Button) -> None:
        prof = self._event.profile
        if not is_valid_profile_filename(prof):
            self._win.show_toast(f"Profile '{prof}' does not map to a simple /etc/apparmor.d filename.")
            return

        choice = self._fix_mode_row.get_selected()
        self._apply_btn.set_sensitive(False)
        self._apply_btn.set_label("Applying…")

        def _done(res: dict[str, Any]) -> None:
            self._apply_btn.set_sensitive(True)
            self._apply_btn.set_label("Apply Fix")
            if res.get("ok"):
                self._win.show_toast(res.get("message", "Fix applied."))
                self.close()
                self._on_applied()
            elif not res.get("cancelled"):
                self._win.show_error_dialog("Failed to Apply Fix", res.get("error", "Unknown error"))

        if choice == 0:
            rule = get_buffer_text(self._rule_tv).strip()
            run_privileged("update-local-rule", {"name": prof, "rule": rule, "replace": False}, _done)
        elif choice == 1:
            run_privileged("set-mode", {"name": prof, "mode": "complain"}, _done)
        else:
            run_privileged("set-mode", {"name": prof, "mode": "disable"}, _done)


class EditTextDialog(Adw.Dialog):
    """Modal editor dialog for viewing/editing a profile or local override file."""

    def __init__(
        self,
        win: "MainWindow",
        title: str,
        subtitle: str,
        initial_text: str,
        on_save: Callable[[str, Callable[[dict[str, Any]], None]], None],
    ) -> None:
        super().__init__(title=title, content_width=640, content_height=520)
        self._win = win
        self._on_save = on_save

        toolbar_view = Adw.ToolbarView()
        toolbar_view.add_top_bar(Adw.HeaderBar())

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_margin_top(12)
        box.set_margin_bottom(12)
        box.set_margin_start(14)
        box.set_margin_end(14)

        sub = Gtk.Label(label=subtitle, xalign=0, wrap=True)
        sub.add_css_class("dim-label")
        box.append(sub)

        frame, self._tv = create_code_editor(initial_text, editable=True, height=340)
        box.append(frame)

        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.END)
        cancel_btn = Gtk.Button(label="Cancel")
        cancel_btn.connect("clicked", lambda _b: self.close())
        self._save_btn = Gtk.Button(label="Save & Reload")
        self._save_btn.add_css_class("suggested-action")
        self._save_btn.connect("clicked", self._handle_save)
        btn_box.append(cancel_btn)
        btn_box.append(self._save_btn)
        box.append(btn_box)

        toolbar_view.set_content(box)
        self.set_child(toolbar_view)

    def _handle_save(self, _btn: Gtk.Button) -> None:
        text = get_buffer_text(self._tv)
        self._save_btn.set_sensitive(False)
        self._save_btn.set_label("Saving…")

        def _done(res: dict[str, Any]) -> None:
            self._save_btn.set_sensitive(True)
            self._save_btn.set_label("Save & Reload")
            if res.get("ok"):
                self._win.show_toast(res.get("message", "Saved and reloaded."))
                self.close()
            elif not res.get("cancelled"):
                self._win.show_error_dialog("Save Failed", res.get("error", "Unknown error"))

        self._on_save(text, _done)


class DenialsView(Gtk.Box):
    """Tab 1: Recent AppArmor denials from journalctl/dmesg with 1-click fixes."""

    def __init__(self, win: "MainWindow") -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._win = win
        self._events: list[DenialEvent] = []

        self._userns_banner = Adw.Banner(
            title=(
                "Ubuntu's unprivileged user-namespace restriction is active. Apps like Electron, "
                "AppImages, or custom browsers may need an allow profile."
            ),
            button_label="System Settings",
            revealed=False,
        )
        self._userns_banner.connect("button-clicked", lambda _b: self._win.switch_to_tab("system"))
        self.append(self._userns_banner)

        controls = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        controls.set_margin_top(12)
        controls.set_margin_bottom(8)
        controls.set_margin_start(16)
        controls.set_margin_end(16)

        self._search = Gtk.SearchEntry(placeholder_text="Filter denials by app, profile, or path…", hexpand=True)
        self._search.connect("search-changed", lambda _e: self._render_list())
        controls.append(self._search)

        self._userns_only = Gtk.ToggleButton(label="UserNS Only")
        self._userns_only.connect("toggled", lambda _b: self._render_list())
        controls.append(self._userns_only)

        self._group_switch = Gtk.ToggleButton(label="Group Similar", active=True)
        self._group_switch.connect("toggled", lambda _b: self._render_list())
        controls.append(self._group_switch)

        refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Rescan AppArmor logs")
        refresh_btn.connect("clicked", lambda _b: self.refresh())
        controls.append(refresh_btn)
        self.append(controls)

        self._stack = Gtk.Stack(vexpand=True)
        self._status_page = Adw.StatusPage(
            icon_name="security-high-symbolic",
            title="No Recent AppArmor Denials Found",
            description="Launch an app that fails or click Refresh to scan kernel logs again.",
        )
        self._stack.add_named(self._status_page, "empty")

        scrolled = Gtk.ScrolledWindow(vexpand=True)
        clamp = Adw.Clamp(maximum_size=920, tightening_threshold=600)
        clamp.set_margin_top(6)
        clamp.set_margin_bottom(18)
        clamp.set_margin_start(16)
        clamp.set_margin_end(16)
        self._listbox = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self._listbox.add_css_class("boxed-list")
        clamp.set_child(self._listbox)
        scrolled.set_child(clamp)
        self._stack.add_named(scrolled, "list")
        self.append(self._stack)

    def refresh(self) -> None:
        def _work() -> tuple[list[DenialEvent], Optional[str], dict[str, str]]:
            events, err = fetch_recent_denials(limit=350)
            sys_status = read_system_status()
            return events, err, sys_status

        def _done(res: tuple[list[DenialEvent], Optional[str], dict[str, str]]) -> None:
            events, err, sys_status = res
            self._events = events
            has_userns = any(ev.is_userns_restriction for ev in events)
            self._userns_banner.set_revealed(
                has_userns and sys_status.get("restrict_unprivileged_userns") == "1"
            )
            if err and not events:
                self._status_page.set_title("Could Not Read Kernel Logs")
                self._status_page.set_description(err)
            else:
                self._status_page.set_title("No Recent AppArmor Denials Found")
                self._status_page.set_description(
                    "If an app still fails to open, use the 'Allow App' tab to create a profile directly."
                )
            self._render_list()

        run_in_background(_work, _done)

    def _render_list(self) -> None:
        while child := self._listbox.get_first_child():
            self._listbox.remove(child)

        events = group_denials(self._events) if self._group_switch.get_active() else list(self._events)
        query = self._search.get_text().strip().lower()
        userns_only = self._userns_only.get_active()

        filtered: list[DenialEvent] = []
        for ev in events:
            if userns_only and not ev.is_userns_restriction:
                continue
            if query:
                hay = f"{ev.comm} {ev.exec_path or ''} {ev.profile} {ev.operation} {ev.name} {ev.capname}".lower()
                if query not in hay:
                    continue
            filtered.append(ev)

        if not filtered:
            self._stack.set_visible_child_name("empty")
            return

        self._stack.set_visible_child_name("list")
        for ev in filtered[:120]:
            self._listbox.append(self._build_denial_row(ev))

    def _build_denial_row(self, ev: DenialEvent) -> Adw.ExpanderRow:
        app_title = os.path.basename(ev.exec_path) if ev.exec_path else (ev.comm or "Unknown")
        if ev.count > 1:
            app_title = f"{app_title}  (×{ev.count})"
        subtitle_parts = [ev.summary]
        if ev.exec_path:
            subtitle_parts.append(f"Executable: {ev.exec_path}")
        if ev.timestamp:
            subtitle_parts.append(f"Last seen: {ev.timestamp}")

        row = Adw.ExpanderRow(
            title=GLib.markup_escape_text(app_title),
            subtitle=GLib.markup_escape_text(" • ".join(subtitle_parts)),
        )

        badge_cls = {
            "User Namespace": "badge-userns",
            "Capability": "badge-cap",
            "Mount": "badge-mount",
            "File Access": "badge-file",
        }.get(ev.category_label, "badge-other")
        row.add_suffix(make_badge(ev.category_label, badge_cls))

        fix_btn = Gtk.Button(label="Allow / Fix…", valign=Gtk.Align.CENTER)
        fix_btn.add_css_class("suggested-action")
        fix_btn.connect("clicked", lambda _b, e=ev: self._open_fix(e))
        row.add_suffix(fix_btn)

        details = [
            f"Profile: {ev.profile}",
            f"Operation: {ev.operation}  |  Class: {ev.cls or '-'}",
            f"Comm: {ev.comm}  |  PID: {ev.pid}",
        ]
        if ev.capname:
            details.append(f"Capability: {ev.capname}")
        if ev.name:
            details.append(f"Target Name: {ev.name}")
        if ev.denied_mask or ev.requested_mask:
            details.append(f"Mask: requested={ev.requested_mask or '-'} denied={ev.denied_mask or '-'}")
        details.append(f"Raw Log: {ev.raw_line}")

        detail_row = Adw.ActionRow(
            title="Audit Details",
            subtitle=GLib.markup_escape_text("\n".join(details)),
        )
        detail_row.set_subtitle_selectable(True)

        copy_btn = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Copy raw log line", valign=Gtk.Align.CENTER)
        copy_btn.connect("clicked", lambda _b, line=ev.raw_line: self._copy_text(line))
        detail_row.add_suffix(copy_btn)
        row.add_row(detail_row)
        return row

    def _copy_text(self, text: str) -> None:
        display = Gdk.Display.get_default()
        if display:
            display.get_clipboard().set(text)
            self._win.show_toast("Copied raw audit log line to clipboard.")

    def _open_fix(self, ev: DenialEvent) -> None:
        dlg = FixDenialDialog(self._win, ev, on_applied=self._win.refresh_all)
        dlg.present(self._win)


class AllowAppView(Gtk.ScrolledWindow):
    """Tab 2: Allow any application, binary, or AppImage and manage custom profiles."""

    def __init__(self, win: "MainWindow") -> None:
        super().__init__(vexpand=True)
        self._win = win
        self._manual_name = False

        clamp = Adw.Clamp(maximum_size=900, tightening_threshold=600)
        clamp.set_margin_top(16)
        clamp.set_margin_bottom(24)
        clamp.set_margin_start(16)
        clamp.set_margin_end(16)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)

        form_group = Adw.PreferencesGroup(
            title="Allow an Application or AppImage",
            description=(
                "Create a dedicated AppArmor profile for an application blocked by user-namespace "
                "or sandbox restrictions (Electron, Chromium, AppImages, custom tools)."
            ),
        )

        self._exec_entry = Adw.EntryRow(title="Application / Binary Path")
        self._exec_entry.connect("changed", self._on_exec_changed)
        browse_btn = Gtk.Button(icon_name="document-open-symbolic", tooltip_text="Browse file…", valign=Gtk.Align.CENTER)
        browse_btn.connect("clicked", lambda _b: choose_executable_dialog(self._win, self._set_exec_path))
        pick_btn = Gtk.Button(icon_name="view-grid-symbolic", tooltip_text="Pick installed app…", valign=Gtk.Align.CENTER)
        pick_btn.connect("clicked", self._on_pick_installed)
        self._exec_entry.add_suffix(browse_btn)
        self._exec_entry.add_suffix(pick_btn)
        form_group.add(self._exec_entry)

        self._name_entry = Adw.EntryRow(title="Profile Filename (/etc/apparmor.d/…)")
        self._name_entry.connect("changed", self._on_name_changed)
        form_group.add(self._name_entry)

        self._match_row = Adw.ComboRow(title="Path Matching")
        self._match_row.set_model(
            Gtk.StringList.new(
                [
                    "Exact executable path (Recommended)",
                    "AppImage (+ /tmp/.mount_* runtime)",
                    "Parent folder wildcard (dir/**)",
                ]
            )
        )
        self._match_row.connect("notify::selected", lambda *_a: self._update_preview())
        form_group.add(self._match_row)

        self._template_row = Adw.ComboRow(title="Profile Mode")
        self._template_row.set_model(
            Gtk.StringList.new(
                [
                    "Allow User Namespaces (unconfined + userns)",
                    "Complain Mode (logs accesses + userns)",
                ]
            )
        )
        self._template_row.connect("notify::selected", lambda *_a: self._update_preview())
        form_group.add(self._template_row)

        root.append(form_group)

        self._sandbox_banner = Adw.Banner(revealed=False)
        root.append(self._sandbox_banner)

        prev_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        prev_lbl = Gtk.Label(label="Profile Preview (Editable)", xalign=0, hexpand=True)
        prev_lbl.add_css_class("heading")
        prev_hdr.append(prev_lbl)
        self._apply_btn = Gtk.Button(label="Apply & Load Profile")
        self._apply_btn.add_css_class("suggested-action")
        self._apply_btn.connect("clicked", self._on_apply)
        prev_hdr.append(self._apply_btn)
        root.append(prev_hdr)

        frame, self._preview_tv = create_code_editor("", editable=True, height=210)
        root.append(frame)

        self._managed_group = Adw.PreferencesGroup(
            title="User-Allow / Unconfined App Profiles",
            description="Profiles granting 'userns,' in /etc/apparmor.d/.",
        )
        root.append(self._managed_group)
        self._managed_rows: list[Gtk.Widget] = []

        clamp.set_child(root)
        self.set_child(clamp)
        self._update_preview()

    def _on_pick_installed(self, _btn: Gtk.Button) -> None:
        dlg = InstalledAppsDialog(lambda path, _name: self._set_exec_path(path))
        dlg.present(self._win)

    def _set_exec_path(self, path: str) -> None:
        if path.endswith(".desktop"):
            parsed = parse_desktop_file(path)
            if parsed and parsed.get("exec_path"):
                path = parsed["exec_path"]
        self._manual_name = False
        self._exec_entry.set_text(path)
        if path.lower().endswith(".appimage"):
            self._match_row.set_selected(1)
        elif self._match_row.get_selected() == 1:
            self._match_row.set_selected(0)

    def prefill(self, exec_path: str, profile_name: str = "", match_mode: str = "exact") -> None:
        self._set_exec_path(exec_path)
        if profile_name:
            self._manual_name = True
            self._name_entry.set_text(profile_name)
        mode_map = {"exact": 0, "appimage": 1, "dir_wild": 2}
        self._match_row.set_selected(mode_map.get(match_mode, 0))
        self._update_preview()

    def _on_exec_changed(self, _entry: Adw.EntryRow) -> None:
        path = self._exec_entry.get_text().strip()
        if path and not self._manual_name:
            self._name_entry.set_text(sanitize_profile_name(path))
        self._update_preview()

    def _on_name_changed(self, _entry: Adw.EntryRow) -> None:
        if self._name_entry.has_focus():
            self._manual_name = True
        self._update_preview()

    def _update_preview(self) -> None:
        exec_path = self._exec_entry.get_text().strip() or "/opt/example/my-app"
        prof_name = self._name_entry.get_text().strip() or sanitize_profile_name(exec_path)
        match_mode = ["exact", "appimage", "dir_wild"][self._match_row.get_selected()]
        tpl = ["unconfined_userns", "complain_minimal"][self._template_row.get_selected()]
        self._preview_tv.get_buffer().set_text(
            generate_userns_allow_profile(prof_name, exec_path, match_mode=match_mode, template=tpl)
        )
        sandbox = detect_chrome_sandbox_issue(exec_path) if os.path.isabs(exec_path) else None
        if sandbox:
            self._sandbox_banner.set_title(
                f"Found {sandbox} without root SUID permissions. Loading this AppArmor userns profile "
                "allows Chromium/Electron to use its unprivileged namespace sandbox cleanly."
            )
            self._sandbox_banner.set_revealed(True)
        else:
            self._sandbox_banner.set_revealed(False)

    def _on_apply(self, _btn: Gtk.Button) -> None:
        exec_path = self._exec_entry.get_text().strip()
        prof_name = self._name_entry.get_text().strip()
        if not exec_path or not os.path.isabs(exec_path):
            self._win.show_toast("Please enter or browse to an absolute executable path.")
            return
        if not is_valid_profile_filename(prof_name):
            self._win.show_toast("Invalid profile filename. Use letters, digits, '.', '_' or '-'.")
            return

        content = get_buffer_text(self._preview_tv)
        mode = "complain" if self._template_row.get_selected() == 1 else "enforce"
        self._apply_btn.set_sensitive(False)
        self._apply_btn.set_label("Applying…")

        def _done(res: dict[str, Any]) -> None:
            self._apply_btn.set_sensitive(True)
            self._apply_btn.set_label("Apply & Load Profile")
            if res.get("ok"):
                self._win.show_toast(res.get("message", f"Loaded '{prof_name}'."))
                self._win.refresh_all()
            elif not res.get("cancelled"):
                self._win.show_error_dialog("Failed to Load Profile", res.get("error", "Unknown error"))

        run_privileged("apply-profile", {"name": prof_name, "content": content, "mode": mode}, _done)

    def refresh(self) -> None:
        for row in self._managed_rows:
            self._managed_group.remove(row)
        self._managed_rows.clear()

        profiles = [
            p for p in list_profile_files() if p["is_managed"] or p["is_unconfined_tpl"]
        ]
        if not profiles:
            empty = Adw.ActionRow(
                title="No custom userns allow profiles found",
                subtitle="Profiles you create above will appear here for easy editing or removal.",
            )
            self._managed_group.add(empty)
            self._managed_rows.append(empty)
            return

        for prof in profiles:
            name = str(prof["filename"])
            tag = "Created by AppArmor Allow" if prof["is_managed"] else "System/Package UserNS Profile"
            row = Adw.ActionRow(
                title=GLib.markup_escape_text(name),
                subtitle=GLib.markup_escape_text(f"{prof['path']} • {tag}"),
            )
            edit_btn = Gtk.Button(label="Edit", valign=Gtk.Align.CENTER)
            edit_btn.connect("clicked", lambda _b, p=prof: self._edit_profile(p))
            row.add_suffix(edit_btn)

            reload_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Reload profile", valign=Gtk.Align.CENTER)
            reload_btn.connect("clicked", lambda _b, n=name: self._reload_profile(n))
            row.add_suffix(reload_btn)

            if prof["is_managed"]:
                del_btn = Gtk.Button(icon_name="user-trash-symbolic", tooltip_text="Remove profile", valign=Gtk.Align.CENTER)
                del_btn.add_css_class("destructive-action")
                del_btn.connect("clicked", lambda _b, n=name: self._confirm_remove(n))
                row.add_suffix(del_btn)

            self._managed_group.add(row)
            self._managed_rows.append(row)

    def _edit_profile(self, prof: dict[str, Any]) -> None:
        path = Path(str(prof["path"]))
        name = str(prof["filename"])
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self._win.show_error_dialog("Cannot Read Profile", str(exc))
            return

        def _save(new_text: str, cb: Callable[[dict[str, Any]], None]) -> None:
            def _after(res: dict[str, Any]) -> None:
                cb(res)
                if res.get("ok"):
                    self._win.refresh_all()

            run_privileged("apply-profile", {"name": name, "content": new_text, "mode": "enforce"}, _after)

        dlg = EditTextDialog(self._win, f"Edit Profile: {name}", str(path), text, _save)
        dlg.present(self._win)

    def _reload_profile(self, name: str) -> None:
        def _done(res: dict[str, Any]) -> None:
            if res.get("ok"):
                self._win.show_toast(res.get("message", f"Reloaded '{name}'."))
                self._win.refresh_all()
            elif not res.get("cancelled"):
                self._win.show_error_dialog("Reload Failed", res.get("error", "Unknown error"))

        run_privileged("set-mode", {"name": name, "mode": "reload"}, _done)

    def _confirm_remove(self, name: str) -> None:
        alert = Adw.AlertDialog(
            heading=f"Remove Profile '{name}'?",
            body=f"This will unload '{name}' from AppArmor and delete /etc/apparmor.d/{name}.",
        )
        alert.add_response("cancel", "Cancel")
        alert.add_response("remove", "Remove")
        alert.set_response_appearance("remove", Adw.ResponseAppearance.DESTRUCTIVE)
        alert.set_default_response("cancel")

        def _resp(_dlg: Adw.AlertDialog, resp: str) -> None:
            if resp == "remove":
                run_privileged(
                    "remove-profile",
                    {"name": name},
                    lambda r: (
                        self._win.show_toast(r.get("message", "Removed.")) if r.get("ok") else (
                            None if r.get("cancelled") else self._win.show_error_dialog("Remove Failed", r.get("error", ""))
                        ),
                        self._win.refresh_all() if r.get("ok") else None,
                    ),
                )

        alert.connect("response", _resp)
        alert.present(self._win)


class ProfilesView(Gtk.Box):
    """Tab 3: Manage existing /etc/apparmor.d/ profiles (Enforce / Complain / Disable / Local)."""

    def __init__(self, win: "MainWindow") -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._win = win
        self._profiles: list[dict[str, Any]] = []
        self._kernel_modes: dict[str, str] = {}

        controls = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        controls.set_margin_top(12)
        controls.set_margin_bottom(8)
        controls.set_margin_start(16)
        controls.set_margin_end(16)

        self._search = Gtk.SearchEntry(placeholder_text="Search profiles…", hexpand=True)
        self._search.connect("search-changed", lambda _e: self._render())
        controls.append(self._search)

        self._filter_dd = Gtk.DropDown.new_from_strings(["All", "Enforce", "Complain", "Unconfined", "Disabled"])
        self._filter_dd.connect("notify::selected", lambda *_a: self._render())
        controls.append(self._filter_dd)

        self._live_btn = Gtk.Button(label="Load Kernel Status (Admin)")
        self._live_btn.connect("clicked", self._load_kernel_status)
        controls.append(self._live_btn)
        self.append(controls)

        self._summary_lbl = Gtk.Label(xalign=0)
        self._summary_lbl.add_css_class("dim-label")
        self._summary_lbl.set_margin_start(18)
        self._summary_lbl.set_margin_bottom(6)
        self.append(self._summary_lbl)

        scrolled = Gtk.ScrolledWindow(vexpand=True)
        clamp = Adw.Clamp(maximum_size=920, tightening_threshold=600)
        clamp.set_margin_top(4)
        clamp.set_margin_bottom(18)
        clamp.set_margin_start(16)
        clamp.set_margin_end(16)
        self._listbox = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self._listbox.add_css_class("boxed-list")
        clamp.set_child(self._listbox)
        scrolled.set_child(clamp)
        self.append(scrolled)

    def refresh(self) -> None:
        self._profiles = list_profile_files()
        self._render()

    def _load_kernel_status(self, _btn: Gtk.Button) -> None:
        self._live_btn.set_sensitive(False)
        self._live_btn.set_label("Loading…")

        def _done(res: dict[str, Any]) -> None:
            self._live_btn.set_sensitive(True)
            self._live_btn.set_label("Refresh Kernel Status")
            if not res.get("ok"):
                if not res.get("cancelled"):
                    self._win.show_error_dialog("aa-status Failed", res.get("error", "Unknown error"))
                return
            status = res.get("status", {})
            profiles_dict = status.get("profiles", {})
            if isinstance(profiles_dict, dict):
                self._kernel_modes = dict(profiles_dict)
                procs = status.get("processes", {})
                self._summary_lbl.set_text(
                    f"Kernel loaded: {len(profiles_dict)} profiles • "
                    f"{len(procs) if isinstance(procs, dict) else 0} confined processes tracked"
                )
            self._render()

        run_privileged("status", {}, _done)

    def _render(self) -> None:
        while child := self._listbox.get_first_child():
            self._listbox.remove(child)

        query = self._search.get_text().strip().lower()
        filter_idx = self._filter_dd.get_selected()
        filter_map = {0: None, 1: "enforce", 2: "complain", 3: "unconfined", 4: "disabled"}
        want_mode = filter_map.get(filter_idx)

        if not self._kernel_modes:
            self._summary_lbl.set_text(
                f"{len(self._profiles)} profile files in /etc/apparmor.d/ (click 'Load Kernel Status' for live aa-status)"
            )

        shown = 0
        for prof in self._profiles:
            name = str(prof["filename"])
            mode = str(prof["disk_mode"])
            if want_mode and mode != want_mode:
                continue
            if query and query not in name.lower():
                continue

            subtitle = str(prof["path"])
            if name in self._kernel_modes:
                subtitle += f" • Kernel: {self._kernel_modes[name]}"

            row = Adw.ActionRow(
                title=GLib.markup_escape_text(name),
                subtitle=GLib.markup_escape_text(subtitle),
            )

            badge_css = {
                "enforce": "badge-enforce",
                "complain": "badge-complain",
                "disabled": "badge-disabled",
                "unconfined": "badge-unconfined",
            }.get(mode, "badge-other")
            row.add_suffix(make_badge(mode, badge_css))

            local_btn = Gtk.Button(label="Local Rules", valign=Gtk.Align.CENTER)
            local_btn.connect("clicked", lambda _b, n=name: self._edit_local(n))
            row.add_suffix(local_btn)

            if mode != "complain":
                comp_btn = Gtk.Button(label="Complain", valign=Gtk.Align.CENTER)
                comp_btn.connect("clicked", lambda _b, n=name: self._set_mode(n, "complain"))
                row.add_suffix(comp_btn)
            if mode != "enforce":
                enf_btn = Gtk.Button(label="Enforce", valign=Gtk.Align.CENTER)
                enf_btn.connect("clicked", lambda _b, n=name: self._set_mode(n, "enforce"))
                row.add_suffix(enf_btn)
            if mode != "disabled":
                dis_btn = Gtk.Button(label="Disable", valign=Gtk.Align.CENTER)
                dis_btn.connect("clicked", lambda _b, n=name: self._set_mode(n, "disable"))
                row.add_suffix(dis_btn)

            self._listbox.append(row)
            shown += 1

        if shown == 0:
            self._listbox.append(Adw.ActionRow(title="No matching profiles"))

    def _set_mode(self, name: str, mode: str) -> None:
        def _done(res: dict[str, Any]) -> None:
            if res.get("ok"):
                self._win.show_toast(res.get("message", f"Updated '{name}' to {mode}."))
                self._win.refresh_all()
            elif not res.get("cancelled"):
                self._win.show_error_dialog("Profile Update Failed", res.get("error", "Unknown error"))

        run_privileged("set-mode", {"name": name, "mode": mode}, _done)

    def _edit_local(self, name: str) -> None:
        local_file = LOCAL_DIR / name
        existing = ""
        if local_file.is_file():
            try:
                existing = local_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                existing = ""

        def _save(new_text: str, cb: Callable[[dict[str, Any]], None]) -> None:
            def _after(res: dict[str, Any]) -> None:
                cb(res)
                if res.get("ok"):
                    self._win.refresh_all()

            run_privileged("update-local-rule", {"name": name, "rule": new_text, "replace": True}, _after)

        dlg = EditTextDialog(
            self._win,
            f"Local Rules: {name}",
            f"Editing {local_file}. Add AppArmor allow lines (each ending with a comma) and save.",
            existing,
            _save,
        )
        dlg.present(self._win)


class SystemView(Gtk.ScrolledWindow):
    """Tab 4: Kernel AppArmor status and global sysctl toggles."""

    def __init__(self, win: "MainWindow") -> None:
        super().__init__(vexpand=True)
        self._win = win

        clamp = Adw.Clamp(maximum_size=860, tightening_threshold=600)
        clamp.set_margin_top(16)
        clamp.set_margin_bottom(24)
        clamp.set_margin_start(16)
        clamp.set_margin_end(16)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)

        status_group = Adw.PreferencesGroup(title="Kernel &amp; AppArmor Status")
        self._enabled_row = Adw.ActionRow(title="AppArmor Kernel Module", subtitle="Checking…")
        self._abi_row = Adw.ActionRow(title="Latest Policy ABI", subtitle="Checking…")
        status_group.add(self._enabled_row)
        status_group.add(self._abi_row)
        root.append(status_group)

        sysctl_group = Adw.PreferencesGroup(
            title="Ubuntu Unprivileged User Namespace Controls",
            description=(
                "Per-app profiles (in 'Denials' or 'Allow App') are recommended because they keep "
                "global protection intact. Use these system-wide toggles only if you prefer allowing "
                "all apps globally."
            ),
        )

        self._persist_switch = Adw.SwitchRow(
            title="Persist Changes Across Reboots",
            subtitle="Writes setting to /etc/sysctl.d/99-apparmor-allow.conf",
            active=True,
        )
        sysctl_group.add(self._persist_switch)

        self._userns_row = Adw.ActionRow(
            title="kernel.apparmor_restrict_unprivileged_userns",
            subtitle="Loading…",
        )
        self._userns_btn = Gtk.Button(label="Toggle", valign=Gtk.Align.CENTER)
        self._userns_btn.connect("clicked", lambda _b: self._toggle_sysctl("userns"))
        self._userns_row.add_suffix(self._userns_btn)
        sysctl_group.add(self._userns_row)

        self._unconfined_row = Adw.ActionRow(
            title="kernel.apparmor_restrict_unprivileged_unconfined",
            subtitle="Loading…",
        )
        self._unconfined_btn = Gtk.Button(label="Toggle", valign=Gtk.Align.CENTER)
        self._unconfined_btn.connect("clicked", lambda _b: self._toggle_sysctl("unconfined"))
        self._unconfined_row.add_suffix(self._unconfined_btn)
        sysctl_group.add(self._unconfined_row)
        root.append(sysctl_group)

        guide_group = Adw.PreferencesGroup(title="Common AppArmor Problems Solved Here")
        guide_items = [
            (
                "Electron / Chromium / AppImage crashes on launch (SUID sandbox or userns denied)",
                "Go to 'Denials' or 'Allow App', pick the executable, and apply an 'Allow User Namespaces' profile.",
            ),
            (
                "Existing system app or FUSE mount blocked (e.g., fusermount3 capability/mount denied)",
                "Click 'Allow / Fix…' on the denial row to add a local rule or switch that profile to Complain mode.",
            ),
            (
                "Need temporary global compatibility for many tools at once",
                "Set kernel.apparmor_restrict_unprivileged_userns to 0 above (re-enable anytime).",
            ),
        ]
        for title, sub in guide_items:
            r = Adw.ActionRow(title=title, subtitle=sub)
            r.set_subtitle_lines(3)
            guide_group.add(r)
        root.append(guide_group)

        clamp.set_child(root)
        self.set_child(clamp)
        self._current_values: dict[str, str] = {}

    def refresh(self) -> None:
        st = read_system_status()
        self._enabled_row.set_subtitle(st["apparmor_enabled"].upper())
        self._abi_row.set_subtitle(f"abi/{st['abi']}")

        userns_val = st["restrict_unprivileged_userns"]
        unconf_val = st["restrict_unprivileged_unconfined"]
        self._current_values = {"userns": userns_val, "unconfined": unconf_val}

        if userns_val == "1":
            self._userns_row.set_subtitle("Current value: 1 (Restricted — blocks unprofiled apps from userns)")
            self._userns_btn.set_label("Allow Globally (0)")
            self._userns_btn.set_sensitive(True)
        elif userns_val == "0":
            self._userns_row.set_subtitle("Current value: 0 (Allowed globally — restriction disabled)")
            self._userns_btn.set_label("Re-enable Restriction (1)")
            self._userns_btn.set_sensitive(True)
        else:
            self._userns_row.set_subtitle(f"Current value: {userns_val}")
            self._userns_btn.set_sensitive(False)

        if unconf_val == "1":
            self._unconfined_row.set_subtitle("Current value: 1 (Restricted)")
            self._unconfined_btn.set_label("Set to 0")
            self._unconfined_btn.set_sensitive(True)
        elif unconf_val == "0":
            self._unconfined_row.set_subtitle("Current value: 0 (Allowed)")
            self._unconfined_btn.set_label("Set to 1")
            self._unconfined_btn.set_sensitive(True)
        else:
            self._unconfined_row.set_subtitle(f"Current value: {unconf_val}")
            self._unconfined_btn.set_sensitive(False)

    def _toggle_sysctl(self, which: str) -> None:
        cur = self._current_values.get(which, "1")
        new_val = "0" if cur == "1" else "1"
        key = SYSCTL_KEYS[which]
        persist = self._persist_switch.get_active()

        def _apply() -> None:
            run_privileged(
                "set-sysctl",
                {"key": key, "value": new_val, "persist": persist},
                lambda res: (
                    self._win.show_toast(res.get("message", "Updated sysctl."))
                    if res.get("ok")
                    else (
                        None
                        if res.get("cancelled")
                        else self._win.show_error_dialog("sysctl Failed", res.get("error", "Unknown error"))
                    ),
                    self._win.refresh_all() if res.get("ok") else None,
                ),
            )

        if new_val == "0":
            alert = Adw.AlertDialog(
                heading=f"Disable {key}?",
                body=(
                    "Setting this to 0 relaxes AppArmor's kernel restriction for ALL unprivileged "
                    "processes instead of only specific apps. Proceed?"
                ),
            )
            alert.add_response("cancel", "Cancel")
            alert.add_response("proceed", "Set to 0")
            alert.set_response_appearance("proceed", Adw.ResponseAppearance.SUGGESTED)
            alert.connect("response", lambda _d, r: _apply() if r == "proceed" else None)
            alert.present(self._win)
        else:
            _apply()


class AiCliToolsView(Gtk.Box):
    """Tab 2: Discover and allow installed AI tools, CLI tools, and AppImages."""

    def __init__(self, win: "MainWindow") -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._win = win
        self._tools: list[DiscoveredTool] = []
        self._checks: dict[str, tuple[Gtk.CheckButton, DiscoveredTool]] = {}

        # Top quick-resolve bar for any CLI command or custom path
        quick_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        quick_box.set_margin_top(12)
        quick_box.set_margin_bottom(6)
        quick_box.set_margin_start(16)
        quick_box.set_margin_end(16)

        self._cmd_entry = Gtk.Entry(
            placeholder_text="Type any CLI tool or path (e.g. agy, claude, gemini, codex, ollama, /opt/...)…",
            hexpand=True,
        )
        self._cmd_entry.connect("activate", lambda _e: self._on_quick_resolve())
        quick_box.append(self._cmd_entry)

        resolve_btn = Gtk.Button(label="Resolve & Allow…")
        resolve_btn.add_css_class("suggested-action")
        resolve_btn.connect("clicked", lambda _b: self._on_quick_resolve())
        quick_box.append(resolve_btn)
        self.append(quick_box)

        # Filter & batch-allow bar
        controls = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        controls.set_margin_top(4)
        controls.set_margin_bottom(8)
        controls.set_margin_start(16)
        controls.set_margin_end(16)

        self._search = Gtk.SearchEntry(placeholder_text="Filter discovered tools…", hexpand=True)
        self._search.connect("search-changed", lambda _e: self._render())
        controls.append(self._search)

        self._cat_dd = Gtk.DropDown.new_from_strings(
            ["AI & User CLI Tools", "AI Tools Only", "All Tools & Desktop Apps"]
        )
        self._cat_dd.connect("notify::selected", lambda *_a: self._render())
        controls.append(self._cat_dd)

        select_btn = Gtk.Button(label="Select Unallowed")
        select_btn.connect("clicked", self._select_all_unallowed)
        controls.append(select_btn)

        self._batch_btn = Gtk.Button(label="Allow Selected (0)", sensitive=False)
        self._batch_btn.add_css_class("suggested-action")
        self._batch_btn.connect("clicked", self._on_allow_selected)
        controls.append(self._batch_btn)

        refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Rescan installed tools")
        refresh_btn.connect("clicked", lambda _b: self.refresh())
        controls.append(refresh_btn)
        self.append(controls)

        self._summary_lbl = Gtk.Label(xalign=0)
        self._summary_lbl.add_css_class("dim-label")
        self._summary_lbl.set_margin_start(18)
        self._summary_lbl.set_margin_bottom(6)
        self.append(self._summary_lbl)

        self._stack = Gtk.Stack(vexpand=True)
        self._empty_page = Adw.StatusPage(
            icon_name="utilities-terminal-symbolic",
            title="No Matching Tools Found",
            description="Type any command name or executable path above to create an AppArmor allow profile.",
        )
        self._stack.add_named(self._empty_page, "empty")

        scrolled = Gtk.ScrolledWindow(vexpand=True)
        clamp = Adw.Clamp(maximum_size=940, tightening_threshold=600)
        clamp.set_margin_top(4)
        clamp.set_margin_bottom(18)
        clamp.set_margin_start(16)
        clamp.set_margin_end(16)
        self._listbox = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self._listbox.add_css_class("boxed-list")
        clamp.set_child(self._listbox)
        scrolled.set_child(clamp)
        self._stack.add_named(scrolled, "list")
        self.append(self._stack)

    def refresh(self) -> None:
        run_in_background(discover_ai_and_cli_tools, self._on_tools_loaded)

    def _on_tools_loaded(self, tools: list[DiscoveredTool]) -> None:
        self._tools = tools
        self._render()

    def _render(self) -> None:
        while child := self._listbox.get_first_child():
            self._listbox.remove(child)
        self._checks.clear()

        query = self._search.get_text().strip().lower()
        mode_idx = self._cat_dd.get_selected()

        filtered: list[DiscoveredTool] = []
        for tool in self._tools:
            if mode_idx == 1 and tool.category != "ai":
                continue
            if mode_idx == 0 and tool.category not in {"ai", "cli"}:
                continue
            if query:
                hay = f"{tool.name} {tool.exec_path} {tool.real_path} {tool.profile_name}".lower()
                if query not in hay:
                    continue
            filtered.append(tool)

        ai_count = sum(1 for t in self._tools if t.category == "ai")
        cli_count = sum(1 for t in self._tools if t.category == "cli")
        allowed_count = sum(1 for t in self._tools if t.category in {"ai", "cli"} and t.already_allowed)
        self._summary_lbl.set_text(
            f"Detected {ai_count} AI tool(s), {cli_count} user CLI tool(s) ({allowed_count} already allowed)"
        )

        if not filtered:
            self._stack.set_visible_child_name("empty")
            self._update_batch_button()
            return

        self._stack.set_visible_child_name("list")
        for tool in filtered[:150]:
            self._listbox.append(self._build_tool_row(tool))
        self._update_batch_button()

    def _build_tool_row(self, tool: DiscoveredTool) -> Adw.ActionRow:
        sub_parts = [tool.target_exec_for_profile]
        if tool.real_path != tool.exec_path and tool.binary_kind != "appimage":
            sub_parts.append(f"via {tool.exec_path}")
        if tool.binary_kind == "script":
            sub_parts.append(f"Script ({tool.interpreter or 'shell'}) — profile also useful for runtime")
        elif tool.binary_kind == "appimage":
            sub_parts.append("AppImage (+ /tmp/.mount_* match)")
        else:
            sub_parts.append("Native binary")
        if tool.already_allowed and tool.covered_by_profile:
            sub_parts.append(f"Profile: {tool.covered_by_profile}")

        row = Adw.ActionRow(
            title=GLib.markup_escape_text(tool.name),
            subtitle=GLib.markup_escape_text(" • ".join(sub_parts)),
        )

        chk = Gtk.CheckButton(valign=Gtk.Align.CENTER)
        chk.set_active(False)
        chk.connect("toggled", lambda _c: self._update_batch_button())
        row.add_prefix(chk)
        self._checks[tool.target_exec_for_profile] = (chk, tool)

        if tool.category == "ai":
            row.add_suffix(make_badge("AI Tool", "badge-ai"))
        elif tool.category == "cli":
            row.add_suffix(make_badge("CLI Tool", "badge-cli"))
        else:
            row.add_suffix(make_badge("Desktop App", "badge-other"))

        if tool.already_allowed:
            row.add_suffix(make_badge("Allowed", "badge-enforce"))

        preview_btn = Gtk.Button(label="Preview…", valign=Gtk.Align.CENTER)
        preview_btn.connect("clicked", lambda _b, t=tool: self._preview_tool(t))
        row.add_suffix(preview_btn)

        allow_btn = Gtk.Button(
            label="Re-apply" if tool.already_allowed else "Allow",
            valign=Gtk.Align.CENTER,
        )
        if not tool.already_allowed:
            allow_btn.add_css_class("suggested-action")
        allow_btn.connect("clicked", lambda _b, t=tool: self._allow_single_tool(t))
        row.add_suffix(allow_btn)
        return row

    def _select_all_unallowed(self, _btn: Gtk.Button) -> None:
        for chk, tool in self._checks.values():
            chk.set_active(not tool.already_allowed)
        self._update_batch_button()

    def _update_batch_button(self) -> None:
        count = sum(1 for chk, _t in self._checks.values() if chk.get_active())
        self._batch_btn.set_label(f"Allow Selected ({count})")
        self._batch_btn.set_sensitive(count > 0)

    def _build_profile_payload(self, tool: DiscoveredTool) -> dict[str, str]:
        prof_name = tool.profile_name or sanitize_profile_name(tool.target_exec_for_profile)
        if not is_valid_profile_filename(prof_name):
            prof_name = sanitize_profile_name(tool.name)
        content = generate_userns_allow_profile(
            prof_name,
            tool.target_exec_for_profile,
            match_mode=tool.match_mode,
            template="unconfined_userns",
        )
        return {"name": prof_name, "content": content, "mode": "enforce"}

    def _allow_single_tool(self, tool: DiscoveredTool) -> None:
        payload = self._build_profile_payload(tool)

        def _done(res: dict[str, Any]) -> None:
            if res.get("ok"):
                self._win.show_toast(res.get("message", f"Allowed {tool.name}."))
                self._win.refresh_all()
            elif not res.get("cancelled"):
                self._win.show_error_dialog("Failed to Allow Tool", res.get("error", "Unknown error"))

        run_privileged("apply-profile", payload, _done)

    def _on_allow_selected(self, _btn: Gtk.Button) -> None:
        selected = [tool for chk, tool in self._checks.values() if chk.get_active()]
        if not selected:
            return
        payloads = [self._build_profile_payload(t) for t in selected]
        self._batch_btn.set_sensitive(False)
        self._batch_btn.set_label("Applying…")

        def _done(res: dict[str, Any]) -> None:
            self._update_batch_button()
            if res.get("ok"):
                self._win.show_toast(res.get("message", f"Allowed {len(payloads)} tool(s)."))
                self._win.refresh_all()
            elif not res.get("cancelled"):
                self._win.show_error_dialog("Batch Allow Failed", res.get("error", "Unknown error"))

        run_privileged("apply-profiles-batch", {"profiles": payloads}, _done)

    def _preview_tool(self, tool: DiscoveredTool) -> None:
        self._win.prefill_allow_app(
            exec_path=tool.target_exec_for_profile,
            profile_name=tool.profile_name,
            match_mode=tool.match_mode,
        )

    def _on_quick_resolve(self) -> None:
        raw = self._cmd_entry.get_text().strip()
        if not raw:
            self._win.show_toast("Enter a command name (like claude or agy) or full executable path.")
            return
        tool = resolve_command_or_path(raw)
        if not tool:
            self._win.show_error_dialog(
                "Command Not Found",
                f"Could not find '{raw}' in PATH, ~/.local/bin, /usr/local/bin, ~/.nvm, ~/.bun, or ~/.cargo/bin.\n\n"
                "You can also browse directly for the file in the 'Allow App' tab.",
            )
            return
        self._preview_tool(tool)


class MainWindow(Adw.ApplicationWindow):
    """Main application window with ViewSwitcher across 5 views."""

    def __init__(self, app: Adw.Application) -> None:
        super().__init__(application=app, title=APP_NAME, default_width=1020, default_height=720)

        self._toast_overlay = Adw.ToastOverlay()
        toolbar_view = Adw.ToolbarView()

        header = Adw.HeaderBar()
        self._stack = Adw.ViewStack()
        switcher = Adw.ViewSwitcher(stack=self._stack, policy=Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(switcher)

        about_btn = Gtk.Button(icon_name="help-about-symbolic", tooltip_text="About AppArmor Allow")
        about_btn.connect("clicked", self._show_about)
        header.pack_end(about_btn)

        toolbar_view.add_top_bar(header)

        self._denials_view = DenialsView(self)
        self._ai_cli_view = AiCliToolsView(self)
        self._allow_view = AllowAppView(self)
        self._profiles_view = ProfilesView(self)
        self._system_view = SystemView(self)

        p1 = self._stack.add_titled_with_icon(self._denials_view, "denials", "Denials", "dialog-warning-symbolic")
        p2 = self._stack.add_titled_with_icon(self._ai_cli_view, "ai_cli", "AI & CLI", "utilities-terminal-symbolic")
        p3 = self._stack.add_titled_with_icon(self._allow_view, "allow", "Allow App", "list-add-symbolic")
        p4 = self._stack.add_titled_with_icon(self._profiles_view, "profiles", "Profiles", "security-medium-symbolic")
        p5 = self._stack.add_titled_with_icon(self._system_view, "system", "System", "emblem-system-symbolic")
        _ = (p1, p2, p3, p4, p5)

        toolbar_view.set_content(self._stack)
        self._toast_overlay.set_child(toolbar_view)
        self.set_content(self._toast_overlay)

        self.refresh_all()

    def switch_to_tab(self, name: str) -> None:
        self._stack.set_visible_child_name(name)

    def prefill_allow_app(self, exec_path: str, profile_name: str = "", match_mode: str = "exact") -> None:
        self._allow_view.prefill(exec_path=exec_path, profile_name=profile_name, match_mode=match_mode)
        self.switch_to_tab("allow")

    def refresh_all(self) -> None:
        self._denials_view.refresh()
        self._ai_cli_view.refresh()
        self._allow_view.refresh()
        self._profiles_view.refresh()
        self._system_view.refresh()

    def show_toast(self, message: str) -> None:
        toast = Adw.Toast(title=message, timeout=4)
        self._toast_overlay.add_toast(toast)

    def show_error_dialog(self, title: str, message: str) -> None:
        alert = Adw.AlertDialog(heading=title, body=message)
        alert.add_response("ok", "OK")
        alert.set_default_response("ok")
        alert.present(self)

    def _show_about(self, _btn: Gtk.Button) -> None:
        about = Adw.AboutDialog(
            application_name=APP_NAME,
            application_icon="apparmor-allow",
            version=__version__,
            comments=(
                "Ubuntu GUI utility to inspect AppArmor denials, create safe per-app user-namespace "
                "allow profiles, and manage AppArmor profile modes."
            ),
        )
        about.present(self)


class AppArmorAllowApp(Adw.Application):
    def __init__(self) -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.FLAGS_NONE)

    def do_activate(self) -> None:
        provider = Gtk.CssProvider()
        provider.load_from_data(CSS_DATA.encode("utf-8"))
        display = Gdk.Display.get_default()
        if display:
            Gtk.StyleContext.add_provider_for_display(
                display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )

        win = self.get_active_window()
        if not win:
            win = MainWindow(self)
        win.present()


def main() -> int:
    app = AppArmorAllowApp()
    return app.run(None)
