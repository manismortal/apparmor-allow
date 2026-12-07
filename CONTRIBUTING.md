# Contributing to AppArmor Allow

Thank you for helping make Ubuntu AppArmor management simpler and safer!

## Local Development Setup

Requirements on Ubuntu 24.04+ / 26.04+:

```bash
sudo apt install python3 python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 policykit-1
```

Clone and run directly from source:

```bash
git clone https://github.com/manismortal/apparmor-allow.git
cd apparmor-allow
python3 main.py
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Code Guidelines

- Keep `apparmor_allow/helper.py` standalone with zero relative imports so `pkexec /usr/bin/python3 /path/to/helper.py ...` works reliably without `PYTHONPATH`.
- Never use `shell=True` in subprocess calls.
- Escape dynamic text passed to Libadwaita Pango-markup properties (`Adw.PreferencesGroup`, `Adw.ActionRow`, `Adw.ExpanderRow`) with `GLib.markup_escape_text(...)`.
- Add unit tests in `tests/` for any new parsing, rule-generation, or validation behavior.

## Pull Requests

1. Fork the repo and create a descriptive branch (`feat/my-improvement` or `fix/issue-123`).
2. Run `python3 -m unittest discover -s tests -v` and confirm all tests pass.
3. Open a pull request describing the change and Ubuntu version tested.
