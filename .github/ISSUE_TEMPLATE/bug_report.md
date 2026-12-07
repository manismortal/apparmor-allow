---
name: Bug report
about: Report an issue or AppArmor denial case not handled properly
title: "[Bug] "
labels: bug
assignees: ""
---

**Describe the bug**
A clear description of what happened vs. what you expected.

**Environment (please complete):**
- Ubuntu version (`lsb_release -a`):
- Kernel AppArmor sysctl (`sysctl kernel.apparmor_restrict_unprivileged_userns`):
- AppArmor Allow version / install method (`.deb` / `install.sh` / source):

**Relevant AppArmor denial log (if applicable)**
```text
# Output of: journalctl -k -g 'apparmor="DENIED"' -n 10 --no-pager
```

**Steps to reproduce**
1. Open AppArmor Allow
2. Go to '...'
3. Click '...'
4. See error
