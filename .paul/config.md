# Project Config

**Project:** laws
**Created:** 2026-12-23

## Mode

```yaml
mode: standard
```

## Project Settings

```yaml
project:
  name: laws
  version: 0.0.0
```

## Preferences

```yaml
preferences:
  auto_commit: true             # owner, 2026-12-26 via /paul-config
  verbose_output: false
  debt_store: true
  learnings: false
  parallel_agents: true
  unattended: false
  reflect: none
```

## Hungry

Read by `paul-hungry` (workflows/hungry.md). Fixed for a whole run; a missing key reads as the default.

```yaml
hungry:
  scan: ""                    # "" = last-mile edge_scan.py when installed
  wait_timeout: 1             # minutes to wait on one busy-soon claim before dropping it as busy-long
  policy:                     # operation tiers, checked before a unit is claimed
    safe: [local-edit, local-build, local-test, commit]
    ask: [push, deploy, publish, send-message, payment, secret-change, shared-store-write]
```

No standing go for push or deploy. Every `ask` operation parks with an ASK line.

---

*Config created: 2026-12-23*
