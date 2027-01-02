# SigmaOS-permission-manager

Permission policy engine — allow/deny rules from policy file with exit-code contract

**Status:** Beta · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `permission-policy`, `rule-engine`, `path-glob`, `allow-deny`
- **Depends on:** none declared
- **Test evidence:** `cargo test: 15 tests green (unit + CLI); clippy -D warnings clean`
- **Next milestone:** Audit logging; drop-in dirs; enforcement hooks

## Overview

File permission **policy engine** for SigmaOS — a polkit-inspired rule
engine mapping subjects to actions on path patterns. Pure evaluation,
no enforcement sandbox: callers (file managers, installers, daemons)
consult it before acting.

## Policy format

`/etc/sigmaos/permissions.policy` (override: `--policy` or
`$SIGMAOS_PERMISSION_POLICY`), one rule per line:

```text
default deny                          # optional fallthrough
user:alice      write  /home/alice/*   allow
group:wheel     read   /etc/sigmaos/*  allow
uid:0           exec   /usr/local/bin/* allow
*               delete /etc/*          deny
```

- Subject: `user:<name>`, `uid:<n>`, `group:<name>`, `gid:<n>`, `*`,
  or a bare username
- Action: `read|write|exec|delete|all` (`all` covers every action)
- Path: glob — `*` matches any run (including `/`), `?` one char;
  a bare path matches exactly
- **Last matching rule wins**; unmatched → `default` (policy file may
  set `default allow|deny`; a *missing* policy file is deny-all)

## Usage

```sh
sigmaos-permission-manager check read /home/alice/doc.txt \
    --user alice --policy /etc/sigmaos/permissions.policy
# → "allow (rule line 2)", exit 0  (deny → exit 1, error → exit 2)

sigmaos-permission-manager explain write /etc/hosts --uid 0
sigmaos-permission-manager rules [--policy FILE]
sigmaos-permission-manager status
sigmaos-permission-manager doctor
```

Subject resolution delegates to `id(1)` for `--user`; `--uid/--gid`
skip name resolution entirely.

## Library

```rust
let pol = pm::load_policy(Path::new("/etc/sigmaos/permissions.policy"))?;
let d = pm::evaluate(&pol, &ctx, pm::Action::Write, "/etc/app.conf");
if !d.is_allowed() { /* refuse */ }
```

## Development

```sh
cargo build && cargo test          # 15 tests: unit + CLI
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

## Known limitations

- **Evaluation only** — does not chmod/setfacl/LSM-enforce; enforcement
  is the caller's job.
- Group *names* in rules need the subject context to carry group names
  (populated via `id` for `--user`/current-user checks); `--uid` alone
  can't match `group:` rules.
- `*` crosses `/` (documented) — use explicit patterns for tight scopes.
- No per-process audit log; pair with SigmaOS-transaction-manager or a
  daemon for journaling.

## See Above

- Policy file convention: `/etc/sigmaos/permissions.policy`
- polkit-inspired design (Debian polkit), SigmaOS-native rule syntax.

## See Also

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-permission-manager)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
