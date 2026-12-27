# STATUS — SigmaOS-permission-manager

## State

**Beta** — working policy parser + evaluator + CLI; 15 tests green.

## Implemented

- Line-based policy format: `<subject> <action> <path-glob> <effect>`,
  `#` comments, `default allow|deny` directive
- Subjects: `user:`/`uid:`/`group:`/`gid:`/`*`/bare-name
- Actions: read/write/exec/delete/all (`all` covers all)
- Glob path matching (`*` crosses `/`, `?` single char — documented)
- Last-match-wins evaluation; missing policy file → deny-all
- `check` (exit 0/1/2), `explain` (matching rules + decider),
  `rules`, `status`, `doctor`
- Identity resolution via `id(1)`; `--uid/--gid` for name-free checks

## Verification

- `cargo test`: 15 tests green — parse errors with line numbers,
  last-match-wins, subject variants, glob semantics, deny-all default,
  CLI exit codes
- `cargo clippy --all-targets --all-features -- -D warnings`: clean
- `cargo fmt --check`: clean
- Live: `check` allow/deny paths + `explain` + `rules` verified against
  a fixture policy for the real user

## Known limitations

- No enforcement (policy engine only)
- `group:` rules need name context (`id`-resolved); `--uid` can't match
- No audit logging

## Next milestones

- Optional `audit` subcommand journaling decisions
- `.policy.d/*.conf` drop-in directory support
- Integration hook for SigmaOS file-manager / installer pre-flight checks
