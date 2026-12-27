//! permission-manager — file permission policy engine for SigmaOS.
//!
//! A polkit-inspired rule engine: declarative policies map subjects
//! (users/groups) to actions on path patterns with allow/deny effects.
//! Evaluation is pure and side-effect free; enforcement is left to the
//! caller (this is a *policy* engine, not a sandbox).
//!
//! # Policy format
//!
//! One rule per line, `#` comments and blank lines ignored:
//!
//! ```text
//! <subject> <action> <path-pattern> <allow|deny>
//! user:alice      write  /home/alice/docs/*        allow
//! group:wheel     read   /etc/sigmaos/*            allow
//! *               delete /etc/*                    deny
//! ```
//!
//! - Subject: `user:<name>`, `uid:<n>`, `group:<name>|gid:<n>`, `*`
//! - Action: `read|write|exec|delete|all`
//! - Path pattern: `*` matches everything; `*` and `?` glob within a
//!   pattern (`/etc/*`, `/var/tmp/?`). Bare `/path` matches exactly.
//! - Effect: `allow` or `deny`.
//!
//! **Last matching rule wins.** If no rule matches, the policy's
//! `default` (`allow` unless configured `deny`) decides.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;
use std::path::Path;

/// Actions a rule can govern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Read a file or directory.
    Read,
    /// Write/modify a file or directory.
    Write,
    /// Execute a file.
    Exec,
    /// Delete/unlink a file or directory.
    Delete,
    /// Matches every action.
    All,
}

impl Action {
    /// Parse an action name (`all`, `read`, `write`, `exec`, `delete`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            "exec" => Some(Self::Exec),
            "delete" => Some(Self::Delete),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    /// Whether this rule action covers the requested action.
    fn covers(self, other: Action) -> bool {
        self == Action::All || self == other
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Exec => "exec",
            Self::Delete => "delete",
            Self::All => "all",
        })
    }
}

/// Who a rule applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// Every subject.
    Any,
    /// Numeric uid.
    Uid(u32),
    /// Numeric gid (matches if the subject is a member).
    Gid(u32),
    /// Group name (resolved to gids by the caller at check time).
    Group(String),
    /// User name.
    User(String),
}

impl Subject {
    fn parse(s: &str) -> Option<Self> {
        if s == "*" {
            return Some(Self::Any);
        }
        if let Some(rest) = s.strip_prefix("uid:") {
            return rest.parse().ok().map(Self::Uid);
        }
        if let Some(rest) = s.strip_prefix("gid:") {
            return rest.parse().ok().map(Self::Gid);
        }
        if let Some(rest) = s.strip_prefix("group:") {
            return Some(Self::Group(rest.to_string()));
        }
        if let Some(rest) = s.strip_prefix("user:") {
            return Some(Self::User(rest.to_string()));
        }
        // Bare token: treat as username.
        Some(Self::User(s.to_string()))
    }

    /// Does this matcher match the concrete context?
    fn matches(&self, ctx: &SubjectCtx) -> bool {
        match self {
            Self::Any => true,
            Self::Uid(u) => ctx.uids.contains(u),
            Self::Gid(g) => ctx.gids.contains(g),
            Self::Group(name) => ctx.groups.iter().any(|g| g == name),
            Self::User(name) => ctx.user.as_deref() == Some(name.as_str()),
        }
    }
}

/// Concrete identity a check runs as.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectCtx {
    /// Login name, if known.
    pub user: Option<String>,
    /// Effective + supplementary uids.
    pub uids: Vec<u32>,
    /// Effective + supplementary gids.
    pub gids: Vec<u32>,
    /// Supplementary group names.
    pub groups: Vec<String>,
}

impl SubjectCtx {
    /// Context for uid/gid numbers only (no names).
    pub fn ids(uids: Vec<u32>, gids: Vec<u32>) -> Self {
        Self {
            user: None,
            uids,
            gids,
            groups: Vec::new(),
        }
    }
}

/// Allow or deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Permit the operation.
    Allow,
    /// Refuse the operation.
    Deny,
}

impl Effect {
    fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

impl fmt::Display for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        })
    }
}

/// One policy rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Subject matcher.
    pub subject: Subject,
    /// Action governed.
    pub action: Action,
    /// Path glob pattern.
    pub path: String,
    /// Effect when matched.
    pub effect: Effect,
    /// 1-based source line number.
    pub line: usize,
}

/// A parsed policy.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Rules in file order; later rules override earlier ones.
    pub rules: Vec<Rule>,
    /// Effect when nothing matches.
    pub default: Effect,
}

/// Policy parse errors.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// A line could not be parsed.
    #[error("line {line}: {reason}")]
    Parse {
        /// 1-based line number.
        line: usize,
        /// What went wrong.
        reason: String,
    },
}

fn tokenize(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

/// Parse a policy from text.
///
/// A `default allow|deny` directive may appear once anywhere and sets
/// the fallthrough effect (default: `allow` for backward-friendly
/// evaluation; pass `default_policy()` for a restrictive default).
pub fn parse_policy(text: &str) -> Result<Policy, PolicyError> {
    let mut rules = Vec::new();
    let mut default = Effect::Allow;
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let toks = tokenize(line);
        if toks.len() == 2 && toks[0] == "default" {
            default = Effect::parse(toks[1]).ok_or_else(|| PolicyError::Parse {
                line: line_no,
                reason: format!("bad default effect '{}'", toks[1]),
            })?;
            continue;
        }
        if toks.len() != 4 {
            return Err(PolicyError::Parse {
                line: line_no,
                reason: format!("expected 4 fields, got {}", toks.len()),
            });
        }
        let subject = Subject::parse(toks[0]).ok_or_else(|| PolicyError::Parse {
            line: line_no,
            reason: format!("bad subject '{}'", toks[0]),
        })?;
        let action = Action::parse(toks[1]).ok_or_else(|| PolicyError::Parse {
            line: line_no,
            reason: format!("bad action '{}'", toks[1]),
        })?;
        let effect = Effect::parse(toks[3]).ok_or_else(|| PolicyError::Parse {
            line: line_no,
            reason: format!("bad effect '{}'", toks[3]),
        })?;
        rules.push(Rule {
            subject,
            action,
            path: toks[2].to_string(),
            effect,
            line: line_no,
        });
    }
    Ok(Policy { rules, default })
}

/// A restrictive default policy: deny everything unless allowed.
pub fn default_deny_policy() -> Policy {
    Policy {
        rules: Vec::new(),
        default: Effect::Deny,
    }
}

/// The outcome of evaluating a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Permitted — carries the deciding rule line (0 = policy default).
    Allow {
        /// Rule line that decided, or 0 for the default.
        rule_line: usize,
    },
    /// Refused — carries the deciding rule line (0 = policy default).
    Deny {
        /// Rule line that decided, or 0 for the default.
        rule_line: usize,
    },
}

impl Decision {
    /// Whether the decision permits the operation.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Glob match supporting `*` (any run) and `?` (single char).
/// `*` does not cross `/` unless the pattern segment contains it —
/// for simplicity `*` matches any chars including `/` (documented).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    fn inner(p: &[u8], t: &[u8]) -> bool {
        if p.is_empty() {
            return t.is_empty();
        }
        match p[0] {
            b'*' => {
                // Collapse consecutive stars.
                let mut i = 0;
                while i < p.len() && p[i] == b'*' {
                    i += 1;
                }
                (0..=t.len()).any(|k| inner(&p[i..], &t[k..]))
            }
            b'?' => !t.is_empty() && inner(&p[1..], &t[1..]),
            c => !t.is_empty() && t[0] == c && inner(&p[1..], &t[1..]),
        }
    }
    inner(pattern.as_bytes(), text.as_bytes())
}

/// Evaluate `action` on `path` for `ctx` under `policy`.
/// Last matching rule wins; unmatched falls through to `policy.default`.
pub fn evaluate(policy: &Policy, ctx: &SubjectCtx, action: Action, path: &str) -> Decision {
    let mut decided: Option<Effect> = None;
    let mut line = 0;
    for rule in &policy.rules {
        if !rule.action.covers(action) {
            continue;
        }
        if !rule.subject.matches(ctx) {
            continue;
        }
        if !glob_match(&rule.path, path) {
            continue;
        }
        decided = Some(rule.effect);
        line = rule.line;
    }
    match decided.unwrap_or(policy.default) {
        Effect::Allow => Decision::Allow { rule_line: line },
        Effect::Deny => Decision::Deny { rule_line: line },
    }
}

/// Explain which rules matched during evaluation (for `explain` cmd).
pub fn matching_rules<'a>(
    policy: &'a Policy,
    ctx: &SubjectCtx,
    action: Action,
    path: &str,
) -> Vec<&'a Rule> {
    policy
        .rules
        .iter()
        .filter(|r| r.action.covers(action) && r.subject.matches(ctx) && glob_match(&r.path, path))
        .collect()
}

/// Load policy from `path`, or return the built-in restrictive default
/// when the file does not exist.
pub fn load_policy(path: &Path) -> Result<Policy, PolicyError> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_policy(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(default_deny_policy()),
        Err(e) => Err(PolicyError::Parse {
            line: 0,
            reason: format!("cannot read {}: {e}", path.display()),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> SubjectCtx {
        SubjectCtx {
            user: Some("alice".into()),
            uids: vec![1000],
            gids: vec![1000, 27],
            groups: vec!["wheel".into()],
        }
    }

    #[test]
    fn parse_basic_rules() {
        let p = parse_policy(
            "# comment\nuser:alice write /home/alice/* allow\ngroup:wheel read /etc/* allow\n",
        )
        .unwrap();
        assert_eq!(p.rules.len(), 2);
        assert_eq!(p.rules[0].line, 2);
        assert_eq!(p.default, Effect::Allow);
    }

    #[test]
    fn last_match_wins() {
        let p = parse_policy("user:alice write /etc/* allow\nuser:alice write /etc/passwd deny\n")
            .unwrap();
        let d = evaluate(&p, &ctx(), Action::Write, "/etc/passwd");
        assert_eq!(d, Decision::Deny { rule_line: 2 });
        let d2 = evaluate(&p, &ctx(), Action::Write, "/etc/hosts");
        assert_eq!(d2, Decision::Allow { rule_line: 1 });
    }

    #[test]
    fn subject_matching() {
        // deny-first ordering exercises last-match-wins in reverse.
        let p =
            parse_policy("* read /x deny\ngid:27 read /x allow\nuser:bob read /x allow\n").unwrap();
        assert!(evaluate(&p, &ctx(), Action::Read, "/x").is_allowed());
        let bob = SubjectCtx {
            user: Some("bob".into()),
            uids: vec![2000],
            gids: vec![2000],
            groups: vec![],
        };
        assert!(evaluate(&p, &bob, Action::Read, "/x").is_allowed());
        let carol = SubjectCtx {
            user: Some("carol".into()),
            uids: vec![3000],
            gids: vec![3000],
            groups: vec![],
        };
        assert!(!evaluate(&p, &carol, Action::Read, "/x").is_allowed());
    }

    #[test]
    fn default_deny_when_no_match() {
        let p = parse_policy("default deny\nuser:alice read /a allow\n").unwrap();
        assert_eq!(p.default, Effect::Deny);
        assert!(evaluate(&p, &ctx(), Action::Read, "/a").is_allowed());
        assert_eq!(
            evaluate(&p, &ctx(), Action::Write, "/a"),
            Decision::Deny { rule_line: 0 }
        );
    }

    #[test]
    fn glob_semantics() {
        assert!(glob_match("/etc/*", "/etc/passwd"));
        assert!(glob_match("/etc/*", "/etc/a/b/c")); // * crosses /
        assert!(glob_match("/a?c", "/abc"));
        assert!(!glob_match("/a?c", "/ac"));
        assert!(glob_match("*", "/anything/at/all"));
        assert!(!glob_match("/etc/passwd", "/etc/passwd2"));
    }

    #[test]
    fn parse_errors() {
        assert!(parse_policy("user:alice write /x").is_err()); // 3 fields
        assert!(parse_policy("user:alice bogus /x allow").is_err()); // bad action
        assert!(parse_policy("user:alice write /x maybe").is_err()); // bad effect
    }

    #[test]
    fn action_coverage() {
        let p = parse_policy("user:alice all /srv/* deny\n").unwrap();
        assert_eq!(
            evaluate(&p, &ctx(), Action::Exec, "/srv/x"),
            Decision::Deny { rule_line: 1 }
        );
    }

    #[test]
    fn load_missing_is_deny_all() {
        let p = load_policy(Path::new("/nonexistent/policy")).unwrap();
        assert_eq!(p.default, Effect::Deny);
        assert!(p.rules.is_empty());
    }
}
