#![forbid(unsafe_code)]

//! sigmaos-permission-manager — CLI for the file permission policy engine.

use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_permission_manager_lib as pm;

fn usage() -> &'static str {
    "sigmaos-permission-manager — file permission policy engine\n\
     \n\
     USAGE:\n  \
       sigmaos-permission-manager check <action> <path> [options]\n  \
       sigmaos-permission-manager explain <action> <path> [options]\n  \
       sigmaos-permission-manager rules [--policy FILE]\n  \
       sigmaos-permission-manager status [--policy FILE]\n  \
       sigmaos-permission-manager doctor\n\
     \n\
     OPTIONS:\n  \
       --policy FILE   policy file (default: $SIGMAOS_PERMISSION_POLICY\n  \
                       or /etc/sigmaos/permissions.policy)\n  \
       --user NAME     evaluate as user NAME (resolves uid/gids via `id`)\n  \
       --uid N         evaluate as uid N (no names)\n  \
       --gid N         primary gid\n\
     ACTIONS: read|write|exec|delete\n\
     EXIT: check exits 0=allow, 1=deny, 2=error\n"
}

fn policy_path(arg: Option<&str>) -> PathBuf {
    if let Some(p) = arg {
        return PathBuf::from(p);
    }
    if let Ok(p) = std::env::var("SIGMAOS_PERMISSION_POLICY") {
        return PathBuf::from(p);
    }
    PathBuf::from("/etc/sigmaos/permissions.policy")
}

/// Resolve a SubjectCtx: explicit --user/--uid flags, else current process.
fn subject_ctx(user: Option<&str>, uid: Option<u32>, gid: Option<u32>) -> pm::SubjectCtx {
    if let Some(name) = user {
        return ctx_for_user(name);
    }
    if let Some(u) = uid {
        return pm::SubjectCtx::ids(vec![u], gid.into_iter().collect());
    }
    current_ctx()
}

fn ctx_for_user(name: &str) -> pm::SubjectCtx {
    // Delegate to `id` — no passwd/group parsing duplicated here.
    let out = std::process::Command::new("id")
        .args([name])
        .output()
        .ok()
        .filter(|o| o.status.success());
    let mut ctx = pm::SubjectCtx {
        user: Some(name.to_string()),
        ..Default::default()
    };
    if let Some(o) = out {
        let text = String::from_utf8_lossy(&o.stdout);
        for tok in text.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("uid=") {
                ctx.uids
                    .push(rest.split('(').next().unwrap_or("").parse().unwrap_or(0));
            }
            if let Some(rest) = tok.strip_prefix("gid=") {
                ctx.gids
                    .push(rest.split('(').next().unwrap_or("").parse().unwrap_or(0));
            }
            if let Some(rest) = tok.strip_prefix("groups=") {
                for g in rest.split(',') {
                    let gname = g.split('(').nth(1).and_then(|s| s.strip_suffix(')'));
                    if let Some(n) = gname {
                        ctx.groups.push(n.to_string());
                    }
                }
            }
        }
    }
    ctx
}

fn current_ctx() -> pm::SubjectCtx {
    let user = std::env::var("USER").ok();
    let uid = std::env::var("UID").ok().and_then(|s| s.parse().ok());
    let gid = std::env::var("GID").ok().and_then(|s| s.parse().ok());
    let mut ctx = pm::SubjectCtx {
        user: user.clone(),
        ..Default::default()
    };
    if let Some(u) = uid {
        ctx.uids.push(u);
    }
    if let Some(g) = gid {
        ctx.gids.push(g);
    }
    // Supplementary groups via `id -G` names are overkill; record gids.
    if let Ok(out) = std::process::Command::new("id").arg("-G").output() {
        if out.status.success() {
            for t in String::from_utf8_lossy(&out.stdout).split_whitespace() {
                if let Ok(g) = t.parse::<u32>() {
                    if !ctx.gids.contains(&g) {
                        ctx.gids.push(g);
                    }
                }
            }
        }
    }
    if let Some(name) = user {
        let named = ctx_for_user(&name);
        ctx.groups = named.groups;
    }
    ctx
}

struct Opts {
    policy: Option<String>,
    user: Option<String>,
    uid: Option<u32>,
    gid: Option<u32>,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        policy: None,
        user: None,
        uid: None,
        gid: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--policy" => {
                i += 1;
                o.policy = args.get(i).cloned();
            }
            "--user" => {
                i += 1;
                o.user = args.get(i).cloned();
            }
            "--uid" => {
                i += 1;
                o.uid = args.get(i).and_then(|s| s.parse().ok());
            }
            "--gid" => {
                i += 1;
                o.gid = args.get(i).and_then(|s| s.parse().ok());
            }
            "-h" | "--help" => return Err("help".into()),
            other => return Err(format!("unknown option: {other}")),
        }
        i += 1;
    }
    Ok(o)
}

fn run() -> Result<ExitCode, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{}", usage());
        return Ok(ExitCode::SUCCESS);
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];

    match cmd {
        "check" | "explain" => {
            // positional: action path — find them before option parsing
            let mut pos = Vec::new();
            let mut optargs = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                if rest[i].starts_with("--") {
                    optargs.push(rest[i].clone());
                    if matches!(rest[i].as_str(), "--policy" | "--user" | "--uid" | "--gid") {
                        i += 1;
                        if i < rest.len() {
                            optargs.push(rest[i].clone());
                        }
                    }
                } else {
                    pos.push(rest[i].clone());
                }
                i += 1;
            }
            if pos.len() != 2 {
                return Err(format!("{cmd} needs <action> <path>"));
            }
            let action =
                pm::Action::parse(&pos[0]).ok_or_else(|| format!("bad action '{}'", pos[0]))?;
            let opts = parse_opts(&optargs)?;
            let pol =
                pm::load_policy(&policy_path(opts.policy.as_deref())).map_err(|e| e.to_string())?;
            let ctx = subject_ctx(opts.user.as_deref(), opts.uid, opts.gid);
            let path = pos[1].clone();

            if cmd == "check" {
                let d = pm::evaluate(&pol, &ctx, action, &path);
                match d {
                    pm::Decision::Allow { rule_line } => {
                        println!("allow (rule line {rule_line})");
                        Ok(ExitCode::SUCCESS)
                    }
                    pm::Decision::Deny { rule_line } => {
                        println!("deny (rule line {rule_line})");
                        Ok(ExitCode::from(1))
                    }
                }
            } else {
                let matched = pm::matching_rules(&pol, &ctx, action, &path);
                if matched.is_empty() {
                    println!("no rules matched — default {} applies", pol.default);
                } else {
                    for r in &matched {
                        println!(
                            "line {}: {:?} {} {} {}",
                            r.line, r.subject, r.action, r.path, r.effect
                        );
                    }
                    println!(
                        "decided by last match (line {})",
                        matched.last().unwrap().line
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
        }
        "rules" => {
            let mut policy_arg = None;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--policy" {
                    policy_arg = rest.get(i + 1).cloned();
                    i += 1;
                }
                i += 1;
            }
            let pol =
                pm::load_policy(&policy_path(policy_arg.as_deref())).map_err(|e| e.to_string())?;
            for r in &pol.rules {
                println!(
                    "{:4}: {:?} {:<6} {:<24} {}",
                    r.line,
                    r.subject,
                    r.action.to_string(),
                    r.path,
                    r.effect
                );
            }
            println!("default: {}", pol.default);
            Ok(ExitCode::SUCCESS)
        }
        "status" => {
            let p = policy_path(None);
            match std::fs::metadata(&p) {
                Ok(_) => println!("policy: {} (present)", p.display()),
                Err(_) => println!(
                    "policy: {} (absent — restrictive deny-all default active)",
                    p.display()
                ),
            }
            Ok(ExitCode::SUCCESS)
        }
        "doctor" => {
            let p = policy_path(None);
            match std::fs::read_to_string(&p) {
                Ok(text) => match pm::parse_policy(&text) {
                    Ok(pol) => println!(
                        "doctor: ok — {} rules, default {}",
                        pol.rules.len(),
                        pol.default
                    ),
                    Err(e) => println!("doctor: policy parse error: {e}"),
                },
                Err(_) => println!("doctor: no policy file — deny-all default (safe)"),
            }
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown command '{other}'\n{}", usage())),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("sigmaos-permission-manager: {e}");
            ExitCode::from(2)
        }
    }
}
