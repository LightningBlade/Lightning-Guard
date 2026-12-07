//! `lguard`: Lightning Guard command-line scanner (pre-alpha).

use std::env;
use std::fs::{self, File};
use std::path::PathBuf;
use std::process::ExitCode;

use lightning_guard::quarantine;
use lightning_guard::rules::parse_rules;
use lightning_guard::scanner::{parse_hash_list, ScanReport, Scanner};
use lightning_guard::sha256::hash_reader;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const BUILTIN_RULES: &str = include_str!("../rules/default.rules");

const USAGE: &str = r#"lguard - Lightning Guard command-line scanner (pre-alpha)

USAGE:
  lguard scan <path>... [options]
  lguard hash <file>...
  lguard quarantine list [--dir DIR]
  lguard quarantine restore <id> [--dir DIR]
  lguard --version | --help

SCAN OPTIONS:
  --hashes FILE            SHA-256 blocklist (one hash per line, optional name)
  --rules FILE             extra detection rules (see README)
  --quarantine DIR         move detected files into DIR (default: report only)
  --max-rule-size-mb N     skip rule matching for files larger than N MB (default 64)

EXIT CODES:
  0 clean    1 detections found    2 errors or bad usage

The quarantine folder defaults to $LGUARD_QUARANTINE or ./lguard-quarantine.
Keep it outside the folders you scan.
"#;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("scan") => cmd_scan(&args[1..]),
        Some("hash") => cmd_hash(&args[1..]),
        Some("quarantine") => cmd_quarantine(&args[1..]),
        Some("--version") | Some("-V") => {
            println!("lguard {}", VERSION);
            ExitCode::SUCCESS
        }
        Some("--help") | Some("-h") | Some("help") | None => {
            print!("{}", USAGE);
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command: {}\n\n{}", other, USAGE);
            ExitCode::from(2)
        }
    }
}

fn take_value(args: &[String], i: &mut usize, name: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("{} needs a value", name))
}

fn default_qdir() -> PathBuf {
    env::var_os("LGUARD_QUARANTINE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("lguard-quarantine"))
}

fn cmd_scan(args: &[String]) -> ExitCode {
    match run_scan(args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {}", msg);
            ExitCode::from(2)
        }
    }
}

fn run_scan(args: &[String]) -> Result<ExitCode, String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut hash_files: Vec<String> = Vec::new();
    let mut rule_files: Vec<String> = Vec::new();
    let mut qdir: Option<PathBuf> = None;
    let mut max_mb: u64 = 64;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--hashes" => hash_files.push(take_value(args, &mut i, "--hashes")?),
            "--rules" => rule_files.push(take_value(args, &mut i, "--rules")?),
            "--quarantine" => qdir = Some(PathBuf::from(take_value(args, &mut i, "--quarantine")?)),
            "--max-rule-size-mb" => {
                let v = take_value(args, &mut i, "--max-rule-size-mb")?;
                max_mb = v.parse().map_err(|_| format!("invalid number: {}", v))?;
            }
            s if s.starts_with("--") => return Err(format!("unknown option: {}", s)),
            _ => paths.push(PathBuf::from(&args[i])),
        }
        i += 1;
    }
    if paths.is_empty() {
        return Err("scan needs at least one path (try 'lguard help')".to_string());
    }

    let mut scanner = Scanner::new();
    scanner.max_rule_bytes = max_mb.saturating_mul(1024 * 1024);
    scanner.rules = parse_rules(BUILTIN_RULES).map_err(|e| format!("built-in rules: {}", e))?;
    for f in &rule_files {
        let text = fs::read_to_string(f).map_err(|e| format!("{}: {}", f, e))?;
        let mut rules = parse_rules(&text).map_err(|e| format!("{}: {}", f, e))?;
        scanner.rules.append(&mut rules);
    }
    for f in &hash_files {
        let text = fs::read_to_string(f).map_err(|e| format!("{}: {}", f, e))?;
        let map = parse_hash_list(&text).map_err(|e| format!("{}: {}", f, e))?;
        scanner.hashes.extend(map);
    }

    let mut report = ScanReport::default();
    for p in &paths {
        scanner.scan_path(p, &mut report);
    }

    for d in &report.detections {
        println!("FOUND  {}  [{}]  sha256={}", d.path.display(), d.reasons.join(", "), d.sha256);
        if let Some(dir) = &qdir {
            match quarantine::quarantine_file(&d.path, dir, &d.sha256) {
                Ok(id) => println!("       quarantined as {}", id),
                Err(e) => eprintln!("       could not quarantine: {}", e),
            }
        }
    }
    for (p, e) in &report.errors {
        eprintln!("ERROR  {}: {}", p.display(), e);
    }
    println!(
        "Scanned {} files: {} detections, {} errors, {} skipped (links and special files).",
        report.files_scanned,
        report.detections.len(),
        report.errors.len(),
        report.skipped
    );

    Ok(if !report.detections.is_empty() {
        ExitCode::from(1)
    } else if !report.errors.is_empty() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

fn cmd_hash(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("error: hash needs at least one file");
        return ExitCode::from(2);
    }
    let mut failed = false;
    for name in args {
        let result = File::open(name).and_then(|mut f| hash_reader(&mut f));
        match result {
            Ok(hash) => println!("{}  {}", hash, name),
            Err(e) => {
                eprintln!("{}: {}", name, e);
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_quarantine(args: &[String]) -> ExitCode {
    let mut dir = default_qdir();
    let mut rest: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--dir" {
            match take_value(args, &mut i, "--dir") {
                Ok(v) => dir = PathBuf::from(v),
                Err(e) => {
                    eprintln!("error: {}", e);
                    return ExitCode::from(2);
                }
            }
        } else {
            rest.push(args[i].as_str());
        }
        i += 1;
    }

    match rest.as_slice() {
        ["list"] => match quarantine::list(&dir) {
            Ok(entries) => {
                if entries.is_empty() {
                    println!("Quarantine is empty.");
                }
                for e in entries {
                    println!("{}  {}", e.id, e.original);
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {}", e);
                ExitCode::from(2)
            }
        },
        ["restore", id] => match quarantine::restore(id, &dir) {
            Ok(path) => {
                println!("Restored to {}", path.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {}", e);
                ExitCode::from(2)
            }
        },
        _ => {
            eprintln!("usage: lguard quarantine list [--dir DIR]\n       lguard quarantine restore <id> [--dir DIR]");
            ExitCode::from(2)
        }
    }
}
