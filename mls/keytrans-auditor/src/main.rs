// SPDX-License-Identifier: MIT
//! `peachy-kt-auditor`: the reference external auditor's command line.
//!
//! ```text
//! peachy-kt-auditor keygen --key <file>
//! peachy-kt-auditor run    --config <file> [--last-head <file>]
//! peachy-kt-auditor verify --config <file>
//! peachy-kt-auditor status --config <file>
//! peachy-kt-auditor rotate --key <file> --new-key <file> --id <id>
//! ```
//!
//! Exit codes: 0 done; 1 an error (fix it, then start again); 2 a failed
//! check: the log misbehaved, the evidence is in the state directory, and the
//! auditor must not be restarted past it.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use peachy_kt_auditor::api::HttpApi;
use peachy_kt_auditor::clock::{Clock, SystemClock};
use peachy_kt_auditor::config::Config;
use peachy_kt_auditor::keys;
use peachy_kt_auditor::run::{fetch_config, Options, Runner};
use peachy_kt_auditor::store::{self, AuditorState};

const USAGE: &str = "usage:
  peachy-kt-auditor keygen --key <file>
  peachy-kt-auditor run    --config <file> [--last-head <file>]
  peachy-kt-auditor verify --config <file>
  peachy-kt-auditor status --config <file>
  peachy-kt-auditor rotate --key <file> --new-key <file> --id <id>

exit codes: 0 done; 1 an error (fix it, then start again); 2 a failed check
(the evidence is in the state directory; never restart past it)";

/// The `--name value` pairs after the command; each name at most once.
fn flags(args: &[String], allowed: &[&str]) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut it = args.iter();
    while let Some(name) = it.next() {
        if !allowed.contains(&name.as_str()) {
            return Err(format!("unknown argument {name}"));
        }
        let value = it.next().ok_or(format!("{name} needs a value"))?;
        if out.iter().any(|(n, _)| n == name) {
            return Err(format!("{name} given twice"));
        }
        out.push((name.clone(), value.clone()));
    }
    Ok(out)
}

fn get(flags: &[(String, String)], name: &str) -> Option<PathBuf> {
    flags
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| PathBuf::from(v))
}

fn need(flags: &[(String, String)], name: &str) -> Result<PathBuf, String> {
    get(flags, name).ok_or(format!("{name} is required"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((command, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(1);
    };
    let outcome = match command.as_str() {
        "keygen" => keygen(rest),
        "run" => run(rest, false),
        "verify" => run(rest, true),
        "status" => status(rest),
        "rotate" => rotate(rest),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(0)
        }
        other => Err(format!("unknown command {other}\n{USAGE}")),
    };
    match outcome {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn keygen(args: &[String]) -> Result<u8, String> {
    let f = flags(args, &["--key"])?;
    let public = keys::keygen(&need(&f, "--key")?)?;
    println!("{}", hex::encode(public));
    Ok(0)
}

fn rotate(args: &[String]) -> Result<u8, String> {
    let f = flags(args, &["--key", "--new-key", "--id"])?;
    let old = keys::read_seed(&need(&f, "--key")?)?;
    let new = keys::public_key(&keys::read_seed(&need(&f, "--new-key")?)?);
    let id = need(&f, "--id")?;
    let id = id.to_str().ok_or("--id is not UTF-8")?;
    let sig = keys::rotation(&old, id, &new)?;
    println!("new public key:     {}", hex::encode(new));
    println!("rotation statement: {}", hex::encode(sig));
    Ok(0)
}

fn load(f: &[(String, String)]) -> Result<Config, String> {
    Config::load(&need(f, "--config")?)
}

fn run(args: &[String], verify: bool) -> Result<u8, String> {
    let allowed: &[&str] = if verify {
        &["--config"]
    } else {
        &["--config", "--last-head"]
    };
    let f = flags(args, allowed)?;
    let config = load(&f)?;
    let mut api = HttpApi::new(&config.api, &config.token()?);
    let mut clock = SystemClock;
    let opts = Options {
        verify,
        last_head: get(&f, "--last-head"),
        crash: None,
    };
    let stop = match Runner::start(&config, &opts, &mut api, &mut clock) {
        Ok(mut runner) => runner.run(),
        Err(stop) => stop,
    };
    eprintln!("{stop}");
    Ok(u8::try_from(stop.exit_code()).unwrap_or(1))
}

fn status_of(name: &str, state_path: &Path, tree_size: u64, now: u64) -> Result<(), String> {
    match store::read_optional(state_path)? {
        None => println!("{name}: no state at {}", state_path.display()),
        Some(bytes) => {
            let s = AuditorState::from_bytes(&bytes)?;
            let h = &s.last_signed;
            println!("{name}: key {}", hex::encode(s.public_key));
            println!(
                "  last head: size {}, entry time {} ms, {} entries and {} s behind",
                h.tree_size,
                h.timestamp,
                tree_size.saturating_sub(h.tree_size),
                now.saturating_sub(h.timestamp) / 1000
            );
        }
    }
    Ok(())
}

fn status(args: &[String]) -> Result<u8, String> {
    let f = flags(args, &["--config"])?;
    let config = load(&f)?;
    let mut api = HttpApi::new(&config.api, &config.token()?);
    let answer = fetch_config(&mut api, &config).map_err(|s| s.to_string())?;
    let now = SystemClock.now_ms();
    println!("log: size {}", answer.tree_size);
    status_of(
        "key",
        &config.state_dir.join("state.bin"),
        answer.tree_size,
        now,
    )?;
    if config.second_key_file.is_some() {
        status_of(
            "second key",
            &config.state_dir.join("second").join("state.bin"),
            answer.tree_size,
            now,
        )?;
    }
    Ok(0)
}
