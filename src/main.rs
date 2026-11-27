use arpdrift::{check, diff, parse, sort, Level, Snapshot};
use std::io::Read;
use std::net::Ipv4Addr;
use std::process::ExitCode;

const USAGE: &str = "\
arpdrift: compare ARP table snapshots and flag MAC changes

usage:
  arpdrift check <snapshot> [--gateway <ip>]
  arpdrift diff <old> <new> [--gateway <ip>]

A snapshot is saved output of `ip neigh`, `arp -a` (Linux) or `arp -a`
(Windows). Use - to read one from stdin.
Exit codes: 0 nothing above INFO, 1 WARN or HIGH found, 2 usage or input error.";

// An ARP table is a few KB. A cap stops a wrong path (a disk image, /dev/zero)
// from eating memory.
const MAX_BYTES: u64 = 10 * 1024 * 1024;

fn read_snapshot(path: &str) -> Result<Snapshot, String> {
    let mut bytes = Vec::new();
    let res = if path == "-" {
        std::io::stdin().take(MAX_BYTES + 1).read_to_end(&mut bytes)
    } else {
        std::fs::File::open(path)
            .and_then(|f| f.take(MAX_BYTES + 1).read_to_end(&mut bytes))
    };
    res.map_err(|e| format!("cannot read {path}: {e}"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(format!("{path} is larger than 10 MB; that is not an ARP table"));
    }
    Ok(parse(&decode(&bytes)))
}

/// PowerShell's `arp -a > file` writes UTF-16LE with a byte-order mark, which
/// would otherwise parse as nothing at all. Everything else is read as UTF-8,
/// replacing invalid bytes rather than failing.
fn decode(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn run(args: &[String]) -> Result<bool, String> {
    let mut gateway: Option<Ipv4Addr> = None;
    let mut files = Vec::new();
    let mut it = args.iter();
    let cmd = it.next().ok_or("no command given")?;
    while let Some(a) = it.next() {
        if a == "--gateway" || a == "-g" {
            let v = it.next().ok_or("--gateway needs an IPv4 address")?;
            gateway = Some(v.parse().map_err(|_| format!("not an IPv4 address: {v}"))?);
        } else if a.starts_with("--") {
            return Err(format!("unknown option {a}"));
        } else {
            files.push(a.as_str());
        }
    }
    if files.iter().filter(|f| **f == "-").count() > 1 {
        return Err("only one snapshot can come from stdin".into());
    }

    let (mut findings, summary) = match (cmd.as_str(), files.as_slice()) {
        ("check", [one]) => {
            let s = read_snapshot(one)?;
            let line = format!("{} entries, {} lines skipped", s.len(), s.skipped);
            (check(&s, gateway), line)
        }
        ("diff", [old, new]) => {
            let (o, n) = (read_snapshot(old)?, read_snapshot(new)?);
            let line = format!("{} entries before, {} after", o.len(), n.len());
            (diff(&o, &n, gateway), line)
        }
        ("check", _) => return Err("check takes one snapshot".into()),
        ("diff", _) => return Err("diff takes two snapshots: old then new".into()),
        _ => return Err(format!("unknown command {cmd}")),
    };

    sort(&mut findings);
    for f in &findings {
        println!("{:<5} {}", f.level, f.text);
    }
    let count = |l| findings.iter().filter(|f| f.level == l).count();
    println!(
        "summary: {summary}; {} high, {} warn, {} info",
        count(Level::High),
        count(Level::Warn),
        count(Level::Info)
    );
    if gateway.is_none() {
        println!("tip: pass --gateway <router ip> so a changed router MAC is marked HIGH");
    }
    Ok(findings.iter().any(|f| f.level >= Level::Warn))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(false) => ExitCode::SUCCESS,
        Ok(true) => ExitCode::from(1),
        Err(e) => {
            eprintln!("arpdrift: {e}\nrun arpdrift --help for usage");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn decodes_utf16_from_powershell() {
        let mut b = vec![0xFF, 0xFE];
        for u in "  10.0.0.1  02-00-00-00-00-01  dynamic".encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(arpdrift::parse(&super::decode(&b)).len(), 1);
    }
}
