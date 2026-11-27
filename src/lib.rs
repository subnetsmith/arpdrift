//! Read ARP table snapshots and spot the signs of ARP spoofing.
//!
//! ARP maps an IPv4 address to a MAC address on the local network. Nothing in
//! ARP proves who is answering, so a device can claim to be your router by
//! sending its own MAC for the router's IP. Two snapshots of the table show it:
//! the router's IP suddenly points at a new MAC, or one MAC now answers for
//! several IPs. This module parses the text of `ip neigh`, Linux `arp -a` and
//! Windows `arp -a`, and compares snapshots. It never sends a packet.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;

/// A MAC address stored as six bytes, printed as lowercase aa:bb:cc:dd:ee:ff.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl Mac {
    /// Parse "aa:bb:cc:dd:ee:ff" or "aa-bb-cc-dd-ee-ff" (Windows style).
    pub fn parse(s: &str) -> Option<Mac> {
        let sep = if s.contains(':') { ':' } else { '-' };
        let parts: Vec<&str> = s.split(sep).collect();
        if parts.len() != 6 {
            return None;
        }
        let mut out = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            // Exactly two hex digits each, so "1:2:3:4:5:6" or IPv6 text is not taken as a MAC.
            if p.len() != 2 {
                return None;
            }
            out[i] = u8::from_str_radix(p, 16).ok()?;
        }
        Some(Mac(out))
    }

    /// Broadcast, multicast and all-zero entries are not devices, so they are
    /// skipped. Multicast MACs have the lowest bit of the first byte set.
    pub fn is_device(&self) -> bool {
        self.0 != [0; 6] && self.0[0] & 1 == 0
    }
}

/// One parsed snapshot: IP -> every MAC seen for it in that snapshot.
#[derive(Default, Debug)]
pub struct Snapshot {
    pub entries: BTreeMap<Ipv4Addr, Vec<Mac>>,
    /// Lines with an IP but no usable MAC (INCOMPLETE, FAILED, broadcast).
    pub skipped: usize,
}

impl Snapshot {
    /// The first MAC seen for an IP. Conflicts are reported separately.
    pub fn mac_of(&self, ip: &Ipv4Addr) -> Option<Mac> {
        self.entries.get(ip).and_then(|v| v.first().copied())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Parse any of the three common formats. Instead of one parser per format,
/// each line is split into words and the first IPv4 address and the first MAC
/// on it are taken. That covers:
///   ip neigh:      192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
///   Linux arp -a:  ? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on eth0
///   Windows arp:     192.168.1.1          aa-bb-cc-dd-ee-ff     dynamic
/// Windows also prints "Interface: 192.168.1.20 --- 0x7" headers; those have
/// an IP but no MAC, so they count as skipped, which is harmless.
pub fn parse(text: &str) -> Snapshot {
    let mut snap = Snapshot::default();
    for line in text.lines() {
        let mut ip = None;
        let mut mac = None;
        for word in line.split(|c: char| c.is_whitespace() || "()[]".contains(c)) {
            if ip.is_none() {
                if let Ok(a) = word.parse::<Ipv4Addr>() {
                    ip = Some(a);
                    continue;
                }
            }
            if mac.is_none() {
                mac = Mac::parse(word);
            }
        }
        match (ip, mac) {
            (Some(ip), Some(m)) if m.is_device() => {
                let macs = snap.entries.entry(ip).or_default();
                if !macs.contains(&m) {
                    macs.push(m);
                }
            }
            (Some(_), _) => snap.skipped += 1,
            _ => {} // blank lines, headers with no address
        }
    }
    snap
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Info,
    Warn,
    High,
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.pad(match self {
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::High => "HIGH",
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub text: String,
}

fn find(level: Level, text: String) -> Finding {
    Finding { level, text }
}

/// Problems visible in a single snapshot.
pub fn check(snap: &Snapshot, gateway: Option<Ipv4Addr>) -> Vec<Finding> {
    let mut out = Vec::new();

    // One IP with two MACs in the same table: two devices are answering for it.
    // (It can also be the same IP on two interfaces, hence WARN not HIGH.)
    for (ip, macs) in &snap.entries {
        if macs.len() > 1 {
            let list: Vec<String> = macs.iter().map(|m| m.to_string()).collect();
            let level = if Some(*ip) == gateway { Level::High } else { Level::Warn };
            out.push(find(level, format!("{ip} has {} MACs: {}", macs.len(), list.join(", "))));
        }
    }

    // One MAC for several IPs. Normal for a router with aliases or a host
    // with VMs, but it is also exactly what a spoofer looks like: their own IP
    // plus the gateway's IP, both on their MAC.
    let mut by_mac: BTreeMap<Mac, Vec<Ipv4Addr>> = BTreeMap::new();
    for (ip, macs) in &snap.entries {
        for m in macs {
            by_mac.entry(*m).or_default().push(*ip);
        }
    }
    for (mac, ips) in &by_mac {
        if ips.len() > 1 {
            let has_gw = gateway.is_some_and(|g| ips.contains(&g));
            let level = if has_gw { Level::High } else { Level::Warn };
            let list: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
            let note = if has_gw { " (includes the gateway)" } else { "" };
            out.push(find(
                level,
                format!("{mac} answers for {} addresses: {}{note}", ips.len(), list.join(", ")),
            ));
        }
    }

    if let Some(g) = gateway {
        if !snap.entries.contains_key(&g) {
            out.push(find(Level::Info, format!("gateway {g} is not in this snapshot")));
        }
    }
    out
}

/// Changes between an older and a newer snapshot, then the single-snapshot
/// checks on the newer one.
pub fn diff(old: &Snapshot, new: &Snapshot, gateway: Option<Ipv4Addr>) -> Vec<Finding> {
    let mut out = Vec::new();
    for ip in new.entries.keys() {
        let now = new.mac_of(ip).expect("entry has a MAC");
        match old.mac_of(ip) {
            Some(before) if before != now => {
                // A changed gateway MAC is the main symptom of ARP spoofing.
                // For other hosts it is often just DHCP giving the IP to a new device.
                let (level, who) = if Some(*ip) == gateway {
                    (Level::High, "gateway ")
                } else {
                    (Level::Warn, "")
                };
                out.push(find(level, format!("{who}{ip} changed MAC: {before} -> {now}")));
            }
            Some(_) => {}
            None => out.push(find(Level::Info, format!("new {ip} at {now}"))),
        }
    }
    for ip in old.entries.keys() {
        if !new.entries.contains_key(ip) {
            let before = old.mac_of(ip).expect("entry has a MAC");
            out.push(find(Level::Info, format!("gone {ip} (was {before})")));
        }
    }
    out.extend(check(new, gateway));
    out
}

/// Highest level first, so the important lines are at the top.
pub fn sort(findings: &mut [Finding]) {
    findings.sort_by_key(|f| std::cmp::Reverse(f.level));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_all_three_formats() {
        let text = "\
192.168.50.1 dev eth0 lladdr 02:00:5e:10:00:01 REACHABLE
? (192.168.50.20) at 02:00:5e:10:00:20 [ether] on eth0
  192.168.50.30          02-00-5e-10-00-30     dynamic
";
        let s = parse(text);
        assert_eq!(s.len(), 3);
        assert_eq!(s.mac_of(&ip("192.168.50.30")).unwrap().to_string(), "02:00:5e:10:00:30");
    }

    #[test]
    fn skips_incomplete_broadcast_and_multicast() {
        let text = "\
192.168.50.9 dev eth0 INCOMPLETE
  192.168.50.255        ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
Interface: 192.168.50.20 --- 0x7
";
        let s = parse(text);
        assert!(s.is_empty());
        assert_eq!(s.skipped, 4);
    }

    #[test]
    fn bad_input_is_ignored_not_crashing() {
        let s = parse("garbage 999.1.1.1 zz:zz:zz:zz:zz:zz\n\u{0}\u{fffd} 1:2:3:4:5:6\n");
        assert!(s.is_empty());
        assert_eq!(Mac::parse("aa:bb:cc:dd:ee"), None);
        assert_eq!(Mac::parse("aaa:bb:cc:dd:ee:ff"), None);
    }

    #[test]
    fn gateway_mac_change_is_high() {
        let old = parse("192.168.50.1 lladdr 02:00:00:00:00:01\n");
        let new = parse("192.168.50.1 lladdr 02:00:00:00:00:66\n");
        let f = diff(&old, &new, Some(ip("192.168.50.1")));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].level, Level::High);
        // Without --gateway the same change is only a warning.
        assert_eq!(diff(&old, &new, None)[0].level, Level::Warn);
    }

    #[test]
    fn shared_mac_with_gateway_is_high() {
        let s = parse(
            "192.168.50.1 lladdr 02:00:00:00:00:66\n192.168.50.66 lladdr 02:00:00:00:00:66\n",
        );
        let f = check(&s, Some(ip("192.168.50.1")));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].level, Level::High);
        assert!(f[0].text.contains("includes the gateway"));
    }

    #[test]
    fn new_and_gone_hosts_are_info() {
        let old = parse("192.168.50.2 lladdr 02:00:00:00:00:02\n");
        let new = parse("192.168.50.3 lladdr 02:00:00:00:00:03\n");
        let f = diff(&old, &new, None);
        assert!(f.iter().all(|x| x.level == Level::Info));
        assert_eq!(f.len(), 2);
    }

    #[test]
    fn same_ip_two_macs_in_one_snapshot() {
        let s = parse("10.1.1.5 lladdr 02:00:00:00:00:05\n10.1.1.5 lladdr 02:00:00:00:00:06\n");
        let f = check(&s, None);
        assert_eq!(f[0].level, Level::Warn);
        assert!(f[0].text.contains("has 2 MACs"));
    }
}
