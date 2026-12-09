# arpdrift

[![tests](https://github.com/subnetsmith/arpdrift/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/arpdrift/actions/workflows/ci.yml)

Compare two saved ARP tables and flag the changes that can mean ARP spoofing, such as your router's IP moving to a new MAC.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: arpdrift diff samples/before.txt samples/after.txt --gateway 192.168.50.1, with its real output on the included sample" src="docs/demo-light.svg">
</picture>

## Install

```
cargo install arpdrift
```

No Rust? Download a ready-to-run program for Linux, Windows or macOS from [Releases](https://github.com/subnetsmith/arpdrift/releases/latest).

## Use

Save the ARP table now and again later (or after something feels off), then compare.
It reads the output of `ip neigh`, `arp -a` on Linux, and `arp -a` on Windows
(including PowerShell's UTF-16 files). Use `-` to read from stdin.

```
ip neigh > before.txt
# ...later...
ip neigh > after.txt
```

Compare two snapshots, telling it which IP is the router:

```
$ arpdrift diff samples/before.txt samples/after.txt --gateway 192.168.50.1
HIGH  gateway 192.168.50.1 changed MAC: 02:00:5e:10:00:01 -> 02:00:5e:10:00:66
HIGH  02:00:5e:10:00:66 answers for 2 addresses: 192.168.50.1, 192.168.50.66 (includes the gateway)
INFO  new 192.168.50.66 at 02:00:5e:10:00:66
INFO  new 192.168.50.70 at 02:00:5e:10:00:70
INFO  gone 192.168.50.44 (was 02:00:5e:10:00:44)
summary: 4 entries before, 5 after; 2 high, 0 warn, 3 info
```

Check one snapshot on its own:

```
$ arpdrift check samples/after.txt --gateway 192.168.50.1
HIGH  02:00:5e:10:00:66 answers for 2 addresses: 192.168.50.1, 192.168.50.66 (includes the gateway)
summary: 5 entries, 0 lines skipped; 1 high, 0 warn, 0 info
```

A Windows `arp -a` file. Broadcast, multicast and header lines are skipped:

```
$ arpdrift check samples/windows.txt --gateway 192.168.50.1
summary: 2 entries, 3 lines skipped; 0 high, 0 warn, 0 info
```

Exit code is 0 when nothing is above INFO, 1 when there is a WARN or HIGH, and 2 for a bad
argument or unreadable file, so it can run from cron and alert on 1.

## Why it's useful

ARP has no authentication, so any device on your LAN can claim to be the router and sit in
the middle of your traffic. The sign is in your own ARP table: the router's MAC changes, or
one MAC answers for two IPs. This tool reads that table so you don't have to eyeball it.

## Limits

- It only reads saved text. It does not send packets or watch the network live.
- It sees only what your own machine has in its ARP cache.
- A changed MAC is not proof of an attack: a new router, a replaced network card or DHCP
  handing an IP to a new device look the same. HIGH means "look now", not "you are attacked".
- IPv4 only. IPv6 neighbour entries are skipped.
