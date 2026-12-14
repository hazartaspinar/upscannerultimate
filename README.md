# UpScanner

**UpScanner** finds live hosts for penetration tests and hands you a clean, sorted
list of IPs ready for **Nessus**, **Qualys** or **OpenVAS**. It drives `nmap`,
with one probe set for **external** (internet-facing) scopes and another for
**internal** networks (LAN, VPN, routed).

Each host comes with the reason it was considered alive, and the tool warns you
when a whole subnet looks "up" because a firewall is answering for it.

<img width="972" height="573" alt="image" src="https://github.com/user-attachments/assets/8a93d8d8-033a-443f-97be-20c913d459b3" />

---

## How it works

**Phase 1: discovery** runs `nmap -sn` per subnet with ICMP, TCP SYN, TCP ACK and
UDP probes. The probe ports depend on the mode:

| | External | Internal |
|---|---|---|
| ICMP | echo, timestamp | echo, timestamp, netmask |
| TCP SYN | ~50 perimeter ports: web, mail (25/465/587/993/995), DNS, VPN portals (500, 1194, 1723, 4443, 10443…), remote access, admin panels | AD/Windows (88, 135, 139, 389, 445, 3268, 5985), DBs, printers (515, 631, 9100), management |
| TCP ACK | 80, 443 | 80, 443, 445, 3389 |
| UDP | 53, 123, 161, 500, 4500 | 53, 67, 88, 123, 137, 161, 500, 623, 1434, 1900, 5353, 5355 |
| ARP | never | on directly connected (LAN) subnets |
| Timing | `-T3`, 2 retries | per subnet: LAN `-T4`, VPN `-T3` + `--max-rate 300`, routed `-T3` |

In internal mode the profile (lan / vpn / routed) is picked per subnet from the
routing table (`ip route`, `route` on macOS, `Find-NetRoute` on Windows), or forced
with `--profile`.

**Phase 2: port sweep** (optional, `--sweep`) takes every address that answered
nothing in phase 1 and port-scans it (`-Pn`, top 100 TCP ports by default). Any
open port means the host is alive, even if it drops every ping. Recommended for
external scopes, where ICMP is usually filtered.

**Sanity check**: when a subnet of 16+ addresses is ≥90% "up", it is flagged.
That is usually a firewall or load balancer returning RSTs for the whole range, not
real hosts. Flagged hosts are marked in the CSV so you can verify them before
feeding them to a scanner.

---

## Usage

Run as root / Administrator. Without raw sockets nmap cannot send ICMP, UDP, ARP or
SYN probes and falls back to TCP connect on 80/443, which misses firewalled hosts.

```bash
# External: customer scope, plus a port sweep of silent addresses
sudo python3 upscannerultimate.py -m external -f scope.txt -o live.txt --sweep

# External, gentler (no whitelist, IPS in the path)
sudo python3 upscannerultimate.py -m external -f scope.txt -o live.txt -T 2 --max-rate 100

# Internal: profile auto-detected per subnet
sudo python3 upscannerultimate.py -m internal -f subnets.txt -o live.txt

# Internal over a VPN, never touching some fragile hosts
sudo python3 upscannerultimate.py -m internal --profile vpn -f subnets.txt -o live.txt --exclude-file ot.txt
```

On Windows, open PowerShell as Administrator and use `python` instead of `sudo python3`.
nmap must be installed with Npcap.

### Scope file

One target per line; `#` starts a comment. CIDRs, single IPs and nmap ranges
(`10.0.0.1-50`) work. A CIDR with host bits set is normalized and reported, so
`85.111.88.130/29` becomes `85.111.88.128/29`. Duplicate lines are skipped.

```
# customer scope
85.8.214.0/24
85.111.88.128/29
203.0.113.10
```

### Options

| Option | Description |
|---|---|
| `-m, --mode` | `external` or `internal` (required) |
| `-f, --file` | scope file (required) |
| `-o, --output` | live IPs, one per line, sorted (required) |
| `--csv` | details CSV, default `<output>_details.csv` |
| `--profile` | internal only: `auto` (default), `lan`, `vpn`, `routed` |
| `-w, --workers` | subnets scanned in parallel (default: external 2, internal auto) |
| `-T, --timing` | override the nmap `-T` template |
| `--max-rate` | packets per second cap per nmap process |
| `--exclude-file` | IPs/CIDRs never to touch (`nmap --excludefile`) |
| `--sweep` | port-scan addresses that gave no answer in discovery |
| `--sweep-ports` | top N TCP ports for the sweep (default 100) |
| `--suspicious` | share of a subnet that triggers the false-positive warning (default 0.9) |
| `--nmap` | path to the nmap binary |
| `--no-color` | plain output |

### Output

- `live.txt`: live IPs, sorted, one per line. It is also written while the scan
  runs, so an interrupted scan (Ctrl+C) keeps what it found.
- `live_details.csv`: `ip, target, phase, reason, open_ports, suspicious_target`.
  The `reason` column is nmap's own (`echo-reply`, `syn-ack`, `reset`,
  `udp-response`, `arp-response`, `open-port`…), useful for the report's
  methodology section.
- `upscanner_<mode>_<timestamp>.log`: every nmap command line, per-host reasons,
  and nmap warnings.

### Limits

- Discovery cannot prove a host is down: a host that drops every probe and has no
  open port in the sweep stays invisible. For the highest coverage on a small
  scope, also run a full port scan.
- IPv6 targets are passed to nmap as-is but are not specifically tuned.

## Requirements

- Python 3.9+ (standard library only)
- nmap on PATH (or `--nmap PATH`)
