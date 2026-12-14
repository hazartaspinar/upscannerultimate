#!/usr/bin/env python3
"""
UP Scanner v6.0 - live host discovery for pentests, with separate
external (internet-facing) and internal (LAN / VPN / routed) modes.

It drives nmap, reads its XML output as it streams, and writes a clean
one-IP-per-line list (for Nessus / Qualys / OpenVAS) plus a CSV that says
why each host was considered alive.
"""

import argparse
import csv
import ipaddress
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

VERSION = "6.0"

# --------------------------------------------------------------------------
# Colors
# --------------------------------------------------------------------------
class C:
    ORANGE = '\033[38;5;208m'
    GREEN = '\033[92m'
    RED = '\033[91m'
    GREY = '\033[90m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'
    RESET = '\033[0m'
    CLEAR_LINE = '\033[K'

    @classmethod
    def disable(cls):
        for name in ("ORANGE", "GREEN", "RED", "GREY", "YELLOW", "CYAN",
                     "BLUE", "MAGENTA", "BOLD", "RESET", "CLEAR_LINE"):
            setattr(cls, name, "")


# --------------------------------------------------------------------------
# Probe sets per mode
# --------------------------------------------------------------------------
# External: what an internet-facing perimeter usually exposes (web, mail,
# DNS, VPN portals, remote access, admin panels). ICMP is often dropped at
# the edge, so the TCP list carries most of the weight.
EXTERNAL_PROBES = {
    "icmp": ["-PE", "-PP"],
    "syn": ("21,22,23,25,53,80,81,110,111,135,139,143,389,443,445,465,587,"
            "636,993,995,1194,1433,1521,1723,2000,2049,2082,2083,2087,3306,"
            "3389,4443,5060,5061,5432,5900,5985,5986,7443,8000,8008,8080,"
            "8081,8088,8443,8888,9000,9090,9443,10000,10443"),
    "ack": "80,443",
    "udp": "53,123,161,500,4500",
}

# Internal: Windows/AD, printers, databases, management interfaces, and
# broadcast-style UDP services that answer even when ICMP is blocked.
INTERNAL_PROBES = {
    "icmp": ["-PE", "-PP", "-PM"],
    "syn": ("21,22,23,25,53,80,88,111,135,139,389,443,445,515,548,631,636,"
            "1433,1521,2049,3268,3306,3389,5432,5900,5985,5986,8000,8080,"
            "8443,9100,9443"),
    "ack": "80,443,445,3389",
    "udp": "53,67,88,123,137,161,500,623,1434,1900,5353,5355",
}

# Timing profiles. rate=0 means no --max-rate cap.
PROFILES = {
    # external mode always uses this one
    "internet": {"timing": 3, "rate": 0, "retries": 2, "arp": False, "color": "MAGENTA"},
    # internal mode picks one of these per subnet
    "lan": {"timing": 4, "rate": 0, "retries": 2, "arp": True, "color": "GREEN"},
    "vpn": {"timing": 3, "rate": 300, "retries": 3, "arp": False, "color": "CYAN"},
    "routed": {"timing": 3, "rate": 0, "retries": 3, "arp": False, "color": "BLUE"},
}

# Interface names that mean "this is a VPN / tunnel" (Linux, macOS, Windows)
VPN_IFACE_RE = re.compile(
    r"(^(tun|tap|wg|ppp|utun|ipsec|gpd|zt|wt)\d*)|vpn|wireguard|tailscale|"
    r"mullvad|netbird|zerotier|nordlynx|proton|forti|pangp|anyconnect|"
    r"openvpn|tap-windows",
    re.IGNORECASE)

# Above this many addresses, the sweep phase asks you to think twice.
SWEEP_WARN_ADDRESSES = 4096


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def banner():
    ascii_art = r"""
 ██╗   ██╗██████╗     ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
 ██║   ██║██╔══██╗    ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
 ██║   ██║██████╔╝    ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
 ██║   ██║██╔═══╝     ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
 ╚██████╔╝██║         ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
  ╚═════╝ ╚═╝         ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
    """
    print(f"{C.ORANGE}{C.BOLD}{ascii_art}{C.RESET}")
    print(f"{C.GREY}   Live Host Discovery  |  external + internal  |  v{VERSION}{C.RESET}\n")


def setup_logger(log_file: str) -> logging.Logger:
    logger = logging.getLogger("upscanner")
    logger.setLevel(logging.DEBUG)
    fh = logging.FileHandler(log_file, encoding="utf-8")
    fh.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
    logger.addHandler(fh)
    return logger


def is_privileged() -> bool:
    """Raw sockets (ARP, ICMP, SYN, UDP probes) need root/admin."""
    try:
        return os.geteuid() == 0
    except AttributeError:
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False


def human_duration(seconds: float) -> str:
    secs = int(seconds)
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    parts = []
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    parts.append(f"{s}s")
    return " ".join(parts)


def ip_sort_key(ip: str):
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)


class Target:
    """One line of the scope file."""

    def __init__(self, raw: str):
        self.raw = raw
        self.network = None
        try:
            self.network = ipaddress.ip_network(raw, strict=False)
            self.spec = str(self.network)
        except ValueError:
            # Range (10.0.0.1-50), hostname, ... : nmap understands it,
            # we just cannot enumerate it ourselves.
            self.spec = raw

    @property
    def normalized(self) -> bool:
        return self.network is not None and self.spec != self.raw

    @property
    def size(self):
        return self.network.num_addresses if self.network is not None else None

    def contains(self, ip: str) -> bool:
        if self.network is None:
            return False
        try:
            return ipaddress.ip_address(ip) in self.network
        except ValueError:
            return False

    def addresses(self):
        if self.network is None:
            return []
        if self.network.num_addresses <= 2:
            return [str(a) for a in self.network]
        return [str(a) for a in self.network.hosts()]

    def probe_ip(self) -> str:
        if self.network is None:
            return self.raw.split("-")[0]
        if self.network.num_addresses > 2:
            return str(next(self.network.hosts()))
        return str(self.network.network_address)


def read_targets(path: str):
    targets, seen = [], set()
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            for item in line.replace(",", " ").split():
                t = Target(item)
                if t.spec in seen:
                    continue
                seen.add(t.spec)
                targets.append(t)
    return targets


# --------------------------------------------------------------------------
# Profile detection (internal mode)
# --------------------------------------------------------------------------
def detect_profile(target: Target, logger: logging.Logger) -> str:
    """lan / vpn / routed, by asking the OS how the subnet is reached."""
    ip = target.probe_ip()

    if shutil.which("ip"):
        try:
            out = subprocess.run(["ip", "route", "get", ip], capture_output=True,
                                 text=True, timeout=5).stdout
            dev = re.search(r"\bdev\s+(\S+)", out)
            if dev:
                iface = dev.group(1)
                if VPN_IFACE_RE.search(iface):
                    prof = "vpn"
                elif " via " in f" {out}":
                    prof = "routed"
                else:
                    prof = "lan"
                logger.info(f"{target.spec}: profile={prof} (dev {iface})")
                return prof
        except Exception as e:
            logger.warning(f"ip route get failed for {target.spec}: {e}")

    if sys.platform == "darwin" and shutil.which("route"):
        try:
            out = subprocess.run(["route", "-n", "get", ip], capture_output=True,
                                 text=True, timeout=5).stdout
            dev = re.search(r"interface:\s+(\S+)", out)
            gw = re.search(r"gateway:\s+(\S+)", out)
            if dev:
                if VPN_IFACE_RE.search(dev.group(1)):
                    prof = "vpn"
                else:
                    prof = "routed" if gw else "lan"
                logger.info(f"{target.spec}: profile={prof} (interface {dev.group(1)})")
                return prof
        except Exception as e:
            logger.warning(f"route get failed for {target.spec}: {e}")

    if os.name == "nt":
        try:
            ps = (f"Find-NetRoute -RemoteIPAddress {ip} | Where-Object NextHop | "
                  f"Select-Object -First 1 | "
                  f"ForEach-Object {{ \"$($_.InterfaceAlias)|$($_.NextHop)\" }}")
            out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                                 capture_output=True, text=True, timeout=10).stdout.strip()
            if "|" in out:
                alias, nexthop = out.splitlines()[0].rsplit("|", 1)
                if VPN_IFACE_RE.search(alias):
                    prof = "vpn"
                elif nexthop.strip() in ("0.0.0.0", "::"):
                    prof = "lan"
                else:
                    prof = "routed"
                logger.info(f"{target.spec}: profile={prof} ({alias}, next hop {nexthop})")
                return prof
        except Exception as e:
            logger.warning(f"Find-NetRoute failed for {target.spec}: {e}")

    logger.info(f"{target.spec}: profile=routed (default, detection unavailable)")
    return "routed"


# --------------------------------------------------------------------------
# Results
# --------------------------------------------------------------------------
class Results:
    def __init__(self, live_path: str, logger: logging.Logger):
        self.live_path = live_path
        self.logger = logger
        self.hosts = {}          # ip -> dict
        self.lock = threading.Lock()
        open(live_path, "w", encoding="utf-8").close()

    def add(self, ip, target_spec, phase, reason, ports="") -> bool:
        with self.lock:
            if ip in self.hosts:
                return False
            self.hosts[ip] = {"ip": ip, "target": target_spec, "phase": phase,
                              "reason": reason, "ports": ports}
            total = len(self.hosts)
            # Append right away so a crashed or interrupted run keeps its results
            with open(self.live_path, "a", encoding="utf-8") as f:
                f.write(ip + "\n")
            detail = f"{reason}" + (f" {ports}" if ports else "")
            print(f"\r{C.CLEAR_LINE}{C.GREEN}[+] {ip:<16}{C.GREY}"
                  f"{phase:<9} {detail:<28} total: {total}{C.RESET}")
        self.logger.info(f"UP {ip} target={target_spec} phase={phase} "
                         f"reason={reason} ports={ports}")
        return True

    def count(self):
        with self.lock:
            return len(self.hosts)

    def ips(self):
        with self.lock:
            return set(self.hosts)

    def for_target(self, spec):
        with self.lock:
            return [h for h in self.hosts.values() if h["target"] == spec]

    def finalize(self, csv_path, suspicious_targets):
        rows = sorted(self.hosts.values(), key=lambda h: ip_sort_key(h["ip"]))
        with open(self.live_path, "w", encoding="utf-8") as f:
            for h in rows:
                f.write(h["ip"] + "\n")
        with open(csv_path, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["ip", "target", "phase", "reason", "open_ports", "suspicious_target"])
            for h in rows:
                w.writerow([h["ip"], h["target"], h["phase"], h["reason"], h["ports"],
                            "yes" if h["target"] in suspicious_targets else ""])


# --------------------------------------------------------------------------
# nmap execution
# --------------------------------------------------------------------------
class Scanner:
    def __init__(self, args, nmap_path, privileged, results, logger):
        self.args = args
        self.nmap = nmap_path
        self.priv = privileged
        self.results = results
        self.logger = logger
        self.probes = EXTERNAL_PROBES if args.mode == "external" else INTERNAL_PROBES
        self.procs = set()
        self.procs_lock = threading.Lock()
        self.stopping = threading.Event()

    def _common_opts(self, profile_name):
        p = PROFILES[profile_name]
        timing = self.args.timing if self.args.timing is not None else p["timing"]
        rate = self.args.max_rate if self.args.max_rate is not None else p["rate"]
        opts = ["-n", f"-T{timing}", "--max-retries", str(p["retries"])]
        if rate:
            opts += ["--max-rate", str(rate)]
        if self.args.exclude_file:
            opts += ["--excludefile", self.args.exclude_file]
        return opts

    def discovery_cmd(self, target: Target, profile_name: str):
        p = PROFILES[profile_name]
        cmd = [self.nmap, "-sn", "--reason"]
        cmd += self.probes["icmp"]
        cmd += [f"-PS{self.probes['syn']}", f"-PA{self.probes['ack']}"]
        if self.probes["udp"]:
            cmd.append(f"-PU{self.probes['udp']}")
        cmd.append("-PR" if p["arp"] else "--disable-arp-ping")
        cmd += self._common_opts(profile_name)
        cmd += ["-oX", "-", target.spec]
        return cmd

    def sweep_cmd(self, list_file: str, profile_name: str):
        cmd = [self.nmap, "-Pn", "-sS" if self.priv else "-sT", "--open", "--reason",
               "--top-ports", str(self.args.sweep_ports), "--disable-arp-ping"]
        cmd += self._common_opts(profile_name)
        cmd += ["-oX", "-", "-iL", list_file]
        return cmd

    def _run(self, cmd, on_host, label):
        """Run nmap with XML on stdout and call on_host(<host> element) as
        each host finishes. Returns True when nmap exited cleanly."""
        self.logger.debug(f"[{label}] " + " ".join(cmd))
        with self.procs_lock:
            if self.stopping.is_set():
                return False
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            except OSError as e:
                self.logger.error(f"[{label}] cannot start nmap: {e}")
                print(f"\r{C.CLEAR_LINE}{C.RED}[!] Cannot start nmap for {label}: {e}{C.RESET}")
                return False
            self.procs.add(proc)

        stderr_chunks = []
        t = threading.Thread(target=lambda: stderr_chunks.append(proc.stderr.read()),
                             daemon=True)
        t.start()

        ok = True
        try:
            for _event, elem in ET.iterparse(proc.stdout, events=("end",)):
                if elem.tag == "host":
                    try:
                        on_host(elem)
                    finally:
                        elem.clear()
        except ET.ParseError as e:
            ok = False
            self.logger.warning(f"[{label}] XML parse stopped: {e}")
        finally:
            proc.wait()
            t.join(timeout=5)
            with self.procs_lock:
                self.procs.discard(proc)

        err = b"".join(c for c in stderr_chunks if c).decode("utf-8", "replace").strip()
        if err:
            self.logger.warning(f"[{label}] nmap stderr: {err}")
        if self.stopping.is_set():
            return False
        if proc.returncode != 0:
            ok = False
            first = err.splitlines()[0] if err else f"exit code {proc.returncode}"
            print(f"\r{C.CLEAR_LINE}{C.YELLOW}[!] nmap problem on {label}: {first}{C.RESET}")
        return ok

    @staticmethod
    def _host_ip(elem):
        for a in elem.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                return a.get("addr")
        return None

    def discover(self, target: Target, profile_name: str) -> int:
        found = 0

        def on_host(elem):
            nonlocal found
            status = elem.find("status")
            if status is None or status.get("state") != "up":
                return
            ip = self._host_ip(elem)
            if ip and self.results.add(ip, target.spec, "discovery",
                                       status.get("reason", "unknown")):
                found += 1

        self._run(self.discovery_cmd(target, profile_name), on_host, target.spec)
        return found

    def sweep(self, target: Target, profile_name: str, ips) -> int:
        """Port-scan addresses that answered no discovery probe. Anything with
        an open port is alive even if it drops ICMP and the probe ports."""
        if not ips:
            return 0
        found = 0
        fd, list_file = tempfile.mkstemp(prefix="upscanner_", suffix=".txt")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("\n".join(ips) + "\n")

            def on_host(elem):
                nonlocal found
                ip = self._host_ip(elem)
                ports = []
                for port in elem.iter("port"):
                    state = port.find("state")
                    if state is not None and state.get("state") == "open":
                        ports.append(f"{port.get('portid')}/{port.get('protocol')}")
                if ip and ports and self.results.add(
                        ip, target.spec, "sweep", "open-port", ",".join(ports)):
                    found += 1

            self._run(self.sweep_cmd(list_file, profile_name), on_host,
                      f"{target.spec} (sweep)")
        finally:
            try:
                os.remove(list_file)
            except OSError:
                pass
        return found

    def kill_all(self):
        self.stopping.set()
        with self.procs_lock:
            for p in list(self.procs):
                try:
                    p.terminate()
                except Exception:
                    pass


# --------------------------------------------------------------------------
# Run a phase over all targets in parallel
# --------------------------------------------------------------------------
def run_phase(title, jobs, workers, results, scanner):
    """jobs: list of (label, callable). Shows a progress bar."""
    print(f"{C.BOLD}{C.ORANGE}══ {title} ══{C.RESET}")
    total = len(jobs)
    done = 0

    def progress():
        bar_len = 24
        filled = int(bar_len * done / total) if total else bar_len
        pct = int(100 * done / total) if total else 100
        bar = "█" * filled + "░" * (bar_len - filled)
        print(f"\r{C.CLEAR_LINE}{C.ORANGE}[{bar}] {pct:3d}%  [{done}/{total}]  "
              f"live so far: {results.count()}{C.RESET}", end="", flush=True)

    progress()
    ex = ThreadPoolExecutor(max_workers=max(1, workers))
    try:
        futs = {ex.submit(fn): label for label, fn in jobs}
        for fut in as_completed(futs):
            try:
                fut.result()
            except Exception as e:
                logging.getLogger("upscanner").error(
                    f"{futs[fut]}: {e}", exc_info=True)
                print(f"\r{C.CLEAR_LINE}{C.RED}[!] {futs[fut]}: {e}{C.RESET}")
            done += 1
            progress()
    except KeyboardInterrupt:
        # Cancel queued subnets first, then stop the running nmap processes,
        # so the pool does not sit waiting for long scans to finish.
        ex.shutdown(wait=False, cancel_futures=True)
        scanner.kill_all()
        ex.shutdown(wait=True)
        raise
    ex.shutdown(wait=True)
    print("\n")


def find_suspicious(targets, results, threshold, logger):
    """A subnet where (nearly) every address is 'up' and the answers are TCP
    RSTs is usually a firewall/load balancer answering for the whole range,
    not real hosts."""
    flagged = {}
    for t in targets:
        if t.size is None or t.size < 16:
            continue
        hosts = [h for h in results.for_target(t.spec) if h["phase"] == "discovery"]
        ratio = len(hosts) / len(t.addresses() or [1])
        if ratio < threshold:
            continue
        reasons = Counter(h["reason"] for h in hosts)
        flagged[t.spec] = (ratio, reasons)
        logger.warning(f"SUSPICIOUS {t.spec}: {ratio:.0%} up, reasons={dict(reasons)}")
    return flagged


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        prog="upscannerultimate.py",
        description=f"UP Scanner v{VERSION} - live host discovery for external and internal pentests",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  external, scope from the customer, with a port sweep of silent IPs:
    sudo python3 upscannerultimate.py -m external -f scope.txt -o live.txt --sweep

  external, slower and capped (no whitelist, IPS in the path):
    sudo python3 upscannerultimate.py -m external -f scope.txt -o live.txt -T 2 --max-rate 100

  internal, profile auto-detected per subnet (lan / vpn / routed):
    sudo python3 upscannerultimate.py -m internal -f subnets.txt -o live.txt

  internal over a VPN, exclude a few fragile hosts:
    sudo python3 upscannerultimate.py -m internal --profile vpn -f subnets.txt -o live.txt --exclude-file ot.txt
""")
    p.add_argument("-m", "--mode", required=True, choices=["external", "internal"],
                   help="external = internet-facing scope, internal = LAN/VPN/routed networks")
    p.add_argument("-f", "--file", required=True,
                   help="scope file: one CIDR / IP / nmap range per line, # for comments")
    p.add_argument("-o", "--output", required=True,
                   help="output file: live IPs, one per line, sorted")
    p.add_argument("--csv", help="details CSV (default: <output>_details.csv)")
    p.add_argument("--profile", default="auto", choices=["auto", "lan", "vpn", "routed"],
                   help="internal mode only: force a timing profile (default: auto per subnet)")
    p.add_argument("-w", "--workers", type=int, default=0,
                   help="subnets scanned in parallel (default: external 2, internal auto)")
    p.add_argument("-T", "--timing", type=int, choices=range(0, 6), metavar="0-5",
                   help="override the nmap -T template of the profile")
    p.add_argument("--max-rate", type=int,
                   help="packets/second cap per nmap process (0 = none)")
    p.add_argument("--exclude-file", help="IPs/CIDRs never to touch (nmap --excludefile)")
    p.add_argument("--sweep", action="store_true",
                   help="port-scan addresses that answered no discovery probe "
                        "(catches hosts that drop all pings; recommended for external)")
    p.add_argument("--sweep-ports", type=int, default=100, metavar="N",
                   help="top N TCP ports for --sweep (default: 100)")
    p.add_argument("--suspicious", type=float, default=0.9, metavar="RATIO",
                   help="warn when this share of a subnet is up (default: 0.9)")
    p.add_argument("--nmap", default="nmap", help="path to the nmap binary")
    p.add_argument("--no-color", action="store_true", help="plain output")
    return p


def main():
    args = build_parser().parse_args()

    # Windows consoles default to a legacy code page; keep the banner from crashing.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass

    if args.no_color or not sys.stdout.isatty():
        C.disable()
    elif os.name == "nt":
        os.system("")  # turns on ANSI colors in the Windows console

    banner()

    nmap_path = shutil.which(args.nmap)
    if not nmap_path:
        print(f"{C.RED}[!] nmap not found ({args.nmap}). Install it or pass --nmap PATH.{C.RESET}")
        sys.exit(1)
    for path, what in ((args.file, "Scope file"), (args.exclude_file, "Exclude file")):
        if path and not os.path.isfile(path):
            print(f"{C.RED}[!] {what} not found: {path}{C.RESET}")
            sys.exit(1)
    if args.mode == "external" and args.profile != "auto":
        print(f"{C.YELLOW}[!] --profile only applies to internal mode; ignored.{C.RESET}")

    targets = read_targets(args.file)
    if not targets:
        print(f"{C.RED}[!] No targets in {args.file}{C.RESET}")
        sys.exit(1)

    out_dir = os.path.dirname(os.path.abspath(args.output))
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = os.path.join(out_dir, f"upscanner_{args.mode}_{stamp}.log")
    csv_path = args.csv or os.path.splitext(args.output)[0] + "_details.csv"
    logger = setup_logger(log_file)

    priv = is_privileged()
    logger.info(f"Start v{VERSION} mode={args.mode} in={args.file} out={args.output} "
                f"priv={priv} args={vars(args)}")
    if not priv:
        print(f"{C.YELLOW}[!] Not running as root/admin: nmap cannot send ICMP, UDP, ARP or")
        print(f"    raw SYN probes and falls back to TCP connect on 80/443 only.")
        print(f"    Firewalled hosts WILL be missed. Re-run with sudo / as Administrator.{C.RESET}\n")

    # --- Profiles ---
    print(f"{C.GREY}[*] Targets ({len(targets)}):{C.RESET}")
    profiles = {}
    for t in targets:
        if args.mode == "external":
            prof = "internet"
        elif args.profile != "auto":
            prof = args.profile
        else:
            prof = detect_profile(t, logger)
        profiles[t.spec] = prof
        col = getattr(C, PROFILES[prof]["color"])
        size = f"{t.size} addr" if t.size is not None else "range"
        note = f"  {C.YELLOW}(normalized from {t.raw}){C.RESET}" if t.normalized else ""
        print(f"    {col}{prof.upper():<9}{C.RESET}{t.spec:<20}{C.GREY}{size}{C.RESET}{note}")
        if t.normalized:
            logger.info(f"Normalized {t.raw} -> {t.spec}")

    counts = Counter(profiles.values())
    if args.workers > 0:
        workers = args.workers
    elif args.mode == "external":
        workers = 2
    elif counts.get("vpn"):
        workers = 2
    elif counts.get("lan") == len(targets):
        workers = 5
    else:
        workers = 3

    total_addr = sum(t.size or 0 for t in targets)
    print(f"\n{C.GREY}[*] Mode          : {args.mode}")
    print(f"[*] Addresses     : {total_addr}" + (" (+ ranges)" if any(t.size is None for t in targets) else ""))
    print(f"[*] Workers       : {workers}")
    print(f"[*] Privileged    : {'yes' if priv else 'NO'}")
    print(f"[*] Port sweep    : {'top ' + str(args.sweep_ports) + ' TCP on silent IPs' if args.sweep else 'off'}{C.RESET}")
    print(f"{C.ORANGE}[*] Live list     : {args.output}")
    print(f"[*] Details CSV   : {csv_path}")
    print(f"[*] Log           : {log_file}{C.RESET}\n")

    results = Results(args.output, logger)
    scanner = Scanner(args, nmap_path, priv, results, logger)
    start = datetime.now()

    try:
        # --- Phase 1: discovery ---
        jobs = [(t.spec, (lambda t=t: scanner.discover(t, profiles[t.spec]))) for t in targets]
        run_phase("Phase 1: host discovery", jobs, workers, results, scanner)

        # --- Phase 2: optional port sweep on silent addresses ---
        if args.sweep:
            alive = results.ips()
            sweep_jobs, skipped, n_sweep = [], [], 0
            for t in targets:
                if t.network is None:
                    skipped.append(t.spec)
                    continue
                silent = [ip for ip in t.addresses() if ip not in alive]
                n_sweep += len(silent)
                if silent:
                    sweep_jobs.append((t.spec, (lambda t=t, s=silent:
                                                scanner.sweep(t, profiles[t.spec], s))))
            if skipped:
                print(f"{C.YELLOW}[!] Sweep skips non-CIDR targets: {', '.join(skipped)}{C.RESET}")
            if n_sweep > SWEEP_WARN_ADDRESSES:
                print(f"{C.YELLOW}[!] Sweeping {n_sweep} silent addresses x {args.sweep_ports} ports; "
                      f"this can take a long time.{C.RESET}")
            if sweep_jobs:
                print(f"{C.GREY}[*] {n_sweep} addresses gave no answer; port sweep starts.{C.RESET}")
                run_phase(f"Phase 2: port sweep (top {args.sweep_ports} TCP)",
                          sweep_jobs, workers, results, scanner)
    except KeyboardInterrupt:
        print(f"\n{C.YELLOW}[!] Interrupted. nmap stopped; results so far are kept.{C.RESET}")
        logger.warning("Interrupted by user")

    # --- Sanity check + outputs ---
    suspicious = find_suspicious(targets, results, args.suspicious, logger)
    results.finalize(csv_path, set(suspicious))

    # --- Summary ---
    dur = human_duration((datetime.now() - start).total_seconds())
    print(f"{C.ORANGE}" + "═" * 66 + f"{C.RESET}")
    print(f"{C.BOLD}{'Target':<20}{'Profile':<10}{'Live':>6}  {'Reasons'}{C.RESET}")
    for t in targets:
        hosts = results.for_target(t.spec)
        reasons = Counter(h["reason"] for h in hosts)
        top = ", ".join(f"{r} {n}" for r, n in reasons.most_common(3))
        size = f"/{t.size}" if t.size else ""
        flag = f"  {C.RED}<- check{C.RESET}" if t.spec in suspicious else ""
        print(f"{t.spec:<20}{profiles[t.spec]:<10}{len(hosts):>6}{C.GREY}{size:<6}{top}{C.RESET}{flag}")

    if suspicious:
        print(f"\n{C.RED}{C.BOLD}[!] Possible false positives:{C.RESET}")
        for spec, (ratio, reasons) in suspicious.items():
            print(f"{C.RED}    {spec}: {ratio:.0%} of addresses answered "
                  f"({', '.join(f'{r} {n}' for r, n in reasons.most_common())}).{C.RESET}")
        print(f"{C.YELLOW}    A firewall or load balancer may be answering for the whole range")
        print(f"    (typical reason: 'reset'). Verify with a port scan before handing")
        print(f"    these to Nessus; they are marked in the CSV.{C.RESET}")

    print(f"\n{C.GREEN}{C.BOLD}[✔] Finished in {dur}{C.RESET}")
    print(f"{C.BOLD}[*] Live hosts : {results.count()}{C.RESET}")
    print(f"[*] Live list  : {args.output}")
    print(f"[*] Details    : {csv_path}")
    print(f"[*] Log        : {log_file}")
    print(f"{C.ORANGE}" + "═" * 66 + f"{C.RESET}")
    logger.info(f"Done. live={results.count()} duration={dur} suspicious={list(suspicious)}")


if __name__ == "__main__":
    main()
