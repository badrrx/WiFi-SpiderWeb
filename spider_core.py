#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# =============================================================================
#  spider_core.py  –  Wi-Fi Attack Detector & Virtual Honeypot Engine
#  Target Platform : OpenWrt (ARM/MIPS) running from USB ExtRoot
#  Author          : BADR KANJAA
#  Python          : 3.8+
#  Dependencies    : scapy >= 2.5.0, python3-logging (stdlib)
#
#  LEGAL NOTICE
#  ────────────
#  This tool is intended exclusively for use on networks you own or have
#  explicit written permission to monitor and test.  Unauthorised interception
#  of wireless communications may violate local and international law (e.g.
#  CFAA, Computer Misuse Act, GDPR, etc.).  The author accepts no liability
#  for misuse.
#
#  ARCHITECTURE OVERVIEW
#  ─────────────────────
#                 ┌─────────────────────────────────────────┐
#                 │            spider_core.py                │
#                 │                                          │
#  wlan0mon ──►  │  SnifferEngine   (Scapy packet capture)  │
#                 │       │                                  │
#                 │       ▼                                  │
#                 │  AttackDetector  (Deauth / Disassoc)     │
#                 │       │                                  │
#                 │       ▼                                  │
#                 │  AttackerProfile (RSSI, MAC, rate limit) │
#                 │       │                                  │
#                 │       ▼                                  │
#                 │  HoneypotEngine  (uci / hostapd VAPs)    │
#                 │       │                                  │
#                 │       ▼                                  │
#                 │  AlertLogger     (syslog / file)         │
#                 └─────────────────────────────────────────┘
#
#  USAGE
#  ─────
#  1.  Put wlan0 into monitor mode first:
#          iw dev wlan0 interface add wlan0mon type monitor
#          ip link set wlan0mon up
#  2.  Run as root:
#          python3 spider_core.py --iface wlan0mon --threshold 5
#
#  EXTROOT DEPLOYMENT (one-time setup)
#  ────────────────────────────────────
#  opkg update && opkg install python3 python3-pip kmod-mac80211 hostapd
#  pip3 install scapy
#  cp spider_core.py /mnt/usb/usr/local/bin/
#  chmod +x /mnt/usb/usr/local/bin/spider_core.py
# =============================================================================

# ── Standard Library ─────────────────────────────────────────────────────────
import argparse
import json
import logging
import logging.handlers
import os
import random
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

# Path of the Unix Domain Socket shared with spider_attacker.py
# spider_attacker.py listens here; spider_core.py connects and writes events.
SPIDER_ATTACKER_IPC_SOCK = "/tmp/spider_ipc.sock"

# Path of the Unix Domain Socket shared with spider_web.py (dashboard API server)
# spider_web.py listens here; spider_core.py connects and writes richer JSON events.
SPIDER_WEB_IPC_SOCK = "/tmp/spider_web.sock"

# ── Third-Party (Scapy) ──────────────────────────────────────────────────────
try:
    from scapy.all import (
        Dot11,           # IEEE 802.11 base layer
        Dot11Deauth,     # Deauthentication frame body
        Dot11Disas,      # Disassociation frame body
        RadioTap,        # RadioTap header (carries RSSI, channel, etc.)
        sniff,           # Packet capture function
        conf,            # Scapy global config
    )
    # Silence Scapy's IPv6 warning on platforms without IPv6 support
    conf.verb = 0
except ImportError:
    print(
        "[FATAL] Scapy is not installed.\n"
        "  Run: pip3 install scapy\n"
        "  Or on OpenWrt: opkg install python3-pip && pip3 install scapy",
        file=sys.stderr,
    )
    sys.exit(1)


# =============================================================================
#  CONSTANTS & CONFIGURATION DEFAULTS
# =============================================================================

# Management frame subtypes (IEEE 802.11-2020, Table 9-1)
MGMT_SUBTYPE_DEAUTH    = 12   # 0xC  – Deauthentication
MGMT_SUBTYPE_DISASSOC  = 10   # 0xA  – Disassociation

# Honeypot SSID pool – mix of commonly-probed, enticing names.
# Attackers running automated scanners will probe these eagerly.
HONEYPOT_SSID_POOL: List[str] = [
    "FreeWifi_Hotspot",
    "xfinitywifi",
    "ATT-WiFi-Guest",
    "Starbucks-WiFi",
    "airport_free_wifi",
    "_Free_Internet_",
    "AndroidHotspot-7734",
    "iPhone-AP-3E2F",
    "TP-Link_EasyMesh",
    "NETGEAR_Guest",
    "Google_Stork",
    "OpenWrt-5G-Legacy",
    "SpectrumWifi-Pass",
    "CableWifi-Public",
    "Boingo_Hotspot",
    "TWCWifi-Passpoint",
    "CoxWifi",
    "MySpectrumWiFi-Trap",
    "SkyQ_Hub_Decoy",
    "VirginMedia-Bait",
]

# Number of honeypot VAPs to activate simultaneously (hardware-limited)
HONEYPOT_VAP_COUNT = 10

# Default burst-detection window (seconds)
DEFAULT_DETECTION_WINDOW = 5

# Default deauth/disassoc frame threshold per window to trigger honeypot
DEFAULT_BURST_THRESHOLD = 5

# Maximum honeypot re-arm interval (seconds) to avoid log/resource flood
HONEYPOT_REARM_INTERVAL = 60

# RadioTap RSSI field offset hint (scapy parses this automatically via
# RadioTap layer; kept here for documentation purposes)
RADIOTAP_RSSI_FIELD = "dBm_AntSignal"


# =============================================================================
#  LOGGER SETUP
# =============================================================================

def build_logger(log_file: Optional[str] = None, verbose: bool = False) -> logging.Logger:
    """
    Configure a dual-handler logger:
      • SysLogHandler  → /dev/log  (integrates with OpenWrt's logd / syslog)
      • RotatingFileHandler → log_file  (persistent on USB ExtRoot)
      • StreamHandler  → stdout  (for interactive debugging)

    The rotating file handler caps each log at 1 MB with 3 backups,
    keeping disk usage bounded on low-storage embedded systems.
    """
    logger = logging.getLogger("spider_core")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    fmt = logging.Formatter(
        fmt="%(asctime)s  [%(levelname)-8s]  %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    # ── Console handler ───────────────────────────────────────────────────────
    console_h = logging.StreamHandler(sys.stdout)
    console_h.setFormatter(fmt)
    console_h.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.addHandler(console_h)

    # ── Syslog handler (OpenWrt logd listens on /dev/log) ────────────────────
    syslog_sock = "/dev/log"
    if os.path.exists(syslog_sock):
        try:
            syslog_h = logging.handlers.SysLogHandler(address=syslog_sock)
            syslog_h.setFormatter(fmt)
            syslog_h.setLevel(logging.WARNING)  # Only important events to syslog
            logger.addHandler(syslog_h)
        except OSError:
            pass  # Silently skip if socket is unavailable

    # ── Rotating file handler (USB ExtRoot) ───────────────────────────────────
    if log_file:
        try:
            log_dir = os.path.dirname(log_file)
            if log_dir:
                os.makedirs(log_dir, exist_ok=True)
            file_h = logging.handlers.RotatingFileHandler(
                log_file,
                maxBytes=1 * 1024 * 1024,   # 1 MB per file
                backupCount=3,              # Keep 3 rotated files
                encoding="utf-8",
            )
            file_h.setFormatter(fmt)
            file_h.setLevel(logging.DEBUG)
            logger.addHandler(file_h)
        except OSError as exc:
            logger.warning("Cannot open log file %s: %s", log_file, exc)

    return logger


# =============================================================================
#  ATTACKER PROFILE  (Thread-safe)
# =============================================================================

class AttackerProfile:
    """
    Tracks per-MAC metadata for a suspected attacker.

    Attributes
    ──────────
    mac        : Source MAC address of the attacker.
    rssi       : Last observed RSSI (dBm).  Negative values (e.g. -65 dBm).
    frame_count: Total frames attributed to this attacker.
    first_seen : UTC timestamp of first observed frame.
    last_seen  : UTC timestamp of most recent observed frame.
    honeypot_armed : Whether the honeypot was already deployed for this MAC.
    """

    def __init__(self, mac: str, rssi: int) -> None:
        self.mac           : str      = mac
        self.rssi          : int      = rssi
        self.frame_count   : int      = 1
        self.first_seen    : datetime = datetime.now(tz=timezone.utc)
        self.last_seen     : datetime = datetime.now(tz=timezone.utc)
        self.honeypot_armed: bool     = False
        self._lock         : threading.Lock = threading.Lock()

    def update(self, rssi: int) -> None:
        """Thread-safe update after a new frame is observed from this MAC."""
        with self._lock:
            self.rssi        = rssi  # Use latest RSSI (attacker may be moving)
            self.frame_count += 1
            self.last_seen   = datetime.now(tz=timezone.utc)

    def mark_honeypot_armed(self) -> None:
        with self._lock:
            self.honeypot_armed = True

    def summary(self) -> str:
        with self._lock:
            return (
                f"MAC={self.mac}  RSSI={self.rssi} dBm  "
                f"Frames={self.frame_count}  "
                f"First={self.first_seen.strftime('%H:%M:%S')}  "
                f"Last={self.last_seen.strftime('%H:%M:%S')}"
            )


# =============================================================================
#  ATTACK DETECTOR  (Sliding-window burst detection)
# =============================================================================

class AttackDetector:
    """
    Detects Deauthentication / Disassociation frame bursts using a
    fixed-size sliding time window.

    Algorithm
    ─────────
    For each source MAC, maintain a list of timestamps for deauth/disassoc
    frames.  On each new frame:
      1. Prune timestamps older than `window_seconds`.
      2. Append the current timestamp.
      3. If len(timestamps) >= threshold → burst detected → trigger callback.

    This approach is O(N) per packet per unique MAC but is extremely
    memory-efficient on low-RAM routers (< 64 MB) because the timestamp
    list is self-pruning and never grows beyond `threshold` entries after
    the initial window fills.
    """

    def __init__(
        self,
        threshold: int,
        window_seconds: float,
        on_attack_detected,  # Callable[[AttackerProfile], None]
        logger: logging.Logger,
    ) -> None:
        self.threshold      = threshold
        self.window_seconds = window_seconds
        self.on_attack      = on_attack_detected
        self.log            = logger

        # Mac → [epoch timestamps of deauth/disassoc frames]
        self._timestamps: Dict[str, List[float]] = defaultdict(list)

        # Mac → AttackerProfile (tracks RSSI, count, etc.)
        self._profiles: Dict[str, AttackerProfile] = {}

        # Set of MACs for which the attack callback has already fired
        # within the current burst window (prevents callback storms)
        self._alerted: Set[str] = set()

        # Lock protects _timestamps, _profiles, _alerted
        self._lock = threading.Lock()

    def process_frame(self, mac: str, rssi: int) -> None:
        """
        Called for every Deauth/Disassoc frame received.

        Parameters
        ──────────
        mac  : Source MAC address string  (e.g. "aa:bb:cc:dd:ee:ff")
        rssi : Signal strength in dBm     (e.g. -72)
        """
        now = time.monotonic()

        with self._lock:
            # ── Slide the window: drop stale timestamps ───────────────────────
            ts_list = self._timestamps[mac]
            cutoff   = now - self.window_seconds
            # In-place prune is more memory-efficient than list comprehension
            # because it avoids allocating a new list object on each call.
            while ts_list and ts_list[0] < cutoff:
                ts_list.pop(0)

            ts_list.append(now)

            # ── Update or create attacker profile ─────────────────────────────
            if mac in self._profiles:
                self._profiles[mac].update(rssi)
            else:
                self._profiles[mac] = AttackerProfile(mac=mac, rssi=rssi)

            # ── Check burst threshold ─────────────────────────────────────────
            if len(ts_list) >= self.threshold and mac not in self._alerted:
                self._alerted.add(mac)
                profile = self._profiles[mac]
                # Fire callback outside the lock to avoid deadlock if the
                # callback itself tries to acquire _lock (e.g. via cleanup)
                threading.Thread(
                    target=self.on_attack,
                    args=(profile,),
                    daemon=True,
                    name=f"attack-cb-{mac}",
                ).start()

    def clear_alert(self, mac: str) -> None:
        """
        Remove a MAC from the alerted set so future bursts can re-trigger.
        Called by the honeypot engine after HONEYPOT_REARM_INTERVAL seconds.
        """
        with self._lock:
            self._alerted.discard(mac)

    def known_attackers(self) -> List[AttackerProfile]:
        """Return a snapshot of all currently tracked attacker profiles."""
        with self._lock:
            return list(self._profiles.values())


# =============================================================================
#  HONEYPOT ENGINE  (OpenWrt UCI / hostapd Virtual APs)
# =============================================================================

class HoneypotEngine:
    """
    Deploys up to HONEYPOT_VAP_COUNT fake Wi-Fi networks (Virtual APs) on
    OpenWrt by manipulating the UCI wireless configuration and triggering
    a targeted `wifi reload` on the affected radio.

    Strategy
    ────────
    • Each honeypot SSID is paired with a randomised, locally-administered
      MAC address (LAA bit set: second nibble of first byte is 2/6/A/E).
    • SSIDs are chosen at random from HONEYPOT_SSID_POOL to ensure variety
      across different attack events.
    • Open (no encryption) networks are used intentionally — the attacker's
      tools are expected to connect automatically to open networks.
    • A monitoring thread watches for association events on honeypot VAPs
      (via `logread -f` / `hostapd_cli`) to log attacker device metadata.

    OpenWrt UCI wireless interface schema used
    ───────────────────────────────────────────
    config wifi-iface 'spider_vap_N'
        option device  'radio0'
        option mode    'ap'
        option ssid    '<chosen SSID>'
        option bssid   '<random LAA MAC>'
        option encryption 'none'
        option disabled '0'

    LIMITATIONS (hardware-specific)
    ────────────────────────────────
    • The number of simultaneous VAPs is limited by the Wi-Fi driver
      (ath9k / ath10k typically allow 8; mt76 allows 16).
    • Calling `wifi reload` briefly disrupts all active AP clients.
      In a production deployment, consider using `hostapd_cli` commands
      to add interfaces dynamically without a full reload.
    • Requires root access and UCI/hostapd installed.
    """

    # Class-level set of currently active honeypot UCI section names
    _active_sections: Set[str] = set()
    _engine_lock = threading.Lock()

    def __init__(
        self,
        radio: str,
        logger: logging.Logger,
        dry_run: bool = False,
    ) -> None:
        """
        Parameters
        ──────────
        radio   : OpenWrt radio name, e.g. 'radio0'
        logger  : Shared logger instance
        dry_run : If True, print UCI commands instead of executing them
                  (useful for development on non-OpenWrt systems)
        """
        self.radio   = radio
        self.log     = logger
        self.dry_run = dry_run

        # Tracks section names created by this engine instance for cleanup
        self._my_sections: List[str] = []

    # ──────────────────────────────────────────────────────────────────────────
    #  Internal helpers
    # ──────────────────────────────────────────────────────────────────────────

    @staticmethod
    def _random_laa_mac() -> str:
        """
        Generate a random Locally Administered Address (LAA) MAC.

        LAA convention: bit 1 of the first octet is set (0x02).
        This avoids OUI conflicts with real manufacturers and signals
        clearly (in your own analysis) that the MAC is synthetic.

        Example output: "02:4f:a3:1b:9e:c7"
        """
        octets = [random.randint(0, 255) for _ in range(6)]
        # Set locally administered bit, clear multicast bit
        octets[0] = (octets[0] | 0x02) & 0xFE
        return ":".join(f"{b:02x}" for b in octets)

    def _run(self, cmd: List[str], timeout: int = 10) -> Tuple[int, str, str]:
        """
        Execute a shell command safely (no shell=True) with a timeout.

        Returns (returncode, stdout, stderr).
        On timeout or OS error, returns (-1, '', error_message).

        Security note: Never pass user-controlled strings directly into cmd
        without validation.  All inputs here are either constants or MAC
        addresses validated by _validate_mac().
        """
        if self.dry_run:
            self.log.debug("[DRY-RUN] Would execute: %s", " ".join(cmd))
            return (0, "", "")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,          # Handle non-zero RC ourselves
            )
            return (result.returncode, result.stdout.strip(), result.stderr.strip())
        except subprocess.TimeoutExpired:
            self.log.error("Command timed out after %ds: %s", timeout, " ".join(cmd))
            return (-1, "", "timeout")
        except OSError as exc:
            self.log.error("OS error running %s: %s", " ".join(cmd), exc)
            return (-1, "", str(exc))

    @staticmethod
    def _validate_mac(mac: str) -> bool:
        """Validate MAC address format before using it in UCI commands."""
        pattern = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
        return bool(pattern.match(mac))

    @staticmethod
    def _sanitise_ssid(ssid: str) -> str:
        """
        Remove characters that could break UCI quoting or shell interpretation.
        UCI SSID values are single-quoted, so we strip single quotes and
        limit length to 32 bytes (IEEE 802.11 maximum).
        """
        safe = re.sub(r"['\\\x00-\x1f\x7f]", "", ssid)
        return safe[:32]

    # ──────────────────────────────────────────────────────────────────────────
    #  Core honeypot lifecycle
    # ──────────────────────────────────────────────────────────────────────────

    def deploy(self, attacker_profile: AttackerProfile) -> bool:
        """
        Activate HONEYPOT_VAP_COUNT fake Wi-Fi networks to distract the
        attacker identified in `attacker_profile`.

        Returns True if deployment was initiated, False on failure.
        """
        with HoneypotEngine._engine_lock:
            # ── Guard: avoid redundant deployment for the same attacker ───────
            if attacker_profile.honeypot_armed:
                self.log.debug(
                    "Honeypot already armed for %s, skipping.", attacker_profile.mac
                )
                return False

            self.log.warning(
                "🕷  HONEYPOT DEPLOYING against attacker %s", attacker_profile.summary()
            )

            # ── Select and shuffle SSID pool ──────────────────────────────────
            chosen_ssids = random.sample(
                HONEYPOT_SSID_POOL,
                min(HONEYPOT_VAP_COUNT, len(HONEYPOT_SSID_POOL)),
            )

            success_count = 0
            section_names = []

            for idx, ssid in enumerate(chosen_ssids):
                section = f"spider_vap_{idx}"
                mac     = self._random_laa_mac()
                safe_ssid = self._sanitise_ssid(ssid)

                if not self._setup_uci_vap(section, safe_ssid, mac):
                    self.log.error("Failed to configure VAP %d (%s)", idx, safe_ssid)
                    continue

                section_names.append(section)
                success_count += 1
                self.log.info(
                    "  ✓ Honeypot VAP %d: SSID='%s'  BSSID=%s", idx, safe_ssid, mac
                )

            if success_count == 0:
                self.log.error("No honeypot VAPs could be configured.  Aborting.")
                return False

            # ── Commit UCI changes and reload wireless subsystem ──────────────
            if not self._commit_and_reload():
                self.log.error("UCI commit/wifi reload failed.  VAPs may not be active.")
                return False

            self._my_sections.extend(section_names)
            HoneypotEngine._active_sections.update(section_names)
            attacker_profile.mark_honeypot_armed()

            self.log.warning(
                "🕷  HONEYPOT ACTIVE: %d/%d VAPs deployed against %s",
                success_count,
                HONEYPOT_VAP_COUNT,
                attacker_profile.mac,
            )
            return True

    def teardown(self) -> None:
        """
        Remove all honeypot VAPs created by this engine instance and
        reload the wireless subsystem to restore normal operation.

        Called automatically on SIGTERM / SIGINT (via SpiderCore.shutdown).
        """
        if not self._my_sections:
            return

        self.log.info("Tearing down %d honeypot VAP(s)...", len(self._my_sections))

        with HoneypotEngine._engine_lock:
            for section in self._my_sections:
                rc, _, err = self._run(["uci", "delete", f"wireless.{section}"])
                if rc != 0:
                    self.log.warning("Could not delete UCI section %s: %s", section, err)
                else:
                    self.log.debug("Deleted UCI section: %s", section)
                HoneypotEngine._active_sections.discard(section)

            self._my_sections.clear()
            self._commit_and_reload()
            self.log.info("Honeypot teardown complete.  Wireless restored.")

    # ──────────────────────────────────────────────────────────────────────────
    #  UCI helpers
    # ──────────────────────────────────────────────────────────────────────────

    def _setup_uci_vap(self, section: str, ssid: str, mac: str) -> bool:
        """
        Create a single UCI wifi-iface section for a honeypot VAP.

        UCI command sequence:
          uci set wireless.<section>=wifi-iface
          uci set wireless.<section>.device=<radio>
          uci set wireless.<section>.mode=ap
          uci set wireless.<section>.ssid=<ssid>
          uci set wireless.<section>.bssid=<mac>
          uci set wireless.<section>.encryption=none
          uci set wireless.<section>.disabled=0

        We deliberately do NOT call `uci commit` here; that is done once
        after all VAPs are configured to minimise write cycles on the
        flash/USB storage.
        """
        if not self._validate_mac(mac):
            self.log.error("Invalid MAC address generated: %s", mac)
            return False

        uci_pairs = [
            (f"wireless.{section}",                "wifi-iface"),
            (f"wireless.{section}.device",         self.radio),
            (f"wireless.{section}.mode",           "ap"),
            (f"wireless.{section}.ssid",           ssid),
            (f"wireless.{section}.bssid",          mac),
            (f"wireless.{section}.encryption",     "none"),
            (f"wireless.{section}.disabled",       "0"),
            # Hide from naive SSID lists but still beaconing
            # (f"wireless.{section}.hidden",       "0"),
        ]

        for key, val in uci_pairs:
            rc, _, err = self._run(["uci", "set", f"{key}={val}"])
            if rc != 0:
                self.log.error("UCI set failed [%s=%s]: %s", key, val, err)
                return False

        return True

    def _commit_and_reload(self) -> bool:
        """
        Commit pending UCI changes to flash and reload only the wireless
        subsystem (not the full network stack) to minimise disruption.

        `wifi reload` is less disruptive than `wifi down && wifi up` but
        still causes a brief beacon hiatus (~1–2 s).
        """
        rc, _, err = self._run(["uci", "commit", "wireless"])
        if rc != 0:
            self.log.error("uci commit wireless failed: %s", err)
            return False

        rc, _, err = self._run(["wifi", "reload"], timeout=30)
        if rc != 0:
            self.log.error("wifi reload failed: %s", err)
            return False

        return True


# =============================================================================
#  SNIFFER ENGINE  (Scapy packet capture loop)
# =============================================================================

class SnifferEngine:
    """
    Captures 802.11 management frames on a monitor-mode interface and
    dispatches Deauth / Disassoc frames to the AttackDetector.

    Design notes
    ────────────
    • Uses Scapy's `sniff()` with `store=False` to avoid accumulating
      packets in RAM — critical on routers with ≤ 64 MB RAM.
    • The BPF filter `type mgt subtype deauth` is applied in the kernel
      before packets reach Python, dramatically reducing CPU usage.
    • A separate thread runs the sniff loop so the main thread can handle
      signals cleanly.
    """

    # BPF filter to capture ONLY management frames (type 0) of subtypes
    # deauth (12) and disassoc (10).  This is evaluated by the kernel
    # pcap/libpcap layer and keeps Python-side processing minimal.
    _BPF_FILTER = "type mgt subtype deauth or type mgt subtype disassoc"

    def __init__(
        self,
        iface: str,
        detector: "AttackDetector",
        logger: logging.Logger,
    ) -> None:
        self.iface    = iface
        self.detector = detector
        self.log      = logger

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # Counters for runtime statistics (not persisted; in-memory only)
        self.packets_seen   = 0
        self.deauth_count   = 0
        self.disassoc_count = 0

    def start(self) -> None:
        """Spawn the sniffer in a daemon thread."""
        self._thread = threading.Thread(
            target=self._sniff_loop,
            name="sniffer",
            daemon=True,
        )
        self._thread.start()
        self.log.info("Sniffer started on interface: %s", self.iface)
        self.log.info("BPF filter: '%s'", self._BPF_FILTER)

    def stop(self) -> None:
        """Signal the sniffer to stop gracefully."""
        self._stop_event.set()
        # Scapy's sniff() is unblocked when stop_filter returns True
        self.log.info("Sniffer stop requested.")

    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ──────────────────────────────────────────────────────────────────────────
    #  Internal methods
    # ──────────────────────────────────────────────────────────────────────────

    def _stop_filter(self, _pkt) -> bool:
        """
        Scapy calls this after each packet.  Returning True stops sniff().
        We check our threading Event so stop() can break the loop cleanly.
        """
        return self._stop_event.is_set()

    def _extract_rssi(self, pkt) -> int:
        """
        Extract RSSI from the RadioTap header.

        RadioTap is prepended by the Wi-Fi driver/firmware and contains
        PHY-layer metadata: signal strength, noise floor, channel, data rate.

        Returns RSSI in dBm (typically -30 to -95).
        Returns 0 if RadioTap layer is absent (shouldn't happen in monitor
        mode, but handled defensively).
        """
        if pkt.haslayer(RadioTap):
            # Scapy parses dBm_AntSignal as a signed 8-bit integer
            rssi = getattr(pkt[RadioTap], RADIOTAP_RSSI_FIELD, None)
            if rssi is not None:
                return int(rssi)
        return 0  # Unknown RSSI

    def _packet_handler(self, pkt) -> None:
        """
        Callback invoked by Scapy for every captured packet.

        Parses the 802.11 frame, validates it as Deauth or Disassoc,
        extracts the source MAC and RSSI, then forwards to the detector.

        This method must be fast (< 1 ms) because it runs in the capture
        thread and holds up the packet queue if it blocks.
        """
        self.packets_seen += 1

        # ── Validate: must have 802.11 base layer ─────────────────────────────
        if not pkt.haslayer(Dot11):
            return

        dot11 = pkt[Dot11]

        # ── Check frame type: 0 = Management ──────────────────────────────────
        # Dot11.type: 0=Mgmt, 1=Ctrl, 2=Data
        if dot11.type != 0:
            return

        subtype = dot11.subtype

        # ── Check subtype: Deauth (12) or Disassoc (10) ───────────────────────
        if subtype not in (MGMT_SUBTYPE_DEAUTH, MGMT_SUBTYPE_DISASSOC):
            return

        # ── Extract source MAC (addr2 = Transmitter Address in mgmt frames) ──
        src_mac: Optional[str] = dot11.addr2
        if not src_mac:
            return

        # Normalise to lowercase colon-separated notation
        src_mac = src_mac.lower()

        # ── Extract RSSI ──────────────────────────────────────────────────────
        rssi = self._extract_rssi(pkt)

        # ── Debug log (verbose mode only, avoids I/O overhead in production) ──
        frame_type = "DEAUTH" if subtype == MGMT_SUBTYPE_DEAUTH else "DISASSOC"
        self.log.debug(
            "%-9s  src=%s  dst=%s  rssi=%d dBm",
            frame_type,
            src_mac,
            dot11.addr1 or "ff:ff:ff:ff:ff:ff",
            rssi,
        )

        # ── Update statistics ─────────────────────────────────────────────────
        if subtype == MGMT_SUBTYPE_DEAUTH:
            self.deauth_count += 1
        else:
            self.disassoc_count += 1

        # ── Forward to burst detector ─────────────────────────────────────────
        self.detector.process_frame(mac=src_mac, rssi=rssi)

    def _sniff_loop(self) -> None:
        """
        Main capture loop.  Runs inside the sniffer daemon thread.

        sniff() parameters:
          iface      – Monitor-mode interface name
          prn        – Per-packet callback (our _packet_handler)
          filter     – BPF expression evaluated in kernel
          store      – False: do NOT buffer packets in RAM
          stop_filter– Called after each packet; returns True to stop
        """
        try:
            sniff(
                iface=self.iface,
                prn=self._packet_handler,
                filter=self._BPF_FILTER,
                store=False,       # ← Critical for memory-constrained routers
                stop_filter=self._stop_filter,
            )
        except OSError as exc:
            self.log.critical(
                "Sniffer failed on %s: %s\n"
                "  → Ensure the interface is in monitor mode:\n"
                "      iw dev %s interface add %smon type monitor\n"
                "      ip link set %smon up",
                self.iface,
                exc,
                self.iface.replace("mon", ""),
                self.iface.replace("mon", ""),
                self.iface.replace("mon", ""),
            )
        except Exception as exc:  # noqa: BLE001 – catch-all for embedded robustness
            self.log.critical("Unexpected sniffer error: %s", exc, exc_info=True)


# =============================================================================
#  SPIDER CORE  (Orchestrator)
# =============================================================================

class SpiderCore:
    """
    Top-level orchestrator that wires together:
      SnifferEngine → AttackDetector → HoneypotEngine → AlertLogger

    Lifecycle
    ─────────
    SpiderCore.run() blocks the main thread until SIGINT or SIGTERM.
    All sub-components run in daemon threads so they are automatically
    reaped when the main thread exits.
    """

    def __init__(self, args: argparse.Namespace) -> None:
        self.args    = args
        self.log     = build_logger(log_file=args.log_file, verbose=args.verbose)

        # ── Sub-components ────────────────────────────────────────────────────
        self.honeypot = HoneypotEngine(
            radio=args.radio,
            logger=self.log,
            dry_run=args.dry_run,
        )

        self.detector = AttackDetector(
            threshold=args.threshold,
            window_seconds=args.window,
            on_attack_detected=self._on_attack,
            logger=self.log,
        )

        self.sniffer = SnifferEngine(
            iface=args.iface,
            detector=self.detector,
            logger=self.log,
        )

        # ── State ─────────────────────────────────────────────────────────────
        self._shutdown_event = threading.Event()

        # Register POSIX signal handlers for clean shutdown
        signal.signal(signal.SIGINT,  self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    # ──────────────────────────────────────────────────────────────────────────
    #  Public entry point
    # ──────────────────────────────────────────────────────────────────────────

    def run(self) -> None:
        """Start all engines and block until shutdown is requested."""
        self._print_banner()
        self._preflight_checks()

        self.sniffer.start()

        # ── Status reporter thread ────────────────────────────────────────────
        # Logs a brief status line every 60 s so operators know the process
        # is alive (important for unattended ExtRoot deployments).
        reporter = threading.Thread(
            target=self._status_reporter,
            name="reporter",
            daemon=True,
        )
        reporter.start()

        self.log.info(
            "Spider Core active.  Listening on %s  "
            "(threshold=%d frames / %ds window).",
            self.args.iface,
            self.args.threshold,
            self.args.window,
        )
        self.log.info("Press Ctrl+C to stop.")

        # Block main thread until signal or error
        self._shutdown_event.wait()
        self._shutdown()

    # ──────────────────────────────────────────────────────────────────────────
    #  Callbacks
    # ──────────────────────────────────────────────────────────────────────────

    def _on_attack(self, profile: AttackerProfile) -> None:
        """
        Invoked by AttackDetector (in a dedicated thread) when a burst is
        detected.

        Actions:
          1. Log a high-priority ALERT with attacker metadata.
          2. Notify spider_attacker.py via IPC Unix socket.
          3. Deploy virtual honeypot networks.
          4. Schedule re-arm so future bursts from the same MAC are detected.
        """
        self.log.warning(
            "⚠️  ATTACK DETECTED  ──  %s",
            profile.summary(),
        )
        self.log.warning(
            "   Signal estimate: %s  (attacker is %s)",
            self._rssi_label(profile.rssi),
            self._rssi_distance_hint(profile.rssi),
        )

        # ── Notify spider_attacker.py (non-blocking, best-effort) ─────────────
        # If spider_attacker.py is not running the send is silently skipped.
        self._notify_attacker_engine(profile)

        # ── Notify spider_web.py dashboard (non-blocking, best-effort) ─────────
        # Sends a richer JSON event (includes frame count + timestamp) so the
        # browser dashboard can update the radar and attacker table in real-time.
        self._notify_web_server(profile)

        # ── Trigger honeypot deployment ───────────────────────────────────────
        if not self.args.no_honeypot:
            self.honeypot.deploy(profile)
        else:
            self.log.info("Honeypot disabled by --no-honeypot flag.")

        # ── Re-arm the detector after HONEYPOT_REARM_INTERVAL seconds ────────
        # This allows subsequent bursts from the same MAC to trigger again
        # in case the attacker rotates tools or pauses briefly.
        def rearm():
            time.sleep(HONEYPOT_REARM_INTERVAL)
            self.detector.clear_alert(profile.mac)
            self.log.info("Detector re-armed for %s", profile.mac)

        threading.Thread(target=rearm, daemon=True, name=f"rearm-{profile.mac}").start()

    def _notify_attacker_engine(self, profile: AttackerProfile) -> None:
        """
        Send a JSON event to spider_attacker.py over the shared Unix Domain
        Socket.  The event is a single UTF-8 line terminated by '\n'.

        JSON schema:
          {"mac": "aa:bb:cc:dd:ee:ff", "ip": "<optional>", "rssi": -62}

        The IP field is omitted here (spider_core.py operates at Layer 2 and
        does not resolve IP addresses).  spider_attacker.py can resolve it
        independently from the ARP table once the attacker associates with a
        honeypot VAP.

        Failure modes handled:
          • ENOENT  – spider_attacker.py not running (socket does not exist)
          • ECONNREFUSED – socket exists but no listener
          • Timeout – listener is overloaded
        All failures are logged at DEBUG level and do NOT raise exceptions,
        keeping this non-blocking for the main detection path.
        """
        if not os.path.exists(SPIDER_ATTACKER_IPC_SOCK):
            self.log.debug(
                "spider_attacker.py IPC socket not found (%s) — "
                "countermeasure engine may not be running.",
                SPIDER_ATTACKER_IPC_SOCK,
            )
            return

        event = json.dumps(
            {"mac": profile.mac, "rssi": profile.rssi},
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"

        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)          # Non-blocking; 2 s is generous
                s.connect(SPIDER_ATTACKER_IPC_SOCK)
                s.sendall(event)
            self.log.info(
                "IPC: notified spider_attacker.py  mac=%s", profile.mac
            )
        except (OSError, socket.timeout) as exc:
            self.log.debug("IPC notify failed: %s", exc)

    def _notify_web_server(self, profile: AttackerProfile) -> None:
        """
        Send a rich JSON event to spider_web.py over SPIDER_WEB_IPC_SOCK.

        JSON schema (superset of the attacker IPC schema):
          {
            "type":   "attack_detected",
            "mac":    "aa:bb:cc:dd:ee:ff",
            "rssi":   -62,
            "frames": 7,
            "ts":     "2026-05-29T17:23:11"
          }

        Failure modes handled identically to _notify_attacker_engine:
          • ENOENT  – spider_web.py not running (socket does not exist)
          • ECONNREFUSED – socket exists but no listener
          • Timeout – silently dropped (non-blocking path)
        """
        if not os.path.exists(SPIDER_WEB_IPC_SOCK):
            return  # Dashboard server not running — skip silently

        event = json.dumps(
            {
                "type":   "attack_detected",
                "mac":    profile.mac,
                "rssi":   profile.rssi,
                "frames": profile.frame_count,
                "ts":     datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
            },
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"

        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(1.0)             # Tight timeout — never block the sniffer
                s.connect(SPIDER_WEB_IPC_SOCK)
                s.sendall(event)
            self.log.debug("Web IPC: notified spider_web.py  mac=%s", profile.mac)
        except (OSError, socket.timeout) as exc:
            self.log.debug("Web IPC notify failed: %s", exc)

    def _signal_handler(self, signum, _frame) -> None:
        """Handle SIGINT / SIGTERM gracefully."""
        self.log.info("Signal %d received.  Initiating shutdown...", signum)
        self._shutdown_event.set()

    # ──────────────────────────────────────────────────────────────────────────
    #  Shutdown
    # ──────────────────────────────────────────────────────────────────────────

    def _shutdown(self) -> None:
        """Orderly shutdown sequence."""
        self.log.info("Shutting down Spider Core...")

        # 1. Stop capturing new packets
        self.sniffer.stop()

        # 2. Remove honeypot VAPs and restore clean wireless state
        self.honeypot.teardown()

        # 3. Print final statistics
        self.log.info(
            "Session statistics:  packets=%d  deauths=%d  disassocs=%d  "
            "attackers=%d",
            self.sniffer.packets_seen,
            self.sniffer.deauth_count,
            self.sniffer.disassoc_count,
            len(self.detector.known_attackers()),
        )

        self.log.info("Spider Core stopped cleanly.  Goodbye.")

    # ──────────────────────────────────────────────────────────────────────────
    #  Preflight & utilities
    # ──────────────────────────────────────────────────────────────────────────

    def _preflight_checks(self) -> None:
        """
        Validate operating environment before starting capture.
        Warns but does not abort — the router may have a non-standard
        toolchain that still works correctly.
        """
        self.log.info("Running preflight checks...")

        # ── Root check ────────────────────────────────────────────────────────
        if os.geteuid() != 0:
            self.log.critical(
                "spider_core.py must run as root (current UID=%d).  "
                "Packet capture requires CAP_NET_RAW.",
                os.geteuid(),
            )
            sys.exit(1)

        # ── Interface existence check ─────────────────────────────────────────
        iface_path = f"/sys/class/net/{self.args.iface}"
        if not os.path.exists(iface_path):
            self.log.critical(
                "Interface '%s' not found.  Available interfaces:\n  %s",
                self.args.iface,
                "  ".join(os.listdir("/sys/class/net/")),
            )
            sys.exit(1)

        # ── Monitor mode check ────────────────────────────────────────────────
        type_path = f"{iface_path}/type"
        try:
            with open(type_path) as f:
                iftype = int(f.read().strip())
            # ARPHRD_IEEE80211_RADIOTAP = 803 (monitor mode with RadioTap)
            if iftype != 803:
                self.log.warning(
                    "Interface '%s' does not appear to be in monitor mode "
                    "(type=%d, expected 803).  Capture may fail.",
                    self.args.iface,
                    iftype,
                )
            else:
                self.log.info("Interface '%s' confirmed in monitor mode (type=803).", self.args.iface)
        except (OSError, ValueError):
            self.log.warning("Could not verify monitor mode for '%s'.", self.args.iface)

        # ── UCI availability check (only warn; dry_run bypasses execution) ────
        if not self.args.no_honeypot and not self.args.dry_run:
            uci_path = "/sbin/uci"
            if not os.path.exists(uci_path):
                self.log.warning(
                    "UCI not found at %s.  Honeypot deployment will fail.\n"
                    "  Run: opkg install uci  (or use --no-honeypot / --dry-run)",
                    uci_path,
                )

        self.log.info("Preflight complete.")

    def _status_reporter(self) -> None:
        """
        Periodically logs runtime statistics so operators can confirm the
        process is alive during unattended deployment on ExtRoot.
        """
        interval = 60  # seconds
        while not self._shutdown_event.is_set():
            self._shutdown_event.wait(timeout=interval)
            if not self._shutdown_event.is_set():
                self.log.info(
                    "[STATUS]  pkts=%d  deauths=%d  disassocs=%d  "
                    "unique_attackers=%d  honeypot_active=%s",
                    self.sniffer.packets_seen,
                    self.sniffer.deauth_count,
                    self.sniffer.disassoc_count,
                    len(self.detector.known_attackers()),
                    bool(HoneypotEngine._active_sections),
                )

    @staticmethod
    def _rssi_label(rssi: int) -> str:
        """Map RSSI dBm value to a human-readable signal quality label."""
        if rssi >= -50:
            return f"{rssi} dBm (Excellent – very close)"
        if rssi >= -60:
            return f"{rssi} dBm (Good)"
        if rssi >= -70:
            return f"{rssi} dBm (Fair)"
        if rssi >= -80:
            return f"{rssi} dBm (Weak)"
        return f"{rssi} dBm (Very Weak – distant or obstructed)"

    @staticmethod
    def _rssi_distance_hint(rssi: int) -> str:
        """Very rough free-space distance estimate (purely indicative)."""
        if rssi >= -50:
            return "likely < 5 m away"
        if rssi >= -65:
            return "approximately 5–20 m away"
        if rssi >= -75:
            return "approximately 20–50 m away"
        return "potentially 50+ m or through walls"

    @staticmethod
    def _print_banner() -> None:
        banner = r"""
  ███████╗██████╗ ██╗██████╗ ███████╗██████╗
  ██╔════╝██╔══██╗██║██╔══██╗██╔════╝██╔══██╗
  ███████╗██████╔╝██║██║  ██║█████╗  ██████╔╝
  ╚════██║██╔═══╝ ██║██║  ██║██╔══╝  ██╔══██╗
  ███████║██║     ██║██████╔╝███████╗██║  ██║
  ╚══════╝╚═╝     ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝
       Wi-Fi Attack Detector + Honeypot Engine
       Target: OpenWrt ExtRoot  |  by spider_core
  ─────────────────────────────────────────────"""
        print(banner, flush=True)


# =============================================================================
#  ARGUMENT PARSER
# =============================================================================

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="spider_core.py",
        description=(
            "Wi-Fi Deauth/Disassoc attack detector with automated Virtual "
            "Honeypot deployment for OpenWrt routers running from USB ExtRoot."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples
────────
  # Basic: monitor wlan0mon with defaults
  python3 spider_core.py --iface wlan0mon

  # Stricter: alert after 3 frames in a 3-second window
  python3 spider_core.py --iface wlan0mon --threshold 3 --window 3

  # Log to USB ExtRoot file, dry-run honeypot
  python3 spider_core.py --iface wlan0mon --log-file /mnt/usb/spider.log --dry-run

  # Passive only (no honeypot)
  python3 spider_core.py --iface wlan0mon --no-honeypot --verbose

Setup (one-time)
────────────────
  iw dev wlan0 interface add wlan0mon type monitor
  ip link set wlan0mon up
        """,
    )

    parser.add_argument(
        "--iface",
        default="wlan0mon",
        metavar="INTERFACE",
        help="Monitor-mode interface to sniff (default: wlan0mon)",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=DEFAULT_BURST_THRESHOLD,
        metavar="N",
        help=(
            f"Deauth/Disassoc frames per window to trigger alert "
            f"(default: {DEFAULT_BURST_THRESHOLD})"
        ),
    )
    parser.add_argument(
        "--window",
        type=float,
        default=DEFAULT_DETECTION_WINDOW,
        metavar="SECONDS",
        help=(
            f"Sliding detection window in seconds "
            f"(default: {DEFAULT_DETECTION_WINDOW})"
        ),
    )
    parser.add_argument(
        "--radio",
        default="radio0",
        metavar="RADIO",
        help="OpenWrt radio device for honeypot VAPs (default: radio0)",
    )
    parser.add_argument(
        "--log-file",
        default=None,
        metavar="PATH",
        help="Path to rotating log file (recommended: /mnt/usb/spider.log)",
    )
    parser.add_argument(
        "--no-honeypot",
        action="store_true",
        help="Disable honeypot deployment (passive detection only)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print UCI commands instead of executing them (for testing)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable DEBUG-level logging (noisy, for development)",
    )
    return parser.parse_args()


# =============================================================================
#  ENTRY POINT
# =============================================================================

def main() -> None:
    args = parse_args()
    spider = SpiderCore(args)
    spider.run()


if __name__ == "__main__":
    main()
