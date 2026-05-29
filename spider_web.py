#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# =============================================================================
#  spider_web.py  –  Lightweight Web API & Dashboard Server
#  Part of: WiFi-SpiderWeb Cyber Defense Suite
#  Target  : OpenWrt (ARM/MIPS/x86) ≤ 64 MB RAM — stdlib ONLY, no pip required
#  Python  : 3.8+
#
#  LEGAL NOTICE
#  ─────────────
#  For use exclusively on networks you own or have written authorisation to
#  monitor. Unauthorised use may violate the CFAA, Computer Misuse Act, etc.
#
#  ARCHITECTURE
#  ─────────────
#
#   ┌──────────────────────────────────────────────────────────────────────┐
#   │  spider_web.py  (this file)                                          │
#   │                                                                      │
#   │  ThreadingTCPServer :8080                                            │
#   │    GET  /              → serve index.html                            │
#   │    GET  /api/status    → JSON snapshot (CPU, RAM, counters, PIDs)    │
#   │    GET  /api/alerts    → SSE stream  (text/event-stream)             │
#   │    POST /api/toggle    → {"action":"start"|"stop"} → manage daemons  │
#   │    POST /api/block     → {"mac":"aa:bb:cc:dd:ee:ff"} → iptables/ebt  │
#   │    GET  /api/attackers → JSON list of attacker profiles              │
#   │    OPTIONS *           → CORS preflight                              │
#   │                                                                      │
#   │  Background Threads:                                                 │
#   │    SystemMonitor  – /proc/stat + /proc/meminfo every 2 s             │
#   │    IPCSocketReader – /tmp/spider_web.sock (from spider_core.py)      │
#   │    LogFileTailer   – fallback: tail spider_core.log                  │
#   │    ProcessWatchdog – monitors subprocess PIDs, restarts if needed    │
#   └──────────────────────────────────────────────────────────────────────┘
#
#  DATA FLOW
#  ──────────
#
#   wlan0mon ──► spider_core.py ──► /tmp/spider_ipc.sock  ──► spider_attacker.py
#                     │
#                     └──► /tmp/spider_web.sock  ──► IPCSocketReader
#                                                          │
#                                                    EventBroker (fan-out)
#                                                          │
#                                          ┌───────────────┴───────────────┐
#                                     SSE client 1              SSE client 2
#                                     (browser tab)             (mobile)
#
#  DEPLOYMENT
#  ───────────
#   1. Run FIRST (start web server before sniffer):
#        python3 spider_web.py --port 8080
#
#   2. Open browser: http://<router-ip>:8080/
#
#   3. Click "Activate Spider-Web Defense" in the dashboard to launch
#      spider_core.py and spider_attacker.py automatically.
#
#   OR: launch all three manually:
#        python3 spider_attacker.py --daemon &
#        python3 spider_core.py --iface wlan0mon &
#        python3 spider_web.py &
#
#   SPIDER_CORE.PY PATCH (add web-server notification):
#   ─────────────────────────────────────────────────────
#   Run with --patch-core to automatically add web-socket notification to
#   spider_core.py, OR apply the patch manually (see _CORE_PATCH_TEXT below).
#
#   DASHBOARD INTEGRATION (index.html):
#   ──────────────────────────────────────
#   The dashboard must switch from MockWebSocket → real SSE + fetch().
#   Run with --patch-html to apply this automatically, or do it manually:
#     1. Set CFG.mockMode = false  (in the <script> block)
#     2. Uncomment the EventSource block in Dashboard._connect()
#     (The patched section is printed by: python3 spider_web.py --show-patches)
# =============================================================================

# ── Standard Library (no third-party imports) ─────────────────────────────────
import argparse
import json
import logging
import logging.handlers
import mimetypes
import os
import queue
import re
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler
from typing import Dict, List, Optional, Tuple

# ── Module-level logger ───────────────────────────────────────────────────────
log = logging.getLogger("spider_web")

# ── Constants ─────────────────────────────────────────────────────────────────
VERSION             = "1.0.0"

# Unix domain socket paths (must match spider_core.py constants)
SPIDER_ATTACKER_SOCK = "/tmp/spider_ipc.sock"    # spider_attacker.py IPC
SPIDER_WEB_SOCK      = "/tmp/spider_web.sock"    # Our IPC (spider_core.py → us)

# PID files written by spider_core.py / spider_attacker.py (matches usb_autorun.sh)
PID_FILE_CORE        = "/var/run/spider_core.pid"
PID_FILE_ATTACKER    = "/var/run/spider_attacker.pid"

# Tuning – kept low for 64 MB RAM routers
MAX_SSE_QUEUE        = 80    # max queued events per SSE client before drop
SYS_POLL_INTERVAL    = 2     # seconds between CPU/RAM polls
SSE_HEARTBEAT_S      = 20    # seconds between SSE keep-alive comments
LOG_TAIL_INTERVAL    = 0.5   # seconds between log-file tail checks
PROC_WATCHDOG_S      = 30    # seconds between watchdog checks

# Script directory (resolved at startup)
SCRIPT_DIR: str = ""


# =============================================================================
#  PATCH TEXT CONSTANTS
#  ─────────────────────────────────────────────────────────────────────────────
#  These are the exact strings to inject into spider_core.py and index.html.
#  Applied automatically with --patch-core / --patch-html flags.
# =============================================================================

# ── spider_core.py patch: add _notify_web_server() call inside _on_attack ────
_CORE_PATCH_ANCHOR = '        self._notify_attacker_engine(profile)'
_CORE_PATCH_INSERT = '\n        # \u2500\u2500 Also notify spider_web.py dashboard server \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\n        self._notify_web_server(profile)'
_CORE_PATCH_METHOD = '''
    def _notify_web_server(self, profile: "AttackerProfile") -> None:
        """
        Send a rich JSON event to spider_web.py via /tmp/spider_web.sock.
        This is separate from _notify_attacker_engine() to allow richer
        event data (frames, ts) that the dashboard needs.
        """
        _WEB_SOCK = "/tmp/spider_web.sock"
        if not os.path.exists(_WEB_SOCK):
            return
        event = json.dumps({
            "type":   "attack_detected",
            "mac":    profile.mac,
            "rssi":   profile.rssi,
            "frames": profile.frame_count,
            "ts":     datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
        }, separators=(",", ":")).encode("utf-8") + b"\\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(1.0)
                s.connect(_WEB_SOCK)
                s.sendall(event)
        except (OSError, socket.timeout):
            pass  # Dashboard not running — silently skip
'''
_CORE_PATCH_ANCHOR2 = '    def _signal_handler'

# ── index.html JavaScript patch: replace Dashboard._connect() ────────────────
_HTML_PATCH_OLD = '''  _connect() {
    if (CFG.mockMode) {
      S.ws = new MockWS(onEvent);
      S.ws.connect();
    } else {
      // ════════════════════════════════════════════════════════════════════
      //  TODO: uncomment and adjust when Python backend is running:
      //
      //  const ws = new WebSocket(CFG.wsUrl);
      //  ws.onopen    = () => onEvent({ type: 'connected' });
      //  ws.onclose   = () => { onEvent({ type: 'disconnected' }); _reconnect(); };
      //  ws.onerror   = (e) => Term.log('ERROR', `WS error: ${e.message||'unknown'}`);
      //  ws.onmessage = (e) => { try { onEvent(JSON.parse(e.data)); } catch(err) {} };
      //  S.ws = ws;
      // ════════════════════════════════════════════════════════════════════
      Term.log('ERROR', 'Live mode: Set CFG.mockMode=false and CFG.wsUrl to your router IP.');
    }
  },'''

_HTML_PATCH_NEW = '''  _connect() {
    if (CFG.mockMode) {
      S.ws = new MockWS(onEvent);
      S.ws.connect();
    } else {
      // ── Real SSE + REST integration (spider_web.py backend) ─────────────
      if (S.es) { S.es.close(); S.es = null; }  // cleanup any prior connection

      const es = new EventSource(CFG.sseUrl);

      es.onopen = () => onEvent({ type: 'connected' });

      es.onerror = () => {
        onEvent({ type: 'disconnected' });
        // EventSource reconnects automatically; log the interruption
        Term.log('WARN', 'SSE connection interrupted – browser will retry...');
      };

      es.onmessage = (e) => {
        try { onEvent(JSON.parse(e.data)); }
        catch (err) { Term.log('ERROR', 'Bad JSON from server: ' + e.data.slice(0,80)); }
      };

      S.es = es;

      // Override _disconnect to also close the EventSource
      S._disconnectReal = () => { if (S.es) { S.es.close(); S.es = null; } };
    }
  },

  _disconnect() {
    if (S.ws && typeof S.ws.disconnect === \'function\') S.ws.disconnect();
    if (S._disconnectReal) { S._disconnectReal(); S._disconnectReal = null; }
    S.ws = null; S.es = null;
    updateConnectionStatus(false);  // re-uses existing helper — rename if needed
    _setConn(false);
  },'''

_HTML_PATCH_CFG_OLD = "  wsUrl:        'ws://192.168.1.1:8765',    // ← Router WebSocket URL"
_HTML_PATCH_CFG_NEW = "  wsUrl:        'ws://192.168.1.1:8765',    // ← (unused in SSE mode)\n  sseUrl:       '/api/alerts',              // ← SSE endpoint (spider_web.py)\n  apiUrl:       '',                          // ← Same-origin: no host prefix needed"

_HTML_TOGGLE_FETCH_OLD = "    // Real mode: fetch(`${CFG.apiUrl}/block`, {method:'POST',body:JSON.stringify({mac}),...})"
_HTML_TOGGLE_FETCH_NEW = "    if (!CFG.mockMode) fetch('/api/block', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({mac})}).catch(()=>{});"


# =============================================================================
#  SHARED STATE  (thread-safe)
# =============================================================================

class SharedState:
    """
    Single source of truth for all runtime metrics.
    Protected by an RLock so background threads and HTTP handlers
    can read/write concurrently without data races.
    """

    def __init__(self) -> None:
        self._lock      = threading.RLock()
        self.active     = False          # Defense system on/off
        self.cpu        = 0.0           # CPU usage %
        self.ram_used   = 0             # RAM used (kB)
        self.ram_total  = 0             # RAM total (kB)
        self.ram_pct    = 0.0           # RAM usage %
        self.pkts       = 0             # Frames sniffed
        self.deauths    = 0             # Deauth frame count
        self.disassocs  = 0             # Disassoc frame count
        self.honeypots  = 0             # Deployed honeypot VAP count
        self.attackers: Dict[str, dict] = {}  # mac → profile dict
        self.iface      = "wlan0mon"
        self.core_pid: Optional[int]    = None
        self.attacker_pid: Optional[int]= None
        self._start_ts  = time.time()

    # ── Atomic reads ──────────────────────────────────────────────────────────

    def snapshot(self) -> dict:
        """Return a JSON-serialisable copy of all current state."""
        with self._lock:
            elapsed = int(time.time() - self._start_ts)
            return {
                "active":       self.active,
                "cpu":          round(self.cpu, 1),
                "ram":          round(self.ram_pct, 1),
                "ram_used_kb":  self.ram_used,
                "ram_total_kb": self.ram_total,
                "pkts":         self.pkts,
                "deauths":      self.deauths,
                "disassocs":    self.disassocs,
                "honeypots":    self.honeypots,
                "threats":      len(self.attackers),
                "uptime":       elapsed,
                "iface":        self.iface,
                "core_pid":     self.core_pid,
                "attacker_pid": self.attacker_pid,
                "version":      VERSION,
            }

    def get_attackers(self) -> List[dict]:
        with self._lock:
            return list(self.attackers.values())

    # ── Atomic writes ─────────────────────────────────────────────────────────

    def set_active(self, val: bool) -> None:
        with self._lock:
            self.active = val

    def update_sys(self, cpu: float, ram_used: int, ram_total: int, ram_pct: float) -> None:
        with self._lock:
            self.cpu       = cpu
            self.ram_used  = ram_used
            self.ram_total = ram_total
            self.ram_pct   = ram_pct

    def upsert_attacker(self, mac: str, data: dict) -> None:
        with self._lock:
            if mac in self.attackers:
                self.attackers[mac].update(data)
            else:
                self.attackers[mac] = {"mac": mac, **data}

    def remove_attacker(self, mac: str) -> None:
        with self._lock:
            self.attackers.pop(mac, None)

    def inc(self, **kwargs) -> None:
        """Atomically increment one or more integer counters."""
        with self._lock:
            for k, v in kwargs.items():
                if hasattr(self, k):
                    setattr(self, k, getattr(self, k) + v)

    def set_pids(self, core: Optional[int] = None, attacker: Optional[int] = None) -> None:
        with self._lock:
            if core     is not None: self.core_pid     = core
            if attacker is not None: self.attacker_pid = attacker

    def reset_session(self) -> None:
        """Reset counters when defense is (re-)activated."""
        with self._lock:
            self.pkts = self.deauths = self.disassocs = self.honeypots = 0
            self.attackers.clear()
            self._start_ts = time.time()


# Global singleton – created in main(), injected into handler class
STATE: SharedState = None  # type: ignore[assignment]


# =============================================================================
#  EVENT BROKER  (fan-out pub/sub for SSE clients)
# =============================================================================

class EventBroker:
    """
    Thread-safe publish/subscribe hub.

    publish(event)   – broadcast event dict to every active SSE subscriber.
    subscribe()      – return a new Queue for one SSE connection.
    unsubscribe(q)   – called on client disconnect to prevent leaks.

    Uses Queue(maxsize) so a slow client cannot grow memory unboundedly.
    Full queues are silently dropped; the client will miss that event but
    remain connected.
    """

    _subs: List[queue.Queue] = []
    _lock  = threading.Lock()

    @classmethod
    def subscribe(cls) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=MAX_SSE_QUEUE)
        with cls._lock:
            cls._subs.append(q)
        log.debug("SSE client subscribed (total=%d)", len(cls._subs))
        return q

    @classmethod
    def unsubscribe(cls, q: queue.Queue) -> None:
        with cls._lock:
            try:
                cls._subs.remove(q)
            except ValueError:
                pass
        log.debug("SSE client unsubscribed (total=%d)", len(cls._subs))

    @classmethod
    def publish(cls, event: dict) -> None:
        """
        Fan-out event to all subscribers.
        Silently drops the event for any subscriber whose queue is full
        (slow/stalled client) rather than blocking the publishing thread.
        """
        with cls._lock:
            for q in cls._subs:
                try:
                    q.put_nowait(event)
                except queue.Full:
                    pass  # Stalled client – drop this event, keep the connection

    @classmethod
    def count(cls) -> int:
        with cls._lock:
            return len(cls._subs)


# =============================================================================
#  SYSTEM MONITOR  (/proc-based CPU & RAM, no external dependencies)
# =============================================================================

class SystemMonitor:
    """
    Polls /proc/stat (CPU) and /proc/meminfo (RAM) every SYS_POLL_INTERVAL
    seconds and updates SharedState.  Also publishes system_stats events so
    SSE clients stay current.
    """

    def __init__(self, state: SharedState) -> None:
        self._state  = state
        self._stop   = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._prev_total = 0
        self._prev_idle  = 0

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="sys-mon", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    # ── Private ───────────────────────────────────────────────────────────────

    def _loop(self) -> None:
        # Prime first CPU reading
        self._read_cpu_raw()
        self._stop.wait(SYS_POLL_INTERVAL)

        while not self._stop.is_set():
            try:
                cpu  = self._cpu_pct()
                ram_used, ram_total, ram_pct = self._ram_stats()
                self._state.update_sys(cpu, ram_used, ram_total, ram_pct)

                # Push to SSE stream (non-blocking; ok if no clients connected)
                snap = self._state.snapshot()
                EventBroker.publish({
                    "type":     "system_stats",
                    "cpu":      round(cpu, 1),
                    "ram":      round(ram_pct, 1),
                    "pkts":     snap["pkts"],
                    "deauths":  snap["deauths"],
                    "disassocs":snap["disassocs"],
                    "honeypots":snap["honeypots"],
                    "threats":  snap["threats"],
                })
            except Exception as exc:  # noqa: BLE001
                log.debug("SystemMonitor error: %s", exc)

            self._stop.wait(SYS_POLL_INTERVAL)

    def _read_cpu_raw(self) -> Tuple[int, int]:
        """Read total and idle ticks from /proc/stat."""
        try:
            with open("/proc/stat") as f:
                parts = f.readline().split()
            vals = [int(x) for x in parts[1:8]]  # user nice sys idle iowait irq softirq
            total = sum(vals)
            idle  = vals[3] + (vals[4] if len(vals) > 4 else 0)  # idle + iowait
            return total, idle
        except (OSError, ValueError):
            return 0, 0

    def _cpu_pct(self) -> float:
        """Return CPU % since last call (requires two readings)."""
        total, idle = self._read_cpu_raw()
        dt = total - self._prev_total
        di = idle  - self._prev_idle
        self._prev_total = total
        self._prev_idle  = idle
        if dt <= 0:
            return 0.0
        return max(0.0, min(100.0, 100.0 * (1.0 - di / dt)))

    def _ram_stats(self) -> Tuple[int, int, float]:
        """Read RAM from /proc/meminfo. Returns (used_kB, total_kB, pct)."""
        try:
            info: Dict[str, int] = {}
            with open("/proc/meminfo") as f:
                for line in f:
                    key, _, val = line.partition(":")
                    info[key.strip()] = int(val.strip().split()[0])

            total     = info.get("MemTotal",  0)
            free      = info.get("MemFree",   0)
            buffers   = info.get("Buffers",   0)
            cached    = info.get("Cached",    0)
            available = free + buffers + cached
            used      = total - available
            pct       = (used / total * 100.0) if total > 0 else 0.0
            return used, total, max(0.0, min(100.0, pct))
        except (OSError, ValueError, KeyError):
            return 0, 0, 0.0


# =============================================================================
#  IPC SOCKET READER  (receives events from spider_core.py)
# =============================================================================

class IPCSocketReader:
    """
    Creates and listens on SPIDER_WEB_SOCK (a Unix domain socket).

    spider_core.py (when patched with --patch-core) connects here and sends
    newline-delimited JSON events:
        {"type":"attack_detected","mac":"aa:..","rssi":-62,"frames":7,"ts":"..."}\n

    Each event is:
      1. Parsed from JSON.
      2. Used to update SharedState.
      3. Published to EventBroker → fanned out to all SSE clients.

    Thread-safety: _process() runs in per-connection daemon threads.
    The SharedState and EventBroker are both independently thread-safe.
    """

    def __init__(self, state: SharedState, sock_path: str = SPIDER_WEB_SOCK) -> None:
        self._state     = state
        self._path      = sock_path
        self._stop      = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._serve, name="ipc-reader", daemon=True)
        self._thread.start()
        log.info("IPC reader started (will listen on %s)", self._path)

    def stop(self) -> None:
        self._stop.set()
        # Unblock accept() with a dummy connection
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                s.connect(self._path)
        except OSError:
            pass

    # ── Server loop ───────────────────────────────────────────────────────────

    def _serve(self) -> None:
        # Remove stale socket file from a previous run
        try:
            os.unlink(self._path)
        except FileNotFoundError:
            pass

        try:
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(self._path)
            srv.listen(16)
            srv.settimeout(1.0)
            os.chmod(self._path, 0o660)
            log.info("IPC socket open: %s", self._path)

            while not self._stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break  # Socket closed — shutting down
                threading.Thread(
                    target=self._handle_conn,
                    args=(conn,),
                    name="ipc-conn",
                    daemon=True,
                ).start()
        except OSError as exc:
            if not self._stop.is_set():
                log.error("IPC server fatal: %s", exc)
        finally:
            try:
                srv.close()
                os.unlink(self._path)
            except OSError:
                pass

    def _handle_conn(self, conn: socket.socket) -> None:
        """Reads newline-delimited JSON from one connection until it closes."""
        buf = b""
        try:
            with conn:
                conn.settimeout(10.0)
                while True:
                    try:
                        chunk = conn.recv(8192)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    # Process all complete lines
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        line = line.strip()
                        if line:
                            self._process(line)
        except OSError:
            pass

    def _process(self, raw: bytes) -> None:
        """Parse one JSON event → update state → broadcast to SSE clients."""
        try:
            ev: dict = json.loads(raw.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return

        t = ev.get("type", "")

        if t == "attack_detected":
            mac = ev.get("mac", "").lower()
            if mac:
                self._state.upsert_attacker(mac, {
                    "rssi":      ev.get("rssi", 0),
                    "frames":    ev.get("frames", 1),
                    "firstSeen": ev.get("ts", ""),
                    "lastSeen":  ev.get("ts", ""),
                    "webrtcIp":  ev.get("ip"),
                })
                self._state.inc(deauths=ev.get("frames", 1))

        elif t == "attack_update":
            mac = ev.get("mac", "").lower()
            if mac:
                self._state.upsert_attacker(mac, {
                    "rssi":     ev.get("rssi", 0),
                    "frames":   ev.get("frames", 0),
                    "lastSeen": ev.get("ts", ""),
                })

        elif t == "honeypot_deployed":
            self._state.inc(honeypots=1)

        elif t == "fingerprint":
            mac = ev.get("mac", "").lower()
            if mac:
                self._state.upsert_attacker(mac, {
                    "webrtcIp": ev.get("webrtcIp") or ev.get("ip"),
                    "ua":       ev.get("ua", ""),
                })

        elif t == "attacker_blocked":
            mac = ev.get("mac", "").lower()
            if mac:
                self._state.remove_attacker(mac)

        elif t == "system_stats":
            # spider_core.py can push stats too; merge them in
            if "pkts" in ev:
                self._state.inc(pkts=ev["pkts"] - self._state.pkts)

        # Broadcast to every SSE client regardless of type
        EventBroker.publish(ev)


# =============================================================================
#  LOG FILE TAILER  (fallback: works WITHOUT patching spider_core.py)
# =============================================================================

class LogFileTailer:
    """
    When spider_core.py has NOT been patched to use SPIDER_WEB_SOCK, this
    thread tails the log file and parses log lines into structured events.

    This is a best-effort fallback: regex parsing is inherently fragile.
    The IPC socket approach (--patch-core) is strongly preferred.

    Log format written by spider_core.py's build_logger():
        2026-05-29T17:23:11  [WARN ]  spider_core: ⚠️  ATTACK DETECTED ...
    """

    # Compile patterns once at class level
    _RE_LINE    = re.compile(r"^(\S+)\s+\[(\w+)\s*\]\s+spider_core:\s+(.*)", re.S)
    _RE_MAC     = re.compile(r"MAC=([0-9a-fA-F:]{17})", re.I)
    _RE_RSSI    = re.compile(r"RSSI=(-?\d+)")
    _RE_FRAMES  = re.compile(r"Frames?=(\d+)", re.I)

    def __init__(self, log_path: str, state: SharedState) -> None:
        self._path   = log_path
        self._state  = state
        self._stop   = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._pos    = 0

    def start(self) -> None:
        if not self._path:
            return
        self._thread = threading.Thread(target=self._loop, name="log-tailer", daemon=True)
        self._thread.start()
        log.info("Log tailer started (path=%s) — use --patch-core for richer events", self._path)

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        # Seek to end of existing log so we don't replay old history
        try:
            self._pos = os.path.getsize(self._path)
        except OSError:
            self._pos = 0

        while not self._stop.is_set():
            self._stop.wait(LOG_TAIL_INTERVAL)
            try:
                with open(self._path, "rb") as f:
                    f.seek(self._pos)
                    data = f.read()
                    self._pos = f.tell()
            except OSError:
                continue

            for raw in data.split(b"\n"):
                line = raw.decode("utf-8", errors="replace").strip()
                if line:
                    ev = self._parse(line)
                    if ev:
                        self._apply(ev)
                        EventBroker.publish(ev)

    def _parse(self, line: str) -> Optional[dict]:
        """Convert a log line to a structured event dict, or None."""
        m = self._RE_LINE.match(line)
        if not m:
            return None
        ts, level, msg = m.groups()

        ev: dict = {"type": "log", "level": level, "message": msg, "ts": ts}

        # Upgrade to structured event types based on message content
        mac_m    = self._RE_MAC.search(msg)
        rssi_m   = self._RE_RSSI.search(msg)
        frames_m = self._RE_FRAMES.search(msg)

        if "ATTACK DETECTED" in msg and mac_m:
            ev["type"]   = "attack_detected"
            ev["mac"]    = mac_m.group(1).lower()
            ev["rssi"]   = int(rssi_m.group(1)) if rssi_m else 0
            ev["frames"] = int(frames_m.group(1)) if frames_m else 1

        elif "HONEYPOT ACTIVE" in msg or "VAPs deployed" in msg:
            ev["type"] = "honeypot_deployed"
            if mac_m:
                ev["mac"] = mac_m.group(1).lower()

        elif "FINGERPRINT CAPTURED" in msg:
            ev["type"] = "fingerprint"
            if mac_m:
                ev["mac"] = mac_m.group(1).lower()

        elif "BLOCKING" in msg and mac_m:
            ev["type"] = "attacker_blocked"
            ev["mac"]  = mac_m.group(1).lower()

        elif "STATUS" in msg and "pkts=" in msg:
            pkt_m = re.search(r"pkts=(\d+)", msg)
            if pkt_m:
                ev["type"] = "system_stats"
                ev["pkts"] = int(pkt_m.group(1))

        return ev

    def _apply(self, ev: dict) -> None:
        """Mirror the state updates from IPCSocketReader._process()."""
        t = ev.get("type", "")
        if t == "attack_detected":
            mac = ev.get("mac", "")
            if mac:
                self._state.upsert_attacker(mac, {
                    "rssi": ev.get("rssi", 0), "frames": ev.get("frames", 1),
                    "firstSeen": ev.get("ts", ""), "lastSeen": ev.get("ts", ""),
                })
        elif t == "honeypot_deployed":
            self._state.inc(honeypots=1)
        elif t == "attacker_blocked":
            self._state.remove_attacker(ev.get("mac", ""))


# =============================================================================
#  PROCESS MANAGER  (subprocess lifecycle for spider_core + spider_attacker)
# =============================================================================

class ProcessManager:
    """
    Manages spider_core.py and spider_attacker.py as subprocesses.

    Start order:
      1. spider_attacker.py --daemon  (creates /tmp/spider_ipc.sock)
         Wait up to 6 s for the socket to appear.
      2. spider_core.py               (connects to /tmp/spider_ipc.sock)

    Stop order (reverse):
      1. SIGTERM → spider_core.py
      2. SIGTERM → spider_attacker.py  (after 2 s delay)

    iptables/ebtables blocking is handled directly by this class, bypassing
    the attacker engine for immediate effect.
    """

    def __init__(self, state: SharedState, script_dir: str) -> None:
        self._state      = state
        self._dir        = script_dir
        self._core:     Optional[subprocess.Popen] = None
        self._attacker: Optional[subprocess.Popen] = None
        self._lock       = threading.Lock()
        self._watchdog_stop = threading.Event()
        self._watchdog_t:   Optional[threading.Thread] = None

    # ── Public API ────────────────────────────────────────────────────────────

    def start_all(
        self,
        iface: str = "wlan0mon",
        radio: str = "radio0",
        lan:   str = "br-lan",
        threshold: int = 5,
        window:    int = 5,
    ) -> bool:
        with self._lock:
            # Detect if daemons were already started externally (e.g. usb_autorun.sh)
            if self._detect_external_pids():
                log.info("External daemon PIDs detected — skipping subprocess launch.")
                self._state.set_active(True)
                return True

            log_dir = self._dir

            # ── 1. spider_attacker.py ─────────────────────────────────────────
            att_py  = os.path.join(self._dir, "spider_attacker.py")
            att_log = os.path.join(log_dir, "spider_attacker.log")
            if os.path.isfile(att_py):
                att_cmd = [
                    sys.executable, att_py,
                    "--daemon",
                    "--lan-iface", lan,
                    "--log-file",  att_log,
                    "--fp-log",    os.path.join(log_dir, "spider_fingerprints.json"),
                ]
                try:
                    att_logf = open(att_log, "a")
                    self._attacker = subprocess.Popen(
                        att_cmd, stdout=att_logf, stderr=att_logf, cwd=self._dir
                    )
                    self._state.set_pids(attacker=self._attacker.pid)
                    log.info("spider_attacker.py started (PID %d)", self._attacker.pid)
                except OSError as exc:
                    log.warning("spider_attacker.py failed to start: %s", exc)
                    # Non-fatal — continue without countermeasure engine

                # Wait for IPC socket (spider_core.py needs it to exist)
                for _ in range(20):
                    if os.path.exists(SPIDER_ATTACKER_SOCK):
                        break
                    time.sleep(0.3)
            else:
                log.warning("spider_attacker.py not found at %s — skipping.", att_py)

            # ── 2. spider_core.py ─────────────────────────────────────────────
            core_py  = os.path.join(self._dir, "spider_core.py")
            core_log = os.path.join(log_dir, "spider_core.log")
            if not os.path.isfile(core_py):
                log.error("spider_core.py not found at %s", core_py)
                return False

            core_cmd = [
                sys.executable, core_py,
                "--iface",     iface,
                "--radio",     radio,
                "--threshold", str(threshold),
                "--window",    str(window),
                "--log-file",  core_log,
            ]
            try:
                core_logf = open(core_log, "a")
                self._core = subprocess.Popen(
                    core_cmd, stdout=core_logf, stderr=core_logf, cwd=self._dir
                )
                self._state.set_pids(core=self._core.pid)
                self._state.set_active(True)
                log.info("spider_core.py started (PID %d)", self._core.pid)
            except OSError as exc:
                log.error("spider_core.py failed to start: %s", exc)
                self._state.set_active(False)
                return False

            # ── Start process watchdog ────────────────────────────────────────
            self._watchdog_stop.clear()
            self._watchdog_t = threading.Thread(
                target=self._watchdog, name="proc-watchdog", daemon=True
            )
            self._watchdog_t.start()

            EventBroker.publish({"type": "log", "level": "OK",
                "message": f"Daemons started — core={self._core.pid}"})
            return True

    def stop_all(self) -> bool:
        with self._lock:
            self._watchdog_stop.set()

            self._term("spider_core.py",     self._core)
            self._core = None
            time.sleep(1.5)
            self._term("spider_attacker.py", self._attacker)
            self._attacker = None

            self._state.set_active(False)
            self._state.set_pids(core=None, attacker=None)

            # Remove socket files left behind
            for sock in (SPIDER_ATTACKER_SOCK, SPIDER_WEB_SOCK):
                try:
                    os.unlink(sock)
                except FileNotFoundError:
                    pass

            return True

    def is_active(self) -> bool:
        with self._lock:
            c_ok = self._core     is not None and self._core.poll()     is None
            a_ok = self._attacker is not None and self._attacker.poll() is None
            return c_ok or a_ok

    def block_attacker(self, mac: str, ip: Optional[str] = None) -> bool:
        """
        Issue an immediate hardware-level block via iptables + ebtables.
        Safe: both commands are sanitised and run with timeout.
        Thread-safe: subprocess.run() is stateless.
        """
        # Strict MAC validation
        if not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", mac, re.I):
            log.warning("block_attacker: invalid MAC %r", mac)
            return False

        safe_mac = mac.lower()
        success  = True

        # Layer 2 — ebtables MAC drop
        for chain in ("FORWARD", "INPUT"):
            if self._cmd(["/usr/sbin/ebtables", "-I", chain,
                          "-s", safe_mac, "-j", "DROP"]) != 0:
                log.debug("ebtables %s drop failed (may be unavailable)", chain)

        # Layer 3 — iptables IP drop
        if ip:
            # Strict IPv4 validation
            if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ip):
                for chain, flag in (("INPUT", "-s"), ("FORWARD", "-s"), ("OUTPUT", "-d")):
                    if self._cmd(["/usr/sbin/iptables", "-I", chain,
                                  flag, ip, "-j", "DROP"]) != 0:
                        success = False

            # Flush existing tracked connections from that IP
            self._cmd(["/usr/sbin/conntrack", "-D", "--src", ip], ok_codes={0, 1})

        self._state.remove_attacker(safe_mac)
        EventBroker.publish({
            "type": "attacker_blocked",
            "mac":  safe_mac,
            "ip":   ip or "",
        })
        log.info("Blocked attacker  mac=%s  ip=%s", safe_mac, ip or "?")
        return success

    # ── Internals ─────────────────────────────────────────────────────────────

    def _term(self, name: str, proc: Optional[subprocess.Popen]) -> None:
        if proc is None or proc.poll() is not None:
            return
        log.info("Stopping %s (PID %d)…", name, proc.pid)
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            log.warning("%s did not stop gracefully — sending SIGKILL", name)
            proc.kill()
            proc.wait()

    def _watchdog(self) -> None:
        """Emit log events if daemons die unexpectedly."""
        while not self._watchdog_stop.wait(PROC_WATCHDOG_S):
            if self._core and self._core.poll() is not None:
                log.warning("[WATCHDOG] spider_core.py stopped unexpectedly (rc=%d)",
                            self._core.returncode)
                self._state.set_active(False)
                EventBroker.publish({"type": "log", "level": "WARN",
                    "message": "[WATCHDOG] spider_core.py stopped unexpectedly"})

            if self._attacker and self._attacker.poll() is not None:
                log.warning("[WATCHDOG] spider_attacker.py stopped unexpectedly")
                EventBroker.publish({"type": "log", "level": "WARN",
                    "message": "[WATCHDOG] spider_attacker.py stopped unexpectedly"})

    def _detect_external_pids(self) -> bool:
        """Check PID files written by usb_autorun.sh."""
        for pid_file, attr in ((PID_FILE_CORE, "core_pid"), (PID_FILE_ATTACKER, "attacker_pid")):
            try:
                pid = int(open(pid_file).read().strip())
                os.kill(pid, 0)  # Check if alive (raises OSError if not)
                self._state.set_pids(**{attr.replace("_pid",""): pid} if attr=="core_pid"
                                     else {attr.replace("_pid",""): pid})
                return True
            except (OSError, ValueError):
                pass
        return False

    @staticmethod
    def _cmd(cmd: List[str], timeout: int = 5, ok_codes: set = frozenset({0})) -> int:
        try:
            rc = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False).returncode
            return rc if rc in ok_codes else rc
        except (OSError, subprocess.TimeoutExpired):
            return -1


# =============================================================================
#  HTTP REQUEST HANDLER
# =============================================================================

class SpiderHandler(BaseHTTPRequestHandler):
    """
    Handles all HTTP requests.  One thread per connection (ThreadingTCPServer).
    SSE connections block their thread for the duration of the stream —
    this is intentional and safe because threads are daemon threads.

    Class-level attributes are injected by setup_server() before the server
    starts, giving the handler access to shared objects without globals.
    """

    # Injected by setup_server()
    _state:   SharedState    = None   # type: ignore[assignment]
    _procmgr: ProcessManager = None   # type: ignore[assignment]

    # ── BaseHTTPRequestHandler overrides ──────────────────────────────────────

    def log_message(self, fmt: str, *args) -> None:  # type: ignore[override]
        log.debug("HTTP %s %s — " + fmt, self.command, self.path, *args)

    def log_error(self, fmt: str, *args) -> None:  # type: ignore[override]
        log.warning("HTTP error: " + fmt, *args)

    # ── Routing ───────────────────────────────────────────────────────────────

    def do_OPTIONS(self) -> None:
        """CORS pre-flight — required when dashboard is loaded from a different origin."""
        self.send_response(204)
        self._cors()
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path.rstrip("/") or "/"
        {
            "/":              self._serve_index,
            "/index.html":    self._serve_index,
            "/api/status":    self._get_status,
            "/api/alerts":    self._get_alerts_sse,
            "/api/attackers": self._get_attackers,
        }.get(path, lambda: self._static(path))()

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path.rstrip("/")
        {
            "/api/toggle": self._post_toggle,
            "/api/block":  self._post_block,
        }.get(path, lambda: self._err(404, "Not found"))()

    # ── GET /api/status ───────────────────────────────────────────────────────

    def _get_status(self) -> None:
        self._json(200, self._state.snapshot())

    # ── GET /api/attackers ────────────────────────────────────────────────────

    def _get_attackers(self) -> None:
        self._json(200, {"attackers": self._state.get_attackers()})

    # ── GET /api/alerts (Server-Sent Events) ──────────────────────────────────

    def _get_alerts_sse(self) -> None:
        """
        Long-lived SSE endpoint.  This thread blocks until the client
        disconnects (BrokenPipeError / ConnectionResetError).

        Event format:   data: {json}\n\n
        Heartbeat:      : heartbeat\n\n    (every SSE_HEARTBEAT_S seconds)

        The EventBroker fan-out is O(1) per event regardless of client count.
        Each client has its own bounded Queue to prevent head-of-line blocking.
        """
        self.send_response(200)
        self.send_header("Content-Type",       "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control",      "no-cache, no-store")
        self.send_header("Connection",         "keep-alive")
        self.send_header("X-Accel-Buffering",  "no")   # disable Nginx buffering
        self._cors()
        self.end_headers()

        # Send current state snapshot immediately so the dashboard can paint
        try:
            self._sse({"type": "snapshot", **self._state.snapshot()})
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

        sub = EventBroker.subscribe()
        log.debug("SSE stream opened (clients=%d)", EventBroker.count())
        try:
            while True:
                try:
                    event = sub.get(timeout=SSE_HEARTBEAT_S)
                    self._sse(event)
                except queue.Empty:
                    # Keep-alive comment — browsers and proxies drop idle SSE
                    self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass  # Normal client disconnect
        finally:
            EventBroker.unsubscribe(sub)
            log.debug("SSE stream closed  (clients=%d)", EventBroker.count())

    def _sse(self, event: dict) -> None:
        """Write one SSE data frame and flush immediately."""
        payload = ("data: " + json.dumps(event, separators=(",", ":")) + "\n\n").encode()
        self.wfile.write(payload)
        self.wfile.flush()

    # ── POST /api/toggle ──────────────────────────────────────────────────────

    def _post_toggle(self) -> None:
        """
        Expected body: {"action": "start"|"stop"|"toggle"}
        Optional:      {"iface":"wlan0mon","radio":"radio0","lan":"br-lan"}

        Responds with the new active state and starts / stops all daemons.
        """
        try:
            body  = json.loads(self._body() or "{}")
        except json.JSONDecodeError:
            self._err(400, "Invalid JSON body")
            return

        action = body.get("action", "toggle")
        iface  = body.get("iface",  "wlan0mon")
        radio  = body.get("radio",  "radio0")
        lan    = body.get("lan",    "br-lan")

        currently = self._state.active
        should_start = (action == "start") or (action == "toggle" and not currently)

        if should_start:
            self._state.reset_session()
            ok = self._procmgr.start_all(iface=iface, radio=radio, lan=lan)
            EventBroker.publish({"type": "log", "level": "OK",
                "message": "══════ Spider-Web Defense System ACTIVATED ══════"})
            self._json(200, {"ok": ok, "active": True,  "action": "started"})
        else:
            ok = self._procmgr.stop_all()
            EventBroker.publish({"type": "log", "level": "WARN",
                "message": "══════ Defense System DEACTIVATED ══════"})
            self._json(200, {"ok": ok, "active": False, "action": "stopped"})

    # ── POST /api/block ───────────────────────────────────────────────────────

    def _post_block(self) -> None:
        """
        Expected body: {"mac": "aa:bb:cc:dd:ee:ff", "ip": "1.2.3.4"}
        ip is optional.  mac is strictly validated.
        """
        try:
            body = json.loads(self._body() or "{}")
        except json.JSONDecodeError:
            self._err(400, "Invalid JSON body")
            return

        mac = body.get("mac", "").strip().lower()
        ip  = body.get("ip",  "").strip() or None

        if not mac:
            self._err(400, "mac is required")
            return

        ok = self._procmgr.block_attacker(mac, ip)
        self._json(200, {"ok": ok, "mac": mac, "blocked": ok})

    # ── Static file serving ───────────────────────────────────────────────────

    def _serve_index(self) -> None:
        self._serve_file("index.html")

    def _static(self, req_path: str) -> None:
        """Serve any file under SCRIPT_DIR after path-traversal check."""
        rel  = req_path.lstrip("/")
        safe = os.path.realpath(os.path.join(SCRIPT_DIR, rel))
        base = os.path.realpath(SCRIPT_DIR)
        if not safe.startswith(base + os.sep) and safe != base:
            self._err(403, "Forbidden")
            return
        self._serve_file(rel)

    def _serve_file(self, filename: str) -> None:
        path = os.path.join(SCRIPT_DIR, filename)
        if not os.path.isfile(path):
            self._err(404, f"{filename} not found")
            return
        ctype, _ = mimetypes.guess_type(path)
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as exc:
            self._err(500, str(exc))
            return
        self.send_response(200)
        self.send_header("Content-Type",   ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control",  "no-cache")
        self._cors()
        self.end_headers()
        self.wfile.write(data)

    # ── Response helpers ──────────────────────────────────────────────────────

    def _json(self, code: int, data: dict) -> None:
        body = json.dumps(data, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type",   "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _err(self, code: int, msg: str) -> None:
        self._json(code, {"error": msg, "code": code})

    def _cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin",  "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _body(self) -> str:
        """Read and return the request body (capped at 64 kB)."""
        try:
            n = int(self.headers.get("Content-Length", 0))
            return self.rfile.read(min(n, 65536)).decode("utf-8", errors="replace") if n > 0 else ""
        except (ValueError, OSError):
            return ""


# =============================================================================
#  PATCH UTILITIES  (--patch-core / --patch-html)
# =============================================================================

def apply_core_patch(core_path: str) -> bool:
    """
    Inject the _notify_web_server() method into spider_core.py so it sends
    structured events to /tmp/spider_web.sock alongside the attacker IPC.

    Idempotent: will refuse to patch a file that is already patched.
    Creates a .bak backup before modifying.
    """
    if not os.path.isfile(core_path):
        print(f"[ERROR] Not found: {core_path}", file=sys.stderr)
        return False

    with open(core_path, "r", encoding="utf-8") as f:
        src = f.read()

    if "_notify_web_server" in src:
        print("[SKIP] spider_core.py already patched.")
        return True

    # Backup
    backup = core_path + ".bak"
    shutil.copy2(core_path, backup)
    print(f"[INFO] Backup saved: {backup}")

    # 1. Add the call inside _on_attack, right after _notify_attacker_engine
    if _CORE_PATCH_ANCHOR not in src:
        print("[ERROR] Anchor not found — has spider_core.py been modified?", file=sys.stderr)
        return False
    src = src.replace(_CORE_PATCH_ANCHOR,
                      _CORE_PATCH_ANCHOR + _CORE_PATCH_INSERT, 1)

    # 2. Insert the method body before _signal_handler
    if _CORE_PATCH_ANCHOR2 not in src:
        print("[ERROR] Cannot locate insertion point for method body.", file=sys.stderr)
        return False
    src = src.replace(_CORE_PATCH_ANCHOR2,
                      _CORE_PATCH_METHOD + "\n    " + _CORE_PATCH_ANCHOR2, 1)

    with open(core_path, "w", encoding="utf-8") as f:
        f.write(src)

    print(f"[OK] spider_core.py patched successfully → {core_path}")
    return True


def apply_html_patch(html_path: str) -> bool:
    """
    Update index.html's Dashboard._connect() to use EventSource (SSE) and
    REST fetch() instead of the mock WebSocket, so it talks to spider_web.py.

    Idempotent — detects and skips already-patched files.
    Creates a .bak backup before modifying.
    """
    if not os.path.isfile(html_path):
        print(f"[ERROR] Not found: {html_path}", file=sys.stderr)
        return False

    with open(html_path, "r", encoding="utf-8") as f:
        src = f.read()

    if "new EventSource" in src:
        print("[SKIP] index.html already patched.")
        return True

    backup = html_path + ".bak"
    shutil.copy2(html_path, backup)
    print(f"[INFO] Backup saved: {backup}")

    # 1. Replace _connect() implementation
    if _HTML_PATCH_OLD not in src:
        print("[ERROR] _connect() anchor not found — index.html may have changed.",
              file=sys.stderr)
        return False
    src = src.replace(_HTML_PATCH_OLD, _HTML_PATCH_NEW, 1)

    # 2. Add sseUrl to CFG
    if _HTML_PATCH_CFG_OLD in src:
        src = src.replace(_HTML_PATCH_CFG_OLD, _HTML_PATCH_CFG_NEW, 1)

    # 3. Update the block button's fetch() call
    if _HTML_TOGGLE_FETCH_OLD in src:
        src = src.replace(_HTML_TOGGLE_FETCH_OLD, _HTML_TOGGLE_FETCH_NEW, 1)

    # 4. Set mockMode to false
    src = src.replace("  mockMode:     true,", "  mockMode:     false,", 1)

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(src)

    print(f"[OK] index.html patched successfully → {html_path}")
    return True


def show_patches() -> None:
    """Print the patch diffs to stdout for manual review."""
    sep = "─" * 70
    print(f"\n{sep}")
    print("  PATCH 1: spider_core.py  (_notify_web_server)")
    print(sep)
    print("  ADD THIS CALL inside _on_attack(), after _notify_attacker_engine():\n")
    print(_CORE_PATCH_INSERT.strip())
    print("\n  ADD THIS METHOD to SpiderCore class (before _signal_handler):\n")
    print(_CORE_PATCH_METHOD.strip())

    print(f"\n{sep}")
    print("  PATCH 2: index.html  (Dashboard._connect → EventSource + fetch)")
    print(sep)
    print("  REPLACE the _connect() method with the SSE version.")
    print("  Run:  python3 spider_web.py --patch-html")
    print(f"\n{sep}\n")


# =============================================================================
#  LOGGING SETUP
# =============================================================================

def build_logger(log_file: Optional[str], verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    fmt   = "%(asctime)s  [%(levelname)-5s]  %(name)s: %(message)s"
    datefmt = "%Y-%m-%dT%H:%M:%S"

    handlers: List[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_file:
        rfh = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        handlers.append(rfh)

    logging.basicConfig(level=level, format=fmt, datefmt=datefmt, handlers=handlers)


# =============================================================================
#  MAIN ENTRY POINT
# =============================================================================

def _banner(port: int) -> None:
    print(r"""
  ┌────────────────────────────────────────────────────────────┐
  │   🕷  WiFi-SpiderWeb  ·  Web API Server  ·  OpenWrt        │
  └────────────────────────────────────────────────────────────┘""")
    print(f"  Dashboard  → http://0.0.0.0:{port}/")
    print(f"  Status API → http://0.0.0.0:{port}/api/status")
    print(f"  SSE Stream → http://0.0.0.0:{port}/api/alerts")
    print(f"  Toggle API → POST http://0.0.0.0:{port}/api/toggle\n")


def main() -> None:
    global STATE, SCRIPT_DIR

    parser = argparse.ArgumentParser(
        description="WiFi-SpiderWeb Web API Server (stdlib-only, OpenWrt-ready)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--port",       type=int,            default=8080,   help="HTTP listen port")
    parser.add_argument("--bind",       default="0.0.0.0",                  help="Bind address")
    parser.add_argument("--dir",        default=os.path.dirname(os.path.abspath(__file__)),
                        metavar="DIR",  help="Directory containing index.html and Python scripts")
    parser.add_argument("--iface",      default="wlan0mon",                 help="Wi-Fi monitor interface")
    parser.add_argument("--radio",      default="radio0",                   help="UCI radio name")
    parser.add_argument("--lan",        default="br-lan",                   help="LAN bridge interface")
    parser.add_argument("--log-file",   default="",          metavar="FILE", help="Log file path (empty=stdout only)")
    parser.add_argument("--core-log",   default="",          metavar="FILE", help="Path to spider_core.log (for log tailer fallback)")
    parser.add_argument("--ipc-sock",   default=SPIDER_WEB_SOCK,            help="Unix socket path for IPC from spider_core.py")
    parser.add_argument("--verbose",    action="store_true",                 help="Debug logging")
    parser.add_argument("--patch-core", action="store_true",                 help="Patch spider_core.py and exit")
    parser.add_argument("--patch-html", action="store_true",                 help="Patch index.html and exit")
    parser.add_argument("--show-patches", action="store_true",               help="Print manual patch instructions and exit")
    args = parser.parse_args()

    build_logger(args.log_file or None, args.verbose)

    # ── Patch-only modes ──────────────────────────────────────────────────────
    SCRIPT_DIR = os.path.abspath(args.dir)

    if args.show_patches:
        show_patches()
        return

    if args.patch_core:
        ok = apply_core_patch(os.path.join(SCRIPT_DIR, "spider_core.py"))
        sys.exit(0 if ok else 1)

    if args.patch_html:
        ok = apply_html_patch(os.path.join(SCRIPT_DIR, "index.html"))
        sys.exit(0 if ok else 1)

    # ── Normal server startup ─────────────────────────────────────────────────
    _banner(args.port)

    # Shared state (all threads share this object)
    STATE = SharedState()

    # Background services
    proc_mgr = ProcessManager(STATE, SCRIPT_DIR)
    ipc      = IPCSocketReader(STATE, sock_path=args.ipc_sock)
    sysmon   = SystemMonitor(STATE)

    # Log file tailer (fallback when spider_core.py not patched)
    core_log = args.core_log or os.path.join(SCRIPT_DIR, "spider_core.log")
    tailer   = LogFileTailer(core_log, STATE) if os.path.isfile(core_log) else None

    ipc.start()
    sysmon.start()
    if tailer:
        tailer.start()
        log.info("Log tailer active (fallback mode — run --patch-core for richer data)")
    else:
        log.info("Log tailer inactive (spider_core.log not found yet — will appear on first run)")

    # Inject dependencies into the handler class (class-level, not instance)
    SpiderHandler._state   = STATE
    SpiderHandler._procmgr = proc_mgr

    # ── HTTP Server ───────────────────────────────────────────────────────────
    class _Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads      = True
        request_queue_size  = 32    # OpenWrt default backlog

    try:
        server = _Server((args.bind, args.port), SpiderHandler)
    except OSError as exc:
        log.critical("Cannot bind to %s:%d — %s", args.bind, args.port, exc)
        sys.exit(1)

    # ── Graceful shutdown ─────────────────────────────────────────────────────
    def _shutdown(sig: int, _frame) -> None:
        log.info("Signal %d received — shutting down…", sig)
        proc_mgr.stop_all()
        ipc.stop()
        sysmon.stop()
        if tailer:
            tailer.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT,  _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    log.info("Server listening on %s:%d  (PID %d)", args.bind, args.port, os.getpid())
    log.info("Dashboard → http://%s:%d/  |  mode=standalone (start daemons via UI)",
             "127.0.0.1", args.port)
    server.serve_forever()


if __name__ == "__main__":
    main()
