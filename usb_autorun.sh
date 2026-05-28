#!/bin/sh
# =============================================================================
#  usb_autorun.sh  –  Spider Cyber-Trapper USB Auto-Deploy Script
#  Target   : OpenWrt (ARM / MIPS / x86) router
#  Shell    : /bin/sh  (POSIX-compatible – OpenWrt uses busybox ash)
#  Triggered: Automatically by OpenWrt's hotplug subsystem on USB insertion
#
#  ┌─────────────────────────────────────────────────────────────────────────┐
#  │  LEGAL NOTICE                                                           │
#  │  This script deploys security monitoring software. Use exclusively on  │
#  │  networks you own or have explicit written authorisation to protect.    │
#  │  Unauthorised use may violate the Computer Fraud and Abuse Act (CFAA), │
#  │  the Computer Misuse Act 1990, and equivalent international laws.       │
#  └─────────────────────────────────────────────────────────────────────────┘
#
#  DEPLOYMENT
#  ──────────
#  1.  Copy this file and spider_core.py + spider_attacker.py to the USB root:
#        /usb_autorun.sh
#        /spider_core.py
#        /spider_attacker.py
#
#  2.  Make this script executable:
#        chmod +x /path/to/usb/usb_autorun.sh
#
#  3.  Plug the USB into the router.  OpenWrt's hotplug daemon calls this
#      script automatically (see HOTPLUG INTEGRATION section below).
#
#  4.  To register the hotplug trigger ONCE (run manually as root):
#        sh /mnt/usb/usb_autorun.sh --install-hotplug
#
#  HOTPLUG INTEGRATION (OpenWrt)
#  ──────────────────────────────
#  OpenWrt fires /etc/hotplug.d/block/XX-* scripts when block devices change.
#  The --install-hotplug flag writes a one-liner there that calls us.
#
#  LOGS
#  ────
#  All output → <USB_MOUNT>/cyber_trapper.log  (rotating, max 5 MB × 3)
#
#  PID FILES
#  ─────────
#  /var/run/spider_core.pid      – spider_core.py process ID
#  /var/run/spider_attacker.pid  – spider_attacker.py process ID
#
#  SELF-HEAL
#  ─────────
#  A watchdog loop (running every 60 s) restarts crashed daemons.
#
# =============================================================================

# ─────────────────────────────────────────────────────────────────────────────
#  STRICT MODE  (ash/dash compatible — no 'set -o pipefail')
# ─────────────────────────────────────────────────────────────────────────────
set -e   # Exit immediately if any command exits with a non-zero status
set -u   # Treat unset variables as an error

# ─────────────────────────────────────────────────────────────────────────────
#  CONFIGURATION — edit these values to match your hardware
# ─────────────────────────────────────────────────────────────────────────────

# Physical Wi-Fi interface in managed mode (used to create the monitor VAP)
WIFI_PHY_IFACE="wlan0"

# Monitor-mode virtual interface name (created by this script)
MONITOR_IFACE="wlan0mon"

# OpenWrt radio name (used by spider_core.py --radio for honeypot VAPs)
RADIO_NAME="radio0"

# LAN bridge interface (used by spider_attacker.py --lan-iface)
LAN_IFACE="br-lan"

# Maximum number of deauth/disassoc frames per window before alert triggers
BURST_THRESHOLD="5"

# Sliding detection window in seconds
BURST_WINDOW="5"

# Attack burst-detection threshold for spider_core.py
DETECTION_THRESHOLD="${BURST_THRESHOLD}"

# Mount point — where OpenWrt mounts the USB drive
# Standard OpenWrt hotplug mounts to /mnt/<device> (e.g. /mnt/sda1)
# We auto-detect this below; override here if needed.
USB_MOUNT=""   # Leave empty for auto-detection

# Log file path on the USB drive
LOG_FILENAME="cyber_trapper.log"

# Maximum log file size in bytes before rotation (5 MB)
LOG_MAX_BYTES="5242880"

# Number of rotated log backups to keep
LOG_BACKUPS="3"

# Path to python3 binary (OpenWrt may use 'python3' or full path)
PYTHON3_BIN="python3"

# OpenWrt package manager binary
OPKG_BIN="opkg"

# Hotplug script directory
HOTPLUG_DIR="/etc/hotplug.d/block"

# PID file paths
PID_CORE="/var/run/spider_core.pid"
PID_ATTACKER="/var/run/spider_attacker.pid"

# Lock file — prevents concurrent runs if USB is re-inserted quickly
LOCK_FILE="/var/run/usb_autorun.lock"

# Watchdog interval in seconds
WATCHDOG_INTERVAL="60"

# Required Python packages (pip3 install names)
PIP_PACKAGES="scapy"

# Required OpenWrt opkg packages
# kmod-mac80211  – Wi-Fi subsystem kernel module (monitor mode)
# hostapd        – AP daemon (needed for honeypot VAPs)
# iw             – nl80211 Wi-Fi configuration tool
# ebtables       – Layer-2 bridge firewall (spider_attacker.py)
# conntrack      – Connection tracking flush (spider_attacker.py)
OPKG_PACKAGES="python3 python3-pip kmod-mac80211 hostapd iw ebtables kmod-nft-bridge"

# ─────────────────────────────────────────────────────────────────────────────
#  COLOUR ESCAPE CODES  (safe for OpenWrt's busybox echo)
# ─────────────────────────────────────────────────────────────────────────────
# POSIX sh does not guarantee \e works — use octal \033 instead.
RED='\033[0;31m'
GRN='\033[0;32m'
YLW='\033[0;33m'
BLU='\033[0;34m'
MAG='\033[0;35m'
CYN='\033[0;36m'
WHT='\033[1;37m'
RST='\033[0m'

# ─────────────────────────────────────────────────────────────────────────────
#  RUNTIME STATE  (populated during execution)
# ─────────────────────────────────────────────────────────────────────────────
USB_ROOT=""          # Absolute path to USB mount point
LOG_FILE=""          # Absolute path to the log file
SCRIPT_DIR=""        # Directory containing this script (= USB root)
CORE_SCRIPT=""       # Absolute path to spider_core.py on USB
ATTACKER_SCRIPT=""   # Absolute path to spider_attacker.py on USB
SESSION_START=""     # ISO-8601 timestamp of this boot session


# =============================================================================
#  LOGGING
# =============================================================================

# log <LEVEL> <message>
# Writes a timestamped, colour-coded line to BOTH stdout AND the log file.
# Level codes: INFO | WARN | ERROR | FATAL | OK | CMD
log() {
    _lvl="${1}"
    shift
    _msg="$*"
    _ts="$(date '+%Y-%m-%dT%H:%M:%S')"

    case "${_lvl}" in
        INFO)  _colour="${BLU}"  ; _tag="[INFO ]" ;;
        WARN)  _colour="${YLW}"  ; _tag="[WARN ]" ;;
        ERROR) _colour="${RED}"  ; _tag="[ERROR]" ;;
        FATAL) _colour="${RED}"  ; _tag="[FATAL]" ;;
        OK)    _colour="${GRN}"  ; _tag="[ OK  ]" ;;
        CMD)   _colour="${MAG}"  ; _tag="[ CMD ]" ;;
        STEP)  _colour="${CYN}"  ; _tag="[STEP ]" ;;
        *)     _colour="${WHT}"  ; _tag="[     ]" ;;
    esac

    _line="${_ts}  ${_tag}  ${_msg}"

    # Colour output to console (if we have a tty)
    if [ -t 1 ]; then
        printf "%b%s%b\n" "${_colour}" "${_line}" "${RST}"
    else
        printf "%s\n" "${_line}"
    fi

    # Plain text to log file (if log file path is known)
    if [ -n "${LOG_FILE}" ]; then
        printf "%s\n" "${_line}" >> "${LOG_FILE}" 2>/dev/null || true
        rotate_log
    fi
}

# rotate_log — keep log file under LOG_MAX_BYTES by rotating
rotate_log() {
    [ -f "${LOG_FILE}" ] || return 0
    _size="$(wc -c < "${LOG_FILE}" 2>/dev/null || echo 0)"
    if [ "${_size}" -gt "${LOG_MAX_BYTES}" ]; then
        # Rotate: .log.3 → delete, .log.2 → .log.3, .log.1 → .log.2, .log → .log.1
        _i="${LOG_BACKUPS}"
        while [ "${_i}" -gt 1 ]; do
            _prev=$(( _i - 1 ))
            [ -f "${LOG_FILE}.${_prev}" ] && mv -f "${LOG_FILE}.${_prev}" "${LOG_FILE}.${_i}" 2>/dev/null || true
            _i="${_prev}"
        done
        mv -f "${LOG_FILE}" "${LOG_FILE}.1" 2>/dev/null || true
        : > "${LOG_FILE}"  # Truncate/create new empty log
    fi
}

# die <message> — log FATAL and exit non-zero
die() {
    log FATAL "$*"
    cleanup_lock
    exit 1
}


# =============================================================================
#  LOCK FILE  (prevent duplicate concurrent runs)
# =============================================================================

acquire_lock() {
    if [ -f "${LOCK_FILE}" ]; then
        _existing_pid="$(cat "${LOCK_FILE}" 2>/dev/null || echo '')"
        if [ -n "${_existing_pid}" ] && kill -0 "${_existing_pid}" 2>/dev/null; then
            log WARN "Another instance (PID ${_existing_pid}) is already running. Exiting."
            exit 0
        fi
        # Stale lock — previous run crashed; clean up and continue
        log WARN "Stale lock file found (PID ${_existing_pid}). Removing."
        rm -f "${LOCK_FILE}"
    fi
    echo $$ > "${LOCK_FILE}"
    log INFO "Lock acquired (PID $$)"
}

cleanup_lock() {
    rm -f "${LOCK_FILE}" 2>/dev/null || true
}

# Ensure lock is released on exit (even on die/set -e)
trap 'cleanup_lock' EXIT


# =============================================================================
#  STEP 0  —  BOOT BANNER & ENVIRONMENT DETECTION
# =============================================================================

print_banner() {
    printf "%b" "${CYN}"
    cat << 'BANNER'

  ███████╗██████╗ ██╗██████╗ ███████╗██████╗
  ██╔════╝██╔══██╗██║██╔══██╗██╔════╝██╔══██╗
  ███████╗██████╔╝██║██║  ██║█████╗  ██████╔╝
  ╚════██║██╔═══╝ ██║██║  ██║██╔══╝  ██╔══██╗
  ███████║██║     ██║██████╔╝███████╗██║  ██║
  ╚══════╝╚═╝     ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝
   USB Auto-Deploy  |  OpenWrt Cyber-Trapper
  ──────────────────────────────────────────

BANNER
    printf "%b" "${RST}"
}

detect_usb_mount() {
    # Strategy 1: Use the directory where this script lives (most reliable).
    #   When called by hotplug, $0 is the absolute path of the script on the USB.
    #   We trust this path first.
    _script_real="$(readlink -f "$0" 2>/dev/null || echo "$0")"
    _candidate="$(dirname "${_script_real}")"

    # Verify the candidate looks like a mount point (has our Python scripts)
    if [ -f "${_candidate}/spider_core.py" ]; then
        USB_ROOT="${_candidate}"
        log INFO "USB root detected from script path: ${USB_ROOT}"
        return 0
    fi

    # Strategy 2: Scan /proc/mounts for the most recently mounted vfat/ext4
    #   USB filesystem.  OpenWrt hotplug mounts USB drives here.
    for _mnt in /mnt/sda1 /mnt/sda /mnt/usb /mnt/sdb1 /mnt/sdb /overlay; do
        if [ -d "${_mnt}" ] && [ -f "${_mnt}/spider_core.py" ]; then
            USB_ROOT="${_mnt}"
            log INFO "USB root found by scan: ${USB_ROOT}"
            return 0
        fi
    done

    # Strategy 3: Parse /proc/mounts for any removable-ish path
    while IFS=' ' read -r _dev _mp _fstype _opts _freq _pass; do
        case "${_fstype}" in
            vfat|exfat|ext4|ext3|ext2|f2fs)
                case "${_mp}" in
                    /mnt/*|/media/*|/run/media/*)
                        if [ -f "${_mp}/spider_core.py" ]; then
                            USB_ROOT="${_mp}"
                            log INFO "USB root found via /proc/mounts: ${USB_ROOT} (${_fstype})"
                            return 0
                        fi
                        ;;
                esac
                ;;
        esac
    done < /proc/mounts

    # Strategy 4: Use the override from configuration block (if set)
    if [ -n "${USB_MOUNT}" ] && [ -d "${USB_MOUNT}" ]; then
        USB_ROOT="${USB_MOUNT}"
        log WARN "Using configured USB_MOUNT override: ${USB_ROOT}"
        return 0
    fi

    die "Cannot locate USB mount point with spider_core.py. " \
        "Check that the USB is mounted and spider_core.py is in its root."
}

setup_paths() {
    # Derive all runtime paths from USB_ROOT
    LOG_FILE="${USB_ROOT}/${LOG_FILENAME}"
    CORE_SCRIPT="${USB_ROOT}/spider_core.py"
    ATTACKER_SCRIPT="${USB_ROOT}/spider_attacker.py"
    SESSION_START="$(date '+%Y-%m-%dT%H:%M:%S')"

    # Create a sub-directory for run-state files on the USB (not tmpfs)
    # so they survive router reboots
    USB_RUNDIR="${USB_ROOT}/run"
    mkdir -p "${USB_RUNDIR}" 2>/dev/null || true

    log INFO "=== NEW SESSION STARTED: ${SESSION_START} ==="
    log INFO "USB root    : ${USB_ROOT}"
    log INFO "Log file    : ${LOG_FILE}"
    log INFO "Core script : ${CORE_SCRIPT}"
    log INFO "Attacker    : ${ATTACKER_SCRIPT}"
}

check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        die "This script must run as root. Current UID=$(id -u)."
    fi
    log OK "Running as root (UID 0)"
}

check_openwrt() {
    # Verify we are on OpenWrt by checking for uci or /etc/openwrt_release
    if [ -f "/etc/openwrt_release" ]; then
        . /etc/openwrt_release 2>/dev/null || true
        log INFO "Platform: ${DISTRIB_DESCRIPTION:-OpenWrt (unknown version)}"
    elif command -v uci > /dev/null 2>&1; then
        log INFO "Platform: OpenWrt (detected via uci)"
    else
        log WARN "This does not appear to be an OpenWrt system. Proceeding anyway."
    fi
}


# =============================================================================
#  STEP 1  —  DEPENDENCY VERIFICATION & INSTALLATION
# =============================================================================

# is_opkg_pkg_installed <package_name>
# Returns 0 (true) if the package is listed in opkg's status DB.
is_opkg_pkg_installed() {
    opkg list-installed 2>/dev/null | grep -q "^${1} "
}

# is_python_module_available <module_name>
# Returns 0 (true) if Python3 can import the module without error.
is_python_module_available() {
    "${PYTHON3_BIN}" -c "import ${1}" > /dev/null 2>&1
}

install_dependencies() {
    log STEP "── STEP 1: Dependency Verification & Installation ──────────────────────"

    # ── 1a. Verify internet / package feed connectivity ───────────────────────
    # We attempt a lightweight ping to the OpenWrt opkg server.
    # If it fails, we skip opkg update (not fatal — packages may already be cached).
    log INFO "Checking network connectivity for package downloads..."
    if ping -c 1 -W 3 downloads.openwrt.org > /dev/null 2>&1; then
        log OK "Network reachable. Running opkg update..."
        log CMD "opkg update"
        if ! "${OPKG_BIN}" update >> "${LOG_FILE}" 2>&1; then
            log WARN "opkg update returned non-zero. Continuing with cached package list."
        fi
    else
        log WARN "Network unreachable (ping failed). Skipping opkg update."
        log WARN "If required packages are missing, this deployment may fail."
    fi

    # ── 1b. Install required opkg packages ────────────────────────────────────
    log INFO "Checking required opkg packages: ${OPKG_PACKAGES}"
    _missing_opkg=""

    for _pkg in ${OPKG_PACKAGES}; do
        if is_opkg_pkg_installed "${_pkg}"; then
            log OK "  [opkg] ${_pkg} — already installed"
        else
            log WARN "  [opkg] ${_pkg} — MISSING, queuing for install"
            _missing_opkg="${_missing_opkg} ${_pkg}"
        fi
    done

    if [ -n "${_missing_opkg}" ]; then
        log CMD "opkg install${_missing_opkg}"
        # Trim leading space for clean log output
        _trimmed="$(echo "${_missing_opkg}" | sed 's/^ *//')"
        if ! "${OPKG_BIN}" install ${_trimmed} >> "${LOG_FILE}" 2>&1; then
            # Not fatal — some packages may be missing from the feed but
            # already satisfied by a custom build.  Log and continue.
            log WARN "Some opkg installs failed. Review ${LOG_FILE} for details."
        else
            log OK "opkg packages installed: ${_trimmed}"
        fi
    else
        log OK "All opkg packages already present."
    fi

    # ── 1c. Verify Python 3 binary ─────────────────────────────────────────────
    log INFO "Verifying Python 3 interpreter..."
    if ! command -v "${PYTHON3_BIN}" > /dev/null 2>&1; then
        # Try alternative names (some OpenWrt builds use 'python3.x')
        for _py in python3.11 python3.10 python3.9 python3.8 /usr/bin/python3; do
            if command -v "${_py}" > /dev/null 2>&1; then
                PYTHON3_BIN="${_py}"
                log OK "Python 3 found at: ${PYTHON3_BIN}"
                break
            fi
        done
        if ! command -v "${PYTHON3_BIN}" > /dev/null 2>&1; then
            die "Python 3 not found after installation attempt. " \
                "Install manually: opkg install python3"
        fi
    fi

    _py_ver="$("${PYTHON3_BIN}" --version 2>&1)"
    log OK "Python interpreter: ${_py_ver} (${PYTHON3_BIN})"

    # ── 1d. Install Scapy via pip3 ────────────────────────────────────────────
    log INFO "Checking Scapy library..."
    if is_python_module_available "scapy"; then
        _scapy_ver="$("${PYTHON3_BIN}" -c "import scapy; print(scapy.__version__)" 2>/dev/null || echo "unknown")"
        log OK "Scapy already installed (version: ${_scapy_ver})"
    else
        log WARN "Scapy not found. Installing via pip3..."
        if ! command -v pip3 > /dev/null 2>&1; then
            log WARN "pip3 not found. Trying to install python3-pip via opkg..."
            "${OPKG_BIN}" install python3-pip >> "${LOG_FILE}" 2>&1 || true
        fi

        if command -v pip3 > /dev/null 2>&1; then
            log CMD "pip3 install --no-cache-dir scapy"
            # --no-cache-dir avoids writing to /tmp on low-RAM routers
            if ! pip3 install --no-cache-dir ${PIP_PACKAGES} >> "${LOG_FILE}" 2>&1; then
                die "Scapy installation via pip3 failed. " \
                    "Check network and log file: ${LOG_FILE}"
            fi
            log OK "Scapy installed successfully."
        else
            die "pip3 not available and opkg install python3-pip failed. " \
                "Cannot install Scapy. Aborting."
        fi
    fi

    # ── 1e. Verify the Python scripts exist on USB ─────────────────────────────
    log INFO "Verifying Python script files on USB..."
    for _script in "${CORE_SCRIPT}" "${ATTACKER_SCRIPT}"; do
        if [ -f "${_script}" ]; then
            log OK "  Found: ${_script}"
            chmod +x "${_script}" 2>/dev/null || true
        else
            log WARN "  NOT FOUND: ${_script}"
        fi
    done

    if [ ! -f "${CORE_SCRIPT}" ]; then
        die "spider_core.py not found on USB at ${CORE_SCRIPT}. Aborting."
    fi

    log OK "All dependencies satisfied."
}


# =============================================================================
#  STEP 2  —  WIRELESS INTERFACE MONITOR MODE SETUP
# =============================================================================

setup_monitor_mode() {
    log STEP "── STEP 2: Wireless Interface Monitor Mode ─────────────────────────────"

    # ── 2a. Check that the physical interface exists ───────────────────────────
    if ! ip link show "${WIFI_PHY_IFACE}" > /dev/null 2>&1; then
        # Try to find any Wi-Fi interface automatically
        log WARN "Interface '${WIFI_PHY_IFACE}' not found. Searching for Wi-Fi interfaces..."
        _found=""
        for _candidate in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
            log INFO "  Found Wi-Fi interface: ${_candidate}"
            # Prefer 5GHz-capable interfaces (phy1 usually) or just take first
            _found="${_candidate}"
            break
        done

        if [ -z "${_found}" ]; then
            die "No Wi-Fi interfaces found. " \
                "Ensure kmod-mac80211 is installed and a Wi-Fi card is present."
        fi

        WIFI_PHY_IFACE="${_found}"
        MONITOR_IFACE="${WIFI_PHY_IFACE}mon"
        log WARN "Auto-selected Wi-Fi interface: ${WIFI_PHY_IFACE}"
    else
        log OK "Physical Wi-Fi interface exists: ${WIFI_PHY_IFACE}"
    fi

    # ── 2b. Check if monitor interface already exists ─────────────────────────
    if ip link show "${MONITOR_IFACE}" > /dev/null 2>&1; then
        # Verify it is actually in monitor mode (iftype 803 = ARPHRD_IEEE80211_RADIOTAP)
        _iftype="$(cat /sys/class/net/${MONITOR_IFACE}/type 2>/dev/null || echo '0')"
        if [ "${_iftype}" = "803" ]; then
            log OK "Monitor interface ${MONITOR_IFACE} already active and in monitor mode."
            return 0
        else
            log WARN "Interface ${MONITOR_IFACE} exists but NOT in monitor mode (type=${_iftype}). Recreating."
            ip link set "${MONITOR_IFACE}" down 2>/dev/null || true
            iw dev "${MONITOR_IFACE}" del 2>/dev/null || true
            sleep 1
        fi
    fi

    # ── 2c. Disable NetworkManager / netifd management (if running) ───────────
    # netifd on OpenWrt may try to reconfigure wlan0 while we're working.
    # We unmanage it temporarily so our monitor VAP survives.
    log INFO "Temporarily removing ${WIFI_PHY_IFACE} from netifd management..."
    uci set "wireless.@wifi-device[0].disabled=0" 2>/dev/null || true

    # Bring the physical interface up if it's down
    ip link set "${WIFI_PHY_IFACE}" up 2>/dev/null || true
    sleep 1

    # ── 2d. Create monitor mode VAP ───────────────────────────────────────────
    log CMD "iw dev ${WIFI_PHY_IFACE} interface add ${MONITOR_IFACE} type monitor"
    if ! iw dev "${WIFI_PHY_IFACE}" interface add "${MONITOR_IFACE}" type monitor 2>> "${LOG_FILE}"; then
        # Some drivers require deleting and re-adding
        log WARN "iw add failed. Trying with phy name..."

        # Get the phy name for this interface (e.g. phy0)
        _phy="$(iw dev "${WIFI_PHY_IFACE}" info 2>/dev/null | awk '/wiphy/{print "phy" $2}')"
        if [ -n "${_phy}" ]; then
            log CMD "iw phy ${_phy} interface add ${MONITOR_IFACE} type monitor"
            if ! iw phy "${_phy}" interface add "${MONITOR_IFACE}" type monitor 2>> "${LOG_FILE}"; then
                die "Failed to create monitor interface ${MONITOR_IFACE}. " \
                    "Check if kmod-mac80211 supports monitor mode on your hardware."
            fi
        else
            die "Cannot determine phy for ${WIFI_PHY_IFACE}. Monitor mode setup failed."
        fi
    fi

    # ── 2e. Bring monitor interface up ────────────────────────────────────────
    log CMD "ip link set ${MONITOR_IFACE} up"
    if ! ip link set "${MONITOR_IFACE}" up 2>> "${LOG_FILE}"; then
        die "Failed to bring ${MONITOR_IFACE} up. Check kernel module and permissions."
    fi
    sleep 1

    # ── 2f. Verify monitor mode is active ─────────────────────────────────────
    _iftype="$(cat /sys/class/net/${MONITOR_IFACE}/type 2>/dev/null || echo '0')"
    if [ "${_iftype}" = "803" ]; then
        log OK "Monitor interface ${MONITOR_IFACE} confirmed in monitor mode (iftype=803)"
    else
        log WARN "Interface ${MONITOR_IFACE} came up but type=${_iftype} (expected 803). " \
                 "Capture may work anyway — some drivers report differently."
    fi

    # ── 2g. Log current interface state for diagnostics ───────────────────────
    log INFO "Interface state:"
    iw dev "${MONITOR_IFACE}" info 2>/dev/null | while IFS= read -r _l; do
        log INFO "  ${_l}"
    done

    log OK "Monitor mode setup complete: ${MONITOR_IFACE}"
}


# =============================================================================
#  STEP 3  —  PID MANAGEMENT HELPERS
# =============================================================================

# write_pid <pid_file> <pid>
write_pid() {
    echo "${2}" > "${1}"
    log INFO "PID ${2} written to ${1}"
}

# read_pid <pid_file>  → echoes PID or empty string
read_pid() {
    [ -f "${1}" ] && cat "${1}" 2>/dev/null || echo ""
}

# is_process_alive <pid>
is_process_alive() {
    [ -n "${1}" ] && kill -0 "${1}" 2>/dev/null
}

# kill_daemon <name> <pid_file>
kill_daemon() {
    _name="${1}"
    _pidfile="${2}"
    _pid="$(read_pid "${_pidfile}")"

    if [ -n "${_pid}" ] && is_process_alive "${_pid}"; then
        log INFO "Stopping ${_name} (PID ${_pid})..."
        kill -TERM "${_pid}" 2>/dev/null || true
        sleep 2
        # Force-kill if SIGTERM wasn't enough
        if is_process_alive "${_pid}"; then
            kill -KILL "${_pid}" 2>/dev/null || true
        fi
        log OK "${_name} stopped."
    else
        log INFO "${_name} is not running (PID=${_pid:-none})."
    fi
    rm -f "${_pidfile}" 2>/dev/null || true
}

# stop_all_daemons — gracefully stop any previously running instances
stop_all_daemons() {
    log INFO "Stopping any previously running Spider daemons..."
    kill_daemon "spider_core"     "${PID_CORE}"
    kill_daemon "spider_attacker" "${PID_ATTACKER}"
}


# =============================================================================
#  STEP 4  —  LAUNCH DAEMONS
# =============================================================================

launch_spider_attacker() {
    # spider_attacker.py must start BEFORE spider_core.py so the IPC socket
    # exists before the first attack event is dispatched.
    [ ! -f "${ATTACKER_SCRIPT}" ] && {
        log WARN "spider_attacker.py not found — countermeasure engine will not run."
        return 0
    }

    log STEP "── STEP 4a: Launching spider_attacker.py ───────────────────────────────"

    _attacker_log="${USB_ROOT}/spider_attacker.log"
    _cmd="${PYTHON3_BIN} ${ATTACKER_SCRIPT} \
        --daemon \
        --lan-iface ${LAN_IFACE} \
        --log-file ${_attacker_log} \
        --fp-log ${USB_ROOT}/spider_fingerprints.json"

    log CMD "nohup ${_cmd} &"

    # shellcheck disable=SC2086
    nohup ${_cmd} \
        >> "${_attacker_log}" 2>&1 &

    _attacker_pid=$!
    write_pid "${PID_ATTACKER}" "${_attacker_pid}"

    # Give the IPC socket a moment to become available
    sleep 2

    if is_process_alive "${_attacker_pid}"; then
        log OK "spider_attacker.py running (PID ${_attacker_pid})"
    else
        log WARN "spider_attacker.py exited immediately. Check: ${_attacker_log}"
    fi
}

launch_spider_core() {
    log STEP "── STEP 4b: Launching spider_core.py ──────────────────────────────────"

    _core_log="${USB_ROOT}/spider_core.log"
    _cmd="${PYTHON3_BIN} ${CORE_SCRIPT} \
        --iface ${MONITOR_IFACE} \
        --radio ${RADIO_NAME} \
        --threshold ${DETECTION_THRESHOLD} \
        --window ${BURST_WINDOW} \
        --log-file ${_core_log}"

    log CMD "nohup ${_cmd} &"

    # shellcheck disable=SC2086
    nohup ${_cmd} \
        >> "${LOG_FILE}" 2>&1 &

    _core_pid=$!
    write_pid "${PID_CORE}" "${_core_pid}"

    # Short wait to catch immediate startup failures
    sleep 3

    if is_process_alive "${_core_pid}"; then
        log OK "spider_core.py running (PID ${_core_pid})"
    else
        log ERROR "spider_core.py exited immediately. Check: ${LOG_FILE}"
        log ERROR "Common causes:"
        log ERROR "  1. Scapy not installed correctly"
        log ERROR "  2. ${MONITOR_IFACE} not in monitor mode"
        log ERROR "  3. Not running as root"
        return 1
    fi
}


# =============================================================================
#  STEP 5  —  WATCHDOG (self-healing daemon)
# =============================================================================

# The watchdog runs as a background process.  Every WATCHDOG_INTERVAL seconds
# it checks both daemon PIDs and restarts any that have died.
#
# The watchdog itself writes to the log, so operators can see restart events
# in cyber_trapper.log.

watchdog_loop() {
    log INFO "Watchdog started (interval=${WATCHDOG_INTERVAL}s, PID=$$)"
    write_pid "${USB_ROOT}/run/watchdog.pid" "$$"

    while true; do
        sleep "${WATCHDOG_INTERVAL}"

        # ── Check spider_attacker.py ────────────────────────────────────────
        _att_pid="$(read_pid "${PID_ATTACKER}")"
        if [ -n "${_att_pid}" ] && ! is_process_alive "${_att_pid}"; then
            log WARN "[WATCHDOG] spider_attacker.py (PID ${_att_pid}) is not running. Restarting..."
            launch_spider_attacker
        fi

        # ── Check spider_core.py ────────────────────────────────────────────
        _core_pid="$(read_pid "${PID_CORE}")"
        if [ -n "${_core_pid}" ] && ! is_process_alive "${_core_pid}"; then
            log WARN "[WATCHDOG] spider_core.py (PID ${_core_pid}) is not running. Restarting..."

            # Re-verify monitor interface still exists (may have been lost
            # if wireless was reloaded by another process, e.g. 'wifi up')
            if ! ip link show "${MONITOR_IFACE}" > /dev/null 2>&1; then
                log WARN "[WATCHDOG] Monitor interface ${MONITOR_IFACE} gone. Recreating..."
                setup_monitor_mode 2>&1 | while IFS= read -r _l; do
                    log INFO "[WATCHDOG] ${_l}"
                done
            fi

            launch_spider_core
        fi

        # ── Log alive heartbeat ─────────────────────────────────────────────
        _core_pid2="$(read_pid "${PID_CORE}")"
        _att_pid2="$(read_pid "${PID_ATTACKER}")"
        log INFO "[WATCHDOG] Heartbeat — core_pid=${_core_pid2:-dead}  attacker_pid=${_att_pid2:-dead}"
    done
}

start_watchdog() {
    log STEP "── STEP 5: Starting Watchdog ────────────────────────────────────────────"
    watchdog_loop >> "${LOG_FILE}" 2>&1 &
    _wd_pid=$!
    log OK "Watchdog running (PID ${_wd_pid})"
}


# =============================================================================
#  HOTPLUG HOOK INSTALLER
# =============================================================================

install_hotplug() {
    log STEP "── Installing OpenWrt hotplug hook ─────────────────────────────────────"

    # Find the absolute path of this script to embed in the hotplug trigger
    _this_script="$(readlink -f "$0" 2>/dev/null || echo "$0")"

    # OpenWrt hotplug.d block scripts receive ACTION and DEVPATH env vars.
    # We trigger only on "add" actions.
    _hotplug_file="${HOTPLUG_DIR}/99-spider-autorun"

    mkdir -p "${HOTPLUG_DIR}"

    cat > "${_hotplug_file}" << HOTPLUG_SCRIPT
#!/bin/sh
# Spider Cyber-Trapper USB hotplug trigger
# Auto-generated by usb_autorun.sh on $(date '+%Y-%m-%dT%H:%M:%S')
# ──────────────────────────────────────────────────────────────────────────
# This script is called by OpenWrt's hotplug daemon whenever a block device
# is added or removed.  It waits for the device to be mounted, then runs
# the autorun script found on the USB drive.

[ "\${ACTION}" = "add" ] || exit 0

# Allow time for the filesystem to be mounted by hotplug
sleep 3

# Search common USB mount points for our autorun script
for _mnt in /mnt/sda1 /mnt/sda /mnt/usb /mnt/sdb1 /mnt/sdb; do
    if [ -f "\${_mnt}/usb_autorun.sh" ]; then
        logger -t spider-hotplug "USB drive detected at \${_mnt}. Launching autorun."
        sh "\${_mnt}/usb_autorun.sh" >> "\${_mnt}/hotplug_boot.log" 2>&1 &
        exit 0
    fi
done

logger -t spider-hotplug "USB inserted but usb_autorun.sh not found on drive."
HOTPLUG_SCRIPT

    chmod +x "${_hotplug_file}"
    log OK "Hotplug hook installed at: ${_hotplug_file}"
    log INFO "Spider Cyber-Trapper will now auto-deploy on every USB insertion."
}


# =============================================================================
#  STATUS / STOP SUBCOMMANDS
# =============================================================================

cmd_status() {
    printf "%b\n" "${WHT}═══ Spider Cyber-Trapper — Status ═══${RST}"

    _core_pid="$(read_pid "${PID_CORE}")"
    _att_pid="$(read_pid "${PID_ATTACKER}")"
    _wd_pid="$(read_pid "${USB_ROOT}/run/watchdog.pid" 2>/dev/null || echo '')"

    printf "  %-24s" "spider_core.py:"
    if is_process_alive "${_core_pid}"; then
        printf "%b%s%b\n" "${GRN}" "RUNNING (PID ${_core_pid})" "${RST}"
    else
        printf "%b%s%b\n" "${RED}" "STOPPED (last PID: ${_core_pid:-none})" "${RST}"
    fi

    printf "  %-24s" "spider_attacker.py:"
    if is_process_alive "${_att_pid}"; then
        printf "%b%s%b\n" "${GRN}" "RUNNING (PID ${_att_pid})" "${RST}"
    else
        printf "%b%s%b\n" "${RED}" "STOPPED (last PID: ${_att_pid:-none})" "${RST}"
    fi

    printf "  %-24s" "Watchdog:"
    if is_process_alive "${_wd_pid}"; then
        printf "%b%s%b\n" "${GRN}" "RUNNING (PID ${_wd_pid})" "${RST}"
    else
        printf "%b%s%b\n" "${YLW}" "NOT RUNNING" "${RST}"
    fi

    printf "  %-24s" "Monitor interface:"
    if ip link show "${MONITOR_IFACE}" > /dev/null 2>&1; then
        _type="$(cat /sys/class/net/${MONITOR_IFACE}/type 2>/dev/null || echo '?')"
        printf "%b%s%b\n" "${GRN}" "UP (${MONITOR_IFACE}, type=${_type})" "${RST}"
    else
        printf "%b%s%b\n" "${RED}" "NOT FOUND (${MONITOR_IFACE})" "${RST}"
    fi

    printf "\n  Log file: %s\n" "${LOG_FILE:-not set}"
    printf "  Last 5 log entries:\n"
    [ -f "${LOG_FILE}" ] && tail -5 "${LOG_FILE}" 2>/dev/null | while IFS= read -r _l; do
        printf "    %s\n" "${_l}"
    done
    printf "\n"
}

cmd_stop() {
    log STEP "Stopping all Spider daemons..."
    stop_all_daemons

    # Also stop watchdog
    _wd_pidfile="${USB_ROOT}/run/watchdog.pid"
    kill_daemon "watchdog" "${_wd_pidfile}"

    # Remove monitor interface
    if ip link show "${MONITOR_IFACE}" > /dev/null 2>&1; then
        log INFO "Removing monitor interface ${MONITOR_IFACE}..."
        ip link set "${MONITOR_IFACE}" down 2>/dev/null || true
        iw dev "${MONITOR_IFACE}" del 2>/dev/null || true
        log OK "Monitor interface removed."
    fi

    log OK "All Spider processes stopped. Wireless restored."
}


# =============================================================================
#  SYSTEM INFORMATION DUMP  (for forensic/debug log header)
# =============================================================================

dump_system_info() {
    log INFO "──────────── System Information ────────────────────────────────────────"
    log INFO "Hostname  : $(cat /proc/sys/kernel/hostname 2>/dev/null || hostname)"
    log INFO "Kernel    : $(uname -r)"
    log INFO "Arch      : $(uname -m)"
    log INFO "Uptime    : $(cat /proc/uptime 2>/dev/null | awk '{printf "%d min", $1/60}')"
    log INFO "Memory    : $(awk '/MemTotal/{t=$2} /MemFree/{f=$2} END{printf "total=%dMB free=%dMB", t/1024, f/1024}' /proc/meminfo 2>/dev/null)"
    log INFO "Storage   : $(df -h "${USB_ROOT}" 2>/dev/null | tail -1)"
    log INFO "Wi-Fi IFs : $(iw dev 2>/dev/null | awk '/Interface/{printf "%s ", $2}' || echo 'none')"
    log INFO "iptables  : $(command -v iptables 2>/dev/null || echo 'not found')"
    log INFO "ebtables  : $(command -v ebtables 2>/dev/null || echo 'not found')"
    log INFO "────────────────────────────────────────────────────────────────────────"
}


# =============================================================================
#  ARGUMENT PARSING & MAIN ENTRY POINT
# =============================================================================

usage() {
    cat << USAGE
Usage: sh usb_autorun.sh [OPTION]

Options:
  (none)             Full auto-deploy: install deps, setup monitor mode,
                     launch daemons, start watchdog.
  --install-hotplug  Install OpenWrt hotplug hook so this script runs
                     automatically on every USB insertion.
  --stop             Gracefully stop all Spider daemons and remove the
                     monitor interface.
  --status           Show running status of all Spider components.
  --help             Show this help message.

USAGE
}

main() {
    # ── Parse arguments ────────────────────────────────────────────────────────
    _cmd="deploy"  # Default action
    for _arg in "$@"; do
        case "${_arg}" in
            --install-hotplug) _cmd="install_hotplug" ;;
            --stop)            _cmd="stop" ;;
            --status)          _cmd="status" ;;
            --help|-h)         usage; exit 0 ;;
            *)
                printf "Unknown option: %s\n" "${_arg}" >&2
                usage >&2
                exit 1
                ;;
        esac
    done

    print_banner

    # ── All subcommands need USB root ──────────────────────────────────────────
    detect_usb_mount
    setup_paths

    case "${_cmd}" in
        install_hotplug)
            check_root
            install_hotplug
            exit 0
            ;;
        stop)
            check_root
            cmd_stop
            exit 0
            ;;
        status)
            cmd_status
            exit 0
            ;;
        deploy)
            # ── Full deployment sequence ───────────────────────────────────────
            acquire_lock
            check_root
            check_openwrt
            dump_system_info

            # ── Step 1: Dependencies ───────────────────────────────────────────
            install_dependencies

            # ── Step 2: Monitor mode ───────────────────────────────────────────
            setup_monitor_mode

            # ── Step 3: Stop any old instances ────────────────────────────────
            stop_all_daemons

            # ── Step 4: Launch daemons ─────────────────────────────────────────
            launch_spider_attacker  # Must come first (IPC socket)
            launch_spider_core

            # ── Step 5: Watchdog ───────────────────────────────────────────────
            start_watchdog

            # ── Final summary ─────────────────────────────────────────────────
            log STEP "══════════════════════════════════════════════════════════════════"
            log OK   "Spider Cyber-Trapper DEPLOYED SUCCESSFULLY"
            log INFO "  Monitor iface : ${MONITOR_IFACE}"
            log INFO "  Core PID      : $(read_pid ${PID_CORE})"
            log INFO "  Attacker PID  : $(read_pid ${PID_ATTACKER})"
            log INFO "  Main log      : ${LOG_FILE}"
            log INFO "  Core log      : ${USB_ROOT}/spider_core.log"
            log INFO "  Attacker log  : ${USB_ROOT}/spider_attacker.log"
            log INFO "  Fingerprints  : ${USB_ROOT}/spider_fingerprints.json"
            log INFO ""
            log INFO "  Run 'sh usb_autorun.sh --status' to check daemon health."
            log INFO "  Run 'sh usb_autorun.sh --stop'   to shut down cleanly."
            log STEP "══════════════════════════════════════════════════════════════════"

            cleanup_lock
            ;;
    esac
}

# ─────────────────────────────────────────────────────────────────────────────
#  EXECUTE
# ─────────────────────────────────────────────────────────────────────────────
main "$@"
