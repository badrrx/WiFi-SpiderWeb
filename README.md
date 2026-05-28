# Spider Core — OpenWrt Wi-Fi Security Tool

> **Wi-Fi Deauthentication Attack Detector + Virtual Honeypot Engine**  
> Designed for OpenWrt routers running from USB ExtRoot (low-resource hardware)

---

## Architecture

```
Attack detected (spider_core.py)
│
├─► _notify_attacker_engine()  ──► /tmp/spider_ipc.sock  ──► IPCServer
│                                                                │
│                                                     SpiderAttacker.engage()
│                                                              │      │      │
│                                                             Block  Tarpit Portal
│                                                            (t=0s)  (t=0s)  (Active)
│
└─► HoneypotEngine.deploy()  (10 fake SSIDs)
```

---

## Feature Summary

| Feature | Details |
|---|---|
| **Protocol** | IEEE 802.11 Deauth (type 0, subtype 12) + Disassoc (subtype 10) |
| **Detection** | Sliding-window burst counter — threshold frames per N seconds |
| **Attacker Metadata** | Source MAC, RSSI (dBm), frame count, first/last seen timestamps |
| **Honeypot** | 10 random SSIDs from a curated pool, each with a randomised LAA MAC |
| **Honeypot tech** | OpenWrt `uci` + `wifi reload` — fully native, no extra packages |
| **Logging** | Console + `/dev/log` (syslog) + rotating file (1 MB × 3 backups) |
| **Memory** | `store=False` in Scapy — zero packet buffering; BPF filters in kernel |
| **Shutdown** | SIGINT/SIGTERM → teardown honeypots → restore clean wireless state |

---

## ⚡ Offensive Countermeasures (The Spider-Web)

Once an attacker crosses the threshold, `spider_attacker.py` automatically triggers three defensive layers:

1. **🔥 Tarpit Engine (Scanner Freeze):** Floods the attacker's network card with specialized junk packets designed to hang and freeze their testing tools (Nmap, Wireshark, Masscan).
2. **🌐 Captive Portal Trap:** Forces open a pixel-perfect router firmware update page on the attacker's device to stall them, while silently gathering device fingerprints and WebRTC IP leaks.
3. **🔒 Hardware Block:** Instantly drops and bans the attacker's MAC address at the Linux kernel level using `iptables` and `ebtables`.

## Requirements

### Hardware
- OpenWrt router (tested on: ath9k/ath10k chipsets)
- USB drive formatted ext4, mounted as ExtRoot (`/overlay`)
- Wi-Fi card that supports monitor mode

### Software (OpenWrt packages)
```sh
opkg update
opkg install python3 python3-pip kmod-mac80211 hostapd iw
pip3 install "scapy>=2.5.0"
```

---

## 🚀 Quick Start (Plug & Play via USB)

1. Format your USB drive to **ext4** (or ensure ExtRoot is enabled on your OpenWrt).
2. Copy all project files (`spider_core.py`, `spider_attacker.py`, `usb_autorun.sh`) to the root of your USB drive.
3. Plug the USB into your router.
4. Run the automated installer once via SSH:
```sh
sh usb_autorun.sh --install-hotplug


### Auto-start on Boot (`/etc/rc.local`)
```sh
# /etc/rc.local
iw dev wlan0 interface add wlan0mon type monitor 2>/dev/null
ip link set wlan0mon up
python3 /mnt/usb/usr/local/bin/spider_core.py \
    --iface wlan0mon \
    --log-file /mnt/usb/spider.log \
    --threshold 5 \
    --window 5 \
    > /mnt/usb/spider_stdout.log 2>&1 &
exit 0
```

---

## Usage

```
usage: spider_core.py [-h] [--iface INTERFACE] [--threshold N]
                      [--window SECONDS] [--radio RADIO]
                      [--log-file PATH] [--no-honeypot] [--dry-run]
                      [--verbose]
```

### Examples

```sh
# Basic detection on wlan0mon (all defaults)
python3 spider_core.py --iface wlan0mon

# Stricter threshold: alert after 3 frames in 3 seconds
python3 spider_core.py --iface wlan0mon --threshold 3 --window 3

# Log to USB, safe dry-run of honeypot (no actual UCI writes)
python3 spider_core.py --iface wlan0mon \
    --log-file /mnt/usb/spider.log \
    --dry-run

# Passive-only (monitor but DO NOT deploy honeypot)
python3 spider_core.py --iface wlan0mon --no-honeypot --verbose

# Dual-radio router: monitor on radio0, honeypot VAPs on radio1
python3 spider_core.py --iface wlan1mon --radio radio1
```

---

## How the Honeypot Works

When a burst of Deauth/Disassoc frames is detected from a single attacker MAC:

1. **10 SSIDs** are randomly selected from the pool of 20 enticing names  
   (`FreeWifi_Hotspot`, `xfinitywifi`, `Starbucks-WiFi`, etc.)
2. Each SSID is assigned a **randomised Locally Administered MAC** (OUI-safe)
3. UCI `wifi-iface` sections (`spider_vap_0` … `spider_vap_9`) are created
4. `uci commit wireless` + `wifi reload` activate the fake networks
5. The networks are **open (no encryption)** — attacker tools auto-connect
6. After **60 seconds**, the detector re-arms so future bursts can trigger again
7. On **SIGINT/SIGTERM**, all honeypot VAPs are removed and wireless is restored

### UCI sections created (example)
```
config wifi-iface 'spider_vap_0'
    option device  'radio0'
    option mode    'ap'
    option ssid    'FreeWifi_Hotspot'
    option bssid   '02:4f:a3:1b:9e:c7'
    option encryption 'none'
    option disabled '0'
```

---

## Detection Tuning

| Scenario | Recommended Settings |
|---|---|
| High-traffic network (false positives risk) | `--threshold 10 --window 5` |
| Low-traffic home network | `--threshold 5 --window 5` (default) |
| Maximum sensitivity / lab testing | `--threshold 3 --window 3` |
| Passive audit only | `--threshold 5 --no-honeypot` |

---

## Log Output Example

```
2026-05-28T17:00:01  [INFO    ]  spider_core: Sniffer started on interface: wlan0mon
2026-05-28T17:00:01  [INFO    ]  spider_core: BPF filter: 'type mgt subtype deauth...'
2026-05-28T17:00:14  [WARNING ]  spider_core: ⚠️  ATTACK DETECTED  ──  MAC=aa:bb:cc:dd:ee:ff  RSSI=-62 dBm  Frames=7
2026-05-28T17:00:14  [WARNING ]  spider_core:    Signal estimate: -62 dBm (Good)  (attacker is approximately 5–20 m away)
2026-05-28T17:00:14  [WARNING ]  spider_core: 🕷  HONEYPOT DEPLOYING against attacker ...
2026-05-28T17:00:14  [INFO    ]  spider_core:   ✓ Honeypot VAP 0: SSID='FreeWifi_Hotspot'  BSSID=02:a3:1b:9e:c7:4f
...
2026-05-28T17:00:15  [WARNING ]  spider_core: 🕷  HONEYPOT ACTIVE: 10/10 VAPs deployed against aa:bb:cc:dd:ee:ff
```

---

## Security & Legal Notes

> **⚠️ This tool must only be used on networks you own or have explicit written authorisation to test.**

- Unauthorised packet capture may violate:
  - USA: Computer Fraud and Abuse Act (CFAA)
  - UK: Computer Misuse Act 1990
  - EU: GDPR Article 5 + national cybercrime laws
- The honeypot creates *decoy* access points. Ensure this is permitted in your jurisdiction.
- All generated BSSIDs use the **Locally Administered Address** (LAA) range to avoid spoofing real OUIs.

---

## Hardware Limitations

| Driver | Max VAPs |
|---|---|
| `ath9k` | 8 |
| `ath10k` | 8–16 |
| `mt76` | 16 |
| `brcmfmac` | 2–4 |

If `HONEYPOT_VAP_COUNT = 10` exceeds your driver limit, reduce it at the top of the script.

---

## File Structure

```
spider_core/
├── spider_core.py       # Main sniffer & attack detector (Core Engine)
├── spider_attacker.py   # Active countermeasures, Tarpit & Captive Portal (Attacker Engine)
├── usb_autorun.sh       # POSIX sh script for automated USB plug-and-play deployment
└── README.md            # This documentation file
```

---

## License

MIT — Free for personal/research/defensive security use. See LEGAL NOTICE in source.
