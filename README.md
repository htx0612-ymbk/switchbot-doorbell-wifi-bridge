# SwitchBot Smart Video Doorbell — Private Wi-Fi (`IPC_XXXX`) Wired VLAN Bridge Guide

**Languages:** **English** | [简体中文](./README.zh-CN.md) | [日本語](./README.ja.md)

> **Solve weak signal, frozen video, and missed chimes across thick concrete walls, metal doors, and multi-floor layouts — without moving the doorbell or monitor, without running new doorbell wires, and without unbinding factory pairing.**

---

## 1. Why Adding a Normal Wi-Fi Mesh / Router Near Your Gate Doesn't Help

If you own the **SwitchBot Smart Video Doorbell** (standard model: Indoor Monitor **`W1050000` / `W6802000`** + Outdoor Doorbell **`W1050001` / `W6702001`**), you may have noticed that even when your home Wi-Fi signal is full bars right outside your front door, the doorbell video still freezes or drops out.

Through APK bytecode reverse engineering and packet-level field measurements, we confirmed why:

1. **Dual-Mode Wi-Fi Inside the Indoor Monitor (`STA + SoftAP`)**:
   - **STA (Client) interface**: Connects to your home 2.4 GHz Wi-Fi solely for SwitchBot Cloud / smartphone app access and indoor extension screens (`W1050003`).
   - **Private SoftAP interface (`IPC_XXXX`)**: The indoor monitor broadcasts its own dedicated 2.4 GHz hotspot named **`IPC_XXXX`** (where `XXXX` is the last 4 hex digits of the monitor's BLE MAC). **Factory default password: `123456789`** (you can verify your exact unit's SSID and password safely using our read-only script).
2. **The Outdoor Doorbell Streams Video Directly to `IPC_XXXX`**:
   - Live intercom video and two-way audio never route through your normal home Wi-Fi SSID.
   - Across reinforced concrete walls, exterior structures, multi-floor layouts, or metal entrance doors, direct 2.4 GHz signal between the monitor and outdoor unit drops below `-80 dBm`, causing severe packet loss.

This project documents **every underlying protocol detail** we uncovered and provides a **battle-tested Ethernet/VLAN + OpenWrt Layer-2 MAC-NAT bridge** that carries the `IPC_XXXX` link over your existing wired LAN to an outdoor access point near the gate.

---

## 2. Key Technical Findings (Verified on Hardware)

| Discovery | Verified Detail |
| :--- | :--- |
| **How to read `IPC_XXXX` & Password safely** | During initial pairing (`DoorbellBindActivity` → `lh5`), the official app invokes read-only Thing-Model `functionID = 841` for properties **`8213` (`indoorSsid`)** and **`8214` (`indoorPwd`)** over TLS MQTT. Our script [`tools/read_switchbot_doorbell_wifi.py`](./tools/read_switchbot_doorbell_wifi.py) runs **only** this read-only query (default password observed on retail units: **`123456789`**; APK code fallback: `wocao_12` / `woankeji`) without touching pairing or `CommunicationKey`. |
| **Why phones say "Unable to connect" to `IPC_XXXX`** | The monitor's `IPC_XXXX` SoftAP has **no Wi-Fi MAC whitelist** and **no 1-client hard block**, **but runs NO DHCP server**. Smartphones drop the Wi-Fi connection when DHCP times out, while Windows falls back to `169.254.x.x` link-local and stays associated. |
| **Hardcoded Static IPv4 Subnet** | The outdoor doorbell uses a firmware-hardcoded static IP **`222.111.112.100`**, talking directly to the indoor monitor at **`222.111.112.1`** over UDP + ARP. |
| **Two Different MAC Addresses on the Doorbell** | The SwitchBot App only displays the outdoor doorbell's **BLE MAC** (`B0:E9:FE:...`, Woan OUI). Its **2.4 GHz Wi-Fi module** has a completely separate hardware MAC (commonly **Shenzhen V-Link OUI `1C:4E:A2:...`**). Never confuse the two in bridge filters! |
| **No BSSID Lock & Standard `WPA2-PSK AES` Support** | BLE pairing (`0x57 0x0F`) only sends SSID and password to the outdoor unit—it does **not** lock the monitor's BSSID. Even though Windows negotiates `WPA2-PSK GCMP` with the monitor, the outdoor doorbell associates cleanly to a standard **`WPA2-PSK (AES/CCMP)`** outdoor AP broadcasting `IPC_XXXX`. |
| **Same 2.4 GHz Channel Is Critical** | The indoor monitor's `IPC_XXXX` channel follows your home 2.4 GHz router's channel. If your outdoor AP broadcasts `IPC_XXXX` on a *different* channel (e.g., Ch 1 vs Ch 9), the outdoor unit suffers 10–14 second mid-call dropouts and re-associations. **Locking Home Router + Monitor + Outdoor AP to the exact same 2.4 GHz channel (e.g., Channel 9)** eliminates mid-call roaming drops. |

---

## 3. Architecture Overview

```text
[Outdoor Doorbell W1050001]
  Static IP: 222.111.112.100 | Wi-Fi MAC: 1C:4E:A2:XX:XX:XX
        │
        │ 2.4 GHz Wi-Fi (SSID: IPC_XXXX, WPA2-PSK AES, Fixed Channel 9)
        ▼
[Outdoor / Near-Gate AP (e.g., TP-Link EAP225-Outdoor)]
  Maps SSID "IPC_XXXX" ──▶ 802.1Q VLAN 99 (isolated from home 192.168.x.x LAN)
        │
        │ Existing Ethernet Cable (passes through switches to indoor TV cabinet / room)
        ▼
[Indoor OpenWrt Router near Monitor (e.g., GL.iNet GL-MT3000)]
  WAN eth0.99 ◀──▶ br-db99 ◀──▶ veth (db-ins/db-air) + tc mirred + nftables L2 MAC-NAT ◀──▶ apcli0
        │
        │ 2.4 GHz Wi-Fi Client locked ONLY to Monitor BSSID (B2:E9:FE:XX:XX:XX, Channel 9)
        ▼
[Indoor Main Monitor W1050000]
  Private SoftAP: IPC_XXXX (222.111.112.1)  +  Home Wi-Fi Client (192.168.x.x)
```

### Why `veth` + `tc` + `nftables` Single-Client MAC-NAT?
Standard IEEE 802.11 (3-address mode) does not allow adding a non-WDS client interface (`apcli0` / `wlan0` STA) directly into a Linux Ethernet bridge, because the upstream SoftAP rejects frames whose 802.11 transmitter MAC differs from the associated STA's MAC.
Our `doorbell99` service solves this cleanly without disrupting normal routing, VPN, or Tailscale functions on the GL-MT3000:
- `eth0.99` keeps doorbell traffic (`222.111.112.x`) strictly isolated from your home LAN.
- `nftables` (`table bridge db580mat`) rewrites outbound Ethernet & ARP sender hardware addresses from the doorbell's Wi-Fi MAC (`1c:4e:a2:...`) to `apcli0`'s MAC on the monitor link, and restores the doorbell's true Wi-Fi MAC on return packets.

---

## 4. What You Need (Hardware Checklist)

1. **Outdoor / Near-Entrance VLAN-Capable 2.4 GHz AP** (connected back indoors via Ethernet):
   - Tested: **TP-Link EAP225-Outdoor V3** (stock firmware `5.1.5` standalone mode works out of the box—no flashing required). Any Omada, UniFi, or OpenWrt AP supporting **Multi-SSID + 802.1Q VLAN tagging** works.
2. **Ethernet Switch(es)**:
   - Tested: Managed VLAN switches (recommended), or unmanaged switches that transparently pass 802.1Q tagged frames without stripping tags (verified working across UGREEN `UG206P` PoE+ and UGREEN 8-port unmanaged switches).
3. **Indoor OpenWrt Router Placed Within 1–3 m of the Indoor Monitor**:
   - Tested: **GL.iNet GL-MT3000 (Beryl AX)** running stock GL.iNet / OpenWrt firmware (MediaTek `ra0` / `apcli0` driver with `ip-full`, `tc`, `kmod-veth`, `nftables` / `kmod-nft-bridge`).

---

## 5. Step-by-Step Setup Guide

### Step 1: Read Your Monitor's Exact `IPC_XXXX` SSID & Password (Read-Only)

Install Python 3.10+ and `cryptography` (`pip install cryptography`), then run:

```bash
python tools/read_switchbot_doorbell_wifi.py
```

Enter your SwitchBot email and password locally in your terminal (supports 2FA/MFA; credentials are never saved to disk). It will output:
- `845`: Monitor's home LAN IP
- `846`: Monitor's connected home Wi-Fi name
- **`8213` (`indoorSsid`)**: e.g., `IPC_XXXX`
- **`8214` (`indoorPwd`)**: typically `123456789`

*(Optional)* You can run [`windows-diagnostics/IPC-Check-v2.ps1`](./windows-diagnostics/IPC-Check-v2.ps1) on a Windows 10/11 laptop and connect to `IPC_XXXX` via the Windows Wi-Fi menu to verify password acceptance (`169.254.x.x` link-local without DHCP is completely normal!).

---

### Step 2: Configure the Outdoor AP & Find Your Doorbell's True Wi-Fi MAC

1. Log into your outdoor AP (e.g., TP-Link EAP225):
   - Go to **Wireless → Wireless Settings → 2.4GHz** and click **+ Add**:
     - **SSID**: Exact `IPC_XXXX` from Step 1
     - **Security Mode**: `WPA-Personal` / `WPA2-PSK` / Encryption: **`AES`**
     - **Wireless Password**: Exact password from Step 1 (e.g., `123456789`)
     - **Guest Network**: **Disabled**
   - Go to **Wireless → VLAN** (⚠️ *Do NOT touch `System → Management VLAN`!*):
     - Enable VLAN for `IPC_XXXX` and set **VLAN ID = `99`**, then click **Save**.
2. **Discover the Outdoor Doorbell's Wi-Fi MAC**:
   - Temporarily unplug your indoor monitor's power for 30 seconds, press the physical outdoor doorbell button once to wake it, and refresh **Monitoring → Clients** on the outdoor AP.
   - You will see a client connected to `IPC_XXXX` with IP **`222.111.112.100`**. Write down its **`MAC Address`** (e.g., `1C-4E-A2-XX-XX-XX`)!
   - Plug your indoor monitor back in.

---

### Step 3: Lock All 2.4 GHz Radios to the Same Channel

1. Check which 2.4 GHz channel your home router is using (e.g., **Channel 9**), and **fix your home router's 2.4 GHz channel** so it does not auto-hop after a reboot (the indoor monitor's `IPC_XXXX` automatically follows your home router's 2.4 GHz channel).
2. On your outdoor AP (**Wireless → Radio Settings → 2.4GHz**), change **Channel** from `Auto` to the **exact same fixed channel (e.g., Channel 9)**.

---

### Step 4: Find the Indoor Monitor's SoftAP BSSID & Deploy `doorbell99` on GL-MT3000

1. SSH into your indoor `GL-MT3000` and scan for the **indoor monitor's** `IPC_XXXX` BSSID (compare signal strength—the indoor monitor right next to you will be `-35 ~ -50 dBm`, usually starting with `B2:E9:FE:...`, whereas the outdoor AP is much weaker):
   ```sh
   iwpriv ra0 set SiteSurvey=1
   sleep 4
   iwpriv ra0 get_site_survey | grep IPC_
   ```
2. Copy the scripts from [`openwrt-bridge/`](./openwrt-bridge/) to the router:
   - `/etc/doorbell99/config.env` (copy from `config.env.example`, `chmod 600`, fill in `IPC_SSID`, `MONITOR_BSSID`, `DOORBELL_WIFI_MAC`, `VLAN_ID=99`)
   - `/etc/doorbell99/monitor.key` (`chmod 600`, single line containing the `IPC_XXXX` password, e.g. `123456789`)
   - `/etc/doorbell99/filter.nft.in`, `/etc/doorbell99/up`, `/etc/doorbell99/down`, `/etc/doorbell99/service` (`chmod 700`)
   - `/etc/init.d/doorbell99` (from `doorbell99.init`, `chmod 755`)
3. Enable and start the service:
   ```sh
   /etc/init.d/doorbell99 enable
   /etc/init.d/doorbell99 start
   sleep 15
   sh /etc/doorbell99/service check
   ```
   When healthy, `check` prints `isolated`, `associated`, `uplink-ready`, and matching `channel=9 monitor=9`.
4. Press the outdoor doorbell button! Video and two-way voice should now stream smoothly through the outdoor AP → VLAN 99 → GL-MT3000 → Indoor Monitor.

---

## 6. Important Limitation & Optional Roadmap: BLE 5.0 Idle Wakeup

We believe in strict engineering honesty—here is what this Wi-Fi bridge solves **100%** and what remains governed by Bluetooth physics:

### What Works 100% Out of the Box (Option 1 — Daily Production Mode)
- **Visitor Button Presses**: Pressing the physical button on the outdoor unit wakes its Wi-Fi chip via hardware interrupt (no Bluetooth needed). It associates to the outdoor AP in ~1–2 seconds and delivers smooth video and clear two-way audio to the indoor monitor.
- *Note*: Even if the indoor monitor or app displays *"Sub-device / Outdoor unit disconnected"* after sitting idle for a long time, **pressing the physical doorbell button still rings the monitor and streams video normally**.

### Why Monitor-Initiated "Active Live View" May Still Spin Across Heavy Concrete Obstacles
- FCC (`2AKXB-W6702001` / `2AKXB-W6802000`) & TELEC (`210-245855`) filings confirm the hardware has **only 2.4 GHz Wi-Fi and 2.4 GHz BLE 5.0** (no Sub-1GHz radio). Our `WifiWatch` Beacon captures also confirmed `IPC_XXXX` carries only standard Microsoft WMM (`00:50:F2`) with **no proprietary Wi-Fi Beacon wakeup IE**.
- Five seconds after a call ends (`SetSleepOrder(5)`), even when wired to low-voltage continuous power, the outdoor unit disconnects from Wi-Fi to save power and periodically emits **`ConnectableUndirected` BLE 5.0 advertisements**.
- When you press the **Live View ("Monitor")** button on the indoor monitor while nobody is at the door, the monitor must first hear a BLE advertisement from the outdoor unit and initiate a **direct BLE GATT connection** to wake its Wi-Fi radio.
- If thick reinforced-concrete walls or heavy structural obstacles attenuate direct BLE below `-90 dBm` (near-100% BLE packet loss), active live-view wakeup will time out after ~66 seconds.

### Optional Future Upgrade (Option 2 — Dual `ESP32-C3` BLE-over-Wi-Fi Relay Blueprint)
If you also want instant 1–2 second active live view across thick concrete walls without running wires:
- Place **ESP32-C3 #1 (Sentinel)** near a window or outdoor USB power outlet within BLE range of the outdoor doorbell: it passively captures the doorbell's `ADV_IND` payload and relays BLE GATT wakeup writes (`cba20d00-224d-11e6-9fb8-0002a5d5c51b`, unbonded link layer with app-layer `0x57 0x0F` encryption) over your home Wi-Fi UDP.
- Place **ESP32-C3 #2 (Indoor Proxy)** next to the indoor monitor, cloning the outdoor unit's BLE MAC to mirror its heartbeat advertisements at `-35 dBm` and tunnel GATT wakeup commands seamlessly across your home Wi-Fi to Sentinel #1.

---

## 7. Repository Contents

- [`tools/read_switchbot_doorbell_wifi.py`](./tools/read_switchbot_doorbell_wifi.py) — Strictly read-only Python script to query `8213` (`IPC_XXXX` SSID) and `8214` (password) from your SwitchBot account/monitor.
- [`tools/probe_lan_doorbell.py`](./tools/probe_lan_doorbell.py) — Read-only TCP port/banner prober and Wireshark filter helper.
- [`openwrt-bridge/`](./openwrt-bridge/) — Parameterized `doorbell99` isolated VLAN 99 + `veth` + `tc` + `nftables` L2 MAC-NAT service for GL-MT3000 / MediaTek OpenWrt, plus `watch-bridge.sh` counter telemetry.
- [`windows-diagnostics/IPC-Check-v2.ps1`](./windows-diagnostics/IPC-Check-v2.ps1) — Passive Windows 10/11 PowerShell tool to verify `IPC_XXXX` 802.11 association, cipher negotiation, and link-local behavior without modifying network settings.

---

## 8. Credits & Disclaimer

- **Field Testing & Scenario Architecture**: Project Owner (multi-round hardware verification keeping original mounting, image quality, and existing cabling intact).
- **Reverse Engineering, Hotspot Extractor & Protocol/BLE Root-Cause Synthesis**: **Antigravity** (APK DEX `functionID=841` `8213`/`8214` read-only extraction, static IP `222.111.112.100` & EAP225 compatibility verification, Linux kernel ARP/L2UF packet dynamics, and BLE GATT wakeup boundary analysis).
- **OpenWrt `doorbell99` L2 MAC-NAT Engineering & Passive Telemetry Suite**: **GPT / Codex** (`GL-MT3000` isolated `eth0.99` + `veth` + `tc` + `nftables` implementation, 55-counter bridge frame classification, same-channel stabilization, and Windows `IPC-Check` / `Wake-Check` diagnostic tools).

*Disclaimer: Independent interoperability and home network engineering documentation. Not affiliated with or endorsed by SwitchBot / Woan Technology. All scripts operate read-only or on your own LAN networking equipment without modifying SwitchBot firmware.*
