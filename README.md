# ESP32 Ethernet Router

For a focused first-boot and WT32-ETH01 flashing walkthrough, see the
[WT32-ETH01 setup guide](docs/WT32-ETH01_SETUP.md).

Firmware for the **[WT32-ETH01](https://github.com/egnor/wt32-eth01)** board (and boards with a W5500 ethernet module) that turns it into a compact network router. 

**Derived from** [esp32_nat_router](https://github.com/martin-ger/esp32_nat_router). The original project uses WiFi as the downlink (AP) and (as one option) Ethernet as the uplink. This variant reverses that: **WiFi STA is the uplink** (Internet) and **Ethernet is the downlink** (LAN). If you are looking for a plain ESP32 **Ethernet AP** (Layer 2 bridge), check out [esp32_eth_wifi_bridge](https://github.com/martin-ger/esp32_eth_wifi_bridge).

The board connects to an existing WiFi network as a client (STA) and shares that connection with wired devices through its Ethernet port. On a factory-fresh boot, the Ethernet side automatically comes up as the onboarding AP at `192.168.4.1` with DHCP and the web configuration page, so no serial configuration is required. Enter the upstream WiFi credentials there and reboot; they are stored in NVS. After that, the Ethernet side runs its own IP subnet, an optional DHCP server, and optional NAT — so Ethernet clients need no special configuration and get transparent Internet access.

<img src="https://raw.githubusercontent.com/martin-ger/esp32_ethernet_router/refs/heads/main/esp32_ethernet_router_topo.png">

All traffic from Ethernet clients is NATed through the router's WiFi uplink address by default, so the upstream network sees only a single client. NAT can be disabled for routed (non-NATed) operation if the upstream network knows the `192.168.4.0/24` subnet. A WireGuard VPN tunnel can optionally replace or supplement the direct uplink path, with a kill switch that blocks unprotected traffic when the tunnel is down.

All settings are managed through a browser-based web interface or via the serial console at 115200 bps. After boot the router is reachable by name at `http://esp32-eth-router.local` (or whatever hostname is configured) from any LAN client that supports mDNS — no need to look up the IP.

---

## Use Cases

- **Home lab gateway** — connect a wired lab segment to a WiFi network without a dedicated router
- **Isolated test network** — provide controlled Internet access to an IoT net segment protected by ACLs
- **Smart TV quarantine** — give a device (e.g. network-scanning smart TV) Internet access while keeping it away from your home LAN
- **Transparent monitoring tap** — capture and inspect all traffic on the wired segment in Wireshark without any client changes
- **WPA2-Enterprise bridge** — give plain devices access to a corporate WiFi that requires 802.1X authentication
- **VPN Gateway** — connect a LAN segment upstream via a protected VPN tunnel
- **Routed segment (no NAT)** — operate as a pure IP router, forwarding traffic between the WiFi uplink and the Ethernet segment without address translation

---

## Features

- WiFi STA uplink with automatic reconnect on disconnect
- WPA2-Personal and WPA2-Enterprise (PEAP, TTLS, TLS) on the uplink
- Configurable static IP or DHCP for the WiFi uplink
- Ethernet LAN downlink with configurable IP
- NAT (NAPT) — enable or disable per configuration; when disabled the Ethernet segment is routed
- DHCP server on Ethernet — enable or disable independently of NAT
- DHCP reservations — assign fixed IPs to clients by MAC address
- Client LAN isolation — restrict a reserved client to Internet-only access (no home LAN, private ranges or router services)
- Port forwarding (DNAT) — forward external TCP/UDP ports to internal hosts
- Stateless packet firewall with four directional ACL lists, 16 rules each
- Packet capture to Wireshark over TCP (PCAP streaming, ACL-triggered or promiscuous)
- WireGuard VPN client with kill switch and split-tunnel / route-all modes
- Remote console — CLI over SSH (encrypted, password-protected, per-interface binding)
- Syslog forwarding — ship ESP log output to a remote syslog server via UDP
- NetFlow v5 exporter — export per-client flow records to any NetFlow collector (ntopng, nfdump, Grafana)
- OTA firmware update through the web interface
- Byte counters for the WiFi uplink
- Configurable TTL override, WiFi TX power, and timezone
- mDNS responder — router reachable as `<hostname>.local` from any LAN client
- MQTT / Home Assistant integration — publish telemetry and WoL buttons to HA (opt-in, ~58 KB flash)
- Boot-button factory reset — hold the BOOT button (GPIO9) for 5 s to erase all settings (C3 SuperMini only)
- All settings persisted in NVS flash; survive firmware updates

---

## Hardware — WT32-ETH01

The WT32-ETH01 is an ESP32-based module with an integrated LAN8720 Ethernet PHY. It exposes both a standard WiFi radio and a 10/100 Mbit/s Ethernet port on the same board.

| Parameter | Value |
|-----------|-------|
| SoC | ESP32 (dual-core 240 MHz) |
| Flash | 4 MB |
| Ethernet PHY | LAN8720 |
| Ethernet MDC | GPIO 23 |
| Ethernet MDIO | GPIO 18 |
| PHY address | 1 |
| PHY power | GPIO 16 |
| Status LED | GPIO 2 (configurable) |
| Serial | 115200 bps |

**LED behavior:**
- Solid on: WiFi uplink connected
- Solid off: not connected
- Blinking: active, connection state indicator

---

## Hardware — W5500 + ESP32-C3

As a hardware alternative the router can run on an **ESP32-C3** with an external **W5500 SPI Ethernet module**. It uses SPI to send and receive ethernet frames, so the SPI clock frequency is critical here. There are precompiled binaries for an **ESP32-C3 SuperMini** board with the SPI connections as given below. If your setup differs, adjust the config.

**Caution:** The WiFi signal on an **ESP32-C3 SuperMini** board is sometimes critical due to antenna issues. Typical symptoms can be, that you cannot connect to an AP correctly, even if you see it in a scan. Consider LOWERING the TX power with e.g. `set_tx_power 15`, as the signal gets distorted under max gain. If this doesn't help, search also the internet for possible DIY antenna fixes.

| Parameter | Value |
|-----------|-------|
| SoC | ESP32-C3 (single-core RISC-V, 160 MHz) |
| Flash | 4 MB |
| Ethernet | W5500 (SPI, 10/100 Mbit/s) |
| Console | USB-JTAG (SuperMini) or UART (DevKit-M-1) |

### Wiring

Pin assignments are configurable via `idf.py menuconfig` → *Ethernet Downlink*.

The following setup is known to work and uses the C3's native SPI pins:

| W5500 Pin | ESP32-C3 GPIO | Function |
|-----------|---------------|----------|
| GND | GND | Ground |
| 3.3V / VCC | 3V3 | Power |
| MISO | GPIO 5 | SPI Data In |
| MOSI | GPIO 6 | SPI Data Out |
| SCLK | GPIO 4 | SPI Clock |
| SCS (CS) | GPIO 7 | SPI Chip Select |
| INT | GPIO 3 | Interrupt |
| RST | GPIO 2 | Hardware Reset |

<img src="https://raw.githubusercontent.com/martin-ger/esp32_ethernet_router/refs/heads/main/W5500-ESP32C3.png">

On custom PCB (Gerber files in this repo):

<img src="https://raw.githubusercontent.com/martin-ger/esp32_ethernet_router/refs/heads/main/ESP32c3SuperMiniW5500.jpg">

### Build

```bash
. $IDF_PATH/export.sh
idf.py set-target esp32c3
idf.py -B build_w5500_c3 \
  -D SDKCONFIG=sdkconfig.w5500_c3 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.w5500_c3" \
  build
```

### Flash

```bash
idf.py -B build_w5500_c3 -p /dev/ttyACM0 flash monitor   # SuperMini (USB-JTAG)
idf.py -B build_w5500_c3 -p /dev/ttyUSB0 flash monitor   # DevKit-M-1 (UART)
```

### Notes

- You may adapt the settings via `menuconfig` or directly in sdkconfig.defaults.w5500_c3 to adapt for other ESP32 types and boards with a W5500.
- If the W5500 INT and/or RST lines are not connected to the SoC, set `CONFIG_ETH_SPI_INT_GPIO=-1` (the driver then polls the chip every `CONFIG_ETH_SPI_POLL_MS`, default 2 ms) and/or `CONFIG_ETH_SPI_RST_GPIO=-1` (software reset only).
- The W5500 draws up to 250 mA, way to much for the SuperMini's internal 3.3V voltage regulator. Use an external power supply for the W5500.
- The W5500 module has no factory MAC address. The firmware derives one automatically from the ESP32-C3's base MAC.
- The onboard LED on the SuperMini (typically GPIO 8) can be configured via `set_led_gpio 8`.
- SPI clock defaults to 25 MHz. Increase via `set_spi_clock` if wiring is short and clean; decrease if you see SPI errors (`show status` shows SPI error counters).
- **Boot-button factory reset:** Hold the **BOOT button (GPIO9)** for 5 seconds at any time to erase all NVS settings and reboot. The LED blinks rapidly and the LED strip (if configured) turns red during the countdown. This is the recovery path if the router is misconfigured and neither serial nor the web interface is reachable. Not available on the WT32-ETH01 (GPIO0 is used by the Ethernet clock).

---

## Hardware — W5500 + ESP32-S3

The same W5500 downlink also runs on an **ESP32-S3**. It was developed on the **[YelloByte YB-ESP32-S3-ETH](https://github.com/yellobyte/YB-ESP32-S3-ETH)** (ESP32-S3-WROOM-1U + W5500, USB-C via a CH343 UART bridge), whose W5500 is hardwired to the SoC.

| Parameter | Value |
|-----------|-------|
| SoC | ESP32-S3 (dual-core Xtensa, 240 MHz) |
| Flash | 4 MB assumed by the shared partition table (modules with more flash work as is) |
| Ethernet | W5500 (SPI, 10/100 Mbit/s) |
| Console | UART0 via the on-board CH343 (`COMx` / `/dev/ttyACM*`), 115200 bps |

### Wiring (YB-ESP32-S3-ETH)

| W5500 Pin | ESP32-S3 GPIO | Note |
|-----------|---------------|------|
| MOSI | GPIO 11 | hardwired |
| MISO | GPIO 13 | hardwired |
| SCLK | GPIO 12 | hardwired |
| SCS (CS) | GPIO 14 | hardwired |
| INT | GPIO 18 | only if the INT solder bridge on the bottom is closed (open by default) |
| RST | GPIO 21 | only if the RST solder bridge on the bottom is closed (open by default) |

With the bridges open (factory state) the shipped `sdkconfig.defaults.w5500_s3` uses `INT = -1` (the driver polls the W5500 every 2 ms) and `RST = -1` (software reset), so the board works without any hardware modification. After closing the bridges set `CONFIG_ETH_SPI_INT_GPIO=18` and `CONFIG_ETH_SPI_RST_GPIO=21`. The board's `IO47` LED can be used as status LED (`set_led_gpio 47`).

### Build

```bash
. $IDF_PATH/export.sh
./build_firmware_w5500_s3.sh
```

or manually (global options such as `-B`/`-D` go before the `idf.py` command):

```bash
idf.py -B build_w5500_s3   -D SDKCONFIG=sdkconfig.w5500_s3   -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.w5500_s3"   set-target esp32s3
idf.py -B build_w5500_s3   -D SDKCONFIG=sdkconfig.w5500_s3   -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.w5500_s3"   -p <PORT> flash monitor
```

### Notes

- The shared `sdkconfig.defaults` raises the event loop task (`sys_evt`) stack to 4 KB for all variants: every `ESP_LOG` in an event handler runs the full newlib `vfprintf` (~800 bytes frame), plus the syslog hook's buffer when syslog is enabled, which overflowed the 2304-byte default on the S3 (`A stack overflow in task sys_evt has been detected`).
- The ESP32-S3 flashes the bootloader at `0x0000`, like the C3.

---

## Web Interface

Access the web interface from any device connected to the Ethernet LAN. The default address is `http://192.168.4.1`.

### Pages

**/ — Status**

Shows current connection state: uplink SSID, uplink IP, signal strength, Ethernet IP, VPN status (when a tunnel is configured), packet capture mode (when active), byte counters, and uptime. When a web password is set, the login form appears here.

<img src="https://raw.githubusercontent.com/martin-ger/esp32_ethernet_router/refs/heads/main/UI_index.png">

**Configuration**

Grouped into sections. Changes trigger a reboot to apply.

- *Ethernet Subnet Settings* — LAN IP address, DNS server override, NAT toggle (enabled / disabled), DHCP server toggle (enabled / disabled)
- *WiFi Settings (Uplink)* — SSID, password (left empty keeps the current one; tick *Open network* to connect to an AP without a password), WPA2-Enterprise credentials (username, identity, EAP method, TTLS phase 2, certificate options), MAC address override
- *Static IP Settings* — static IP, subnet mask, gateway for the WiFi uplink; leave empty to use DHCP
- *Remote Console* — enable/disable, port, interface binding (ETH/STA/VPN), idle timeout
- *Device Management* — OTA firmware upload, factory reset
- *Web UI Settings* — Access to the web UI

**Monitoring**

Monitoring and diagnostics tools, password-protected.

- *PCAP Packet Capture* — capture mode (off / ACL monitor / promiscuous), snaplen, live stats
- *NetFlow v5 Exporter* — ingress / egress direction checkboxes, collector IP and port, idle and active flow timeouts, live stats; leave collector empty to disable
- *Syslog* — remote syslog server address and UDP port; leave server empty to disable

**Mappings**

Visible only when DHCP server or NAT is enabled.

- *Connected Clients* — live DHCP lease table (shown when DHCP server is enabled)
- *DHCP Reservations* — add or remove static MAC-to-IP assignments; toggle LAN isolation per reservation (**Isolate** / **Unisolate** button, drop counter in the *Isolated* column, or the *Isolate from LAN* checkbox when adding) (shown when DHCP server is enabled)
- *Port Forwarding* — add or remove TCP/UDP port forward rules (shown when NAT is enabled)

**Firewall**

Manage the four ACL lists. Add rules by selecting direction, protocol, source address/port, destination address/port, and action. Delete rules by index. Per-rule hit counters show traffic statistics.

**VPN**

WireGuard peer configuration: private key, peer public key, optional preshared key, endpoint, tunnel IP, keepalive, tunnel MTU, kill switch, and routing mode.

**WiFi Scan**

Scans for available upstream networks and displays SSID, BSSID, channel, RSSI, and authentication type.

### Password Protection

Set a password with `set_router_password <password>` or through the web interface. When set, the Configuration, Mappings, Firewall, VPN, and Monitoring pages require authentication. Sessions last 30 minutes. Clear the password by setting an empty string.

---

## WiFi and Network

### Uplink (WiFi STA)

```
set_sta <ssid> <password>
set_sta_static <ip> <subnet> <gateway>
set_sta_static dhcp
set_sta_mac <AA:BB:CC:DD:EE:FF>
set_tx_power <dBm>
set_wifi_country <CC>
```

The router connects to the upstream WiFi network and reconnects immediately on disconnect. For an open network, pass an empty password (`set_sta <ssid> ""`) or tick *Open network (no password)* in the web interface. WPA2-Enterprise (PEAP/TTLS/TLS) can be configured in the web interface.

### Ethernet Downlink

```
set_ap_ip <ip>
set_ap_dns <dns>
set_eth_nat <on|off>
set_eth_dhcps <on|off>
set_eth_dhcpc <on|off>
```

The Ethernet interface defaults to `192.168.4.1/24` with NAT and DHCP server enabled. Changes to NAT or DHCP server state take effect after reboot.

When NAT is disabled, the Ethernet segment is routed — clients use their own IP addresses, and the router forwards packets to the default gateway (WiFi uplink or VPN tunnel).

When DHCP server is disabled, clients must be configured with static IPs in the `192.168.4.x` range (or whatever subnet you set).

#### Ethernet Uplink / DHCP-Client Mode

`set_eth_dhcpc on` inverts the Ethernet role: instead of a static LAN downlink, the Ethernet port becomes a **DHCP client** that obtains its IP, gateway, and DNS from an upstream router. This is for topologies where the WiFi STA connects to an isolated device AP and the Ethernet port faces the main home network.

When enabled, the DHCP server is forced off (server and client are mutually exclusive on one interface), the Ethernet interface becomes the device's default route, and NAT (if enabled) masquerades Ethernet→STA traffic to the STA's IP. The mode is off by default and takes effect after reboot.

For home clients to reach a device behind the WiFi STA, the home router still needs a static route for that subnet pointing at the ESP32's Ethernet IP; give the ESP32 a DHCP reservation on the home router so the next-hop stays stable.

### DHCP Reservations

```
dhcp_reserve add <AA:BB:CC:DD:EE:FF> <ip> [-n <name>]
dhcp_reserve del <AA:BB:CC:DD:EE:FF>
```

Reservations persist in NVS and are shown in the Mappings page. Up to 10 reservations are supported.

### Client LAN Isolation

Some devices (e.g. smart TVs, which have been reported to sweep the local network and upload what they find) should reach the Internet but nothing else. A DHCP reservation can be marked **isolated**:

```
dhcp_reserve add AA:BB:CC:DD:EE:FF 192.168.4.10 -n device_name
dhcp_reserve isolate device_name on             # accepts a MAC address or reservation name
dhcp_reserve isolate device_name off
```

In the web interface, use the **Isolate** / **Unisolate** button in the reservations table on the Mappings page, or tick *Isolate from LAN* when adding a reservation. The setting persists in NVS and takes effect immediately.

For IPv4 packets from an isolated client, the router **drops** anything addressed to:

- private and special ranges: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` (CGNAT, Tailscale), `169.254.0.0/16`
- multicast (`224.0.0.0/4`), broadcast (`255.255.255.255`, the downlink subnet broadcast)
- the router itself (web interface, remote console, …)

**Allowed** are Internet destinations, DHCP to the router, and DNS (port 53) to the DNS server handed out by the router's DHCP server — even when that server is on your home LAN.

Matching is done by **source MAC address**, so configuring a static IP on the client does not bypass it. Isolation is checked before the firewall, so an ACL `allow` rule cannot re-open LAN access. Dropped packets are counted per reservation (`show mappings`, *Isolated* column in the web interface) and logged at most once every 10 s.

Recommended setup and limitations:

- Connect the isolated device **alone** to the Ethernet port (directly, or via a switch with nothing else on it). Traffic between devices on the same switch never passes through the router and cannot be filtered.
- Broadcast and multicast discovery (ARP, mDNS, SSDP) is never forwarded to the WiFi uplink anyway; isolation additionally blocks direct scans of the home subnet, directed broadcasts such as `192.168.1.255`, and access to the router.
- The router cannot stop a device from scanning with its own WiFi or Bluetooth radio — disable those in the device's settings and forget any saved home WiFi network.
- Casting from phones on the home network (AirPlay, Chromecast, DLNA) to an isolated device will not work.
- Isolation is inactive in Ethernet uplink mode (`set_eth_dhcpc on`).

### Port Forwarding

```
portmap add TCP <external_port> <internal_ip> <internal_port>
portmap add UDP <external_port> <internal_ip> <internal_port>
portmap del TCP <external_port>
portmap del UDP <external_port>
```

Only available when NAT is enabled. Rules persist in NVS.

### Wake-on-LAN (CLI)

```
wol <AA:BB:CC:DD:EE:FF>
wol <device-name>                      # resolved from a DHCP reservation name
wol <AA:BB:CC:DD:EE:FF> -i <ip>        # unicast to a specific host instead of broadcast
wol <AA:BB:CC:DD:EE:FF> -p <port>      # alternate UDP port (default 9)
wol <AA:BB:CC:DD:EE:FF> -I sta         # send via WiFi uplink instead of Ethernet downlink
```

Sends a WoL magic packet to the given MAC address. Accepts a DHCP reservation name instead of a raw MAC address to look up the target. The packet goes out the **Ethernet downlink** by default — binding to the ETH interface IP ensures the broadcast reaches LAN clients instead of leaking to the WiFi uplink. Use `-I sta` to send via the WiFi uplink instead. The packet is transmitted three times with 100 ms between each send to improve delivery reliability over UDP. Both `:` and `-` MAC separators are accepted.

### Wake-on-LAN (Web Interface)

Every DHCP reservation in the **Mappings** page has a **Wake** button next to the **Delete** button. Clicking it sends a WoL magic packet (`255.255.255.255:9`, via the Ethernet downlink) to the device's MAC address. The web interface does not support custom destination IP, port, or interface binding — use the CLI for those options.

### Other Network Settings

```
set_hostname <name>
set_ttl <value>
set_tz <POSIX TZ string>
set_tz clear
```

`set_ttl` overrides the TTL field of IPv4 packets on the uplink in both directions: upstream packets just before they are sent, downstream packets before they are forwarded to clients (values >= 2 only). This can help with tethering restrictions, including upstream networks that send packets with TTL=1. `set_tz` accepts a POSIX timezone string (e.g. `CET-1CEST,M3.5.0,M10.5.0/3`).

---

## Firewall

The firewall filters packets at four points in the data path:

| List | Direction | Description |
|------|-----------|-------------|
| `to_esp` | inbound on WiFi uplink | packets arriving from the Internet |
| `from_esp` | outbound on WiFi uplink | packets leaving to the Internet |
| `from_eth` | inbound on Ethernet | packets arriving from LAN clients |
| `to_eth` | outbound on Ethernet | packets going to LAN clients |

Rules are evaluated in order; the first match wins. Unmatched packets are allowed by default.

To restrict a single client to Internet-only access, [Client LAN Isolation](#client-lan-isolation) is simpler than hand-written ACL rules: it matches by MAC address and does not use ACL rule slots.

### Rule Syntax (CLI)

```
acl <list> <proto> <src> [<s_port>] <dst> [<d_port>] <action>
acl <list> del <index>
acl <list> clear
acl <list> clear_stats
acl show [<list>]
```

**proto:** `IP`, `TCP`, `UDP`, `ICMP`

**address:** CIDR notation (`192.168.0.0/24`), single IP, or `any`; named DHCP reservations can be used by device name

**port:** port number or `*` for any (TCP/UDP only)

**action:** `allow`, `deny`, `allow_monitor`, `deny_monitor`

The `_monitor` variants also send the matching packet to the PCAP capture stream, regardless of the global capture mode setting.

### Example

Drop all inbound TCP to the router's web port and block LAN clients from reaching the router management interface:

```
acl to_esp TCP any * any 80 deny
acl from_eth TCP any * 192.168.4.1 80 deny
```

Rules are stored in NVS under keys `acl_0` through `acl_3`.

---

## Packet Capture

Traffic on the Ethernet interface can be streamed live to Wireshark over a TCP connection on port 19000. No client software other than netcat and Wireshark is required.

### Capture Modes

| Mode | Behavior |
|------|----------|
| `off` | No capture |
| `acl` | Capture only packets matched by a `_monitor` ACL rule |
| `promisc` | Capture all Ethernet interface traffic |

### Usage

```
pcap <off|acl|promisc>
pcap snaplen [<bytes>]
pcap status
```

Connect from a workstation on the LAN:

```
nc 192.168.4.1 19000 | wireshark -k -i -
```

The connection command is also shown in the PCAP section of the Monitoring page. Snaplen limits the captured bytes per packet (64–1600, default 1600).

---

## WireGuard VPN

The router includes a WireGuard client that establishes a tunnel over the WiFi uplink. The VPN tunnel can be used as the default gateway for all Ethernet clients.

### Configuration (CLI)

```
set_vpn <private_key> <public_key> <endpoint> <tunnel_ip> [-k <preshared_key>] [-m <netmask>]
        [-p <udp_port>] [-a <keepalive_s>] [-M <mtu>] [-d <dns_ip>] [-e <0|1>] [-K <0|1>] [-R <0|1>]
```

| Argument | Meaning |
|----------|---------|
| `<private_key>` | This device's WireGuard private key (base64) |
| `<public_key>` | Peer public key (base64) |
| `<endpoint>` | Peer host name or IP (resolved each time the tunnel starts) |
| `<tunnel_ip>` | This device's address inside the tunnel, e.g. `10.0.0.2` |
| `-k` | Preshared key (base64, optional) |
| `-m` | Tunnel netmask (default `255.255.255.0`) |
| `-p` | Peer UDP port (default `51820`) |
| `-a` | Persistent keepalive in seconds (`0` = off) |
| `-M` | Tunnel MTU, 1280-1420 (default 1420; lower for CGNAT/PPPoE/LTE uplinks) |
| `-d` | DNS server handed to Ethernet clients while the VPN is up |
| `-e` | `1` enable, `0` disable the tunnel |
| `-K` | Kill switch `1`/`0` (default on) |
| `-R` | Route all traffic through the tunnel `1` (default), split tunnel `0` |

The first four arguments are positional and must be given in this order, so changing e.g. only the endpoint means repeating the private and public key before it. The options are independent: only the ones you give are changed. Settings are stored in NVS and applied after `restart`; `show vpn` keeps showing the running values until then.

Example (full setup and enable; options can also be changed later on their own, e.g. `set_vpn -R 0` for split tunnel):

```
set_vpn <private_key> <public_key> vpn.example.org 10.0.0.2 -k <preshared_key> -p 51820 -a 25 -e 1
restart
```

### Options

**Kill switch** (`-K 1`): blocks Ethernet client Internet traffic when the VPN tunnel is down, preventing unprotected traffic from leaking through the plain WiFi uplink.

**Route all** (`-R 1`): sends all client traffic through the VPN tunnel. When disabled (split-tunnel), only traffic destined for the VPN peer subnet is routed through the tunnel; all other traffic uses the WiFi uplink directly.

VPN status (connected / disconnected) is shown on the index page when a tunnel is configured.

---

## Remote Console

A minimal built-in SSH server (curve25519-sha256 key exchange, ecdsa-sha2-nistp256 host key, AES-GCM) provides a CLI session accessible over the network. Login is by password, checked against the router (web interface) password; while no password is set, logins are refused. Output from CLI commands is captured and forwarded to the remote session.

```
remote_console enable
remote_console disable
remote_console port <port>
remote_console bind <eth|sta|vpn[,...]>
remote_console timeout <seconds>
remote_console kick
remote_console status
```

Default port is 22. Connect with any SSH client, interactively or one command per connection (the user name is ignored):

```
ssh admin@192.168.4.1
ssh admin@192.168.4.1 show status
```

The host key is generated on first start and stored in NVS (it is not included in config exports). Its fingerprint is shown by `remote_console status` and on the `/config` page, so you can verify it on the first connection. Failed logins are throttled (1 s, doubling every 3 failures, up to 30 s) by a backoff shared with the web UI login.

The service is disabled by default. A web password must be set before enabling it. Idle sessions are disconnected after the configured timeout (default 300 seconds; 0 disables the timeout). Only one session is active at a time.

The `bind` option controls which network interfaces the server listens on (ETH = Ethernet downlink, STA = WiFi uplink, VPN = WireGuard tunnel). Multiple interfaces can be specified comma-separated, e.g. `eth,sta`.

---

## Syslog

ESP log output can be forwarded to a remote syslog server over UDP.

```
syslog enable <server> [<port>]
syslog disable
syslog status
```

The default port is 514. The server address is resolved by DNS and re-resolved each time the WiFi uplink connects. Configuration is persisted in NVS.

---

## NetFlow

The router exports per-client flow records in **NetFlow v5** format to a UDP collector. Two capture directions are selectable independently:

- **Ingress** — packets arriving from Ethernet clients. Because this is the pre-NAT path, the source IP is the real LAN client address (e.g. `192.168.4.x`), not the masqueraded ESP32 IP.
- **Egress** — packets leaving toward Ethernet clients (post-NAT responses).

Either or both directions can be enabled simultaneously. Each flow is a unidirectional 5-tuple (src IP, dst IP, protocol, src port, dst port). Flows are exported when they go idle (no packets for `idle_timeout` seconds) or reach the active timeout, whichever comes first.

```
netflow enable <collector-ip> [<port>] [ingress|egress|both]  # enable exporter (default: port 2055, ingress)
netflow disable                          # disable and free flow table RAM
netflow direction <ingress|egress|both>  # change direction while enabled
netflow collector <ip> [<port>]          # change collector without full disable/enable
netflow timeout idle <seconds>           # idle flow timeout (default 60 s)
netflow timeout active <seconds>         # active flow timeout (default 300 s)
netflow show                             # print active flow table
netflow status                           # show configuration and statistics
```

The flow table is allocated only while NetFlow is enabled (8 KB on ESP32, 4 KB on ESP32-C3). Configuration is persisted in NVS (`nf_dir` key stores the direction bitmask). The NetFlow section in the Monitoring page provides the same settings through the web interface.

Compatible collectors include **ntopng**, **nfdump/nfcapd**, **pmacct**, **Grafana Alloy**, and any other tool that accepts NetFlow v5 UDP datagrams.

---

## mDNS

After boot the router announces itself on the LAN via mDNS (Bonjour). Clients that support mDNS — macOS, Linux with avahi, Windows 10+, iOS, Android — can reach the web interface and ping the router by name without knowing its IP address.

The default hostname is `esp32-eth-router`, making the router reachable at:

```
http://esp32-eth-router.local
```

Change the hostname with:

```
set_hostname <name>
```

The mDNS `_http._tcp` service is registered automatically when the web interface is enabled, so clients can discover the router with a service browser as well.

---

## MQTT / Home Assistant

The router can publish telemetry to an MQTT broker with Home Assistant auto-discovery. When enabled, HA automatically creates a device with the following entities:

| Entity | Type | Description |
|--------|------|-------------|
| Uplink Status | binary_sensor | WiFi uplink connected / disconnected |
| Connected Clients | sensor | Number of DHCP clients |
| Bytes Sent / Received | sensor | Cumulative bytes through the WiFi uplink |
| Free Heap | sensor | Available heap memory |
| Uptime | sensor | Seconds since boot |
| Uplink RSSI | sensor | WiFi signal strength |
| Uplink SSID | sensor | Connected upstream network name |
| Restart | button | Reboot the router |
| Web UI | switch | Enable / disable the web interface |
| Remote Console | switch | Enable / disable the TCP console |
| Wake \<name\> | button | One per named DHCP reservation — sends a WoL magic packet |

The WoL buttons let you wake any device whose MAC address is in the DHCP reservation list, directly from the HA dashboard or automations.

### Enable

MQTT is **disabled by default** (saves ~58 KB flash, important on the C3). Enable it in menuconfig:

```bash
idf.py -B build_w5500_c3 menuconfig   # MQTT Home Assistant → Enable
```

Then build and flash.

### Configure (CLI)

```
mqtt broker <uri>            # e.g. mqtt://192.168.1.2 or mqtt://user:pass@host
mqtt user <username> <pass>  # optional: set credentials separately
mqtt interval <seconds>      # publish interval, 5–3600 (default 30)
mqtt enable                  # connect to broker and start publishing
mqtt disable                 # disconnect
mqtt status                  # show connection state and settings
mqtt rediscover              # re-publish HA discovery configs (e.g. after adding a reservation)
```

Settings are persisted in NVS. The broker URI and credentials are stored under keys `mqtt_uri`, `mqtt_user`, `mqtt_pass`.

### WoL buttons

Each DHCP reservation that has a name (`dhcp_reserve add <mac> <ip> -n <name>`) gets a corresponding `button` entity in HA. Pressing it sends a WoL magic packet to that MAC address via the Ethernet downlink. Add or remove reservations and run `mqtt rediscover` to update HA.

---

## CLI Reference

Connect via serial at 115200 bps, or via the remote console.

### Network Config

| Command | Description |
|---------|-------------|
| `show config` | WiFi and Ethernet configuration |
| `scan` | Scan for WiFi networks |
| `set_sta <ssid> <password>` | Set upstream WiFi credentials |
| `set_sta_static <ip> <mask> <gw>` | Set static IP for WiFi uplink |
| `set_sta_static dhcp` | Revert WiFi uplink to DHCP |
| `set_sta_mac <mac>` | Override WiFi MAC address |
| `set_ap_ip <ip>` | Set Ethernet interface IP |
| `set_ap_dns <dns>` | Set DNS server for Ethernet clients |
| `set_eth_nat <on\|off>` | Enable or disable NAT (requires reboot) |
| `set_eth_dhcps <on\|off>` | Enable or disable DHCP server (requires reboot) |
| `set_eth_dhcpc <on\|off>` | Ethernet uplink mode: get IP via DHCP from upstream router; forces DHCP server off, Ethernet becomes default route (requires reboot) |
| `set_hostname <name>` | Set DHCP hostname |
| `set_ttl <value>` | Override TTL of IPv4 packets to/from upstream |
| `ping <host>` | Send ICMP echo requests |
| `wol <mac> [-i <ip>] [-p <port>] [-I eth\|sta]` | Send Wake-on-LAN magic packet (default: ETH downlink) |

### DHCP and Port Mapping

| Command | Description |
|---------|-------------|
| `show mappings` | DHCP pool, reservations, port maps |
| `show route` | Routing table: interfaces, link state, connected + default routes (alias: `show routes`) |
| `dhcp_reserve add <mac> <ip> [-n <name>]` | Add DHCP reservation |
| `dhcp_reserve del <mac>` | Remove DHCP reservation |
| `dhcp_reserve isolate <mac\|name> <on\|off>` | Restrict a reserved client to Internet-only access (LAN isolation) |
| `portmap add <TCP\|UDP> <ext_port> <int_ip> <int_port>` | Add port forward rule |
| `portmap del <TCP\|UDP> <ext_port>` | Remove port forward rule |

### Firewall

| Command | Description |
|---------|-------------|
| `acl show [<list>]` | Show rules and hit counts |
| `acl <list> <proto> <src> [<sp>] <dst> [<dp>] <action>` | Add rule |
| `acl <list> del <index>` | Delete rule by index |
| `acl <list> clear` | Remove all rules from list |
| `acl <list> clear_stats` | Reset hit counters |

Lists: `to_esp`, `from_esp`, `from_eth`, `to_eth`

### VPN

| Command | Description |
|---------|-------------|
| `set_vpn <private_key> <public_key> <endpoint> <tunnel_ip>` | Private key, peer public key, peer host/IP and tunnel address (positional, in this order, base64 keys) |
| `set_vpn ... -k <preshared_key>` | Preshared key (base64, optional) |
| `set_vpn ... -m <netmask>` | Tunnel netmask (default 255.255.255.0) |
| `set_vpn ... -p <port>` | Peer UDP port (default 51820) |
| `set_vpn ... -a <seconds>` | Persistent keepalive interval (0 = off) |
| `set_vpn ... -M <1280-1420>` | Tunnel MTU (default 1420; lower for CGNAT/PPPoE/LTE uplinks) |
| `set_vpn ... -d <dns_ip>` | DNS server for Ethernet clients while the VPN is up |
| `set_vpn ... -e <0\|1>` | Enable or disable VPN tunnel |
| `set_vpn ... -K <0\|1>` | Kill switch: block traffic when VPN is down |
| `set_vpn ... -R <0\|1>` | Route all traffic through VPN (0 = split tunnel) |
| `show vpn` | Tunnel status (peer up / handshake pending / disabled) |

Changes are applied after `restart`; see [WireGuard VPN](#wireguard-vpn) for details.

### Diagnosis

| Command | Description |
|---------|-------------|
| `ping <host>` | Send ICMP echo requests |
| `iperf -s [-u] [-p <port>] [-t <sec>]` | Run iperf server (TCP by default, `-u` for UDP) |
| `iperf -c <ip> [-u] [-p <port>] [-t <sec>] [-i <sec>] [-b <bps>]` | Run iperf client |
| `iperf --stop` | Stop all running iperf instances |

### Packet Capture

| Command | Description |
|---------|-------------|
| `pcap <off\|acl\|promisc>` | Set capture mode |
| `pcap snaplen [<bytes>]` | Get or set max bytes per packet |
| `pcap status` | Show capture statistics |

### Remote Console and Syslog

| Command | Description |
|---------|-------------|
| `remote_console enable` | Enable remote console |
| `remote_console disable` | Disable remote console |
| `remote_console port <port>` | Set TCP port |
| `remote_console bind <eth\|sta\|vpn[,...]>` | Set interface binding (comma-separated) |
| `remote_console timeout <seconds>` | Set idle timeout |
| `remote_console kick` | Disconnect active session |
| `remote_console status` | Show status |
| `log_level [<level>] [-t <tag>]` | Get or set log level (none/error/warn/info/debug/verbose) |
| `syslog enable <server> [<port>]` | Enable syslog forwarding |
| `syslog disable` | Disable syslog forwarding |
| `syslog status` | Show syslog configuration |
| `netflow enable <ip> [<port>] [ingress\|egress\|both]` | Enable NetFlow v5 exporter (default port 2055, direction ingress) |
| `netflow disable` | Disable NetFlow exporter |
| `netflow direction <ingress\|egress\|both>` | Change capture direction while enabled |
| `netflow collector <ip> [<port>]` | Change collector IP/port |
| `netflow timeout idle <seconds>` | Set idle flow timeout |
| `netflow timeout active <seconds>` | Set active flow timeout |
| `netflow show` | Print active flow table |
| `netflow status` | Show configuration and flow statistics |

### MQTT / Home Assistant

| Command | Description |
|---------|-------------|
| `mqtt status` | Show MQTT status and broker settings |
| `mqtt enable` | Connect to broker and start publishing |
| `mqtt disable` | Disconnect and stop publishing |
| `mqtt broker <uri>` | Set broker URI (e.g. `mqtt://192.168.1.2`) |
| `mqtt user <user> <pass>` | Set broker credentials |
| `mqtt interval <seconds>` | Set publish interval (5–3600 s, default 30) |
| `mqtt rediscover` | Re-publish HA discovery configs |

### Web Interface

| Command | Description |
|---------|-------------|
| `web_ui enable` | Enable web server (after reboot) |
| `web_ui disable` | Disable web server (after reboot) |
| `web_ui port <port>` | Set web server port (default 80) |
| `set_router_password <password>` | Set web interface password |

### Status and System

| Command | Description |
|---------|-------------|
| `show status` | Connection state, IPs, heap |
| `version` | Chip model, IDF version, flash size |
| `heap` | Current and minimum free heap |
| `tasks` | FreeRTOS task list |
| `restart` | Software reset |
| `factory_reset` | Erase all NVS settings and reboot |
| `deep_sleep [-t <ms>] [--io <gpio> --io_level <0\|1>]` | Enter deep sleep |
| `light_sleep [-t <ms>] [--io <gpio> --io_level <0\|1>]` | Enter light sleep |

### Hardware

| Command | Description |
|---------|-------------|
| `set_led_gpio <gpio\|none>` | Set GPIO for status LED |
| `set_led_lowactive <true\|false>` | Invert LED polarity (active-low LEDs) |
| `set_tx_power <dBm>` | Set WiFi transmit power |
| `set_wifi_country <CC>` | Set WiFi regulatory country code (2-char ISO 3166, e.g. `US`, `DE`; `01` = world-safe default) |
| `set_spi_clock <MHz>` | Set W5500 SPI clock speed in MHz (1-80, requires reboot) — W5500 only |
| `w5500 <status\|reset>` | Shows W5500 chip status and can reset it |
| `set_tz <TZ string>` | Set POSIX timezone |
---

## Building

Requires ESP-IDF v5.x. Source the ESP-IDF environment, then build for your target hardware.

### WT32-ETH01 (ESP32 + LAN8720)

On macOS or Linux, the repository includes a flash.sh helper that writes the
prebuilt firmware and preserves NVS by default. See the WT32-ETH01 setup guide
for usage and the explicit ERASE=1 recovery option.

```bash
. $IDF_PATH/export.sh
./build_firmware.sh
```

The script performs a clean build and copies the four binary files into the `firmware/` directory. To reconfigure build options:

```bash
idf.py -B build_eth_sta menuconfig
```

### W5500 + ESP32-C3

```bash
. $IDF_PATH/export.sh
./build_firmware_w5500_c3.sh
```

The script performs a clean build and copies the four binary files into the `firmware_w5500_c3/` directory. To reconfigure build options:

```bash
idf.py -B build_w5500_c3 menuconfig
```

### W5500 + ESP32-S3

```bash
. $IDF_PATH/export.sh
./build_firmware_w5500_s3.sh
```

The script performs a clean build and copies the four binary files into the `firmware_w5500_s3/` directory. To reconfigure build options:

```bash
idf.py -B build_w5500_s3 menuconfig
```

### Configuration files

| File | Purpose |
|------|---------|
| `sdkconfig.defaults` | Shared base config (IP forwarding, NAPT, DHCP server, flash-size savings) |
| `sdkconfig.defaults.wt32_eth_sta_uplink` | WT32-ETH01 Ethernet PHY GPIOs (LAN8720) |
| `sdkconfig.defaults.w5500_c3` | W5500 SPI pins, ESP32-C3 specifics, IRAM/perf tuning |
| `sdkconfig.defaults.w5500_s3` | W5500 SPI pins (YB-ESP32-S3-ETH), ESP32-S3 specifics, IRAM/perf tuning |

Each variant uses a separate sdkconfig file (`sdkconfig` vs `sdkconfig.w5500_c3` vs `sdkconfig.w5500_s3`) so all can coexist in the same project directory.

Both images must fit the 1536 KB OTA app slot; the C3 build is the tighter one. To save flash, the base config uses silent assertions (no file/expression strings) and disables the error-name table, so `esp_err_to_name()` and log messages show numeric error codes (e.g. `0x101` instead of `ESP_ERR_NO_MEM`). Setup and event-handling sources in `main/` are compiled with `-Os`; `netif_hooks.c` stays on `-O2` because it is on the packet path. Note that `sdkconfig.defaults` only fills in values missing from an existing `sdkconfig` — delete the generated sdkconfig file (or the affected lines) to pick up changed defaults.

OTA updates are also supported through the web interface (Device Management section) with partition rollback on failed updates.

---

## Installation

### WT32-ETH01 (ESP32)

Flash the binaries from the `firmware/` directory using `esptool.py`:

```bash
esptool.py --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
  write_flash \
  0x1000  firmware/bootloader.bin \
  0x8000  firmware/partition-table.bin \
  0xf000  firmware/ota_data_initial.bin \
  0x20000 firmware/esp32_eth_router.bin
```

To wipe the entire flash:

```bash
esptool.py --chip esp32 --port /dev/ttyUSB0 erase_flash
```

### W5500 + ESP32-C3

Flash the binaries from the `firmware_w5500_c3/` directory:

```bash
esptool.py --chip esp32c3 --port /dev/ttyACM0 --baud 460800 \
  write_flash \
  0x0000  firmware_w5500_c3/bootloader.bin \
  0x8000  firmware_w5500_c3/partition-table.bin \
  0xf000  firmware_w5500_c3/ota_data_initial.bin \
  0x20000 firmware_w5500_c3/esp32_eth_router.bin
```

Note: use `/dev/ttyUSB0` for a DevKit-M-1 (UART) or `/dev/ttyACM0` for a SuperMini (USB-JTAG). The ESP32-C3 bootloader address is `0x0000`, not `0x1000` — using the wrong address will require a full flash erase to recover.

To wipe the entire flash:

```bash
esptool.py --chip esp32c3 --port /dev/ttyACM0 erase_flash
```

### W5500 + ESP32-S3

Flash the binaries from the `firmware_w5500_s3/` directory:

```bash
esptool.py --chip esp32s3 --port <PORT> --baud 460800 \
  write_flash \
  0x0000  firmware_w5500_s3/bootloader.bin \
  0x8000  firmware_w5500_s3/partition-table.bin \
  0xf000  firmware_w5500_s3/ota_data_initial.bin \
  0x20000 firmware_w5500_s3/esp32_eth_router.bin
```

To wipe the entire flash:

```bash
esptool.py --chip esp32s3 --port <PORT> erase_flash
```

### First Boot

After flashing either variant, the WT32-ETH01 / ESP32-ETH01 firmware starts its automatic Ethernet onboarding network when no upstream WiFi credentials are stored. Connect a computer to the Ethernet port with DHCP enabled and open:

```
http://192.168.4.1
```

The Ethernet AP uses `192.168.4.1/24`, runs DHCP, and redirects captive-portal requests to the configuration page. Enter the upstream WiFi SSID and password, save, and let the router reboot. The credentials are persisted in NVS and the next boot starts the WiFi STA uplink automatically.

If Ethernet is unavailable, configure the upstream WiFi from the serial console at 115200 bps:

```
set_sta MyWiFiSSID MyPassword
```

After the router connects, access the web interface at `http://192.168.4.1` (or `http://esp32-eth-router.local` via mDNS) from a device connected to the Ethernet port.

To erase all settings and return to defaults:

```
factory_reset
```


## Licence

The WireGuard submodul has the following licence_
```
Copyright (c) 2021 Kenta Ida (fuga@fugafuga.org)

The original license is below:
Copyright (c) 2021 Daniel Hope (www.floorsense.nz)
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:
* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright notice, this
  list of conditions and the following disclaimer in the documentation and/or
  other materials provided with the distribution.
* Neither the name of "Floorsense Ltd", "Agile Workspace Ltd" nor the names of
  its contributors may be used to endorse or promote products derived from this
  software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Author: Daniel Hope <daniel.hope@smartalock.com>
```
