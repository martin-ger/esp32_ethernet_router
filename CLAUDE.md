# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

ESP32 Ethernet Router - Firmware where **WiFi STA is the uplink** (Internet) and **Ethernet is the downlink** (LAN). This is the inverse of the original ESP32 NAT Router topology. Supports NAT routing, DHCP server, VPN/WireGuard, ACL firewall, DHCP reservations, and port mapping.

**Supported hardware variants:**
- **WT32-ETH01** — ESP32 (dual-core, 240 MHz) with built-in LAN8720 Ethernet PHY
- **W5500 + ESP32-C3 SuperMini** — ESP32-C3 (single-core RISC-V, 160 MHz) with W5500 SPI Ethernet module
- **W5500 + ESP32-S3 (YelloByte YB-ESP32-S3-ETH)** — ESP32-S3 (dual-core, 240 MHz) with the on-board W5500; INT/RST optional (polling / software reset)

All variants share the router logic. The only divergence is Ethernet MAC/PHY initialization, selected at build time via Kconfig (`CONFIG_ETH_DOWNLINK_EMAC` vs `CONFIG_ETH_DOWNLINK_W5500`).

## Build Commands

### WT32-ETH01 (ESP32 + LAN8720)
```bash
./build_firmware.sh               # Clean build → firmware/
idf.py -B build_eth_sta menuconfig
idf.py -B build_eth_sta build
idf.py -B build_eth_sta flash monitor   # 115200 bps
```

### W5500 + ESP32-C3
```bash
./build_firmware_w5500_c3.sh      # Clean build → firmware_w5500_c3/
idf.py -B build_w5500_c3 menuconfig
idf.py -B build_w5500_c3 \
  -D SDKCONFIG=sdkconfig.w5500_c3 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.w5500_c3" \
  build
idf.py -B build_w5500_c3 -p /dev/ttyACM0 flash monitor   # SuperMini (USB-JTAG)
idf.py -B build_w5500_c3 -p /dev/ttyUSB0 flash monitor   # DevKit-M-1 (UART)
```

### W5500 + ESP32-S3
```bash
./build_firmware_w5500_s3.sh      # Clean build → firmware_w5500_s3/
idf.py -B build_w5500_s3   -D SDKCONFIG=sdkconfig.w5500_s3   -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.w5500_s3"   set-target esp32s3            # first time only; -B/-D go before the command
idf.py -B build_w5500_s3 -D SDKCONFIG=sdkconfig.w5500_s3   -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.w5500_s3"   -p <PORT> flash monitor       # USB-C → CH343 UART, 115200 bps
```

**Note:** Each variant uses a separate build directory and sdkconfig file to avoid conflicts. Always pass `-D SDKCONFIG=sdkconfig.w5500_c3` (C3) or `-D SDKCONFIG=sdkconfig.w5500_s3` (S3) for the W5500 builds or they will overwrite the default `sdkconfig`.

## Architecture

### Network Topology
```
                          ESP32 Ethernet Router (WT32-ETH01)
                    ┌─────────────────────────────────────┐
                    │                                     │
Internet ──────────►│  WiFi STA (uplink)   Ethernet (LAN)│◄──── Clients
         ◄──────────│                                     │─────►
                    └─────────────────────────────────────┘
```

- **WiFi STA**: Connects to upstream AP for Internet access
- **Ethernet**: LAN interface with optional DHCP server and NAT

### Source Structure
```
main/
├── esp32_nat_router.c   # Entry point: WiFi+ETH init, event handling, LED status
├── dhcp_manager.c       # DHCP reservation management (add/del/lookup/print)
├── netif_hooks.c        # Network interface hooks for byte counting and ACL
├── portmap.c            # Port mapping table management
└── vpn_manager.c        # VPN/WireGuard configuration and management

include/
├── router_globals.h     # Global variables and shared state
├── router_config.h      # NVS namespace and config constants
├── dhcp_reservations.h  # DHCP reservation API
├── portmap.h            # Port mapping API
├── vpn_config.h         # VPN configuration structures
├── web_password.h       # Web password hashing API
└── wifi_config.h        # WiFi config parameter helpers

components/
├── acl/                 # Stateless packet filtering firewall (4 ACL lists, 16 rules each)
├── dhcpserver/          # Custom DHCP server with reservation support (overrides ESP-IDF built-in)
├── http_server/         # Web UI server (pages: /, /config, /monitoring, /mappings, /firewall, /vpn, /scan)
├── netflow/             # NetFlow v5 exporter: flow table, UDP export, ingress/egress direction bitmask
├── pcap_capture/        # PCAP packet capture with TCP streaming to Wireshark
├── remote_console/      # Network-accessible CLI via TCP (password protected)
├── cmd_router/          # CLI commands: set_sta, set_ap_ip, set_ap_dns, set_eth_nat, set_eth_dhcps, set_eth_dhcpc, portmap, dhcp_reserve, web_ui, set_router_password, show, acl, remote_console, syslog, netflow
└── cmd_system/          # System commands: free, heap, restart, factory_reset, tasks
```

### Custom DHCP Server Component
The `components/dhcpserver/` directory contains a custom DHCP server implementation that overrides the ESP-IDF built-in version using linker wrapping (`--wrap`).

**Structure:**
```
components/dhcpserver/
├── CMakeLists.txt                 # Build config with --wrap linker flags
├── dhcpserver.c                   # Implementation (functions use __wrap_ prefix)
└── include/dhcpserver/
    ├── dhcpserver.h               # Public API
    └── dhcpserver_options.h       # DHCP option definitions
```

**How it works:**
- `CONFIG_LWIP_DHCPS` remains enabled (ESP-IDF config options work normally)
- Linker `--wrap=<func>` redirects all calls to `__wrap_<func>` implementations
- Original ESP-IDF functions available via `__real_<func>()` if needed

**Wrapped functions:**
- `dhcps_new`, `dhcps_delete`, `dhcps_start`, `dhcps_stop`
- `dhcps_option_info`, `dhcps_set_option_info`
- `dhcp_search_ip_on_mac`, `dhcps_set_new_lease_cb`
- `dhcps_dns_setserver`, `dhcps_dns_getserver` (and `_by_type` variants)

**To modify DHCP behavior:** Edit `components/dhcpserver/dhcpserver.c`

### Key Global Variables (in router_globals.h / router_config.h)
- `ssid`, `passwd` - Upstream WiFi credentials (STA)
- `static_ip`, `subnet_mask`, `gateway_addr` - Static IP config for STA
- `my_ip`, `my_ap_ip` - Current IP addresses (STA uplink, ETH downlink)
- `eth_nat_enabled` - Whether NAT is active on Ethernet (default: 1)
- `eth_dhcps_enabled` - Whether DHCP server is active on Ethernet (default: 1)
- `portmap_tab[]` - Port mapping table (max `IP_PORTMAP_MAX` entries)
- `dhcp_reservations[]` - DHCP reservation table (max 16 entries)
- `ap_connect` - STA connection status flag

### Ethernet NAT and DHCP Server Toggles
Both NAT and DHCP server on the Ethernet interface are runtime-configurable and persisted in NVS.

**Globals** (`router_config.h` extern declarations):
```c
extern uint8_t eth_nat_enabled;    // 1=NAT active, 0=routed mode
extern uint8_t eth_dhcps_enabled;  // 1=DHCP server active, 0=disabled
extern uint8_t eth_dhcpc_enabled;  // 1=Ethernet uplink/DHCP-client mode, 0=static IP (default)
```

**Behavior:**
- `eth_nat_enabled=0`: Ethernet traffic is routed (not NATed) to the default gateway (STA uplink or VPN)
- `eth_nat_enabled=1`: Standard NAT — Ethernet clients share the STA's IP address
- `eth_dhcps_enabled=0`: No DHCP server on Ethernet; clients must use static IPs
- `eth_dhcps_enabled=1`: DHCP server assigns IPs to Ethernet clients
- **Note:** DHCP server state is applied at netif creation time (requires reboot to change)

**NVS keys** (namespace `esp32_nat`):
- `eth_nat` (int) - NAT enabled flag (default 1)
- `eth_dhcps` (int) - DHCP server enabled flag (default 1)
- `eth_dhcpc` (int) - Ethernet DHCP client (uplink) mode flag (default 0)

### Ethernet Uplink / DHCP-Client Mode
A special mode (CLI-only, `set_eth_dhcpc on`) inverts the Ethernet role: instead of a static
downlink LAN, the Ethernet port becomes a **DHCP client** that obtains its IP/gateway/DNS from an
upstream router. Intended for topologies where the WiFi STA connects to an isolated device AP (e.g. an
OBD2 dongle) and the Ethernet faces the main home network.

**Behavior when `eth_dhcpc_enabled=1`:**
- Ethernet netif is created with `ESP_NETIF_DHCP_CLIENT` (DHCP client auto-starts on link-up via the
  esp_eth glue); the static `ap_ip` is ignored.
- `eth_dhcps_enabled` is **forced to 0** at boot — DHCP server and client are mutually exclusive on the
  same interface (this also hides the DHCP-dependent `/mappings` sections).
- Ethernet `route_prio` is raised to **110** (above the WiFi STA's 100) so the upstream gateway becomes
  the device's default route.
- NAT (if `eth_nat_enabled`) is (re)applied in the `IP_EVENT_ETH_GOT_IP` handler using the DHCP-assigned
  address, since `my_ap_ip` is unknown at boot. NAPT still masquerades Ethernet→STA traffic to the STA IP.
- Applied at netif creation time (requires reboot to change).

### DHCP Reservations
The custom DHCP server supports IP reservations - assigning fixed IPs to specific MAC addresses.

**Data structure** (`router_globals.h`):
```c
struct dhcp_reservation_entry {
    uint8_t mac[6];                              // Client MAC address
    uint32_t ip;                                 // Reserved IP address
    char name[DHCP_RESERVATION_NAME_LEN];        // Optional device name (32 chars)
    uint8_t valid;                               // Entry active flag
    uint8_t isolation;                           // DHCP_ISOLATION_OFF / DHCP_ISOLATION_LAN
};
```
`isolation` occupies the former tail padding — `sizeof` stays 48 (guarded by `_Static_assert`), so existing NVS blobs load unchanged with isolation off.

**Functions** (`dhcp_manager.c`):
- `add_dhcp_reservation(mac, ip, name)` - Add/update reservation (update keeps `isolation`)
- `del_dhcp_reservation(mac)` - Remove reservation by MAC
- `lookup_dhcp_reservation(mac)` - Get reserved IP for MAC (returns 0 if none)
- `set_dhcp_reservation_isolation(mac, level)` - Set isolation on an existing reservation (`ESP_ERR_NOT_FOUND` if none)
- `dhcp_isolated_count()` - Atomic count of isolated reservations (hook fast path)
- `print_dhcp_reservations()` - Print all reservations to console

**Storage:** Persisted in NVS as blob under key `"dhcp_res"`

### Client LAN Isolation
Per-reservation "Internet only" mode, intended for devices that scan the local network (e.g. smart TVs).
Enforced in `isolation_should_drop()` (`main/netif_hooks.c`) at the very top of `dl_netif_input_hook`, before
the ACL, so ACL allow rules cannot re-open LAN access. Matching is by **source MAC**, so a static IP does not bypass it.

For IPv4 from an isolated MAC, packets are dropped when the destination is 10/8, 172.16/12, 192.168/16,
100.64/10, 169.254/16, 224/4, 255.255.255.255, the router IP or the downlink /24 broadcast — except UDP 67
to the router/broadcast (DHCP) and port 53 to `eth_advertised_dns` (the DNS server handed out via DHCP, cached
where `esp_netif_set_dns_info(ethNetif, ...)` is called). Non-IPv4 (ARP) passes. Only the input direction is
filtered: NAT blocks unsolicited inbound, and replies from the isolated client to LAN hosts are dropped.
Inactive in Ethernet uplink mode (`eth_dhcpc_enabled`). Drop counters are RAM-only (`get_isolation_drops(idx)`),
with a rate-limited (10 s) `ESP_LOGW`. Traffic between devices on the same Ethernet switch never reaches the ESP32
and cannot be filtered.

**Note:** MAC blocking (IP=0 reservations) has been removed — it is not effective on Ethernet since wired clients can bypass DHCP with static IPs.

### ACL Firewall Component
The `components/acl/` directory implements a stateless packet filtering firewall with four ACL lists.

**Structure:**
```
components/acl/
├── CMakeLists.txt
├── acl.c                    # Implementation: packet matching, rule management
└── include/acl.h            # Public API and data structures
```

**Network topology and ACL naming:**
```
                          ESP32 Ethernet Router
                    ┌───────────────────────┐
                    │                       │
Internet ──to_esp──►│  STA (WiFi)  ETH (LAN)│◄──from_eth─── Clients
         ◄─from_esp─│                       │───to_eth──►
                    └───────────────────────┘
```

**ACL Lists** (defined in `acl.h`):
| Index | Name | Direction | Description |
|-------|------|-----------|-------------|
| 0 | `to_esp` | Uplink inbound | Internet → ESP32 (via WiFi STA) |
| 1 | `from_esp` | Uplink outbound | ESP32 → Internet (via WiFi STA) |
| 2 | `from_eth` | ETH inbound | Clients → ESP32 (via Ethernet) |
| 3 | `to_eth` | ETH outbound | ESP32 → Clients (via Ethernet) |

**Data structure** (`acl.h`):
```c
typedef struct {
    uint32_t src;        // Source IP (pre-masked, network byte order)
    uint32_t s_mask;     // Source subnet mask
    uint32_t dest;       // Destination IP (pre-masked)
    uint32_t d_mask;     // Destination subnet mask
    uint16_t s_port;     // Source port (0 = any, TCP/UDP only)
    uint16_t d_port;     // Destination port (0 = any)
    uint8_t proto;       // Protocol: 0=any, 1=ICMP, 6=TCP, 17=UDP
    uint8_t allow;       // Action: ACL_DENY, ACL_ALLOW, or with ACL_MONITOR
    uint32_t hit_count;  // Packets matched by this rule
    uint8_t valid;       // Entry is active
} acl_entry_t;
```

**Action codes:**
- `ACL_DENY` (0x00) - Drop packet
- `ACL_ALLOW` (0x01) - Allow packet
- `ACL_MONITOR` (0x02) - Flag: also capture to PCAP
- `ACL_NO_MATCH` (0xFF) - No rule matched (packet allowed by default)

**Key functions** (`acl.c`):
- `acl_init()` - Initialize ACL subsystem
- `acl_add(acl_no, src, s_mask, dest, d_mask, proto, s_port, d_port, allow)` - Add rule
- `acl_delete(acl_no, rule_idx)` - Delete rule by index (compacts list)
- `acl_check_packet(acl_no, pbuf)` - Check packet against ACL, returns action
- `acl_clear(acl_no)` - Clear all rules from list
- `acl_parse_ip(str, &ip, &mask)` - Parse "192.168.1.0/24" or "any"
- `acl_format_ip(ip, mask, buf, len)` - Format IP with CIDR notation

**Rule processing:**
- Rules evaluated in order (first match wins)
- No match = packet allowed (permissive default)
- Non-IPv4 traffic (ARP, IPv6) passes without filtering
- Port filters only match TCP/UDP packets

**Storage:** Persisted in NVS as blobs under keys `"acl_0"` through `"acl_3"`

**Integration points:**
- Hooks called from `netif_input_hook()` and `netif_linkoutput_hook()` in `esp32_nat_router.c`
- Web interface at `/firewall` for rule management
- CLI commands via `cmd_router.c`

### Remote Console Component
The `components/remote_console/` directory provides network-accessible CLI over SSH (own minimal SSH-2 server built on mbedTLS; ported from the sibling `esp32_nat_router`).

**Structure:**
```
components/remote_console/
├── CMakeLists.txt           # Build config with linker wrapping for printf capture
├── include/remote_console.h # Public API
├── remote_console.c         # Session task, SSH auth/channels, command execution, output capture
└── ssh_transport.c/.h       # SSH-2 transport: curve25519-sha256 kex, ecdsa-sha2-nistp256 host key, aes-gcm, strict kex
```

**Features:**
- SSH server on port 22 (configurable); `shell` and `exec` channels, generic version banner `SSH-2.0-SSH`
- Password authentication against the router password (`web_password`); refused while none is set
- Failed logins share one backoff with the web UI login: `router_login_wait_ms()` / `router_login_result()` in `cmd_router.c` (1 s, doubling every 3 failures, max 30 s; reset on success or after 15 quiet min)
- Host key generated on first start, stored in NVS `rc_hostkey` (treated as secret: hidden in logs, excluded from config export); fingerprint via `remote_console_get_hostkey_fingerprint()`
- Single concurrent session with idle timeout
- Output capture via linker wrapping (`--wrap=printf`, `--wrap=puts`, etc.)
- Disabled by default for security

**Key functions:**
- `remote_console_init()` - Initialize and start if enabled
- `remote_console_enable()` / `remote_console_disable()` - Control service
- `remote_console_kick()` - Disconnect current session
- `remote_console_get_status()` - Get connection status

**Output capture mechanism:**
Uses linker `--wrap` to intercept output functions:
- `__wrap_printf`, `__wrap_puts`, `__wrap_putchar`
- `__wrap_fputs`, `__wrap_fwrite`
- Only captures during command execution (`rc_capturing` flag)
- Does NOT wrap `vprintf` (used by ESP_LOG internally)

**NVS keys:**
- `rc_enabled` (u8) - Service enabled flag
- `rc_port` (u16) - SSH port (default 22)
- `rc_hostkey` (blob) - SSH host private key
- `rc_bind` (u8) - Interface binding (0=both, 1=ETH, 2=STA)
- `rc_timeout` (u32) - Idle timeout in seconds

**CLI commands:**
```
remote_console status         # Show status
remote_console enable         # Enable service
remote_console disable        # Disable service
remote_console port <port>    # Set SSH port
remote_console bind <eth,sta,vpn>
remote_console timeout <sec>  # Set idle timeout
remote_console kick           # Disconnect session
```

### NetFlow Component
The `components/netflow/` directory implements a NetFlow v5 UDP exporter.

**Direction bitmask** (`netflow.h`):
```c
#define NF_DIR_INGRESS 0x01  // ETH client → router (pre-NAT source IPs)
#define NF_DIR_EGRESS  0x02  // router → ETH client
```

**Key API** (`netflow.h`):
- `netflow_enable(collector_ip, port, directions)` - Allocate table, open UDP socket, start export task
- `netflow_set_directions(directions)` - Change direction bitmask without resetting table or socket
- `netflow_disable()` - Free table, close socket
- `netflow_account(pbuf, dir)` - Hot-path: account packet into flow table (called from `netif_hooks.c`)
- `netflow_get_config(..., directions_out)` - Read all config including direction bitmask

**Hook integration** (`main/netif_hooks.c`):
- `dl_netif_input_hook`: calls `netflow_account(p, NF_DIR_INGRESS)`
- `dl_netif_linkoutput_hook`: calls `netflow_account(p, NF_DIR_EGRESS)`

**NVS key:** `nf_dir` (i32 bitmask, 0=disabled). Migrates from legacy `nf_en` (i32 bool) on first boot with new firmware.

**Table size:** 256 entries on ESP32, 128 on ESP32-C3. Linear-probe hash, FNV-1a. Export task runs every 5 s.

### Configuration Storage
All settings persist in NVS (Non-Volatile Storage) under namespace `esp32_nat`:
- WiFi STA credentials, static IP settings, port mappings, DHCP reservations
- Web interface password (`web_password` key) and disable state (`lock` key)
- ETH NAT state (`eth_nat` key), ETH DHCP server state (`eth_dhcps` key)
- NetFlow direction bitmask (`nf_dir` key), collector (`nf_collector`), port (`nf_port`), timeouts (`nf_idle_to`, `nf_active_to`)
- Survives firmware updates (use `esptool.py erase_flash` for factory reset)

### Critical SDK Configuration
These settings in `sdkconfig.defaults` are required:
```
CONFIG_LWIP_IP_FORWARD=y    # Enable IP forwarding
CONFIG_LWIP_IPV4_NAPT=y     # Enable NAT (code won't compile without this)
CONFIG_LWIP_L2_TO_L3_COPY=y # LWIP layer support
CONFIG_ESP_SYSTEM_EVENT_TASK_STACK_SIZE=4096  # sys_evt: ESP_LOG (full vfprintf) + syslog hook overflow the 2304 default
```

## Serial Console Commands

Connect at 115200 bps. Key commands:
```
set_sta <ssid> <passwd>                          # Set upstream WiFi credentials
set_sta_static <ip> <subnet> <gw>               # Static IP for STA uplink
set_sta_static dhcp                              # Revert STA to DHCP (requires restart)
set_ap_ip <ip>                                   # Set IP for the Ethernet downlink interface
set_ap_dns <dns>                                 # Set DNS server for Ethernet clients
set_eth_nat <on|off>                             # Enable/disable NAT on Ethernet (requires restart)
set_eth_dhcps <on|off>                           # Enable/disable DHCP server on Ethernet (requires restart)
set_eth_dhcpc <on|off>                            # Ethernet uplink mode: get IP via DHCP from upstream router; forces DHCP server off, ETH becomes default route (requires restart)
portmap add TCP <ext_port> <int_ip> <int_port>   # Add port mapping (only when NAT enabled)
portmap del TCP <ext_port>                       # Delete port mapping
dhcp_reserve add <mac> <ip> [-n <name>]          # Add DHCP reservation (only when DHCP server enabled)
dhcp_reserve del <mac>                           # Delete DHCP reservation
dhcp_reserve isolate <mac|name> <on|off>         # Internet-only mode for a reserved client (blocks LAN/private ranges/router)
set_web_password <password>                      # Set web interface password (empty to disable)
web_ui enable                                    # Enable web interface (after reboot)
web_ui disable                                   # Disable web interface (after reboot)
web_ui port <port>                               # Set web server port, default 80 (after reboot)
show status                                      # Show router status (connection, IPs, memory)
show config                                      # Show router configuration (WiFi/ETH settings)
show mappings                                    # Show DHCP pool, reservations and port mappings
show route                                       # Show routing table (interfaces, link state, connected and default routes; alias: show routes)
factory_reset                                    # Erase all settings and restart (factory reset)
acl show [<list>]                                # Show ACL rules and statistics
acl add <list> <proto> <src> <sport> <dst> <dport> <action>  # Add ACL rule
acl del <list> <index>                           # Delete ACL rule by index
acl clear <list>                                 # Clear all rules from ACL list
remote_console status                            # Show remote console status
remote_console enable                            # Enable remote console (requires web_password)
remote_console disable                           # Disable remote console
netflow enable <ip> [<port>] [ingress|egress|both]  # Enable NetFlow exporter (default port 2055, direction ingress)
netflow disable                                  # Disable NetFlow exporter
netflow direction <ingress|egress|both>          # Change capture direction while enabled
netflow collector <ip> [<port>]                  # Change collector without full disable/enable
netflow status                                   # Show configuration and statistics
netflow show                                     # Print active flow table
```

**Removed commands** (not applicable to this variant):
- `set_ap` / `set_ap_mac` — no WiFi AP in this variant

## Web Interface

Access at the Ethernet downlink IP (default `http://192.168.4.1`) from a device connected via Ethernet.

**Pages:**
- `/` - System status (Uplink SSID, Uplink IP, Uplink Signal, Ethernet IP, VPN Status, Monitoring, Bytes, Uptime)
- `/config` - Router configuration (WiFi uplink settings, Ethernet subnet settings incl. NAT+DHCP toggles, Remote Console, Device Management) - protected
- `/monitoring` - Monitoring tools (PCAP capture, NetFlow v5 exporter, Syslog) - protected
- `/mappings` - DHCP reservations and port forwarding - protected; sections shown conditionally:
  - "Connected Clients" and "DHCP Reservations" only shown when `eth_dhcps_enabled`
  - "Port Forwarding" only shown when `eth_nat_enabled`
- `/firewall` - ACL firewall rules management (4 lists, add/delete rules, view stats) - protected
- `/vpn` - WireGuard VPN configuration - protected
- `/scan` - WiFi scan for upstream networks

**Navigation button visibility:**
- "Mappings" button on index page only shown when `eth_dhcps_enabled || eth_nat_enabled`

**Password Protection:**
- Optional password protects `/config`, `/monitoring`, `/mappings`, `/firewall`, `/vpn` pages
- Login form shown on index page when password is set
- Cookie-based sessions with 30-minute timeout
- Set via web interface or `set_web_password` command
- Empty password disables protection

**Session Management** (`http_server.c`):
- `create_session()` - Generate token and set cookie
- `is_authenticated()` - Validate session cookie and expiry
- `clear_session()` - Logout / invalidate session
- Session state stored in static variables (lost on reboot)

### Network Interface Hooks (Byte Counting)
The firmware hooks into the lwIP network interface to count bytes transmitted/received on the STA (WiFi uplink) interface.

**How it works** (`esp32_nat_router.c`):
- Uses `esp_netif_get_netif_impl()` to access the underlying lwIP `struct netif`
- Saves original function pointers and installs custom hooks
- Hooks intercept packets, count bytes, then call original functions

**STA Interface Hooks (active):**
```c
static netif_input_fn original_netif_input;
static netif_linkoutput_fn original_netif_linkoutput;

netif_input_hook(pbuf, netif)      // Counts sta_bytes_received
netif_linkoutput_hook(netif, pbuf) // Counts sta_bytes_sent
```

**ETH Downlink Hooks (active):**
```c
static netif_input_fn original_dl_netif_input;
static netif_linkoutput_fn original_dl_netif_linkoutput;

dl_netif_input_hook(pbuf, netif)      // LAN isolation, ACL, VPN kill switch, PMTU, MSS clamp, per-client stats, NetFlow ingress, PCAP
dl_netif_linkoutput_hook(netif, pbuf) // ACL, MSS clamp, per-client stats, NetFlow egress, PCAP
```

**Public API** (`router_globals.h`):
- `init_byte_counter()` - Install STA hooks (called after WiFi init)
- `init_ap_netif_hooks()` - Install ETH hooks (called during app_main)
- `get_sta_bytes_sent()` - Get total bytes sent via STA
- `get_sta_bytes_received()` - Get total bytes received via STA
- `reset_sta_byte_counts()` - Reset counters to zero

**Global counters:**
- `sta_bytes_sent` (uint64_t) - Total bytes sent through STA (WiFi uplink)
- `sta_bytes_received` (uint64_t) - Total bytes received through STA (WiFi uplink)

**Note:** Uses internal ESP-IDF API (`esp_netif_get_netif_impl`) which may change between versions.

## WiFi Reconnect Behavior
- No exponential backoff — immediate reconnect on disconnect
- `sta_reconnect()` calls `esp_wifi_connect()` directly
- Reconnect is paused during WiFi scanning

## LED Status
- Solid on: Connected to upstream WiFi AP
- Solid off: Not connected
- Blinking: Active (blink pattern indicates connection state)

LED is off (-1) by default.
