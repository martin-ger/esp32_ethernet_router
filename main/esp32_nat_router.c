/* ESP32 Ethernet Router - Main application (WiFi STA uplink + Ethernet downlink)
 *
 * Entry point, global variable definitions, WiFi STA + Ethernet initialization,
 * event handlers, LED status thread, and console REPL.
 *
 * Modular source files:
 *   portmap.c       - Port mapping (NAPT) table management
 *   dhcp_manager.c  - DHCP reservation management
 *   acl_nvs.c       - ACL firewall rule persistence
 *   vpn_manager.c   - WireGuard VPN connection management
 *   netif_hooks.c   - Network interface hooks (byte counting, ACL, PCAP, MSS/PMTU)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <inttypes.h>
#include <time.h>
#include <pthread.h>
#include "esp_system.h"
#include "esp_mac.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_console.h"
#include "esp_vfs_dev.h"
#include "driver/gpio.h"
#include "driver/uart.h"
#include "driver/uart_vfs.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "linenoise/linenoise.h"
#include "argtable3/argtable3.h"
#if CONFIG_STORE_HISTORY
#include "esp_vfs_fat.h"
#else
#include "esp_partition.h"
#endif
#include "nvs.h"
#include "nvs_flash.h"
#include "esp_ota_ops.h"

#include "freertos/event_groups.h"
#include "esp_wifi.h"
#include "esp_eap_client.h"
#include "esp_eth.h"
#if defined(CONFIG_ETH_DOWNLINK_W5500)
#include "driver/spi_master.h"
#include "esp_eth_mac_spi.h"
#include "w5500_spi_driver.h"
#include "esp_heap_caps.h"
#endif

#include "lwip/opt.h"
#include "lwip/err.h"
#include "lwip/sys.h"

#include "dhcpserver/dhcpserver.h"
#include "dhcpserver/dhcpserver_options.h"

#include "cmd_system.h"
#include "cmd_router.h"
#include <esp_http_server.h>

#if !IP_NAPT
#error "IP_NAPT must be defined"
#endif
#include "lwip/lwip_napt.h"

#include "router_globals.h"
#include "lwip/ip_addr.h"
#include "esp_netif.h"
#include "pcap_capture.h"
#include "remote_console.h"
#include "syslog_client.h"
#include "netflow.h"
#include "led_strip_status.h"
#ifdef CONFIG_MDNS_ENABLED
#include "mdns.h"
#endif
#ifdef CONFIG_MQTT_HOMEASSISTANT
#include "mqtt_ha.h"
#endif

// Byte counting variables
uint64_t sta_bytes_sent = 0;
uint64_t sta_bytes_received = 0;

// TTL override for STA upstream/downstream (0 = disabled/no change)
uint8_t sta_ttl_override = 0;

// MSS clamp for downlink interface (0 = disabled, otherwise max MSS in bytes)
uint16_t ap_mss_clamp = 0;

// Path MTU for downlink clients: send ICMP Fragmentation Needed when a DF-flagged packet
// from a client exceeds this size (0 = disabled).
uint16_t ap_pmtu = 0;

// WPA2-Enterprise settings
int32_t eap_method = 0;          // 0=Auto, 1=PEAP, 2=TTLS, 3=TLS
int32_t ttls_phase2 = 0;         // 0=MSCHAPv2, 1=MSCHAP, 2=PAP, 3=CHAP
int32_t use_cert_bundle = 0;     // 0=off, 1=on
int32_t disable_time_check = 0;  // 0=off, 1=on

// WiFi regulatory country code ("01" = world-safe default)
char wifi_country_code[3] = "01";

// WireGuard VPN settings
int32_t vpn_enabled = 0;
int32_t vpn_port = 51820;
int32_t vpn_keepalive = 0;
int32_t vpn_mtu = VPN_MTU_DEFAULT;
char* vpn_private_key = NULL;
char* vpn_public_key = NULL;
char* vpn_preshared_key = NULL;
char* vpn_endpoint = NULL;
char* vpn_address = NULL;
char* vpn_netmask = NULL;
char* vpn_dns = NULL;
bool vpn_connected = false;
uint32_t vpn_tunnel_ip = 0;         // Cached VPN tunnel IP (network byte order)
int32_t vpn_killswitch = 1;         // Kill switch default on
int32_t vpn_route_all = 1;          // Route all traffic through VPN (default on)

/* FreeRTOS event group to signal when we are connected*/
static EventGroupHandle_t wifi_event_group;

/* The event group allows multiple bits for each event, but we only care about one event
 * - are we connected to the AP with an IP? */
const int WIFI_CONNECTED_BIT = BIT0;

#define DEFAULT_DNS "8.8.8.8"

/* Effective DNS for downlink (ETH) clients: VPN DNS (while VPN enabled)
 * overrides the manual ap_dns override, which in turn overrides the
 * upstream-supplied DNS. Returns NULL when neither override is set so
 * callers fall back to upstream. */
static const char* effective_ap_dns(void)
{
    if (vpn_enabled && vpn_dns && vpn_dns[0]) return vpn_dns;
    if (ap_dns && ap_dns[0]) return ap_dns;
    return NULL;
}


/* Global vars */
uint16_t connect_count = 0;
bool ap_connect = false;
bool wifi_scan_active = false;
bool has_static_ip = false;
int led_gpio = -1;  // -1 means LED disabled (none)
uint8_t led_lowactive = 0;  // 0 = active-high (default), 1 = active-low (inverted)
uint8_t led_toggle = 0;  // Shared toggle state for packet-driven LED flicker

uint32_t my_ip;
uint32_t my_ap_ip;
uint32_t eth_advertised_dns = 0;

struct portmap_table_entry portmap_tab[IP_PORTMAP_MAX];
struct dhcp_reservation_entry dhcp_reservations[MAX_DHCP_RESERVATIONS];

uint8_t eth_nat_enabled = 1;  // NAT enabled by default
uint8_t eth_dhcps_enabled = 1;  // DHCP server enabled by default
uint8_t eth_dhcpc_enabled = 0;  // Ethernet DHCP client (uplink) mode, off by default
bool eth_link_up = false;  // Ethernet link state

esp_netif_t* wifiSTA;
esp_netif_t* ethNetif = NULL;
esp_eth_handle_t eth_handle = NULL;

/* ap_ssid / ap_passwd kept as globals for http_server compile compatibility */
/* (web UI references these for display, even though there's no WiFi AP in this variant) */

#include "http_server.h"

static const char *TAG = "ESP32 Ethernet Router";

/* Console command history can be stored to and loaded from a file.
 * The easiest way to do this is to use FATFS filesystem on top of
 * wear_levelling library.
 */
#if CONFIG_STORE_HISTORY

#define MOUNT_PATH "/data"
#define HISTORY_PATH MOUNT_PATH "/history.txt"

static void initialize_filesystem(void)
{
    static wl_handle_t wl_handle;
    const esp_vfs_fat_mount_config_t mount_config = {
            .max_files = 4,
            .format_if_mount_failed = true
    };
    esp_err_t err = esp_vfs_fat_spiflash_mount_rw_wl(MOUNT_PATH, "storage", &mount_config, &wl_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to mount FATFS (%s)", esp_err_to_name(err));
        return;
    }
}
#else
/* Older firmware stored the console history (incl. passwords and keys typed
 * on the serial console) in a FAT on the "storage" partition. Nothing uses
 * that partition now, so erase it once: if it is already blank, this is just
 * a quick read scan at boot. */
static void erase_stale_history(void)
{
    const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                                        ESP_PARTITION_SUBTYPE_DATA_FAT, "storage");
    if (!p) {
        return;
    }
    uint32_t buf[64];
    for (size_t off = 0; off < p->size; off += sizeof(buf)) {
        if (esp_partition_read(p, off, buf, sizeof(buf)) != ESP_OK) {
            return;
        }
        for (size_t i = 0; i < sizeof(buf) / sizeof(buf[0]); i++) {
            if (buf[i] != 0xFFFFFFFF) {
                esp_err_t err = esp_partition_erase_range(p, 0, p->size);
                if (err == ESP_OK) {
                    ESP_LOGI(TAG, "Old command history in '%s' erased", p->label);
                } else {
                    ESP_LOGW(TAG, "Erasing '%s' failed: 0x%x", p->label, err);
                }
                return;
            }
        }
    }
}
#endif // CONFIG_STORE_HISTORY

static void initialize_nvs(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK( nvs_flash_erase() );
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

static void initialize_console(void)
{
    /* Disable buffering on stdin */
    setvbuf(stdin, NULL, _IONBF, 0);

#if CONFIG_ESP_CONSOLE_UART_DEFAULT || CONFIG_ESP_CONSOLE_UART_CUSTOM
    /* Drain stdout before reconfiguring it */
    fflush(stdout);
    fsync(fileno(stdout));

    /* Minicom, screen, idf_monitor send CR when ENTER key is pressed */
    uart_vfs_dev_port_set_rx_line_endings(0, ESP_LINE_ENDINGS_CR);
    /* Move the caret to the beginning of the next line on '\n' */
    uart_vfs_dev_port_set_tx_line_endings(0, ESP_LINE_ENDINGS_CRLF);

    /* Configure UART. Note that REF_TICK is used so that the baud rate remains
     * correct while APB frequency is changing in light sleep mode.
     */
    const uart_config_t uart_config = {
            .baud_rate = CONFIG_ESP_CONSOLE_UART_BAUDRATE,
            .data_bits = UART_DATA_8_BITS,
            .parity = UART_PARITY_DISABLE,
            .stop_bits = UART_STOP_BITS_1,
            .source_clk = UART_SCLK_DEFAULT,
    };
    /* Install UART driver for interrupt-driven reads and writes */
    ESP_ERROR_CHECK( uart_driver_install(CONFIG_ESP_CONSOLE_UART_NUM,
            256, 0, 0, NULL, 0) );
    ESP_ERROR_CHECK( uart_param_config(CONFIG_ESP_CONSOLE_UART_NUM, &uart_config) );

    /* Tell VFS to use UART driver */
    uart_vfs_dev_use_driver(CONFIG_ESP_CONSOLE_UART_NUM);
#endif

#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
    /* stdout non-blocking prevents log writes from hanging when no terminal is
     * connected.  stdin must stay blocking so linenoise blocks on read() rather
     * than returning EAGAIN/NULL immediately and spinning the REPL loop. */
    fcntl(fileno(stdout), F_SETFL, O_NONBLOCK);

    /* Minicom, screen, idf_monitor send CR when ENTER key is pressed */
    usb_serial_jtag_vfs_set_rx_line_endings(ESP_LINE_ENDINGS_CR);

    /* Move the caret to the beginning of the next line on '\n' */
    usb_serial_jtag_vfs_set_tx_line_endings(ESP_LINE_ENDINGS_CRLF);
    usb_serial_jtag_driver_config_t usb_serial_jtag_config = {
        .tx_buffer_size = 256,
        .rx_buffer_size = 256,
    };

    /* Install USB-SERIAL-JTAG driver for interrupt-driven reads and writes */
    usb_serial_jtag_driver_install(&usb_serial_jtag_config);

    /* Tell vfs to use usb-serial-jtag driver */
    usb_serial_jtag_vfs_use_driver();
#endif

    /* Initialize the console */
    esp_console_config_t console_config = {
            .max_cmdline_args = 32,
            .max_cmdline_length = 256,
#if CONFIG_LOG_COLORS
            .hint_color = atoi(LOG_COLOR_CYAN)
#endif
    };
    ESP_ERROR_CHECK( esp_console_init(&console_config) );

    /* Configure linenoise line completion library */
    /* Enable multiline editing. If not set, long commands will scroll within
     * single line.
     */
    linenoiseSetMultiLine(1);

    /* Tell linenoise where to get command completions and hints */
    linenoiseSetCompletionCallback(&esp_console_get_completion);
    linenoiseSetHintsCallback((linenoiseHintsCallback*) &esp_console_get_hint);

    /* Set command history size */
    linenoiseHistorySetMaxLen(100);

#if CONFIG_STORE_HISTORY
    /* Load command history from filesystem */
    linenoiseHistoryLoad(HISTORY_PATH);
#endif
}

#define POLL_INTERVAL_MS         50
#if defined(CONFIG_ETH_DOWNLINK_W5500)
// ESP32-C3 SuperMini: BOOT button is GPIO9
#define BOOT_BUTTON_GPIO         9
#define FACTORY_RESET_HOLD_MS    5000
#endif

void * led_status_thread(void * p)
{
#if defined(CONFIG_ETH_DOWNLINK_W5500)
    gpio_reset_pin(BOOT_BUTTON_GPIO);
    gpio_set_direction(BOOT_BUTTON_GPIO, GPIO_MODE_INPUT);
    gpio_set_pull_mode(BOOT_BUTTON_GPIO, GPIO_PULLUP_ONLY);
#endif

    bool led_enabled = (led_gpio >= 0);
    if (led_enabled) {
        ESP_LOGI(TAG, "LED status on GPIO %d%s", led_gpio, led_lowactive ? " (low-active)" : "");
        gpio_reset_pin(led_gpio);
        gpio_set_direction(led_gpio, GPIO_MODE_OUTPUT);
    } else {
        ESP_LOGI(TAG, "LED status disabled (no GPIO configured)");
    }

    int held_ms = 0;
    bool strip_active = led_strip_is_active();

    while (true)
    {
        // --- LED status: OFF=disconnected, ON=connected (packet hooks flicker it off) ---
        if (led_enabled && held_ms == 0) {
            gpio_set_level(led_gpio, ap_connect ^ led_lowactive);
        }

        // --- Poll interval ---
        for (int t = 0; t < 1000 / POLL_INTERVAL_MS; t++) {
            vTaskDelay(pdMS_TO_TICKS(POLL_INTERVAL_MS));

            // Update addressable LED strip colour each tick
            if (strip_active) {
                led_strip_status_update();
            }

#if defined(CONFIG_ETH_DOWNLINK_W5500)
            if (gpio_get_level(BOOT_BUTTON_GPIO) == 0) {
                held_ms += POLL_INTERVAL_MS;
                if (led_enabled) {
                    gpio_set_level(led_gpio, ((held_ms / POLL_INTERVAL_MS) % 2) ^ led_lowactive);
                }
                if (strip_active) {
                    led_strip_set_factory_reset(true);
                }
                if (held_ms >= FACTORY_RESET_HOLD_MS) {
                    ESP_LOGW(TAG, "BOOT button held %d ms — factory reset!", held_ms);
                    nvs_handle_t nvs;
                    if (nvs_open(PARAM_NAMESPACE, NVS_READWRITE, &nvs) == ESP_OK) {
                        nvs_erase_all(nvs);
                        nvs_commit(nvs);
                        nvs_close(nvs);
                    }
                    esp_wifi_restore();
                    esp_restart();
                }
            } else {
                if (held_ms > 0 && strip_active) {
                    led_strip_set_factory_reset(false);
                }
                held_ms = 0;
            }
#endif
        }
    }
}

/* Event handlers */

static void sta_connect(void)
{
    esp_wifi_connect();
}

static void sta_reconnect(void)
{
    ESP_LOGI(TAG, "attempting STA reconnect");
    sta_connect();
}

static void wifi_event_handler(void* arg, esp_event_base_t event_base,
                                int32_t event_id, void* event_data)
{
    esp_netif_dns_info_t dns;

    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START)
    {
        sta_connect();
    }
    else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED)
    {
        ESP_LOGI(TAG,"disconnected - retry to connect to the AP");
        if (vpn_connected) {
            vpn_disconnect();
        }
        ap_connect = false;
        if (wifi_scan_active) {
            ESP_LOGI(TAG, "scan in progress - deferring reconnect");
        } else {
            sta_reconnect();
        }
        xEventGroupClearBits(wifi_event_group, WIFI_CONNECTED_BIT);
    }
    else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_SCAN_DONE)
    {
        if (wifi_scan_active) {
            /* Just clear the flag -- don't reconnect here.
             * Reconnection is handled by the caller (CLI after reading results,
             * or the disconnect handler once wifi_scan_active is cleared). */
            wifi_scan_active = false;
            ESP_LOGI(TAG, "scan complete");
        }
    }
    else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP)
    {
        ip_event_got_ip_t* event = (ip_event_got_ip_t*) event_data;
        ESP_LOGI(TAG, "got ip:" IPSTR, IP2STR(&event->ip_info.ip));
        ap_connect = true;
        my_ip = event->ip_info.ip.addr;
        delete_portmap_tab();
        apply_portmap_tab();

        // Copy DNS from WiFi STA to Ethernet downlink (or use the effective override: VPN DNS / ap_dns).
        // Only meaningful when the Ethernet DHCP server hands DNS to LAN clients; skip in DHCP-client mode.
        if (eth_dhcps_enabled) {
            const char *eff_dns = effective_ap_dns();
            if (eff_dns) {
                dns.ip.u_addr.ip4.addr = esp_ip4addr_aton(eff_dns);
                dns.ip.type = ESP_IPADDR_TYPE_V4;
                esp_netif_set_dns_info(ethNetif, ESP_NETIF_DNS_MAIN, &dns);
                eth_advertised_dns = dns.ip.u_addr.ip4.addr;
                ESP_LOGI(TAG, "ETH DNS set to %s", eff_dns);
            } else if (esp_netif_get_dns_info(wifiSTA, ESP_NETIF_DNS_MAIN, &dns) == ESP_OK) {
                esp_netif_set_dns_info(ethNetif, ESP_NETIF_DNS_MAIN, &dns);
                eth_advertised_dns = dns.ip.u_addr.ip4.addr;
                ESP_LOGI(TAG, "set dns to:" IPSTR, IP2STR(&(dns.ip.u_addr.ip4)));
            }
        }

        // esp_netif just (re)set netif_default to the STA uplink on this
        // GOT_IP. If the VPN is up in route-all mode, restore the tunnel as the
        // default route so forwarded traffic keeps going through WireGuard
        // across DHCP lease renewals and STA reconnects.
        vpn_reassert_default_route();

        // Initialize byte counter after getting IP (interface is ready)
        init_byte_counter();

        // Start SNTP time synchronization
        init_sntp_if_needed();

        // Re-resolve syslog server now that network is up
        syslog_notify_connected();

        // Open NetFlow UDP socket now that network is up
        netflow_notify_connected();

        // Start VPN connection if enabled
        if (vpn_enabled) {
            vpn_connect_task_start();
        }

        xEventGroupSetBits(wifi_event_group, WIFI_CONNECTED_BIT);
    }
}

static void eth_downlink_event_handler(void* arg, esp_event_base_t event_base,
                                        int32_t event_id, void* event_data)
{
    if (event_base == ETH_EVENT) {
        if (event_id == ETHERNET_EVENT_CONNECTED) {
            ESP_LOGI(TAG, "Ethernet downlink: link up");
            eth_link_up = true;
            // Install downlink netif hooks once Ethernet link is active
            init_downlink_netif_hooks();
            // The downlink coming up makes esp_netif recompute netif_default
            // (the STA uplink wins on route_prio). Restore the VPN tunnel as the
            // default route if route-all mode is active.
            vpn_reassert_default_route();
        } else if (event_id == ETHERNET_EVENT_DISCONNECTED) {
            ESP_LOGI(TAG, "Ethernet downlink: link down");
            eth_link_up = false;
        } else if (event_id == ETHERNET_EVENT_START) {
            ESP_LOGI(TAG, "Ethernet downlink: started");
        }
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_ETH_GOT_IP) {
        // Only reached in Ethernet uplink (DHCP client) mode. The DHCP-assigned
        // address is the NAT (input-side) interface address, so re-apply NAPT here
        // since my_ap_ip is unknown at boot.
        ip_event_got_ip_t* event = (ip_event_got_ip_t*) event_data;
        my_ap_ip = event->ip_info.ip.addr;
        ESP_LOGI(TAG, "Ethernet got ip:" IPSTR " gw:" IPSTR,
                 IP2STR(&event->ip_info.ip), IP2STR(&event->ip_info.gw));
        if (eth_nat_enabled) {
            ip_napt_enable(my_ap_ip, 1);
            ESP_LOGI(TAG, "NAT (re)enabled on Ethernet " IPSTR, IP2STR(&event->ip_info.ip));
        }
        // Ethernet just (re)became the default route via route_prio; re-assert the
        // VPN tunnel as default if route-all mode is active.
        vpn_reassert_default_route();
    }
}

// W5500 custom SPI driver lives in components/eth_w5500/w5500_spi_driver.c

void router_init(const uint8_t* mac, const char* ssid, const char* ent_username, const char* ent_identity, const char* passwd, const char* static_ip, const char* subnet_mask, const char* gateway_addr, const char* ap_ip)
{
    esp_netif_dns_info_t dnsserver;

    wifi_event_group = xEventGroupCreate();

    esp_netif_init();
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    // --- Ethernet downlink with DHCP server ---
#if defined(CONFIG_ETH_DOWNLINK_W5500)
    // W5500 SPI Ethernet (ESP32-C3 SuperMini)
    // GPIO ISR service required by the W5500 INT pin handler
    gpio_install_isr_service(0);

    spi_bus_config_t buscfg = {
        .miso_io_num   = CONFIG_ETH_SPI_MISO_GPIO,
        .mosi_io_num   = CONFIG_ETH_SPI_MOSI_GPIO,
        .sclk_io_num   = CONFIG_ETH_SPI_SCLK_GPIO,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(CONFIG_ETH_SPI_HOST, &buscfg, SPI_DMA_CH_AUTO));

    spi_device_interface_config_t devcfg = {
        .command_bits  = 16,  // W5500 SPI frame: 16-bit offset address
        .address_bits  = 8,   // W5500 SPI frame: 8-bit control byte
        .mode          = 0,
        .spics_io_num  = CONFIG_ETH_SPI_CS_GPIO,
        .queue_size    = 4,  // W5500 driver sends one frame at a time; more wastes DMA SRAM
        // cs_ena_pretrans/posttrans intentionally omitted:
        // not supported for full-duplex SPI and corrupts transactions
    };

    // Read SPI clock from NVS (set_spi_clock command), fall back to Kconfig default
    int spi_mhz = CONFIG_ETH_SPI_CLOCK_MHZ;
    get_config_param_int("spi_clk_mhz", &spi_mhz);
    if (spi_mhz < 1 || spi_mhz > 80) spi_mhz = CONFIG_ETH_SPI_CLOCK_MHZ;
    devcfg.clock_speed_hz = spi_mhz * 1000 * 1000;

    ESP_LOGI(TAG, "Initializing SPI driver with %d MHz.", spi_mhz);

    eth_w5500_config_t w5500_config = ETH_W5500_DEFAULT_CONFIG(CONFIG_ETH_SPI_HOST, &devcfg);
    w5500_config.int_gpio_num = CONFIG_ETH_SPI_INT_GPIO;
#if CONFIG_ETH_SPI_INT_GPIO < 0
    // No INT line wired: the driver requires poll_period_ms > 0 in this case
    w5500_config.poll_period_ms = CONFIG_ETH_SPI_POLL_MS;
#endif
    // Use custom SPI driver with pre-allocated DMA-aligned TX+RX buffers,
    // eliminating per-frame heap allocation that caused DMA exhaustion crashes.
    w5500_spi_driver_config(&w5500_config.custom_spi_driver, &w5500_config);

    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    // Run one step above lwIP (18) so the W5500 INT wakeup immediately preempts
    // tcpip_thread — critical for draining the 16 KB RX FIFO before overflow.
    mac_config.rx_task_prio = 19;
    esp_eth_mac_t *eth_mac = esp_eth_mac_new_w5500(&w5500_config, &mac_config);

    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.reset_gpio_num = CONFIG_ETH_SPI_RST_GPIO;   // W5500 RST line (-1: software reset only)
    esp_eth_phy_t *phy = esp_eth_phy_new_w5500(&phy_config);

#else
    // Internal EMAC + LAN8720 (WT32-ETH01)
    // Power on LAN8720 PHY via GPIO before EMAC init
#if CONFIG_ETH_PHY_POWER_GPIO >= 0
    gpio_config_t phy_power_cfg = {
        .pin_bit_mask = (1ULL << CONFIG_ETH_PHY_POWER_GPIO),
        .mode = GPIO_MODE_OUTPUT,
    };
    gpio_config(&phy_power_cfg);
    gpio_set_level(CONFIG_ETH_PHY_POWER_GPIO, 1);
    vTaskDelay(pdMS_TO_TICKS(20));  // Let PHY power stabilize
#endif

    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    eth_esp32_emac_config_t emac_config = ETH_ESP32_EMAC_DEFAULT_CONFIG();
    emac_config.smi_gpio.mdc_num  = CONFIG_ETH_MDC_GPIO;
    emac_config.smi_gpio.mdio_num = CONFIG_ETH_MDIO_GPIO;
    esp_eth_mac_t *eth_mac = esp_eth_mac_new_esp32(&emac_config, &mac_config);

    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.phy_addr       = CONFIG_ETH_PHY_ADDR;
    phy_config.reset_gpio_num = -1;  // Power handled via GPIO above
    esp_eth_phy_t *phy = esp_eth_phy_new_lan87xx(&phy_config);
#endif  // CONFIG_ETH_DOWNLINK_W5500

    esp_eth_config_t config = ETH_DEFAULT_CONFIG(eth_mac, phy);
    config.check_link_period_ms = 1000;  // poll every 1s; debounce=4 → 4s to confirm link-down
    ESP_ERROR_CHECK(esp_eth_driver_install(&config, &eth_handle));

#if defined(CONFIG_ETH_DOWNLINK_W5500)
    // W5500 modules often lack a factory MAC — derive one from the chip's base MAC
    {
        uint8_t eth_mac_addr[6];
        ESP_ERROR_CHECK(esp_read_mac(eth_mac_addr, ESP_MAC_ETH));
        ESP_ERROR_CHECK(esp_eth_ioctl(eth_handle, ETH_CMD_S_MAC_ADDR, eth_mac_addr));
        ESP_LOGI(TAG, "W5500 MAC set to %02x:%02x:%02x:%02x:%02x:%02x",
                 eth_mac_addr[0], eth_mac_addr[1], eth_mac_addr[2],
                 eth_mac_addr[3], eth_mac_addr[4], eth_mac_addr[5]);
    }
#endif

    // Configure Ethernet netif. Default: static IP (and optionally DHCP server).
    // Special "Ethernet uplink" mode (eth_dhcpc_enabled): DHCP client, no server,
    // and a higher route priority so the Ethernet gateway becomes the default route.
    esp_netif_ip_info_t eth_ip_info = { 0 };
    if (eth_dhcpc_enabled) {
        // DHCP client mode: IP/gw/DNS are learned from the upstream router.
        // Leave eth_ip_info zeroed; DHCP overwrites it. my_ap_ip is set later in
        // the IP_EVENT_ETH_GOT_IP handler once a lease arrives.
        my_ap_ip = 0;
    } else {
        my_ap_ip = esp_ip4addr_aton(ap_ip);
        eth_ip_info.ip.addr = my_ap_ip;
        eth_ip_info.gw.addr = my_ap_ip;
        esp_netif_set_ip4_addr(&eth_ip_info.netmask, 255, 255, 255, 0);
    }

    // Start from the IDF Ethernet inherent defaults and override only what differs.
    // This inherits get_ip_event/lost_ip_event (IP_EVENT_ETH_GOT_IP / _ETH_LOST_IP),
    // if_key and if_desc. Hand-rolling this struct previously omitted get_ip_event,
    // which then defaulted to 0 == IP_EVENT_STA_GOT_IP, so in DHCP-client mode the
    // Ethernet lease was delivered to the STA handler instead of the ETH handler.
    esp_netif_inherent_config_t eth_base_cfg = ESP_NETIF_INHERENT_DEFAULT_ETH();
    // The default sets the DHCP-client flag; pick the DHCP role for our three modes
    // (uplink/DHCP-client, downlink/DHCP-server, or static with neither).
    // Downlink modes need ESP_NETIF_FLAG_AUTOUP so the netif is brought up at start
    // time and the lwIP DHCP server actually starts handing out leases; the default
    // ETH inherent config lacks AUTOUP (it relies on link-up to bring the netif up,
    // which is fine for the DHCP-client/uplink path but not for the server).
    eth_base_cfg.flags = (esp_netif_flags_t)(
        (eth_base_cfg.flags & ~(ESP_NETIF_DHCP_CLIENT | ESP_NETIF_DHCP_SERVER))
        | (eth_dhcpc_enabled ? ESP_NETIF_DHCP_CLIENT
                             : ((eth_dhcps_enabled ? ESP_NETIF_DHCP_SERVER : 0)
                                | ESP_NETIF_FLAG_AUTOUP)));
    eth_base_cfg.ip_info = &eth_ip_info;
    // In DHCP-client (uplink) mode, outrank the WiFi STA (route_prio 100) so the
    // home router's gateway wins netif_default; otherwise stay a low-priority downlink.
    eth_base_cfg.route_prio = eth_dhcpc_enabled ? 110 : 10;
    esp_netif_config_t eth_netif_cfg = ESP_NETIF_DEFAULT_ETH();
    eth_netif_cfg.base = &eth_base_cfg;
    ethNetif = esp_netif_new(&eth_netif_cfg);
    esp_netif_attach(ethNetif, esp_eth_new_netif_glue(eth_handle));

    if (eth_dhcpc_enabled) {
        ESP_LOGI(TAG, "Ethernet uplink (DHCP client) mode enabled");
    }

    if (eth_dhcps_enabled) {
        // Enable DNS (offer) for DHCP server
        dhcps_offer_t dhcps_dns_value = OFFER_DNS;
        esp_netif_dhcps_option(ethNetif, ESP_NETIF_OP_SET, ESP_NETIF_DOMAIN_NAME_SERVER, &dhcps_dns_value, sizeof(dhcps_dns_value));

        // DNS server for DHCP clients
        const char *eff_dns = effective_ap_dns();
        const char *dns_src = eff_dns ? eff_dns : "1.1.1.1";
        dnsserver.ip.u_addr.ip4.addr = esp_ip4addr_aton(dns_src);
        dnsserver.ip.type = ESP_IPADDR_TYPE_V4;
        esp_netif_set_dns_info(ethNetif, ESP_NETIF_DNS_MAIN, &dnsserver);
        eth_advertised_dns = dnsserver.ip.u_addr.ip4.addr;
        ESP_LOGI(TAG, "Ethernet DHCP server enabled");
    } else {
        ESP_LOGI(TAG, "Ethernet DHCP server disabled");
    }

    // Register ETH downlink events
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, &eth_downlink_event_handler, NULL));
    // In Ethernet uplink (DHCP client) mode we also need the GOT_IP event to apply NAT/routing
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, &eth_downlink_event_handler, NULL));

    // --- WiFi STA uplink ---
    wifiSTA = esp_netif_create_default_wifi_sta();

    // Set DHCP client hostname (Option 12)
    if (hostname && hostname[0]) {
        esp_netif_set_hostname(wifiSTA, hostname);
    }

    // Static IP on STA if configured
    if (strlen(ssid) > 0 && strlen(static_ip) > 0 && strlen(subnet_mask) > 0 && strlen(gateway_addr) > 0) {
        has_static_ip = true;
        esp_netif_ip_info_t ipInfo_sta;
        ipInfo_sta.ip.addr = esp_ip4addr_aton(static_ip);
        ipInfo_sta.gw.addr = esp_ip4addr_aton(gateway_addr);
        ipInfo_sta.netmask.addr = esp_ip4addr_aton(subnet_mask);
        esp_netif_dhcpc_stop(wifiSTA); // Don't run a DHCP client
        esp_netif_set_ip_info(wifiSTA, &ipInfo_sta);
        // No DHCP → set DNS explicitly; DHCP path gets DNS from the upstream AP
        esp_netif_dns_info_t static_dns = {};
        const char *eff_dns = effective_ap_dns();
        const char *dns_str = eff_dns ? eff_dns : DEFAULT_DNS;
        static_dns.ip.u_addr.ip4.addr = esp_ip4addr_aton(dns_str);
        static_dns.ip.type = ESP_IPADDR_TYPE_V4;
        esp_netif_set_dns_info(wifiSTA, ESP_NETIF_DNS_MAIN, &static_dns);
        apply_portmap_tab();
    }

    // WiFi STA event handler
    esp_event_handler_instance_t instance_any_id;
    esp_event_handler_instance_t instance_got_ip;
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT,
                                                        ESP_EVENT_ANY_ID,
                                                        &wifi_event_handler,
                                                        NULL,
                                                        &instance_any_id));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT,
                                                        IP_EVENT_STA_GOT_IP,
                                                        &wifi_event_handler,
                                                        NULL,
                                                        &instance_got_ip));

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    /* ESP WIFI CONFIG */
    wifi_config_t wifi_config = { 0 };

    // WiFi STA only mode (no AP)
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));

    if (strlen(ssid) > 0) {
        strlcpy((char*)wifi_config.sta.ssid, ssid, sizeof(wifi_config.sta.ssid));
        if(strlen(ent_username) == 0) {
            ESP_LOGI(TAG, "STA regular connection");
            strlcpy((char*)wifi_config.sta.password, passwd, sizeof(wifi_config.sta.password));
        }
        ESP_ERROR_CHECK(esp_wifi_set_config(ESP_IF_WIFI_STA, &wifi_config));
        if(strlen(ent_username) != 0) {
            ESP_LOGI(TAG, "STA enterprise connection");
            if(strlen(ent_identity) != 0) {
                esp_eap_client_set_identity((uint8_t *)ent_identity, strlen(ent_identity));
            } else {
                esp_eap_client_set_identity((uint8_t *)ent_username, strlen(ent_username));
            }
            esp_eap_client_set_username((uint8_t *)ent_username, strlen(ent_username));
            esp_eap_client_set_password((uint8_t *)passwd, strlen(passwd));

            // Set TTLS phase 2 method
            if (ttls_phase2 >= 0 && ttls_phase2 <= 3) {
                esp_eap_client_set_ttls_phase2_method(ttls_phase2);
            }

            // Use CA certificate bundle for server validation
#ifdef CONFIG_MBEDTLS_CERTIFICATE_BUNDLE
            if (use_cert_bundle) {
                esp_eap_client_use_default_cert_bundle(true);
            }
#endif

            // Disable certificate time check
            if (disable_time_check) {
                esp_eap_client_set_disable_time_check(true);
            }

            esp_wifi_sta_enterprise_enable();
        }

        if (mac != NULL) {
            ESP_ERROR_CHECK(esp_wifi_set_mac(ESP_IF_WIFI_STA, mac));
        }
    }

    ESP_ERROR_CHECK(esp_wifi_start());
#if defined(CONFIG_ETH_DOWNLINK_W5500)
    // Single-core C3: disable WiFi power saving to reduce TX latency
    esp_wifi_set_ps(WIFI_PS_NONE);
#endif
    ESP_ERROR_CHECK(esp_eth_start(eth_handle));

    if (strlen(ssid) > 0) {
        ESP_LOGI(TAG, "WiFi STA uplink + Ethernet downlink initialized.");
        ESP_LOGI(TAG, "connect to ap SSID: %s ", ssid);
    } else {
        ESP_LOGI(TAG, "WiFi STA uplink unconfigured, Ethernet downlink active.");
    }
}

uint8_t* mac = NULL;
char* ssid = NULL;
char* ent_username = NULL;
char* ent_identity = NULL;
char* passwd = NULL;
char* static_ip = NULL;
char* subnet_mask = NULL;
char* gateway_addr = NULL;
uint8_t* ap_mac = NULL;
char* ap_ssid = NULL;
char* ap_passwd = NULL;
char* ap_ip = NULL;
char* ap_dns = NULL;
char* hostname = NULL;

char* param_set_default(const char* def_val) {
    char * retval = malloc(strlen(def_val)+1);
    if (retval == NULL) {
        ESP_LOGE(TAG, "Failed to allocate memory for default parameter");
        return NULL;
    }
    strcpy(retval, def_val);
    return retval;
}

void app_main(void)
{
    initialize_nvs();
    load_log_level();  // Apply saved log level early

    /* Restore timezone from NVS */
    {
        char *tz = NULL;
        if (get_config_param_str("tz", &tz) == ESP_OK && tz[0] != '\0') {
            setenv("TZ", tz, 1);
            tzset();
            ESP_LOGI(TAG, "Timezone set to: %s", tz);
        }
        free(tz);
    }

    /* OTA rollback support: confirm the running firmware is valid */
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t ota_state;
    if (esp_ota_get_state_partition(running, &ota_state) == ESP_OK) {
        if (ota_state == ESP_OTA_IMG_PENDING_VERIFY) {
            ESP_LOGI(TAG, "OTA: confirming new firmware on partition '%s'", running->label);
            esp_ota_mark_app_valid_cancel_rollback();
        }
    }

#if CONFIG_STORE_HISTORY
    initialize_filesystem();
    ESP_LOGI(TAG, "Command history enabled");
#else
    erase_stale_history();
    ESP_LOGI(TAG, "Command history disabled");
#endif

    get_config_param_blob("mac", &mac, 6);
    get_config_param_str("ssid", &ssid);
    if (ssid == NULL) {
        ssid = param_set_default("");
    }
    get_config_param_str("ent_username", &ent_username);
    if (ent_username == NULL) {
        ent_username = param_set_default("");
    }
    get_config_param_str("ent_identity", &ent_identity);
    if (ent_identity == NULL) {
        ent_identity = param_set_default("");
    }
    get_config_param_str("passwd", &passwd);
    if (passwd == NULL) {
        passwd = param_set_default("");
    }
    get_config_param_str("static_ip", &static_ip);
    if (static_ip == NULL) {
        static_ip = param_set_default("");
    }
    get_config_param_str("subnet_mask", &subnet_mask);
    if (subnet_mask == NULL) {
        subnet_mask = param_set_default("");
    }
    get_config_param_str("gateway_addr", &gateway_addr);
    if (gateway_addr == NULL) {
        gateway_addr = param_set_default("");
    }
    get_config_param_blob("ap_mac", &ap_mac, 6);
    get_config_param_str("ap_ssid", &ap_ssid);
    if (ap_ssid == NULL) {
        ap_ssid = param_set_default("ESP32_ETH_Router");
    }
    get_config_param_str("ap_passwd", &ap_passwd);
    if (ap_passwd == NULL) {
        ap_passwd = param_set_default("");
    }
    get_config_param_str("ap_ip", &ap_ip);
    if (ap_ip == NULL) {
        ap_ip = param_set_default(DEFAULT_AP_IP);
    }
    get_config_param_str("ap_dns", &ap_dns);
    if (ap_dns == NULL) {
        ap_dns = param_set_default("");
    }
    {
        int nat_val = 1;
        get_config_param_int("eth_nat", &nat_val);
        eth_nat_enabled = (nat_val != 0) ? 1 : 0;
    }
    {
        int dhcps_val = 1;
        get_config_param_int("eth_dhcps", &dhcps_val);
        eth_dhcps_enabled = (dhcps_val != 0) ? 1 : 0;
    }
    {
        int dhcpc_val = 0;
        get_config_param_int("eth_dhcpc", &dhcpc_val);
        eth_dhcpc_enabled = (dhcpc_val != 0) ? 1 : 0;
    }
    // DHCP client and DHCP server cannot coexist on the Ethernet netif.
    // When the Ethernet uplink (DHCP client) mode is active, force the server off.
    if (eth_dhcpc_enabled) {
        eth_dhcps_enabled = 0;
    }
    get_config_param_str("hostname", &hostname);
    if (hostname == NULL || hostname[0] == '\0') {
        free(hostname);
        hostname = param_set_default("esp32-eth-router");
    }

    get_portmap_tab();
    get_dhcp_reservations();
    load_acl_rules();

    // Load LED GPIO setting from NVS (default -1 = disabled)
    int led_gpio_setting = -1;
    if (get_config_param_int("led_gpio", &led_gpio_setting) == ESP_OK) {
        led_gpio = led_gpio_setting;
    }
    // led_gpio remains -1 (disabled) if not set in NVS

    // Load LED low-active setting from NVS (default 0 = active-high)
    int led_lowactive_setting = 0;
    if (get_config_param_int("led_low", &led_lowactive_setting) == ESP_OK) {
        led_lowactive = (led_lowactive_setting != 0) ? 1 : 0;
    }
    if (led_lowactive) {
        ESP_LOGI(TAG, "LED low-active mode enabled");
    }

    // Load addressable LED strip GPIO from NVS (default -1 = disabled)
    int led_strip_gpio_setting = -1;
    if (get_config_param_int("ls_gpio", &led_strip_gpio_setting) == ESP_OK) {
        led_strip_gpio = led_strip_gpio_setting;
    }

    // Load TTL override setting from NVS (default 0 = disabled)
    int ttl_setting = 0;
    if (get_config_param_int("sta_ttl", &ttl_setting) == ESP_OK) {
        if (ttl_setting >= 0 && ttl_setting <= 255) {
            sta_ttl_override = (uint8_t)ttl_setting;
        }
    }
    if (sta_ttl_override > 0) {
        ESP_LOGI(TAG, "TTL override enabled: %d", sta_ttl_override);
    }

    // Load WPA2-Enterprise settings from NVS (defaults: 0)
    int eap_setting = 0;
    if (get_config_param_int("eap_method", &eap_setting) == ESP_OK) {
        eap_method = (int32_t)eap_setting;
    }
    int phase2_setting = 0;
    if (get_config_param_int("ttls_phase2", &phase2_setting) == ESP_OK) {
        ttls_phase2 = (int32_t)phase2_setting;
    }
    int cert_bundle_setting = 0;
    if (get_config_param_int("cert_bundle", &cert_bundle_setting) == ESP_OK) {
        use_cert_bundle = (int32_t)cert_bundle_setting;
    }
    int time_check_setting = 0;
    if (get_config_param_int("no_time_chk", &time_check_setting) == ESP_OK) {
        disable_time_check = (int32_t)time_check_setting;
    }

    // Load WiFi country code from NVS (default "01" = world-safe)
    char *saved_cc = NULL;
    if (get_config_param_str("wifi_cc", &saved_cc) == ESP_OK && saved_cc != NULL) {
        if (strlen(saved_cc) == 2) {
            wifi_country_code[0] = saved_cc[0];
            wifi_country_code[1] = saved_cc[1];
            wifi_country_code[2] = '\0';
        }
        free(saved_cc);
    }
    ESP_LOGI(TAG, "WiFi country code: %s", wifi_country_code);

    // Load WireGuard VPN settings from NVS
    int vpn_setting = 0;
    if (get_config_param_int("vpn_enabled", &vpn_setting) == ESP_OK) {
        vpn_enabled = (int32_t)vpn_setting;
    }
    get_config_param_str("vpn_privkey", &vpn_private_key);
    if (vpn_private_key == NULL) vpn_private_key = param_set_default("");
    get_config_param_str("vpn_pubkey", &vpn_public_key);
    if (vpn_public_key == NULL) vpn_public_key = param_set_default("");
    get_config_param_str("vpn_psk", &vpn_preshared_key);
    if (vpn_preshared_key == NULL) vpn_preshared_key = param_set_default("");
    get_config_param_str("vpn_endpoint", &vpn_endpoint);
    if (vpn_endpoint == NULL) vpn_endpoint = param_set_default("");
    int vpn_port_setting = 51820;
    if (get_config_param_int("vpn_port", &vpn_port_setting) == ESP_OK) {
        vpn_port = (int32_t)vpn_port_setting;
    }
    get_config_param_str("vpn_ip", &vpn_address);
    if (vpn_address == NULL) vpn_address = param_set_default("");
    get_config_param_str("vpn_mask", &vpn_netmask);
    if (vpn_netmask == NULL) vpn_netmask = param_set_default("255.255.255.0");
    get_config_param_str("vpn_dns", &vpn_dns);
    if (vpn_dns == NULL) vpn_dns = param_set_default("");
    int vpn_ka_setting = 0;
    if (get_config_param_int("vpn_ka", &vpn_ka_setting) == ESP_OK) {
        vpn_keepalive = (int32_t)vpn_ka_setting;
    }
    int vpn_mtu_setting = VPN_MTU_DEFAULT;
    if (get_config_param_int("vpn_mtu", &vpn_mtu_setting) == ESP_OK) {
        if (vpn_mtu_setting < VPN_MTU_MIN) vpn_mtu_setting = VPN_MTU_MIN;
        if (vpn_mtu_setting > VPN_MTU_MAX) vpn_mtu_setting = VPN_MTU_MAX;
        vpn_mtu = (int32_t)vpn_mtu_setting;
    }
    int vpn_ks_setting = 1;  // Default on
    if (get_config_param_int("vpn_ks", &vpn_ks_setting) == ESP_OK) {
        vpn_killswitch = (int32_t)vpn_ks_setting;
    }
    int vpn_rall_setting = 1;  // Default: route all through VPN
    if (get_config_param_int("vpn_rall", &vpn_rall_setting) == ESP_OK) {
        vpn_route_all = (int32_t)vpn_rall_setting;
    }
    // Cache VPN subnet for kill switch packet filtering
    if (vpn_address && vpn_address[0]) {
        ip_addr_t addr, mask;
        if (ipaddr_aton(vpn_address, &addr) && ipaddr_aton(
                (vpn_netmask && vpn_netmask[0]) ? vpn_netmask : "255.255.255.0", &mask)) {
            vpn_set_subnet(ip_2_ip4(&addr)->addr & ip_2_ip4(&mask)->addr,
                           ip_2_ip4(&mask)->addr);
        }
    }
    // Pre-set MSS/PMTU when VPN is enabled (before WiFi connects)
    if (vpn_enabled) {
        ap_mss_clamp = (uint16_t)(vpn_mtu - 40);
        ap_pmtu = (uint16_t)vpn_mtu;
        ESP_LOGI(TAG, "VPN enabled, MSS=%u PMTU=%u pre-set", ap_mss_clamp, ap_pmtu);
    }

    router_init(mac, ssid, ent_username, ent_identity, passwd, static_ip, subnet_mask, gateway_addr, ap_ip);

    // Initialise addressable LED strip (if configured)
    led_strip_status_init();

    // Apply TX power setting from NVS (must be after esp_wifi_start)
    int tx_power_dbm = 0;
    if (get_config_param_int("tx_power", &tx_power_dbm) == ESP_OK && tx_power_dbm >= 2 && tx_power_dbm <= 20) {
        int8_t power_qdbm = (int8_t)(tx_power_dbm * 4);
        esp_err_t ret = esp_wifi_set_max_tx_power(power_qdbm);
        if (ret == ESP_OK) {
            int8_t actual = 0;
            esp_wifi_get_max_tx_power(&actual);
            ESP_LOGI(TAG, "TX power set to %.1f dBm", actual * 0.25);
        } else {
            ESP_LOGW(TAG, "Failed to set TX power: %s", esp_err_to_name(ret));
        }
    }

    // Apply WiFi country code (must be after esp_wifi_init, works after esp_wifi_start too)
    {
        esp_err_t ret = esp_wifi_set_country_code(wifi_country_code, true);
        if (ret == ESP_OK) {
            ESP_LOGI(TAG, "WiFi country code applied: %s", wifi_country_code);
        } else {
            ESP_LOGW(TAG, "Failed to apply WiFi country code %s: %s", wifi_country_code, esp_err_to_name(ret));
        }
    }

    pthread_t t1;
    pthread_create(&t1, NULL, led_status_thread, NULL);

    if (eth_nat_enabled) {
        ip_napt_enable(my_ap_ip, 1);
        ESP_LOGI(TAG, "NAT is enabled");
        // The NAPT portmap table is only allocated by ip_napt_enable(); an earlier
        // apply from the STA GOT_IP event is a silent no-op if WiFi won the race.
        // Delete first: ip_portmap_add() duplicates entries that already exist.
        delete_portmap_tab();
        apply_portmap_tab();
    } else {
        ESP_LOGI(TAG, "NAT is disabled (routed mode)");
    }

    char* web_disabled = NULL;
    get_config_param_str("web_disabled", &web_disabled);
    if (web_disabled == NULL) {
        web_disabled = param_set_default("0");
    }
    int web_port_setting = 80;
    get_config_param_int("web_port", &web_port_setting);
    if (strcmp(web_disabled, "0") == 0) {
        ESP_LOGI(TAG,"Starting web server on port %d", web_port_setting);
        start_webserver((uint16_t)web_port_setting);
    }

    // mDNS responder: announce <hostname>.local on the LAN
#ifdef CONFIG_MDNS_ENABLED
    if (hostname && hostname[0]) {
        esp_err_t merr = mdns_init();
        if (merr == ESP_OK) {
            mdns_hostname_set(hostname);
            mdns_instance_name_set(hostname);
            if (strcmp(web_disabled, "0") == 0) {
                mdns_service_add(NULL, "_http", "_tcp",
                                 (uint16_t)web_port_setting, NULL, 0);
            }
            ESP_LOGI(TAG, "mDNS responder up: %s.local", hostname);
        } else {
            ESP_LOGW(TAG, "mdns_init failed: %s", esp_err_to_name(merr));
        }
    }
#endif
    free(web_disabled);

    // Initialize PCAP capture (TCP server on port 19000)
    pcap_init();

    // Initialize remote console (SSH server, port 22 by default, disabled by default)
    remote_console_init();

    // Initialize syslog client (UDP forwarding, disabled by default)
    syslog_init();

    // Initialize NetFlow v5 exporter (disabled by default)
    netflow_init();


    initialize_console();

    /* Register commands */
    esp_console_register_help_command();
    register_system();
    register_router();

#ifdef CONFIG_MQTT_HOMEASSISTANT
    mqtt_ha_init();
#endif

    /* Prompt to be printed before each line.
     * This can be customized, made dynamic, etc.
     */
    const char* prompt = LOG_COLOR_I "esp32> " LOG_RESET_COLOR;

    printf("\n"
           "ESP32 ETHERNET ROUTER\n"
           "WiFi STA uplink + Ethernet downlink\n"
           "Type 'help' to get the list of commands.\n"
           "Use UP/DOWN arrows to navigate through command history.\n"
           "Press TAB when typing command name to auto-complete.\n");

    if (strlen(ssid) == 0) {
         printf("\n"
               "Unconfigured WiFi\n"
               "Configure using 'set_sta' and restart.\n");
    }

    /* Figure out if the terminal supports escape sequences */
    int probe_status = linenoiseProbe();
    if (probe_status) { /* zero indicates success */
        printf("\n"
               "Your terminal application does not support escape sequences.\n"
               "Line editing and history features are disabled.\n"
               "On Windows, try using Putty instead.\n");
        linenoiseSetDumbMode(1);
#if CONFIG_LOG_COLORS
        /* Since the terminal doesn't support escape sequences,
         * don't use color codes in the prompt.
         */
        prompt = "esp32> ";
#endif //CONFIG_LOG_COLORS
    }

    /* Main loop */
    while(true) {
        /* Get a line using linenoise.
         * The line is returned when ENTER is pressed.
         */
        char* line = linenoise(prompt);
        if (line == NULL) { /* Empty line, or no input available */
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
            /* While no USB host is attached (board powered from a charger),
             * ESP-IDF's USB-Serial-JTAG read() returns -1 at once instead of
             * blocking (IDF-14303), so linenoise() never waits. Without this
             * the loop spins: it starves the idle task, which then never
             * frees deleted tasks (each ping leaked ~4.6 KB), and floods the
             * prompt into captured SSH command output. */
            while (!usb_serial_jtag_is_connected()) {
                vTaskDelay(pdMS_TO_TICKS(500));
            }
#endif
            vTaskDelay(pdMS_TO_TICKS(10));   /* never busy-loop, whatever the cause */
            continue;
        }
        /* Add the command to the history */
        linenoiseHistoryAdd(line);
#if CONFIG_STORE_HISTORY
        /* Save command history to filesystem */
        linenoiseHistorySave(HISTORY_PATH);
#endif

        /* Try to run the command */
        int ret;
        esp_err_t err = esp_console_run(line, &ret);
        if (err == ESP_ERR_NOT_FOUND) {
            printf("Unrecognized command\n");
        } else if (err == ESP_ERR_INVALID_ARG) {
            // command was empty
        } else if (err == ESP_OK && ret != ESP_OK) {
            printf("Command returned non-zero error code: 0x%x (%s)\n", ret, esp_err_to_name(ret));
        } else if (err != ESP_OK) {
            printf("Internal error: %s\n", esp_err_to_name(err));
        }
        /* linenoise allocates line buffer on the heap, so need to free it */
        linenoiseFree(line);
    }
}
