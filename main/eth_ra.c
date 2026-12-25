/* LAN8720 RMII bring-up + raw ICMPv6 Router Advertisement TX for WT32-ETH01.
 * Needs hardware to validate (PHY clock source, link timing). */
#include <string.h>
#include "net.h"
#include "esp_eth.h"
#include "esp_eth_mac.h"
#include "esp_eth_phy.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"

static const char *TAG = "eth";

uint8_t g_mac[6];
esp_eth_handle_t g_eth;
static esp_netif_t *s_netif;
static EventGroupHandle_t s_events;
#define EV_UP BIT0

/* WT32-ETH01 pin map. */
#define PHY_ADDR      1
#define PHY_RST_GPIO  -1          /* tied to EN via GPIO16 power, no separate reset */
#define PHY_POWER_GPIO 16
#define SMI_MDC_GPIO  23
#define SMI_MDIO_GPIO 18

static void on_eth(void *arg, esp_event_base_t base, int32_t id, void *data) {
    if (base == ETH_EVENT && id == ETHERNET_EVENT_CONNECTED) {
        ESP_LOGI(TAG, "link up");
    } else if (base == IP_EVENT && id == IP_EVENT_ETH_GOT_IP) {
        xEventGroupSetBits(s_events, EV_UP);
    }
}

void eth_start(void) {
    s_events = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    esp_netif_config_t cfg = ESP_NETIF_DEFAULT_ETH();
    s_netif = esp_netif_new(&cfg);

    eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
    eth_esp32_emac_config_t emac_cfg = ETH_ESP32_EMAC_DEFAULT_CONFIG();
    emac_cfg.smi_mdc_gpio_num = SMI_MDC_GPIO;
    emac_cfg.smi_mdio_gpio_num = SMI_MDIO_GPIO;
    /* RMII 50 MHz clock fed INTO GPIO0 by the board oscillator. */
    emac_cfg.clock_config.rmii.clock_mode = EMAC_CLK_EXT_IN;
    emac_cfg.clock_config.rmii.clock_gpio = EMAC_CLK_IN_GPIO;  /* GPIO0 */
    esp_eth_mac_t *mac = esp_eth_mac_new_esp32(&emac_cfg, &mac_cfg);

    eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
    phy_cfg.phy_addr = PHY_ADDR;
    phy_cfg.reset_gpio_num = PHY_RST_GPIO;
    esp_eth_phy_t *phy = esp_eth_phy_new_lan87xx(&phy_cfg);

    esp_eth_config_t econf = ETH_DEFAULT_CONFIG(mac, phy);
    ESP_ERROR_CHECK(esp_eth_driver_install(&econf, &g_eth));
    ESP_ERROR_CHECK(esp_netif_attach(s_netif, esp_eth_new_netif_glue(g_eth)));
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, on_eth, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, on_eth, NULL));

    /* Static IPv4 10.77.0.1/24 so we can TCP-connect to the PS5 (10.77.0.2). */
    esp_netif_dhcpc_stop(s_netif);
    esp_netif_ip_info_t ip = {0};
    ip.ip.addr = esp_ip4addr_aton("10.77.0.1");
    ip.netmask.addr = esp_ip4addr_aton("255.255.255.0");
    ip.gw.addr = esp_ip4addr_aton("10.77.0.1");
    ESP_ERROR_CHECK(esp_netif_set_ip_info(s_netif, &ip));

    ESP_ERROR_CHECK(esp_eth_ioctl(g_eth, ETH_CMD_G_MAC_ADDR, g_mac));
    ESP_ERROR_CHECK(esp_eth_start(g_eth));
    esp_netif_create_ip6_linklocal(s_netif);

    ESP_LOGI(TAG, "waiting for link/IP...");
    xEventGroupWaitBits(s_events, EV_UP, pdFALSE, pdTRUE, portMAX_DELAY);
    ESP_LOGI(TAG, "mac %02x:%02x:%02x:%02x:%02x:%02x up",
             g_mac[0], g_mac[1], g_mac[2], g_mac[3], g_mac[4], g_mac[5]);
}

/* 16-bit one's-complement checksum over a byte span (even work buffer). */
static uint16_t csum16(const uint8_t *p, size_t n, uint32_t seed) {
    uint32_t s = seed;
    for (size_t i = 0; i + 1 < n; i += 2) s += (p[i] << 8) | p[i + 1];
    if (n & 1) s += p[n - 1] << 8;
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

void ra_send(void) {
    /* ICMPv6 Router Advertisement body (56 bytes) — identical to poc.send_ra(). */
    uint8_t ra[56];
    memset(ra, 0, sizeof(ra));
    ra[0] = 134; ra[1] = 0;                 /* type, code; cksum @2..3 filled later */
    ra[4] = 64;  ra[5] = 0xC0;              /* cur hop limit; M|O flags */
    ra[6] = 0x07; ra[7] = 0x08;             /* router lifetime 1800 */
    /* reachable(8..11)=0, retrans(12..15)=0 */
    ra[16] = 3; ra[17] = 4;                 /* Prefix Info option, len 4*8 */
    ra[18] = 64; ra[19] = 0xC0;             /* prefix len 64; L|A */
    ra[20]=0;ra[21]=0;ra[22]=0x1c;ra[23]=0x20; /* valid 7200 */
    ra[24]=0;ra[25]=0;ra[26]=0x0e;ra[27]=0x10; /* preferred 3600 */
    /* reserved(28..31)=0 */
    ra[32]=0x20; ra[33]=0x01; ra[34]=0x0d; ra[35]=0x20; /* prefix 2001:0d20:: */
    ra[48] = 1; ra[49] = 1;                 /* Source Link-Layer Address option */
    memcpy(ra + 50, g_mac, 6);

    /* Our link-local src = fe80:: + EUI-64(mac). */
    uint8_t src[16] = {0xfe,0x80,0,0,0,0,0,0, 0,0,0,0xff,0xfe,0,0,0};
    src[8] = g_mac[0] ^ 0x02; src[9] = g_mac[1]; src[10] = g_mac[2];
    src[13] = g_mac[3]; src[14] = g_mac[4]; src[15] = g_mac[5];
    uint8_t dst[16] = {0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,1};

    /* ICMPv6 checksum over IPv6 pseudo-header + message. */
    uint32_t seed = 0;
    for (int i = 0; i < 16; i += 2) seed += (src[i] << 8) | src[i + 1];
    for (int i = 0; i < 16; i += 2) seed += (dst[i] << 8) | dst[i + 1];
    seed += sizeof(ra);          /* upper-layer length */
    seed += 58;                  /* next header = ICMPv6 */
    uint16_t ck = csum16(ra, sizeof(ra), seed);
    ra[2] = ck >> 8; ra[3] = ck & 0xFF;

    uint8_t frame[14 + 40 + sizeof(ra)];
    uint8_t *e = frame;
    static const uint8_t eth_mcast[6] = {0x33,0x33,0,0,0,1};
    memcpy(e, eth_mcast, 6); memcpy(e + 6, g_mac, 6);
    e[12] = 0x86; e[13] = 0xDD;              /* IPv6 */
    uint8_t *ip = frame + 14;
    ip[0]=0x60; ip[1]=0; ip[2]=0; ip[3]=0;   /* version 6 */
    ip[4] = sizeof(ra) >> 8; ip[5] = sizeof(ra) & 0xFF;
    ip[6] = 58; ip[7] = 255;                 /* next hdr ICMPv6, hop limit 255 */
    memcpy(ip + 8, src, 16); memcpy(ip + 24, dst, 16);
    memcpy(frame + 54, ra, sizeof(ra));

    esp_eth_transmit(g_eth, frame, sizeof(frame));
}
