/* WT32-ETH01 standalone PS5 DHCPv6 jailbreak dongle — entry point. */
#include "net.h"
#include "nvs_flash.h"
#include "esp_log.h"

/* Target firmware. TODO: expose via a build config / button / UART menu. */
#define TARGET_FW "13.20"

void app_main(void) {
    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }
    ESP_LOGI("app", "PS5 Blu-Point — WT32-ETH01 port, target FW %s", TARGET_FW);
    eth_start();
    run_exploit(TARGET_FW);
}
