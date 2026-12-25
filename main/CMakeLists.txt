idf_component_register(
    SRCS
        "app_main.c"
        "eth_ra.c"
        "dhcp6_srv.c"
        "tcp_pivot.c"
    INCLUDE_DIRS "."
    REQUIRES blupoint esp_eth esp_netif lwip nvs_flash esp_timer driver
    EMBED_FILES
        "../external/wobkot-kexp.bin"
        "../external/wobkot-elfldr.elf"
        "../external/post_esc.bin"
        "../external/post_return_repair.bin"
)
