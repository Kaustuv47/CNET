idf_component_register(
    SRCS
        "wifi_plugin.c"
        "wifi_tcp_lwip.c"
        "wifi_sta_esp.c"
        "wifi_mdns_esp.c"
    INCLUDE_DIRS
        "."
        "../../../../../backend/include"
    REQUIRES
        cnet-core
        esp_wifi
        esp_netif
        esp_event
        esp_timer
        nvs_flash
        lwip
        freertos
        pthread
        espressif__mdns
)

target_compile_definitions(${COMPONENT_LIB} PUBLIC CNET_BUILD_STATIC)
target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu11 -Wall -Wextra)
