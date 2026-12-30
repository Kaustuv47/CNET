idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "."
    REQUIRES cnet-core cnet-plugin-wifi cnet-plugin-serial cnet-plugin-gpio cnet-plugin-fs cnet-plugin-bluetooth esp_system esp_netif esp_event nvs_flash freertos
)
