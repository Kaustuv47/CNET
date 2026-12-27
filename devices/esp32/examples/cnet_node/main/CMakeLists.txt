idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "."
    REQUIRES cnet-core cnet-plugin-wifi cnet-plugin-gpio cnet-plugin-bluetooth esp_system esp_netif esp_event nvs_flash freertos
)
