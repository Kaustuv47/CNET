idf_component_register(
    SRCS
        "bluetooth_plugin.c"
        "ble_nimble_esp.c"
    INCLUDE_DIRS
        "."
        "../../../../../backend/include"
        "../../../../shared"
    REQUIRES
        cnet-core
        bt
        nvs_flash
        freertos
        esp_timer
)

target_compile_definitions(${COMPONENT_LIB} PUBLIC CNET_BUILD_STATIC)
target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu11 -Wall -Wextra)
