idf_component_register(
    SRCS
        "serial_plugin.c"
        "../../../../shared/cnet_serial_proto.c"
    INCLUDE_DIRS
        "."
        "../../../../shared"
        "../../../../../backend/include"
    REQUIRES
        cnet-core
        driver
        esp_timer
        freertos
)

target_compile_definitions(${COMPONENT_LIB} PUBLIC CNET_BUILD_STATIC)
target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu11 -Wall -Wextra)
