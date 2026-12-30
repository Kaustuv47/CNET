include("${CMAKE_CURRENT_LIST_DIR}/../../../../backend/sources.cmake")
set(_CNET_ESP_CORE_SRCS ${CNET_BACKEND_CORE_REL_SRCS})
list(TRANSFORM _CNET_ESP_CORE_SRCS PREPEND "../../../../backend/")

idf_component_register(
    SRCS
        ${_CNET_ESP_CORE_SRCS}
        "../pal/pal_esp_idf.c"
    INCLUDE_DIRS
        "../../../../backend/include"
    REQUIRES
        mbedtls
        esp_timer
        esp_hw_support
        esp_system
        freertos
        nvs_flash
)

target_compile_definitions(${COMPONENT_LIB} PUBLIC CNET_PROFILE_LITE)
if(CONFIG_CNET_MAX_FRAME)
    target_compile_definitions(${COMPONENT_LIB} PUBLIC CNET_MAX_FRAME=${CONFIG_CNET_MAX_FRAME}u)
endif()
target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu11 -Wall -Wextra)
