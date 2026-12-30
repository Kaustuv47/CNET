idf_component_register(
    SRCS
        "../../../../backend/src/cnet_abil.c"
        "../../../../backend/src/cnet_cbor.c"
        "../../../../backend/src/cnet_core.c"
        "../../../../backend/src/cnet_core_ability.c"
        "../../../../backend/src/cnet_dispatch.c"
        "../../../../backend/src/cnet_frame.c"
        "../../../../backend/src/cnet_host_impl.c"
        "../../../../backend/src/cnet_hs.c"
        "../../../../backend/src/cnet_path_sel.c"
        "../../../../backend/src/cnet_plugin_host.c"
        "../../../../backend/src/cnet_pool.c"
        "../../../../backend/src/cnet_session.c"
        "../../../../backend/src/cnet_sig.c"
        "../../../../backend/src/cnet_status.c"
        "../../../../backend/src/cnet_timer.c"
        "../../../../backend/src/cnet_wire.c"
        "../../../../backend/src/crypto/crypto_mbedtls.c"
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
