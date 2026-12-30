idf_component_register(
    SRCS
        "fs_plugin.c"
    INCLUDE_DIRS
        "../../../../core/include"
    REQUIRES
        cnet-core
        spiffs
        vfs
)

target_compile_definitions(${COMPONENT_LIB} PUBLIC CNET_BUILD_STATIC)
target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu11 -Wall -Wextra)
