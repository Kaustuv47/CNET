cmake_minimum_required(VERSION 3.20)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(cnet_terminal C)
    set(CMAKE_C_STANDARD 11)
    set(CMAKE_C_STANDARD_REQUIRED ON)
    set(CMAKE_C_EXTENSIONS OFF)

    set(_CNET_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../daemon")
    set(_TERM_WARN_FLAGS -Wall -Wextra -Wpedantic -Wconversion -Wmissing-prototypes -Werror)
    include("${_CNET_ROOT}/backend/sources.cmake")

    add_library(cnet_terminal_backend STATIC
        term_backend.c
        ${_CNET_ROOT}/devices/macos/backend/libcnet/libcnet.c
        ${CNET_BACKEND_CODEC_SRCS}
    )
    target_include_directories(cnet_terminal_backend PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CNET_BACKEND_INCLUDE_DIR}
    )
    target_compile_definitions(cnet_terminal_backend PUBLIC CNET_PROFILE_FULL)
    target_compile_options(cnet_terminal_backend PRIVATE ${_TERM_WARN_FLAGS})

    add_executable(cnet_terminal main.c)
    target_include_directories(cnet_terminal PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CNET_BACKEND_INCLUDE_DIR}
    )
    target_compile_options(cnet_terminal PRIVATE ${_TERM_WARN_FLAGS})
    target_link_libraries(cnet_terminal PRIVATE cnet_terminal_backend)
    install(TARGETS cnet_terminal RUNTIME DESTINATION bin)
else()
    add_library(cnet_terminal_backend STATIC
        term_backend.c
    )
    target_include_directories(cnet_terminal_backend PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CNET_BACKEND_INCLUDE}
    )
    target_compile_definitions(cnet_terminal_backend PUBLIC ${CNET_PROFILE_DEF})
    target_compile_options(cnet_terminal_backend PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_terminal_backend PUBLIC ${CNET_SANITIZE_FLAGS})
    target_link_libraries(cnet_terminal_backend PUBLIC libcnet_static)

    add_executable(cnet_terminal main.c)
    set_target_properties(cnet_terminal PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    )
    target_include_directories(cnet_terminal PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CNET_BACKEND_INCLUDE}
    )
    target_compile_options(cnet_terminal PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_terminal PRIVATE ${CNET_SANITIZE_FLAGS})
    target_link_libraries(cnet_terminal PRIVATE cnet_terminal_backend)
    install(TARGETS cnet_terminal RUNTIME DESTINATION bin)
endif()
