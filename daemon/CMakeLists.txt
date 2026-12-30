cmake_minimum_required(VERSION 3.20)
project(CNET C)
if(APPLE)
    enable_language(OBJC)
    find_library(CNET_COREBLUETOOTH_FRAMEWORK CoreBluetooth REQUIRED)
    find_library(CNET_FOUNDATION_FRAMEWORK Foundation REQUIRED)
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(CNET_SANITIZE "Enable ASan + UBSan on CNET targets" ON)
option(CNET_TSAN "Enable ThreadSanitizer (disables ASan/UBSan)" OFF)
option(CNET_BUILD_TESTS "Build Unity unit and integration tests" ON)
option(CNET_BUILD_FUZZ "Build libFuzzer targets" OFF)
set(CNET_PROFILE "FULL" CACHE STRING "CNET build profile: FULL or LITE")
set_property(CACHE CNET_PROFILE PROPERTY STRINGS FULL LITE)

if(NOT CNET_PROFILE STREQUAL "FULL" AND NOT CNET_PROFILE STREQUAL "LITE")
    message(FATAL_ERROR "CNET_PROFILE must be FULL or LITE (got '${CNET_PROFILE}')")
endif()

include(CTest)
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/gen_static_plugins.cmake)

# Strict warning flags for CNET-authored code (SDS 3.1 C7)
set(CNET_WARN_FLAGS
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wmissing-prototypes
    -Werror
)

set(CNET_SANITIZE_FLAGS "")
if(CNET_TSAN)
    list(APPEND CNET_SANITIZE_FLAGS -fsanitize=thread -fno-omit-frame-pointer -g)
elseif(CNET_BUILD_FUZZ)
    list(APPEND CNET_SANITIZE_FLAGS -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer -g)
elseif(CNET_SANITIZE)
    list(APPEND CNET_SANITIZE_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer -g)
endif()

set(CNET_PROFILE_DEF "CNET_PROFILE_${CNET_PROFILE}")
set(CNET_BACKEND_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/backend/include")
set(CNET_SIM_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/backend/pal_sim")

# ---- Third-party: Unity (tests) ----
if(CNET_BUILD_TESTS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/unity/src/unity.c")
    add_library(unity STATIC
        third_party/unity/src/unity.c
    )
    target_include_directories(unity PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/unity/src
    )
    target_compile_definitions(unity PUBLIC
        UNITY_INCLUDE_FLOAT
        UNITY_INCLUDE_DOUBLE
    )
    target_compile_options(unity PRIVATE -w)
endif()

# ---- Third-party: mbedTLS (if vendored) ----
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls/CMakeLists.txt")
    set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(DISABLE_PACKAGE_CONFIG_AND_INSTALL ON CACHE BOOL "" FORCE)
    add_subdirectory(third_party/mbedtls EXCLUDE_FROM_ALL)
    if(TARGET mbedcrypto)
        target_compile_options(mbedcrypto PRIVATE -w)
    endif()
endif()

find_package(Threads REQUIRED)

# ---- Common Backend Core Library ----
set(CNET_CORE_COMMON_SOURCES
    backend/src/cnet_status.c
    backend/src/cnet_pool.c
    backend/src/cnet_cbor.c
    backend/src/cnet_frame.c
    backend/src/cnet_sig.c
    backend/src/cnet_wire.c
    backend/src/cnet_abil.c
    backend/src/cnet_timer.c
    backend/src/cnet_plugin_host.c
    backend/src/cnet_host_impl.c
    backend/src/cnet_core_ability.c
    backend/src/cnet_path_sel.c
    backend/src/cnet_core.c
    backend/src/cnet_session.c
    backend/src/cnet_hs.c
    backend/src/cnet_dispatch.c
    backend/src/crypto/crypto_mbedtls.c
)

set(CNET_MACOS_PAL_SOURCES
    devices/macos/backend/pal/pal_posix.c
)
set(CNET_SIM_PAL_SOURCES
    backend/pal_sim/pal_sim.c
    backend/pal_sim/sim_link.c
)
if(CNET_PROFILE STREQUAL "FULL")
    list(APPEND CNET_MACOS_PAL_SOURCES devices/macos/backend/pal/pal_posix_dl.c)
    list(APPEND CNET_SIM_PAL_SOURCES devices/macos/backend/pal/pal_posix_dl.c)
endif()

add_library(cnet_core STATIC
    ${CNET_CORE_COMMON_SOURCES}
    ${CNET_MACOS_PAL_SOURCES}
)
target_include_directories(cnet_core PUBLIC ${CNET_BACKEND_INCLUDE})
target_compile_definitions(cnet_core PUBLIC ${CNET_PROFILE_DEF})
target_compile_options(cnet_core PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_core PUBLIC ${CNET_SANITIZE_FLAGS})
target_link_libraries(cnet_core PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
if(TARGET mbedcrypto)
    target_link_libraries(cnet_core PUBLIC mbedcrypto)
endif()

add_library(cnet_sim STATIC
    ${CNET_CORE_COMMON_SOURCES}
    ${CNET_SIM_PAL_SOURCES}
)
target_include_directories(cnet_sim PUBLIC
    ${CNET_BACKEND_INCLUDE}
    ${CNET_SIM_INCLUDE}
)
target_compile_definitions(cnet_sim PUBLIC ${CNET_PROFILE_DEF})
target_compile_options(cnet_sim PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_sim PUBLIC ${CNET_SANITIZE_FLAGS})
target_link_libraries(cnet_sim PUBLIC ${CMAKE_DL_LIBS})
if(TARGET mbedcrypto)
    target_link_libraries(cnet_sim PUBLIC mbedcrypto)
endif()

# ---- macOS Plugins (com: wifi, serial, bluetooth; app: fs, gpio, testfix) ----
add_library(cnet_plugin_testfix_static STATIC devices/macos/plugins/app/testfix/testfix.c)
target_include_directories(cnet_plugin_testfix_static PUBLIC
    ${CNET_BACKEND_INCLUDE}
    ${CMAKE_CURRENT_SOURCE_DIR}/devices/macos/plugins/app/testfix
)
target_compile_definitions(cnet_plugin_testfix_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
target_compile_options(cnet_plugin_testfix_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_plugin_testfix_static PUBLIC ${CNET_SANITIZE_FLAGS})

if(CNET_PROFILE STREQUAL "FULL")
    add_library(cnet_plugin_testfix MODULE devices/macos/plugins/app/testfix/testfix.c)
    set_target_properties(cnet_plugin_testfix PROPERTIES
        PREFIX ""
        OUTPUT_NAME "cnet_testfix"
    )
    target_include_directories(cnet_plugin_testfix PRIVATE ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(cnet_plugin_testfix PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_testfix PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_testfix PRIVATE ${CNET_SANITIZE_FLAGS})
endif()

add_library(cnet_plugin_wifi_static STATIC
    devices/macos/plugins/com/wifi/wifi_plugin.c
    devices/macos/plugins/com/wifi/wifi_tcp.c
    devices/macos/plugins/com/wifi/wifi_mdns_macos.c
)
target_include_directories(cnet_plugin_wifi_static PUBLIC
    ${CNET_BACKEND_INCLUDE}
    ${CMAKE_CURRENT_SOURCE_DIR}/devices/macos/plugins/com/wifi
)
target_compile_definitions(cnet_plugin_wifi_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
target_compile_options(cnet_plugin_wifi_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_plugin_wifi_static PUBLIC ${CNET_SANITIZE_FLAGS})
target_link_libraries(cnet_plugin_wifi_static PUBLIC Threads::Threads)

if(CNET_PROFILE STREQUAL "FULL")
    add_library(cnet_plugin_wifi MODULE
        devices/macos/plugins/com/wifi/wifi_plugin.c
        devices/macos/plugins/com/wifi/wifi_tcp.c
        devices/macos/plugins/com/wifi/wifi_mdns_macos.c
    )
    set_target_properties(cnet_plugin_wifi PROPERTIES
        PREFIX ""
        OUTPUT_NAME "cnet_wifi"
    )
    target_include_directories(cnet_plugin_wifi PRIVATE
        ${CNET_BACKEND_INCLUDE}
        ${CMAKE_CURRENT_SOURCE_DIR}/devices/macos/plugins/com/wifi
    )
    target_compile_definitions(cnet_plugin_wifi PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_wifi PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_wifi PRIVATE ${CNET_SANITIZE_FLAGS})
    target_link_libraries(cnet_plugin_wifi PRIVATE Threads::Threads)

    add_library(cnet_plugin_serial MODULE
        devices/macos/plugins/com/serial/serial_plugin.c
        devices/shared/cnet_serial_proto.c
    )
    set_target_properties(cnet_plugin_serial PROPERTIES
        PREFIX ""
        OUTPUT_NAME "cnet_serial"
    )
    target_include_directories(cnet_plugin_serial PRIVATE
        ${CNET_BACKEND_INCLUDE}
        ${CMAKE_CURRENT_SOURCE_DIR}/devices/shared
    )
    target_compile_definitions(cnet_plugin_serial PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_serial PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_serial PRIVATE ${CNET_SANITIZE_FLAGS})
    target_link_libraries(cnet_plugin_serial PRIVATE Threads::Threads)

    # ---- macOS SDK (libcnet static + shared) & tools (cnetd, cnet) ----
    add_library(libcnet_static STATIC
        devices/macos/backend/libcnet/libcnet.c
        backend/src/cnet_cbor.c
        backend/src/cnet_status.c
    )
    set_target_properties(libcnet_static PROPERTIES OUTPUT_NAME "cnet")
    target_include_directories(libcnet_static PUBLIC ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(libcnet_static PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(libcnet_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(libcnet_static PUBLIC ${CNET_SANITIZE_FLAGS})

    add_library(libcnet SHARED
        devices/macos/backend/libcnet/libcnet.c
        backend/src/cnet_cbor.c
        backend/src/cnet_status.c
    )
    set_target_properties(libcnet PROPERTIES OUTPUT_NAME "cnet")
    target_include_directories(libcnet PUBLIC ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(libcnet PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(libcnet PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(libcnet PUBLIC ${CNET_SANITIZE_FLAGS})

    add_executable(cnetd
        devices/macos/backend/cnetd/cnetd_main.c
        devices/macos/backend/cnetd/cnetd_ctrl.c
        devices/macos/backend/cnetd/cnetd_cfg.c
    )
    target_include_directories(cnetd PRIVATE
        ${CNET_BACKEND_INCLUDE}
        ${CMAKE_CURRENT_SOURCE_DIR}/devices/macos/backend/cnetd
    )
    target_compile_definitions(cnetd PRIVATE ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
    target_compile_options(cnetd PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnetd PRIVATE ${CNET_SANITIZE_FLAGS})
    if(APPLE)
        target_link_options(cnetd PRIVATE
            "LINKER:-sectcreate,__TEXT,__info_plist,${CMAKE_CURRENT_SOURCE_DIR}/devices/macos/backend/cnetd/Info.plist"
        )
    endif()
    target_link_libraries(cnetd PRIVATE cnet_core cnet_plugin_wifi_static cnet_plugin_serial_static Threads::Threads)

    add_executable(cnet
        devices/macos/backend/cnet-cli/cnet_cli.c
    )
    target_include_directories(cnet PRIVATE ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(cnet PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet PRIVATE ${CNET_SANITIZE_FLAGS})
    target_link_libraries(cnet PRIVATE libcnet_static)

    # ---- fs plugin (FULL) ----
    add_library(cnet_plugin_fs_static STATIC devices/macos/plugins/app/fs/fs_plugin.c)
    target_include_directories(cnet_plugin_fs_static PUBLIC ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(cnet_plugin_fs_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
    target_compile_options(cnet_plugin_fs_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_fs_static PUBLIC ${CNET_SANITIZE_FLAGS})

    add_library(cnet_plugin_fs MODULE devices/macos/plugins/app/fs/fs_plugin.c)
    set_target_properties(cnet_plugin_fs PROPERTIES PREFIX "" OUTPUT_NAME "cnet_fs")
    target_include_directories(cnet_plugin_fs PRIVATE ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(cnet_plugin_fs PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_fs PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_fs PRIVATE ${CNET_SANITIZE_FLAGS})

    add_library(cnet_plugin_gpio MODULE devices/macos/plugins/app/gpio/gpio_plugin.c)
    set_target_properties(cnet_plugin_gpio PROPERTIES PREFIX "" OUTPUT_NAME "cnet_gpio")
    target_include_directories(cnet_plugin_gpio PRIVATE ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(cnet_plugin_gpio PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_gpio PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_gpio PRIVATE ${CNET_SANITIZE_FLAGS})

    if(APPLE)
        set(CNET_BT_MAC_SRCS devices/macos/plugins/com/bluetooth/ble_macos.m)
        set_source_files_properties(${CNET_BT_MAC_SRCS} PROPERTIES
            COMPILE_OPTIONS "-fobjc-arc;-Wall;-Wextra;-Werror"
        )
    else()
        set(CNET_BT_MAC_SRCS)
    endif()

    add_library(cnet_plugin_bluetooth MODULE
        devices/macos/plugins/com/bluetooth/bluetooth_plugin.c
        ${CNET_BT_MAC_SRCS}
    )
    set_target_properties(cnet_plugin_bluetooth PROPERTIES PREFIX "" OUTPUT_NAME "cnet_bluetooth")
    target_include_directories(cnet_plugin_bluetooth PRIVATE
        ${CNET_BACKEND_INCLUDE}
        ${CMAKE_CURRENT_SOURCE_DIR}/devices/shared
    )
    target_compile_definitions(cnet_plugin_bluetooth PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_bluetooth PRIVATE $<$<COMPILE_LANGUAGE:C>:${CNET_WARN_FLAGS}> ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_bluetooth PRIVATE ${CNET_SANITIZE_FLAGS})
    if(APPLE)
        target_link_libraries(cnet_plugin_bluetooth PRIVATE
            ${CNET_COREBLUETOOTH_FRAMEWORK}
            ${CNET_FOUNDATION_FRAMEWORK}
            Threads::Threads
        )
        add_custom_command(TARGET cnet_plugin_bluetooth POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/run/plugins/com"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:cnet_plugin_bluetooth>"
                "${CMAKE_BINARY_DIR}/run/plugins/com/$<TARGET_FILE_NAME:cnet_plugin_bluetooth>"
        )
    endif()

    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../application/terminal/CMakeLists.txt")
        add_subdirectory(../application/terminal "${CMAKE_BINARY_DIR}/application/terminal")
    endif()

    install(TARGETS cnetd cnet RUNTIME DESTINATION bin)
endif()

add_library(cnet_plugin_gpio_static STATIC devices/macos/plugins/app/gpio/gpio_plugin.c)
target_include_directories(cnet_plugin_gpio_static PUBLIC ${CNET_BACKEND_INCLUDE})
target_compile_definitions(cnet_plugin_gpio_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
target_compile_options(cnet_plugin_gpio_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_plugin_gpio_static PUBLIC ${CNET_SANITIZE_FLAGS})

add_library(cnet_plugin_bluetooth_static STATIC
    devices/macos/plugins/com/bluetooth/bluetooth_plugin.c
    $<$<BOOL:${APPLE}>:devices/macos/plugins/com/bluetooth/ble_macos.m>
)
if(APPLE)
    set_source_files_properties(devices/macos/plugins/com/bluetooth/ble_macos.m PROPERTIES
        COMPILE_OPTIONS "-fobjc-arc;-Wall;-Wextra;-Werror"
    )
endif()
target_include_directories(cnet_plugin_bluetooth_static PUBLIC
    ${CNET_BACKEND_INCLUDE}
    ${CMAKE_CURRENT_SOURCE_DIR}/devices/shared
)
target_compile_definitions(cnet_plugin_bluetooth_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
target_compile_options(cnet_plugin_bluetooth_static PRIVATE $<$<COMPILE_LANGUAGE:C>:${CNET_WARN_FLAGS}> ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_plugin_bluetooth_static PUBLIC ${CNET_SANITIZE_FLAGS})
if(APPLE)
    target_link_libraries(cnet_plugin_bluetooth_static PUBLIC
        ${CNET_COREBLUETOOTH_FRAMEWORK}
        ${CNET_FOUNDATION_FRAMEWORK}
        Threads::Threads
    )
endif()

add_library(cnet_plugin_serial_static STATIC
    devices/macos/plugins/com/serial/serial_plugin.c
    devices/shared/cnet_serial_proto.c
)
target_include_directories(cnet_plugin_serial_static PUBLIC
    ${CNET_BACKEND_INCLUDE}
    ${CMAKE_CURRENT_SOURCE_DIR}/devices/shared
)
target_compile_definitions(cnet_plugin_serial_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
target_compile_options(cnet_plugin_serial_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_plugin_serial_static PUBLIC ${CNET_SANITIZE_FLAGS})
target_link_libraries(cnet_plugin_serial_static PUBLIC Threads::Threads)

# ---- Golden test helper library ----
if(CNET_BUILD_TESTS AND TARGET unity)
    add_library(cnet_golden STATIC
        test/golden/golden.c
    )
    target_include_directories(cnet_golden PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/test/golden
    )
    target_compile_definitions(cnet_golden PRIVATE
        CNET_VECTORS_FILE="${CMAKE_CURRENT_SOURCE_DIR}/test/golden/vectors.txt"
    )
    target_compile_options(cnet_golden PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_golden PUBLIC ${CNET_SANITIZE_FLAGS})

    function(cnet_add_unit_test TEST_NAME SRC_FILE)
        set(_tgt "cnet_test_${TEST_NAME}")
        add_executable(${_tgt} ${SRC_FILE})
        target_include_directories(${_tgt} PRIVATE ${CNET_BACKEND_INCLUDE})
        target_compile_definitions(${_tgt} PRIVATE ${CNET_PROFILE_DEF})
        target_compile_options(${_tgt} PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
        target_link_options(${_tgt} PRIVATE ${CNET_SANITIZE_FLAGS})
        target_link_libraries(${_tgt} PRIVATE cnet_core unity cnet_golden)
        add_test(NAME "T-${TEST_NAME}" COMMAND ${_tgt})
    endfunction()

    function(cnet_add_sim_test TEST_NAME SRC_FILE)
        set(_tgt "cnet_test_${TEST_NAME}")
        add_executable(${_tgt} ${SRC_FILE})
        target_include_directories(${_tgt} PRIVATE ${CNET_BACKEND_INCLUDE} ${CNET_SIM_INCLUDE})
        target_compile_definitions(${_tgt} PRIVATE ${CNET_PROFILE_DEF})
        target_compile_options(${_tgt} PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
        target_link_options(${_tgt} PRIVATE ${CNET_SANITIZE_FLAGS})
        target_link_libraries(${_tgt} PRIVATE cnet_sim unity cnet_golden)
        add_test(NAME "T-${TEST_NAME}" COMMAND ${_tgt})
    endfunction()

    cnet_add_unit_test(scaffold test/unit/test_scaffold.c)
    cnet_add_unit_test(cbor test/unit/test_cbor.c)
    cnet_add_unit_test(frame test/unit/test_frame.c)
    cnet_add_unit_test(sig test/unit/test_sig.c)
    cnet_add_unit_test(crypto test/unit/test_crypto.c)
    cnet_add_unit_test(pool test/unit/test_pool.c)
    cnet_add_unit_test(pal test/unit/test_pal.c)
    cnet_add_sim_test(sim_link test/unit/test_sim_link.c)
    cnet_add_unit_test(wire test/unit/test_wire.c)
    cnet_add_unit_test(abil test/unit/test_abil.c)
    cnet_add_sim_test(timer test/unit/test_timer.c)
    cnet_add_sim_test(core test/unit/test_core.c)
    target_link_libraries(cnet_test_core PRIVATE cnet_plugin_testfix_static)
    cnet_add_unit_test(host_threads test/unit/test_host_threads.c)
    cnet_add_sim_test(hs test/unit/test_hs.c)
    target_link_libraries(cnet_test_hs PRIVATE cnet_plugin_testfix_static)
    cnet_add_sim_test(multipath test/unit/test_multipath.c)
    target_link_libraries(cnet_test_multipath PRIVATE cnet_plugin_testfix_static)
    cnet_add_sim_test(dispatch test/unit/test_dispatch.c)
    target_link_libraries(cnet_test_dispatch PRIVATE cnet_plugin_testfix_static)
    if(CNET_PROFILE STREQUAL "FULL")
        cnet_add_sim_test(dyn_plugin test/unit/test_dyn_plugin.c)
        add_dependencies(cnet_test_dyn_plugin cnet_plugin_testfix cnet_plugin_wifi)
        target_compile_definitions(cnet_test_dyn_plugin PRIVATE
            CNET_TESTFIX_MODULE_PATH="$<TARGET_FILE:cnet_plugin_testfix>"
            CNET_WIFI_MODULE_PATH="$<TARGET_FILE:cnet_plugin_wifi>"
        )
    endif()
    cnet_add_unit_test(wifi test/unit/test_wifi.c)
    target_link_libraries(cnet_test_wifi PRIVATE cnet_plugin_wifi_static)
    cnet_add_unit_test(serial test/unit/test_serial.c)
    target_include_directories(cnet_test_serial PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/devices/shared)
    target_link_libraries(cnet_test_serial PRIVATE cnet_plugin_serial_static cnet_plugin_gpio_static)
    cnet_add_sim_test(safety test/sim/test_safety.c)
    target_link_libraries(cnet_test_safety PRIVATE cnet_plugin_gpio_static cnet_plugin_bluetooth_static)
    if(CNET_PROFILE STREQUAL "FULL")
        cnet_add_unit_test(control test/unit/test_control.c)
        target_sources(cnet_test_control PRIVATE devices/macos/backend/cnetd/cnetd_cfg.c devices/macos/backend/libcnet/libcnet.c)
        add_dependencies(cnet_test_control cnetd cnet cnet_plugin_testfix)
        target_compile_definitions(cnet_test_control PRIVATE
            CNET_CNETD_BIN="$<TARGET_FILE:cnetd>"
            CNET_CLI_BIN="$<TARGET_FILE:cnet>"
            CNET_TESTFIX_MODULE_PATH="$<TARGET_FILE:cnet_plugin_testfix>"
        )
        cnet_add_sim_test(fs test/unit/test_fs.c)
        target_link_libraries(cnet_test_fs PRIVATE cnet_plugin_fs_static)

        if(TARGET cnet_terminal)
            cnet_add_unit_test(terminal test/unit/test_terminal.c)
            add_dependencies(cnet_test_terminal cnetd cnet_terminal cnet_plugin_gpio)
            target_include_directories(cnet_test_terminal PRIVATE
                ${CMAKE_CURRENT_SOURCE_DIR}/../application/terminal
            )
            target_link_libraries(cnet_test_terminal PRIVATE cnet_terminal_backend)
            target_compile_definitions(cnet_test_terminal PRIVATE
                CNET_CNETD_BIN="$<TARGET_FILE:cnetd>"
                CNET_TERMINAL_BIN="$<TARGET_FILE:cnet_terminal>"
                CNET_GPIO_MODULE_PATH="$<TARGET_FILE:cnet_plugin_gpio>"
            )
        endif()
    endif()
endif()

if(CNET_BUILD_FUZZ)
    function(cnet_add_fuzz_target TARGET_NAME SRC_FILE)
        add_executable(${TARGET_NAME} ${SRC_FILE})
        target_include_directories(${TARGET_NAME} PRIVATE ${CNET_BACKEND_INCLUDE})
        target_compile_definitions(${TARGET_NAME} PRIVATE ${CNET_PROFILE_DEF})
        target_compile_options(${TARGET_NAME} PRIVATE ${CNET_WARN_FLAGS} -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
        target_link_options(${TARGET_NAME} PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_libraries(${TARGET_NAME} PRIVATE cnet_core)
    endfunction()

    cnet_add_fuzz_target(fuzz_cbor test/fuzz/fuzz_cbor.c)
    cnet_add_fuzz_target(fuzz_frame_rx test/fuzz/fuzz_frame_rx.c)
    cnet_add_fuzz_target(fuzz_sig_check test/fuzz/fuzz_sig_check.c)
    cnet_add_fuzz_target(fuzz_wire_dec test/fuzz/fuzz_wire_dec.c)

    add_executable(fuzz_session_rx test/fuzz/fuzz_session_rx.c)
    target_include_directories(fuzz_session_rx PRIVATE
        ${CNET_BACKEND_INCLUDE}
        ${CNET_SIM_INCLUDE}
    )
    target_compile_definitions(fuzz_session_rx PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(fuzz_session_rx PRIVATE ${CNET_WARN_FLAGS} -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
    target_link_options(fuzz_session_rx PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(fuzz_session_rx PRIVATE cnet_sim)

    if(CNET_PROFILE STREQUAL "FULL")
        add_executable(fuzz_control
            test/fuzz/fuzz_control.c
            devices/macos/backend/cnetd/cnetd_ctrl.c
            devices/macos/backend/cnetd/cnetd_cfg.c
            devices/macos/backend/libcnet/libcnet.c
        )
        target_include_directories(fuzz_control PRIVATE
            ${CNET_BACKEND_INCLUDE}
            ${CMAKE_CURRENT_SOURCE_DIR}/devices/macos/backend/cnetd
        )
        target_compile_definitions(fuzz_control PRIVATE ${CNET_PROFILE_DEF})
        target_compile_options(fuzz_control PRIVATE ${CNET_WARN_FLAGS} -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
        target_link_options(fuzz_control PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_libraries(fuzz_control PRIVATE cnet_core Threads::Threads)
    endif()
endif()
