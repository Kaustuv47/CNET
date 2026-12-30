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
set(_MONO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/..")
include(${_MONO_ROOT}/cmake/gen_static_plugins.cmake)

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
set(CNET_BACKEND_INCLUDE "${_MONO_ROOT}/core/include")
set(CNET_SIM_INCLUDE "${_MONO_ROOT}/core/pal_sim")

# ---- Third-party: Unity (tests) ----
if(CNET_BUILD_TESTS AND EXISTS "${_MONO_ROOT}/third_party/unity/src/unity.c")
    add_library(unity STATIC
        ${_MONO_ROOT}/third_party/unity/src/unity.c
    )
    target_include_directories(unity PUBLIC
        ${_MONO_ROOT}/third_party/unity/src
    )
    target_compile_definitions(unity PUBLIC
        UNITY_INCLUDE_FLOAT
        UNITY_INCLUDE_DOUBLE
    )
    target_compile_options(unity PRIVATE -w)
    set_target_properties(unity PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/third_party")
endif()

# ---- Third-party: mbedTLS (if vendored) ----
if(EXISTS "${_MONO_ROOT}/third_party/mbedtls/CMakeLists.txt")
    set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(DISABLE_PACKAGE_CONFIG_AND_INSTALL ON CACHE BOOL "" FORCE)
    add_subdirectory("${_MONO_ROOT}/third_party/mbedtls" "${CMAKE_BINARY_DIR}/third_party/mbedtls" EXCLUDE_FROM_ALL)
    if(TARGET mbedcrypto)
        target_compile_options(mbedcrypto PRIVATE -w)
    endif()
endif()

find_package(Threads REQUIRED)

# ---- Common Backend Core Library ----
include(${_MONO_ROOT}/core/sources.cmake)
add_subdirectory("${_MONO_ROOT}/core" "${CMAKE_BINARY_DIR}/core")
set(CNET_CORE_COMMON_SOURCES ${CNET_BACKEND_CORE_SRCS})

set(CNET_MACOS_PAL_SOURCES
    macos/pal/pal_posix.c
)
set(CNET_SIM_PAL_SOURCES ${CNET_BACKEND_SIM_PAL_SRCS})
if(CNET_PROFILE STREQUAL "FULL")
    list(APPEND CNET_MACOS_PAL_SOURCES macos/pal/pal_posix_dl.c)
    list(APPEND CNET_SIM_PAL_SOURCES macos/pal/pal_posix_dl.c)
endif()

add_library(cnet_core STATIC
    ${CNET_CORE_COMMON_SOURCES}
    ${CNET_MACOS_PAL_SOURCES}
)
set_target_properties(cnet_core PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/daemon")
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
set_target_properties(cnet_sim PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/core")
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
set(CNET_OUT_DAEMON "${CMAKE_BINARY_DIR}/daemon")
set(CNET_OUT_PLUG_COM "${CMAKE_BINARY_DIR}/plugins/com")
set(CNET_OUT_PLUG_APP "${CMAKE_BINARY_DIR}/plugins/app")
set(CNET_OUT_TEST "${CMAKE_BINARY_DIR}/test")
set(CNET_OUT_FUZZ "${CMAKE_BINARY_DIR}/test/fuzz")

add_library(cnet_plugin_testfix_static STATIC ../plugins/macos/app/testfix/testfix.c)
set_target_properties(cnet_plugin_testfix_static PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_APP}")
target_include_directories(cnet_plugin_testfix_static PUBLIC
    ${CNET_BACKEND_INCLUDE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../plugins/macos/app/testfix
)
target_compile_definitions(cnet_plugin_testfix_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
target_compile_options(cnet_plugin_testfix_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_plugin_testfix_static PUBLIC ${CNET_SANITIZE_FLAGS})

if(CNET_PROFILE STREQUAL "FULL")
    add_library(cnet_plugin_testfix MODULE ../plugins/macos/app/testfix/testfix.c)
    set_target_properties(cnet_plugin_testfix PROPERTIES
        PREFIX ""
        OUTPUT_NAME "cnet_testfix"
        LIBRARY_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_APP}"
    )
    target_include_directories(cnet_plugin_testfix PRIVATE ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(cnet_plugin_testfix PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_testfix PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_testfix PRIVATE ${CNET_SANITIZE_FLAGS})
endif()

add_library(cnet_plugin_wifi_static STATIC
    ../plugins/macos/com/wifi/wifi_plugin.c
    ../plugins/macos/com/wifi/wifi_tcp.c
    ../plugins/macos/com/wifi/wifi_mdns_macos.c
)
set_target_properties(cnet_plugin_wifi_static PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_COM}")
target_include_directories(cnet_plugin_wifi_static PUBLIC
    ${CNET_BACKEND_INCLUDE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../plugins/macos/com/wifi
)
target_compile_definitions(cnet_plugin_wifi_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
target_compile_options(cnet_plugin_wifi_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_plugin_wifi_static PUBLIC ${CNET_SANITIZE_FLAGS})
target_link_libraries(cnet_plugin_wifi_static PUBLIC Threads::Threads)

if(CNET_PROFILE STREQUAL "FULL")
    add_library(cnet_plugin_wifi MODULE
        ../plugins/macos/com/wifi/wifi_plugin.c
        ../plugins/macos/com/wifi/wifi_tcp.c
        ../plugins/macos/com/wifi/wifi_mdns_macos.c
    )
    set_target_properties(cnet_plugin_wifi PROPERTIES
        PREFIX ""
        OUTPUT_NAME "cnet_wifi"
        LIBRARY_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_COM}"
    )
    target_include_directories(cnet_plugin_wifi PRIVATE
        ${CNET_BACKEND_INCLUDE}
        ${CMAKE_CURRENT_SOURCE_DIR}/../plugins/macos/com/wifi
    )
    target_compile_definitions(cnet_plugin_wifi PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_wifi PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_wifi PRIVATE ${CNET_SANITIZE_FLAGS})
    target_link_libraries(cnet_plugin_wifi PRIVATE Threads::Threads)

    add_library(cnet_plugin_serial MODULE
        ../plugins/macos/com/serial/serial_plugin.c
        ../plugins/shared/cnet_serial_proto.c
    )
    set_target_properties(cnet_plugin_serial PROPERTIES
        PREFIX ""
        OUTPUT_NAME "cnet_serial"
        LIBRARY_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_COM}"
    )
    target_include_directories(cnet_plugin_serial PRIVATE
        ${CNET_BACKEND_INCLUDE}
        ${CMAKE_CURRENT_SOURCE_DIR}/../plugins/shared
    )
    target_compile_definitions(cnet_plugin_serial PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_serial PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_serial PRIVATE ${CNET_SANITIZE_FLAGS})
    target_link_libraries(cnet_plugin_serial PRIVATE Threads::Threads)

    # ---- macOS SDK (libcnet static + shared) & tools (cnetd, cnet) ----
    add_library(libcnet_static STATIC
        macos/libcnet/libcnet.c
    )
    set_target_properties(libcnet_static PROPERTIES OUTPUT_NAME "cnet" ARCHIVE_OUTPUT_DIRECTORY "${CNET_OUT_DAEMON}")
    target_include_directories(libcnet_static PUBLIC ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(libcnet_static PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(libcnet_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(libcnet_static PUBLIC ${CNET_SANITIZE_FLAGS})
    target_link_libraries(libcnet_static PUBLIC cnet_backend_codecs)

    add_library(libcnet SHARED
        macos/libcnet/libcnet.c
    )
    set_target_properties(libcnet PROPERTIES OUTPUT_NAME "cnet" LIBRARY_OUTPUT_DIRECTORY "${CNET_OUT_DAEMON}")
    target_include_directories(libcnet PUBLIC ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(libcnet PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(libcnet PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(libcnet PUBLIC ${CNET_SANITIZE_FLAGS})
    target_link_libraries(libcnet PRIVATE cnet_backend_codecs)

    add_executable(cnetd
        macos/cnetd/cnetd_main.c
        macos/cnetd/cnetd_ctrl.c
        macos/cnetd/cnetd_cfg.c
    )
    set_target_properties(cnetd PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CNET_OUT_DAEMON}")
    target_include_directories(cnetd PRIVATE
        ${CNET_BACKEND_INCLUDE}
        ${CMAKE_CURRENT_SOURCE_DIR}/macos/cnetd
    )
    target_compile_definitions(cnetd PRIVATE ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
    target_compile_options(cnetd PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnetd PRIVATE ${CNET_SANITIZE_FLAGS})
    if(APPLE)
        target_link_options(cnetd PRIVATE
            "LINKER:-sectcreate,__TEXT,__info_plist,${CMAKE_CURRENT_SOURCE_DIR}/macos/cnetd/Info.plist"
        )
    endif()
    target_link_libraries(cnetd PRIVATE cnet_core cnet_plugin_wifi_static cnet_plugin_serial_static Threads::Threads)

    add_executable(cnet
        macos/cnet-cli/cnet_cli.c
    )
    set_target_properties(cnet PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CNET_OUT_DAEMON}")
    target_include_directories(cnet PRIVATE ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(cnet PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet PRIVATE ${CNET_SANITIZE_FLAGS})
    target_link_libraries(cnet PRIVATE libcnet_static)

    # ---- fs plugin (FULL) ----
    add_library(cnet_plugin_fs_static STATIC ../plugins/macos/app/fs/fs_plugin.c)
    set_target_properties(cnet_plugin_fs_static PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_APP}")
    target_include_directories(cnet_plugin_fs_static PUBLIC ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(cnet_plugin_fs_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
    target_compile_options(cnet_plugin_fs_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_fs_static PUBLIC ${CNET_SANITIZE_FLAGS})

    add_library(cnet_plugin_fs MODULE ../plugins/macos/app/fs/fs_plugin.c)
    set_target_properties(cnet_plugin_fs PROPERTIES PREFIX "" OUTPUT_NAME "cnet_fs" LIBRARY_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_APP}")
    target_include_directories(cnet_plugin_fs PRIVATE ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(cnet_plugin_fs PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_fs PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_fs PRIVATE ${CNET_SANITIZE_FLAGS})

    add_library(cnet_plugin_gpio MODULE ../plugins/macos/app/gpio/gpio_plugin.c)
    set_target_properties(cnet_plugin_gpio PROPERTIES PREFIX "" OUTPUT_NAME "cnet_gpio" LIBRARY_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_APP}")
    target_include_directories(cnet_plugin_gpio PRIVATE ${CNET_BACKEND_INCLUDE})
    target_compile_definitions(cnet_plugin_gpio PRIVATE ${CNET_PROFILE_DEF})
    target_compile_options(cnet_plugin_gpio PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_plugin_gpio PRIVATE ${CNET_SANITIZE_FLAGS})

    if(APPLE)
        set(CNET_BT_MAC_SRCS ../plugins/macos/com/bluetooth/ble_macos.m)
        set_source_files_properties(${CNET_BT_MAC_SRCS} PROPERTIES
            COMPILE_OPTIONS "-fobjc-arc;-Wall;-Wextra;-Werror"
        )
    else()
        set(CNET_BT_MAC_SRCS)
    endif()

    add_library(cnet_plugin_bluetooth MODULE
        ../plugins/macos/com/bluetooth/bluetooth_plugin.c
        ${CNET_BT_MAC_SRCS}
    )
    set_target_properties(cnet_plugin_bluetooth PROPERTIES PREFIX "" OUTPUT_NAME "cnet_bluetooth" LIBRARY_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_COM}")
    target_include_directories(cnet_plugin_bluetooth PRIVATE
        ${CNET_BACKEND_INCLUDE}
        ${CMAKE_CURRENT_SOURCE_DIR}/../plugins/shared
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

add_library(cnet_plugin_gpio_static STATIC ../plugins/macos/app/gpio/gpio_plugin.c)
set_target_properties(cnet_plugin_gpio_static PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_APP}")
target_include_directories(cnet_plugin_gpio_static PUBLIC ${CNET_BACKEND_INCLUDE})
target_compile_definitions(cnet_plugin_gpio_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
target_compile_options(cnet_plugin_gpio_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_plugin_gpio_static PUBLIC ${CNET_SANITIZE_FLAGS})

add_library(cnet_plugin_bluetooth_static STATIC
    ../plugins/macos/com/bluetooth/bluetooth_plugin.c
    $<$<BOOL:${APPLE}>:../plugins/macos/com/bluetooth/ble_macos.m>
)
set_target_properties(cnet_plugin_bluetooth_static PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_COM}")
if(APPLE)
    set_source_files_properties(../plugins/macos/com/bluetooth/ble_macos.m PROPERTIES
        COMPILE_OPTIONS "-fobjc-arc;-Wall;-Wextra;-Werror"
    )
endif()
target_include_directories(cnet_plugin_bluetooth_static PUBLIC
    ${CNET_BACKEND_INCLUDE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../plugins/shared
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
    ../plugins/macos/com/serial/serial_plugin.c
    ../plugins/shared/cnet_serial_proto.c
)
set_target_properties(cnet_plugin_serial_static PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CNET_OUT_PLUG_COM}")
target_include_directories(cnet_plugin_serial_static PUBLIC
    ${CNET_BACKEND_INCLUDE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../plugins/shared
)
target_compile_definitions(cnet_plugin_serial_static PUBLIC ${CNET_PROFILE_DEF} CNET_BUILD_STATIC)
target_compile_options(cnet_plugin_serial_static PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_plugin_serial_static PUBLIC ${CNET_SANITIZE_FLAGS})
target_link_libraries(cnet_plugin_serial_static PUBLIC Threads::Threads)

# ---- Golden test helper library ----
if(CNET_BUILD_TESTS AND TARGET unity)
    add_library(cnet_golden STATIC
        ${_MONO_ROOT}/test/golden/golden.c
    )
    set_target_properties(cnet_golden PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CNET_OUT_TEST}")
    target_include_directories(cnet_golden PUBLIC
        ${_MONO_ROOT}/test/golden
    )
    target_compile_definitions(cnet_golden PRIVATE
        CNET_VECTORS_FILE="${_MONO_ROOT}/test/golden/vectors.txt"
    )
    target_compile_options(cnet_golden PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_golden PUBLIC ${CNET_SANITIZE_FLAGS})

    function(cnet_add_unit_test TEST_NAME SRC_FILE)
        set(_tgt "cnet_test_${TEST_NAME}")
        add_executable(${_tgt} ${SRC_FILE})
        set_target_properties(${_tgt} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CNET_OUT_TEST}")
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
        set_target_properties(${_tgt} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CNET_OUT_TEST}")
        target_include_directories(${_tgt} PRIVATE ${CNET_BACKEND_INCLUDE} ${CNET_SIM_INCLUDE})
        target_compile_definitions(${_tgt} PRIVATE ${CNET_PROFILE_DEF})
        target_compile_options(${_tgt} PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
        target_link_options(${_tgt} PRIVATE ${CNET_SANITIZE_FLAGS})
        target_link_libraries(${_tgt} PRIVATE cnet_sim unity cnet_golden)
        add_test(NAME "T-${TEST_NAME}" COMMAND ${_tgt})
    endfunction()

    cnet_add_unit_test(scaffold ${_MONO_ROOT}/test/unit/test_scaffold.c)
    cnet_add_unit_test(cbor ${_MONO_ROOT}/test/unit/test_cbor.c)
    cnet_add_unit_test(frame ${_MONO_ROOT}/test/unit/test_frame.c)
    cnet_add_unit_test(sig ${_MONO_ROOT}/test/unit/test_sig.c)
    cnet_add_unit_test(crypto ${_MONO_ROOT}/test/unit/test_crypto.c)
    cnet_add_unit_test(pool ${_MONO_ROOT}/test/unit/test_pool.c)
    cnet_add_unit_test(pal ${_MONO_ROOT}/test/unit/test_pal.c)
    cnet_add_sim_test(sim_link ${_MONO_ROOT}/test/unit/test_sim_link.c)
    cnet_add_unit_test(wire ${_MONO_ROOT}/test/unit/test_wire.c)
    cnet_add_unit_test(abil ${_MONO_ROOT}/test/unit/test_abil.c)
    cnet_add_sim_test(timer ${_MONO_ROOT}/test/unit/test_timer.c)
    cnet_add_sim_test(core ${_MONO_ROOT}/test/unit/test_core.c)
    target_link_libraries(cnet_test_core PRIVATE cnet_plugin_testfix_static)
    cnet_add_unit_test(host_threads ${_MONO_ROOT}/test/unit/test_host_threads.c)
    cnet_add_sim_test(hs ${_MONO_ROOT}/test/unit/test_hs.c)
    target_link_libraries(cnet_test_hs PRIVATE cnet_plugin_testfix_static)
    cnet_add_sim_test(multipath ${_MONO_ROOT}/test/unit/test_multipath.c)
    target_link_libraries(cnet_test_multipath PRIVATE cnet_plugin_testfix_static)
    cnet_add_sim_test(dispatch ${_MONO_ROOT}/test/unit/test_dispatch.c)
    target_link_libraries(cnet_test_dispatch PRIVATE cnet_plugin_testfix_static)
    if(CNET_PROFILE STREQUAL "FULL")
        cnet_add_sim_test(dyn_plugin ${_MONO_ROOT}/test/unit/test_dyn_plugin.c)
        add_dependencies(cnet_test_dyn_plugin cnet_plugin_testfix cnet_plugin_wifi)
        target_compile_definitions(cnet_test_dyn_plugin PRIVATE
            CNET_TESTFIX_MODULE_PATH="$<TARGET_FILE:cnet_plugin_testfix>"
            CNET_WIFI_MODULE_PATH="$<TARGET_FILE:cnet_plugin_wifi>"
        )
    endif()
    cnet_add_unit_test(wifi ${_MONO_ROOT}/test/unit/test_wifi.c)
    target_link_libraries(cnet_test_wifi PRIVATE cnet_plugin_wifi_static)
    cnet_add_unit_test(serial ${_MONO_ROOT}/test/unit/test_serial.c)
    target_include_directories(cnet_test_serial PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../plugins/shared)
    target_link_libraries(cnet_test_serial PRIVATE cnet_plugin_serial_static cnet_plugin_gpio_static)
    cnet_add_sim_test(safety ${_MONO_ROOT}/test/sim/test_safety.c)
    target_link_libraries(cnet_test_safety PRIVATE cnet_plugin_gpio_static cnet_plugin_bluetooth_static)
    if(CNET_PROFILE STREQUAL "FULL")
        cnet_add_unit_test(control ${_MONO_ROOT}/test/unit/test_control.c)
        target_sources(cnet_test_control PRIVATE macos/cnetd/cnetd_cfg.c macos/libcnet/libcnet.c)
        add_dependencies(cnet_test_control cnetd cnet cnet_plugin_testfix)
        target_compile_definitions(cnet_test_control PRIVATE
            CNET_CNETD_BIN="$<TARGET_FILE:cnetd>"
            CNET_CLI_BIN="$<TARGET_FILE:cnet>"
            CNET_TESTFIX_MODULE_PATH="$<TARGET_FILE:cnet_plugin_testfix>"
        )
        cnet_add_sim_test(fs ${_MONO_ROOT}/test/unit/test_fs.c)
        target_link_libraries(cnet_test_fs PRIVATE cnet_plugin_fs_static)

        if(TARGET cnet_terminal)
            cnet_add_unit_test(terminal ${_MONO_ROOT}/test/unit/test_terminal.c)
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
        set_target_properties(${TARGET_NAME} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CNET_OUT_FUZZ}")
        target_include_directories(${TARGET_NAME} PRIVATE ${CNET_BACKEND_INCLUDE})
        target_compile_definitions(${TARGET_NAME} PRIVATE ${CNET_PROFILE_DEF})
        target_compile_options(${TARGET_NAME} PRIVATE ${CNET_WARN_FLAGS} -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
        target_link_options(${TARGET_NAME} PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_libraries(${TARGET_NAME} PRIVATE cnet_core)
    endfunction()

    cnet_add_fuzz_target(fuzz_cbor ${_MONO_ROOT}/test/fuzz/fuzz_cbor.c)
    cnet_add_fuzz_target(fuzz_frame_rx ${_MONO_ROOT}/test/fuzz/fuzz_frame_rx.c)
    cnet_add_fuzz_target(fuzz_sig_check ${_MONO_ROOT}/test/fuzz/fuzz_sig_check.c)
    cnet_add_fuzz_target(fuzz_wire_dec ${_MONO_ROOT}/test/fuzz/fuzz_wire_dec.c)

    add_executable(fuzz_session_rx ${_MONO_ROOT}/test/fuzz/fuzz_session_rx.c)
    set_target_properties(fuzz_session_rx PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CNET_OUT_FUZZ}")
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
            ${_MONO_ROOT}/test/fuzz/fuzz_control.c
            macos/cnetd/cnetd_ctrl.c
            macos/cnetd/cnetd_cfg.c
            macos/libcnet/libcnet.c
        )
        set_target_properties(fuzz_control PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CNET_OUT_FUZZ}")
        target_include_directories(fuzz_control PRIVATE
            ${CNET_BACKEND_INCLUDE}
            ${CMAKE_CURRENT_SOURCE_DIR}/macos/cnetd
        )
        target_compile_definitions(fuzz_control PRIVATE ${CNET_PROFILE_DEF})
        target_compile_options(fuzz_control PRIVATE ${CNET_WARN_FLAGS} -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
        target_link_options(fuzz_control PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_libraries(fuzz_control PRIVATE cnet_core Threads::Threads)
    endif()
endif()
