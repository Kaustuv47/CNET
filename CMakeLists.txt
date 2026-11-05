cmake_minimum_required(VERSION 3.20)
project(CNET C)

set(CMAKE_C_STANDARD 23)

include_directories(protocols/inc)

set(CNET_CORE_SOURCES
    protocols/src/udp.c
    protocols/inc/udp.h
    protocols/src/protocol.c
    protocols/inc/protocol.h
    protocols/src/Checksum.c
    protocols/inc/Checksum.h
    protocols/src/cnet_ipc.c
    protocols/inc/cnet_ipc.h
    protocols/src/cnet_registry.c
    protocols/inc/cnet_registry.h
    protocols/src/cnet_dedup.c
    protocols/inc/cnet_dedup.h
    protocols/src/cnet_fs.c
    protocols/inc/cnet_fs.h
)

# ── Main Executable ──────────────────────────────────────────
add_executable(CNET main.c ${CNET_CORE_SOURCES})

# ── Test Executables ─────────────────────────────────────────
enable_testing()

add_executable(test_protocol tests/test_protocol.c ${CNET_CORE_SOURCES})
add_test(NAME test_protocol COMMAND test_protocol)

add_executable(test_udp tests/test_udp.c ${CNET_CORE_SOURCES})
add_test(NAME test_udp COMMAND test_udp)

add_executable(test_ipc tests/test_ipc.c ${CNET_CORE_SOURCES})
add_test(NAME test_ipc COMMAND test_ipc)

add_executable(test_registry tests/test_registry.c ${CNET_CORE_SOURCES})
add_test(NAME test_registry COMMAND test_registry)

add_executable(test_dedup tests/test_dedup.c ${CNET_CORE_SOURCES})
add_test(NAME test_dedup COMMAND test_dedup)

add_executable(test_fs tests/test_fs.c ${CNET_CORE_SOURCES})
add_test(NAME test_fs COMMAND test_fs)

