# Single source of truth for CNET backend source files and include dirs.
# Safe to include from standard CMake AND ESP-IDF component CMakeLists.txt.

set(CNET_BACKEND_DIR "${CMAKE_CURRENT_LIST_DIR}")
set(CNET_BACKEND_INCLUDE_DIR "${CNET_BACKEND_DIR}/include")
set(CNET_BACKEND_SIM_INCLUDE_DIR "${CNET_BACKEND_DIR}/pal_sim")

set(CNET_BACKEND_CODEC_REL_SRCS
    src/cnet_status.c
    src/cnet_cbor.c
    src/cnet_sig.c
)

set(CNET_BACKEND_CORE_REL_SRCS
    src/cnet_status.c
    src/cnet_pool.c
    src/cnet_cbor.c
    src/cnet_frame.c
    src/cnet_sig.c
    src/cnet_wire.c
    src/cnet_abil.c
    src/cnet_timer.c
    src/cnet_plugin_host.c
    src/cnet_host_impl.c
    src/cnet_core_ability.c
    src/cnet_path_sel.c
    src/cnet_core.c
    src/cnet_session.c
    src/cnet_hs.c
    src/cnet_dispatch.c
    src/crypto/crypto_mbedtls.c
)

set(CNET_BACKEND_SIM_PAL_REL_SRCS
    pal_sim/pal_sim.c
    pal_sim/sim_link.c
)

set(CNET_BACKEND_CODEC_SRCS "")
foreach(_s IN LISTS CNET_BACKEND_CODEC_REL_SRCS)
    list(APPEND CNET_BACKEND_CODEC_SRCS "${CNET_BACKEND_DIR}/${_s}")
endforeach()

set(CNET_BACKEND_CORE_SRCS "")
foreach(_s IN LISTS CNET_BACKEND_CORE_REL_SRCS)
    list(APPEND CNET_BACKEND_CORE_SRCS "${CNET_BACKEND_DIR}/${_s}")
endforeach()

set(CNET_BACKEND_SIM_PAL_SRCS "")
foreach(_s IN LISTS CNET_BACKEND_SIM_PAL_REL_SRCS)
    list(APPEND CNET_BACKEND_SIM_PAL_SRCS "${CNET_BACKEND_DIR}/${_s}")
endforeach()
unset(_s)
