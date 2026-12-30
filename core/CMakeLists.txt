cmake_minimum_required(VERSION 3.20)

include("${CMAKE_CURRENT_SOURCE_DIR}/sources.cmake")

set(_CNET_BACKEND_STANDALONE OFF)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    set(_CNET_BACKEND_STANDALONE ON)
    project(cnet_backend C)
    set(CMAKE_C_STANDARD 11)
    set(CMAKE_C_STANDARD_REQUIRED ON)
    set(CMAKE_C_EXTENSIONS OFF)

    option(CNET_SANITIZE "Enable ASan + UBSan on backend targets" OFF)
    option(CNET_TSAN "Enable ThreadSanitizer (disables ASan/UBSan)" OFF)
    set(CNET_PROFILE "FULL" CACHE STRING "CNET build profile: FULL or LITE")
    set_property(CACHE CNET_PROFILE PROPERTY STRINGS FULL LITE)
    if(NOT CNET_PROFILE STREQUAL "FULL" AND NOT CNET_PROFILE STREQUAL "LITE")
        message(FATAL_ERROR "CNET_PROFILE must be FULL or LITE (got '${CNET_PROFILE}')")
    endif()

    set(CNET_PROFILE_DEF "CNET_PROFILE_${CNET_PROFILE}")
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
    elseif(CNET_SANITIZE)
        list(APPEND CNET_SANITIZE_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer -g)
    endif()

    if(NOT TARGET mbedcrypto AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../third_party/mbedtls/CMakeLists.txt")
        set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
        set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
        set(DISABLE_PACKAGE_CONFIG_AND_INSTALL ON CACHE BOOL "" FORCE)
        add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../third_party/mbedtls" "${CMAKE_BINARY_DIR}/mbedtls" EXCLUDE_FROM_ALL)
        if(TARGET mbedcrypto)
            target_compile_options(mbedcrypto PRIVATE -w)
        endif()
    endif()
endif()

# Zero-crypto, zero-PAL codec library shared by libcnet, terminal, and host tools.
add_library(cnet_backend_codecs STATIC ${CNET_BACKEND_CODEC_SRCS})
set_target_properties(cnet_backend_codecs PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(cnet_backend_codecs PUBLIC "${CNET_BACKEND_INCLUDE_DIR}")
target_compile_definitions(cnet_backend_codecs PUBLIC ${CNET_PROFILE_DEF})
target_compile_options(cnet_backend_codecs PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
target_link_options(cnet_backend_codecs PUBLIC ${CNET_SANITIZE_FLAGS})

if(_CNET_BACKEND_STANDALONE)
    # In standalone builds, verify the full protocol core compiles with the built-in sim PAL.
    add_library(cnet_backend_sim STATIC
        ${CNET_BACKEND_CORE_SRCS}
        ${CNET_BACKEND_SIM_PAL_SRCS}
    )
    target_include_directories(cnet_backend_sim PUBLIC
        "${CNET_BACKEND_INCLUDE_DIR}"
        "${CNET_BACKEND_SIM_INCLUDE_DIR}"
    )
    target_compile_definitions(cnet_backend_sim PUBLIC ${CNET_PROFILE_DEF})
    target_compile_options(cnet_backend_sim PRIVATE ${CNET_WARN_FLAGS} ${CNET_SANITIZE_FLAGS})
    target_link_options(cnet_backend_sim PUBLIC ${CNET_SANITIZE_FLAGS})
    target_link_libraries(cnet_backend_sim PUBLIC ${CMAKE_DL_LIBS})
    if(TARGET mbedcrypto)
        target_link_libraries(cnet_backend_sim PUBLIC mbedcrypto)
    endif()
endif()
