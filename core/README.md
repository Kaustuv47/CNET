# CNET Core (`core`)

Platform-independent C11 implementation of the CNET protocol core, codecs, session/multipath state machine, and deterministic simulation PAL (`pal_sim/`). It has zero POSIX, macOS, ESP-IDF, plugin, or UI dependencies.

## Single Source of Truth

- [sources.cmake](sources.cmake) declares `CNET_BACKEND_CODEC_SRCS`, `CNET_BACKEND_CORE_SRCS`, `CNET_BACKEND_SIM_PAL_SRCS`, and include dirs for CMake and ESP-IDF consumers (`daemon/CMakeLists.txt`, `daemon/ESP32-D0WD-V3/cnet-core/CMakeLists.txt`, and `application/terminal/CMakeLists.txt`).
- Consumers supply:
  - `mbedcrypto` / `mbedtls` (`gcm.h`, `md.h`, `platform_util.h`, `sha256.h` used by `src/crypto/crypto_mbedtls.c`)
  - A platform implementation of `include/cnet/cnet_pal.h` (e.g., `pal_posix.c`, `pal_esp_idf.c`, or the built-in `pal_sim/pal_sim.c`)

## Standalone Build

```sh
cmake -S core -B build/core -G Ninja -DCNET_PROFILE=FULL
cmake --build build/core -j
```

Pass `-DCNET_PROFILE=LITE` to verify the embedded profile.
