#include "Checksum.h"

#include <stddef.h>
#include <stdint.h>

#ifndef CRC_POLY
#define CRC_POLY 0x04C11DB7
#endif

#ifndef IGNORE_MSG_BYTE_POS
#define IGNORE_MSG_BYTE_POS 13U
#endif
#ifndef IGNORE_MSG_BYTE_LEN
#define IGNORE_MSG_BYTE_LEN 9U
#endif

static uint32_t crc_poly = CRC_POLY;
static uint32_t crc_tab[256];
static uint8_t crc_tab_init = 0U;
static uint16_t ignore_byte_pos = IGNORE_MSG_BYTE_POS;
static uint16_t ignore_byte_len = IGNORE_MSG_BYTE_LEN;

static void crc_init(void) {
  uint32_t poly = crc_poly;

  for (int i = 0; i < 256; i++) {
    uint32_t crc = (uint32_t)(i << 24);
    for (int j = 0; j < 8; j++) {
      crc = (crc & 0x80000000U) ? (crc << 1) ^ poly : (crc << 1);
    }
    crc_tab[i] = crc;
  }

  crc_tab_init = 1U;
}

uint32_t CalculateChecksum(const uint8_t *input_str, const uint64_t num_bytes) {
  if (crc_tab_init == 0U) {
    crc_init();
  }

  uint32_t crc = 0;
  const uint8_t *ptr = input_str;

  if (ptr != NULL) {
    for (size_t i = 0; i < num_bytes; i++) {
      uint32_t c = (uint32_t)*ptr;
      if (i >= (size_t)(ignore_byte_pos - 1) &&
          i < (size_t)(ignore_byte_pos - 1 + ignore_byte_len)) {
        c = 0x00;
      }
      crc = (crc << 8) ^ crc_tab[(crc >> 24) ^ (c & 0xFF)];
      ptr++;
    }
  }
  for (uint64_t t = num_bytes; t > 0; t >>= 8) {
    crc = (crc << 8) ^ crc_tab[(crc >> 24) ^ (uint32_t)(t & 0xFF)];
  }
  return ~crc;
}
