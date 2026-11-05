#ifndef CHECKSUM_H
#define CHECKSUM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief checksum or crc of a MESSAGE buffer
 * @param input_str Pointer to input buffer stream
 * @param num_bytes Size of input buffer to be calculated
 * @return checksum value of 4 bytes
 */
uint32_t CalculateChecksum(const uint8_t *input_str, const uint64_t num_bytes);

#ifdef __cplusplus
}
#endif

#endif // CHECKSUM_H
