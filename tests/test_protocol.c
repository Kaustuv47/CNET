#include "protocol.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_rnp_header_roundtrip(void) {
  printf("[TEST_PROTOCOL] Running test_rnp_header_roundtrip...\n");
  rnp_header_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.version = RNP_VERSION;
  hdr.msg_type = RNP_TYPE_DATA;
  hdr.flags = RNP_FLAG_ACK_REQ | (2u << RNP_FLAG_PRIORITY_SHIFT);
  rnp_channel_id_set(hdr.channel_id, 0x112233445566ULL);
  hdr.sequence = 10042;
  hdr.payload_len = 512;

  uint8_t buf[RNP_HEADER_SIZE];
  size_t encoded = rnp_header_encode(&hdr, buf, sizeof(buf));
  assert(encoded == RNP_HEADER_SIZE);

  rnp_header_t dec;
  memset(&dec, 0, sizeof(dec));
  int rc = rnp_header_decode(buf, sizeof(buf), &dec);
  assert(rc == RNET_OK);
  assert(dec.magic == RNP_MAGIC);
  assert(dec.version == RNP_VERSION);
  assert(dec.msg_type == RNP_TYPE_DATA);
  assert(dec.flags == hdr.flags);
  assert(rnp_channel_id_get(dec.channel_id) == 0x112233445566ULL);
  assert(dec.sequence == 10042);
  assert(dec.payload_len == 512);
  printf("[TEST_PROTOCOL] test_rnp_header_roundtrip PASSED\n");
}

static void test_rnp_all_message_types(void) {
  printf("[TEST_PROTOCOL] Running test_rnp_all_message_types...\n");
  for (uint8_t t = 0; t <= 0x0F; t++) {
    rnp_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = RNP_VERSION;
    hdr.msg_type = t;
    hdr.flags = 0;
    rnp_channel_id_set(hdr.channel_id, t);
    hdr.sequence = t * 10;
    hdr.payload_len = t * 4;

    uint8_t buf[RNP_HEADER_SIZE];
    size_t enc = rnp_header_encode(&hdr, buf, sizeof(buf));
    assert(enc == RNP_HEADER_SIZE);

    rnp_header_t dec;
    int rc = rnp_header_decode(buf, sizeof(buf), &dec);
    assert(rc == RNET_OK);
    assert(dec.msg_type == t);
    assert(dec.version == RNP_VERSION);
  }
  printf("[TEST_PROTOCOL] test_rnp_all_message_types PASSED\n");
}

static void test_rnp_flags_and_priorities(void) {
  printf("[TEST_PROTOCOL] Running test_rnp_flags_and_priorities...\n");
  uint8_t flags_to_test[] = {
      RNP_FLAG_ENCRYPTED,
      RNP_FLAG_COMPRESSED,
      RNP_FLAG_FRAGMENT,
      RNP_FLAG_ACK_REQ,
      RNP_FLAG_ENCRYPTED | RNP_FLAG_ACK_REQ,
      RNP_FLAG_COMPRESSED | RNP_FLAG_FRAGMENT | (3u << RNP_FLAG_PRIORITY_SHIFT)
  };

  for (size_t i = 0; i < sizeof(flags_to_test) / sizeof(flags_to_test[0]); i++) {
    rnp_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = RNP_VERSION;
    hdr.msg_type = RNP_TYPE_CONTROL;
    hdr.flags = flags_to_test[i];
    hdr.sequence = 1;
    hdr.payload_len = 0;

    uint8_t buf[RNP_HEADER_SIZE];
    assert(rnp_header_encode(&hdr, buf, sizeof(buf)) == RNP_HEADER_SIZE);

    rnp_header_t dec;
    assert(rnp_header_decode(buf, sizeof(buf), &dec) == RNET_OK);
    assert(dec.flags == flags_to_test[i]);
  }
  printf("[TEST_PROTOCOL] test_rnp_flags_and_priorities PASSED\n");
}

static void test_rnp_channel_id_edges(void) {
  printf("[TEST_PROTOCOL] Running test_rnp_channel_id_edges...\n");
  uint64_t ids[] = {0ULL, 1ULL, 0x123456ULL, 0xFFFFFFFFFFFFULL};
  for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
    uint8_t ch[6];
    rnp_channel_id_set(ch, ids[i]);
    uint64_t recovered = rnp_channel_id_get(ch);
    assert(recovered == ids[i]);
  }
  printf("[TEST_PROTOCOL] test_rnp_channel_id_edges PASSED\n");
}

static void test_rnp_corrupt_and_invalid_headers(void) {
  printf("[TEST_PROTOCOL] Running test_rnp_corrupt_and_invalid_headers...\n");
  rnp_header_t hdr = {
      .magic = RNP_MAGIC,
      .version = RNP_VERSION,
      .msg_type = RNP_TYPE_DATA,
      .flags = 0,
      .channel_id = {0},
      .sequence = 1,
      .payload_len = 10
  };

  uint8_t buf[RNP_HEADER_SIZE];
  assert(rnp_header_encode(&hdr, buf, sizeof(buf)) == RNP_HEADER_SIZE);

  rnp_header_t dec;

  /* 1. Bad magic */
  buf[0] = 0x00;
  assert(rnp_header_decode(buf, sizeof(buf), &dec) == RNET_ERR_PROTO);

  /* Restore magic, test bad version */
  rnp_header_encode(&hdr, buf, sizeof(buf));
  buf[4] = 0x21; /* Version 2, type 1 */
  assert(rnp_header_decode(buf, sizeof(buf), &dec) == RNET_ERR_PROTO);

  /* 2. Buffer too small */
  assert(rnp_header_decode(buf, RNP_HEADER_SIZE - 1, &dec) == RNET_ERR_PROTO);
  assert(rnp_header_encode(&hdr, buf, RNP_HEADER_SIZE - 1) == 0);

  /* 3. NULL pointers */
  assert(rnp_header_decode(NULL, sizeof(buf), &dec) == RNET_ERR_PARAM);
  assert(rnp_header_decode(buf, sizeof(buf), NULL) == RNET_ERR_PARAM);
  assert(rnp_header_encode(NULL, buf, sizeof(buf)) == 0);
  assert(rnp_header_encode(&hdr, NULL, sizeof(buf)) == 0);

  printf("[TEST_PROTOCOL] test_rnp_corrupt_and_invalid_headers PASSED\n");
}

static void test_rnp_frame_encode_decode(void) {
  printf("[TEST_PROTOCOL] Running test_rnp_frame_encode_decode...\n");
  rnp_header_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.version = RNP_VERSION;
  hdr.msg_type = RNP_TYPE_PUBLISH;
  hdr.flags = 0;
  rnp_channel_id_set(hdr.channel_id, 0xABC);
  hdr.sequence = 99;

  const char payloadData[] = "RNET SIL4 IoT Network Backbone Frame";
  hdr.payload_len = (uint32_t)strlen(payloadData);

  uint8_t frameBuf[256];
  size_t encodedLen = rnp_frame_encode(&hdr, (const uint8_t *)payloadData,
                                       frameBuf, sizeof(frameBuf));
  assert(encodedLen == RNP_HEADER_SIZE + hdr.payload_len);

  rnp_frame_t frame;
  int rc = rnp_frame_decode(frameBuf, encodedLen, &frame);
  assert(rc == RNET_OK);
  assert(frame.header.payload_len == hdr.payload_len);
  assert(memcmp(frame.payload, payloadData, hdr.payload_len) == 0);
  assert(frame.auth_tag == NULL);

  /* Truncated frame test: pass 1 byte less than total */
  assert(rnp_frame_decode(frameBuf, encodedLen - 1, &frame) == RNET_ERR_PROTO);

  /* Encrypted frame with auth tag test */
  hdr.flags = RNP_FLAG_ENCRYPTED;
  size_t encTotal = RNP_HEADER_SIZE + hdr.payload_len + RNP_AUTH_TAG_SIZE;
  rnp_header_encode(&hdr, frameBuf, sizeof(frameBuf));
  memcpy(&frameBuf[RNP_HEADER_SIZE], payloadData, hdr.payload_len);
  memset(&frameBuf[RNP_HEADER_SIZE + hdr.payload_len], 0xEE, RNP_AUTH_TAG_SIZE);

  assert(rnp_frame_decode(frameBuf, encTotal, &frame) == RNET_OK);
  assert(frame.auth_tag != NULL);
  assert(frame.auth_tag[0] == 0xEE);

  printf("[TEST_PROTOCOL] test_rnp_frame_encode_decode PASSED\n");
}

static void test_rnp_discover_payload(void) {
  printf("[TEST_PROTOCOL] Running test_rnp_discover_payload...\n");
  const char nodeName[] = "sensor-unit-42";
  uint8_t pubkey[32];
  memset(pubkey, 0xAA, sizeof(pubkey));
  const char services[] = "telemetry,ota,time";

  uint8_t payloadBuf[128];
  size_t written = rnp_build_discover_payload(nodeName, pubkey, services,
                                             payloadBuf, sizeof(payloadBuf));
  assert(written > 0);

  /* Verify layout */
  assert(strcmp((char *)payloadBuf, nodeName) == 0);
  size_t nameOffset = strlen(nodeName) + 1;
  assert(memcmp(&payloadBuf[nameOffset], pubkey, 32) == 0);
  assert(strcmp((char *)&payloadBuf[nameOffset + 32], services) == 0);

  /* Buffer too small test */
  assert(rnp_build_discover_payload(nodeName, pubkey, services, payloadBuf, 10) == 0);

  printf("[TEST_PROTOCOL] test_rnp_discover_payload PASSED\n");
}

static void test_rnp_dual_channel_crc(void) {
  printf("[TEST_PROTOCOL] Running test_rnp_dual_channel_crc...\n");
  const uint8_t data[] = "Safety Critical Dual Verification Data";
  uint32_t crc1 = rnp_calculate_crc32(data, sizeof(data));
  uint32_t crc2 = rnp_calculate_crc32(data, sizeof(data));
  assert(crc1 == crc2);

  uint8_t corrupted[sizeof(data)];
  memcpy(corrupted, data, sizeof(data));
  corrupted[5] ^= 0xFF; /* Corrupt 1 byte */
  uint32_t crcCorrupt = rnp_calculate_crc32(corrupted, sizeof(corrupted));
  assert(crc1 != crcCorrupt);

  printf("[TEST_PROTOCOL] test_rnp_dual_channel_crc PASSED\n");
}

int main(void) {
  printf("=========================================\n");
  printf("       RNET PROTOCOL TEST SUITE          \n");
  printf("=========================================\n");

  test_rnp_header_roundtrip();
  test_rnp_all_message_types();
  test_rnp_flags_and_priorities();
  test_rnp_channel_id_edges();
  test_rnp_corrupt_and_invalid_headers();
  test_rnp_frame_encode_decode();
  test_rnp_discover_payload();
  test_rnp_dual_channel_crc();

  printf("\n=== ALL PROTOCOL TESTS PASSED! ===\n");
  return 0;
}
