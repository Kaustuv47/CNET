/*
 * CNET — QNET Distributed Virtual File System Unit & Integration Test Suite
 * Validates path space resolution, remote directory listing, chunked upload/fetch,
 * remote file creation/deletion, and path traversal security.
 */

#include "cnet_fs.h"
#include "cnet_ipc.h"
#include "cnet_registry.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TEST_FS_SRV_PORT 18301
#define TEST_FS_CLI_PORT 18302
#define TEST_FS_REG_SRV_PORT 18303
#define TEST_FS_REG_CLI_PORT 18304

static const char *g_testServerDir = "/tmp/cnet_fs_test_srv";
static const char *g_testClientDir = "/tmp/cnet_fs_test_cli";

static void CleanupTestDirs(void) {
  char cmd[256];
  snprintf(cmd, sizeof(cmd), "rm -rf %s %s", g_testServerDir, g_testClientDir);
  (void)system(cmd);
}

static void SetupTestDirs(void) {
  CleanupTestDirs();
  mkdir(g_testServerDir, 0755);
  mkdir(g_testClientDir, 0755);
}

/* ── Test 1: Canonical Path Parsing ──────────────────────────────────────── */

static void test_fs_path_parsing(void) {
  printf("[TEST_FS] Running test_fs_path_parsing...\n");

  char node[CNET_NODE_NAME_MAX];
  char rel[CNET_FS_MAX_PATH];

  assert(CnetFsParsePath("/net/Storage-Node/data/logs/sys.log",
                         node, sizeof(node), rel, sizeof(rel)) == CNET_FS_OK);
  assert(strcmp(node, "Storage-Node") == 0);
  assert(strcmp(rel, "data/logs/sys.log") == 0);

  assert(CnetFsParsePath("/net/Actuator-01", node, sizeof(node), rel,
                         sizeof(rel)) == CNET_FS_OK);
  assert(strcmp(node, "Actuator-01") == 0);
  assert(strcmp(rel, "") == 0);

  assert(CnetFsParsePath("127.0.0.1:19003", node, sizeof(node), rel,
                         sizeof(rel)) == CNET_FS_OK);
  assert(strcmp(node, "127.0.0.1:19003") == 0);
  assert(strcmp(rel, "") == 0);

  printf("[TEST_FS] test_fs_path_parsing PASSED\n");
}

/* ── Test 2: Full Remote File Lifecycle over UDP ─────────────────────────── */

static void test_fs_remote_operations(void) {
  printf("[TEST_FS] Running test_fs_remote_operations...\n");
  SetupTestDirs();

  /* 1. Initialize Server */
  CnetIpcHandle srvIpc = {0};
  assert(InitCnetIpc(&srvIpc, "127.0.0.1", TEST_FS_SRV_PORT) == CNET_IPC_SUCCESS);
  assert(CnetFsServerInit(&srvIpc, CNET_FS_DEFAULT_CHANNEL, g_testServerDir) == CNET_FS_OK);

  /* 2. Initialize Client */
  CnetIpcHandle cliIpc = {0};
  assert(InitCnetIpc(&cliIpc, "127.0.0.1", TEST_FS_CLI_PORT) == CNET_IPC_SUCCESS);

  char directTarget[64];
  snprintf(directTarget, sizeof(directTarget), "127.0.0.1:%d", TEST_FS_SRV_PORT);

  /* 3. Create Remote Directory */
  printf("  -> Creating remote directory 'sensors'...\n");
  assert(CnetFsCreateFile(NULL, &cliIpc, directTarget, "sensors", true, 1000) == CNET_FS_OK);

  CnetFsDirEntry dirStat;
  assert(CnetFsStat(NULL, &cliIpc, directTarget, "sensors", &dirStat, 1000) == CNET_FS_OK);
  assert(dirStat.isDirectory == 1);

  /* 4. Create Remote File */
  printf("  -> Touching remote file 'status.txt'...\n");
  assert(CnetFsCreateFile(NULL, &cliIpc, directTarget, "status.txt", false, 1000) == CNET_FS_OK);

  CnetFsDirEntry fileStat;
  assert(CnetFsStat(NULL, &cliIpc, directTarget, "status.txt", &fileStat, 1000) == CNET_FS_OK);
  assert(fileStat.isDirectory == 0);
  assert(fileStat.sizeBytes == 0);

  /* 5. Upload File (Multi-chunk: 5000 bytes spanning >2 chunks) */
  printf("  -> Preparing local 5000-byte binary payload for upload...\n");
  char localSrc[256];
  snprintf(localSrc, sizeof(localSrc), "%s/sample_src.bin", g_testClientDir);

  FILE *srcFp = fopen(localSrc, "wb");
  assert(srcFp != NULL);
  uint8_t originalData[5000];
  for (size_t i = 0; i < sizeof(originalData); i++) {
    originalData[i] = (uint8_t)((i * 31) ^ 0xAA);
  }
  fwrite(originalData, 1, sizeof(originalData), srcFp);
  fclose(srcFp);

  uint64_t bytesUploaded = 0;
  assert(CnetFsUploadFile(NULL, &cliIpc, directTarget, localSrc, "sensors/telemetry.bin",
                          &bytesUploaded, 1000) == CNET_FS_OK);
  assert(bytesUploaded == 5000);

  /* Verify remote file size */
  CnetFsDirEntry uploadedStat;
  assert(CnetFsStat(NULL, &cliIpc, directTarget, "sensors/telemetry.bin", &uploadedStat, 1000) == CNET_FS_OK);
  assert(uploadedStat.sizeBytes == 5000);

  /* 6. List Remote Directory */
  printf("  -> Listing remote directory '/'...\n");
  CnetFsDirEntry listEntries[8];
  size_t count = 0;
  assert(CnetFsListDir(NULL, &cliIpc, directTarget, "", listEntries, 8, &count, 1000) == CNET_FS_OK);
  assert(count >= 2); /* 'sensors' and 'status.txt' */

  /* 7. Download / Fetch File back to Client */
  printf("  -> Fetching remote file 'sensors/telemetry.bin' to local disk...\n");
  char localDst[256];
  snprintf(localDst, sizeof(localDst), "%s/downloaded.bin", g_testClientDir);

  uint64_t bytesFetched = 0;
  assert(CnetFsFetchFile(NULL, &cliIpc, directTarget, "sensors/telemetry.bin",
                         localDst, &bytesFetched, 1000) == CNET_FS_OK);
  assert(bytesFetched == 5000);

  /* Verify byte-for-byte integrity */
  FILE *dstFp = fopen(localDst, "rb");
  assert(dstFp != NULL);
  uint8_t downloadedData[5000];
  assert(fread(downloadedData, 1, sizeof(downloadedData), dstFp) == 5000);
  fclose(dstFp);
  assert(memcmp(originalData, downloadedData, 5000) == 0);
  printf("  -> Verified 5000 bytes byte-for-byte identical!\n");

  /* 8. Remove Remote Files */
  printf("  -> Removing remote file and directory...\n");
  assert(CnetFsRemoveFile(NULL, &cliIpc, directTarget, "status.txt", 1000) == CNET_FS_OK);
  assert(CnetFsStat(NULL, &cliIpc, directTarget, "status.txt", &fileStat, 1000) == CNET_FS_ERR_NOT_FOUND);

  assert(CnetFsRemoveFile(NULL, &cliIpc, directTarget, "sensors/telemetry.bin", 1000) == CNET_FS_OK);
  assert(CnetFsRemoveFile(NULL, &cliIpc, directTarget, "sensors", 1000) == CNET_FS_OK);

  /* 9. Path Traversal Security Test */
  printf("  -> Verifying Path Traversal protection against '../../etc'...\n");
  assert(CnetFsStat(NULL, &cliIpc, directTarget, "../../etc/passwd", &fileStat, 1000) == CNET_FS_ERR_PERMISSION);

  /* Teardown */
  CnetFsServerDeInit(&srvIpc, CNET_FS_DEFAULT_CHANNEL);
  DeInitCnetIpc(&cliIpc);
  DeInitCnetIpc(&srvIpc);
  CleanupTestDirs();

  printf("[TEST_FS] test_fs_remote_operations PASSED\n");
}

/* ── Main Runner ─────────────────────────────────────────────────────────── */

int main(void) {
  printf("\n=========================================\n");
  printf("   CNET DISTRIBUTED FS TEST SUITE        \n");
  printf("=========================================\n");

  test_fs_path_parsing();
  test_fs_remote_operations();

  printf("\n=========================================\n");
  printf("  ALL FS TESTS PASSED (2/2 SUITES)       \n");
  printf("=========================================\n\n");
  return 0;
}
