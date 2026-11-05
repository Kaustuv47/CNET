/*
 * CNET — Resilient Network Transport (QNX 7.1 QNET Alternative over UDP)
 * Distributed Virtual File System (VFS / Resource Manager) Engine
 *
 * Implements QNET Distributed Path Space Transparent File Operations:
 * - Directory Listing (readdir / ls /net/<node>/<path>)
 * - Chunked File Fetch / Download (read / get /net/<node>/<file>)
 * - Chunked File Upload (write / put /net/<node>/<file>)
 * - Remote File / Directory Creation (touch / mkdir /net/<node>/<path>)
 * - Remote File / Directory Deletion (rm / unlink /net/<node>/<path>)
 * - Path Space Parsing ('/net/<node_name>/<relative_path>')
 *
 * Compliance:
 * - Single Entry / Single Exit (SESE)
 * - MISRA C:2012 / IEC 61508 SIL 4 Aligned
 * - Zero dynamic heap allocation in steady state
 * - Bounded deterministic memory buffers
 */

#ifndef CNET_FS_H
#define CNET_FS_H

#include "cnet_ipc.h"
#include "cnet_registry.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Service Constants ───────────────────────────────────────────────────── */

#define CNET_FS_DEFAULT_CHANNEL 0x3000ULL
#define CNET_FS_MAX_PATH 256U
#define CNET_FS_MAX_NAME 128U
#define CNET_FS_CHUNK_SIZE 2048U
#define CNET_FS_MAX_DIR_ENTRIES 32U

/* ── Operation Codes & Status Codes ──────────────────────────────────────── */

typedef enum {
  CNET_FS_OP_STAT        = 0x01, /* Query file or directory metadata */
  CNET_FS_OP_LIST_DIR    = 0x02, /* List entries in directory */
  CNET_FS_OP_READ_CHUNK  = 0x03, /* Read chunk at byte offset */
  CNET_FS_OP_WRITE_CHUNK = 0x04, /* Write chunk at byte offset */
  CNET_FS_OP_CREATE      = 0x05, /* Create regular file or directory */
  CNET_FS_OP_REMOVE      = 0x06  /* Remove regular file or directory */
} CnetFsOpCode;

typedef enum {
  CNET_FS_OK             = 0,
  CNET_FS_ERR_PARAM      = -1,
  CNET_FS_ERR_NOT_FOUND  = -2,
  CNET_FS_ERR_PERMISSION = -3,
  CNET_FS_ERR_IO         = -4,
  CNET_FS_ERR_TIMEOUT    = -5,
  CNET_FS_ERR_EXISTS     = -6,
  CNET_FS_ERR_NOT_DIR    = -7,
  CNET_FS_ERR_IS_DIR     = -8,
  CNET_FS_ERR_NETWORK    = -9,
  CNET_FS_ERR_STATE      = -10
} CnetFsStatus;

/* ── Wire Protocol Structures (Packed) ───────────────────────────────────── */

#pragma pack(push, 1)

typedef struct {
  char name[CNET_FS_MAX_NAME];
  uint64_t sizeBytes;
  uint32_t mode;
  uint64_t modifiedTime;
  uint8_t isDirectory;
} CnetFsDirEntry;

typedef struct {
  uint8_t opCode;
  uint8_t isDirectory;
  uint16_t reserved;
  uint64_t offset;
  uint32_t length;
  char path[CNET_FS_MAX_PATH];
} CnetFsRequestWire;

typedef struct {
  int32_t status;
  uint8_t isEof;
  uint8_t reserved[3];
  uint64_t totalSize;
  uint32_t dataLength;
} CnetFsResponseWire;

#pragma pack(pop)

/* ── Path Space Parser ───────────────────────────────────────────────────── */

/**
 * Parses a QNET canonical path of the form:
 *   "/net/<node_name>/<relative_path>"
 * into separate nodeName and relativePath components.
 *
 * @param fullPath Canonical path string.
 * @param nodeNameOut Buffer to receive target node name (at least CNET_NODE_NAME_MAX).
 * @param nodeNameMax Max capacity of nodeNameOut.
 * @param relPathOut Buffer to receive relative path (at least CNET_FS_MAX_PATH).
 * @param relPathMax Max capacity of relPathOut.
 * @return CNET_FS_OK on success, or CNET_FS_ERR_PARAM if format is invalid.
 */
CnetFsStatus CnetFsParsePath(
    const char *fullPath, char *nodeNameOut, size_t nodeNameMax,
    char *relPathOut, size_t relPathMax);

/* ── Server API ──────────────────────────────────────────────────────────── */

/**
 * Initializes and registers the CNET Distributed File Server on the given IPC channel.
 *
 * @param ipcHandle Pointer to initialized CNET IPC handle.
 * @param channelId Virtual service channel ID (e.g. CNET_FS_DEFAULT_CHANNEL).
 * @param exportRootDir Local root directory to serve (sandboxed root).
 * @return CNET_FS_OK on success, or error status code.
 */
CnetFsStatus CnetFsServerInit(
    CnetIpcHandle *ipcHandle, uint64_t channelId, const char *exportRootDir);

/**
 * Tears down and unregisters the CNET Distributed File Server.
 *
 * @param ipcHandle Pointer to initialized CNET IPC handle.
 * @param channelId Virtual service channel ID.
 */
void CnetFsServerDeInit(CnetIpcHandle *ipcHandle, uint64_t channelId);

/* ── Client API (QNET Path Space Operations) ─────────────────────────────── */

/**
 * List files and directories from a remote node path (e.g. "/net/<node>/<dir>" or by node name).
 *
 * @param regHandle Pointer to initialized node registry handle for node resolution.
 * @param ipcHandle Pointer to initialized client IPC handle.
 * @param nodeName Target node name (or full "/net/<node>/..." path).
 * @param remotePath Target directory path on remote node (NULL if full path passed in nodeName).
 * @param entriesOut Array of CnetFsDirEntry structures to receive results.
 * @param maxEntries Maximum number of entries entriesOut can hold.
 * @param actualEntriesOut Pointer to receive the actual number of entries returned.
 * @param timeoutMs Request timeout in milliseconds.
 * @return CNET_FS_OK on success, or error status code.
 */
CnetFsStatus CnetFsListDir(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *remotePath,
    CnetFsDirEntry *entriesOut, size_t maxEntries,
    size_t *actualEntriesOut, uint32_t timeoutMs);

/**
 * Query metadata (stat) for a remote file or directory.
 *
 * @param regHandle Pointer to initialized node registry handle.
 * @param ipcHandle Pointer to initialized client IPC handle.
 * @param nodeName Target node name.
 * @param remotePath Target path on remote node.
 * @param statOut Pointer to CnetFsDirEntry to receive file metadata.
 * @param timeoutMs Request timeout in milliseconds.
 * @return CNET_FS_OK on success, or error status code.
 */
CnetFsStatus CnetFsStat(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *remotePath,
    CnetFsDirEntry *statOut, uint32_t timeoutMs);

/**
 * Fetch / Download a remote file to a local destination file.
 *
 * @param regHandle Pointer to initialized node registry handle.
 * @param ipcHandle Pointer to initialized client IPC handle.
 * @param nodeName Target node name.
 * @param remoteFilePath Path of file on remote node.
 * @param localDestPath Local path where downloaded file will be saved.
 * @param bytesFetchedOut Optional pointer to receive total bytes downloaded.
 * @param timeoutMs Per-chunk request timeout in milliseconds.
 * @return CNET_FS_OK on success, or error status code.
 */
CnetFsStatus CnetFsFetchFile(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *remoteFilePath,
    const char *localDestPath, uint64_t *bytesFetchedOut,
    uint32_t timeoutMs);

/**
 * Upload a local file to a remote destination path on another node.
 *
 * @param regHandle Pointer to initialized node registry handle.
 * @param ipcHandle Pointer to initialized client IPC handle.
 * @param nodeName Target node name.
 * @param localSrcPath Local path of file to upload.
 * @param remoteDestPath Destination path on remote node.
 * @param bytesUploadedOut Optional pointer to receive total bytes uploaded.
 * @param timeoutMs Per-chunk request timeout in milliseconds.
 * @return CNET_FS_OK on success, or error status code.
 */
CnetFsStatus CnetFsUploadFile(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *localSrcPath,
    const char *remoteDestPath, uint64_t *bytesUploadedOut,
    uint32_t timeoutMs);

/**
 * Create a remote file (touch/creat) or directory (mkdir).
 *
 * @param regHandle Pointer to initialized node registry handle.
 * @param ipcHandle Pointer to initialized client IPC handle.
 * @param nodeName Target node name.
 * @param remotePath Path to create on remote node.
 * @param isDirectory If true creates a directory, else creates a regular file.
 * @param timeoutMs Request timeout in milliseconds.
 * @return CNET_FS_OK on success, or error status code.
 */
CnetFsStatus CnetFsCreateFile(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *remotePath,
    _Bool isDirectory, uint32_t timeoutMs);

/**
 * Remove a remote file (unlink) or directory (rmdir).
 *
 * @param regHandle Pointer to initialized node registry handle.
 * @param ipcHandle Pointer to initialized client IPC handle.
 * @param nodeName Target node name.
 * @param remotePath Path to remove on remote node.
 * @param timeoutMs Request timeout in milliseconds.
 * @return CNET_FS_OK on success, or error status code.
 */
CnetFsStatus CnetFsRemoveFile(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *remotePath,
    uint32_t timeoutMs);

#ifdef __cplusplus
}
#endif

#endif /* CNET_FS_H */
