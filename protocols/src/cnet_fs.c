/*
 * CNET — Resilient Network Transport (QNX 7.1 QNET Alternative over UDP)
 * Distributed Virtual File System (VFS / Resource Manager) Engine Implementation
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
 * - Single Entry / Single Exit (SESE) per function
 * - Positive-path nesting
 * - Bounded memory buffers & sanitization
 * - SIL 4 / MISRA C:2012 aligned
 */

#include "cnet_fs.h"
#include "cnet_ipc.h"
#include "cnet_registry.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* ── Server Internal State ───────────────────────────────────────────────── */

typedef struct {
  CnetIpcHandle *ipcHandle;
  char exportRootDir[CNET_FS_MAX_PATH];
  uint64_t channelId;
  _Bool isInitialized;
} CnetFsServerContext;

static CnetFsServerContext g_fsServerCtx = {0};

/* ── Path Sanitizer & Helper ─────────────────────────────────────────────── */

static CnetFsStatus BuildSanitizedPath(
    const char *rootDir, const char *reqPath, char *outPath, size_t maxLen) {
  CnetFsStatus status = CNET_FS_ERR_PARAM;

  if (rootDir != NULL && reqPath != NULL && outPath != NULL && maxLen > 0) {
    /* Strip leading slashes */
    const char *p = reqPath;
    while (*p == '/') {
      p++;
    }

    /* Reject path traversal attempts containing ".." */
    _Bool traversalDetected = false;
    const char *scan = p;
    while (*scan != '\0') {
      if (scan[0] == '.' && scan[1] == '.') {
        if ((scan == p || scan[-1] == '/') && (scan[2] == '/' || scan[2] == '\0')) {
          traversalDetected = true;
          break;
        }
      }
      scan++;
    }

    if (traversalDetected) {
      status = CNET_FS_ERR_PERMISSION;
    } else {
      if (strlen(p) == 0) {
        snprintf(outPath, maxLen, "%s", rootDir);
      } else {
        snprintf(outPath, maxLen, "%s/%s", rootDir, p);
      }
      status = CNET_FS_OK;
    }
  }

  return status;
}

/* ── Path Space Parser ───────────────────────────────────────────────────── */

CnetFsStatus CnetFsParsePath(
    const char *fullPath, char *nodeNameOut, size_t nodeNameMax,
    char *relPathOut, size_t relPathMax) {
  CnetFsStatus status = CNET_FS_ERR_PARAM;

  if (fullPath != NULL && nodeNameOut != NULL && nodeNameMax > 0 &&
      relPathOut != NULL && relPathMax > 0) {
    nodeNameOut[0] = '\0';
    relPathOut[0] = '\0';

    if (strncmp(fullPath, "/net/", 5) == 0) {
      const char *startNode = fullPath + 5;
      const char *slash = strchr(startNode, '/');

      if (slash != NULL) {
        size_t nodeLen = (size_t)(slash - startNode);
        if (nodeLen < nodeNameMax) {
          memcpy(nodeNameOut, startNode, nodeLen);
          nodeNameOut[nodeLen] = '\0';

          const char *rem = slash + 1;
          size_t remLen = strlen(rem);
          if (remLen < relPathMax) {
            memcpy(relPathOut, rem, remLen + 1);
            status = CNET_FS_OK;
          } else {
            status = CNET_FS_ERR_PARAM;
          }
        } else {
          status = CNET_FS_ERR_PARAM;
        }
      } else {
        /* No subpath passed: "/net/<nodeName>" */
        size_t nodeLen = strlen(startNode);
        if (nodeLen < nodeNameMax) {
          memcpy(nodeNameOut, startNode, nodeLen + 1);
          relPathOut[0] = '\0';
          status = CNET_FS_OK;
        } else {
          status = CNET_FS_ERR_PARAM;
        }
      }
    } else {
      /* Direct nodeName passed */
      size_t nodeLen = strlen(fullPath);
      if (nodeLen < nodeNameMax) {
        memcpy(nodeNameOut, fullPath, nodeLen + 1);
        relPathOut[0] = '\0';
        status = CNET_FS_OK;
      } else {
        status = CNET_FS_ERR_PARAM;
      }
    }
  }

  return status;
}

/* ── Server Request Demultiplexer ────────────────────────────────────────── */

static void OnFsChannelRequest(
    uint64_t transactionId, const UdpEndpoint *clientEndpoint,
    const void *payload, size_t payloadLength, void *userContext) {
  CnetFsServerContext *ctx = (CnetFsServerContext *)userContext;

  if (ctx != NULL && ctx->isInitialized && ctx->ipcHandle != NULL &&
      clientEndpoint != NULL && payload != NULL &&
      payloadLength >= sizeof(CnetFsRequestWire)) {
    CnetFsRequestWire req;
    memcpy(&req, payload, sizeof(req));

    char fullPath[CNET_FS_MAX_PATH * 2];
    CnetFsStatus pathStatus = BuildSanitizedPath(
        ctx->exportRootDir, req.path, fullPath, sizeof(fullPath));

    uint8_t respBuffer[sizeof(CnetFsResponseWire) + CNET_FS_CHUNK_SIZE * 2];
    CnetFsResponseWire *resp = (CnetFsResponseWire *)respBuffer;
    memset(resp, 0, sizeof(*resp));

    if (pathStatus != CNET_FS_OK) {
      resp->status = pathStatus;
      CnetReply(ctx->ipcHandle, transactionId, clientEndpoint, ctx->channelId,
                resp, sizeof(CnetFsResponseWire), 0);
    } else {
      switch (req.opCode) {
        case CNET_FS_OP_STAT: {
          struct stat st;
          if (stat(fullPath, &st) == 0) {
            resp->status = CNET_FS_OK;
            resp->totalSize = (uint64_t)st.st_size;
            resp->dataLength = sizeof(CnetFsDirEntry);

            CnetFsDirEntry *entry =
                (CnetFsDirEntry *)(respBuffer + sizeof(CnetFsResponseWire));
            memset(entry, 0, sizeof(*entry));
            const char *baseName = strrchr(req.path, '/');
            baseName = (baseName != NULL) ? (baseName + 1) : req.path;
            strncpy(entry->name, baseName, sizeof(entry->name) - 1);
            entry->sizeBytes = (uint64_t)st.st_size;
            entry->mode = (uint32_t)st.st_mode;
            entry->modifiedTime = (uint64_t)st.st_mtime;
            entry->isDirectory = S_ISDIR(st.st_mode) ? 1 : 0;

            CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                      ctx->channelId, respBuffer,
                      sizeof(CnetFsResponseWire) + sizeof(CnetFsDirEntry),
                      0);
          } else {
            resp->status = CNET_FS_ERR_NOT_FOUND;
            CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                      ctx->channelId, resp, sizeof(CnetFsResponseWire),
                      0);
          }
          break;
        }

        case CNET_FS_OP_LIST_DIR: {
          DIR *dir = opendir(fullPath);
          if (dir != NULL) {
            CnetFsDirEntry *entries =
                (CnetFsDirEntry *)(respBuffer + sizeof(CnetFsResponseWire));
            size_t count = 0;
            struct dirent *de = NULL;

            while ((de = readdir(dir)) != NULL && count < CNET_FS_MAX_DIR_ENTRIES) {
              if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
              }

              char itemFullPath[CNET_FS_MAX_PATH * 2];
              snprintf(itemFullPath, sizeof(itemFullPath), "%s/%s", fullPath,
                       de->d_name);

              struct stat st;
              if (stat(itemFullPath, &st) == 0) {
                memset(&entries[count], 0, sizeof(CnetFsDirEntry));
                strncpy(entries[count].name, de->d_name,
                        sizeof(entries[count].name) - 1);
                entries[count].sizeBytes = (uint64_t)st.st_size;
                entries[count].mode = (uint32_t)st.st_mode;
                entries[count].modifiedTime = (uint64_t)st.st_mtime;
                entries[count].isDirectory = S_ISDIR(st.st_mode) ? 1 : 0;
                count++;
              }
            }
            closedir(dir);

            resp->status = CNET_FS_OK;
            resp->totalSize = count;
            resp->dataLength = (uint32_t)(count * sizeof(CnetFsDirEntry));

            CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                      ctx->channelId, respBuffer,
                      sizeof(CnetFsResponseWire) + resp->dataLength,
                      0);
          } else {
            resp->status = CNET_FS_ERR_NOT_DIR;
            CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                      ctx->channelId, resp, sizeof(CnetFsResponseWire),
                      0);
          }
          break;
        }

        case CNET_FS_OP_READ_CHUNK: {
          FILE *fp = fopen(fullPath, "rb");
          if (fp != NULL) {
            if (fseek(fp, (long)req.offset, SEEK_SET) == 0) {
              uint32_t readLen = req.length;
              if (readLen > CNET_FS_CHUNK_SIZE) {
                readLen = CNET_FS_CHUNK_SIZE;
              }

              uint8_t *chunkData = respBuffer + sizeof(CnetFsResponseWire);
              size_t bytesRead = fread(chunkData, 1, readLen, fp);

              resp->status = CNET_FS_OK;
              resp->dataLength = (uint32_t)bytesRead;
              resp->isEof = (feof(fp) != 0 || bytesRead < readLen) ? 1 : 0;

              /* Query full size */
              fseek(fp, 0, SEEK_END);
              resp->totalSize = (uint64_t)ftell(fp);

              fclose(fp);

              CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                        ctx->channelId, respBuffer,
                        sizeof(CnetFsResponseWire) + resp->dataLength,
                        0);
            } else {
              fclose(fp);
              resp->status = CNET_FS_ERR_IO;
              CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                        ctx->channelId, resp, sizeof(CnetFsResponseWire),
                        0);
            }
          } else {
            resp->status = CNET_FS_ERR_NOT_FOUND;
            CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                      ctx->channelId, resp, sizeof(CnetFsResponseWire),
                      0);
          }
          break;
        }

        case CNET_FS_OP_WRITE_CHUNK: {
          FILE *fp = NULL;
          if (req.offset == 0) {
            fp = fopen(fullPath, "wb");
          } else {
            fp = fopen(fullPath, "r+b");
            if (fp == NULL) {
              fp = fopen(fullPath, "wb");
            }
            if (fp != NULL) {
              fseek(fp, (long)req.offset, SEEK_SET);
            }
          }

          if (fp != NULL) {
            const uint8_t *chunkData =
                (const uint8_t *)payload + sizeof(CnetFsRequestWire);
            size_t availablePayload = payloadLength - sizeof(CnetFsRequestWire);
            size_t bytesToWrite = (req.length < availablePayload)
                                      ? req.length
                                      : availablePayload;

            size_t written = 0;
            if (bytesToWrite > 0) {
              written = fwrite(chunkData, 1, bytesToWrite, fp);
            }
            fclose(fp);

            resp->status = (written == bytesToWrite) ? CNET_FS_OK : CNET_FS_ERR_IO;
            resp->dataLength = (uint32_t)written;

            CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                      ctx->channelId, resp, sizeof(CnetFsResponseWire),
                      0);
          } else {
            resp->status = CNET_FS_ERR_IO;
            CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                      ctx->channelId, resp, sizeof(CnetFsResponseWire),
                      0);
          }
          break;
        }

        case CNET_FS_OP_CREATE: {
          if (req.isDirectory != 0) {
            int rc = mkdir(fullPath, 0755);
            resp->status = (rc == 0 || errno == EEXIST) ? CNET_FS_OK : CNET_FS_ERR_IO;
          } else {
            FILE *fp = fopen(fullPath, "wb");
            if (fp != NULL) {
              fclose(fp);
              resp->status = CNET_FS_OK;
            } else {
              resp->status = CNET_FS_ERR_IO;
            }
          }

          CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                    ctx->channelId, resp, sizeof(CnetFsResponseWire),
                    0);
          break;
        }

        case CNET_FS_OP_REMOVE: {
          struct stat st;
          if (stat(fullPath, &st) == 0) {
            int rc = S_ISDIR(st.st_mode) ? rmdir(fullPath) : unlink(fullPath);
            resp->status = (rc == 0) ? CNET_FS_OK : CNET_FS_ERR_IO;
          } else {
            resp->status = CNET_FS_ERR_NOT_FOUND;
          }

          CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                    ctx->channelId, resp, sizeof(CnetFsResponseWire),
                    0);
          break;
        }

        default: {
          resp->status = CNET_FS_ERR_PARAM;
          CnetReply(ctx->ipcHandle, transactionId, clientEndpoint,
                    ctx->channelId, resp, sizeof(CnetFsResponseWire),
                    0);
          break;
        }
      }
    }
  }
}

/* ── Public Server API ───────────────────────────────────────────────────── */

CnetFsStatus CnetFsServerInit(
    CnetIpcHandle *ipcHandle, uint64_t channelId, const char *exportRootDir) {
  CnetFsStatus status = CNET_FS_ERR_PARAM;

  if (ipcHandle != NULL && ipcHandle->isInitialized && exportRootDir != NULL) {
    memset(&g_fsServerCtx, 0, sizeof(g_fsServerCtx));
    g_fsServerCtx.ipcHandle = ipcHandle;
    g_fsServerCtx.channelId = (channelId > 0) ? channelId : CNET_FS_DEFAULT_CHANNEL;
    strncpy(g_fsServerCtx.exportRootDir, exportRootDir,
            sizeof(g_fsServerCtx.exportRootDir) - 1);

    /* Strip trailing slash */
    size_t len = strlen(g_fsServerCtx.exportRootDir);
    if (len > 1 && g_fsServerCtx.exportRootDir[len - 1] == '/') {
      g_fsServerCtx.exportRootDir[len - 1] = '\0';
    }

    CnetIpcStatus ipcStatus = CnetChannelCreate(
        ipcHandle, g_fsServerCtx.channelId, OnFsChannelRequest, NULL,
        &g_fsServerCtx);

    if (ipcStatus == CNET_IPC_SUCCESS) {
      g_fsServerCtx.isInitialized = true;
      status = CNET_FS_OK;
    } else {
      status = CNET_FS_ERR_STATE;
    }
  }

  return status;
}

void CnetFsServerDeInit(CnetIpcHandle *ipcHandle, uint64_t channelId) {
  if (ipcHandle != NULL && g_fsServerCtx.isInitialized) {
    uint64_t ch = (channelId > 0) ? channelId : g_fsServerCtx.channelId;
    CnetChannelDestroy(ipcHandle, ch);
    memset(&g_fsServerCtx, 0, sizeof(g_fsServerCtx));
  }
}

/* ── Node Endpoint Resolution Helper ─────────────────────────────────────── */

static CnetFsStatus ResolveTarget(
    CnetRegistryHandle *regHandle, const char *nodeName,
    const char *remotePath, char *outIp, unsigned int *outPort,
    char *outCleanPath, size_t maxPathLen) {
  CnetFsStatus status = CNET_FS_ERR_PARAM;

  if (nodeName != NULL && outIp != NULL && outPort != NULL &&
      outCleanPath != NULL && maxPathLen > 0) {
    char parsedNode[CNET_NODE_NAME_MAX];
    char parsedPath[CNET_FS_MAX_PATH];

    if (CnetFsParsePath(nodeName, parsedNode, sizeof(parsedNode),
                        parsedPath, sizeof(parsedPath)) == CNET_FS_OK) {
      /* If remotePath was also provided separately and parsedPath is empty */
      if (strlen(parsedPath) == 0 && remotePath != NULL) {
        strncpy(outCleanPath, remotePath, maxPathLen - 1);
      } else {
        strncpy(outCleanPath, parsedPath, maxPathLen - 1);
      }

      /* Check if nodeName contains direct IP:Port (e.g. "127.0.0.1:19003") */
      char *colon = strchr(parsedNode, ':');
      if (colon != NULL) {
        size_t ipLen = (size_t)(colon - parsedNode);
        memcpy(outIp, parsedNode, ipLen);
        outIp[ipLen] = '\0';
        *outPort = (unsigned int)atoi(colon + 1);
        status = CNET_FS_OK;
      } else if (regHandle != NULL && regHandle->isInitialized) {
        CnetNodeInfo info;
        if (CnetRegistryResolve(regHandle, parsedNode, &info) == RNET_OK) {
          strncpy(outIp, info.ipString, 63);
          *outPort = info.port;
          status = CNET_FS_OK;
        } else {
          status = CNET_FS_ERR_NOT_FOUND;
        }
      } else {
        status = CNET_FS_ERR_NOT_FOUND;
      }
    }
  }

  return status;
}

/* ── Public Client API ───────────────────────────────────────────────────── */

CnetFsStatus CnetFsListDir(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *remotePath,
    CnetFsDirEntry *entriesOut, size_t maxEntries,
    size_t *actualEntriesOut, uint32_t timeoutMs) {
  CnetFsStatus status = CNET_FS_ERR_PARAM;

  if (ipcHandle != NULL && ipcHandle->isInitialized && nodeName != NULL &&
      entriesOut != NULL && maxEntries > 0 && actualEntriesOut != NULL) {
    char targetIp[64];
    unsigned int targetPort = 0;
    char cleanPath[CNET_FS_MAX_PATH];

    if (ResolveTarget(regHandle, nodeName, remotePath, targetIp, &targetPort,
                      cleanPath, sizeof(cleanPath)) == CNET_FS_OK) {
      CnetFsRequestWire req;
      memset(&req, 0, sizeof(req));
      req.opCode = CNET_FS_OP_LIST_DIR;
      strncpy(req.path, cleanPath, sizeof(req.path) - 1);

      uint8_t respBuffer[sizeof(CnetFsResponseWire) +
                         CNET_FS_MAX_DIR_ENTRIES * sizeof(CnetFsDirEntry)];
      size_t actualRespLen = 0;

      uint32_t tmo = (timeoutMs > 0) ? timeoutMs : 2000;
      CnetIpcStatus ipcStatus = CnetSend(
          ipcHandle, targetIp, targetPort, CNET_FS_DEFAULT_CHANNEL,
          &req, sizeof(req), respBuffer, sizeof(respBuffer),
          &actualRespLen, tmo);

      if (ipcStatus == CNET_IPC_SUCCESS &&
          actualRespLen >= sizeof(CnetFsResponseWire)) {
        CnetFsResponseWire resp;
        memcpy(&resp, respBuffer, sizeof(resp));

        if (resp.status == CNET_FS_OK) {
          size_t returnedCount = (size_t)resp.totalSize;
          size_t copyCount = (returnedCount < maxEntries) ? returnedCount : maxEntries;

          if (copyCount > 0) {
            memcpy(entriesOut, respBuffer + sizeof(CnetFsResponseWire),
                   copyCount * sizeof(CnetFsDirEntry));
          }
          *actualEntriesOut = copyCount;
          status = CNET_FS_OK;
        } else {
          status = (CnetFsStatus)resp.status;
        }
      } else {
        status = (ipcStatus == CNET_IPC_TIMEOUT) ? CNET_FS_ERR_TIMEOUT
                                                     : CNET_FS_ERR_NETWORK;
      }
    } else {
      status = CNET_FS_ERR_NOT_FOUND;
    }
  }

  return status;
}

CnetFsStatus CnetFsStat(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *remotePath,
    CnetFsDirEntry *statOut, uint32_t timeoutMs) {
  CnetFsStatus status = CNET_FS_ERR_PARAM;

  if (ipcHandle != NULL && ipcHandle->isInitialized && nodeName != NULL &&
      statOut != NULL) {
    char targetIp[64];
    unsigned int targetPort = 0;
    char cleanPath[CNET_FS_MAX_PATH];

    if (ResolveTarget(regHandle, nodeName, remotePath, targetIp, &targetPort,
                      cleanPath, sizeof(cleanPath)) == CNET_FS_OK) {
      CnetFsRequestWire req;
      memset(&req, 0, sizeof(req));
      req.opCode = CNET_FS_OP_STAT;
      strncpy(req.path, cleanPath, sizeof(req.path) - 1);

      uint8_t respBuffer[sizeof(CnetFsResponseWire) + sizeof(CnetFsDirEntry)];
      size_t actualRespLen = 0;
      uint32_t tmo = (timeoutMs > 0) ? timeoutMs : 2000;

      CnetIpcStatus ipcStatus = CnetSend(
          ipcHandle, targetIp, targetPort, CNET_FS_DEFAULT_CHANNEL,
          &req, sizeof(req), respBuffer, sizeof(respBuffer),
          &actualRespLen, tmo);

      if (ipcStatus == CNET_IPC_SUCCESS &&
          actualRespLen >= sizeof(CnetFsResponseWire)) {
        CnetFsResponseWire resp;
        memcpy(&resp, respBuffer, sizeof(resp));

        if (resp.status == CNET_FS_OK) {
          if (actualRespLen >= (sizeof(CnetFsResponseWire) + sizeof(CnetFsDirEntry))) {
            memcpy(statOut, respBuffer + sizeof(CnetFsResponseWire),
                   sizeof(CnetFsDirEntry));
            status = CNET_FS_OK;
          } else {
            status = CNET_FS_ERR_IO;
          }
        } else {
          status = (CnetFsStatus)resp.status;
        }
      } else {
        status = (ipcStatus == CNET_IPC_TIMEOUT) ? CNET_FS_ERR_TIMEOUT
                                                 : CNET_FS_ERR_NETWORK;
      }
    } else {
      status = CNET_FS_ERR_NOT_FOUND;
    }
  }

  return status;
}

CnetFsStatus CnetFsFetchFile(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *remoteFilePath,
    const char *localDestPath, uint64_t *bytesFetchedOut,
    uint32_t timeoutMs) {
  CnetFsStatus status = CNET_FS_ERR_PARAM;

  if (ipcHandle != NULL && ipcHandle->isInitialized && nodeName != NULL &&
      remoteFilePath != NULL && localDestPath != NULL) {
    char targetIp[64];
    unsigned int targetPort = 0;
    char cleanPath[CNET_FS_MAX_PATH];

    if (ResolveTarget(regHandle, nodeName, remoteFilePath, targetIp,
                      &targetPort, cleanPath, sizeof(cleanPath)) == CNET_FS_OK) {
      FILE *fp = fopen(localDestPath, "wb");
      if (fp != NULL) {
        uint64_t offset = 0;
        _Bool isEof = false;
        uint32_t tmo = (timeoutMs > 0) ? timeoutMs : 2000;
        status = CNET_FS_OK;

        while (!isEof) {
          CnetFsRequestWire req;
          memset(&req, 0, sizeof(req));
          req.opCode = CNET_FS_OP_READ_CHUNK;
          req.offset = offset;
          req.length = CNET_FS_CHUNK_SIZE;
          strncpy(req.path, cleanPath, sizeof(req.path) - 1);

          uint8_t respBuffer[sizeof(CnetFsResponseWire) + CNET_FS_CHUNK_SIZE];
          size_t actualRespLen = 0;

          CnetIpcStatus ipcStatus = CnetSend(
              ipcHandle, targetIp, targetPort, CNET_FS_DEFAULT_CHANNEL,
              &req, sizeof(req), respBuffer, sizeof(respBuffer),
              &actualRespLen, tmo);

          if (ipcStatus != CNET_IPC_SUCCESS ||
              actualRespLen < sizeof(CnetFsResponseWire)) {
            status = (ipcStatus == CNET_IPC_TIMEOUT) ? CNET_FS_ERR_TIMEOUT
                                                         : CNET_FS_ERR_NETWORK;
            break;
          }

          CnetFsResponseWire resp;
          memcpy(&resp, respBuffer, sizeof(resp));

          if (resp.status != CNET_FS_OK) {
            status = (CnetFsStatus)resp.status;
            break;
          }

          if (resp.dataLength > 0) {
            const uint8_t *chunkData = respBuffer + sizeof(CnetFsResponseWire);
            size_t written = fwrite(chunkData, 1, resp.dataLength, fp);
            if (written != resp.dataLength) {
              status = CNET_FS_ERR_IO;
              break;
            }
            offset += resp.dataLength;
          }

          if (resp.isEof != 0 || resp.dataLength == 0) {
            isEof = true;
          }
        }

        fclose(fp);

        if (status != CNET_FS_OK) {
          unlink(localDestPath);
        } else if (bytesFetchedOut != NULL) {
          *bytesFetchedOut = offset;
        }
      } else {
        status = CNET_FS_ERR_IO;
      }
    } else {
      status = CNET_FS_ERR_NOT_FOUND;
    }
  }

  return status;
}

CnetFsStatus CnetFsUploadFile(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *localSrcPath,
    const char *remoteDestPath, uint64_t *bytesUploadedOut,
    uint32_t timeoutMs) {
  CnetFsStatus status = CNET_FS_ERR_PARAM;

  if (ipcHandle != NULL && ipcHandle->isInitialized && nodeName != NULL &&
      localSrcPath != NULL && remoteDestPath != NULL) {
    char targetIp[64];
    unsigned int targetPort = 0;
    char cleanPath[CNET_FS_MAX_PATH];

    if (ResolveTarget(regHandle, nodeName, remoteDestPath, targetIp,
                      &targetPort, cleanPath, sizeof(cleanPath)) == CNET_FS_OK) {
      FILE *fp = fopen(localSrcPath, "rb");
      if (fp != NULL) {
        uint64_t offset = 0;
        _Bool isDone = false;
        uint32_t tmo = (timeoutMs > 0) ? timeoutMs : 2000;
        status = CNET_FS_OK;

        while (!isDone) {
          uint8_t chunkBuffer[CNET_FS_CHUNK_SIZE];
          size_t bytesRead = fread(chunkBuffer, 1, sizeof(chunkBuffer), fp);

          uint8_t reqBuffer[sizeof(CnetFsRequestWire) + CNET_FS_CHUNK_SIZE];
          CnetFsRequestWire *req = (CnetFsRequestWire *)reqBuffer;
          memset(req, 0, sizeof(*req));
          req->opCode = CNET_FS_OP_WRITE_CHUNK;
          req->offset = offset;
          req->length = (uint32_t)bytesRead;
          strncpy(req->path, cleanPath, sizeof(req->path) - 1);

          if (bytesRead > 0) {
            memcpy(reqBuffer + sizeof(CnetFsRequestWire), chunkBuffer, bytesRead);
          }

          CnetFsResponseWire resp;
          size_t actualRespLen = 0;

          CnetIpcStatus ipcStatus = CnetSend(
              ipcHandle, targetIp, targetPort, CNET_FS_DEFAULT_CHANNEL,
              reqBuffer, sizeof(CnetFsRequestWire) + bytesRead,
              &resp, sizeof(resp), &actualRespLen, tmo);

          if (ipcStatus != CNET_IPC_SUCCESS ||
              actualRespLen < sizeof(CnetFsResponseWire)) {
            status = (ipcStatus == CNET_IPC_TIMEOUT) ? CNET_FS_ERR_TIMEOUT
                                                         : CNET_FS_ERR_NETWORK;
            break;
          }

          if (resp.status != CNET_FS_OK) {
            status = (CnetFsStatus)resp.status;
            break;
          }

          offset += bytesRead;

          if (bytesRead < sizeof(chunkBuffer)) {
            isDone = true;
          }
        }

        fclose(fp);

        if (status == CNET_FS_OK && bytesUploadedOut != NULL) {
          *bytesUploadedOut = offset;
        }
      } else {
        status = CNET_FS_ERR_NOT_FOUND;
      }
    } else {
      status = CNET_FS_ERR_NOT_FOUND;
    }
  }

  return status;
}

CnetFsStatus CnetFsCreateFile(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *remotePath,
    _Bool isDirectory, uint32_t timeoutMs) {
  CnetFsStatus status = CNET_FS_ERR_PARAM;

  if (ipcHandle != NULL && ipcHandle->isInitialized && nodeName != NULL &&
      remotePath != NULL) {
    char targetIp[64];
    unsigned int targetPort = 0;
    char cleanPath[CNET_FS_MAX_PATH];

    if (ResolveTarget(regHandle, nodeName, remotePath, targetIp,
                      &targetPort, cleanPath, sizeof(cleanPath)) == CNET_FS_OK) {
      CnetFsRequestWire req;
      memset(&req, 0, sizeof(req));
      req.opCode = CNET_FS_OP_CREATE;
      req.isDirectory = isDirectory ? 1 : 0;
      strncpy(req.path, cleanPath, sizeof(req.path) - 1);

      CnetFsResponseWire resp;
      size_t actualRespLen = 0;
      uint32_t tmo = (timeoutMs > 0) ? timeoutMs : 2000;

      CnetIpcStatus ipcStatus = CnetSend(
          ipcHandle, targetIp, targetPort, CNET_FS_DEFAULT_CHANNEL,
          &req, sizeof(req), &resp, sizeof(resp), &actualRespLen, tmo);

      if (ipcStatus == CNET_IPC_SUCCESS && actualRespLen >= sizeof(resp)) {
        status = (CnetFsStatus)resp.status;
      } else {
        status = (ipcStatus == CNET_IPC_TIMEOUT) ? CNET_FS_ERR_TIMEOUT
                                                     : CNET_FS_ERR_NETWORK;
      }
    } else {
      status = CNET_FS_ERR_NOT_FOUND;
    }
  }

  return status;
}

CnetFsStatus CnetFsRemoveFile(
    CnetRegistryHandle *regHandle, CnetIpcHandle *ipcHandle,
    const char *nodeName, const char *remotePath,
    uint32_t timeoutMs) {
  CnetFsStatus status = CNET_FS_ERR_PARAM;

  if (ipcHandle != NULL && ipcHandle->isInitialized && nodeName != NULL &&
      remotePath != NULL) {
    char targetIp[64];
    unsigned int targetPort = 0;
    char cleanPath[CNET_FS_MAX_PATH];

    if (ResolveTarget(regHandle, nodeName, remotePath, targetIp,
                      &targetPort, cleanPath, sizeof(cleanPath)) == CNET_FS_OK) {
      CnetFsRequestWire req;
      memset(&req, 0, sizeof(req));
      req.opCode = CNET_FS_OP_REMOVE;
      strncpy(req.path, cleanPath, sizeof(req.path) - 1);

      CnetFsResponseWire resp;
      size_t actualRespLen = 0;
      uint32_t tmo = (timeoutMs > 0) ? timeoutMs : 2000;

      CnetIpcStatus ipcStatus = CnetSend(
          ipcHandle, targetIp, targetPort, CNET_FS_DEFAULT_CHANNEL,
          &req, sizeof(req), &resp, sizeof(resp), &actualRespLen, tmo);

      if (ipcStatus == CNET_IPC_SUCCESS && actualRespLen >= sizeof(resp)) {
        status = (CnetFsStatus)resp.status;
      } else {
        status = (ipcStatus == CNET_IPC_TIMEOUT) ? CNET_FS_ERR_TIMEOUT
                                                     : CNET_FS_ERR_NETWORK;
      }
    } else {
      status = CNET_FS_ERR_NOT_FOUND;
    }
  }

  return status;
}
