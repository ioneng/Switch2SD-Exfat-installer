#include "nim_server.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#define DELIVERY_MAGIC_REQUEST 0x7152444Cu /* "LDRq" */
#define DELIVERY_MAGIC_REPLY   0x7352444Cu /* "LDRs" */

#define MSG_EXIT                           0
#define MSG_GET_META_PACKAGED_CONTENT_INFO 1
#define MSG_GET_CONTENT                    2
#define MSG_UPDATE_PROGRESS                4

#define STREAM_CHUNK_SIZE (128 * 1024)

static pthread_t g_nim_thread;
static bool g_nim_started = false;

static void SetServerError(NimServerState *st, const char *fmt, ...) {
    char buf[160];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    pthread_mutex_lock(&st->err_mutex);
    snprintf(st->last_error, sizeof(st->last_error), "%s", buf);
    pthread_mutex_unlock(&st->err_mutex);
    LogFileOnly("nim_err: %s\n", buf);
}

static bool SendAll(int fd, const void *buf, size_t len) {
    const u8 *p = (const u8 *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static int RecvExact(int fd, void *buf, size_t len) {
    u8 *p = (u8 *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n == 0) return (got == 0) ? 0 : -1;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)n;
    }
    return 1;
}

static bool SendReplyHeader(int fd, u8 msg_id, s64 data_size) {
    u8 hdr[16] = {0};
    u32 magic = DELIVERY_MAGIC_REPLY;
    memcpy(hdr + 0, &magic, 4);
    hdr[4] = msg_id;
    hdr[5] = 0;
    memset(hdr + 6, 0, 2);
    memcpy(hdr + 8, &data_size, 8);
    return SendAll(fd, hdr, sizeof(hdr));
}

static void HandleNimSession(NimServerState *st, int cli, u32 peer_ip) {
    LogFileOnly("nim: client connected (%u.%u.%u.%u)\n",
                (peer_ip >> 24) & 0xffu, (peer_ip >> 16) & 0xffu,
                (peer_ip >> 8) & 0xffu, peer_ip & 0xffu);
    atomic_store(&st->client_ever_connected, true);
    atomic_store(&st->client_connected, true);

    static u8 chunk_buf[STREAM_CHUNK_SIZE];

    while (!atomic_load(&st->stop_requested)) {
        u8 hdr[16];
        int r = RecvExact(cli, hdr, sizeof(hdr));
        if (r == 0) {
            LogFileOnly("nim: client closed connection\n");
            break;
        }
        if (r < 0) {
            SetServerError(st, "recv header error (errno=%d)", errno);
            break;
        }

        u32 magic = 0;
        u16 meta_size = 0;
        s64 data_size = 0;
        memcpy(&magic, hdr + 0, 4);
        u8 msg_id = hdr[4];
        memcpy(&meta_size, hdr + 6, 2);
        memcpy(&data_size, hdr + 8, 8);

        if (magic != DELIVERY_MAGIC_REQUEST || data_size < 0 || meta_size > 0x1000) {
            SetServerError(st, "bad header magic=0x%08x id=%u meta=%u sz=%lld",
                           magic, msg_id, meta_size, (long long)data_size);
            break;
        }

        size_t rem_meta = meta_size;
        while (rem_meta > 0) {
            u8 sink[128];
            size_t step = rem_meta < sizeof(sink) ? rem_meta : sizeof(sink);
            if (RecvExact(cli, sink, step) <= 0) goto done;
            rem_meta -= step;
        }

        if (msg_id == MSG_EXIT) {
            LogFileOnly("nim: Exit received (metas=%u files=%u bytes=%llu)\n",
                        atomic_load(&st->meta_served),
                        atomic_load(&st->content_served),
                        (unsigned long long)atomic_load(&st->bytes_streamed));
            break;
        } else if (msg_id == MSG_GET_META_PACKAGED_CONTENT_INFO) {
            if (data_size != 16) {
                SetServerError(st, "cmd1 invalid data_size=%lld", (long long)data_size);
                break;
            }
            u8 key_raw[16];
            if (RecvExact(cli, key_raw, sizeof(key_raw)) <= 0) break;

            u64 tid = 0;
            u32 ver = 0;
            memcpy(&tid, key_raw + 0, 8);
            memcpy(&ver, key_raw + 8, 4);
            u8 mtype = key_raw[12];

            const CatalogMeta *meta = CatalogFindMeta(st->catalog, tid, ver, mtype);
            if (!meta) {
                SetServerError(st, "meta missing tid=0x%016llx ver=0x%08x type=%u",
                               (unsigned long long)tid, ver, mtype);
                break;
            }
            if (!SendReplyHeader(cli, MSG_GET_META_PACKAGED_CONTENT_INFO, sizeof(meta->packaged_info)) ||
                !SendAll(cli, meta->packaged_info, sizeof(meta->packaged_info))) {
                SetServerError(st, "failed sending packaged info (errno=%d)", errno);
                break;
            }
            atomic_fetch_add(&st->meta_served, 1);
            LogFileOnly("nim: cmd1 tid=0x%016llx ver=0x%08x type=%u OK\n",
                        (unsigned long long)tid, ver, mtype);
        } else if (msg_id == MSG_GET_CONTENT) {
            if (data_size != 24) {
                SetServerError(st, "cmd2 invalid data_size=%lld", (long long)data_size);
                break;
            }
            u8 arg[24];
            if (RecvExact(cli, arg, sizeof(arg)) <= 0) break;
            const u8 *cid = arg;
            u8 flag = arg[16];

            const CatalogFile *fe = CatalogFindFile(st->catalog, cid);
            if (!fe) {
                SetServerError(st, "missing NCA for ContentId %02x%02x%02x%02x...",
                               cid[0], cid[1], cid[2], cid[3]);
                break;
            }
            FILE *f = fopen(fe->path, "rb");
            if (!f) {
                SetServerError(st, "cannot open NCA (errno=%d)", errno);
                break;
            }
            if (!SendReplyHeader(cli, MSG_GET_CONTENT, (s64)fe->size)) {
                fclose(f);
                SetServerError(st, "failed sending content header (errno=%d)", errno);
                break;
            }

            bool io_ok = true;
            u64 sent_file = 0;
            while (sent_file < fe->size && !atomic_load(&st->stop_requested)) {
                size_t to_read = STREAM_CHUNK_SIZE;
                if (fe->size - sent_file < to_read) {
                    to_read = (size_t)(fe->size - sent_file);
                }
                size_t rd = fread(chunk_buf, 1, to_read, f);
                if (rd != to_read) {
                    io_ok = false;
                    break;
                }
                if (!SendAll(cli, chunk_buf, rd)) {
                    io_ok = false;
                    break;
                }
                sent_file += rd;
                if (flag == 0) {
                    atomic_fetch_add(&st->bytes_streamed, rd);
                }
            }
            fclose(f);
            if (!io_ok) {
                SetServerError(st, "stream aborted on %s (errno=%d)", fe->path, errno);
                break;
            }
            atomic_fetch_add(&st->content_served, 1);
            LogFileOnly("nim: cmd2 sent %llu B (%s)\n", (unsigned long long)fe->size, fe->path);
        } else if (msg_id == MSG_UPDATE_PROGRESS) {
            if (data_size != 8) {
                SetServerError(st, "cmd4 invalid data_size=%lld", (long long)data_size);
                break;
            }
            s64 tot = 0;
            if (RecvExact(cli, &tot, sizeof(tot)) <= 0) break;
            if (tot >= 0) atomic_store(&st->total_reported, (unsigned long long)tot);
            if (!SendReplyHeader(cli, MSG_UPDATE_PROGRESS, 0)) {
                SetServerError(st, "failed sending cmd4 ack");
                break;
            }
            LogFileOnly("nim: UpdateProgress total=%lld\n", (long long)tot);
        } else {
            SetServerError(st, "unknown cmd id=%u", msg_id);
            break;
        }
    }

done:
    close(cli);
    atomic_store(&st->client_connected, false);
}

static void *NimServerThread(void *arg) {
    NimServerState *st = (NimServerState *)arg;

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        int e = errno;
        atomic_store(&st->bind_errno, e);
        SetServerError(st, "socket() failed errno=%d", e);
        atomic_store(&st->listen_state, -1);
        return NULL;
    }

    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(NIM_DELIVERY_PORT);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(lfd, 2) < 0) {
        int e = errno;
        atomic_store(&st->bind_errno, e);
        SetServerError(st, "bind/listen %u failed errno=%d", NIM_DELIVERY_PORT, e);
        close(lfd);
        atomic_store(&st->listen_state, -1);
        return NULL;
    }

    LogFileOnly("nim: loopback TCP server listening on 127.0.0.1:%u\n", NIM_DELIVERY_PORT);
    atomic_store(&st->listen_state, 1);

    bool sel_err_logged = false;
    while (!atomic_load(&st->stop_requested)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 250000 };
        int sel = select(lfd + 1, &rfds, NULL, NULL, &tv);
        if (sel < 0) {
            if (errno != EINTR && !sel_err_logged) {
                SetServerError(st, "select error errno=%d", errno);
                sel_err_logged = true;
            }
            continue;
        }
        if (sel == 0) continue;

        struct sockaddr_in peer = {0};
        socklen_t plen = sizeof(peer);
        int cli = accept(lfd, (struct sockaddr *)&peer, &plen);
        if (cli >= 0) {
            if (peer.sin_family != AF_INET || peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
                close(cli);
                continue;
            }
            HandleNimSession(st, cli, ntohl(peer.sin_addr.s_addr));
        } else if (errno != EINTR && errno != EWOULDBLOCK && errno != EAGAIN) {
            SetServerError(st, "accept error errno=%d", errno);
        }
    }

    close(lfd);
    LogFileOnly("nim: loopback TCP server stopped\n");
    return NULL;
}

bool NimServerStart(NimServerState *st, const FirmwareCatalog *catalog) {
    if (g_nim_started) return false;

    memset(st, 0, sizeof(*st));
    st->catalog = catalog;
    atomic_init(&st->stop_requested, false);
    atomic_init(&st->listen_state, 0);
    atomic_init(&st->bind_errno, 0);
    atomic_init(&st->client_ever_connected, false);
    atomic_init(&st->client_connected, false);
    atomic_init(&st->meta_served, 0);
    atomic_init(&st->content_served, 0);
    atomic_init(&st->bytes_streamed, 0);
    atomic_init(&st->total_reported, 0);
    pthread_mutex_init(&st->err_mutex, NULL);

    if (pthread_create(&g_nim_thread, NULL, NimServerThread, st) != 0) {
        SetServerError(st, "pthread_create failed");
        pthread_mutex_destroy(&st->err_mutex);
        return false;
    }
    g_nim_started = true;

    for (int i = 0; i < 300; i++) {
        int ls = atomic_load(&st->listen_state);
        if (ls == 1) return true;
        if (ls < 0) break;
        svcSleepThread(10000000ULL);
    }

    if (atomic_load(&st->listen_state) == 0) {
        SetServerError(st, "timed out waiting for TCP %u listen", NIM_DELIVERY_PORT);
    }
    NimServerStop(st);
    return false;
}

void NimServerStop(NimServerState *st) {
    if (!g_nim_started) return;
    atomic_store(&st->stop_requested, true);
    pthread_join(g_nim_thread, NULL);
    g_nim_started = false;
    pthread_mutex_destroy(&st->err_mutex);
}

void NimServerCopyLastError(NimServerState *st, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!st) return;
    pthread_mutex_lock(&st->err_mutex);
    snprintf(out, out_sz, "%s", st->last_error);
    pthread_mutex_unlock(&st->err_mutex);
}
