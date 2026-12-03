#pragma once

#include "catalog.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <switch.h>

#define NIM_DELIVERY_PORT 55556

typedef struct {
    const FirmwareCatalog *catalog;
    atomic_bool stop_requested;
    atomic_int listen_state; /* 0 = starting, 1 = listening, -1 = failed */
    atomic_int bind_errno;
    atomic_bool client_ever_connected;
    atomic_bool client_connected;
    atomic_uint meta_served;
    atomic_uint content_served;
    atomic_ullong bytes_streamed;
    atomic_ullong total_reported;
    pthread_mutex_t err_mutex;
    char last_error[160];
} NimServerState;

/** Start the TCP 55556 Contents Delivery loopback server thread and wait for bind/listen. */
bool NimServerStart(NimServerState *st, const FirmwareCatalog *catalog);

/** Signal stop and join the server thread. */
void NimServerStop(NimServerState *st);

/** Thread-safe copy of last server error string (empty string if none). */
void NimServerCopyLastError(NimServerState *st, char *out, size_t out_sz);
