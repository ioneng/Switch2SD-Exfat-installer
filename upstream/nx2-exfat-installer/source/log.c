#include "log.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>

static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static FILE *g_log_file = NULL;

void LogOpen(const char *path) {
    pthread_mutex_lock(&g_log_mutex);
    if (!g_log_file && path && path[0] != '\0') {
        g_log_file = fopen(path, "a");
        if (g_log_file) {
            fprintf(g_log_file, "\n=== nx2-exfat-installer session start ===\n");
            fflush(g_log_file);
        }
    }
    pthread_mutex_unlock(&g_log_mutex);
}

void LogClose(void) {
    pthread_mutex_lock(&g_log_mutex);
    if (g_log_file) {
        fflush(g_log_file);
        fclose(g_log_file);
        g_log_file = NULL;
    }
    pthread_mutex_unlock(&g_log_mutex);
}

void LogMsg(const char *fmt, ...) {
    va_list args;

    pthread_mutex_lock(&g_log_mutex);
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);

    if (g_log_file) {
        va_start(args, fmt);
        vfprintf(g_log_file, fmt, args);
        va_end(args);
        fflush(g_log_file);
    }
    consoleUpdate(NULL);
    pthread_mutex_unlock(&g_log_mutex);
}

void LogFileOnly(const char *fmt, ...) {
    va_list args;

    pthread_mutex_lock(&g_log_mutex);
    if (g_log_file) {
        va_start(args, fmt);
        vfprintf(g_log_file, fmt, args);
        va_end(args);
        fflush(g_log_file);
    }
    pthread_mutex_unlock(&g_log_mutex);
}
