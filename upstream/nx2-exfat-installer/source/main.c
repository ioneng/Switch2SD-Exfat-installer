#include "catalog.h"
#include "key_extractor.h"
#include "log.h"
#include "nim_server.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <switch.h>

#define LOG_PATH         "sdmc:/nx2_exfat_installer.log"
#define DEFAULT_DATA_DIR "sdmc:/switch/nx2-exfat-installer"

/* Restrict this experimental build to the recorded 23.0.1 system update. */
#define TARGET_SYSUPDATE_ID      0x0400000000000816ULL
#define TARGET_SYSUPDATE_VERSION 0x5c01753cU

#define BIP_FAT32_ID     0x0400000000000819ULL
#define BIP_EXFAT_ID     0x040000000000081bULL

#define LAN_CTRL_PORT    55555
#define SYSUPDATE_PORT   55556
#define LAN_DISC_REQ     "NX2EXFAT_DISC"

_Static_assert(sizeof(((NsSystemDeliveryInfo *)0)->data) == 0xE0,
               "NsSystemDeliveryInfo::data must be 0xE0 bytes");
_Static_assert(sizeof(NsSystemDeliveryInfo) == 0x100,
               "NsSystemDeliveryInfo must be 0x100 bytes");

typedef struct __attribute__((packed)) {
    char magic[4]; /* "NX2E" */
    u32 version;   /* 1 */
    u32 server_ip_be;
    NsSystemDeliveryInfo info;
} LanDiscReply;

typedef struct __attribute__((packed)) {
    char magic[4]; /* "RDY0" */
    NsSystemDeliveryInfo info;
} LanReadyPacket;

typedef struct {
    bool hos_ok;
    Result rc_nssu;
    Result rc_ns;
    NsSystemDeliveryInfo local_info;
    bool has_local_info;

    Result rc_ncm;
    bool bip_fat32_found;
    u32 bip_fat32_ver;
    u8 bip_fat32_attr;
    bool bip_exfat_found;
    u32 bip_exfat_ver;
    u8 bip_exfat_attr;
} DiagState;

static void FormatHostIp(u32 host_ip, char *buf, size_t sz) {
    snprintf(buf, sz, "%u.%u.%u.%u",
             (host_ip >> 24) & 0xffu,
             (host_ip >> 16) & 0xffu,
             (host_ip >> 8) & 0xffu,
             host_ip & 0xffu);
}

static void ResolveDataDir(int argc, char *argv[], char *out, size_t out_sz) {
    snprintf(out, out_sz, "%s", DEFAULT_DATA_DIR);
    if (argc <= 0 || !argv || !argv[0] || argv[0][0] == '\0') return;

    char tmp[256];
    if (strncmp(argv[0], "sdmc:/", 6) == 0) {
        if (strlen(argv[0]) >= sizeof(tmp)) return;
        snprintf(tmp, sizeof(tmp), "%s", argv[0]);
    } else if (argv[0][0] == '/') {
        if (5 + strlen(argv[0]) >= sizeof(tmp)) return;
        snprintf(tmp, sizeof(tmp), "sdmc:%s", argv[0]);
    } else {
        return;
    }

    char *slash = strrchr(tmp, '/');
    if (!slash) return;
    *slash = '\0';

    if (tmp[0] == '\0' || strcmp(tmp, "sdmc:") == 0 ||
        strcmp(tmp, "sdmc:/") == 0 || strcmp(tmp, "sdmc:/switch") == 0) {
        return;
    }
    if (out_sz > 0) {
        snprintf(out, out_sz, "%.*s", (int)(out_sz - 1), tmp);
    }
}

static bool DirContainsCnmt(const char *path) {
    DIR *d = opendir(path);
    if (!d) return false;
    bool has = false;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *n = ent->d_name;
        size_t len = strlen(n);
        if (len > 5 && strcmp(n + len - 5, ".cnmt") == 0) {
            has = true;
            break;
        }
    }
    closedir(d);
    return has;
}

static bool AskConfirm(PadState *pad, const char *prompt) {
    LogMsg(ANSI_YELLOW "\n%s\n" ANSI_RESET "  [A] Confirm    [B] Cancel\n", prompt);
    while (appletMainLoop()) {
        padUpdate(pad);
        u64 kDown = padGetButtonsDown(pad);
        if (kDown & HidNpadButton_A) return true;
        if (kDown & (HidNpadButton_B | HidNpadButton_Plus)) return false;
        consoleUpdate(NULL);
    }
    return false;
}

static void RunDiagnostics(DiagState *d, const char *data_dir) {
    memset(d, 0, sizeof(*d));

    u32 ver = hosversionGet();
    LogMsg(ANSI_CYAN "=== NX2 exFAT Installer (Read-Only Diagnostics) ===" ANSI_RESET "\n");
    LogMsg("HOS: %u.%u.%u (raw=0x%x) | sizeof(NsSystemDeliveryInfo)=%zu\n",
           HOSVER_MAJOR(ver), HOSVER_MINOR(ver), HOSVER_MICRO(ver),
           ver, sizeof(NsSystemDeliveryInfo));
    LogMsg("SD data dir: %s\n", data_dir);

    /* 1. Check ns:su + current ISystemUpdateControl state */
    d->rc_nssu = nssuInitialize();
    if (R_SUCCEEDED(d->rc_nssu)) {
        LogMsg("nssuInitialize(): " ANSI_GREEN "0x0 (AVAILABLE!)" ANSI_RESET "\n");
        NsSystemUpdateControl ctrl = {0};
        Result rc_c = nssuOpenSystemUpdateControl(&ctrl);
        if (R_SUCCEEDED(rc_c)) {
            bool has_recv = false, has_dl = false;
            NsSystemUpdateProgress prog = {0};
            Result rc_r = nssuControlHasReceived(&ctrl, &has_recv);
            Result rc_d = nssuControlHasDownloaded(&ctrl, &has_dl);
            Result rc_p = nssuControlGetReceiveProgress(&ctrl, &prog);
            LogMsg("  Ctrl: HasReceived(0x%x)=%d HasDownloaded(0x%x)=%d RecvProg(0x%x)=%lld/%lld\n",
                   rc_r, has_recv ? 1 : 0, rc_d, has_dl ? 1 : 0, rc_p,
                   (long long)prog.current_size, (long long)prog.total_size);
            nssuControlClose(&ctrl);
        } else {
            LogMsg("  nssuOpenSystemUpdateControl: rc=0x%x\n", rc_c);
        }
    } else {
        LogMsg("nssuInitialize(): " ANSI_RED "0x%x (blocked/unavailable)" ANSI_RESET "\n", d->rc_nssu);
    }

    /* 2. Test ns + local SystemDeliveryInfo */
    d->rc_ns = nsInitialize();
    if (R_SUCCEEDED(d->rc_ns)) {
        Result rc_info = nsGetSystemDeliveryInfo(&d->local_info);
        LogMsg("nsInitialize(): " ANSI_GREEN "0x0" ANSI_RESET " | GetSystemDeliveryInfo: rc=0x%x\n", rc_info);
        if (R_SUCCEEDED(rc_info)) {
            d->has_local_info = true;
            LogMsg("  Local ver=0x%08x sysup_id=0x%016llx var=%u plat=%u has_exfat=%u\n",
                   d->local_info.data.system_update_version,
                   (unsigned long long)d->local_info.data.system_update_id,
                   d->local_info.data.firmware_variation_id,
                   d->local_info.data.system_delivery_info_platform,
                   d->local_info.data.has_exfat);
        }
    } else {
        LogMsg("nsInitialize(): " ANSI_RED "0x%x" ANSI_RESET "\n", d->rc_ns);
    }

    /* 3. Test ncm BuiltInSystem BootImagePackage */
    d->rc_ncm = ncmInitialize();
    if (R_SUCCEEDED(d->rc_ncm)) {
        NcmContentMetaDatabase db = {0};
        Result rc_db = ncmOpenContentMetaDatabase(&db, NcmStorageId_BuiltInSystem);
        LogMsg("ncmOpenContentMetaDatabase(BuiltInSystem): rc=0x%x\n", rc_db);
        if (R_SUCCEEDED(rc_db)) {
            NcmContentMetaKey keys[16] = {0};
            s32 total = 0, written = 0;
            Result rc_list = ncmContentMetaDatabaseList(&db, &total, &written, keys, 16,
                                                        NcmContentMetaType_BootImagePackage,
                                                        0, 0, UINT64_MAX, NcmContentInstallType_Full);
            LogMsg("  BootImagePackage list: rc=0x%x total=%d written=%d\n", rc_list, total, written);
            for (s32 i = 0; i < written; i++) {
                u8 attr = 0;
                ncmContentMetaDatabaseGetAttributes(&db, &keys[i], &attr);
                LogMsg("    [%d] id=0x%016llx ver=0x%08x attr=0x%02x\n",
                       i, (unsigned long long)keys[i].id, keys[i].version, attr);
                if (keys[i].id == BIP_FAT32_ID) {
                    d->bip_fat32_found = true;
                    d->bip_fat32_ver = keys[i].version;
                    d->bip_fat32_attr = attr;
                }
                if (keys[i].id == BIP_EXFAT_ID) {
                    d->bip_exfat_found = true;
                    d->bip_exfat_ver = keys[i].version;
                    d->bip_exfat_attr = attr;
                }
            }
            ncmContentMetaDatabaseClose(&db);
        }
    } else {
        LogMsg("ncmInitialize(): " ANSI_RED "0x%x" ANSI_RESET "\n", d->rc_ncm);
    }
}

static bool ValidatePeerInfo(const DiagState *d, const NsSystemDeliveryInfo *peer) {
    LogMsg(ANSI_CYAN "DeliveryInfo:" ANSI_RESET "\n");
    LogMsg("  version=0x%08x sysup_id=0x%016llx var=%u plat=%u has_exfat=%u\n",
           peer->data.system_update_version,
           (unsigned long long)peer->data.system_update_id,
           peer->data.firmware_variation_id,
           peer->data.system_delivery_info_platform,
           peer->data.has_exfat);

    if (!(peer->data.has_exfat & 1)) {
        LogMsg(ANSI_RED "ERROR: DeliveryInfo advertises has_exfat=0!\n" ANSI_RESET);
        return false;
    }
    if (peer->data.system_delivery_info_platform != 1) {
        LogMsg(ANSI_RED "ERROR: platform=%u (!= 1 Ounce)!\n" ANSI_RESET,
               peer->data.system_delivery_info_platform);
        return false;
    }
    if (d->has_local_info && peer->data.system_update_version < d->local_info.data.system_update_version) {
        LogMsg(ANSI_RED "ERROR: server/package version (0x%08x) < local (0x%08x).\n" ANSI_RESET,
               peer->data.system_update_version, d->local_info.data.system_update_version);
        return false;
    }
    return true;
}

static bool PrepareExfatReceiveFlag(const DiagState *d, PadState *pad) {
    if (d->bip_exfat_found || (d->has_local_info && (d->local_info.data.has_exfat & 1))) {
        if (!AskConfirm(pad, "WARNING: 0x040000000000081b (exFAT) appears to be installed already! Continue anyway?")) {
            return false;
        }
    }

    Result rc = nssuNotifyExFatDriverDownloadedForDebug();
    LogMsg("nssuNotifyExFatDriverDownloadedForDebug(): rc=0x%x\n", rc);
    if (R_FAILED(rc)) {
        LogMsg(ANSI_RED "Failed to enable local exFAT flag (rc=0x%x).\n" ANSI_RESET, rc);
        return false;
    }
    return true;
}

static Result ExecuteReceiveAndApply(u32 server_ip_host,
                                     NsSystemDeliveryInfo *peer_info,
                                     PadState *pad,
                                     NimServerState *local_nim) {
    NsSystemUpdateControl ctrl = {0};
    Result rc = nssuOpenSystemUpdateControl(&ctrl);
    LogMsg("nssuOpenSystemUpdateControl: rc=0x%x\n", rc);
    if (R_FAILED(rc)) return rc;

    rc = nssuControlSetupToReceiveSystemUpdate(&ctrl);
    LogMsg("nssuControlSetupToReceiveSystemUpdate: rc=0x%x\n", rc);
    if (R_FAILED(rc)) {
        nssuControlClose(&ctrl);
        return rc;
    }

    char ipbuf[32];
    FormatHostIp(server_ip_host, ipbuf, sizeof(ipbuf));
    LogMsg("Connecting to %s:%u via RequestReceiveSystemUpdate...\n", ipbuf, SYSUPDATE_PORT);

    AsyncResult async = {0};
    rc = nssuControlRequestReceiveSystemUpdate(&ctrl, &async, server_ip_host, SYSUPDATE_PORT, peer_info);
    LogMsg("nssuControlRequestReceiveSystemUpdate: rc=0x%x\n", rc);
    if (R_FAILED(rc)) {
        nssuControlClose(&ctrl);
        return rc;
    }

    s64 last_cur = -1, last_tot = -1;
    u32 last_metas = 0, last_contents = 0;
    u64 last_nim_bytes = 0;
    u64 tick = 0;
    bool cancelled = false;

    while (appletMainLoop()) {
        padUpdate(pad);
        if (padGetButtonsDown(pad) & HidNpadButton_B) {
            LogMsg(ANSI_YELLOW "\nCancelling receive...\n" ANSI_RESET);
            asyncResultCancel(&async);
            cancelled = true;
            break;
        }

        if (local_nim) {
            u32 metas = atomic_load(&local_nim->meta_served);
            u32 contents = atomic_load(&local_nim->content_served);
            u64 nim_bytes = atomic_load(&local_nim->bytes_streamed);
            if (metas != last_metas || contents != last_contents ||
                (nim_bytes >= last_nim_bytes + (512u * 1024u))) {
                last_metas = metas;
                last_contents = contents;
                last_nim_bytes = nim_bytes;
                LogMsg("  Local nim: metas=%u files=%u streamed=%llu B\n",
                       metas, contents, (unsigned long long)nim_bytes);
            }
        }

        NsSystemUpdateProgress prog = {0};
        if (R_SUCCEEDED(nssuControlGetReceiveProgress(&ctrl, &prog))) {
            if (prog.current_size != last_cur || prog.total_size != last_tot || (tick % 20 == 0)) {
                last_cur = prog.current_size;
                last_tot = prog.total_size;
                if (prog.total_size > 0) {
                    double pct = (100.0 * (double)prog.current_size) / (double)prog.total_size;
                    LogMsg("  Received: %lld / %lld bytes (%.1f%%)\n",
                           (long long)prog.current_size, (long long)prog.total_size, pct);
                } else {
                    LogMsg("  Received: %lld bytes\n", (long long)prog.current_size);
                }
            }
        }

        if (R_SUCCEEDED(asyncResultWait(&async, 100000000ULL))) {
            break;
        }
        tick++;
    }

    Result get_rc = asyncResultGet(&async);

    /* IMPORTANT: keep `async` open until AFTER ApplyReceivedUpdate!
       Closing async.s triggers ~AsyncReceiveSystemUpdateTask (0x14005c in ns),
       which destroys the received task and makes ApplyReceivedUpdate fail with 0xc810. */
    bool has_recv = false, has_dl = false;
    Result has_rc = 0, dl_rc = 0, prog_rc = 0;
    NsSystemUpdateProgress final_prog = {0};

    int tries = R_SUCCEEDED(get_rc) ? 10 : 1;
    for (int t = 0; t < tries; t++) {
        has_rc = nssuControlHasReceived(&ctrl, &has_recv);
        dl_rc = nssuControlHasDownloaded(&ctrl, &has_dl);
        prog_rc = nssuControlGetReceiveProgress(&ctrl, &final_prog);
        if (R_SUCCEEDED(has_rc) && has_recv) break;
        if (t + 1 < tries) svcSleepThread(200000000ULL);
    }

    LogMsg("Receive complete: get_rc=0x%x | HasReceived(0x%x)=%d | HasDownloaded(0x%x)=%d | Prog(0x%x)=%lld/%lld\n",
           get_rc, has_rc, has_recv ? 1 : 0, dl_rc, has_dl ? 1 : 0, prog_rc,
           (long long)final_prog.current_size, (long long)final_prog.total_size);

    if (R_SUCCEEDED(get_rc)) {
        if (!has_recv) {
            LogMsg(ANSI_YELLOW "Note: HasReceived=0 despite get_rc=0x0 (has_dl=%d). ApplyReceivedUpdate checks state==3 directly.\n" ANSI_RESET,
                   has_dl ? 1 : 0);
        }
        if (AskConfirm(pad, "Transfer OK! Apply now via the official updater?")) {
            Result apply_rc = nssuControlApplyReceivedUpdate(&ctrl);
            if (R_SUCCEEDED(apply_rc)) {
                LogMsg(ANSI_GREEN "SUCCESS! nssuControlApplyReceivedUpdate: rc=0x0!\n" ANSI_RESET);
                LogMsg(ANSI_GREEN "BootImagePackageExFat flashed by the official updater. Reboot Switch 2 to enable exFAT!\n" ANSI_RESET);
            } else {
                LogMsg(ANSI_RED "nssuControlApplyReceivedUpdate: rc=0x%x\n" ANSI_RESET, apply_rc);
                if (has_dl) {
                    if (AskConfirm(pad, "ApplyReceivedUpdate failed, but HasDownloaded=1. Try ApplyDownloadedUpdate?")) {
                        Result dl_apply_rc = nssuControlApplyDownloadedUpdate(&ctrl);
                        LogMsg("nssuControlApplyDownloadedUpdate: rc=0x%x\n", dl_apply_rc);
                    }
                }
            }
        } else {
            LogMsg(ANSI_YELLOW "Apply cancelled by user.\n" ANSI_RESET);
        }
    } else {
        LogMsg(ANSI_RED "Receive failed (skipping apply).\n" ANSI_RESET);
        if (local_nim) {
            char err_buf[160];
            NimServerCopyLastError(local_nim, err_buf, sizeof(err_buf));
            if (err_buf[0] != '\0') {
                LogMsg(ANSI_RED "Local nim error: %s\n" ANSI_RESET, err_buf);
            }
        }
    }

    if (cancelled || R_FAILED(get_rc)) {
        asyncResultClose(&async);
    } else {
        serviceClose(&async.s);
        eventClose(&async.event);
    }

    nssuControlClose(&ctrl);
    return get_rc;
}

static bool SelectSdFirmwareDir(const char *data_dir, PadState *pad, char *out_dir, size_t out_sz) {
    char fw_root[320];
    snprintf(fw_root, sizeof(fw_root), "%.255s/firmwares", data_dir);

    char *names[32] = {0};
    char *paths[32] = {0};
    size_t count = 0;

    DIR *d = opendir(fw_root);
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL && count < 32) {
            const char *n = ent->d_name;
            if (n[0] == '.' || strlen(n) > 200) continue;
            char cand[540];
            snprintf(cand, sizeof(cand), "%s/%s", fw_root, n);
            struct stat st;
            if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode) && DirContainsCnmt(cand)) {
                names[count] = strdup(n);
                paths[count] = strdup(cand);
                if (names[count] && paths[count]) {
                    count++;
                } else {
                    free(names[count]);
                    free(paths[count]);
                }
            }
        }
        closedir(d);
    }

    if (count == 1) {
        snprintf(out_dir, out_sz, "%s", paths[0]);
        LogMsg("SD firmware dir: %s\n", out_dir);
        free(names[0]);
        free(paths[0]);
        return true;
    }

    if (count > 1) {
        for (size_t i = 0; i < count; i++) {
            for (size_t j = i + 1; j < count; j++) {
                if (strcmp(names[i], names[j]) > 0) {
                    char *tn = names[i]; names[i] = names[j]; names[j] = tn;
                    char *tp = paths[i]; paths[i] = paths[j]; paths[j] = tp;
                }
            }
        }

        size_t sel = 0;
        bool redraw = true;
        bool chosen = false;
        LogMsg("\n" ANSI_CYAN "Multiple firmware folders found in %s:" ANSI_RESET "\n", fw_root);
        for (size_t i = 0; i < count; i++) {
            LogMsg("  [%zu] %s\n", i + 1, names[i]);
        }
        LogMsg("Use [Up/Down] to select, [A] to confirm, [B/+] to cancel.\n");

        while (appletMainLoop()) {
            if (redraw) {
                printf("\r" ANSI_CYAN "> Selected [%zu/%zu]: %-40s" ANSI_RESET,
                       sel + 1, count, names[sel]);
                consoleUpdate(NULL);
                redraw = false;
            }
            padUpdate(pad);
            u64 kDown = padGetButtonsDown(pad);
            if (kDown & HidNpadButton_Up) {
                sel = (sel == 0) ? (count - 1) : (sel - 1);
                redraw = true;
            } else if (kDown & HidNpadButton_Down) {
                sel = (sel + 1) % count;
                redraw = true;
            } else if (kDown & HidNpadButton_A) {
                chosen = true;
                break;
            } else if (kDown & (HidNpadButton_B | HidNpadButton_Plus)) {
                break;
            }
            svcSleepThread(50000000ULL);
        }
        printf("\n");
        if (chosen) {
            snprintf(out_dir, out_sz, "%s", paths[sel]);
            LogMsg("SD firmware dir: %s\n", out_dir);
        } else {
            LogMsg(ANSI_YELLOW "Firmware selection cancelled.\n" ANSI_RESET);
        }
        for (size_t i = 0; i < count; i++) {
            free(names[i]);
            free(paths[i]);
        }
        return chosen;
    }

    static const char *const kFallbackSubs[] = { "exfat", "firmware", "" };
    for (size_t i = 0; i < sizeof(kFallbackSubs) / sizeof(kFallbackSubs[0]); i++) {
        char cand[512];
        if (kFallbackSubs[i][0] != '\0') {
            snprintf(cand, sizeof(cand), "%s/%s", data_dir, kFallbackSubs[i]);
        } else {
            snprintf(cand, sizeof(cand), "%s", data_dir);
        }
        struct stat st;
        if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode) && DirContainsCnmt(cand)) {
            snprintf(out_dir, out_sz, "%s", cand);
            LogMsg("SD firmware dir: %s\n", out_dir);
            return true;
        }
    }

    LogMsg(ANSI_RED "No Switch 2 firmware/exFAT files (.cnmt + .nca) found on SD!\n" ANSI_RESET);
    LogMsg("Place your firmware or exFAT NCAs in:\n  %s/firmwares/<name>/\n  or %s/exfat/\n",
           data_dir, data_dir);
    return false;
}

static bool ReadDeliveryInfoFile(const char *path, NsSystemDeliveryInfo *out) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || st.st_size != (off_t)sizeof(*out)) {
        fclose(f);
        LogMsg(ANSI_RED "Invalid delivery_info size in %s (expected 256 bytes)\n" ANSI_RESET, path);
        return false;
    }
    size_t rd = fread(out, 1, sizeof(*out), f);
    fclose(f);
    return rd == sizeof(*out);
}

static bool ReadHmacKeyFile(const char *path, u8 out_key[32]) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;

    u8 raw[256];
    size_t n = fread(raw, 1, sizeof(raw), f);
    fclose(f);

    if (n == 32) {
        memcpy(out_key, raw, 32);
        memset(raw, 0, sizeof(raw));
        return true;
    }

    char hex[65];
    size_t hlen = 0;
    for (size_t i = 0; i < n; i++) {
        if (isspace(raw[i])) continue;
        if (!isxdigit(raw[i]) || hlen >= 64) {
            memset(raw, 0, sizeof(raw));
            memset(hex, 0, sizeof(hex));
            LogMsg(ANSI_RED "Invalid HMAC key format in %s (need 32 raw bytes or 64 hex chars)\n" ANSI_RESET, path);
            return false;
        }
        hex[hlen++] = (char)raw[i];
    }
    memset(raw, 0, sizeof(raw));
    if (hlen != 64) {
        memset(hex, 0, sizeof(hex));
        LogMsg(ANSI_RED "Invalid HMAC key length in %s (need 32 raw bytes or 64 hex chars)\n" ANSI_RESET, path);
        return false;
    }
    hex[64] = '\0';

    for (size_t i = 0; i < 32; i++) {
        unsigned int b = 0;
        sscanf(&hex[i * 2], "%2x", &b);
        out_key[i] = (u8)b;
    }
    memset(hex, 0, sizeof(hex));
    return true;
}

static bool SignDeliveryInfoWithHmacKey(const DiagState *d,
                                        const FirmwareCatalog *cat,
                                        const u8 hmac_key[32],
                                        NsSystemDeliveryInfo *out) {
    memset(out, 0, sizeof(*out));
    out->data.system_delivery_protocol_version = 1;
    out->data.application_delivery_protocol_version = 1;
    out->data.has_exfat = 1;
    out->data.system_update_version = cat->sysupdate_version;
    out->data.old_system_update_id = 0x0100000000000816ULL;
    out->data.firmware_variation_id = d->has_local_info ? d->local_info.data.firmware_variation_id : 12;
    out->data.updatable_firmware_group_id = d->has_local_info ? d->local_info.data.updatable_firmware_group_id : 8;
    out->data.platform_region = d->has_local_info ? d->local_info.data.platform_region : 0;
    out->data.system_delivery_info_platform = 1; /* Ounce / Switch 2 */
    out->data.system_update_id_flag = 1;
    out->data.system_update_id = cat->sysupdate_id;

    hmacSha256CalculateMac(out->hmac, hmac_key, 32, &out->data, sizeof(out->data));
    return ValidatePeerInfo(d, out);
}

static bool LoadOrBuildSdDeliveryInfo(const DiagState *d,
                                      const char *data_dir,
                                      const char *fw_dir,
                                      const FirmwareCatalog *cat,
                                      NsSystemDeliveryInfo *out) {
    memset(out, 0, sizeof(*out));

    char di_paths[2][CATALOG_MAX_PATH + 32];
    snprintf(di_paths[0], sizeof(di_paths[0]), "%s/delivery_info.bin", fw_dir);
    snprintf(di_paths[1], sizeof(di_paths[1]), "%s/delivery_info.bin", data_dir);

    for (size_t i = 0; i < 2; i++) {
        NsSystemDeliveryInfo cand = {0};
        if (ReadDeliveryInfoFile(di_paths[i], &cand)) {
            LogMsg("Loaded DeliveryInfo from %s\n", di_paths[i]);
            if (!ValidatePeerInfo(d, &cand)) return false;
            if (cand.data.system_update_version != cat->sysupdate_version ||
                cand.data.system_update_id != cat->sysupdate_id) {
                LogMsg(ANSI_RED "ERROR: delivery_info.bin (ver=0x%08x id=0x%016llx) does not match SD firmware (ver=0x%08x id=0x%016llx).\n" ANSI_RESET,
                       cand.data.system_update_version,
                       (unsigned long long)cand.data.system_update_id,
                       cat->sysupdate_version,
                       (unsigned long long)cat->sysupdate_id);
                return false;
            }
            *out = cand;
            return true;
        }
    }

    char hk_paths[4][CATALOG_MAX_PATH + 32];
    snprintf(hk_paths[0], sizeof(hk_paths[0]), "%s/hmac_key.bin", data_dir);
    snprintf(hk_paths[1], sizeof(hk_paths[1]), "%s/hmac_key.txt", data_dir);
    snprintf(hk_paths[2], sizeof(hk_paths[2]), "%s/hmac_key.bin", fw_dir);
    snprintf(hk_paths[3], sizeof(hk_paths[3]), "%s/hmac_key.txt", fw_dir);

    for (size_t i = 0; i < 4; i++) {
        u8 hmac_key[32];
        if (!ReadHmacKeyFile(hk_paths[i], hmac_key)) continue;

        if (d->has_local_info) {
            u8 check_mac[32];
            hmacSha256CalculateMac(check_mac, hmac_key, sizeof(hmac_key),
                                   &d->local_info.data, sizeof(d->local_info.data));
            bool match = (memcmp(check_mac, d->local_info.hmac, sizeof(check_mac)) == 0);
            memset(check_mac, 0, sizeof(check_mac));
            if (!match) {
                memset(hmac_key, 0, sizeof(hmac_key));
                LogMsg(ANSI_RED "ERROR: HMAC key in %s failed verification against local nsGetSystemDeliveryInfo()!\n" ANSI_RESET,
                       hk_paths[i]);
                return false;
            }
            LogMsg(ANSI_GREEN "Verified HMAC key (%s) against local SystemDeliveryInfo!\n" ANSI_RESET, hk_paths[i]);
        } else {
            LogMsg("Loaded HMAC key from %s\n", hk_paths[i]);
        }

        bool ok = SignDeliveryInfoWithHmacKey(d, cat, hmac_key, out);
        memset(hmac_key, 0, sizeof(hmac_key));
        return ok;
    }

    u8 extracted_key[32];
    if (KeyExtractorGetHmacKeyFromSd(extracted_key, data_dir,
                                     d->has_local_info ? &d->local_info : NULL)) {
        bool ok = SignDeliveryInfoWithHmacKey(d, cat, extracted_key, out);
        memset(extracted_key, 0, sizeof(extracted_key));
        return ok;
    }

    LogMsg(ANSI_RED "Missing Switch 1 key material or DeliveryInfo on SD!\n" ANSI_RESET);
    LogMsg("Provide one of the following on SD:\n");
    LogMsg("  1. %s/prod.keys + %s/nx1_fw/ (unpacked Switch 1 firmware)\n", data_dir, data_dir);
    LogMsg("  2. %s/delivery_info.bin (or %s/delivery_info.bin)\n", data_dir, fw_dir);
    LogMsg("  3. %s/hmac_key.bin or hmac_key.txt (32 raw bytes or 64 hex chars)\n", data_dir);
    return false;
}

static void InstallFromSd(const DiagState *d, const char *data_dir, PadState *pad) {
    LogMsg("\n" ANSI_CYAN "--- Standalone SD Installation (Self-Loopback nim) ---" ANSI_RESET "\n");
    if (R_FAILED(d->rc_nssu)) {
        LogMsg(ANSI_RED "ns:su unavailable (rc=0x%x).\n" ANSI_RESET, d->rc_nssu);
        return;
    }

    /* Refresh delivery metadata rather than trusting startup diagnostics. */
    DiagState current = *d;
    u32 hos = hosversionGet();
    if (HOSVER_MAJOR(hos) != 23 || HOSVER_MINOR(hos) != 0 ||
        HOSVER_MICRO(hos) != 1 || R_FAILED(current.rc_ns)) {
        LogMsg(ANSI_RED "ERROR: requires verified HOS 23.0.1.\n" ANSI_RESET);
        return;
    }
    memset(&current.local_info, 0, sizeof(current.local_info));
    Result rc_info = nsGetSystemDeliveryInfo(&current.local_info);
    current.has_local_info = R_SUCCEEDED(rc_info);
    if (!current.has_local_info ||
        current.local_info.data.system_update_id != TARGET_SYSUPDATE_ID ||
        current.local_info.data.system_update_version != TARGET_SYSUPDATE_VERSION) {
        LogMsg(ANSI_RED "ERROR: local system delivery metadata is unavailable or does not match 23.0.1.\n" ANSI_RESET);
        return;
    }
    d = &current;

    char fw_dir[512];
    if (!SelectSdFirmwareDir(data_dir, pad, fw_dir, sizeof(fw_dir))) return;

    u64 peek_tid = 0;
    u32 peek_ver = 0;
    bool peek_exfat = false;
    if (!CatalogPeekSysUpdate(fw_dir, &peek_tid, &peek_ver, &peek_exfat)) {
        LogMsg(ANSI_RED "No SystemUpdate (meta_type=3) .cnmt found in %s!\n" ANSI_RESET, fw_dir);
        return;
    }
    LogMsg("Detected SD SysUp=0x%016llx ver=0x%08x has_exfat=%d\n",
           (unsigned long long)peek_tid, peek_ver, peek_exfat ? 1 : 0);

    if (peek_tid != TARGET_SYSUPDATE_ID ||
        peek_ver != TARGET_SYSUPDATE_VERSION || !peek_exfat) {
        LogMsg(ANSI_RED "ERROR: SD package must match 23.0.1 exactly and include exFAT.\n" ANSI_RESET);
        return;
    }
    LogMsg("Catalog mode: exFAT-only fast sync\n");

    FirmwareCatalog cat;
    CatalogInit(&cat);
    if (!CatalogLoad(&cat, fw_dir, true)) {
        CatalogFree(&cat);
        return;
    }
    if (!cat.has_sysupdate || cat.sysupdate_id != TARGET_SYSUPDATE_ID ||
        cat.sysupdate_version != TARGET_SYSUPDATE_VERSION || !cat.has_exfat) {
        LogMsg(ANSI_RED "ERROR: loaded catalog does not match the approved exFAT package.\n" ANSI_RESET);
        CatalogFree(&cat);
        return;
    }

    NsSystemDeliveryInfo delivery_info;
    if (!LoadOrBuildSdDeliveryInfo(d, data_dir, fw_dir, &cat, &delivery_info)) {
        CatalogFree(&cat);
        return;
    }

    if (delivery_info.data.system_update_id != TARGET_SYSUPDATE_ID ||
        delivery_info.data.system_update_version != TARGET_SYSUPDATE_VERSION ||
        delivery_info.data.has_exfat != 1) {
        LogMsg(ANSI_RED "ERROR: delivery metadata does not match the approved exFAT target.\n" ANSI_RESET);
        CatalogFree(&cat);
        return;
    }

    if (!PrepareExfatReceiveFlag(d, pad)) {
        CatalogFree(&cat);
        return;
    }

    Result rc_sock = socketInitializeDefault();
    LogMsg("socketInitializeDefault: rc=0x%x\n", rc_sock);
    if (R_FAILED(rc_sock)) {
        CatalogFree(&cat);
        return;
    }

    NimServerState nim_st;
    if (!NimServerStart(&nim_st, &cat)) {
        char err_buf[160];
        NimServerCopyLastError(&nim_st, err_buf, sizeof(err_buf));
        LogMsg(ANSI_RED "Failed starting loopback nim server: %s\n" ANSI_RESET,
               err_buf[0] ? err_buf : "unknown error");
        socketExit();
        CatalogFree(&cat);
        return;
    }
    LogMsg(ANSI_GREEN "Loopback nim server listening on 0.0.0.0:%u\n" ANSI_RESET, NIM_DELIVERY_PORT);

    u32 wifi_ip_host = 0;
    if (R_SUCCEEDED(nifmInitialize(NifmServiceType_User))) {
        u32 wifi_ip_be = 0;
        if (R_SUCCEEDED(nifmGetCurrentIpAddress(&wifi_ip_be)) && wifi_ip_be != 0) {
            wifi_ip_host = ntohl(wifi_ip_be);
        }
        nifmExit();
    }

    Result rrc = ExecuteReceiveAndApply(0x7F000001u /* 127.0.0.1 */, &delivery_info, pad, &nim_st);
    if (R_FAILED(rrc) && !atomic_load(&nim_st.client_ever_connected)) {
        LogMsg(ANSI_YELLOW "\nNote: nim never connected to 127.0.0.1:%u (rc=0x%x).\n" ANSI_RESET,
               NIM_DELIVERY_PORT, rrc);
        if (wifi_ip_host != 0 && wifi_ip_host != 0x7F000001u) {
            char wip[32], prompt[160];
            FormatHostIp(wifi_ip_host, wip, sizeof(wip));
            snprintf(prompt, sizeof(prompt),
                     "127.0.0.1 was not reached by nim. Retry via Switch 2's own Wi-Fi IP (%s)?", wip);
            if (AskConfirm(pad, prompt)) {
                ExecuteReceiveAndApply(wifi_ip_host, &delivery_info, pad, &nim_st);
            }
        } else {
            LogMsg(ANSI_YELLOW "Hint: HOS may reject 127.0.0.1 or require an active Wi-Fi interface.\n" ANSI_RESET);
            LogMsg(ANSI_YELLOW "Connect to an isolated Wi-Fi/hotspot (no Internet needed) and retry [A] for self-IP fallback.\n" ANSI_RESET);
        }
    }

    NimServerStop(&nim_st);
    socketExit();
    CatalogFree(&cat);
}

static void InstallViaLan(const DiagState *d, PadState *pad) {
    LogMsg("\n" ANSI_CYAN "--- exFAT Installation via LAN ---" ANSI_RESET "\n");
    if (R_FAILED(d->rc_nssu)) {
        LogMsg(ANSI_RED "ns:su unavailable (rc=0x%x).\n" ANSI_RESET, d->rc_nssu);
        return;
    }
    if (!PrepareExfatReceiveFlag(d, pad)) return;

    Result rc_sock = socketInitializeDefault();
    LogMsg("socketInitializeDefault: rc=0x%x\n", rc_sock);
    if (R_FAILED(rc_sock)) return;

    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0) {
        LogMsg(ANSI_RED "UDP socket error: errno=%d\n" ANSI_RESET, errno);
        socketExit();
        return;
    }

    int bcast = 1;
    setsockopt(udp_fd, SOL_SOCKET, SO_BROADCAST, &bcast, sizeof(bcast));
    struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
    setsockopt(udp_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(LAN_CTRL_PORT);
    dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);

    u32 subnet_bcast_be = 0;
    if (R_SUCCEEDED(nifmInitialize(NifmServiceType_User))) {
        u32 ip_be = 0, mask_be = 0, gw_be = 0, dns1_be = 0, dns2_be = 0;
        if (R_SUCCEEDED(nifmGetCurrentIpConfigInfo(&ip_be, &mask_be, &gw_be, &dns1_be, &dns2_be)) &&
            ip_be != 0 && mask_be != 0) {
            subnet_bcast_be = (ip_be & mask_be) | ~mask_be;
        }
        nifmExit();
    }

    struct sockaddr_in dst_sub = {0};
    if (subnet_bcast_be != 0) {
        dst_sub.sin_family = AF_INET;
        dst_sub.sin_port = htons(LAN_CTRL_PORT);
        dst_sub.sin_addr.s_addr = subnet_bcast_be;
        char bstr[32];
        FormatHostIp(ntohl(subnet_bcast_be), bstr, sizeof(bstr));
        LogMsg("Subnet broadcast: %s:%u\n", bstr, LAN_CTRL_PORT);
    }

    LanDiscReply reply = {0};
    bool found = false;
    LogMsg("Searching for LAN server (UDP %u)... ([B] to cancel)\n", LAN_CTRL_PORT);

    while (appletMainLoop()) {
        padUpdate(pad);
        if (padGetButtonsDown(pad) & (HidNpadButton_B | HidNpadButton_Plus)) {
            LogMsg(ANSI_YELLOW "LAN search cancelled.\n" ANSI_RESET);
            break;
        }

        if (subnet_bcast_be != 0) {
            sendto(udp_fd, LAN_DISC_REQ, strlen(LAN_DISC_REQ), 0, (struct sockaddr *)&dst_sub, sizeof(dst_sub));
        }
        sendto(udp_fd, LAN_DISC_REQ, strlen(LAN_DISC_REQ), 0, (struct sockaddr *)&dst, sizeof(dst));
        struct sockaddr_in from = {0};
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(udp_fd, &reply, sizeof(reply), 0, (struct sockaddr *)&from, &from_len);
        if (n == sizeof(reply) && memcmp(reply.magic, "NX2E", 4) == 0 && reply.version == 1) {
            if (reply.server_ip_be == 0) reply.server_ip_be = from.sin_addr.s_addr;
            found = true;
            break;
        }
    }
    close(udp_fd);

    if (!found) {
        socketExit();
        return;
    }

    u32 server_ip_host = ntohl(reply.server_ip_be);
    char ipbuf[32];
    FormatHostIp(server_ip_host, ipbuf, sizeof(ipbuf));
    LogMsg(ANSI_GREEN "LAN server found: %s\n" ANSI_RESET, ipbuf);

    NsSystemDeliveryInfo disc_info;
    memcpy(&disc_info, &reply.info, sizeof(disc_info));
    if (!ValidatePeerInfo(d, &disc_info)) {
        socketExit();
        return;
    }

    int tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (tcp_fd < 0) {
        LogMsg(ANSI_RED "TCP socket error: errno=%d\n" ANSI_RESET, errno);
        socketExit();
        return;
    }

    struct sockaddr_in saddr = {0};
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(LAN_CTRL_PORT);
    saddr.sin_addr.s_addr = reply.server_ip_be;

    if (connect(tcp_fd, (struct sockaddr *)&saddr, sizeof(saddr)) < 0) {
        LogMsg(ANSI_RED "TCP connection to %s:%u failed: errno=%d\n" ANSI_RESET,
               ipbuf, LAN_CTRL_PORT, errno);
        close(tcp_fd);
        socketExit();
        return;
    }

    LanReadyPacket rdy = {0};
    ssize_t got = 0;
    while (got < (ssize_t)sizeof(rdy)) {
        ssize_t r = recv(tcp_fd, ((u8 *)&rdy) + got, sizeof(rdy) - (size_t)got, 0);
        if (r <= 0) break;
        got += r;
    }
    close(tcp_fd);

    if (got != (ssize_t)sizeof(rdy) || memcmp(rdy.magic, "RDY0", 4) != 0) {
        LogMsg(ANSI_RED "Incomplete TCP handshake (%zd / %zu bytes).\n" ANSI_RESET, got, sizeof(rdy));
        socketExit();
        return;
    }

    NsSystemDeliveryInfo ready_info;
    memcpy(&ready_info, &rdy.info, sizeof(ready_info));
    ExecuteReceiveAndApply(server_ip_host, &ready_info, pad, NULL);
    socketExit();
}

static void PrintMenu(const DiagState *d) {
    LogMsg("\nAvailable actions:\n");
    if (R_SUCCEEDED(d->rc_nssu)) {
        LogMsg("  [A]  Install exFAT from SD (23.0.1 only; experimental)\n");
    } else {
        LogMsg("  [A] (Unavailable: ns:su rc=0x%x)\n", d->rc_nssu);
    }
    LogMsg("  [+]  Exit\n");
}

int main(int argc, char *argv[]) {
    consoleInit(NULL);
    LogOpen(LOG_PATH);

    char data_dir[256];
    ResolveDataDir(argc, argv, data_dir, sizeof(data_dir));

    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    DiagState diag;
    RunDiagnostics(&diag, data_dir);
    PrintMenu(&diag);

    while (appletMainLoop()) {
        padUpdate(&pad);
        u64 kDown = padGetButtonsDown(&pad);

        if (kDown & HidNpadButton_Plus) {
            break;
        }

        if (kDown & HidNpadButton_A) {
            InstallFromSd(&diag, data_dir, &pad);
            PrintMenu(&diag);
        }

        consoleUpdate(NULL);
    }

    if (R_SUCCEEDED(diag.rc_ncm)) ncmExit();
    if (R_SUCCEEDED(diag.rc_ns)) nsExit();
    if (R_SUCCEEDED(diag.rc_nssu)) nssuExit();

    LogClose();
    consoleExit(NULL);
    return 0;
}
