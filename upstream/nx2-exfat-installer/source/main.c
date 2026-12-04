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

/* First hardware test must not contain the mutating installer path.
   Enabling it is a separate future source/build review. */
#define NX2_DIAGNOSTIC_ONLY 1
#if NX2_DIAGNOSTIC_ONLY
#define LOG_PATH "sdmc:/nx2_exfat_diagnostics.log"
#else
#define LOG_PATH "sdmc:/nx2_exfat_installer.log"
#endif
#define DEFAULT_DATA_DIR "sdmc:/switch/nx2-exfat-installer"

/* Restrict this experimental build to the recorded 23.0.1 system update. */
#define TARGET_SYSUPDATE_ID      0x0400000000000816ULL
#define TARGET_SYSUPDATE_VERSION 0x5c01753cU

#define BIP_FAT32_ID     0x0400000000000819ULL
#define BIP_EXFAT_ID     0x040000000000081bULL

#define SYSUPDATE_PORT   55556
#define RECEIVE_TIMEOUT_NS (300ULL * 1000000000ULL)
#define MIN_BATTERY_PERCENT 39U

#if !NX2_DIAGNOSTIC_ONLY
/* Once a mutating update operation is attempted, do not retry in this
   process: cancellation/failure is not proof of rollback. */
static bool g_update_attempted = false;

#endif

_Static_assert(sizeof(((NsSystemDeliveryInfo *)0)->data) == 0xE0,
               "NsSystemDeliveryInfo::data must be 0xE0 bytes");
_Static_assert(sizeof(NsSystemDeliveryInfo) == 0x100,
               "NsSystemDeliveryInfo must be 0x100 bytes");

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

#if !NX2_DIAGNOSTIC_ONLY
static void FormatHostIp(u32 host_ip, char *buf, size_t sz) {
    snprintf(buf, sz, "%u.%u.%u.%u",
             (host_ip >> 24) & 0xffu,
             (host_ip >> 16) & 0xffu,
             (host_ip >> 8) & 0xffu,
             host_ip & 0xffu);
}

#endif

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

#if !NX2_DIAGNOSTIC_ONLY
static bool AskConfirm(PadState *pad, const char *prompt) {
    LogMsg(ANSI_YELLOW "\n%s\n" ANSI_RESET "  [A] Confirm    [B] Cancel\n", prompt);
    while (appletMainLoop()) {
        padUpdate(pad);
        u64 kDown = padGetButtonsDown(pad);
        if (kDown & (HidNpadButton_B | HidNpadButton_Plus)) return false;
        if (kDown & HidNpadButton_A) return true;
        consoleUpdate(NULL);
    }
    return false;
}

#endif

/* libounce reports a fixed 20.0.0 runtime baseline on Switch 2.
   Query set:sys directly; never override the SDK's runtime version. */
static Result RequireTargetFirmware(void) {
    Result rc = setsysInitialize();
    if (R_FAILED(rc)) {
        LogMsg("Firmware query: setsysInitialize rc=0x%x\n", rc);
        return rc;
    }
    SetSysFirmwareVersion fw = {0};
    rc = setsysGetFirmwareVersion(&fw);
    setsysExit();
    if (R_FAILED(rc)) {
        LogMsg("Firmware query: setsysGetFirmwareVersion rc=0x%x\n", rc);
        return rc;
    }
    LogMsg("Firmware from set:sys: %u.%u.%u display=%.*s\n",
           (unsigned)fw.major, (unsigned)fw.minor, (unsigned)fw.micro,
           (int)sizeof(fw.display_version), fw.display_version);
    if (fw.major != 23 || fw.minor != 0 || fw.micro != 1) {
        LogMsg("ERROR: set:sys firmware does not match 23.0.1.\n");
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    return 0;
}

static void RunDiagnostics(DiagState *d, const char *data_dir) {
    memset(d, 0, sizeof(*d));

    u32 ver = hosversionGet();
    LogMsg(ANSI_CYAN "=== NX2 exFAT Installer (Read-Only Diagnostics) ===" ANSI_RESET "\n");
    LogMsg("SDK runtime baseline: %u.%u.%u (raw=0x%x) | sizeof(NsSystemDeliveryInfo)=%zu\n",
           HOSVER_MAJOR(ver), HOSVER_MINOR(ver), HOSVER_MICRO(ver),
           ver, sizeof(NsSystemDeliveryInfo));
    LogMsg("SD data dir: %s\n", data_dir);
    Result fw_rc = RequireTargetFirmware();
    LogMsg("Firmware target check: rc=0x%x\n", fw_rc);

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
            if (R_FAILED(rc_list) || written < 0 || written > 16 || total != written) {
                LogMsg("Boot metadata enumeration failed or was incomplete; ignoring results.\n");
                written = 0;
            }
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

#if !NX2_DIAGNOSTIC_ONLY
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

#endif

/* Require adequate charge and a supported external power source at each
   mutation boundary. These are local safety policy, not Nintendo limits. */
static Result RequireSafePower(void) {
    Result rc = psmInitialize();
    if (R_FAILED(rc)) {
        LogMsg(ANSI_RED "ERROR: battery service unavailable (rc=0x%x).\n" ANSI_RESET, rc);
        return rc;
    }

    u32 percent = 0;
    PsmChargerType charger = PsmChargerType_Unconnected;
    Result battery_rc = psmGetBatteryChargePercentage(&percent);
    Result charger_rc = psmGetChargerType(&charger);
    psmExit();

    LogMsg("Power preflight: charge(0x%x)=%u%% charger(0x%x)=%u\n",
           battery_rc, percent, charger_rc, (unsigned)charger);
    if (R_FAILED(battery_rc)) return battery_rc;
    if (R_FAILED(charger_rc)) return charger_rc;
    if (percent < MIN_BATTERY_PERCENT || percent > 100U ||
        charger != PsmChargerType_EnoughPower) {
        LogMsg(ANSI_RED "ERROR: require at least %u%% battery and a supported full-power charger.\n" ANSI_RESET,
               MIN_BATTERY_PERCENT);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    return 0;
}

/* Requery the installed boot metadata. Never infer absence of exFAT from
   a failed or truncated enumeration. This checks metadata, not raw NAND. */
static Result RequireFat32OnlyBootMetadata(void) {
    NcmContentMetaDatabase db = {0};
    Result rc = ncmOpenContentMetaDatabase(&db, NcmStorageId_BuiltInSystem);
    if (R_FAILED(rc)) return rc;

    NcmContentMetaKey keys[16] = {0};
    s32 total = 0, written = 0;
    rc = ncmContentMetaDatabaseList(&db, &total, &written, keys, 16,
                                    NcmContentMetaType_BootImagePackage,
                                    0, 0, UINT64_MAX, NcmContentInstallType_Full);
    ncmContentMetaDatabaseClose(&db);

    LogMsg("Boot preflight: list rc=0x%x total=%d written=%d\n", rc, total, written);
    if (R_FAILED(rc)) return rc;
    if (total != written || written <= 0 || written > 16) {
        LogMsg(ANSI_RED "ERROR: incomplete boot metadata enumeration.\n" ANSI_RESET);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    unsigned fat32_count = 0, exfat_count = 0;
    for (s32 i = 0; i < written; i++) {
        if (keys[i].id == BIP_FAT32_ID) fat32_count++;
        if (keys[i].id == BIP_EXFAT_ID) exfat_count++;
    }
    LogMsg("Boot preflight: FAT32 entries=%u exFAT entries=%u\n",
           fat32_count, exfat_count);
    if (fat32_count != 1 || exfat_count != 0) {
        LogMsg(ANSI_RED "ERROR: expected exactly one FAT32 boot package and no exFAT package.\n" ANSI_RESET);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    return 0;
}

#if !NX2_DIAGNOSTIC_ONLY
/* Revalidate console identity and delivery profile immediately before the
   first update-state change. Reject mismatched prebuilt delivery metadata. */
static Result RequireConsolePreflight(const NsSystemDeliveryInfo *peer) {
    Result fw_rc = RequireTargetFirmware();
    if (R_FAILED(fw_rc)) return fw_rc;
    NsSystemDeliveryInfo local = {0};
    Result rc = nsGetSystemDeliveryInfo(&local);
    if (R_FAILED(rc)) return rc;
    if (local.data.system_update_id != TARGET_SYSUPDATE_ID ||
        local.data.system_update_version != TARGET_SYSUPDATE_VERSION ||
        local.data.system_delivery_info_platform != 1 ||
        local.data.has_exfat != 0 ||
        peer->data.system_update_id != local.data.system_update_id ||
        peer->data.system_update_version != local.data.system_update_version ||
        peer->data.system_delivery_info_platform != local.data.system_delivery_info_platform ||
        peer->data.firmware_variation_id != local.data.firmware_variation_id ||
        peer->data.updatable_firmware_group_id != local.data.updatable_firmware_group_id ||
        peer->data.platform_region != local.data.platform_region ||
        peer->data.has_exfat != 1) {
        LogMsg(ANSI_RED "ERROR: console and proposed delivery profiles do not match required state.\n" ANSI_RESET);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    return RequireFat32OnlyBootMetadata();
}

#endif

/* Conservative policy: all status queries must succeed and show no staged
   content or nonzero receive progress before any update-state mutation.
   An undocumented idle-state error is not treated as evidence of safety. */
static Result RequireCleanUpdateState(NsSystemUpdateControl *ctrl) {
    bool has_recv = false, has_dl = false;
    NsSystemUpdateProgress prog = {0};
    Result rc_r = nssuControlHasReceived(ctrl, &has_recv);
    Result rc_d = nssuControlHasDownloaded(ctrl, &has_dl);
    Result rc_p = nssuControlGetReceiveProgress(ctrl, &prog);
    LogMsg("Preflight: HasReceived(0x%x)=%d HasDownloaded(0x%x)=%d Progress(0x%x)=%lld/%lld\n",
           rc_r, has_recv ? 1 : 0, rc_d, has_dl ? 1 : 0, rc_p,
           (long long)prog.current_size, (long long)prog.total_size);
    if (R_FAILED(rc_r)) return rc_r;
    if (R_FAILED(rc_d)) return rc_d;
    if (R_FAILED(rc_p)) return rc_p;
    if (has_recv || has_dl || prog.current_size != 0 || prog.total_size != 0) {
        LogMsg(ANSI_RED "ERROR: existing update content or progress; refusing to alter update state.\n" ANSI_RESET);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    return 0;
}

#if !NX2_DIAGNOSTIC_ONLY
static Result ExecuteReceiveAndApply(u32 server_ip_host,
                                     NsSystemDeliveryInfo *peer_info,
                                     PadState *pad,
                                     NimServerState *local_nim) {
    NsSystemUpdateControl ctrl = {0};
    Result rc = nssuOpenSystemUpdateControl(&ctrl);
    LogMsg("nssuOpenSystemUpdateControl: rc=0x%x\n", rc);
    if (R_FAILED(rc)) return rc;

    if (!AskConfirm(pad, "Begin exFAT receive? This changes system update state before the final apply prompt.")) {
        nssuControlClose(&ctrl);
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    rc = RequireCleanUpdateState(&ctrl);
    if (R_FAILED(rc)) {
        LogMsg(ANSI_RED "ERROR: update state not proven clean (rc=0x%x). No update-state mutation attempted.\n" ANSI_RESET, rc);
        nssuControlClose(&ctrl);
        return rc;
    }

    rc = RequireConsolePreflight(peer_info);
    if (R_SUCCEEDED(rc)) rc = RequireSafePower();
    if (R_FAILED(rc)) {
        LogMsg(ANSI_RED "ERROR: console/power preflight failed (rc=0x%x). No update-state mutation attempted.\n" ANSI_RESET, rc);
        nssuControlClose(&ctrl);
        return rc;
    }

    g_update_attempted = true;
    rc = nssuNotifyExFatDriverDownloadedForDebug();
    LogMsg("nssuNotifyExFatDriverDownloadedForDebug(): rc=0x%x\n", rc);
    if (R_FAILED(rc)) {
        nssuControlClose(&ctrl);
        return rc;
    }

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
    bool receive_completed = false;
    Result result = MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const u64 start_tick = armGetSystemTick();

    while (appletMainLoop()) {
        padUpdate(pad);
        if (padGetButtonsDown(pad) & (HidNpadButton_B | HidNpadButton_Plus)) {
            LogMsg(ANSI_YELLOW "\nReceive cancelled; apply prohibited.\n" ANSI_RESET);
            break;
        }
        if (armGetSystemTick() - start_tick >= armNsToTicks(RECEIVE_TIMEOUT_NS)) {
            LogMsg(ANSI_RED "Receive deadline exceeded; apply prohibited.\n" ANSI_RESET);
            result = KERNELRESULT(TimedOut);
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

        Result wait_rc = asyncResultWait(&async, 100000000ULL);
        if (R_SUCCEEDED(wait_rc)) {
            receive_completed = true;
            break;
        }
        if (wait_rc != KERNELRESULT(TimedOut)) {
            result = wait_rc;
            LogMsg(ANSI_RED "Receive wait failed: 0x%x\n" ANSI_RESET, wait_rc);
            break;
        }
        tick++;
    }

    if (!receive_completed || !appletMainLoop()) {
        Result cancel_rc = asyncResultCancel(&async);
        LogMsg(ANSI_YELLOW "Receive aborted; cancel rc=0x%x. No apply attempted. Cleanup may wait for the system service.\n" ANSI_RESET, cancel_rc);
        /* Preserve SDK cancellation/cleanup semantics. It may wait indefinitely
           for the service, so this is not a hard deadline on cleanup. */
        asyncResultClose(&async);
        nssuControlClose(&ctrl);
        return result;
    }

    Result get_rc = asyncResultGet(&async);
    result = get_rc;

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
        if (R_SUCCEEDED(has_rc) && has_recv &&
            R_SUCCEEDED(dl_rc) && R_SUCCEEDED(prog_rc) &&
            final_prog.total_size > 0 &&
            final_prog.current_size == final_prog.total_size) break;
        if (t + 1 < tries) svcSleepThread(200000000ULL);
    }

    LogMsg("Receive complete: get_rc=0x%x | HasReceived(0x%x)=%d | HasDownloaded(0x%x)=%d | Prog(0x%x)=%lld/%lld\n",
           get_rc, has_rc, has_recv ? 1 : 0, dl_rc, has_dl ? 1 : 0, prog_rc,
           (long long)final_prog.current_size, (long long)final_prog.total_size);

    if (R_SUCCEEDED(get_rc)) {
        result = MAKERESULT(Module_Libnx, LibnxError_BadInput);
        if (R_FAILED(has_rc) || R_FAILED(dl_rc) || R_FAILED(prog_rc) ||
            !has_recv || final_prog.total_size <= 0 ||
            final_prog.current_size != final_prog.total_size) {
            LogMsg(ANSI_RED "Receive state not proven complete; apply prohibited.\n" ANSI_RESET);
        } else if (AskConfirm(pad, "Receive verified. Apply now via the system updater?") &&
                   appletMainLoop()) {
            /* Recheck after confirmation rather than trusting an old snapshot. */
            has_recv = false;
            final_prog = (NsSystemUpdateProgress){0};
            has_rc = nssuControlHasReceived(&ctrl, &has_recv);
            dl_rc = nssuControlHasDownloaded(&ctrl, &has_dl);
            prog_rc = nssuControlGetReceiveProgress(&ctrl, &final_prog);
            if (R_FAILED(has_rc) || R_FAILED(dl_rc) || R_FAILED(prog_rc) ||
                !has_recv || final_prog.total_size <= 0 ||
                final_prog.current_size != final_prog.total_size) {
                LogMsg(ANSI_RED "Receive state changed or is unknown; apply prohibited.\n" ANSI_RESET);
            } else {
                result = RequireSafePower();
                if (R_FAILED(result)) {
                    LogMsg(ANSI_RED "Power preflight failed; apply prohibited.\n" ANSI_RESET);
                } else {
                    result = nssuControlApplyReceivedUpdate(&ctrl);
                    LogMsg("nssuControlApplyReceivedUpdate: rc=0x%x\n", result);
                    if (R_SUCCEEDED(result)) {
                        LogMsg(ANSI_GREEN "Apply returned success. exFAT activation is not verified until after reboot.\n" ANSI_RESET);
                    } else {
                        LogMsg(ANSI_RED "Apply failed; no downloaded-update fallback is permitted.\n" ANSI_RESET);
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

    if (R_FAILED(get_rc)) {
        asyncResultClose(&async);
    } else {
        serviceClose(&async.s);
        eventClose(&async.event);
    }

    nssuControlClose(&ctrl);
    return result;
}

#endif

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

#if !NX2_DIAGNOSTIC_ONLY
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
    if (g_update_attempted) {
        LogMsg(ANSI_RED "Update already attempted in this session. Do not retry; inspect system state first.\n" ANSI_RESET);
        return;
    }
    if (R_FAILED(d->rc_nssu) || R_FAILED(d->rc_ncm)) {
        LogMsg(ANSI_RED "Required update or content metadata service unavailable (ns:su=0x%x ncm=0x%x).\n" ANSI_RESET,
               d->rc_nssu, d->rc_ncm);
        return;
    }
    if (R_FAILED(RequireSafePower()) || R_FAILED(RequireFat32OnlyBootMetadata())) return;

    /* Refresh delivery metadata rather than trusting startup diagnostics. */
    DiagState current = *d;
    if (R_FAILED(RequireTargetFirmware()) || R_FAILED(current.rc_ns)) {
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

    if (d->bip_exfat_found || (d->local_info.data.has_exfat & 1)) {
        LogMsg(ANSI_YELLOW "exFAT appears to be installed already; refusing reinstallation.\n" ANSI_RESET);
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
    LogMsg(ANSI_GREEN "Loopback nim server listening on 127.0.0.1:%u\n" ANSI_RESET, NIM_DELIVERY_PORT);

    Result rrc = ExecuteReceiveAndApply(0x7F000001u /* 127.0.0.1 */, &delivery_info, pad, &nim_st);
    if (R_FAILED(rrc)) {
        LogMsg(ANSI_RED "Loopback update failed (rc=0x%x); no network fallback.\n" ANSI_RESET, rrc);
    }

    NimServerStop(&nim_st);
    socketExit();
    CatalogFree(&cat);
}

#endif

#if NX2_DIAGNOSTIC_ONLY
static void RunReadOnlyPreflight(const DiagState *d, const char *data_dir, PadState *pad) {
    LogMsg("\n=== DIAGNOSTICS ONLY: no installation or network server ===\n");
    Result fw_rc = RequireTargetFirmware();
    bool hos_ok = R_SUCCEEDED(fw_rc);
    NsSystemDeliveryInfo local = {0};
    Result info_rc = d->rc_ns;
    if (R_SUCCEEDED(info_rc)) info_rc = nsGetSystemDeliveryInfo(&local);
    bool local_ok = R_SUCCEEDED(info_rc) &&
                    local.data.system_update_id == TARGET_SYSUPDATE_ID &&
                    local.data.system_update_version == TARGET_SYSUPDATE_VERSION &&
                    local.data.system_delivery_info_platform == 1 &&
                    local.data.has_exfat == 0;
    LogMsg("Actual firmware rc=0x%x match=%d; delivery metadata rc=0x%x match=%d\n",
           fw_rc, hos_ok, info_rc, local_ok);
    Result power_rc = RequireSafePower();
    Result boot_rc = d->rc_ncm;
    if (R_SUCCEEDED(boot_rc)) boot_rc = RequireFat32OnlyBootMetadata();
    Result update_rc = d->rc_nssu;
    if (R_SUCCEEDED(update_rc)) {
        NsSystemUpdateControl ctrl = {0};
        update_rc = nssuOpenSystemUpdateControl(&ctrl);
        if (R_SUCCEEDED(update_rc)) {
            update_rc = RequireCleanUpdateState(&ctrl);
            nssuControlClose(&ctrl);
        }
    }
    LogMsg("Console checks: power=0x%x boot=0x%x update=0x%x\n",
           power_rc, boot_rc, update_rc);

    bool package_ok = false;
    char fw_dir[512];
    if (SelectSdFirmwareDir(data_dir, pad, fw_dir, sizeof(fw_dir))) {
        u64 tid = 0;
        u32 ver = 0;
        bool has_exfat = false;
        if (CatalogPeekSysUpdate(fw_dir, &tid, &ver, &has_exfat) &&
            tid == TARGET_SYSUPDATE_ID && ver == TARGET_SYSUPDATE_VERSION && has_exfat) {
            FirmwareCatalog cat;
            CatalogInit(&cat);
            package_ok = CatalogLoad(&cat, fw_dir, true) &&
                         cat.has_sysupdate && cat.sysupdate_id == TARGET_SYSUPDATE_ID &&
                         cat.sysupdate_version == TARGET_SYSUPDATE_VERSION && cat.has_exfat;
            CatalogFree(&cat);
        } else {
            LogMsg("Package does not match required 23.0.1 exFAT metadata.\n");
        }
    }
    LogMsg("Diagnostic summary: HOS=%d local=%d power=%d boot=%d update=%d package=%d\n",
           hos_ok, local_ok, R_SUCCEEDED(power_rc), R_SUCCEEDED(boot_rc),
           R_SUCCEEDED(update_rc), package_ok);
    LogMsg("No installation attempted. Delivery authentication and hardware safety are not established by these checks.\n");
}
#endif

static void PrintMenu(const DiagState *d) {
    LogMsg("\nAvailable actions:\n");
#if NX2_DIAGNOSTIC_ONLY
    (void)d;
    LogMsg("  DIAGNOSTICS ONLY - installation code excluded\n");
    LogMsg("  [A]  Check console and validate SD package\n");
#else
    if (R_SUCCEEDED(d->rc_nssu)) {
        LogMsg("  [A]  Install exFAT from SD (23.0.1 only; experimental)\n");
    } else {
        LogMsg("  [A] (Unavailable: ns:su rc=0x%x)\n", d->rc_nssu);
    }
#endif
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
#if NX2_DIAGNOSTIC_ONLY
            RunReadOnlyPreflight(&diag, data_dir, &pad);
#else
            InstallFromSd(&diag, data_dir, &pad);
#endif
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
