#pragma once

#include <stdbool.h>
#include <switch.h>

#define CATALOG_MAX_PATH 512

typedef struct {
    u8 content_id[16];
    u64 size;
    char path[CATALOG_MAX_PATH];
} CatalogFile;

typedef struct {
    u64 title_id;
    u32 version;
    u8 meta_type;
    u8 attributes;
    u8 packaged_info[56]; /* NcmPackagedContentInfo: sha256[32] + cid[16] + le48_size[6] + type(0) + off(0) */
} CatalogMeta;

typedef struct {
    CatalogFile *files;
    size_t file_count;
    size_t file_cap;

    CatalogMeta *metas;
    size_t meta_count;
    size_t meta_cap;

    bool has_sysupdate;
    u64 sysupdate_id;
    u32 sysupdate_version;
    bool has_exfat;
} FirmwareCatalog;

/** Initialize empty catalog. */
void CatalogInit(FirmwareCatalog *cat);

/** Free catalog allocations. */
void CatalogFree(FirmwareCatalog *cat);

/** Scan *.cnmt headers in fw_dir without hashing NCAs to inspect SystemUpdate version and exFAT availability. */
bool CatalogPeekSysUpdate(const char *fw_dir, u64 *out_tid, u32 *out_ver, bool *out_has_exfat);

/** Scan fw_dir for .nca/.cnmt.nca + .cnmt, verifying SHA-256 hashes (fast exfat_only mode or full firmware). */
bool CatalogLoad(FirmwareCatalog *cat, const char *fw_dir, bool exfat_only);

/** Find a file entry by 16-byte ContentId. After successful CatalogLoad, only validated entries remain. */
const CatalogFile *CatalogFindFile(const FirmwareCatalog *cat, const u8 content_id[16]);

/** Find a meta entry by exact (title_id, version, meta_type); no version fallback. */
const CatalogMeta *CatalogFindMeta(const FirmwareCatalog *cat, u64 title_id, u32 version, u8 meta_type);
