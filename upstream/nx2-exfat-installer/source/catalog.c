#include "catalog.h"
#include "log.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define META_TYPE_SYSTEM_UPDATE     3
#define META_TYPE_BOOT_IMAGE_PKG    4
#define BIP_EXFAT_TITLE_ID          0x040000000000081BULL
#define HASH_BUF_SIZE               (128 * 1024)

typedef struct {
    u64 meta_tid;
    u32 meta_ver;
    u8  meta_type;
    u8  content_id[16];
    u8  expected_sha256[32];
    u64 expected_size;
} ContentCheck;

typedef struct {
    u8  cid[16];
    u64 tid;
    u32 ver;
    u8  mtype;
    u8  attr;
    u16 ext_sz;
    u16 cnt_cnt;
    u16 meta_cnt;
    char path[CATALOG_MAX_PATH];
} ParsedCnmt;

static u16 ReadLe16(const u8 *p) {
    return (u16)p[0] | ((u16)p[1] << 8);
}

static u32 ReadLe32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u64 ReadLe40(const u8 *p) {
    u64 v = 0;
    for (int i = 0; i < 5; i++) {
        v |= ((u64)p[i] << (i * 8));
    }
    return v;
}

static u64 ReadLe64(const u8 *p) {
    return (u64)ReadLe32(p) | ((u64)ReadLe32(p + 4) << 32);
}

static bool ParseHex16(const char *hex32, u8 out[16]) {
    for (int i = 0; i < 32; i++) {
        if (!isxdigit((unsigned char)hex32[i])) return false;
    }
    for (int i = 0; i < 16; i++) {
        unsigned int b = 0;
        sscanf(&hex32[i * 2], "%2x", &b);
        out[i] = (u8)b;
    }
    return true;
}

static void FormatHex16(const u8 cid[16], char out[33]) {
    for (int i = 0; i < 16; i++) {
        snprintf(out + i * 2, 3, "%02x", cid[i]);
    }
}

static bool ComputeFileSha256(const char *path, u8 *io_buf, size_t io_cap,
                              u8 out_hash[32], u64 *out_size) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;

    Sha256Context ctx;
    sha256ContextCreate(&ctx);

    u64 total = 0;
    size_t n;
    while ((n = fread(io_buf, 1, io_cap, f)) > 0) {
        sha256ContextUpdate(&ctx, io_buf, n);
        total += n;
    }
    bool err = ferror(f) != 0;
    fclose(f);
    if (err) return false;

    sha256ContextGetHash(&ctx, out_hash);
    if (out_size) *out_size = total;
    return true;
}

static u8 *ReadWholeFile(const char *path, size_t max_bytes, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    struct stat st;
    if (fstat(fileno(f), &st) != 0 || st.st_size <= 0 || (u64)st.st_size > max_bytes) {
        fclose(f);
        return NULL;
    }

    size_t sz = (size_t)st.st_size;
    u8 *buf = malloc(sz);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t rd = fread(buf, 1, sz, f);
    fclose(f);
    if (rd != sz) {
        free(buf);
        return NULL;
    }
    *out_len = sz;
    return buf;
}

static bool AddFile(FirmwareCatalog *cat, const u8 cid[16], u64 size, const char *path, bool prefer_replace) {
    for (size_t i = 0; i < cat->file_count; i++) {
        if (memcmp(cat->files[i].content_id, cid, 16) == 0) {
            if (prefer_replace) {
                cat->files[i].size = size;
                snprintf(cat->files[i].path, sizeof(cat->files[i].path), "%s", path);
            }
            return true;
        }
    }
    if (cat->file_count == cat->file_cap) {
        size_t ncap = cat->file_cap ? cat->file_cap * 2 : 256;
        CatalogFile *nf = realloc(cat->files, ncap * sizeof(*nf));
        if (!nf) return false;
        cat->files = nf;
        cat->file_cap = ncap;
    }
    CatalogFile *e = &cat->files[cat->file_count++];
    memcpy(e->content_id, cid, 16);
    e->size = size;
    snprintf(e->path, sizeof(e->path), "%s", path);
    return true;
}

static bool AddMeta(FirmwareCatalog *cat, u64 tid, u32 ver, u8 mtype, u8 attr,
                    const CatalogFile *fe, const u8 sha256[32]) {
    if (cat->meta_count == cat->meta_cap) {
        size_t ncap = cat->meta_cap ? cat->meta_cap * 2 : 128;
        CatalogMeta *nm = realloc(cat->metas, ncap * sizeof(*nm));
        if (!nm) return false;
        cat->metas = nm;
        cat->meta_cap = ncap;
    }
    for (size_t i = 0; i < cat->meta_count; i++) {
        if (cat->metas[i].title_id == tid && cat->metas[i].version == ver &&
            cat->metas[i].meta_type == mtype) {
            LogMsg(ANSI_RED "Duplicate selected metadata key; refusing ambiguous catalog.\n" ANSI_RESET);
            return false;
        }
    }
    CatalogMeta *m = &cat->metas[cat->meta_count++];
    m->title_id = tid;
    m->version = ver;
    m->meta_type = mtype;
    m->attributes = attr;

    memset(m->packaged_info, 0, sizeof(m->packaged_info));
    memcpy(m->packaged_info, sha256, 32);
    memcpy(m->packaged_info + 32, fe->content_id, 16);
    u64 sz = fe->size;
    for (int i = 0; i < 6; i++) {
        m->packaged_info[48 + i] = (u8)((sz >> (i * 8)) & 0xffu);
    }
    m->packaged_info[54] = 0; /* NcmContentType_Meta */
    m->packaged_info[55] = 0; /* id_offset */
    return true;
}

static bool AddCheck(ContentCheck **checks, size_t *count, size_t *cap,
                     u64 meta_tid, u32 meta_ver, u8 meta_type, const u8 *rec56) {
    if (*count == *cap) {
        size_t ncap = *cap ? (*cap * 2) : 256;
        ContentCheck *nc = realloc(*checks, ncap * sizeof(*nc));
        if (!nc) return false;
        *checks = nc;
        *cap = ncap;
    }
    ContentCheck *c = &(*checks)[(*count)++];
    c->meta_tid = meta_tid;
    c->meta_ver = meta_ver;
    c->meta_type = meta_type;
    memcpy(c->expected_sha256, rec56 + 0, 32);
    memcpy(c->content_id, rec56 + 32, 16);
    c->expected_size = ReadLe40(rec56 + 48);
    return true;
}

static bool IsExfatBootImageMeta(u64 tid, u8 mtype, u8 attr) {
    /* The restricted installer must not select other boot packages merely
       because their metadata advertises the exFAT attribute. */
    (void)attr;
    return tid == BIP_EXFAT_TITLE_ID && mtype == META_TYPE_BOOT_IMAGE_PKG;
}

static bool VerifyAndAddMeta(FirmwareCatalog *cat, const ParsedCnmt *pm, u8 *io_buf) {
    const CatalogFile *fe = CatalogFindFile(cat, pm->cid);
    if (!fe) {
        char cid_hex[33];
        FormatHex16(pm->cid, cid_hex);
        LogMsg(ANSI_RED "Missing meta NCA for %s.cnmt\n" ANSI_RESET, cid_hex);
        return false;
    }

    u8 sha256[32];
    u64 hashed_sz = 0;
    if (!ComputeFileSha256(fe->path, io_buf, HASH_BUF_SIZE, sha256, &hashed_sz) || hashed_sz != fe->size) {
        LogMsg(ANSI_RED "Failed hashing meta NCA %s\n" ANSI_RESET, fe->path);
        return false;
    }
    if (memcmp(sha256, pm->cid, 16) != 0) {
        LogMsg(ANSI_RED "SHA-256 mismatch on meta NCA %s\n" ANSI_RESET, fe->path);
        return false;
    }

    return AddMeta(cat, pm->tid, pm->ver, pm->mtype, pm->attr, fe, sha256);
}

void CatalogInit(FirmwareCatalog *cat) {
    memset(cat, 0, sizeof(*cat));
}

void CatalogFree(FirmwareCatalog *cat) {
    free(cat->files);
    free(cat->metas);
    memset(cat, 0, sizeof(*cat));
}

bool CatalogPeekSysUpdate(const char *fw_dir, u64 *out_tid, u32 *out_ver, bool *out_has_exfat) {
    if (out_tid) *out_tid = 0;
    if (out_ver) *out_ver = 0;
    if (out_has_exfat) *out_has_exfat = false;

    DIR *d = opendir(fw_dir);
    if (!d) return false;

    bool found_sysup = false;
    bool has_exfat = false;
    u64 best_tid = 0;
    u32 best_ver = 0;

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.') continue;
        size_t len = strlen(name);
        if (len != 32 + 5 || strcmp(name + 32, ".cnmt") != 0) continue;

        u8 cid[16];
        if (!ParseHex16(name, cid)) continue;

        char cpath[CATALOG_MAX_PATH];
        snprintf(cpath, sizeof(cpath), "%s/%s", fw_dir, name);
        FILE *f = fopen(cpath, "rb");
        if (!f) continue;
        u8 hdr[0x20];
        size_t rd = fread(hdr, 1, sizeof(hdr), f);
        fclose(f);
        if (rd < sizeof(hdr)) continue;

        u64 tid = ReadLe64(hdr + 0x00);
        u32 ver = ReadLe32(hdr + 0x08);
        u8 mtype = hdr[0x0C];
        u8 attr = hdr[0x14];

        if (mtype == META_TYPE_SYSTEM_UPDATE) {
            if (!found_sysup || ver >= best_ver) {
                found_sysup = true;
                best_tid = tid;
                best_ver = ver;
            }
        }
        if (IsExfatBootImageMeta(tid, mtype, attr)) {
            has_exfat = true;
        }
    }
    closedir(d);

    if (!found_sysup) return false;
    if (out_tid) *out_tid = best_tid;
    if (out_ver) *out_ver = best_ver;
    if (out_has_exfat) *out_has_exfat = has_exfat;
    return true;
}

bool CatalogLoad(FirmwareCatalog *cat, const char *fw_dir, bool exfat_only) {
    CatalogFree(cat);

    DIR *d = opendir(fw_dir);
    if (!d) {
        LogMsg(ANSI_RED "Cannot open firmware dir: %s\n" ANSI_RESET, fw_dir);
        return false;
    }

    u8 *io_buf = malloc(HASH_BUF_SIZE);
    ParsedCnmt *cnmts = NULL;
    size_t cnmt_count = 0, cnmt_cap = 0;
    ContentCheck *checks = NULL;
    size_t check_count = 0, check_cap = 0;
    size_t *req_indices = NULL;
    u8 *sys_cnmt_buf = NULL;

    if (!io_buf) {
        closedir(d);
        return false;
    }

    /* Pass 1: collect all .nca and .cnmt.nca files by 16-byte ContentId (preferring .cnmt.nca). */
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.') continue;
        size_t len = strlen(name);
        bool is_nca = false;
        bool is_cnmt_nca = false;
        if (len == 32 + 9 && strcmp(name + 32, ".cnmt.nca") == 0) {
            is_nca = true;
            is_cnmt_nca = true;
        } else if (len == 32 + 4 && strcmp(name + 32, ".nca") == 0) {
            is_nca = true;
        }
        if (!is_nca) continue;

        u8 cid[16];
        if (!ParseHex16(name, cid)) continue;

        char full[CATALOG_MAX_PATH];
        snprintf(full, sizeof(full), "%s/%s", fw_dir, name);
        struct stat st;
        if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;

        if (!AddFile(cat, cid, (u64)st.st_size, full, is_cnmt_nca)) {
            closedir(d);
            goto fail;
        }
    }
    closedir(d);

    /* Pass 2: parse all .cnmt headers into temporary list without hashing NCAs yet. */
    d = opendir(fw_dir);
    if (!d) goto fail;

    ssize_t best_sysup_idx = -1;
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.') continue;
        size_t len = strlen(name);
        if (len != 32 + 5 || strcmp(name + 32, ".cnmt") != 0) continue;

        u8 cid[16];
        if (!ParseHex16(name, cid)) continue;

        char cpath[CATALOG_MAX_PATH];
        snprintf(cpath, sizeof(cpath), "%s/%s", fw_dir, name);
        size_t csz = 0;
        u8 *cbuf = ReadWholeFile(cpath, 1024u * 1024u, &csz);
        if (!cbuf || csz < 0x20u) {
            free(cbuf);
            LogMsg(ANSI_RED "Invalid/truncated CNMT %s\n" ANSI_RESET, name);
            closedir(d);
            goto fail;
        }

        if (cnmt_count == cnmt_cap) {
            size_t ncap = cnmt_cap ? cnmt_cap * 2 : 128;
            ParsedCnmt *nc = realloc(cnmts, ncap * sizeof(*nc));
            if (!nc) {
                free(cbuf);
                closedir(d);
                goto fail;
            }
            cnmts = nc;
            cnmt_cap = ncap;
        }

        ParsedCnmt *pm = &cnmts[cnmt_count];
        memcpy(pm->cid, cid, 16);
        pm->tid = ReadLe64(cbuf + 0x00);
        pm->ver = ReadLe32(cbuf + 0x08);
        pm->mtype = cbuf[0x0C];
        pm->ext_sz = ReadLe16(cbuf + 0x0E);
        pm->cnt_cnt = ReadLe16(cbuf + 0x10);
        pm->meta_cnt = ReadLe16(cbuf + 0x12);
        pm->attr = cbuf[0x14];
        snprintf(pm->path, sizeof(pm->path), "%s", cpath);

        if (pm->mtype == META_TYPE_SYSTEM_UPDATE) {
            if (!cat->has_sysupdate || pm->ver >= cat->sysupdate_version) {
                cat->has_sysupdate = true;
                cat->sysupdate_id = pm->tid;
                cat->sysupdate_version = pm->ver;
                best_sysup_idx = (ssize_t)cnmt_count;
            }
        } else if (pm->cnt_cnt > 0 && (!exfat_only || IsExfatBootImageMeta(pm->tid, pm->mtype, pm->attr))) {
            size_t rec_off = 0x20u + (size_t)pm->ext_sz;
            if (rec_off + (size_t)pm->cnt_cnt * 56u > csz) {
                free(cbuf);
                LogMsg(ANSI_RED "Truncated content table in %s\n" ANSI_RESET, name);
                closedir(d);
                goto fail;
            }
            for (u16 i = 0; i < pm->cnt_cnt; i++) {
                if (!AddCheck(&checks, &check_count, &check_cap,
                              pm->tid, pm->ver, pm->mtype, cbuf + rec_off + (size_t)i * 56u)) {
                    free(cbuf);
                    closedir(d);
                    goto fail;
                }
            }
        }

        if (IsExfatBootImageMeta(pm->tid, pm->mtype, pm->attr)) {
            cat->has_exfat = true;
        }

        cnmt_count++;
        free(cbuf);
    }
    closedir(d);

    if (!cat->has_sysupdate || best_sysup_idx < 0) {
        LogMsg(ANSI_RED "No valid SystemUpdate .cnmt found in %s!\n" ANSI_RESET, fw_dir);
        goto fail;
    }
    if (exfat_only && !cat->has_exfat) {
        LogMsg(ANSI_RED "No exFAT BootImagePackage (0x%016llx) .cnmt found in %s!\n" ANSI_RESET,
               (unsigned long long)BIP_EXFAT_TITLE_ID, fw_dir);
        goto fail;
    }

    /* Read SystemUpdate .cnmt sub-meta table. */
    const ParsedCnmt *sys_pm = &cnmts[best_sysup_idx];
    size_t sys_sz = 0;
    sys_cnmt_buf = ReadWholeFile(sys_pm->path, 1024u * 1024u, &sys_sz);
    if (!sys_cnmt_buf || sys_sz < 0x20u) {
        LogMsg(ANSI_RED "Failed reading SystemUpdate CNMT %s\n" ANSI_RESET, sys_pm->path);
        goto fail;
    }

    u16 sys_ext_sz = ReadLe16(sys_cnmt_buf + 0x0E);
    u16 sys_meta_cnt = ReadLe16(sys_cnmt_buf + 0x12);
    size_t meta_tbl_off = 0x20u + (size_t)sys_ext_sz;
    if (sys_meta_cnt == 0 || meta_tbl_off + (size_t)sys_meta_cnt * 16u > sys_sz) {
        LogMsg(ANSI_RED "Invalid SystemUpdate meta table (count=%u)\n" ANSI_RESET, sys_meta_cnt);
        goto fail;
    }

    /* Hash required meta NCAs and populate cat->metas. */
    if (exfat_only) {
        if (!VerifyAndAddMeta(cat, sys_pm, io_buf)) goto fail;

        size_t exfat_meta_matched = 0;
        for (size_t i = 0; i < cnmt_count; i++) {
            const ParsedCnmt *pm = &cnmts[i];
            if (!IsExfatBootImageMeta(pm->tid, pm->mtype, pm->attr)) continue;

            bool referenced = false;
            for (u16 m = 0; m < sys_meta_cnt; m++) {
                const u8 *me = sys_cnmt_buf + meta_tbl_off + (size_t)m * 16u;
                u64 mtid = ReadLe64(me + 0);
                u32 mver = ReadLe32(me + 8);
                u8  mtype = me[12];
                if (pm->tid == mtid && pm->ver == mver && pm->mtype == mtype) {
                    referenced = true;
                    break;
                }
            }
            if (!referenced) {
                LogMsg(ANSI_RED "exFAT meta tid=0x%016llx v0x%08x not referenced by SystemUpdate CNMT (mixed firmware?)\n" ANSI_RESET,
                       (unsigned long long)pm->tid, pm->ver);
                goto fail;
            }
            if (!VerifyAndAddMeta(cat, pm, io_buf)) goto fail;
            exfat_meta_matched++;
        }
        if (exfat_meta_matched == 0) {
            LogMsg(ANSI_RED "No valid exFAT BootImagePackage matched SystemUpdate CNMT!\n" ANSI_RESET);
            goto fail;
        }
    } else {
        for (size_t i = 0; i < cnmt_count; i++) {
            if (!VerifyAndAddMeta(cat, &cnmts[i], io_buf)) goto fail;
        }
    }

    /* Pass 3: collect required content NCAs (either exFAT-only or full SystemUpdate). */
    size_t req_cap = check_count ? check_count : 1;
    req_indices = malloc(req_cap * sizeof(size_t));
    if (!req_indices) goto fail;
    size_t req_count = 0;
    u64 total_content_bytes = 0;
    u16 verified_meta_cnt = 0;

    for (u16 i = 0; i < sys_meta_cnt; i++) {
        const u8 *me = sys_cnmt_buf + meta_tbl_off + (size_t)i * 16u;
        u64 mtid = ReadLe64(me + 0);
        u32 mver = ReadLe32(me + 8);
        u8  mtype = me[12];

        if (exfat_only) {
            bool is_selected = false;
            for (size_t m = 0; m < cat->meta_count; m++) {
                if (cat->metas[m].title_id == mtid &&
                    cat->metas[m].version == mver &&
                    cat->metas[m].meta_type == mtype) {
                    is_selected = true;
                    break;
                }
            }
            if (!is_selected) continue;
        } else {
            bool found_meta = false;
            for (size_t m = 0; m < cat->meta_count; m++) {
                if (cat->metas[m].title_id == mtid &&
                    cat->metas[m].version == mver &&
                    cat->metas[m].meta_type == mtype) {
                    found_meta = true;
                    break;
                }
            }
            if (!found_meta) {
                LogMsg(ANSI_RED "Incomplete firmware: missing sub-meta tid=0x%016llx ver=0x%08x type=%u\n" ANSI_RESET,
                       (unsigned long long)mtid, mver, mtype);
                goto fail;
            }
        }
        verified_meta_cnt++;

        for (size_t c = 0; c < check_count; c++) {
            if (checks[c].meta_tid == mtid &&
                checks[c].meta_ver == mver &&
                checks[c].meta_type == mtype) {
                bool seen = false;
                for (size_t r = 0; r < req_count; r++) {
                    if (memcmp(checks[req_indices[r]].content_id, checks[c].content_id, 16) == 0) {
                        const ContentCheck *prior = &checks[req_indices[r]];
                        if (prior->expected_size != checks[c].expected_size ||
                            memcmp(prior->expected_sha256, checks[c].expected_sha256, 32) != 0) {
                            LogMsg(ANSI_RED "Conflicting size/hash for selected content ID.\n" ANSI_RESET);
                            goto fail;
                        }
                        seen = true;
                        break;
                    }
                }
                if (!seen) {
                    const CatalogFile *fe = CatalogFindFile(cat, checks[c].content_id);
                    char cid_hex[33];
                    FormatHex16(checks[c].content_id, cid_hex);
                    if (!fe) {
                        LogMsg(ANSI_RED "Incomplete firmware: missing %s.nca\n" ANSI_RESET, cid_hex);
                        goto fail;
                    }
                    if (fe->size != checks[c].expected_size) {
                        LogMsg(ANSI_RED "Size mismatch on %s.nca (%llu != %llu)\n" ANSI_RESET,
                               cid_hex, (unsigned long long)fe->size,
                               (unsigned long long)checks[c].expected_size);
                        goto fail;
                    }
                    req_indices[req_count++] = c;
                    total_content_bytes += checks[c].expected_size;
                }
            }
        }
    }

    if (exfat_only && req_count == 0) {
        LogMsg(ANSI_RED "No content NCAs found for exFAT BootImagePackage!\n" ANSI_RESET);
        goto fail;
    }

    /* Pass 4: verify full 32-byte SHA-256 of every required content NCA. */
    LogMsg("Verifying %s integrity (%u metas, %zu content NCAs, %.2f MB)...\n",
           exfat_only ? "exFAT" : "firmware",
           verified_meta_cnt, req_count, total_content_bytes / (1024.0 * 1024.0));

    u64 verified_bytes = 0;
    for (size_t i = 0; i < req_count; i++) {
        const ContentCheck *c = &checks[req_indices[i]];
        const CatalogFile *fe = CatalogFindFile(cat, c->content_id);
        u8 sha256[32];
        u64 hashed_sz = 0;

        if (!fe || !ComputeFileSha256(fe->path, io_buf, HASH_BUF_SIZE, sha256, &hashed_sz) ||
            hashed_sz != c->expected_size) {
            printf("\n");
            LogMsg(ANSI_RED "Read error verifying %s\n" ANSI_RESET, fe ? fe->path : "(null)");
            goto fail;
        }
        if (memcmp(sha256, c->expected_sha256, 32) != 0 ||
            memcmp(sha256, c->content_id, 16) != 0) {
            printf("\n");
            char cid_hex[33];
            FormatHex16(c->content_id, cid_hex);
            LogMsg(ANSI_RED "CORRUPTED firmware NCA: %s.nca (SHA-256 mismatch!)\n" ANSI_RESET, cid_hex);
            goto fail;
        }

        verified_bytes += hashed_sz;
        if ((i % 4) == 0 || (i + 1) == req_count) {
            printf("\rChecking SHA-256: %zu/%zu NCAs (%.1f / %.1f MB)...",
                   i + 1, req_count,
                   verified_bytes / (1024.0 * 1024.0),
                   total_content_bytes / (1024.0 * 1024.0));
            fflush(stdout);
            consoleUpdate(NULL);
        }
    }
    printf("\n");

    /* The discovery index initially includes every NCA in the directory.
       Retain only metadata NCAs that passed VerifyAndAddMeta and content
       NCAs that passed the required-content SHA-256 checks above. The
       server can no longer look up unrelated, unvalidated files. */
    size_t retained = 0;
    const size_t discovered = cat->file_count;
    for (size_t i = 0; i < discovered; i++) {
        bool allowed = false;
        for (size_t m = 0; m < cat->meta_count && !allowed; m++) {
            allowed = memcmp(cat->files[i].content_id,
                             cat->metas[m].packaged_info + 32, 16) == 0;
        }
        for (size_t k = 0; k < req_count && !allowed; k++) {
            allowed = memcmp(cat->files[i].content_id,
                             checks[req_indices[k]].content_id, 16) == 0;
        }
        if (allowed) {
            if (retained != i) cat->files[retained] = cat->files[i];
            retained++;
        }
    }
    if (retained == 0) {
        LogMsg(ANSI_RED "No validated files remain in delivery allowlist.\n" ANSI_RESET);
        goto fail;
    }
    cat->file_count = retained;
    LogMsg("Delivery allowlist: %zu validated NCAs; %zu other NCAs excluded.\n",
           retained, discovered - retained);

    free(sys_cnmt_buf);
    free(req_indices);
    free(checks);
    free(cnmts);
    free(io_buf);

    LogMsg(ANSI_GREEN "%s VALIDATED: %u sub-metas + %zu content NCAs (%.2f MB) SHA-256 OK!\n" ANSI_RESET,
           exfat_only ? "exFAT package" : "Firmware",
           verified_meta_cnt, req_count, total_content_bytes / (1024.0 * 1024.0));
    LogMsg("Catalog (%s): %zu NCAs, %zu metas | SysUp=0x%016llx v0x%08x has_exfat=%d\n",
           fw_dir, cat->file_count, cat->meta_count,
           (unsigned long long)cat->sysupdate_id, cat->sysupdate_version,
           cat->has_exfat ? 1 : 0);
    return true;

fail:
    free(sys_cnmt_buf);
    free(req_indices);
    free(checks);
    free(cnmts);
    free(io_buf);
    CatalogFree(cat);
    return false;
}

const CatalogFile *CatalogFindFile(const FirmwareCatalog *cat, const u8 content_id[16]) {
    for (size_t i = 0; i < cat->file_count; i++) {
        if (memcmp(cat->files[i].content_id, content_id, 16) == 0) {
            return &cat->files[i];
        }
    }
    return NULL;
}

const CatalogMeta *CatalogFindMeta(const FirmwareCatalog *cat, u64 title_id, u32 version, u8 meta_type) {
    for (size_t i = 0; i < cat->meta_count; i++) {
        const CatalogMeta *m = &cat->metas[i];
        if (m->title_id == title_id && m->version == version && m->meta_type == meta_type) {
            return m;
        }
    }
    /* No fallback to a different metadata version. */
    return NULL;
}
