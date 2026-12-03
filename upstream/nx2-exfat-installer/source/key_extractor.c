#include "key_extractor.h"
#include "log.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define NS_PROGRAM_ID      0x010000000000001FULL
#define MAX_KEYGEN         0x20
#define NCA_HEADER_SIZE    0xC00
#define NSO_HEADER_SIZE    0x100
#define READ_CHUNK_SIZE    0x10000

typedef struct {
    bool has_header_key;
    u8 header_key[32];

    bool has_kaek[3][MAX_KEYGEN];
    u8 kaek[3][MAX_KEYGEN][16];

    bool has_master[MAX_KEYGEN];
    u8 master[MAX_KEYGEN][16];

    bool has_aes_kek_src;
    u8 aes_kek_src[16];
    bool has_aes_key_src;
    u8 aes_key_src[16];
    bool has_kaek_src[3];
    u8 kaek_src[3][16];
} ProdKeySet;

typedef struct {
    FILE *fp;
    u64 nca_size;
    bool encrypted;
    Aes128CtrContext ctr_ctx;
    u64 upper_iv;
    u64 section_start;
    u64 pfs0_abs_offset;
    u64 pfs0_size;
} NcaPfs0Reader;

static u32 ReadLe32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u64 ReadLe64(const u8 *p) {
    return (u64)ReadLe32(p) | ((u64)ReadLe32(p + 4) << 32);
}

static void WriteBe64(u8 *dst, u64 v) {
    for (int i = 0; i < 8; i++) {
        dst[i] = (u8)((v >> ((7 - i) * 8)) & 0xffu);
    }
}

static char *TrimStr(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static bool ParseHexExact(const char *s, u8 *out, size_t expected_bytes) {
    size_t len = strlen(s);
    if (len != expected_bytes * 2) return false;
    for (size_t i = 0; i < expected_bytes; i++) {
        if (!isxdigit((unsigned char)s[i * 2]) || !isxdigit((unsigned char)s[i * 2 + 1])) {
            return false;
        }
        unsigned int b = 0;
        sscanf(&s[i * 2], "%2x", &b);
        out[i] = (u8)b;
    }
    return true;
}

static bool LoadProdKeys(ProdKeySet *keys, const char *data_dir) {
    memset(keys, 0, sizeof(*keys));

    if (!data_dir || data_dir[0] == '\0' || strlen(data_dir) >= 280) {
        return false;
    }

    char cand_paths[2][320];
    snprintf(cand_paths[0], sizeof(cand_paths[0]), "%s/prod.keys", data_dir);
    snprintf(cand_paths[1], sizeof(cand_paths[1]), "sdmc:/switch/prod.keys");

    FILE *f = NULL;
    const char *used_path = NULL;
    for (size_t i = 0; i < 2; i++) {
        f = fopen(cand_paths[i], "r");
        if (f) {
            used_path = cand_paths[i];
            break;
        }
    }
    if (!f) {
        return false;
    }

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char *p = TrimStr(line);
        if (*p == '\0' || *p == '#' || *p == ';') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = TrimStr(p);
        char *v = TrimStr(eq + 1);
        for (char *c = k; *c; c++) *c = (char)tolower((unsigned char)*c);

        if (strcmp(k, "header_key") == 0) {
            keys->has_header_key = ParseHexExact(v, keys->header_key, 32);
        } else if (strcmp(k, "aes_kek_generation_source") == 0) {
            keys->has_aes_kek_src = ParseHexExact(v, keys->aes_kek_src, 16);
        } else if (strcmp(k, "aes_key_generation_source") == 0) {
            keys->has_aes_key_src = ParseHexExact(v, keys->aes_key_src, 16);
        } else if (strcmp(k, "key_area_key_application_source") == 0) {
            keys->has_kaek_src[0] = ParseHexExact(v, keys->kaek_src[0], 16);
        } else if (strcmp(k, "key_area_key_ocean_source") == 0) {
            keys->has_kaek_src[1] = ParseHexExact(v, keys->kaek_src[1], 16);
        } else if (strcmp(k, "key_area_key_system_source") == 0) {
            keys->has_kaek_src[2] = ParseHexExact(v, keys->kaek_src[2], 16);
        } else if (strncmp(k, "master_key_", 11) == 0 && strlen(k) == 13) {
            unsigned int idx = 0;
            if (isxdigit((unsigned char)k[11]) && isxdigit((unsigned char)k[12]) &&
                sscanf(k + 11, "%2x", &idx) == 1 && idx < MAX_KEYGEN) {
                keys->has_master[idx] = ParseHexExact(v, keys->master[idx], 16);
            }
        } else {
            static const char *kKaekPrefixes[3] = {
                "key_area_key_application_",
                "key_area_key_ocean_",
                "key_area_key_system_",
            };
            for (int t = 0; t < 3; t++) {
                size_t plen = strlen(kKaekPrefixes[t]);
                if (strncmp(k, kKaekPrefixes[t], plen) == 0 && strlen(k) == plen + 2) {
                    unsigned int idx = 0;
                    if (isxdigit((unsigned char)k[plen]) && isxdigit((unsigned char)k[plen + 1]) &&
                        sscanf(k + plen, "%2x", &idx) == 1 && idx < MAX_KEYGEN) {
                        keys->has_kaek[t][idx] = ParseHexExact(v, keys->kaek[t][idx], 16);
                    }
                    break;
                }
            }
        }
    }
    fclose(f);

    if (!keys->has_header_key) {
        LogMsg(ANSI_RED "keys: missing header_key in %s\n" ANSI_RESET, used_path);
        return false;
    }
    LogMsg("keys: loaded %s\n", used_path);
    return true;
}

static bool DeriveKeyAreaKey(const ProdKeySet *keys, u8 kaek_type, u8 key_idx, u8 out[16]) {
    if (kaek_type >= 3 || key_idx >= MAX_KEYGEN) return false;
    if (keys->has_kaek[kaek_type][key_idx]) {
        memcpy(out, keys->kaek[kaek_type][key_idx], 16);
        return true;
    }
    if (!keys->has_master[key_idx] || !keys->has_kaek_src[kaek_type] ||
        !keys->has_aes_kek_src || !keys->has_aes_key_src) {
        return false;
    }

    u8 kek1[16], kek2[16];
    Aes128Context ctx;
    aes128ContextCreate(&ctx, keys->master[key_idx], false);
    aes128DecryptBlock(&ctx, kek1, keys->kaek_src[kaek_type]);
    aes128ContextCreate(&ctx, kek1, false);
    aes128DecryptBlock(&ctx, kek2, keys->aes_kek_src);
    aes128ContextCreate(&ctx, kek2, false);
    aes128DecryptBlock(&ctx, out, keys->aes_key_src);

    memset(kek1, 0, sizeof(kek1));
    memset(kek2, 0, sizeof(kek2));
    memset(&ctx, 0, sizeof(ctx));
    return true;
}

static bool EndsWith(const char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t suflen = strlen(suffix);
    return slen >= suflen && strcmp(s + slen - suflen, suffix) == 0;
}

static bool FileIsNsProgramNca(const char *path, const u8 header_key[32]) {
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < NCA_HEADER_SIZE) {
        return false;
    }

    FILE *f = fopen(path, "rb");
    if (!f) return false;

    u8 enc_hdr[0x400];
    size_t rd = fread(enc_hdr, 1, sizeof(enc_hdr), f);
    fclose(f);
    if (rd != sizeof(enc_hdr)) return false;

    u8 dec_hdr[0x400];
    Aes128XtsContext xts;
    aes128XtsContextCreate(&xts, header_key, header_key + 16, false);
    for (u64 sec = 0; sec < 2; sec++) {
        aes128XtsContextResetSector(&xts, sec, true);
        aes128XtsDecrypt(&xts, dec_hdr + sec * 0x200, enc_hdr + sec * 0x200, 0x200);
    }
    memset(&xts, 0, sizeof(xts));

    bool match = (memcmp(dec_hdr + 0x200, "NCA3", 4) == 0) &&
                 (dec_hdr[0x205] == 0) &&
                 (ReadLe64(dec_hdr + 0x210) == NS_PROGRAM_ID);
    memset(dec_hdr, 0, sizeof(dec_hdr));
    return match;
}

static bool FindNsProgramNcaInDir(const char *dir_path,
                                  const u8 header_key[32],
                                  char *out_path,
                                  size_t out_sz,
                                  int depth) {
    DIR *d = opendir(dir_path);
    if (!d) return false;

    bool found = false;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.') continue;
        if (strlen(dir_path) + 1 + strlen(name) >= sizeof(char[512])) continue;

        char full[512];
        int nlen = snprintf(full, sizeof(full), "%.255s/%.254s", dir_path, name);
        if (nlen < 0 || (size_t)nlen >= sizeof(full)) continue;

        struct stat st;
        if (stat(full, &st) != 0) continue;

        if (S_ISDIR(st.st_mode)) {
            if (depth == 0 && FindNsProgramNcaInDir(full, header_key, out_path, out_sz, depth + 1)) {
                found = true;
                break;
            }
            continue;
        }

        if (!S_ISREG(st.st_mode)) continue;
        if (!EndsWith(name, ".nca") || EndsWith(name, ".cnmt.nca")) continue;

        if (FileIsNsProgramNca(full, header_key)) {
            snprintf(out_path, out_sz, "%s", full);
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

static void CloseNcaPfs0(NcaPfs0Reader *r) {
    if (r->fp) {
        fclose(r->fp);
    }
    memset(r, 0, sizeof(*r));
}

static bool ReadFileAt(FILE *fp, u64 offset, void *dst, size_t len) {
    if (fseeko(fp, (off_t)offset, SEEK_SET) != 0) return false;
    return fread(dst, 1, len, fp) == len;
}

static bool OpenSdProgramNcaPfs0(NcaPfs0Reader *r, const ProdKeySet *keys, const char *nca_path) {
    memset(r, 0, sizeof(*r));

    struct stat st;
    if (stat(nca_path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < NCA_HEADER_SIZE) {
        LogMsg(ANSI_RED "keys: invalid NCA file %s\n" ANSI_RESET, nca_path);
        return false;
    }
    r->nca_size = (u64)st.st_size;

    r->fp = fopen(nca_path, "rb");
    if (!r->fp) {
        LogMsg(ANSI_RED "keys: failed opening %s\n" ANSI_RESET, nca_path);
        return false;
    }

    u8 enc_hdr[NCA_HEADER_SIZE];
    u8 hdr[NCA_HEADER_SIZE];
    if (!ReadFileAt(r->fp, 0, enc_hdr, sizeof(enc_hdr))) {
        LogMsg(ANSI_RED "keys: failed reading NCA header %s\n" ANSI_RESET, nca_path);
        CloseNcaPfs0(r);
        return false;
    }

    Aes128XtsContext xts;
    aes128XtsContextCreate(&xts, keys->header_key, keys->header_key + 16, false);
    for (u64 sec = 0; sec < 6; sec++) {
        aes128XtsContextResetSector(&xts, sec, true);
        aes128XtsDecrypt(&xts, hdr + sec * 0x200, enc_hdr + sec * 0x200, 0x200);
    }
    memset(&xts, 0, sizeof(xts));

    if (memcmp(hdr + 0x200, "NCA3", 4) != 0) {
        LogMsg(ANSI_RED "keys: unexpected NCA magic (prod.keys header_key mismatch?)\n" ANSI_RESET);
        CloseNcaPfs0(r);
        return false;
    }

    u8 key_gen = hdr[0x206];
    if (hdr[0x220] > key_gen) key_gen = hdr[0x220];
    u8 key_idx = (key_gen > 0) ? (u8)(key_gen - 1) : 0;
    u8 kaek_type = hdr[0x207];

    const u8 *sec0_entry = hdr + 0x240;
    u32 sec0_start_blk = ReadLe32(sec0_entry + 0);
    u32 sec0_end_blk = ReadLe32(sec0_entry + 4);
    if (sec0_end_blk <= sec0_start_blk) {
        LogMsg(ANSI_RED "keys: empty NCA section 0\n" ANSI_RESET);
        CloseNcaPfs0(r);
        return false;
    }
    r->section_start = (u64)sec0_start_blk * 0x200ULL;
    u64 sec0_end = (u64)sec0_end_blk * 0x200ULL;
    if (sec0_end > r->nca_size) {
        CloseNcaPfs0(r);
        return false;
    }

    const u8 *fs_hdr = hdr + 0x400;
    u8 fs_type = fs_hdr[0x02];
    u8 hash_type = fs_hdr[0x03];
    u8 crypt_type = fs_hdr[0x04];
    if (fs_type != 1 || (crypt_type != 1 && crypt_type != 3)) {
        LogMsg(ANSI_RED "keys: unsupported NCA section 0 format (fs=%u crypt=%u)\n" ANSI_RESET,
               fs_type, crypt_type);
        CloseNcaPfs0(r);
        return false;
    }

    u64 pfs0_rel = 0;
    u64 pfs0_sz = sec0_end - r->section_start;
    if (hash_type == 2) {
        u32 layer_cnt = ReadLe32(fs_hdr + 0x2C);
        if (layer_cnt == 0 || layer_cnt > 5) {
            CloseNcaPfs0(r);
            return false;
        }
        const u8 *reg = fs_hdr + 0x30 + (size_t)(layer_cnt - 1) * 16u;
        pfs0_rel = ReadLe64(reg + 0);
        pfs0_sz = ReadLe64(reg + 8);
    }

    if (pfs0_rel + pfs0_sz > sec0_end - r->section_start || pfs0_sz < 0x10) {
        CloseNcaPfs0(r);
        return false;
    }
    r->pfs0_abs_offset = r->section_start + pfs0_rel;
    r->pfs0_size = pfs0_sz;

    if (crypt_type == 3) {
        u8 kaek[16], dec_ctr_key[16], iv[16] = {0};
        if (!DeriveKeyAreaKey(keys, kaek_type, key_idx, kaek)) {
            LogMsg(ANSI_RED "keys: missing key_area_key (type=%u idx=0x%02x) in prod.keys\n" ANSI_RESET,
                   kaek_type, key_idx);
            CloseNcaPfs0(r);
            return false;
        }
        Aes128Context ecb;
        aes128ContextCreate(&ecb, kaek, false);
        aes128DecryptBlock(&ecb, dec_ctr_key, hdr + 0x320);
        memset(kaek, 0, sizeof(kaek));
        memset(&ecb, 0, sizeof(ecb));

        r->encrypted = true;
        r->upper_iv = ReadLe64(fs_hdr + 0x140);
        aes128CtrContextCreate(&r->ctr_ctx, dec_ctr_key, iv);
        memset(dec_ctr_key, 0, sizeof(dec_ctr_key));
    }

    memset(hdr, 0, sizeof(hdr));
    return true;
}

static bool ReadPfs0Range(NcaPfs0Reader *r, u64 pfs0_rel, void *dst, size_t len) {
    if (pfs0_rel > r->pfs0_size || len > r->pfs0_size - pfs0_rel) return false;
    if (len == 0) return true;

    u64 abs_off = r->pfs0_abs_offset + pfs0_rel;
    if (!r->encrypted) {
        return ReadFileAt(r->fp, abs_off, dst, len);
    }

    u8 *chunk = malloc(READ_CHUNK_SIZE);
    if (!chunk) return false;

    u64 aligned_off = abs_off & ~0xFULL;
    size_t lead = (size_t)(abs_off - aligned_off);
    size_t done = 0;
    u8 *out = (u8 *)dst;

    while (done < len) {
        size_t need = len - done;
        size_t chunk_plain = (done == 0) ? (need + lead) : need;
        size_t aligned_sz = (chunk_plain + 0xFULL) & ~0xFULL;
        if (aligned_sz > READ_CHUNK_SIZE) aligned_sz = READ_CHUNK_SIZE;

        u64 cur_abs = aligned_off + ((done == 0) ? 0 : (done + lead));
        if (!ReadFileAt(r->fp, cur_abs, chunk, aligned_sz)) {
            free(chunk);
            return false;
        }

        u8 iv[16];
        WriteBe64(iv + 0, r->upper_iv);
        WriteBe64(iv + 8, cur_abs >> 4);
        aes128CtrContextResetCtr(&r->ctr_ctx, iv);
        aes128CtrCrypt(&r->ctr_ctx, chunk, chunk, aligned_sz);

        size_t skip = (done == 0) ? lead : 0;
        size_t take = aligned_sz - skip;
        if (take > len - done) take = len - done;
        memcpy(out + done, chunk + skip, take);
        done += take;
    }

    free(chunk);
    return true;
}

static bool FindPfs0File(NcaPfs0Reader *r, const char *target_name, u64 *out_rel, u64 *out_size) {
    u8 pfs_hdr[16];
    if (!ReadPfs0Range(r, 0, pfs_hdr, sizeof(pfs_hdr))) return false;
    if (memcmp(pfs_hdr, "PFS0", 4) != 0) {
        LogMsg(ANSI_RED "keys: invalid PFS0 header (bad prod.keys key?)\n" ANSI_RESET);
        return false;
    }

    u32 num_files = ReadLe32(pfs_hdr + 4);
    u32 str_size = ReadLe32(pfs_hdr + 8);
    if (num_files == 0 || num_files > 256 || str_size > 0x10000) return false;

    size_t meta_sz = (size_t)num_files * 24u + (size_t)str_size;
    u8 *meta = malloc(meta_sz);
    if (!meta) return false;

    if (!ReadPfs0Range(r, 16, meta, meta_sz)) {
        free(meta);
        return false;
    }

    const u8 *entries = meta;
    const char *strtab = (const char *)(meta + (size_t)num_files * 24u);
    u64 data_base = 16ULL + (u64)meta_sz;
    bool found = false;

    for (u32 i = 0; i < num_files; i++) {
        const u8 *e = entries + i * 24u;
        u64 foff = ReadLe64(e + 0);
        u64 fsz = ReadLe64(e + 8);
        u32 noff = ReadLe32(e + 16);
        if (noff < str_size && strncmp(strtab + noff, target_name, str_size - noff) == 0) {
            *out_rel = data_base + foff;
            *out_size = fsz;
            found = true;
            break;
        }
    }

    free(meta);
    return found;
}

static bool Lz4DecompressBlock(const u8 *src, size_t src_len, u8 *dst, size_t dst_len) {
    size_t si = 0, di = 0;
    while (si < src_len) {
        u8 tok = src[si++];
        size_t lit = tok >> 4;
        if (lit == 15) {
            while (si < src_len) {
                u8 b = src[si++];
                lit += b;
                if (b != 255) break;
            }
        }
        if (si + lit > src_len || di + lit > dst_len) return false;
        if (lit > 0) {
            memcpy(dst + di, src + si, lit);
            si += lit;
            di += lit;
        }
        if (si >= src_len) break;
        if (si + 2 > src_len) return false;
        size_t off = (size_t)src[si] | ((size_t)src[si + 1] << 8);
        si += 2;
        if (off == 0 || off > di) return false;

        size_t mlen = (tok & 0xfu) + 4u;
        if ((tok & 0xfu) == 15) {
            while (si < src_len) {
                u8 b = src[si++];
                mlen += b;
                if (b != 255) break;
            }
        }
        if (di + mlen > dst_len) return false;
        for (size_t k = 0; k < mlen; k++) {
            dst[di] = dst[di - off];
            di++;
        }
    }
    return di == dst_len;
}

typedef struct {
    u64 text_va;
    u32 text_off;
    u32 text_mem;
    u32 text_comp;
    u32 ro_off;
    u32 ro_mem;
    u32 ro_sz;
    u32 ro_comp;
    u32 flags;
    u64 main_rel;
    u64 main_size;
} NsoLayout;

static bool ParseMainNsoHeader(NcaPfs0Reader *r, NsoLayout *nso) {
    memset(nso, 0, sizeof(*nso));
    if (!FindPfs0File(r, "main", &nso->main_rel, &nso->main_size) || nso->main_size < NSO_HEADER_SIZE) {
        LogMsg(ANSI_RED "keys: 'main' NSO not found in ExeFS\n" ANSI_RESET);
        return false;
    }

    u8 hdr[NSO_HEADER_SIZE];
    if (!ReadPfs0Range(r, nso->main_rel, hdr, sizeof(hdr))) return false;
    if (memcmp(hdr, "NSO0", 4) != 0) {
        LogMsg(ANSI_RED "keys: invalid NSO0 magic\n" ANSI_RESET);
        return false;
    }

    nso->flags     = ReadLe32(hdr + 0x0C);
    nso->text_off  = ReadLe32(hdr + 0x10);
    nso->text_va   = ReadLe32(hdr + 0x14);
    nso->text_mem  = ReadLe32(hdr + 0x18);
    nso->ro_off    = ReadLe32(hdr + 0x20);
    nso->ro_mem    = ReadLe32(hdr + 0x24);
    nso->ro_sz     = ReadLe32(hdr + 0x28);
    nso->text_comp = ReadLe32(hdr + 0x60);
    nso->ro_comp   = ReadLe32(hdr + 0x64);

    return nso->text_mem >= 0x1000 && nso->ro_sz >= 0x100 &&
           nso->text_mem <= (32u * 1024u * 1024u) && nso->ro_sz <= (16u * 1024u * 1024u);
}

static u8 *LoadNsoSegment(NcaPfs0Reader *r, const NsoLayout *nso, bool is_rodata) {
    u32 foff = is_rodata ? nso->ro_off : nso->text_off;
    u32 dsz  = is_rodata ? nso->ro_sz  : nso->text_mem;
    u32 csz  = is_rodata ? nso->ro_comp : nso->text_comp;
    bool compressed = (nso->flags & (is_rodata ? 2u : 1u)) != 0;

    u8 *out = malloc(dsz);
    if (!out) return NULL;

    if (!compressed) {
        if (!ReadPfs0Range(r, nso->main_rel + foff, out, dsz)) {
            free(out);
            return NULL;
        }
        return out;
    }

    u8 *comp = malloc(csz);
    if (!comp) {
        free(out);
        return NULL;
    }
    if (!ReadPfs0Range(r, nso->main_rel + foff, comp, csz) ||
        !Lz4DecompressBlock(comp, csz, out, dsz)) {
        free(comp);
        free(out);
        return NULL;
    }
    free(comp);
    return out;
}

static bool DecodePcRelAddr(const u8 *text, u64 text_va, size_t text_sz, size_t pos, u64 *out_va) {
    if (pos + 4 > text_sz) return false;
    u32 i0 = ReadLe32(text + pos);
    u32 op = i0 & 0x9f000000u;

    u32 immlo = (i0 >> 29) & 0x3u;
    u32 immhi = (i0 >> 5) & 0x7ffffu;
    s64 imm = (s64)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm -= (1LL << 21);

    u64 va = text_va + (u64)pos;
    if (op == 0x10000000u) {
        *out_va = (u64)((s64)va + imm);
        return true;
    }
    if (op != 0x90000000u) return false;

    u32 rd = i0 & 0x1fu;
    u64 page = (u64)((s64)(va & ~0xfffULL) + (imm << 12));

    for (size_t k = 1; k <= 6 && pos + k * 4u + 4u <= text_sz; k++) {
        u32 i1 = ReadLe32(text + pos + k * 4u);
        if ((i1 & 0xffc00000u) == 0x91000000u && ((i1 >> 5) & 0x1fu) == rd) {
            *out_va = page + ((i1 >> 10) & 0xfffu);
            return true;
        }
        if ((i1 & 0xffc00000u) == 0x3dc00000u && ((i1 >> 5) & 0x1fu) == rd) {
            *out_va = page + (((u64)((i1 >> 10) & 0xfffu)) << 4);
            return true;
        }
    }
    return false;
}

bool KeyExtractorGetHmacKeyFromSd(u8 out_key[32],
                                  const char *data_dir,
                                  const NsSystemDeliveryInfo *local_info) {
    memset(out_key, 0, 32);

    ProdKeySet keys;
    if (!LoadProdKeys(&keys, data_dir)) {
        return false;
    }

    static const char *const kNx1Dirs[] = { "nx1_fw", "NX1_FW", "nx1_firmware" };
    char ns_nca_path[512] = {0};
    bool found_nca = false;
    for (size_t i = 0; i < sizeof(kNx1Dirs) / sizeof(kNx1Dirs[0]); i++) {
        char dir[320];
        snprintf(dir, sizeof(dir), "%.255s/%s", data_dir, kNx1Dirs[i]);
        if (FindNsProgramNcaInDir(dir, keys.header_key, ns_nca_path, sizeof(ns_nca_path), 0)) {
            found_nca = true;
            break;
        }
    }

    if (!found_nca) {
        memset(&keys, 0, sizeof(keys));
        LogMsg(ANSI_RED "keys: Switch 1 ns Program NCA (0x%016llx) not found in %s/nx1_fw/\n" ANSI_RESET,
               (unsigned long long)NS_PROGRAM_ID, data_dir);
        return false;
    }
    LogMsg("keys: found Switch 1 ns NCA: %s\n", ns_nca_path);

    NcaPfs0Reader reader;
    if (!OpenSdProgramNcaPfs0(&reader, &keys, ns_nca_path)) {
        memset(&keys, 0, sizeof(keys));
        return false;
    }
    memset(&keys, 0, sizeof(keys));

    NsoLayout nso;
    if (!ParseMainNsoHeader(&reader, &nso)) {
        CloseNcaPfs0(&reader);
        return false;
    }

    u8 *text = LoadNsoSegment(&reader, &nso, false);
    if (!text) {
        CloseNcaPfs0(&reader);
        return false;
    }

    /* Locate PC-relative targets preceding `mov wR, #0x4610; movk wR, #0x7, lsl #16` (Result 0x74610). */
    u64 cands[32];
    size_t cand_count = 0;
    for (size_t pos = 0; pos + 8 <= nso.text_mem; pos += 4) {
        u32 i0 = ReadLe32(text + pos);
        u32 i1 = ReadLe32(text + pos + 4);
        if ((i0 & 0xffffffe0u) == 0x5288c200u && (i1 & 0xffffffe0u) == 0x72a000e0u &&
            (i0 & 0x1fu) == (i1 & 0x1fu)) {
            for (size_t back = 1; back <= 48 && pos >= back * 4u; back++) {
                u64 target = 0;
                if (DecodePcRelAddr(text, nso.text_va, nso.text_mem, pos - back * 4u, &target) &&
                    target >= nso.ro_mem && target + 32ULL <= (u64)nso.ro_mem + nso.ro_sz) {
                    bool dup = false;
                    for (size_t c = 0; c < cand_count; c++) {
                        if (cands[c] == target) { dup = true; break; }
                    }
                    if (!dup && cand_count < 32) {
                        cands[cand_count++] = target;
                    }
                }
            }
        }
    }
    free(text);

    if (cand_count == 0) {
        LogMsg(ANSI_RED "keys: no hmac_key candidate found in Switch 1 ns .text\n" ANSI_RESET);
        CloseNcaPfs0(&reader);
        return false;
    }

    u8 *ro = LoadNsoSegment(&reader, &nso, true);
    CloseNcaPfs0(&reader);
    if (!ro) return false;

    bool ok = false;
    for (size_t c = 0; c < cand_count; c++) {
        const u8 *kptr = ro + (cands[c] - nso.ro_mem);
        if (local_info) {
            u8 mac[32];
            hmacSha256CalculateMac(mac, kptr, 32, &local_info->data, sizeof(local_info->data));
            if (memcmp(mac, local_info->hmac, 32) == 0) {
                memcpy(out_key, kptr, 32);
                memset(mac, 0, sizeof(mac));
                ok = true;
                break;
            }
            memset(mac, 0, sizeof(mac));
        } else if (cand_count == 1) {
            memcpy(out_key, kptr, 32);
            ok = true;
            break;
        }
    }

    memset(ro, 0, nso.ro_sz);
    free(ro);

    if (!ok) {
        memset(out_key, 0, 32);
        LogMsg(ANSI_RED "keys: failed verifying extracted hmac_key against nsGetSystemDeliveryInfo\n" ANSI_RESET);
        return false;
    }

    LogMsg(ANSI_GREEN "keys: extracted & verified hmac_key in RAM from Switch 1 ns NCA!\n" ANSI_RESET);
    return true;
}
