#include "eld.h"
#include <string.h>
#include <stdlib.h>

/* BSD/GNU ar format:
   "!<arch>\n"  (8 bytes magic)
   Then repeated:
     ArHdr (60 bytes)
     member data (padded to even)
*/

#define AR_MAGIC  "!<arch>\n"
#define AR_FMAG   "`\n"

/* read a decimal field from an ar header */
static u64 ar_field(const u8 *f, int len) {
    char buf[16] = {0};
    int n = len < 15 ? len : 15;
    memcpy(buf, f, n);
    /* rtrim spaces */
    for (int i = n-1; i >= 0 && buf[i] == ' '; i--) buf[i] = 0;
    return (u64)strtoull(buf, NULL, 10);
}

/* read a string field from an ar header (rtrimmed) */
static void ar_str(const u8 *f, int len, char *out, int outsz) {
    int n = len < outsz-1 ? len : outsz-2;
    memcpy(out, f, n);
    out[n] = 0;
    for (int i = n-1; i >= 0 && (out[i]==' '||out[i]=='/'); i--) out[i]=0;
}

/* ── ar_load ─────────────────────────────────────────────────────────────── */

void ar_load(LD *ld, const char *path) {
    if (ld->narchives >= MAX_ARCHIVES) die("too many archives");

    size_t sz;
    u8 *data = read_file(path, &sz);

    if (sz < 8 || memcmp(data, AR_MAGIC, 8))
        die("%s: not an ar archive", path);

    Archive *ar = &ld->archives[ld->narchives++];
    ar->path    = path;
    ar->data    = data;
    ar->size    = sz;
    ar->index   = NULL;
    ar->nindex  = 0;
    ar->nloaded = 0;

    /* GNU-format extended string table */
    char *ext_strtab   = NULL;
    size_t ext_strtab_sz = 0;

    u32 off = 8;
    while (off + 60 <= (u32)sz) {
        u8 *hdr = data + off;
        /* check fmag */
        if (hdr[58] != '`' || hdr[59] != '\n') {
            off++;
            continue;
        }

        char name[17];
        ar_str(hdr, 16, name, sizeof(name));
        u64 member_sz = ar_field(hdr + 48, 10);
        u32 data_off  = off + 60;

        if (data_off + member_sz > (u64)sz) break;

        /* symbol index table: "/" or "//" (GNU) */
        if (!strcmp(name, "") || !strcmp(name, "/")) {
            /* symbol index: big-endian u32 count, then offsets, then names */
            u8 *p = data + data_off;
            if (member_sz < 4) goto next;
            u32 nsyms = ((u32)p[0]<<24)|((u32)p[1]<<16)|
                        ((u32)p[2]<<8)|(u32)p[3];
            if (4 + nsyms*4 > member_sz) goto next;
            u32 *offsets = (u32 *)(p + 4);
            char *names  = (char *)(p + 4 + nsyms*4);
            u64 names_sz = member_sz - 4 - nsyms*4;

            ar->index = xmalloc(nsyms * sizeof(ArSymEntry));
            ar->nindex = 0;

            size_t npos = 0;
            for (u32 i = 0; i < nsyms && npos < names_sz; i++) {
                const char *sname = names + npos;
                size_t slen = strlen(sname);
                if (ar->nindex < nsyms) {
                    snprintf(ar->index[ar->nindex].sym, 256, "%s", sname);
                    /* big-endian offset */
                    u32 moff = ((u32)((u8*)offsets)[i*4]<<24)|
                               ((u32)((u8*)offsets)[i*4+1]<<16)|
                               ((u32)((u8*)offsets)[i*4+2]<<8)|
                               ((u32)((u8*)offsets)[i*4+3]);
                    ar->index[ar->nindex].offset = moff;
                    ar->nindex++;
                }
                npos += slen + 1;
            }
            goto next;
        }

        /* GNU extended string table: "//" */
        if (!strcmp(name, "//")) {
            ext_strtab    = (char *)(data + data_off);
            ext_strtab_sz = (size_t)member_sz;
            goto next;
        }

        /* regular member — just record offset, don't load yet */
        /* (lazy loading happens in ar_resolve) */

    next:
        off = (u32)(data_off + member_sz);
        if (off & 1) off++; /* pad to even */
    }

    /* if no symbol index was found, build one by scanning members */
    if (!ar->index) {
        /* build a simple member-offset list */
        /* we'll scan on demand in ar_resolve */
        ar->nindex = 0;
    }

    if (verbose)
        fprintf(stderr, "eld: loaded archive %s (%d syms in index)\n",
                path, ar->nindex);
    (void)ext_strtab;
    (void)ext_strtab_sz;
}

/* ── ar_resolve ─────────────────────────────────────────────────────────── */
/* Scan all undefined symbols; if any match an archive index entry,
   load that member.  Returns 1 if anything was loaded (caller retries). */

int ar_resolve(LD *ld) {
    int loaded = 0;

    for (int ai = 0; ai < ld->narchives; ai++) {
        Archive *ar = &ld->archives[ai];
        if (!ar->index) continue;

        for (int si = 0; si < ld->nsyms; si++) {
            Sym *s = &ld->syms[si];
            if (s->defined) continue;
            if (s->bind == STB_LOCAL) continue;
            /* find matching archive symbol */
            for (int xi = 0; xi < ar->nindex; xi++) {
                if (strcmp(ar->index[xi].sym, s->name) != 0) continue;

                u32 moff = ar->index[xi].offset;

                /* check if already loaded */
                int already = 0;
                for (int li = 0; li < ar->nloaded; li++)
                    if (ar->loaded_offsets[li] == moff) { already=1; break; }
                if (already) continue;

                /* record as loaded */
                if (ar->nloaded < MAX_INPUTS)
                    ar->loaded_offsets[ar->nloaded++] = moff;

                /* read member header */
                if (moff + 60 > (u32)ar->size) continue;
                u8 *hdr = ar->data + moff;
                u64 msz = ar_field(hdr + 48, 10);
                u32 doff = moff + 60;
                if (doff + msz > (u64)ar->size) continue;

                /* copy member data (obj_load_buf stores pointer) */
                u8 *mbuf = xmalloc((size_t)msz + 1);
                memcpy(mbuf, ar->data + doff, (size_t)msz);
                mbuf[msz] = 0;

                char mpath[512];
                /* extract member name */
                char mname[17];
                ar_str(hdr, 16, mname, sizeof(mname));
                snprintf(mpath, sizeof(mpath), "%s(%s)", ar->path, mname);

                if (verbose)
                    fprintf(stderr, "eld: extract %s for symbol '%s'\n",
                            mpath, s->name);

                /* check it's an ELF before loading */
                if (msz >= 4 && memcmp(mbuf, ELFMAG, 4) == 0) {
                    obj_load_buf(ld, xstrdup(mpath), mbuf,
                                 (size_t)msz, 1, ar->path);
                    loaded = 1;
                }
                break;
            }
        }
    }

    return loaded;
}
