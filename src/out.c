#include "eld.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

/* ── write helpers ───────────────────────────────────────────────────────── */

static void w8 (FILE *f, u8  v) { fwrite(&v,1,1,f); }
static void w16(FILE *f, u16 v) { u8 b[2]={v,v>>8}; fwrite(b,1,2,f); }
static void w32(FILE *f, u32 v) {
    u8 b[4]={v,v>>8,v>>16,v>>24}; fwrite(b,1,4,f);
}
static void w64(FILE *f, u64 v) {
    u8 b[8]; for(int i=0;i<8;i++) b[i]=(u8)(v>>(i*8)); fwrite(b,1,8,f);
}
static void wpad(FILE *f, u64 n) {
    static const u8 z[4096]={0};
    while (n > 4096) { fwrite(z,1,4096,f); n-=4096; }
    if (n) fwrite(z,1,(size_t)n,f);
}
static u64 wpos(FILE *f) { return (u64)ftell(f); }

/* ── strtab builder ──────────────────────────────────────────────────────── */
typedef struct {
    u8   *data;
    u64   size;
    u64   cap;
} Strtab;

static void strtab_init(Strtab *st) {
    st->cap  = 4096;
    st->data = xmalloc(st->cap);
    st->data[0] = 0; /* index 0 = empty string */
    st->size = 1;
}

static u32 strtab_add(Strtab *st, const char *s) {
    size_t len = strlen(s) + 1;
    while (st->size + len > st->cap) {
        st->cap *= 2;
        st->data = xrealloc(st->data, st->cap);
    }
    u32 idx = (u32)st->size;
    memcpy(st->data + st->size, s, len);
    st->size += len;
    return idx;
}

/* ── write ELF phdr ──────────────────────────────────────────────────────── */
static void write_phdr(FILE *f, u32 type, u32 flags,
                        u64 offset, u64 vaddr,
                        u64 filesz, u64 memsz, u64 align) {
    w32(f, type);
    w32(f, flags);
    w64(f, offset);
    w64(f, vaddr);
    w64(f, vaddr);   /* paddr = vaddr */
    w64(f, filesz);
    w64(f, memsz);
    w64(f, align);
}

/* ── write ELF shdr ──────────────────────────────────────────────────────── */
static void write_shdr(FILE *f,
                        u32 name, u32 type, u64 flags,
                        u64 addr, u64 offset, u64 size,
                        u32 link, u32 info,
                        u64 addralign, u64 entsize) {
    w32(f, name);
    w32(f, type);
    w64(f, flags);
    w64(f, addr);
    w64(f, offset);
    w64(f, size);
    w32(f, link);
    w32(f, info);
    w64(f, addralign);
    w64(f, entsize);
}

/* ── write_exe ───────────────────────────────────────────────────────────── */

void write_exe(LD *ld) {
    /* ── count PT_LOAD segments ───────────────────────────────────────── */
    /* Segments emitted:
       1. text  (RX)
       2. rodata (R)   — unless --no-rosegment
       3. init_array + fini_array (R)
       4. data  (RW)
       5. bss   (RW)
       6. tls   (RW)  — only if .tls non-empty
       Extra phdrs: PT_GNU_STACK, PT_GNU_RELRO
    */

    /* merge .data and .bss into one segment if both present */
    int nphdr = 0;
    u32 phdr_flags[16];
    u32 phdr_types[16];
    int phdr_kind_lo[16]; /* first SK_ in this phdr */
    int phdr_kind_hi[16]; /* last  SK_ in this phdr */

    /* text */
    if (ld->out[SK_TEXT].size) {
        phdr_types[nphdr]    = PT_LOAD;
        phdr_flags[nphdr]    = ld->omagic ? PF_R|PF_W|PF_X : PF_R|PF_X;
        phdr_kind_lo[nphdr]  = SK_TEXT;
        phdr_kind_hi[nphdr]  = ld->no_rosegment ?
                                (ld->out[SK_RODATA].size ? SK_RODATA : SK_TEXT)
                                : SK_TEXT;
        nphdr++;
    }

    /* rodata (separate segment, unless --no-rosegment) */
    if (!ld->no_rosegment && ld->out[SK_RODATA].size) {
        phdr_types[nphdr]    = PT_LOAD;
        phdr_flags[nphdr]    = PF_R;
        phdr_kind_lo[nphdr]  = SK_RODATA;
        phdr_kind_hi[nphdr]  = SK_RODATA;
        nphdr++;
    }

    /* init_array + fini_array */
    if (ld->out[SK_INIT_ARRAY].size || ld->out[SK_FINI_ARRAY].size) {
        phdr_types[nphdr]   = PT_LOAD;
        phdr_flags[nphdr]   = PF_R;
        phdr_kind_lo[nphdr] = SK_INIT_ARRAY;
        phdr_kind_hi[nphdr] = SK_FINI_ARRAY;
        nphdr++;
    }

    /* data + bss in one RW segment */
    int has_rw = ld->out[SK_DATA].size || ld->out[SK_BSS].size;
    if (has_rw) {
        phdr_types[nphdr]   = PT_LOAD;
        phdr_flags[nphdr]   = PF_R|PF_W;
        phdr_kind_lo[nphdr] = SK_DATA;
        phdr_kind_hi[nphdr] = SK_BSS;
        nphdr++;
    }

    /* tls */
    if (ld->out[SK_TLS].size) {
        phdr_types[nphdr]   = PT_TLS;
        phdr_flags[nphdr]   = PF_R;
        phdr_kind_lo[nphdr] = SK_TLS;
        phdr_kind_hi[nphdr] = SK_TLS;
        nphdr++;
    }

    /* PT_GNU_STACK */
    int gnu_stack_idx = -1;
    if (ld->emit_gnu_stack) {
        gnu_stack_idx = nphdr;
        phdr_types[nphdr]   = PT_GNU_STACK;
        phdr_flags[nphdr]   = PF_R|PF_W;  /* NX stack */
        phdr_kind_lo[nphdr] = -1;
        phdr_kind_hi[nphdr] = -1;
        nphdr++;
    }

    /* PT_GNU_RELRO */
    int relro_idx = -1;
    if (ld->emit_relro && ld->out[SK_RODATA].size) {
        relro_idx = nphdr;
        phdr_types[nphdr]   = PT_GNU_RELRO;
        phdr_flags[nphdr]   = PF_R;
        phdr_kind_lo[nphdr] = SK_RODATA;
        phdr_kind_hi[nphdr] = SK_RODATA;
        nphdr++;
    }

    /* ── compute file offset for section data ─────────────────────────── */
    u64 ehdr_sz    = 64;
    u64 phdr_entsz = 56;
    u64 headers_sz = ehdr_sz + (u64)nphdr * phdr_entsz;
    u64 data_foff  = align_up(headers_sz, 0x1000);

    /* recompute file offsets */
    u64 foff = data_foff;
    for (int k = 0; k < SK_COUNT-1; k++) {
        OutSec *o = &ld->out[k];
        if (o->size == 0) continue;
        if (k == SK_BSS || k == SK_TLS) { o->file_offset = 0; continue; }
        foff = align_up(foff, o->align > 0 ? o->align : 1);
        o->file_offset = foff;
        foff += o->size;
    }

    /* build-id note section */
    u8 build_id_bytes[MAX_BUILD_ID];
    int build_id_len = 0;
    u64 build_id_foff = 0;
    u64 build_id_sz   = 0;

    if (ld->emit_build_id) {
        /* note layout: namesz(4) + descsz(4) + type(4) + "GNU\0"(4) + id */
        compute_build_id(ld, build_id_bytes, &build_id_len);
        build_id_sz   = 4 + 4 + 4 + 4 + (u64)build_id_len;
        foff = align_up(foff, 4);
        build_id_foff = foff;
        foff += build_id_sz;
    }

    /* symtab */
    Strtab symstrtab;
    strtab_init(&symstrtab);
    strtab_add(&symstrtab, "");  /* index 0 */

    u64 symtab_foff = 0, symtab_sz = 0;
    u64 strtab_foff = 0, strtab_sz = 0;
    int nsyms_out   = 0;

    if (ld->emit_symtab && ld->strip != STRIP_ALL) {
        /* count symbols to emit */
        for (int i = 0; i < ld->nsyms; i++) {
            Sym *s = &ld->syms[i];
            if (ld->strip == STRIP_ALL) continue;
            if (!s->defined) continue;
            nsyms_out++;
        }
        foff = align_up(foff, 8);
        symtab_foff = foff;
        symtab_sz   = (u64)(nsyms_out + 1) * 24; /* +1 for null sym */
        foff += symtab_sz;
        strtab_foff = foff;
        /* build strtab */
        for (int i = 0; i < ld->nsyms; i++) {
            Sym *s = &ld->syms[i];
            if (!s->defined) continue;
            strtab_add(&symstrtab, s->name);
        }
        strtab_sz = symstrtab.size;
        foff += strtab_sz;
    }

    u64 file_size = foff;

    /* ── open output ──────────────────────────────────────────────────── */
    FILE *fp = fopen(ld->outpath, "wb");
    if (!fp) die("cannot open output '%s' for writing", ld->outpath);

    /* ── ELF header ───────────────────────────────────────────────────── */
    u64 entry_va = 0;
    if (ld->entry_sym >= 0)
        entry_va = ld->syms[ld->entry_sym].value;
    if (!entry_va && ld->out[SK_TEXT].size)
        entry_va = ld->out[SK_TEXT].va;

    u16 etype = ld->shared ? ET_DYN :
                ld->pie    ? ET_DYN : ET_EXEC;

    /* section header count for --emit-shdrs */
    int nshdr = 0;
    int shstrtab_shdr_idx_val = 0;
    if (ld->emit_shdrs) {
        nshdr = 1; /* null */
        for (int k = 0; k < SK_COUNT-1; k++)
            if (ld->out[k].size) nshdr++;
        if (ld->emit_build_id) nshdr++;
        if (ld->emit_symtab && nsyms_out) nshdr += 2; /* symtab + strtab */
        shstrtab_shdr_idx_val = nshdr; /* shstrtab is last */
        nshdr++; /* +1 for .shstrtab itself */
    }

    /* pre-build shstrtab so we know its size for layout */
    Strtab shstr;
    strtab_init(&shstr);
    strtab_add(&shstr, "");
    const char *knames_shstr[] = {
        ".text", ".rodata", ".data", ".bss",
        ".init_array", ".fini_array", ".tls"
    };
    u32 sec_name_offs[SK_COUNT];
    for (int k = 0; k < SK_COUNT-1; k++) {
        if (ld->out[k].size)
            sec_name_offs[k] = strtab_add(&shstr, knames_shstr[k]);
        else
            sec_name_offs[k] = 0;
    }
    u32 note_name_off2   = ld->emit_build_id ? strtab_add(&shstr, ".note.gnu.build-id") : 0;
    u32 symtab_name_off2 = 0, strtab_name_off2 = 0;
    u32 shstr_name_off2  = strtab_add(&shstr, ".shstrtab");
    if (ld->emit_symtab && nsyms_out) {
        symtab_name_off2 = strtab_add(&shstr, ".symtab");
        strtab_name_off2 = strtab_add(&shstr, ".strtab");
    }

    /* shstrtab goes right after file data, before shdrs */
    u64 shstrtab_foff = 0;
    u64 shoff = 0;
    if (nshdr) {
        shstrtab_foff = align_up(file_size, 8);
        shoff = align_up(shstrtab_foff + shstr.size, 8);
    }

    fwrite("\x7f""ELF",1,4,fp);
    w8(fp, ELFCLASS64);
    w8(fp, ELFDATA2LSB);
    w8(fp, EV_CURRENT);
    w8(fp, ELFOSABI_NONE);
    wpad(fp, 8);
    w16(fp, etype);
    w16(fp, EM_AARCH64);
    w32(fp, EV_CURRENT);
    w64(fp, entry_va);
    w64(fp, ehdr_sz);      /* e_phoff */
    w64(fp, shoff);        /* e_shoff */
    w32(fp, 0);            /* e_flags */
    w16(fp, (u16)ehdr_sz);
    w16(fp, (u16)phdr_entsz);
    w16(fp, (u16)nphdr);
    w16(fp, 64);           /* e_shentsize */
    w16(fp, (u16)nshdr);
    w16(fp, nshdr ? (u16)shstrtab_shdr_idx_val : 0); /* e_shstrndx */

    /* ── program headers ──────────────────────────────────────────────── */
    for (int pi = 0; pi < nphdr; pi++) {
        int lo = phdr_kind_lo[pi];
        int hi = phdr_kind_hi[pi];

        if (phdr_types[pi] == PT_GNU_STACK) {
            u64 ssz = ld->stack_size ? ld->stack_size : 0;
            write_phdr(fp, PT_GNU_STACK, phdr_flags[pi],
                       0, 0, 0, ssz, 0x10);
            continue;
        }
        if (phdr_types[pi] == PT_GNU_RELRO) {
            OutSec *ro = &ld->out[SK_RODATA];
            write_phdr(fp, PT_GNU_RELRO, PF_R,
                       ro->file_offset, ro->va, ro->size, ro->size, 1);
            continue;
        }

        if (lo < 0) continue;

        /* find first and last non-empty section in range */
        u64 va_lo    = 0, va_hi = 0;
        u64 foff_lo  = 0;
        u64 filesz   = 0;
        u64 memsz    = 0;
        u64 seg_align = 0x1000;
        int first_found = 0;

        for (int k = lo; k <= hi; k++) {
            OutSec *o = &ld->out[k];
            if (o->size == 0) continue;
            if (o->align > seg_align) seg_align = o->align;
            if (!first_found) {
                va_lo   = o->va;
                foff_lo = (k == SK_BSS || k == SK_TLS) ? 0 : o->file_offset;
                first_found = 1;
            }
            va_hi = o->va + o->size;
            if (k != SK_BSS && k != SK_TLS) {
                filesz = o->file_offset + o->size - foff_lo;
            }
            memsz = va_hi - va_lo;
        }

        if (!first_found) {
            write_phdr(fp, phdr_types[pi], phdr_flags[pi],
                       0, 0, 0, 0, 0x1000);
            continue;
        }

        write_phdr(fp, phdr_types[pi], phdr_flags[pi],
                   foff_lo, va_lo, filesz, memsz, seg_align);
    }

    /* ── section data ─────────────────────────────────────────────────── */
    for (int k = 0; k < SK_COUNT-1; k++) {
        OutSec *o = &ld->out[k];
        if (o->size == 0 || k == SK_BSS || k == SK_TLS) continue;

        u64 cur = wpos(fp);
        if (cur < o->file_offset)
            wpad(fp, o->file_offset - cur);
        else if (cur > o->file_offset)
            die("internal: file offset mismatch for %s "
                "(at 0x%llx, expected 0x%llx)", o->name,
                (unsigned long long)cur,
                (unsigned long long)o->file_offset);

        fwrite(o->data, 1, o->size, fp);
    }

    /* ── build-id note ────────────────────────────────────────────────── */
    if (ld->emit_build_id) {
        u64 cur = wpos(fp);
        if (cur < build_id_foff) wpad(fp, build_id_foff - cur);
        /* namesz=4, descsz=build_id_len, type=NT_GNU_BUILD_ID */
        w32(fp, 4);                         /* namesz */
        w32(fp, (u32)build_id_len);         /* descsz */
        w32(fp, NT_GNU_BUILD_ID);           /* type */
        fwrite("GNU", 1, 4, fp);            /* name + null */
        fwrite(build_id_bytes, 1, (size_t)build_id_len, fp);
    }

    /* ── symtab ───────────────────────────────────────────────────────── */
    if (ld->emit_symtab && ld->strip != STRIP_ALL && nsyms_out > 0) {
        u64 cur = wpos(fp);
        if (cur < symtab_foff) wpad(fp, symtab_foff - cur);

        /* null sym */
        wpad(fp, 24);

        /* build final strtab in one pass, emit symtab referencing it */
        Strtab st2;
        strtab_init(&st2);
        strtab_add(&st2, "");  /* index 0 */

        /* pre-build strtab offsets for all syms */
        int *sym_name_offs = xmalloc(ld->nsyms * sizeof(int));
        for (int i = 0; i < ld->nsyms; i++) {
            Sym *s = &ld->syms[i];
            if (!s->defined) { sym_name_offs[i] = 0; continue; }
            sym_name_offs[i] = (int)strtab_add(&st2, s->name);
        }

        for (int i = 0; i < ld->nsyms; i++) {
            Sym *s = &ld->syms[i];
            if (!s->defined) continue;
            u32 name_off = (u32)sym_name_offs[i];
            w32(fp, name_off);
            w8(fp, (u8)ELF64_ST_INFO(s->bind, s->type));
            w8(fp, (u8)(s->visibility & 3));
            u16 shndx = SHN_ABS;
            if (s->isec_idx >= 0) {
                InputSec *is = &ld->isecs[s->isec_idx];
                shndx = (u16)(is->kind + 1);
            }
            w16(fp, shndx);
            w64(fp, s->value);
            w64(fp, s->size);
        }
        free(sym_name_offs);

        /* strtab */
        cur = wpos(fp);
        if (cur < strtab_foff) wpad(fp, strtab_foff - cur);
        fwrite(st2.data, 1, st2.size, fp);
        free(st2.data);
    }

    /* ── section headers ──────────────────────────────────────────────── */
    if (nshdr > 0) {
        /* write shstrtab */
        u64 cur = wpos(fp);
        if (cur < shstrtab_foff) wpad(fp, shstrtab_foff - cur);
        fwrite(shstr.data, 1, shstr.size, fp);

        /* pad to shoff */
        cur = wpos(fp);
        if (cur < shoff) wpad(fp, shoff - cur);

        /* determine section indices */
        int shdr_idx = 1;
        int symtab_shidx = 0, strtab_shidx = 0;
        for (int k = 0; k < SK_COUNT-1; k++)
            if (ld->out[k].size) shdr_idx++;
        if (ld->emit_build_id) shdr_idx++;
        if (ld->emit_symtab && nsyms_out) {
            symtab_shidx = shdr_idx++;
            strtab_shidx = shdr_idx++;
        }
        /* shstrtab_shdr_idx_val already set */

        u32 sh_types[] = {
            SHT_PROGBITS, SHT_PROGBITS, SHT_PROGBITS, SHT_NOBITS,
            SHT_INIT_ARRAY, SHT_FINI_ARRAY, SHT_PROGBITS
        };
        u64 sh_flags_arr[] = {
            SHF_ALLOC|SHF_EXECINSTR,
            SHF_ALLOC,
            SHF_ALLOC|SHF_WRITE,
            SHF_ALLOC|SHF_WRITE,
            SHF_ALLOC|SHF_WRITE,
            SHF_ALLOC|SHF_WRITE,
            SHF_ALLOC|SHF_WRITE|SHF_TLS,
        };

        /* null shdr */
        write_shdr(fp, 0,0,0,0,0,0,0,0,0,0);

        for (int k = 0; k < SK_COUNT-1; k++) {
            OutSec *o = &ld->out[k];
            if (!o->size) continue;
            write_shdr(fp,
                sec_name_offs[k], sh_types[k], sh_flags_arr[k],
                o->va,
                (k == SK_BSS || k == SK_TLS) ? 0 : o->file_offset,
                o->size,
                0, 0, o->align, 0);
        }

        if (ld->emit_build_id) {
            write_shdr(fp, note_name_off2, SHT_NOTE, SHF_ALLOC,
                       0, build_id_foff, build_id_sz, 0, 0, 4, 0);
        }

        if (ld->emit_symtab && nsyms_out) {
            /* symtab: sh_link = strtab index, sh_info = first global (1) */
            write_shdr(fp, symtab_name_off2, SHT_SYMTAB, 0,
                       0, symtab_foff, symtab_sz,
                       (u32)strtab_shidx, 1, 8, 24);
            write_shdr(fp, strtab_name_off2, SHT_STRTAB, 0,
                       0, strtab_foff, strtab_sz, 0, 0, 1, 0);
        }

        /* .shstrtab section header */
        write_shdr(fp, shstr_name_off2, SHT_STRTAB, 0,
                   0, shstrtab_foff, shstr.size, 0, 0, 1, 0);
    }
    free(shstr.data);

    fclose(fp);
    free(symstrtab.data);

    /* make executable */
    {
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "chmod +x '%s'", ld->outpath);
        (void)system(cmd);
    }
}
