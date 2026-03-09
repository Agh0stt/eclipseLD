#include "eld.h"
#include <string.h>
#include <stdlib.h>

/* ── dso_load ─────────────────────────────────────────────────────────────── */
/* Load a .so to:
   1. Record DT_NEEDED / DT_SONAME
   2. Mark exported symbols as "defined" (by DSO) so they satisfy undefs
      without pulling in any sections. */

void dso_load(LD *ld, const char *path) {
    size_t sz;
    u8 *data = read_file(path, &sz);

    if (sz < 64 || memcmp(data, ELFMAG, 4))
        die("%s: not an ELF file", path);
    if (data[4] != ELFCLASS64) die("%s: not ELF64", path);
    if (data[5] != ELFDATA2LSB) die("%s: not LE ELF", path);

    Elf64_Ehdr *eh = (Elf64_Ehdr *)data;
    if (eh->e_type != ET_DYN)
        die("%s: not a shared object (e_type=%u)", path, eh->e_type);

    if (ld->nobjs >= MAX_INPUTS) die("too many input objects");
    ObjFile *obj  = &ld->objs[ld->nobjs++];
    obj->path     = path;
    obj->data     = data;
    obj->size     = sz;
    obj->sec_base = ld->nisecs;
    obj->nsecs    = 0;
    obj->is_dso   = 1;
    obj->from_archive = 0;
    obj->archive_path = NULL;

    int nsh = eh->e_shnum;

    /* Find .dynstr, .dynsym, .dynamic */
    char        *dynstr  = NULL;
    Elf64_Sym   *dynsym  = NULL;
    int          ndynsym = 0;

    for (int i = 1; i < nsh; i++) {
        Elf64_Shdr *sh = (Elf64_Shdr *)(data + eh->e_shoff + i*eh->e_shentsize);
        if (sh->sh_type == SHT_DYNSYM) {
            dynsym  = (Elf64_Sym *)(data + sh->sh_offset);
            ndynsym = (int)(sh->sh_size / sizeof(Elf64_Sym));
            /* strtab is sh_link */
            Elf64_Shdr *stsh = (Elf64_Shdr *)(data + eh->e_shoff +
                                sh->sh_link * eh->e_shentsize);
            dynstr = (char *)(data + stsh->sh_offset);
        }
    }

    /* Extract SONAME from .dynamic */
    char soname[256] = "";
    for (int i = 1; i < nsh; i++) {
        Elf64_Shdr *sh = (Elf64_Shdr *)(data + eh->e_shoff + i*eh->e_shentsize);
        if (sh->sh_type != SHT_DYNAMIC) continue;
        int nent = (int)(sh->sh_size / 16);
        u8 *dp = data + sh->sh_offset;
        for (int j = 0; j < nent; j++) {
            u64 tag = *(u64*)(dp + j*16);
            u64 val = *(u64*)(dp + j*16 + 8);
            if (tag == DT_NULL) break;
            if (tag == DT_SONAME && dynstr)
                snprintf(soname, sizeof(soname), "%s", dynstr + val);
        }
    }

    const char *libname = soname[0] ? soname : path;
    snprintf(obj->soname, sizeof(obj->soname), "%s", libname);

    /* record DT_NEEDED */
    if (ld->nneeded < MAX_NEEDED)
        snprintf(ld->needed[ld->nneeded++], 256, "%s", libname);

    /* register all global exported symbols as "defined" (by DSO)
       so they satisfy undefined refs without error */
    if (dynsym && dynstr) {
        obj->elf_syms = dynsym;
        obj->nsyms    = ndynsym;
        obj->strtab   = dynstr;
        obj->sym_map  = xcalloc(ndynsym, sizeof(int));
        for (int i = 0; i < ndynsym; i++) obj->sym_map[i] = -1;

        for (int i = 1; i < ndynsym; i++) {
            Elf64_Sym *es = &dynsym[i];
            int bind = ELF64_ST_BIND(es->st_info);
            int type = ELF64_ST_TYPE(es->st_info);
            if (es->st_shndx == SHN_UNDEF) continue;
            if (bind != STB_GLOBAL && bind != STB_WEAK) continue;
            if (type == STT_SECTION || type == STT_FILE) continue;

            const char *name = dynstr + es->st_name;
            int gidx = sym_intern(ld, name);
            Sym *gs  = &ld->syms[gidx];
            obj->sym_map[i] = gidx;

            if (!gs->defined) {
                gs->defined    = 1;
                gs->isec_idx   = -1; /* no section — DSO */
                gs->bind       = bind;
                gs->type       = type;
                gs->size       = es->st_size;
                gs->value      = 0;  /* unknown at link time */
                gs->visibility = STV_DEFAULT;
                snprintf(gs->src_file, sizeof(gs->src_file), "%s", libname);
            }
        }
    }

    if (verbose)
        fprintf(stderr, "eld: loaded DSO %s (soname=%s)\n", path, libname);
}
