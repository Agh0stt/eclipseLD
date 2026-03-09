#include "eld.h"
#include <string.h>
#include <stdlib.h>

/* ── helpers ─────────────────────────────────────────────────────────────── */

static void check_elf(const char *path, u8 *data, size_t size) {
    if (size < 64) die("%s: too small to be ELF", path);
    if (memcmp(data, ELFMAG, 4)) die("%s: not an ELF file", path);
    if (data[4] != ELFCLASS64)   die("%s: not ELF64", path);
    if (data[5] != ELFDATA2LSB)  die("%s: not little-endian ELF", path);
    Elf64_Ehdr *eh = (Elf64_Ehdr *)data;
    if (eh->e_machine != EM_AARCH64)
        die("%s: not AArch64 (e_machine=%u)", path, eh->e_machine);
}

static Elf64_Shdr *get_shdr(u8 *data, Elf64_Ehdr *eh, int idx) {
    return (Elf64_Shdr *)(data + eh->e_shoff + idx * eh->e_shentsize);
}

static const char *sh_name_str(u8 *data, Elf64_Ehdr *eh, Elf64_Shdr *sh) {
    Elf64_Shdr *shstr = get_shdr(data, eh, eh->e_shstrndx);
    return (const char *)(data + shstr->sh_offset + sh->sh_name);
}

static SecKind classify_section(const char *name, u32 type, u64 flags) {
    if (type == SHT_NOBITS) return SK_BSS;
    if (!(flags & SHF_ALLOC)) return SK_OTHER;
    if (type == SHT_INIT_ARRAY) return SK_INIT_ARRAY;
    if (type == SHT_FINI_ARRAY) return SK_FINI_ARRAY;
    if (flags & SHF_TLS)        return SK_TLS;
    if (flags & SHF_EXECINSTR)  return SK_TEXT;
    if (flags & SHF_WRITE)      return SK_DATA;
    /* check for init/fini by name */
    if (strncmp(name, ".init_array", 11) == 0) return SK_INIT_ARRAY;
    if (strncmp(name, ".fini_array", 11) == 0) return SK_FINI_ARRAY;
    if (strncmp(name, ".ctors", 6) == 0)       return SK_INIT_ARRAY;
    if (strncmp(name, ".dtors", 6) == 0)       return SK_FINI_ARRAY;
    return SK_RODATA;
}

/* ── obj_load_buf ─────────────────────────────────────────────────────────── */
/* Core loader: load an ELF relocatable from a buffer. */

void obj_load_buf(LD *ld, const char *path, u8 *data, size_t size,
                  int from_archive, const char *ar_path) {

    check_elf(path, data, size);

    Elf64_Ehdr *eh = (Elf64_Ehdr *)data;
    if (eh->e_type != ET_REL)
        die("%s: not a relocatable object (e_type=%u)", path, eh->e_type);

    if (ld->nobjs >= MAX_INPUTS) die("too many input objects");
    ObjFile *obj     = &ld->objs[ld->nobjs++];
    obj->path        = path;
    obj->data        = data;
    obj->size        = size;
    obj->sec_base    = ld->nisecs;
    obj->nsecs       = 0;
    obj->from_archive = from_archive;
    obj->archive_path = ar_path;
    obj->is_dso      = 0;

    int nsh = eh->e_shnum;

    /* sec_map[sh_idx] = isecs[] index or -1 */
    int *sec_map = xmalloc(nsh * sizeof(int));
    for (int i = 0; i < nsh; i++) sec_map[i] = -1;

    /* ── pass 1: load allocatable sections ───────────────────────────── */
    for (int i = 1; i < nsh; i++) {
        Elf64_Shdr *sh = get_shdr(data, eh, i);
        if (sh->sh_type == SHT_NULL)   continue;
        if (sh->sh_type == SHT_SYMTAB) continue;
        if (sh->sh_type == SHT_STRTAB) continue;
        if (sh->sh_type == SHT_RELA)   continue;
        if (sh->sh_type == SHT_REL)    continue;
        if (sh->sh_type == SHT_GROUP)  continue;
        if (!(sh->sh_flags & SHF_ALLOC)) continue;

        if (ld->nisecs >= MAX_SECTIONS)
            die("%s: too many sections (limit %d)", path, MAX_SECTIONS);

        InputSec *is     = &ld->isecs[ld->nisecs];
        const char *sname = sh_name_str(data, eh, sh);
        is->obj_idx      = ld->nobjs - 1;
        is->sh_idx       = i;
        is->sh_type      = sh->sh_type;
        is->sh_flags     = sh->sh_flags;
        is->sh_addralign = sh->sh_addralign ? sh->sh_addralign : 1;
        is->sh_size      = sh->sh_size;
        is->kind         = classify_section(sname, sh->sh_type, sh->sh_flags);
        is->gc_mark      = 0;
        is->dead         = 0;
        is->retained     = (sh->sh_flags & SHF_GNU_RETAIN) ? 1 : 0;
        snprintf(is->name, sizeof(is->name), "%s", sname);

        if (sh->sh_type == SHT_NOBITS) {
            is->data = NULL;
        } else {
            is->data = data + sh->sh_offset;
        }

        sec_map[i]  = ld->nisecs;
        ld->nisecs++;
        obj->nsecs++;
    }

    /* ── pass 2: find .symtab ─────────────────────────────────────────── */
    obj->elf_syms = NULL;
    obj->nsyms    = 0;
    obj->strtab   = NULL;
    for (int i = 1; i < nsh; i++) {
        Elf64_Shdr *sh = get_shdr(data, eh, i);
        if (sh->sh_type != SHT_SYMTAB) continue;
        obj->elf_syms = (Elf64_Sym *)(data + sh->sh_offset);
        obj->nsyms    = (int)(sh->sh_size / sizeof(Elf64_Sym));
        Elf64_Shdr *str_sh = get_shdr(data, eh, sh->sh_link);
        obj->strtab = (char *)(data + str_sh->sh_offset);
        break;
    }
    if (!obj->elf_syms) die("%s: no symbol table", path);

    /* ── pass 3: register symbols ────────────────────────────────────── */
    obj->sym_map = xmalloc(obj->nsyms * sizeof(int));
    for (int i = 0; i < obj->nsyms; i++) obj->sym_map[i] = -1;

    /* extract source file name from STT_FILE sym */
    char src_file[128] = "";
    for (int i = 0; i < obj->nsyms; i++) {
        Elf64_Sym *es = &obj->elf_syms[i];
        if (ELF64_ST_TYPE(es->st_info) == STT_FILE) {
            snprintf(src_file, sizeof(src_file), "%s",
                     obj->strtab + es->st_name);
            break;
        }
    }
    if (!src_file[0]) snprintf(src_file, sizeof(src_file), "%s", path);

    for (int i = 0; i < obj->nsyms; i++) {
        Elf64_Sym *es = &obj->elf_syms[i];
        int bind = ELF64_ST_BIND(es->st_info);
        int type = ELF64_ST_TYPE(es->st_info);

        if (i == 0 || type == STT_SECTION || type == STT_FILE) {
            obj->sym_map[i] = -1;
            continue;
        }

        const char *name = obj->strtab + es->st_name;
        int gidx = sym_intern(ld, name);
        obj->sym_map[i] = gidx;

        /* check --trace-symbol */
        sym_check_trace(ld, gidx, path);

        Sym *gs = &ld->syms[gidx];

        if (es->st_shndx == SHN_COMMON) {
            /* common symbol */
            if (ld->warn_common && gs->defined)
                warn("common symbol '%s' in %s overrides previous definition",
                     name, path);
            if (!gs->defined || gs->is_common) {
                /* use largest common block */
                if (!gs->defined || es->st_size > gs->size) {
                    gs->defined      = 1;
                    gs->is_common    = 1;
                    gs->size         = es->st_size;
                    gs->common_align = es->st_value; /* ELF stores alignment here */
                    if (gs->common_align < 1) gs->common_align = 1;
                    gs->bind         = bind;
                    gs->type         = STT_OBJECT;
                    gs->isec_idx     = -1;
                    snprintf(gs->src_file, sizeof(gs->src_file), "%s", src_file);
                }
            }
        } else if (es->st_shndx != SHN_UNDEF) {
            int isec_idx = -1;
            u64 sec_off  = es->st_value;

            if (es->st_shndx == SHN_ABS) {
                if (!gs->defined || bind == STB_GLOBAL) {
                    gs->defined    = 1;
                    gs->value      = es->st_value;
                    gs->isec_idx   = -1;
                    gs->sec_offset = 0;
                    gs->bind       = bind;
                    gs->type       = type;
                    gs->size       = es->st_size;
                    gs->visibility = es->st_other & 3;
                    snprintf(gs->src_file, sizeof(gs->src_file), "%s", src_file);
                }
                continue;
            }

            if (es->st_shndx < (u16)nsh && sec_map[es->st_shndx] >= 0)
                isec_idx = sec_map[es->st_shndx];

            sym_define(ld, gidx, sec_off, isec_idx, bind, type, es->st_size);
            gs->visibility = es->st_other & 3;
            if (!gs->src_file[0])
                snprintf(gs->src_file, sizeof(gs->src_file), "%s", src_file);
        } else {
            /* undefined */
            if ((bind == STB_GLOBAL || bind == STB_WEAK) &&
                gs->bind == STB_LOCAL)
                gs->bind = bind;
        }
    }

    /* ── pass 4: load relocations ────────────────────────────────────── */
    for (int i = 1; i < nsh; i++) {
        Elf64_Shdr *sh = get_shdr(data, eh, i);
        if (sh->sh_type != SHT_RELA) continue;

        int target_sh = (int)sh->sh_info;
        if (target_sh >= nsh || sec_map[target_sh] < 0) continue;
        int isec_idx = sec_map[target_sh];

        int nrela = (int)(sh->sh_size / sizeof(Elf64_Rela));
        Elf64_Rela *relas = (Elf64_Rela *)(data + sh->sh_offset);

        for (int j = 0; j < nrela; j++) {
            if (ld->nrelocs >= MAX_RELOCS)
                die("%s: too many relocations", path);

            Elf64_Rela *r  = &relas[j];
            u32 lsym  = ELF64_R_SYM(r->r_info);
            u32 rtype = ELF64_R_TYPE(r->r_info);

            int gsym = -1;
            if (lsym < (u32)obj->nsyms)
                gsym = obj->sym_map[lsym];

            /* handle section-relative relocations */
            if (gsym < 0 && lsym < (u32)obj->nsyms) {
                Elf64_Sym *es = &obj->elf_syms[lsym];
                if (ELF64_ST_TYPE(es->st_info) == STT_SECTION) {
                    if (es->st_shndx < (u16)nsh &&
                        sec_map[es->st_shndx] >= 0) {
                        char sname2[80];
                        snprintf(sname2, sizeof(sname2), ".sec%d.obj%d",
                                 es->st_shndx, ld->nobjs - 1);
                        gsym = sym_intern(ld, sname2);
                        sym_define(ld, gsym, 0, sec_map[es->st_shndx],
                                   STB_LOCAL, STT_SECTION, 0);
                    }
                }
            }

            Reloc *rel   = &ld->relocs[ld->nrelocs++];
            rel->isec_idx = isec_idx;
            rel->offset   = r->r_offset;
            rel->type     = rtype;
            rel->sym_idx  = (u32)(gsym >= 0 ? gsym : 0);
            rel->addend   = r->r_addend;
        }
    }

    free(sec_map);
}

/* ── obj_load ─────────────────────────────────────────────────────────────── */

void obj_load(LD *ld, const char *path) {
    size_t size;
    u8 *data = read_file(path, &size);
    obj_load_buf(ld, path, data, size, 0, NULL);
}
