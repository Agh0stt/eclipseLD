#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <time.h>

/* ── primitive types ─────────────────────────────────────────────────────── */
typedef uint8_t   u8;
typedef uint16_t  u16;
typedef uint32_t  u32;
typedef uint64_t  u64;
typedef int8_t    i8;
typedef int16_t   i16;
typedef int32_t   i32;
typedef int64_t   i64;

/* ── limits ──────────────────────────────────────────────────────────────── */
#define MAX_INPUTS        512
#define MAX_SECTIONS      4096
#define MAX_SYMS          262144
#define MAX_RELOCS        524288
#define MAX_SEC_DATA      (256*1024*1024)
#define MAX_ARCHIVES      128
#define MAX_LIB_PATHS     64
#define MAX_DEFSYMS       256
#define MAX_WRAP_SYMS     128
#define MAX_UNDEF_FORCE   128
#define MAX_TRACE_SYMS    64
#define MAX_RETAIN_SYMS   65536
#define MAX_DYNLIST_SYMS  65536
#define MAX_VERSION_NODES 64
#define MAX_SCRIPT_CMDS   512
#define MAX_NEEDED        64
#define MAX_RPATH         16
#define MAX_BUILD_ID      20   /* SHA-1 */

/* ── ELF64 structs ───────────────────────────────────────────────────────── */
typedef struct {
    u8  e_ident[16];
    u16 e_type, e_machine;
    u32 e_version;
    u64 e_entry, e_phoff, e_shoff;
    u32 e_flags;
    u16 e_ehsize;
    u16 e_phentsize, e_phnum;
    u16 e_shentsize, e_shnum, e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    u32 p_type, p_flags;
    u64 p_offset, p_vaddr, p_paddr;
    u64 p_filesz, p_memsz, p_align;
} Elf64_Phdr;

typedef struct {
    u32 sh_name, sh_type, sh_flags;
    u32 _pad;
    u64 sh_addr, sh_offset, sh_size;
    u32 sh_link, sh_info;
    u64 sh_addralign, sh_entsize;
} Elf64_Shdr;

typedef struct {
    u32 st_name;
    u8  st_info, st_other;
    u16 st_shndx;
    u64 st_value, st_size;
} Elf64_Sym;

typedef struct {
    u64 r_offset;
    u64 r_info;
    i64 r_addend;
} Elf64_Rela;

/* ── ELF constants ───────────────────────────────────────────────────────── */
#define ET_EXEC       2
#define ET_DYN        3
#define ET_REL        1
#define EM_AARCH64    183
#define EM_X86_64     62
#define ELFMAG        "\x7f""ELF"
#define ELFCLASS64    2
#define ELFDATA2LSB   1
#define EV_CURRENT    1
#define ELFOSABI_NONE 0

#define SHT_NULL        0
#define SHT_PROGBITS    1
#define SHT_SYMTAB      2
#define SHT_STRTAB      3
#define SHT_RELA        4
#define SHT_HASH        5
#define SHT_DYNAMIC     6
#define SHT_NOTE        7
#define SHT_NOBITS      8
#define SHT_REL         9
#define SHT_DYNSYM      11
#define SHT_INIT_ARRAY  14
#define SHT_FINI_ARRAY  15
#define SHT_GNU_HASH    0x6ffffff6
#define SHT_GROUP       17

#define SHF_WRITE       0x1
#define SHF_ALLOC       0x2
#define SHF_EXECINSTR   0x4
#define SHF_MERGE       0x10
#define SHF_STRINGS     0x20
#define SHF_GROUP       0x200
#define SHF_TLS         0x400
#define SHF_GNU_RETAIN  0x200000

#define STB_LOCAL   0
#define STB_GLOBAL  1
#define STB_WEAK    2
#define STT_NOTYPE  0
#define STT_OBJECT  1
#define STT_FUNC    2
#define STT_SECTION 3
#define STT_FILE    4
#define STT_COMMON  5
#define STT_TLS     6
#define STV_DEFAULT   0
#define STV_HIDDEN    2
#define STV_PROTECTED 3
#define SHN_UNDEF   0
#define SHN_ABS     0xfff1
#define SHN_COMMON  0xfff2

#define PT_NULL          0
#define PT_LOAD          1
#define PT_DYNAMIC       2
#define PT_INTERP        3
#define PT_NOTE          4
#define PT_PHDR          6
#define PT_TLS           7
#define PT_GNU_EH_FRAME  0x6474e550
#define PT_GNU_STACK     0x6474e551
#define PT_GNU_RELRO     0x6474e552
#define PF_X       1
#define PF_W       2
#define PF_R       4

#define DT_NULL     0
#define DT_NEEDED   1
#define DT_STRTAB   5
#define DT_SYMTAB   6
#define DT_STRSZ    10
#define DT_SYMENT   11
#define DT_INIT     12
#define DT_FINI     13
#define DT_SONAME   14
#define DT_RPATH    15
#define DT_FLAGS_1  0x6ffffffb
#define DF_1_PIE    0x08000000

#define NT_GNU_BUILD_ID  3

#define ELF64_ST_BIND(i)   ((i)>>4)
#define ELF64_ST_TYPE(i)   ((i)&0xf)
#define ELF64_ST_INFO(b,t) (((b)<<4)|((t)&0xf))
#define ELF64_R_SYM(i)     ((u32)((i)>>32))
#define ELF64_R_TYPE(i)    ((u32)(i))
#define ELF64_R_INFO(s,t)  (((u64)(s)<<32)|(u64)(t))

/* ── AArch64 relocation types ────────────────────────────────────────────── */
#define R_AARCH64_NONE                  0
#define R_AARCH64_ABS64               257
#define R_AARCH64_ABS32               258
#define R_AARCH64_ABS16               259
#define R_AARCH64_PREL64              260
#define R_AARCH64_PREL32              261
#define R_AARCH64_PREL16              262
#define R_AARCH64_MOVW_UABS_G0_NC     264
#define R_AARCH64_MOVW_UABS_G1_NC     266
#define R_AARCH64_MOVW_UABS_G2_NC     268
#define R_AARCH64_MOVW_UABS_G3        269
#define R_AARCH64_MOVW_SABS_G0        270
#define R_AARCH64_MOVW_SABS_G1        271
#define R_AARCH64_MOVW_SABS_G2        272
#define R_AARCH64_ADR_PREL_LO21       274
#define R_AARCH64_ADR_PREL_PG_HI21    275
#define R_AARCH64_ADR_PREL_PG_HI21_NC 276
#define R_AARCH64_ADD_ABS_LO12_NC     277
#define R_AARCH64_LDST8_ABS_LO12_NC   278
#define R_AARCH64_TSTBR14             279
#define R_AARCH64_CONDBR19            280
#define R_AARCH64_JUMP26              282
#define R_AARCH64_CALL26              283
#define R_AARCH64_LDST16_ABS_LO12_NC  284
#define R_AARCH64_LDST32_ABS_LO12_NC  285
#define R_AARCH64_LDST64_ABS_LO12_NC  286
#define R_AARCH64_LDST128_ABS_LO12_NC 299
#define R_AARCH64_COPY                1024
#define R_AARCH64_GLOB_DAT            1025
#define R_AARCH64_JUMP_SLOT           1026
#define R_AARCH64_RELATIVE            1027

/* ── section kinds ───────────────────────────────────────────────────────── */
typedef enum {
    SK_TEXT = 0,
    SK_RODATA,
    SK_DATA,
    SK_BSS,
    SK_INIT_ARRAY,
    SK_FINI_ARRAY,
    SK_TLS,
    SK_OTHER,
    SK_COUNT
} SecKind;

/* ── input section ───────────────────────────────────────────────────────── */
typedef struct {
    int       obj_idx;
    int       sh_idx;
    SecKind   kind;
    u32       sh_type;
    u64       sh_flags;
    u64       sh_addralign;
    u64       sh_size;
    u8       *data;
    u64       out_offset;
    u64       out_va;
    int       gc_mark;
    int       dead;
    char      name[128];
    int       retained;
} InputSec;

/* ── relocation ──────────────────────────────────────────────────────────── */
typedef struct {
    int   isec_idx;
    u64   offset;
    u32   type;
    u32   sym_idx;
    i64   addend;
} Reloc;

/* ── symbol ──────────────────────────────────────────────────────────────── */
typedef struct {
    char  name[256];
    u64   value;
    u64   size;
    int   bind;
    int   type;
    int   defined;
    int   isec_idx;
    u64   sec_offset;
    int   visibility;
    int   is_common;
    u64   common_align;
    int   is_weak;
    int   gc_root;
    char  src_file[128];
} Sym;

/* ── input object file ───────────────────────────────────────────────────── */
typedef struct {
    const char *path;
    u8         *data;
    size_t      size;
    int         nsecs;
    int         sec_base;
    Elf64_Sym  *elf_syms;
    int         nsyms;
    char       *strtab;
    int        *sym_map;
    int         from_archive;
    const char *archive_path;
    int         is_dso;
    char        soname[256];
} ObjFile;

/* ── archive symbol index entry ──────────────────────────────────────────── */
typedef struct {
    char  sym[256];
    u32   offset;
} ArSymEntry;

/* ── archive ─────────────────────────────────────────────────────────────── */
typedef struct {
    const char  *path;
    u8          *data;
    size_t       size;
    ArSymEntry  *index;
    int          nindex;
    u32          loaded_offsets[MAX_INPUTS];
    int          nloaded;
} Archive;

/* ── merged output section ───────────────────────────────────────────────── */
typedef struct {
    SecKind    kind;
    const char *name;
    u64        va;
    u64        file_offset;
    u64        size;
    u64        align;
    u8        *data;
    u64        data_cap;
} OutSec;

/* ── linker script command types ─────────────────────────────────────────── */
typedef enum {
    LCMD_ENTRY,
    LCMD_PROVIDE,
    LCMD_DEFSYM,
    LCMD_ASSERT,
    LCMD_OUTPUT_ARCH,
    LCMD_OUTPUT_FORMAT,
    LCMD_SEARCH_DIR,
    LCMD_EXTERN,
    LCMD_INPUT,
    LCMD_GROUP,
} LCmdType;

typedef struct {
    LCmdType  type;
    char      arg1[256];
    char      arg2[512];
    u64       val;
    int       provide; /* 1 = PROVIDE (only define if not already) */
} LCmd;

/* ── version node ────────────────────────────────────────────────────────── */
typedef struct {
    char  name[64];
    char  globals[1024][256];
    int   nglobals;
    char  locals[1024][256];
    int   nlocals;
    int   local_wildcard;
} VersionNode;

/* ── build-id mode ───────────────────────────────────────────────────────── */
typedef enum {
    BUILDID_NONE = 0,
    BUILDID_SHA1,
    BUILDID_MD5,
    BUILDID_UUID,
    BUILDID_FAST,
} BuildIdMode;

/* ── strip mode ──────────────────────────────────────────────────────────── */
typedef enum {
    STRIP_NONE = 0,
    STRIP_DEBUG,
    STRIP_ALL,
} StripMode;

/* ── linker state ────────────────────────────────────────────────────────── */
typedef struct {
    /* inputs */
    ObjFile   objs[MAX_INPUTS];
    int       nobjs;
    Archive   archives[MAX_ARCHIVES];
    int       narchives;

    /* sections / syms / relocs */
    InputSec  isecs[MAX_SECTIONS];
    int       nisecs;
    Sym       syms[MAX_SYMS];
    int       nsyms;
    Reloc     relocs[MAX_RELOCS];
    int       nrelocs;

    /* output sections */
    OutSec    out[SK_COUNT];

    /* output config */
    const char *outpath;
    u64         base_va;
    int         entry_sym;
    int         pie;
    int         shared;
    int         omagic;
    int         no_rosegment;
    u64         stack_size;
    int         emit_gnu_stack;
    int         emit_relro;
    int         emit_relocs;
    int         emit_shdrs;
    int         emit_symtab;
    int         emit_build_id;
    BuildIdMode build_id_mode;
    StripMode   strip;

    /* VA overrides */
    int  has_text_va;
    u64  text_va;
    int  has_data_va;
    u64  data_va;
    u64  section_align;

    /* --defsym / PROVIDE */
    struct { char name[256]; u64 val; int provide; } defsyms[MAX_DEFSYMS];
    int ndefsyms;

    /* --wrap */
    char wrap_syms[MAX_WRAP_SYMS][256];
    int  nwrap;

    /* -u / --undefined */
    char undef_force[MAX_UNDEF_FORCE][256];
    int  nundef_force;

    /* library search paths */
    char lib_paths[MAX_LIB_PATHS][512];
    int  nlib_paths;

    /* DT_NEEDED */
    char needed[MAX_NEEDED][256];
    int  nneeded;

    /* DT_RPATH */
    char rpath[MAX_RPATH][512];
    int  nrpath;

    /* soname */
    char soname[256];

    /* --dynamic-list */
    char dynlist[MAX_DYNLIST_SYMS][256];
    int  ndynlist;

    /* --retain-symbols-file */
    char retain_syms[MAX_RETAIN_SYMS][256];
    int  nretain_syms;
    int  has_retain_file;

    /* --version-script */
    VersionNode versions[MAX_VERSION_NODES];
    int         nversions;

    /* linker script commands */
    LCmd  script_cmds[MAX_SCRIPT_CMDS];
    int   nscript_cmds;

    /* --trace-symbol */
    char trace_syms[MAX_TRACE_SYMS][256];
    int  ntrace_syms;

    /* --gc-sections */
    int  gc_sections;
    int  print_gc_sections;

    /* diagnostics */
    int  warn_common;
    int  warn_unresolved_symbols;
    int  error_limit;
    int  nerrors;
    int  trace_files;

    /* stats */
    int         print_stats;
    struct timespec t_start;

    /* map file */
    const char *map_file;
    int         print_map;

    /* common symbols (SHN_COMMON) */
    u64  common_size;
    u64  common_align;
} LD;

/* ── globals ─────────────────────────────────────────────────────────────── */
extern int verbose;

/* ── error/util ──────────────────────────────────────────────────────────── */
void  die(const char *fmt, ...);
void  warn(const char *fmt, ...);
void  info(const char *fmt, ...);
void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
u8   *read_file(const char *path, size_t *out_size);
u64   align_up(u64 v, u64 a);
int   glob_match(const char *pat, const char *str);

/* ── obj.c ───────────────────────────────────────────────────────────────── */
void  obj_load(LD *ld, const char *path);
void  obj_load_buf(LD *ld, const char *path, u8 *data, size_t size,
                   int from_archive, const char *ar_path);

/* ── ar.c ────────────────────────────────────────────────────────────────── */
void  ar_load(LD *ld, const char *path);
int   ar_resolve(LD *ld);

/* ── dso.c ───────────────────────────────────────────────────────────────── */
void  dso_load(LD *ld, const char *path);

/* ── sym.c ───────────────────────────────────────────────────────────────── */
int   sym_intern(LD *ld, const char *name);
void  sym_define(LD *ld, int idx, u64 sec_offset, int isec_idx,
                 int bind, int type, u64 size);
void  sym_resolve(LD *ld);
void  sym_apply_wrap(LD *ld);
void  sym_apply_defsyms(LD *ld);
void  sym_allocate_common(LD *ld);
void  sym_apply_version_script(LD *ld);
void  sym_check_trace(LD *ld, int sym_idx, const char *context);

/* ── script.c ────────────────────────────────────────────────────────────── */
void  script_load(LD *ld, const char *path);
void  script_apply_pre(LD *ld);
void  script_apply_post(LD *ld);

/* ── gc.c ────────────────────────────────────────────────────────────────── */
void  gc_run(LD *ld);

/* ── layout.c ────────────────────────────────────────────────────────────── */
void  layout(LD *ld);

/* ── reloc.c ─────────────────────────────────────────────────────────────── */
void  apply_relocs(LD *ld);

/* ── out.c ───────────────────────────────────────────────────────────────── */
void  write_exe(LD *ld);

/* ── map.c ───────────────────────────────────────────────────────────────── */
void  write_map(LD *ld);

/* ── buildid.c ───────────────────────────────────────────────────────────── */
void  compute_build_id(LD *ld, u8 out[MAX_BUILD_ID], int *out_len);
