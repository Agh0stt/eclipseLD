#include "eld.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <time.h>

/* ── globals ─────────────────────────────────────────────────────────────── */
int verbose = 0;

/* ── util ────────────────────────────────────────────────────────────────── */

void die(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    fprintf(stderr, "eld: error: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    exit(1);
}

void warn(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    fprintf(stderr, "eld: warning: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

void info(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    fprintf(stderr, "eld: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

void *xmalloc(size_t n) {
    void *p = malloc(n);
    if (!p) die("out of memory (malloc %zu)", n);
    return p;
}

void *xcalloc(size_t n, size_t sz) {
    void *p = calloc(n, sz);
    if (!p) die("out of memory (calloc %zu*%zu)", n, sz);
    return p;
}

void *xrealloc(void *p, size_t n) {
    p = realloc(p, n);
    if (!p) die("out of memory (realloc %zu)", n);
    return p;
}

char *xstrdup(const char *s) {
    char *p = strdup(s);
    if (!p) die("out of memory (strdup)");
    return p;
}

u8 *read_file(const char *path, size_t *out_size) {
    FILE *f = fopen(path, "rb");
    if (!f) die("cannot open '%s'", path);
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) die("cannot stat '%s'", path);
    u8 *buf = xmalloc((size_t)sz + 1);
    if ((long)fread(buf, 1, (size_t)sz, f) != sz)
        die("read error on '%s'", path);
    fclose(f);
    buf[sz] = 0;
    *out_size = (size_t)sz;
    return buf;
}

u64 align_up(u64 v, u64 a) {
    if (a <= 1) return v;
    return (v + a - 1) & ~(a - 1);
}

/* simple glob: supports '*' and '?' wildcards */
int glob_match(const char *pat, const char *str) {
    while (*pat && *str) {
        if (*pat == '*') {
            pat++;
            if (!*pat) return 1;
            while (*str) {
                if (glob_match(pat, str)) return 1;
                str++;
            }
            return 0;
        }
        if (*pat != '?' && *pat != *str) return 0;
        pat++; str++;
    }
    while (*pat == '*') pat++;
    return !*pat && !*str;
}

/* ── usage ───────────────────────────────────────────────────────────────── */

static void usage(void) {
    fprintf(stderr,
"usage: eld [options] <file>...\n"
"\n"
"Input files:\n"
"  file.o              relocatable object\n"
"  file.a              static archive  (members extracted on demand)\n"
"  file.so / -lfoo     shared library  (records DT_NEEDED, resolves symbols)\n"
"  -T <script>         linker script\n"
"  -l<name>            search lib paths for lib<name>.a / lib<name>.so\n"
"  -L <dir>            add directory to library search path\n"
"\n"
"Output:\n"
"  -o <file>           output file (required)\n"
"  --pie / -pie        position-independent executable\n"
"  --shared / -shared  build shared library\n"
"  --omagic            all sections writable (flat binary style)\n"
"\n"
"Entry / address:\n"
"  --entry <sym>       entry point symbol (default _start)\n"
"  -e <sym>            same as --entry\n"
"  --base <hex>        load base VA (default 0x400000)\n"
"  --text-segment <va> override .text VA\n"
"  --data-segment <va> override .data VA\n"
"  --section-alignment <n>  minimum section alignment\n"
"\n"
"Symbol control:\n"
"  --defsym <s>=<v>    define symbol with absolute value\n"
"  --provide <s>=<v>   like --defsym but only if not already defined\n"
"  --wrap <sym>        redirect sym→__wrap_sym, __real_sym→sym\n"
"  -u <sym>            force symbol to be undefined (pull from archive)\n"
"  --undefined <sym>   same as -u\n"
"  --dynamic-list <f>  file listing exported symbols\n"
"  --retain-symbols-file <f>  keep only listed symbols in output\n"
"  --version-script <f>  apply version script\n"
"\n"
"Sections:\n"
"  --gc-sections       remove unreferenced sections\n"
"  --no-gc-sections    disable GC (default)\n"
"  --print-gc-sections print GC'd section names\n"
"  --no-rosegment      merge .rodata into text segment\n"
"  --stack-size <n>    set PT_GNU_STACK memsz\n"
"  --emit-relocs       keep reloc sections in output\n"
"\n"
"Output enrichment:\n"
"  --build-id[=sha1|md5|uuid|fast|none]  embed build-ID note\n"
"  --strip-all         remove all symbols\n"
"  --strip-debug       remove debug symbols only\n"
"  --emit-shdrs        write section headers in output\n"
"  --emit-symtab       write .symtab/.strtab in output\n"
"\n"
"Shared library:\n"
"  --soname <name>     set DT_SONAME\n"
"  --rpath <dir>       add DT_RPATH entry\n"
"\n"
"Diagnostics:\n"
"  -v / --verbose      verbose output\n"
"  --trace             print each input file as loaded\n"
"  --trace-symbol <s>  trace every reference to symbol\n"
"  -y <sym>            same as --trace-symbol\n"
"  --warn-common       warn on common symbol overrides\n"
"  --warn-unresolved   warn on unresolved instead of error\n"
"  --error-limit <n>   stop after N errors (0 = unlimited)\n"
"  --stats             print timing/count statistics\n"
"  --map <file>        write linker map to file\n"
"  --print-map         print linker map to stdout\n"
"  --why <sym>         explain why a symbol was included\n"
    );
    exit(1);
}

/* ── argument helpers ────────────────────────────────────────────────────── */

/* next argument or die */
static const char *next_arg(int *i, int argc, char **argv) {
    if (*i + 1 >= argc) die("'%s' requires an argument", argv[*i]);
    return argv[++(*i)];
}

/* parse a uint64, decimal or 0x hex */
static u64 parse_u64(const char *s) {
    return (u64)strtoull(s, NULL, 0);
}

/* parse --build-id[=mode] */
static BuildIdMode parse_build_id(const char *s) {
    if (!s || !strcmp(s, "sha1"))  return BUILDID_SHA1;
    if (!strcmp(s, "md5"))         return BUILDID_MD5;
    if (!strcmp(s, "uuid"))        return BUILDID_UUID;
    if (!strcmp(s, "fast"))        return BUILDID_FAST;
    if (!strcmp(s, "none"))        return BUILDID_NONE;
    die("unknown --build-id mode '%s'", s);
    return BUILDID_NONE;
}

/* add library search path */
static void add_lib_path(LD *ld, const char *path) {
    if (ld->nlib_paths >= MAX_LIB_PATHS) die("too many -L paths");
    snprintf(ld->lib_paths[ld->nlib_paths++], 512, "%s", path);
}

/* search lib paths for lib<name>.a then lib<name>.so */
static const char *find_lib(LD *ld, const char *name) {
    static char buf[1024];
    /* first try .a (static) */
    for (int i = 0; i < ld->nlib_paths; i++) {
        snprintf(buf, sizeof(buf), "%s/lib%s.a", ld->lib_paths[i], name);
        FILE *f = fopen(buf, "rb");
        if (f) { fclose(f); return buf; }
    }
    /* then try .so (dynamic) */
    for (int i = 0; i < ld->nlib_paths; i++) {
        snprintf(buf, sizeof(buf), "%s/lib%s.so", ld->lib_paths[i], name);
        FILE *f = fopen(buf, "rb");
        if (f) { fclose(f); return buf; }
    }
    return NULL;
}

/* detect file type by magic bytes */
typedef enum { FT_OBJ, FT_AR, FT_SO, FT_SCRIPT, FT_UNKNOWN } FileType;

static FileType detect_filetype(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) die("cannot open '%s'", path);
    u8 magic[8] = {0};
    (void)fread(magic, 1, 8, f);
    fclose(f);
    if (magic[0]==0x7f && magic[1]=='E' && magic[2]=='L' && magic[3]=='F') {
        /* ELF: check e_type at offset 16 */
        FILE *f2 = fopen(path, "rb");
        u8 hdr[20] = {0};
        (void)fread(hdr, 1, 20, f2);
        fclose(f2);
        u16 etype = (u16)(hdr[16] | (hdr[17]<<8));
        if (etype == ET_REL)  return FT_OBJ;
        if (etype == ET_DYN)  return FT_SO;
        if (etype == ET_EXEC) return FT_OBJ; /* shouldn't happen but handle */
        return FT_OBJ;
    }
    if (memcmp(magic, "!<arch>", 7) == 0) return FT_AR;
    /* peek for linker script text */
    if (magic[0] == '/' || magic[0] == 'G' || magic[0] == 'O' ||
        magic[0] == 'E' || magic[0] == 'S' || magic[0] == 'P' ||
        magic[0] == '#' || magic[0] == '\n' || magic[0] == ' ')
        return FT_SCRIPT;
    return FT_UNKNOWN;
}

/* load any input file (auto-detect type) */
static void load_input(LD *ld, const char *path) {
    if (ld->trace_files)
        info("loading %s", path);
    FileType ft = detect_filetype(path);
    switch (ft) {
    case FT_OBJ:    obj_load(ld, path); break;
    case FT_AR:     ar_load(ld, path);  break;
    case FT_SO:     dso_load(ld, path); break;
    case FT_SCRIPT: script_load(ld, path); break;
    default:
        /* try as object anyway */
        warn("'%s': unknown file type, trying as object", path);
        obj_load(ld, path);
        break;
    }
}

/* ── --why: explain inclusion of a symbol ───────────────────────────────── */
static void print_why(LD *ld, const char *symname) {
    fprintf(stderr, "eld: why '%s':\n", symname);
    for (int i = 0; i < ld->nsyms; i++) {
        Sym *s = &ld->syms[i];
        if (strcmp(s->name, symname) != 0) continue;
        if (s->defined) {
            fprintf(stderr, "  defined in %s\n",
                    s->src_file[0] ? s->src_file : "(unknown)");
        } else {
            fprintf(stderr, "  undefined (not found)\n");
        }
        /* scan relocs for references */
        int refs = 0;
        for (int j = 0; j < ld->nrelocs; j++) {
            if (ld->relocs[j].sym_idx == (u32)i) {
                InputSec *is = &ld->isecs[ld->relocs[j].isec_idx];
                ObjFile  *o  = &ld->objs[is->obj_idx];
                fprintf(stderr, "  referenced from %s (%s+0x%llx)\n",
                        o->path, is->name,
                        (unsigned long long)ld->relocs[j].offset);
                refs++;
                if (refs > 10) { fprintf(stderr, "  ...\n"); break; }
            }
        }
        return;
    }
    fprintf(stderr, "  not found in symbol table\n");
}

/* ── main ────────────────────────────────────────────────────────────────── */

int main(int argc, char **argv) {
    if (argc < 2) usage();

    static LD ld;
    memset(&ld, 0, sizeof(ld));
    ld.base_va      = 0x400000;
    ld.entry_sym    = -1;
    ld.error_limit  = 20;
    ld.section_align = 0;
    ld.emit_gnu_stack = 1;   /* emit PT_GNU_STACK by default */
    ld.emit_shdrs   = 0;
    ld.emit_symtab  = 0;
    ld.build_id_mode = BUILDID_NONE;
    clock_gettime(CLOCK_MONOTONIC, &ld.t_start);

    const char *entry_name = "_start";

    /* deferred inputs list (processed in order) */
    struct { const char *path; int is_lib; } inputs[MAX_INPUTS];
    int ninputs = 0;

    const char *why_sym = NULL;

    /* ── parse arguments ──────────────────────────────────────────────── */
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];

        /* output */
        if (!strcmp(a, "-o")) {
            ld.outpath = next_arg(&i, argc, argv);

        /* entry point */
        } else if (!strcmp(a, "--entry") || !strcmp(a, "-e")) {
            entry_name = next_arg(&i, argc, argv);

        /* base VA */
        } else if (!strcmp(a, "--base")) {
            ld.base_va = parse_u64(next_arg(&i, argc, argv));

        /* verbose */
        } else if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) {
            verbose = 1;

        /* pie / shared */
        } else if (!strcmp(a, "--pie") || !strcmp(a, "-pie")) {
            ld.pie = 1;
        } else if (!strcmp(a, "--no-pie")) {
            ld.pie = 0;
        } else if (!strcmp(a, "--shared") || !strcmp(a, "-shared")) {
            ld.shared = 1;

        /* omagic */
        } else if (!strcmp(a, "--omagic") || !strcmp(a, "-N")) {
            ld.omagic = 1;

        /* library search path */
        } else if (!strcmp(a, "-L")) {
            add_lib_path(&ld, next_arg(&i, argc, argv));
        } else if (strncmp(a, "-L", 2) == 0) {
            add_lib_path(&ld, a + 2);

        /* -l<name> */
        } else if (strncmp(a, "-l", 2) == 0) {
            const char *lname = a + 2;
            if (!*lname) lname = next_arg(&i, argc, argv);
            const char *lpath = find_lib(&ld, lname);
            if (!lpath) die("cannot find library '%s'", lname);
            if (ninputs >= MAX_INPUTS) die("too many inputs");
            inputs[ninputs].path   = xstrdup(lpath);
            inputs[ninputs].is_lib = 0;
            ninputs++;

        /* linker script — always parsed as script, not auto-detected */
        } else if (!strcmp(a, "-T")) {
            const char *sp = next_arg(&i, argc, argv);
            /* load script immediately so SEARCH_DIR etc take effect */
            script_load(&ld, sp);

        /* defsym */
        } else if (!strcmp(a, "--defsym")) {
            const char *expr = next_arg(&i, argc, argv);
            char *eq = strchr(expr, '=');
            if (!eq) die("--defsym: expected name=value, got '%s'", expr);
            if (ld.ndefsyms >= MAX_DEFSYMS) die("too many --defsym");
            int di = ld.ndefsyms++;
            size_t nlen = (size_t)(eq - expr);
            if (nlen >= 256) die("--defsym name too long");
            memcpy(ld.defsyms[di].name, expr, nlen);
            ld.defsyms[di].name[nlen] = 0;
            ld.defsyms[di].val = parse_u64(eq + 1);
            ld.defsyms[di].provide = 0;

        /* provide */
        } else if (!strcmp(a, "--provide")) {
            const char *expr = next_arg(&i, argc, argv);
            char *eq = strchr(expr, '=');
            if (!eq) die("--provide: expected name=value");
            if (ld.ndefsyms >= MAX_DEFSYMS) die("too many --provide");
            int di = ld.ndefsyms++;
            size_t nlen = (size_t)(eq - expr);
            if (nlen >= 256) die("--provide name too long");
            memcpy(ld.defsyms[di].name, expr, nlen);
            ld.defsyms[di].name[nlen] = 0;
            ld.defsyms[di].val = parse_u64(eq + 1);
            ld.defsyms[di].provide = 1;

        /* wrap */
        } else if (!strcmp(a, "--wrap")) {
            const char *sym = next_arg(&i, argc, argv);
            if (ld.nwrap >= MAX_WRAP_SYMS) die("too many --wrap");
            snprintf(ld.wrap_syms[ld.nwrap++], 256, "%s", sym);

        /* undefined / force */
        } else if (!strcmp(a, "-u") || !strcmp(a, "--undefined")) {
            const char *sym = next_arg(&i, argc, argv);
            if (ld.nundef_force >= MAX_UNDEF_FORCE) die("too many -u");
            snprintf(ld.undef_force[ld.nundef_force++], 256, "%s", sym);

        /* gc-sections */
        } else if (!strcmp(a, "--gc-sections")) {
            ld.gc_sections = 1;
        } else if (!strcmp(a, "--no-gc-sections")) {
            ld.gc_sections = 0;
        } else if (!strcmp(a, "--print-gc-sections")) {
            ld.print_gc_sections = 1;

        /* segment/section VA overrides */
        } else if (!strcmp(a, "--text-segment")) {
            ld.has_text_va = 1;
            ld.text_va = parse_u64(next_arg(&i, argc, argv));
        } else if (!strcmp(a, "--data-segment")) {
            ld.has_data_va = 1;
            ld.data_va = parse_u64(next_arg(&i, argc, argv));
        } else if (!strcmp(a, "--section-alignment")) {
            ld.section_align = parse_u64(next_arg(&i, argc, argv));

        /* no-rosegment */
        } else if (!strcmp(a, "--no-rosegment")) {
            ld.no_rosegment = 1;

        /* stack size */
        } else if (!strcmp(a, "--stack-size")) {
            ld.stack_size = parse_u64(next_arg(&i, argc, argv));

        /* build-id */
        } else if (!strcmp(a, "--build-id")) {
            ld.emit_build_id = 1;
            ld.build_id_mode = BUILDID_SHA1;
        } else if (strncmp(a, "--build-id=", 11) == 0) {
            const char *m = a + 11;
            if (!strcmp(m, "none")) {
                ld.emit_build_id = 0;
            } else {
                ld.emit_build_id = 1;
                ld.build_id_mode = parse_build_id(m);
            }

        /* strip */
        } else if (!strcmp(a, "--strip-all") || !strcmp(a, "-s")) {
            ld.strip = STRIP_ALL;
        } else if (!strcmp(a, "--strip-debug") || !strcmp(a, "-S")) {
            ld.strip = STRIP_DEBUG;

        /* section headers / symtab */
        } else if (!strcmp(a, "--emit-shdrs")) {
            ld.emit_shdrs  = 1;
            ld.emit_symtab = 1;
        } else if (!strcmp(a, "--emit-symtab")) {
            ld.emit_symtab = 1;

        /* emit-relocs */
        } else if (!strcmp(a, "--emit-relocs")) {
            ld.emit_relocs = 1;

        /* soname */
        } else if (!strcmp(a, "--soname") || !strcmp(a, "-soname")) {
            snprintf(ld.soname, 256, "%s", next_arg(&i, argc, argv));

        /* rpath */
        } else if (!strcmp(a, "--rpath") || !strcmp(a, "-rpath")) {
            if (ld.nrpath >= MAX_RPATH) die("too many --rpath");
            snprintf(ld.rpath[ld.nrpath++], 512, "%s",
                     next_arg(&i, argc, argv));

        /* dynamic-list */
        } else if (!strcmp(a, "--dynamic-list")) {
            const char *df = next_arg(&i, argc, argv);
            /* read file, one sym per line */
            size_t dsz;
            u8 *dbuf = read_file(df, &dsz);
            char *p = (char *)dbuf;
            while (*p) {
                while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' ||
                       *p == '{' || *p == '}' || *p == ';') p++;
                if (!*p) break;
                char *start = p;
                while (*p && *p != '\n' && *p != '\r' && *p != ';') p++;
                size_t len = (size_t)(p - start);
                /* trim trailing whitespace */
                while (len && (start[len-1]==' '||start[len-1]=='\t')) len--;
                if (len && len < 256) {
                    if (ld.ndynlist < MAX_DYNLIST_SYMS) {
                        memcpy(ld.dynlist[ld.ndynlist], start, len);
                        ld.dynlist[ld.ndynlist][len] = 0;
                        ld.ndynlist++;
                    }
                }
            }
            free(dbuf);

        /* retain-symbols-file */
        } else if (!strcmp(a, "--retain-symbols-file")) {
            const char *rf = next_arg(&i, argc, argv);
            ld.has_retain_file = 1;
            size_t rsz;
            u8 *rbuf = read_file(rf, &rsz);
            char *p = (char *)rbuf;
            while (*p) {
                while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
                if (!*p) break;
                char *start = p;
                while (*p && *p != '\n' && *p != '\r') p++;
                size_t len = (size_t)(p - start);
                while (len && (start[len-1]==' '||start[len-1]=='\t')) len--;
                if (len && len < 256 && ld.nretain_syms < MAX_RETAIN_SYMS) {
                    memcpy(ld.retain_syms[ld.nretain_syms], start, len);
                    ld.retain_syms[ld.nretain_syms][len] = 0;
                    ld.nretain_syms++;
                }
            }
            free(rbuf);

        /* version-script */
        } else if (!strcmp(a, "--version-script")) {
            const char *vf = next_arg(&i, argc, argv);
            /* parsed by script_load which auto-detects version script syntax */
            script_load(&ld, vf);

        /* trace-symbol */
        } else if (!strcmp(a, "--trace-symbol") || !strcmp(a, "-y")) {
            const char *sym = next_arg(&i, argc, argv);
            if (ld.ntrace_syms < MAX_TRACE_SYMS)
                snprintf(ld.trace_syms[ld.ntrace_syms++], 256, "%s", sym);

        /* trace files */
        } else if (!strcmp(a, "--trace")) {
            ld.trace_files = 1;

        /* warn-common */
        } else if (!strcmp(a, "--warn-common")) {
            ld.warn_common = 1;

        /* warn-unresolved */
        } else if (!strcmp(a, "--warn-unresolved-symbols") ||
                   !strcmp(a, "--warn-unresolved")) {
            ld.warn_unresolved_symbols = 1;

        /* error-limit */
        } else if (!strcmp(a, "--error-limit")) {
            ld.error_limit = (int)parse_u64(next_arg(&i, argc, argv));

        /* stats */
        } else if (!strcmp(a, "--stats")) {
            ld.print_stats = 1;

        /* map */
        } else if (!strcmp(a, "--map")) {
            ld.map_file = next_arg(&i, argc, argv);
        } else if (!strcmp(a, "--print-map") || !strcmp(a, "-M")) {
            ld.print_map = 1;

        /* why */
        } else if (!strcmp(a, "--why")) {
            why_sym = next_arg(&i, argc, argv);

        /* relro */
        } else if (!strcmp(a, "--relro")) {
            ld.emit_relro = 1;
        } else if (!strcmp(a, "--no-relro")) {
            ld.emit_relro = 0;

        /* ignore common GNU ld flags gracefully */
        } else if (!strcmp(a, "--as-needed") ||
                   !strcmp(a, "--no-as-needed") ||
                   !strcmp(a, "--start-group") ||
                   !strcmp(a, "--end-group") ||
                   !strcmp(a, "-z") ) {
            if (!strcmp(a, "-z")) next_arg(&i, argc, argv); /* consume arg */
            /* silently accepted */

        /* positional */
        } else if (a[0] != '-') {
            if (ninputs >= MAX_INPUTS) die("too many input files");
            inputs[ninputs].path   = a;
            inputs[ninputs].is_lib = 0;
            ninputs++;

        } else {
            /* tolerate unknown flags with optional argument */
            warn("unknown option '%s' (ignored)", a);
        }
    }

    if (!ld.outpath)  die("no output file specified (-o)");
    if (ninputs == 0) die("no input files");

    /* ── pre-process: apply -u as forced undefined syms ─────────────── */
    for (int i = 0; i < ld.nundef_force; i++) {
        int idx = sym_intern(&ld, ld.undef_force[i]);
        Sym *s = &ld.syms[idx];
        if (s->bind == STB_LOCAL) s->bind = STB_GLOBAL;
        /* mark gc_root so GC doesn't kill the pulled-in section */
        s->gc_root = 1;
    }

    /* ── step 1: apply pre-layout script commands (SEARCH_DIR etc) ───── */
    /* scripts parsed during input loading via script_load */

    /* ── step 2: load all input files in order ────────────────────────── */
    for (int i = 0; i < ninputs; i++)
        load_input(&ld, inputs[i].path);

    /* ── step 3: resolve archives (iterate until stable) ─────────────── */
    {
        int changed = 1;
        while (changed) changed = ar_resolve(&ld);
    }

    /* ── step 4: apply --wrap ─────────────────────────────────────────── */
    sym_apply_wrap(&ld);

    /* ── step 5: apply --defsym / PROVIDE ────────────────────────────── */
    sym_apply_defsyms(&ld);

    /* ── step 6: apply linker script PROVIDE/DEFSYM ──────────────────── */
    script_apply_pre(&ld);

    /* ── step 7: resolve symbols (check undefined) ───────────────────── */
    sym_resolve(&ld);

    /* locate entry point */
    for (int i = 0; i < ld.nsyms; i++) {
        if (!strcmp(ld.syms[i].name, entry_name)) {
            ld.entry_sym = i;
            ld.syms[i].gc_root = 1;
            break;
        }
    }
    if (ld.entry_sym < 0)
        warn("entry symbol '%s' not found", entry_name);

    /* ── step 8: allocate SHN_COMMON symbols ──────────────────────────── */
    sym_allocate_common(&ld);

    /* ── step 9: GC sections ──────────────────────────────────────────── */
    if (ld.gc_sections)
        gc_run(&ld);

    /* ── step 10: layout ──────────────────────────────────────────────── */
    layout(&ld);

    /* ── step 11: apply post-layout script (ASSERT etc) ──────────────── */
    script_apply_post(&ld);

    /* ── step 12: finalize symbol VAs ────────────────────────────────── */
    for (int i = 0; i < ld.nsyms; i++) {
        Sym *s = &ld.syms[i];
        if (!s->defined) continue;
        if (s->isec_idx < 0) continue;
        InputSec *is = &ld.isecs[s->isec_idx];
        if (is->dead) continue;
        s->value = is->out_va + s->sec_offset;
    }

    /* ── step 13: apply version script ───────────────────────────────── */
    sym_apply_version_script(&ld);

    /* ── step 14: apply relocations ───────────────────────────────────── */
    apply_relocs(&ld);

    /* ── step 15: write output ────────────────────────────────────────── */
    write_exe(&ld);

    /* ── step 16: write map ───────────────────────────────────────────── */
    if (ld.map_file || ld.print_map)
        write_map(&ld);

    /* ── --why ────────────────────────────────────────────────────────── */
    if (why_sym)
        print_why(&ld, why_sym);

    /* ── verbose dump ─────────────────────────────────────────────────── */
    if (verbose) {
        fprintf(stderr, "\nSection layout:\n");
        const char *knames[] = {
            ".text", ".rodata", ".data", ".bss",
            ".init_array", ".fini_array", ".tls"
        };
        for (int k = 0; k < SK_COUNT-1; k++) {
            OutSec *o = &ld.out[k];
            if (o->size)
                fprintf(stderr, "  %-14s va=0x%010llx  size=0x%08llx  "
                                "foff=0x%08llx\n",
                        knames[k],
                        (unsigned long long)o->va,
                        (unsigned long long)o->size,
                        (unsigned long long)o->file_offset);
        }
        fprintf(stderr, "\nGlobal symbols (%d total):\n", ld.nsyms);
        int shown = 0;
        for (int i = 0; i < ld.nsyms; i++) {
            Sym *s = &ld.syms[i];
            if (s->bind == STB_LOCAL) continue;
            fprintf(stderr, "  %s%-40s = 0x%llx  [%s]\n",
                    s->defined ? "" : "(undef) ",
                    s->name,
                    (unsigned long long)s->value,
                    s->src_file[0] ? s->src_file : "?");
            if (++shown > 200) {
                fprintf(stderr, "  ... (%d more)\n", ld.nsyms - i - 1);
                break;
            }
        }
        fprintf(stderr, "\nRelocs applied: %d\n", ld.nrelocs);
        fprintf(stderr, "Objects loaded: %d\n", ld.nobjs);
        fprintf(stderr, "Archives: %d\n", ld.narchives);
    }

    /* ── stats ────────────────────────────────────────────────────────── */
    if (ld.print_stats) {
        struct timespec t_end;
        clock_gettime(CLOCK_MONOTONIC, &t_end);
        double elapsed = (t_end.tv_sec - ld.t_start.tv_sec) +
                         (t_end.tv_nsec - ld.t_start.tv_nsec) * 1e-9;
        fprintf(stderr, "\nStats:\n");
        fprintf(stderr, "  time       : %.3f s\n", elapsed);
        fprintf(stderr, "  objects    : %d\n", ld.nobjs);
        fprintf(stderr, "  archives   : %d\n", ld.narchives);
        fprintf(stderr, "  sections   : %d\n", ld.nisecs);
        fprintf(stderr, "  symbols    : %d\n", ld.nsyms);
        fprintf(stderr, "  relocs     : %d\n", ld.nrelocs);
        u64 outsz = 0;
        for (int k = 0; k < SK_COUNT-1; k++) outsz += ld.out[k].size;
        fprintf(stderr, "  output size: %llu bytes\n",
                (unsigned long long)outsz);
    }

    fprintf(stderr, "eld: wrote '%s'\n", ld.outpath);
    return 0;
}
