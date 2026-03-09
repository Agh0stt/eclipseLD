#include "eld.h"
#include <string.h>
#include <stdlib.h>

/* ── sym_intern ──────────────────────────────────────────────────────────── */

int sym_intern(LD *ld, const char *name) {
    /* linear scan — acceptable for typical link sizes */
    for (int i = 0; i < ld->nsyms; i++)
        if (!strcmp(ld->syms[i].name, name))
            return i;

    if (ld->nsyms >= MAX_SYMS)
        die("symbol table overflow (> %d symbols)", MAX_SYMS);

    Sym *s = &ld->syms[ld->nsyms];
    memset(s, 0, sizeof(*s));
    snprintf(s->name, sizeof(s->name), "%s", name);
    s->isec_idx = -1;
    s->bind     = STB_LOCAL;
    s->type     = STT_NOTYPE;
    s->defined  = 0;
    return ld->nsyms++;
}

/* ── sym_define ──────────────────────────────────────────────────────────── */

void sym_define(LD *ld, int idx, u64 sec_offset, int isec_idx,
                int bind, int type, u64 size) {
    Sym *s = &ld->syms[idx];

    if (!s->defined) {
        s->defined    = 1;
        s->sec_offset = sec_offset;
        s->isec_idx   = isec_idx;
        s->bind       = bind;
        s->type       = type;
        s->size       = size;
        s->is_common  = 0;
        return;
    }

    /* already defined */
    if (s->is_common && !s->is_common) {
        /* regular definition overrides common */
        s->defined    = 1;
        s->sec_offset = sec_offset;
        s->isec_idx   = isec_idx;
        s->bind       = bind;
        s->type       = type;
        s->size       = size;
        s->is_common  = 0;
        return;
    }

    if (s->bind == STB_WEAK && bind == STB_GLOBAL) {
        /* strong overrides weak */
        s->defined    = 1;
        s->sec_offset = sec_offset;
        s->isec_idx   = isec_idx;
        s->bind       = bind;
        s->type       = type;
        s->size       = size;
        s->is_common  = 0;
        return;
    }

    if (bind == STB_WEAK) return; /* weak doesn't override strong/strong */

    /* both strong */
    die("multiple definition of symbol '%s'", s->name);
}

/* ── sym_resolve ─────────────────────────────────────────────────────────── */

void sym_resolve(LD *ld) {
    int errors = 0;
    for (int i = 0; i < ld->nsyms; i++) {
        Sym *s = &ld->syms[i];
        if (s->bind == STB_LOCAL) continue;
        if (s->type == STT_SECTION) continue;
        if (s->name[0] == '.') continue;
        if (s->defined) continue;

        /* check if forced undefined (that's intentional — will be defined
           externally e.g. by a DSO or by wrap) */
        int forced = 0;
        for (int j = 0; j < ld->nundef_force; j++)
            if (!strcmp(ld->undef_force[j], s->name)) { forced=1; break; }
        if (forced) continue;

        if (ld->warn_unresolved_symbols) {
            warn("undefined symbol '%s'", s->name);
        } else {
            fprintf(stderr, "eld: error: undefined symbol '%s'", s->name);
            if (s->src_file[0])
                fprintf(stderr, " (referenced from %s)", s->src_file);
            fprintf(stderr, "\n");
            errors++;
            if (ld->error_limit > 0 && errors >= ld->error_limit) {
                fprintf(stderr, "eld: error: too many errors (%d), stopping\n",
                        errors);
                exit(1);
            }
        }
    }
    if (errors)
        die("%d undefined symbol(s)", errors);
}

/* ── sym_check_trace ─────────────────────────────────────────────────────── */

void sym_check_trace(LD *ld, int sym_idx, const char *context) {
    if (ld->ntrace_syms == 0) return;
    Sym *s = &ld->syms[sym_idx];
    for (int i = 0; i < ld->ntrace_syms; i++) {
        if (glob_match(ld->trace_syms[i], s->name)) {
            fprintf(stderr, "eld: trace: symbol '%s' %s in %s\n",
                    s->name, s->defined ? "defined" : "referenced",
                    context ? context : "(unknown)");
        }
    }
}

/* ── sym_apply_wrap ──────────────────────────────────────────────────────── */
/* For each --wrap foo:
   - References to foo → redirected to __wrap_foo
   - References to __real_foo → redirected to foo
   We do this by renaming in the relocation symbol indices. */

void sym_apply_wrap(LD *ld) {
    if (ld->nwrap == 0) return;

    for (int wi = 0; wi < ld->nwrap; wi++) {
        const char *sym = ld->wrap_syms[wi];

        char wrap_name[270], real_name[270];
        snprintf(wrap_name, sizeof(wrap_name), "__wrap_%s", sym);
        snprintf(real_name, sizeof(real_name), "__real_%s", sym);

        int orig_idx  = -1;
        int wrap_idx  = -1;
        int real_idx  = -1;

        for (int i = 0; i < ld->nsyms; i++) {
            if (!strcmp(ld->syms[i].name, sym))       orig_idx  = i;
            if (!strcmp(ld->syms[i].name, wrap_name)) wrap_idx  = i;
            if (!strcmp(ld->syms[i].name, real_name)) real_idx  = i;
        }

        if (orig_idx < 0) continue;

        /* ensure __wrap_ and __real_ exist in table */
        if (wrap_idx < 0) wrap_idx = sym_intern(ld, wrap_name);
        if (real_idx < 0) real_idx = sym_intern(ld, real_name);

        /* __real_foo → definition of foo */
        Sym *os = &ld->syms[orig_idx];
        Sym *rs = &ld->syms[real_idx];
        if (!rs->defined && os->defined) {
            rs->defined    = os->defined;
            rs->isec_idx   = os->isec_idx;
            rs->sec_offset = os->sec_offset;
            rs->bind       = os->bind;
            rs->type       = os->type;
            rs->size       = os->size;
            rs->value      = os->value;
        }

        /* redirect relocs: references to orig → __wrap_ */
        for (int ri = 0; ri < ld->nrelocs; ri++) {
            Reloc *r = &ld->relocs[ri];
            if ((int)r->sym_idx == orig_idx)
                r->sym_idx = (u32)wrap_idx;
            else if ((int)r->sym_idx == real_idx)
                r->sym_idx = (u32)orig_idx;
        }

        /* If original was undefined, mark it defined as alias of __wrap_
           so sym_resolve doesn't complain about it */
        if (!os->defined) {
            Sym *ws = &ld->syms[wrap_idx];
            if (ws->defined) {
                os->defined    = ws->defined;
                os->isec_idx   = ws->isec_idx;
                os->sec_offset = ws->sec_offset;
                os->bind       = ws->bind;
                os->type       = ws->type;
                os->size       = ws->size;
            } else {
                /* __wrap_ not defined either; suppress the error for orig */
                os->bind = STB_WEAK;  /* downgrade to weak so resolver skips */
            }
        }
    }
}

/* ── sym_apply_defsyms ───────────────────────────────────────────────────── */

void sym_apply_defsyms(LD *ld) {
    for (int i = 0; i < ld->ndefsyms; i++) {
        const char *name = ld->defsyms[i].name;
        u64  val         = ld->defsyms[i].val;
        int  provide     = ld->defsyms[i].provide;

        int idx = sym_intern(ld, name);
        Sym *s  = &ld->syms[idx];

        if (provide && s->defined) continue; /* PROVIDE: skip if already defined */

        s->defined    = 1;
        s->value      = val;
        s->isec_idx   = -1;
        s->sec_offset = 0;
        s->bind       = STB_GLOBAL;
        s->type       = STT_NOTYPE;
        s->size       = 0;
        s->gc_root    = 1;
        snprintf(s->src_file, sizeof(s->src_file), "--defsym");
    }
}

/* ── sym_allocate_common ─────────────────────────────────────────────────── */
/* Place all SHN_COMMON symbols into the .bss output section.
   We append them to the BSS OutSec conceptually by increasing its size.
   Each common symbol gets a unique out_va assigned here. */

void sym_allocate_common(LD *ld) {
    u64 total_size  = 0;
    u64 max_align   = 1;

    /* compute total size */
    for (int i = 0; i < ld->nsyms; i++) {
        Sym *s = &ld->syms[i];
        if (!s->is_common) continue;
        u64 a = s->common_align > 0 ? s->common_align : 1;
        if (a > max_align) max_align = a;
        total_size = align_up(total_size, a);
        total_size += s->size;
    }

    if (total_size == 0) return;

    /* record how much extra BSS we need */
    ld->common_size  = total_size;
    ld->common_align = max_align;

    /* actual VA assignment happens after layout() sets out[SK_BSS].va;
       see layout.c where common block is appended to BSS */
}

/* ── sym_apply_version_script ────────────────────────────────────────────── */
/* Apply version nodes: mark symbols hidden or set their version.
   For now we just apply local: wildcards to hide non-exported symbols. */

void sym_apply_version_script(LD *ld) {
    if (ld->nversions == 0) return;

    /* Collect exported set from all global: lists */
    for (int vi = 0; vi < ld->nversions; vi++) {
        VersionNode *vn = &ld->versions[vi];

        for (int si = 0; si < ld->nsyms; si++) {
            Sym *s = &ld->syms[si];
            if (!s->defined) continue;
            if (s->bind == STB_LOCAL) continue;

            /* Check if symbol matches any global: entry */
            int exported = 0;
            for (int gi = 0; gi < vn->nglobals; gi++) {
                if (glob_match(vn->globals[gi], s->name)) {
                    exported = 1;
                    break;
                }
            }

            /* check if symbol matches any local: entry */
            int localized = 0;
            if (!exported && vn->local_wildcard) {
                localized = 1;
            } else {
                for (int li = 0; li < vn->nlocals; li++) {
                    if (glob_match(vn->locals[li], s->name)) {
                        localized = 1;
                        break;
                    }
                }
            }

            if (localized && !exported) {
                s->visibility = STV_HIDDEN;
            }
        }
    }
}
