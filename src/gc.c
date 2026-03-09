#include "eld.h"
#include <string.h>

/* ── gc_run ──────────────────────────────────────────────────────────────── */
/* Mark-and-sweep dead section elimination (--gc-sections).
   Algorithm:
   1. Mark all "root" sections live (entry, forced symbols, .init_array, etc.)
   2. For each live section, follow all relocations → mark target section live
   3. Any section still unmarked is dead → set is->dead = 1
*/

static void mark_section(LD *ld, int isec_idx) {
    if (isec_idx < 0 || isec_idx >= ld->nisecs) return;
    InputSec *is = &ld->isecs[isec_idx];
    if (is->gc_mark) return;
    is->gc_mark = 1;

    /* follow all relocations from this section */
    for (int i = 0; i < ld->nrelocs; i++) {
        Reloc *r = &ld->relocs[i];
        if (r->isec_idx != isec_idx) continue;

        /* find the target section via the symbol */
        int sidx = (int)r->sym_idx;
        if (sidx < 0 || sidx >= ld->nsyms) continue;
        Sym *s = &ld->syms[sidx];
        if (s->isec_idx >= 0)
            mark_section(ld, s->isec_idx);
    }
}

void gc_run(LD *ld) {
    /* step 1: mark roots */

    /* entry point symbol */
    if (ld->entry_sym >= 0) {
        Sym *s = &ld->syms[ld->entry_sym];
        if (s->isec_idx >= 0)
            mark_section(ld, s->isec_idx);
    }

    /* all gc_root symbols */
    for (int i = 0; i < ld->nsyms; i++) {
        Sym *s = &ld->syms[i];
        if (!s->gc_root) continue;
        if (s->isec_idx >= 0)
            mark_section(ld, s->isec_idx);
    }

    /* always keep: .init_array, .fini_array, .tls, retained sections */
    for (int i = 0; i < ld->nisecs; i++) {
        InputSec *is = &ld->isecs[i];
        if (is->kind == SK_INIT_ARRAY ||
            is->kind == SK_FINI_ARRAY ||
            is->kind == SK_TLS        ||
            is->retained) {
            mark_section(ld, i);
        }
        /* SHF_GNU_RETAIN — never GC */
        if (is->sh_flags & SHF_GNU_RETAIN)
            mark_section(ld, i);
    }

    /* -u / --undefined forced symbols */
    for (int i = 0; i < ld->nundef_force; i++) {
        for (int j = 0; j < ld->nsyms; j++) {
            if (!strcmp(ld->syms[j].name, ld->undef_force[i])) {
                if (ld->syms[j].isec_idx >= 0)
                    mark_section(ld, ld->syms[j].isec_idx);
                break;
            }
        }
    }

    /* step 2: sweep — mark unmarked sections dead */
    int ngc = 0;
    for (int i = 0; i < ld->nisecs; i++) {
        InputSec *is = &ld->isecs[i];
        if (is->kind == SK_OTHER) continue; /* already excluded */
        if (!is->gc_mark) {
            is->dead = 1;
            ngc++;
            if (ld->print_gc_sections) {
                ObjFile *o = &ld->objs[is->obj_idx];
                fprintf(stderr, "eld: gc: removing '%s' from %s\n",
                        is->name, o->path);
            }
        }
    }

    if (verbose)
        fprintf(stderr, "eld: gc-sections: removed %d sections\n", ngc);
}
