#include "eld.h"
#include <string.h>
#include <stdlib.h>

/* ── write_map ───────────────────────────────────────────────────────────── */

void write_map(LD *ld) {
    FILE *fp = stdout;
    if (ld->map_file) {
        fp = fopen(ld->map_file, "w");
        if (!fp) { warn("cannot write map to '%s'", ld->map_file); return; }
    }

    fprintf(fp, "# eld linker map\n");
    fprintf(fp, "# Output: %s\n\n", ld->outpath ? ld->outpath : "(unknown)");

    /* ── section layout ─────────────────────────────────────────────── */
    fprintf(fp, "%-14s %-18s %-18s  %s\n",
            "Section", "Address", "Size", "Source");
    fprintf(fp, "%-14s %-18s %-18s  %s\n",
            "-------", "-------", "----", "------");

    const char *knames[] = {
        ".text", ".rodata", ".data", ".bss",
        ".init_array", ".fini_array", ".tls"
    };

    for (int k = 0; k < SK_COUNT-1; k++) {
        OutSec *out = &ld->out[k];
        if (!out->size) continue;

        fprintf(fp, "%-14s 0x%016llx  0x%016llx\n",
                knames[k],
                (unsigned long long)out->va,
                (unsigned long long)out->size);

        /* list contributing input sections */
        for (int i = 0; i < ld->nisecs; i++) {
            InputSec *is = &ld->isecs[i];
            if (is->kind != k) continue;
            if (is->dead) continue;
            ObjFile *o = &ld->objs[is->obj_idx];
            fprintf(fp, "  %-12s 0x%016llx  0x%016llx  %s(%s)\n",
                    is->name,
                    (unsigned long long)is->out_va,
                    (unsigned long long)is->sh_size,
                    o->from_archive && o->archive_path
                        ? o->archive_path : o->path,
                    o->from_archive ? o->path : "");
        }
        fprintf(fp, "\n");
    }

    /* ── symbol table ────────────────────────────────────────────────── */
    fprintf(fp, "\n%-50s %-18s %-10s  %s\n",
            "Symbol", "Value", "Size", "File");
    fprintf(fp, "%-50s %-18s %-10s  %s\n",
            "------", "-----", "----", "----");

    /* sort symbols by value for readability */
    /* (simple insertion sort — map files are not perf-critical) */
    int *order = xmalloc(ld->nsyms * sizeof(int));
    for (int i = 0; i < ld->nsyms; i++) order[i] = i;
    for (int i = 1; i < ld->nsyms; i++) {
        int key = order[i];
        u64 kv  = ld->syms[key].value;
        int j   = i - 1;
        while (j >= 0 && ld->syms[order[j]].value > kv) {
            order[j+1] = order[j];
            j--;
        }
        order[j+1] = key;
    }

    for (int ii = 0; ii < ld->nsyms; ii++) {
        int i = order[ii];
        Sym *s = &ld->syms[i];
        if (!s->defined) continue;

        const char *bind_str =
            s->bind == STB_GLOBAL ? "global" :
            s->bind == STB_WEAK   ? "weak"   : "local";

        fprintf(fp, "%-50s 0x%016llx  0x%08llx  %s  [%s]\n",
                s->name,
                (unsigned long long)s->value,
                (unsigned long long)s->size,
                s->src_file[0] ? s->src_file : "?",
                bind_str);
    }

    free(order);

    /* ── summary ─────────────────────────────────────────────────────── */
    u64 total = 0;
    fprintf(fp, "\nSummary:\n");
    for (int k = 0; k < SK_COUNT-1; k++) {
        OutSec *o = &ld->out[k];
        if (!o->size) continue;
        fprintf(fp, "  %-14s  %10llu bytes\n",
                knames[k], (unsigned long long)o->size);
        total += o->size;
    }
    fprintf(fp, "  %-14s  %10llu bytes\n", "TOTAL", (unsigned long long)total);
    fprintf(fp, "  symbols:  %d\n", ld->nsyms);
    fprintf(fp, "  objects:  %d\n", ld->nobjs);

    if (fp != stdout) fclose(fp);
}
