#include "eld.h"
#include <string.h>
#include <stdlib.h>

/* ── layout ──────────────────────────────────────────────────────────────── */

void layout(LD *ld) {
    static const char *names[SK_COUNT] = {
        ".text", ".rodata", ".data", ".bss",
        ".init_array", ".fini_array", ".tls", NULL
    };

    /* ── step 1: merge section sizes and alignments ───────────────────── */
    for (int k = 0; k < SK_COUNT-1; k++) {
        OutSec *out = &ld->out[k];
        out->kind   = (SecKind)k;
        out->name   = names[k];
        out->size   = 0;
        out->align  = ld->section_align > 0 ? ld->section_align : 16;
        out->data   = NULL;

        for (int i = 0; i < ld->nisecs; i++) {
            InputSec *is = &ld->isecs[i];
            if (is->kind != k)   continue;
            if (is->dead)        continue;

            u64 a = is->sh_addralign;
            if (ld->section_align > a) a = ld->section_align;
            if (a > out->align)  out->align = a;

            out->size = align_up(out->size, a);
            is->out_offset = out->size;
            out->size += is->sh_size;
        }
    }

    /* append common symbols to BSS */
    if (ld->common_size > 0) {
        OutSec *bss = &ld->out[SK_BSS];
        if (ld->common_align > bss->align) bss->align = ld->common_align;
        bss->size = align_up(bss->size, ld->common_align);
        /* record where commons start in BSS */
        u64 common_bss_off = bss->size;
        bss->size += ld->common_size;

        /* assign each common symbol an offset within BSS */
        u64 coff = common_bss_off;
        for (int i = 0; i < ld->nsyms; i++) {
            Sym *s = &ld->syms[i];
            if (!s->is_common) continue;
            u64 a = s->common_align > 0 ? s->common_align : 1;
            coff = align_up(coff, a);
            s->sec_offset = coff;
            s->isec_idx   = -2; /* special: common-in-bss */
            coff += s->size;
        }
        ld->common_size = bss->size - common_bss_off; /* record actual size */
    }

    /* ── step 2: allocate data buffers ───────────────────────────────── */
    for (int k = 0; k < SK_COUNT-1; k++) {
        OutSec *out = &ld->out[k];
        if (out->size == 0) continue;
        if (k == SK_BSS || k == SK_TLS) {
            out->data = NULL;
        } else {
            out->data = xmalloc(out->size);
            memset(out->data, 0, out->size);
        }
    }

    /* ── step 3: copy section bytes ───────────────────────────────────── */
    for (int i = 0; i < ld->nisecs; i++) {
        InputSec *is = &ld->isecs[i];
        if (is->dead)                continue;
        if (is->kind == SK_BSS)      continue;
        if (is->kind == SK_TLS)      continue;
        if (is->kind == SK_OTHER)    continue;
        if (!is->data)               continue;
        OutSec *out = &ld->out[is->kind];
        if (!out->data)              continue;
        memcpy(out->data + is->out_offset, is->data, is->sh_size);
    }

    /* ── step 4: assign virtual addresses ────────────────────────────── */
    /*
       Segment layout (without --no-rosegment):
         [base]  .text  (RX)
                 .rodata (R)
                 .init_array + .fini_array (R)
                 .data (RW)
                 .bss  (RW, no file bytes)
                 .tls  (RW thread-local)

       With --no-rosegment: rodata merged into RX segment.
       With --omagic: everything in one RW segment.
    */

    u64 va   = ld->base_va;
    u64 foff = 0x1000; /* first page = ELF header + phdrs */

    /* Override VAs if requested */
    if (ld->has_text_va) va = ld->text_va;

    for (int k = 0; k < SK_COUNT-1; k++) {
        OutSec *out = &ld->out[k];
        if (out->size == 0) continue;

        /* data segment VA override */
        if (ld->has_data_va && k == SK_DATA) {
            va   = ld->data_va;
            foff = align_up(foff, 0x1000);
        }

        va   = align_up(va,   out->align);
        foff = align_up(foff, out->align);

        out->va          = va;
        out->file_offset = (k == SK_BSS || k == SK_TLS) ? 0 : foff;

        for (int i = 0; i < ld->nisecs; i++) {
            InputSec *is = &ld->isecs[i];
            if (is->kind != k) continue;
            if (is->dead) continue;
            is->out_va = out->va + is->out_offset;
        }

        /* assign common symbol VAs (isec_idx == -2) */
        if (k == SK_BSS) {
            for (int i = 0; i < ld->nsyms; i++) {
                Sym *s = &ld->syms[i];
                if (s->isec_idx != -2) continue;
                s->value = out->va + s->sec_offset;
                s->isec_idx = -1; /* done */
            }
        }

        if (k != SK_BSS && k != SK_TLS) {
            foff += out->size;
            foff  = align_up(foff, 0x1000);
        }

        va += out->size;
        va  = align_up(va, 0x1000);
    }
}
