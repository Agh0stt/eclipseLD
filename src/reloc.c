#include "eld.h"
#include <string.h>
#include <stdio.h>

/* ── helpers ─────────────────────────────────────────────────────────────── */

static u64 sym_va(LD *ld, int sym_idx) {
    if (sym_idx < 0 || sym_idx >= ld->nsyms) return 0;
    return ld->syms[sym_idx].value;
}

static u32 rd32(u8 *p) {
    return (u32)p[0] | ((u32)p[1]<<8) | ((u32)p[2]<<16) | ((u32)p[3]<<24);
}
static void wr32(u8 *p, u32 v) {
    p[0]=(u8)v; p[1]=(u8)(v>>8); p[2]=(u8)(v>>16); p[3]=(u8)(v>>24);
}
static void wr64(u8 *p, u64 v) {
    for (int i=0;i<8;i++) p[i]=(u8)(v>>(i*8));
}
static void wr16(u8 *p, u16 v) { p[0]=(u8)v; p[1]=(u8)(v>>8); }

static void reloc_overflow(LD *ld, const char *rtype, i64 val,
                            i64 lo, i64 hi, const char *symname,
                            int isec_idx, u64 offset) {
    ObjFile *o = NULL;
    InputSec *is = NULL;
    if (isec_idx >= 0 && isec_idx < ld->nisecs) {
        is = &ld->isecs[isec_idx];
        o  = &ld->objs[is->obj_idx];
    }
    fprintf(stderr,
        "eld: error: relocation %s overflow for symbol '%s'\n"
        "  value=0x%llx  range=[0x%llx, 0x%llx]\n"
        "  in section '%s' offset 0x%llx  file '%s'\n",
        rtype, symname,
        (unsigned long long)(u64)val,
        (unsigned long long)(u64)lo,
        (unsigned long long)(u64)hi,
        is ? is->name : "?",
        (unsigned long long)offset,
        o  ? o->path  : "?");
    ld->nerrors++;
    if (ld->error_limit > 0 && ld->nerrors >= ld->error_limit)
        die("too many relocation errors");
}

/* ── apply_relocs ────────────────────────────────────────────────────────── */

void apply_relocs(LD *ld) {
    for (int i = 0; i < ld->nrelocs; i++) {
        Reloc     *r  = &ld->relocs[i];
        InputSec  *is = &ld->isecs[r->isec_idx];

        if (is->dead)              continue;
        if (is->kind == SK_BSS)    continue;
        if (is->kind == SK_TLS)    continue;
        if (is->kind == SK_OTHER)  continue;

        OutSec *out = &ld->out[is->kind];
        if (!out->data) continue;

        u8 *loc = out->data + is->out_offset + r->offset;
        u64 P   = is->out_va + r->offset;
        u64 S   = sym_va(ld, (int)r->sym_idx);
        i64 A   = r->addend;
        u64 X   = S + (u64)A;

        const char *sname = (r->sym_idx < (u32)ld->nsyms)
                            ? ld->syms[r->sym_idx].name : "?";

        switch (r->type) {

        /* ── absolute ──────────────────────────────────────────────── */
        case R_AARCH64_ABS64:
            wr64(loc, X);
            break;

        case R_AARCH64_ABS32:
            if (X > 0xffffffffULL && (i64)X < -0x80000000LL)
                reloc_overflow(ld, "ABS32", (i64)X,
                               -0x80000000LL, 0xffffffffLL,
                               sname, r->isec_idx, r->offset);
            else wr32(loc, (u32)X);
            break;

        case R_AARCH64_ABS16:
            if (X > 0xffffULL)
                reloc_overflow(ld, "ABS16", (i64)X, 0, 0xffff,
                               sname, r->isec_idx, r->offset);
            else wr16(loc, (u16)X);
            break;

        /* ── PC-relative ───────────────────────────────────────────── */
        case R_AARCH64_PREL64:
            wr64(loc, X - P);
            break;

        case R_AARCH64_PREL32: {
            i64 off = (i64)(X - P);
            if (off < -0x80000000LL || off > 0xffffffffLL)
                reloc_overflow(ld, "PREL32", off,
                               -0x80000000LL, 0xffffffffLL,
                               sname, r->isec_idx, r->offset);
            else wr32(loc, (u32)off);
            break;
        }

        case R_AARCH64_PREL16: {
            i64 off = (i64)(X - P);
            if (off < -0x8000LL || off > 0x7fffLL)
                reloc_overflow(ld, "PREL16", off, -0x8000, 0x7fff,
                               sname, r->isec_idx, r->offset);
            else wr16(loc, (u16)off);
            break;
        }

        /* ── MOVW immediates ───────────────────────────────────────── */
        case R_AARCH64_MOVW_UABS_G0_NC: {
            u32 insn = rd32(loc);
            insn = (insn & ~(0xffffU<<5)) | (((u32)(X & 0xffff)) << 5);
            wr32(loc, insn);
            break;
        }
        case R_AARCH64_MOVW_UABS_G1_NC: {
            u32 insn = rd32(loc);
            insn = (insn & ~(0xffffU<<5)) | (((u32)((X>>16) & 0xffff)) << 5);
            wr32(loc, insn);
            break;
        }
        case R_AARCH64_MOVW_UABS_G2_NC: {
            u32 insn = rd32(loc);
            insn = (insn & ~(0xffffU<<5)) | (((u32)((X>>32) & 0xffff)) << 5);
            wr32(loc, insn);
            break;
        }
        case R_AARCH64_MOVW_UABS_G3: {
            u32 insn = rd32(loc);
            insn = (insn & ~(0xffffU<<5)) | (((u32)((X>>48) & 0xffff)) << 5);
            wr32(loc, insn);
            break;
        }
        case R_AARCH64_MOVW_SABS_G0: {
            i64 v = (i64)X;
            u32 insn = rd32(loc);
            insn = (insn & ~(0xffffU<<5)) | (((u32)(v & 0xffff)) << 5);
            wr32(loc, insn);
            break;
        }
        case R_AARCH64_MOVW_SABS_G1: {
            i64 v = (i64)X >> 16;
            u32 insn = rd32(loc);
            insn = (insn & ~(0xffffU<<5)) | (((u32)(v & 0xffff)) << 5);
            wr32(loc, insn);
            break;
        }
        case R_AARCH64_MOVW_SABS_G2: {
            i64 v = (i64)X >> 32;
            u32 insn = rd32(loc);
            insn = (insn & ~(0xffffU<<5)) | (((u32)(v & 0xffff)) << 5);
            wr32(loc, insn);
            break;
        }

        /* ── ADR ───────────────────────────────────────────────────── */
        case R_AARCH64_ADR_PREL_LO21: {
            i64 off = (i64)(X - P);
            if (off < -(1LL<<20) || off > (1LL<<20)-1)
                reloc_overflow(ld, "ADR_PREL_LO21", off,
                               -(1LL<<20), (1LL<<20)-1,
                               sname, r->isec_idx, r->offset);
            u32 imm  = (u32)(off & 0x1fffff);
            u32 immlo = imm & 3;
            u32 immhi = (imm >> 2) & 0x7ffff;
            u32 insn  = rd32(loc);
            insn = (insn & ~((0x7ffffU<<5)|(3U<<29)))
                 | (immhi << 5) | (immlo << 29);
            wr32(loc, insn);
            break;
        }

        /* ── ADRP ──────────────────────────────────────────────────── */
        case R_AARCH64_ADR_PREL_PG_HI21:
        case R_AARCH64_ADR_PREL_PG_HI21_NC: {
            i64 off = (i64)((X & ~0xfffULL) - (P & ~0xfffULL));
            off >>= 12;
            if (r->type == R_AARCH64_ADR_PREL_PG_HI21 &&
                (off < -(1LL<<20) || off > (1LL<<20)-1))
                reloc_overflow(ld, "ADRP", off,
                               -(1LL<<20), (1LL<<20)-1,
                               sname, r->isec_idx, r->offset);
            u32 imm  = (u32)(off & 0x1fffff);
            u32 immlo = imm & 3;
            u32 immhi = (imm >> 2) & 0x7ffff;
            u32 insn  = rd32(loc);
            insn = (insn & ~((0x7ffffU<<5)|(3U<<29)))
                 | (immhi << 5) | (immlo << 29);
            wr32(loc, insn);
            break;
        }

        /* ── ADD lo12 ──────────────────────────────────────────────── */
        case R_AARCH64_ADD_ABS_LO12_NC: {
            u32 imm12 = (u32)(X & 0xfff);
            u32 insn  = rd32(loc);
            insn = (insn & ~(0xfffU<<10)) | (imm12 << 10);
            wr32(loc, insn);
            break;
        }

        /* ── Load/store lo12 ───────────────────────────────────────── */
        case R_AARCH64_LDST8_ABS_LO12_NC: {
            u32 insn = rd32(loc);
            insn = (insn & ~(0xfffU<<10)) | (((u32)(X & 0xfff)) << 10);
            wr32(loc, insn); break;
        }
        case R_AARCH64_LDST16_ABS_LO12_NC: {
            u32 insn = rd32(loc);
            insn = (insn & ~(0xfffU<<10)) | (((u32)((X & 0xfff) >> 1)) << 10);
            wr32(loc, insn); break;
        }
        case R_AARCH64_LDST32_ABS_LO12_NC: {
            u32 insn = rd32(loc);
            insn = (insn & ~(0xfffU<<10)) | (((u32)((X & 0xfff) >> 2)) << 10);
            wr32(loc, insn); break;
        }
        case R_AARCH64_LDST64_ABS_LO12_NC: {
            u32 insn = rd32(loc);
            insn = (insn & ~(0xfffU<<10)) | (((u32)((X & 0xfff) >> 3)) << 10);
            wr32(loc, insn); break;
        }
        case R_AARCH64_LDST128_ABS_LO12_NC: {
            u32 insn = rd32(loc);
            insn = (insn & ~(0xfffU<<10)) | (((u32)((X & 0xfff) >> 4)) << 10);
            wr32(loc, insn); break;
        }

        /* ── BL / B ────────────────────────────────────────────────── */
        case R_AARCH64_CALL26:
        case R_AARCH64_JUMP26: {
            i64 off = (i64)(X - P);
            if ((off >> 2) < -(1LL<<25) || (off >> 2) > (1LL<<25)-1)
                reloc_overflow(ld, "CALL26/JUMP26", off>>2,
                               -(1LL<<25), (1LL<<25)-1,
                               sname, r->isec_idx, r->offset);
            u32 imm26 = (u32)((off >> 2) & 0x3ffffff);
            u32 insn  = rd32(loc);
            insn = (insn & ~0x3ffffffU) | imm26;
            wr32(loc, insn);
            break;
        }

        /* ── B.cond ────────────────────────────────────────────────── */
        case R_AARCH64_CONDBR19: {
            i64 off = (i64)(X - P);
            if ((off>>2) < -(1LL<<18) || (off>>2) > (1LL<<18)-1)
                reloc_overflow(ld, "CONDBR19", off>>2,
                               -(1LL<<18), (1LL<<18)-1,
                               sname, r->isec_idx, r->offset);
            u32 imm19 = (u32)((off >> 2) & 0x7ffff);
            u32 insn  = rd32(loc);
            insn = (insn & ~(0x7ffffU<<5)) | (imm19 << 5);
            wr32(loc, insn);
            break;
        }

        /* ── TBZ/TBNZ ──────────────────────────────────────────────── */
        case R_AARCH64_TSTBR14: {
            i64 off = (i64)(X - P);
            if ((off>>2) < -(1LL<<13) || (off>>2) > (1LL<<13)-1)
                reloc_overflow(ld, "TSTBR14", off>>2,
                               -(1LL<<13), (1LL<<13)-1,
                               sname, r->isec_idx, r->offset);
            u32 imm14 = (u32)((off >> 2) & 0x3fff);
            u32 insn  = rd32(loc);
            insn = (insn & ~(0x3fffU<<5)) | (imm14 << 5);
            wr32(loc, insn);
            break;
        }

        /* ── copy / dynamic ────────────────────────────────────────── */
        case R_AARCH64_COPY:
        case R_AARCH64_GLOB_DAT:
        case R_AARCH64_JUMP_SLOT:
            /* handled at runtime by dynamic linker */
            break;

        case R_AARCH64_RELATIVE:
            wr64(loc, ld->base_va + A);
            break;

        case R_AARCH64_NONE:
            break;

        default:
            if (verbose)
                warn("unhandled relocation type %u for '%s' at 0x%llx — skipping",
                     r->type, sname, (unsigned long long)P);
            break;
        }
    }

    if (ld->nerrors)
        die("%d relocation error(s)", ld->nerrors);
}
