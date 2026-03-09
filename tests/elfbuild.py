#!/usr/bin/env python3
"""
elfbuild.py — Generate minimal AArch64 ELF64 relocatable objects for eld tests.
All constants match AArch64 little-endian ELF64.
"""
import struct, sys, os, io

# ── ELF constants ──────────────────────────────────────────────────────────
ELFMAG        = b'\x7fELF'
ELFCLASS64    = 2
ELFDATA2LSB   = 1
ET_REL        = 1
EM_AARCH64    = 183
EV_CURRENT    = 1
SHT_NULL      = 0
SHT_PROGBITS  = 1
SHT_SYMTAB    = 2
SHT_STRTAB    = 3
SHT_RELA      = 4
SHT_NOBITS    = 8
SHT_INIT_ARRAY= 14
SHT_FINI_ARRAY= 15
SHF_WRITE     = 0x1
SHF_ALLOC     = 0x2
SHF_EXECINSTR = 0x4
STB_LOCAL     = 0
STB_GLOBAL    = 1
STB_WEAK      = 2
STT_NOTYPE    = 0
STT_OBJECT    = 1
STT_FUNC      = 2
STT_SECTION   = 3
STT_FILE      = 4
SHN_UNDEF     = 0
SHN_ABS       = 0xfff1
SHN_COMMON    = 0xfff2

# AArch64 reloc types
R_AARCH64_NONE         = 0
R_AARCH64_ABS64        = 257
R_AARCH64_ABS32        = 258
R_AARCH64_PREL32       = 261
R_AARCH64_CALL26       = 283
R_AARCH64_JUMP26       = 282
R_AARCH64_ADR_PREL_PG_HI21 = 275
R_AARCH64_ADD_ABS_LO12_NC  = 277
R_AARCH64_LDST64_ABS_LO12_NC = 286
R_AARCH64_CONDBR19     = 280

def strtab_build(strings):
    """Build a string table. Returns (bytes, {name: offset})."""
    buf = b'\x00'
    offsets = {}
    for s in strings:
        offsets[s] = len(buf)
        buf += s.encode() + b'\x00'
    return buf, offsets

def elf64_ehdr(entry=0, phoff=0, shoff=0, phnum=0, shnum=0, shstrndx=0):
    ident = ELFMAG + bytes([ELFCLASS64, ELFDATA2LSB, EV_CURRENT, 0]) + b'\x00'*8
    return ident + struct.pack('<HHIQQQIHHHHHH',
        ET_REL, EM_AARCH64, EV_CURRENT,
        entry, phoff, shoff,
        0,          # e_flags
        64,         # e_ehsize
        56,         # e_phentsize
        phnum,
        64,         # e_shentsize
        shnum,
        shstrndx)

def elf64_shdr(name=0, type_=SHT_NULL, flags=0, addr=0, offset=0,
               size=0, link=0, info=0, addralign=1, entsize=0):
    return struct.pack('<IIQQQQIIQQ',
        name, type_, flags, addr, offset, size, link, info, addralign, entsize)

def elf64_sym(name=0, info=0, other=0, shndx=0, value=0, size=0):
    return struct.pack('<IBBHQQ', name, info, other, shndx, value, size)

def elf64_rela(offset, sym, rtype, addend=0):
    r_info = (sym << 32) | (rtype & 0xffffffff)
    return struct.pack('<QQq', offset, r_info, addend)

def st_info(bind, type_):
    return (bind << 4) | (type_ & 0xf)

# ── AArch64 instruction encoders ───────────────────────────────────────────

def insn_nop():
    return struct.pack('<I', 0xd503201f)

def insn_ret():
    return struct.pack('<I', 0xd65f03c0)

def insn_bl(offset_bytes=0):
    # BL: opcode 0x94000000, imm26 in bits[25:0]
    imm26 = (offset_bytes >> 2) & 0x3ffffff
    return struct.pack('<I', 0x94000000 | imm26)

def insn_b(offset_bytes=0):
    imm26 = (offset_bytes >> 2) & 0x3ffffff
    return struct.pack('<I', 0x14000000 | imm26)

def insn_movz_x0(imm16):
    # MOVZ x0, #imm16
    return struct.pack('<I', 0xd2800000 | ((imm16 & 0xffff) << 5))

def insn_movz_x8(imm16):
    # MOVZ x8, #imm16
    return struct.pack('<I', 0xd2800008 | ((imm16 & 0xffff) << 5))

def insn_svc(imm16=0):
    return struct.pack('<I', 0xd4000001 | ((imm16 & 0xffff) << 5))

def insn_adrp(reg, page_off=0):
    # ADRP x<reg>, #0  — reloc fills the offset
    immlo = (page_off >> 12) & 3
    immhi = (page_off >> 14) & 0x7ffff
    return struct.pack('<I', 0x90000000 | (reg & 0x1f) | (immlo << 29) | (immhi << 5))

def insn_add_imm(rd, rn, imm12=0):
    # ADD x<rd>, x<rn>, #imm12
    return struct.pack('<I', 0x91000000 | (rd & 0x1f) | ((rn & 0x1f) << 5) | ((imm12 & 0xfff) << 10))

def insn_ldr_reg(rt, rn, imm12=0):
    # LDR x<rt>, [x<rn>, #imm12*8]
    imm = (imm12 & 0xfff)
    return struct.pack('<I', 0xf9400000 | (rt & 0x1f) | ((rn & 0x1f) << 5) | (imm << 10))

def insn_str_reg(rt, rn, imm12=0):
    # STR x<rt>, [x<rn>, #imm12*8]
    imm = (imm12 & 0xfff)
    return struct.pack('<I', 0xf9000000 | (rt & 0x1f) | ((rn & 0x1f) << 5) | (imm << 10))

def insn_mov_x0_x0():
    return struct.pack('<I', 0xaa0003e0)  # MOV x0, x0 (nop-like)

# ── High-level object builder ───────────────────────────────────────────────

class ObjBuilder:
    """Build a minimal AArch64 ELF64 relocatable object."""

    def __init__(self, src_name="test.c"):
        self.src_name = src_name
        self.sections = []   # (name, type, flags, align, data)
        self.symbols  = []   # (name, bind, type, section_idx, value, size)
        self.relocs   = {}   # section_name -> [(offset, sym_name, rtype, addend)]
        self._null_sec()

    def _null_sec(self):
        self.sections.append(("", SHT_NULL, 0, 0, b""))

    def add_section(self, name, type_=SHT_PROGBITS, flags=SHF_ALLOC,
                    align=4, data=b""):
        idx = len(self.sections)
        self.sections.append((name, type_, flags, align, data))
        return idx

    def add_symbol(self, name, bind=STB_GLOBAL, type_=STT_FUNC,
                   section=None, value=0, size=0):
        self.symbols.append((name, bind, type_, section, value, size))

    def add_reloc(self, section_name, offset, sym_name, rtype, addend=0):
        if section_name not in self.relocs:
            self.relocs[section_name] = []
        self.relocs[section_name].append((offset, sym_name, rtype, addend))

    def build(self):
        # ── collect all section names for shstrtab ─────────────────────
        shstr_names = [""]
        for (name, _, _, _, _) in self.sections[1:]:
            shstr_names.append(name)
        # rela sections
        for sname in self.relocs:
            rela_name = ".rela" + sname
            shstr_names.append(rela_name)
        shstr_names += [".symtab", ".strtab", ".shstrtab"]

        shstr_data, shstr_off = strtab_build(shstr_names)

        # ── symbol table ────────────────────────────────────────────────
        all_sym_names = [self.src_name]  # STT_FILE comes first
        sym_name_map  = {}
        for (name, bind, type_, sec, val, sz) in self.symbols:
            all_sym_names.append(name)
        # also section symbols
        for i, (sname, st, sf, sa, sd) in enumerate(self.sections):
            if st != SHT_NULL:
                all_sym_names.append("")  # section symbols have empty name

        strtab_data, strtab_off = strtab_build(list(dict.fromkeys(all_sym_names)))

        # build symbol entries
        # index 0: null
        sym_entries = [elf64_sym()]
        # index 1: STT_FILE
        sym_entries.append(elf64_sym(
            name=strtab_off.get(self.src_name, 0),
            info=st_info(STB_LOCAL, STT_FILE),
            shndx=0xfff1  # SHN_ABS
        ))
        # section symbols (local, STT_SECTION) for each allocatable section
        sec_sym_idx = {}
        for i, (sname, stype, sflags, salign, sdata) in enumerate(self.sections):
            if stype == SHT_NULL: continue
            sec_sym_idx[i] = len(sym_entries)
            sym_entries.append(elf64_sym(
                name=0,
                info=st_info(STB_LOCAL, STT_SECTION),
                shndx=i
            ))

        first_global = len(sym_entries)
        sym_idx_map = {}
        for (name, bind, type_, sec, val, sz) in self.symbols:
            idx = len(sym_entries)
            sym_idx_map[name] = idx
            shndx = sec if sec is not None else SHN_UNDEF
            sym_entries.append(elf64_sym(
                name=strtab_off.get(name, 0),
                info=st_info(bind, type_),
                shndx=shndx,
                value=val,
                size=sz
            ))

        symtab_data = b"".join(sym_entries)

        # ── rela sections ───────────────────────────────────────────────
        rela_sections = {}
        for sname, rellist in self.relocs.items():
            rela_data = b""
            for (offset, sym_name, rtype, addend) in rellist:
                if sym_name in sym_idx_map:
                    sidx = sym_idx_map[sym_name]
                elif sym_name in sec_sym_idx:
                    # section symbol by number
                    sidx = sec_sym_idx.get(int(sym_name), 0)
                else:
                    sidx = 0
                rela_data += elf64_rela(offset, sidx, rtype, addend)
            rela_sections[sname] = rela_data

        # ── assemble all sections ────────────────────────────────────────
        # sections order: null, user sections, rela sections, symtab, strtab, shstrtab
        final_secs = list(self.sections)  # 0..N-1 already have null at 0
        rela_sec_map = {}
        for sname in self.relocs:
            rela_sec_map[sname] = len(final_secs)
            # find target section index
            target_idx = next((i for i, (n,_,_,_,_) in enumerate(final_secs)
                                if n == sname), 0)
            final_secs.append((".rela"+sname, SHT_RELA, 0, 8, rela_sections[sname]))

        symtab_idx = len(final_secs)
        final_secs.append((".symtab", SHT_SYMTAB, 0, 8, symtab_data))
        strtab_idx = len(final_secs)
        final_secs.append((".strtab", SHT_STRTAB, 0, 1, strtab_data))
        shstrtab_idx = len(final_secs)
        final_secs.append((".shstrtab", SHT_STRTAB, 0, 1, shstr_data))

        # ── compute layout ───────────────────────────────────────────────
        ehdr_size = 64
        shdr_size = 64
        nshdr     = len(final_secs)

        # lay out section data starting after ehdr + shdr table
        # (ELF convention: shdr can come before or after data; we put it after ehdr)
        # Actually: layout = ehdr | section data | shdrs
        offsets = []
        cur = ehdr_size
        for (name, type_, flags, align, data) in final_secs:
            if type_ == SHT_NULL or type_ == SHT_NOBITS or not data:
                offsets.append(0)
                continue
            # align
            if align > 1:
                cur = (cur + align - 1) & ~(align - 1)
            offsets.append(cur)
            cur += len(data)

        # shdr table
        shoff = (cur + 7) & ~7

        # ── write ELF ────────────────────────────────────────────────────
        out = io.BytesIO()
        out.write(elf64_ehdr(shoff=shoff, shnum=nshdr, shstrndx=shstrtab_idx))

        # write section data
        for i, (name, type_, flags, align, data) in enumerate(final_secs):
            if type_ == SHT_NULL or type_ == SHT_NOBITS or not data:
                continue
            pos = out.tell()
            if align > 1:
                pad = ((pos + align - 1) & ~(align-1)) - pos
                out.write(b'\x00' * pad)
            out.write(data)

        # pad to shoff
        pos = out.tell()
        out.write(b'\x00' * (shoff - pos))

        # write shdrs
        # find section indices for symtab link/info
        for i, (name, type_, flags, align, data) in enumerate(final_secs):
            sh_name = shstr_off.get(name, 0)
            sh_size = len(data) if data else 0
            sh_link = 0
            sh_info = 0
            sh_entsize = 0

            if type_ == SHT_SYMTAB:
                sh_link    = strtab_idx
                sh_info    = first_global  # first global symbol index
                sh_entsize = 24
            elif type_ == SHT_RELA:
                # find target section
                target_name = name[5:]  # strip ".rela"
                target_idx = next((j for j,(n,_,_,_,_) in enumerate(final_secs)
                                    if n == target_name), 0)
                sh_link    = symtab_idx
                sh_info    = target_idx
                sh_entsize = 24
            elif type_ == SHT_STRTAB:
                sh_entsize = 0

            out.write(elf64_shdr(
                name=sh_name,
                type_=type_,
                flags=flags,
                addr=0,
                offset=offsets[i],
                size=sh_size,
                link=sh_link,
                info=sh_info,
                addralign=align,
                entsize=sh_entsize
            ))

        return out.getvalue()


# ── Archive builder ─────────────────────────────────────────────────────────

def build_ar(members):
    """
    Build a GNU ar archive.
    members: list of (member_name, elf_bytes)
    Returns bytes of the archive.
    """
    # Collect symbol index
    sym_index = []   # (sym_name, member_offset_placeholder)
    member_data = []

    ar_magic = b"!<arch>\n"

    # First pass: parse each member's symbol table to build index
    for (mname, mdata) in members:
        # Parse ELF symtab to get global symbols
        syms = _get_elf_globals(mdata)
        member_data.append((mname, mdata, syms))

    # Calculate member offsets
    # Symbol index member comes first
    # Layout: ar_magic | symidx_hdr(60) | symidx_data | member...

    # We'll build in two passes
    # Pass 1: compute offsets
    sym_idx_names = []
    for (mname, mdata, syms) in member_data:
        sym_idx_names.extend(syms)

    nsyms = len(sym_idx_names)
    # sym index member data: 4 bytes count (BE) + 4*nsyms offsets (BE) + names
    sym_names_blob = b""
    for s in sym_idx_names:
        sym_names_blob += s.encode() + b"\x00"
    sym_idx_size = 4 + 4*nsyms + len(sym_names_blob)
    sym_idx_hdr_size = 60
    # pad sym_idx_size to even
    sym_idx_padded = sym_idx_size + (sym_idx_size & 1)

    # base offset for first real member
    base = len(ar_magic) + sym_idx_hdr_size + sym_idx_padded
    member_offsets = []
    for (mname, mdata, syms) in member_data:
        member_offsets.append(base)
        msize = len(mdata)
        base += 60 + msize + (msize & 1)

    # Build symbol index offsets array
    sym_offsets = []
    for i, (mname, mdata, syms) in enumerate(member_data):
        for s in syms:
            sym_offsets.append(member_offsets[i])

    # Encode sym index data
    sym_idx_data = struct.pack('>I', nsyms)
    for off in sym_offsets:
        sym_idx_data += struct.pack('>I', off)
    sym_idx_data += sym_names_blob
    if len(sym_idx_data) & 1:
        sym_idx_data += b"\x00"

    # Build output
    out = io.BytesIO()
    out.write(ar_magic)

    # Symbol index header
    def ar_hdr(name, size):
        name_field = name.encode().ljust(16)[:16]
        return (name_field +
                b"0           " +  # date
                b"0     " +        # uid
                b"0     " +        # gid
                b"0       " +      # mode
                str(size).encode().ljust(10)[:10] +
                b"`\n")

    out.write(ar_hdr("/", len(sym_idx_data)))
    out.write(sym_idx_data)

    # Members
    for (mname, mdata, syms) in member_data:
        msize = len(mdata)
        # ar name: truncate to 15 chars + "/"
        mname_field = (mname[:15] + "/").ljust(16).encode()
        hdr = (mname_field +
               b"0           " +
               b"0     " +
               b"0     " +
               b"0644    " +
               str(msize).encode().ljust(10)[:10] +
               b"`\n")
        out.write(hdr)
        out.write(mdata)
        if msize & 1:
            out.write(b"\x00")

    return out.getvalue()


def _get_elf_globals(data):
    """Extract global symbol names from an ELF64 relocatable."""
    if len(data) < 64 or data[:4] != b'\x7fELF':
        return []
    try:
        (_, _, _, _, _, shoff, _, ehsize, _, _, shentsize, shnum, shstrndx) = \
            struct.unpack_from('<HHIQQQIHHHHHH', data, 16)

        def get_shdr(idx):
            off = shoff + idx * shentsize
            return struct.unpack_from('<IIQQQQIIQQ', data, off)

        # find symtab
        for i in range(shnum):
            sh = get_shdr(i)
            sh_type = sh[1]
            if sh_type != 2:  # SHT_SYMTAB
                continue
            sh_offset, sh_size, sh_link = sh[4], sh[5], sh[6]
            strtab_sh = get_shdr(sh_link)
            strtab_off = strtab_sh[4]
            nsyms = sh_size // 24
            result = []
            for j in range(nsyms):
                s = struct.unpack_from('<IBBHQQ', data, sh_offset + j*24)
                st_name, st_info, st_other, st_shndx, st_value, st_size = s
                bind = st_info >> 4
                stype = st_info & 0xf
                if bind not in (1, 2): continue  # global or weak
                if stype in (3, 4): continue     # section, file
                if st_shndx == 0: continue        # undef
                # get name
                noff = strtab_off + st_name
                end = data.index(b'\x00', noff)
                name = data[noff:end].decode()
                if name:
                    result.append(name)
            return result
    except Exception:
        pass
    return []


if __name__ == "__main__":
    # Quick self-test: build a tiny .o
    b = ObjBuilder("hello.c")
    text_idx = b.add_section(".text", SHT_PROGBITS,
                              SHF_ALLOC|SHF_EXECINSTR, 4,
                              insn_nop() + insn_ret())
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, text_idx, 0, 8)
    data = b.build()
    with open("/tmp/test_self.o", "wb") as f:
        f.write(data)
    print(f"Built {len(data)} bytes -> /tmp/test_self.o")
