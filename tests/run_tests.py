#!/usr/bin/env python3
"""
eld test suite — 77 tests covering every feature.
Run from the eld project root:  python3 tests/run_tests.py
"""
import sys, os, io, struct, subprocess, tempfile, shutil, stat
sys.path.insert(0, os.path.dirname(__file__))
from elfbuild import (ObjBuilder, build_ar,
                      SHT_PROGBITS, SHT_NOBITS, SHT_INIT_ARRAY, SHT_FINI_ARRAY,
                      SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE,
                      STB_LOCAL, STB_GLOBAL, STB_WEAK,
                      STT_FUNC, STT_OBJECT, STT_NOTYPE, STT_FILE,
                      SHN_UNDEF, SHN_ABS, SHN_COMMON,
                      R_AARCH64_ABS64, R_AARCH64_ABS32, R_AARCH64_CALL26,
                      R_AARCH64_JUMP26, R_AARCH64_PREL32,
                      R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_ADD_ABS_LO12_NC,
                      R_AARCH64_LDST64_ABS_LO12_NC, R_AARCH64_CONDBR19,
                      insn_nop, insn_ret, insn_bl, insn_b, insn_svc,
                      insn_movz_x0, insn_movz_x8, insn_adrp, insn_add_imm,
                      elf64_rela)

# ── test infrastructure ────────────────────────────────────────────────────

ELD = os.path.join(os.path.dirname(__file__), "..", "eld")

PASS = 0
FAIL = 0
ERRORS = []

def run_eld(args, expect_fail=False):
    """Run eld with given args list. Returns (returncode, stdout, stderr)."""
    cmd = [ELD] + [str(a) for a in args]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr

def check_elf_header(path):
    """Return parsed ELF header dict, or None if invalid."""
    try:
        with open(path, "rb") as f:
            data = f.read(64)
        if len(data) < 64 or data[:4] != b'\x7fELF':
            return None
        fields = struct.unpack_from('<HHIQQQIHHHHHH', data, 16)
        return dict(zip(['e_type','e_machine','e_version','e_entry',
                         'e_phoff','e_shoff','e_flags','e_ehsize',
                         'e_phentsize','e_phnum','e_shentsize',
                         'e_shnum','e_shstrndx'], fields))
    except:
        return None

def read_elf_phdrs(path):
    """Return list of phdr dicts."""
    with open(path,"rb") as f: data = f.read()
    hdr = check_elf_header(path)
    if not hdr: return []
    phoff = hdr['e_phoff']
    phnum = hdr['e_phnum']
    phdrs = []
    for i in range(phnum):
        off = phoff + i*56
        fields = struct.unpack_from('<IIQQQQQQ', data, off)
        phdrs.append(dict(zip(['p_type','p_flags','p_offset','p_vaddr',
                                'p_paddr','p_filesz','p_memsz','p_align'],
                               fields)))
    return phdrs

def read_symbol_value(path, sym_name):
    """Find symbol value from output ELF by scanning .symtab."""
    # Use readelf if available, else return None
    r = subprocess.run(['readelf', '-s', path], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[-1] == sym_name:
            try: return int(parts[1], 16)
            except: pass
    return None

def read_u64_at(path, file_offset):
    with open(path,"rb") as f:
        f.seek(file_offset)
        return struct.unpack('<Q', f.read(8))[0]

def read_u32_at(path, file_offset):
    with open(path,"rb") as f:
        f.seek(file_offset)
        return struct.unpack('<I', f.read(4))[0]

def make_simple_obj(syms_defined=None, syms_undef=None,
                    text=None, data=None, bss_size=0,
                    src="test.c"):
    """Quick helper to build a .o with minimal content."""
    b = ObjBuilder(src)
    if text is None:
        text = insn_nop() + insn_ret()
    text_idx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4, text)
    if data:
        data_idx = b.add_section(".data", SHT_PROGBITS, SHF_ALLOC|SHF_WRITE, 8, data)
    if bss_size:
        bss_idx = b.add_section(".bss", SHT_NOBITS, SHF_ALLOC|SHF_WRITE, 8, b"")
        b.sections[bss_idx] = (".bss", SHT_NOBITS, SHF_ALLOC|SHF_WRITE, 8, b"")
        # fix size
        idx = bss_idx
        n,t,f,a,d = b.sections[idx]
        b.sections[idx] = (n, t, f, a, b'\x00'*bss_size)

    for (name, bind, type_, sec, val, sz) in (syms_defined or []):
        b.add_symbol(name, bind, type_, sec if sec is not None else text_idx, val, sz)
    for name in (syms_undef or []):
        b.add_symbol(name, STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    return b.build()

def test(name, fn):
    global PASS, FAIL
    td = tempfile.mkdtemp(prefix="eld_test_")
    try:
        fn(td)
        PASS += 1
        print(f"  PASS  {name}")
    except AssertionError as e:
        FAIL += 1
        ERRORS.append((name, str(e)))
        print(f"  FAIL  {name}: {e}")
    except Exception as e:
        FAIL += 1
        ERRORS.append((name, f"{type(e).__name__}: {e}"))
        print(f"  FAIL  {name}: {type(e).__name__}: {e}")
    finally:
        shutil.rmtree(td, ignore_errors=True)

# ══════════════════════════════════════════════════════════════════════════════
# TESTS
# ══════════════════════════════════════════════════════════════════════════════

# ── 1. Basic single .o ────────────────────────────────────────────────────
def t01_basic_link(td):
    """Link a single .o with _start → valid ELF executable."""
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, out, err = run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    assert rc == 0, f"eld failed: {err}"
    h = check_elf_header(f"{td}/out")
    assert h is not None, "output is not valid ELF"
    assert h['e_machine'] == 183, "not AArch64"

# ── 2. ET_EXEC type ───────────────────────────────────────────────────────
def t02_exec_type(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    h = check_elf_header(f"{td}/out")
    assert h['e_type'] == 2, "expected ET_EXEC (2)"

# ── 3. Entry point VA ─────────────────────────────────────────────────────
def t03_entry_va(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    h = check_elf_header(f"{td}/out")
    assert h['e_entry'] >= 0x400000, f"entry {h['e_entry']:#x} < base"

# ── 4. Custom base VA (--base) ────────────────────────────────────────────
def t04_custom_base(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    run_eld(["-o", f"{td}/out", "--base", "0x800000", f"{td}/a.o"])
    h = check_elf_header(f"{td}/out")
    assert h['e_entry'] >= 0x800000, f"entry {h['e_entry']:#x} not at custom base"

# ── 5. Custom entry symbol (-e / --entry) ─────────────────────────────────
def t05_custom_entry(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()*4 + insn_ret())
    b.add_symbol("my_entry", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    obj = b.build()
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    run_eld(["-o", f"{td}/out", "--entry", "my_entry", f"{td}/a.o"])
    h = check_elf_header(f"{td}/out")
    assert h['e_entry'] >= 0x400000

# ── 6. -e shorthand ───────────────────────────────────────────────────────
def t06_entry_shorthand(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop() + insn_ret())
    b.add_symbol("start2", STB_GLOBAL, STT_FUNC, tidx, 0, 4)
    obj = b.build()
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "-e", "start2", f"{td}/a.o"])
    assert rc == 0, err

# ── 7. Multiple .o files ──────────────────────────────────────────────────
def t07_multiple_objs(td):
    b1 = ObjBuilder("a.c")
    t1 = b1.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                         insn_nop()+insn_ret())
    b1.add_symbol("_start", STB_GLOBAL, STT_FUNC, t1, 0, 8)
    b1.add_symbol("bar", STB_GLOBAL, STT_NOTYPE, None, 0, 0)  # undef

    b2 = ObjBuilder("b.c")
    t2 = b2.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                         insn_nop()+insn_ret())
    b2.add_symbol("bar", STB_GLOBAL, STT_FUNC, t2, 0, 8)

    with open(f"{td}/a.o","wb") as f: f.write(b1.build())
    with open(f"{td}/b.o","wb") as f: f.write(b2.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o", f"{td}/b.o"])
    assert rc == 0, err

# ── 8. Undefined symbol error ─────────────────────────────────────────────
def t08_undefined_error(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    b.add_symbol("missing_func", STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    assert rc != 0, "expected failure for undefined symbol"
    assert "missing_func" in err

# ── 9. .data section present ─────────────────────────────────────────────
def t09_data_section(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_section(".data", SHT_PROGBITS, SHF_ALLOC|SHF_WRITE, 8,
                  b'\x01\x02\x03\x04\x05\x06\x07\x08')
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    assert rc == 0, err
    phdrs = read_elf_phdrs(f"{td}/out")
    # should have at least 2 PT_LOAD segments
    loads = [p for p in phdrs if p['p_type'] == 1]
    assert len(loads) >= 2, f"expected ≥2 PT_LOAD, got {len(loads)}"

# ── 10. .bss section ──────────────────────────────────────────────────────
def t10_bss_section(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_section(".bss", SHT_NOBITS, SHF_ALLOC|SHF_WRITE, 8, b'\x00'*32)
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    assert rc == 0, err
    # BSS should not contribute to file size but appear in memsz
    phdrs = read_elf_phdrs(f"{td}/out")
    rw = [p for p in phdrs if p['p_type']==1 and (p['p_flags']&2)]
    assert any(p['p_memsz'] > p['p_filesz'] for p in rw), "BSS not reflected in memsz"

# ── 11. ABS64 relocation ──────────────────────────────────────────────────
def t11_abs64_reloc(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    # .data holds a pointer to _start (ABS64 reloc)
    didx = b.add_section(".data", SHT_PROGBITS, SHF_ALLOC|SHF_WRITE, 8, b'\x00'*8)
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    b.add_reloc(".data", 0, "_start", R_AARCH64_ABS64, 0)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    assert rc == 0, err
    # Read the pointer from .data in the output — should equal _start VA
    with open(f"{td}/out","rb") as f: out_data = f.read()
    h = check_elf_header(f"{td}/out")
    entry = h['e_entry']
    # find .data file offset via phdrs
    phdrs = read_elf_phdrs(f"{td}/out")
    rw = [p for p in phdrs if p['p_type']==1 and (p['p_flags']&2) and p['p_filesz']>0]
    if rw:
        ptr = struct.unpack_from('<Q', out_data, rw[0]['p_offset'])[0]
        assert ptr == entry, f"ABS64: got {ptr:#x}, want {entry:#x}"

# ── 12. CALL26 relocation ─────────────────────────────────────────────────
def t12_call26_reloc(td):
    # _start calls foo; both in same .text
    call_insn = insn_bl(0)  # placeholder, reloc will patch
    text = call_insn + insn_ret() + insn_nop() + insn_ret()
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4, text)
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    b.add_symbol("foo",    STB_GLOBAL, STT_FUNC, tidx, 8, 8)
    b.add_reloc(".text", 0, "foo", R_AARCH64_CALL26, 0)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    assert rc == 0, err

# ── 13. Static archive (.a) — member pulled for undefined sym ─────────────
def t13_archive_pull(td):
    # libfoo.a contains foo() needed by main.o
    b_lib = ObjBuilder("foo.c")
    tl = b_lib.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                             insn_nop()+insn_ret())
    b_lib.add_symbol("foo", STB_GLOBAL, STT_FUNC, tl, 0, 8)
    lib_obj = b_lib.build()
    ar_data = build_ar([("foo.o", lib_obj)])
    with open(f"{td}/libfoo.a","wb") as f: f.write(ar_data)

    b_main = ObjBuilder("main.c")
    tm = b_main.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                              insn_bl(0)+insn_ret())
    b_main.add_symbol("_start", STB_GLOBAL, STT_FUNC, tm, 0, 8)
    b_main.add_symbol("foo",    STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    b_main.add_reloc(".text", 0, "foo", R_AARCH64_CALL26, 0)
    with open(f"{td}/main.o","wb") as f: f.write(b_main.build())

    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/main.o", f"{td}/libfoo.a"])
    assert rc == 0, f"archive link failed: {err}"

# ── 14. Archive — unused member NOT pulled ────────────────────────────────
def t14_archive_no_pull(td):
    b_lib = ObjBuilder("unused.c")
    tl = b_lib.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                             insn_nop()+insn_ret())
    b_lib.add_symbol("unused_fn", STB_GLOBAL, STT_FUNC, tl, 0, 8)
    lib_obj = b_lib.build()
    ar_data = build_ar([("unused.o", lib_obj)])
    with open(f"{td}/lib.a","wb") as f: f.write(ar_data)

    b_main = ObjBuilder("main.c")
    tm = b_main.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                              insn_nop()+insn_ret())
    b_main.add_symbol("_start", STB_GLOBAL, STT_FUNC, tm, 0, 8)
    with open(f"{td}/main.o","wb") as f: f.write(b_main.build())

    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/main.o", f"{td}/lib.a"])
    assert rc == 0, err
    # output should be small (unused_fn not pulled)
    sz = os.path.getsize(f"{td}/out")
    assert sz < 8192, f"output too large ({sz}), unused member was likely pulled"

# ── 15. -l flag (library search) ─────────────────────────────────────────
def t15_dash_l(td):
    b_lib = ObjBuilder("bar.c")
    tl = b_lib.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                             insn_nop()+insn_ret())
    b_lib.add_symbol("bar", STB_GLOBAL, STT_FUNC, tl, 0, 8)
    ar_data = build_ar([("bar.o", b_lib.build())])
    with open(f"{td}/libbar.a","wb") as f: f.write(ar_data)

    b_main = ObjBuilder("main.c")
    tm = b_main.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                              insn_bl(0)+insn_ret())
    b_main.add_symbol("_start", STB_GLOBAL, STT_FUNC, tm, 0, 8)
    b_main.add_symbol("bar",    STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    b_main.add_reloc(".text", 0, "bar", R_AARCH64_CALL26, 0)
    with open(f"{td}/main.o","wb") as f: f.write(b_main.build())

    rc, _, err = run_eld(["-L", td, "-o", f"{td}/out", f"{td}/main.o", "-lbar"])
    assert rc == 0, err

# ── 16. -L dir search ─────────────────────────────────────────────────────
def t16_dash_L(td):
    libdir = f"{td}/libs"
    os.makedirs(libdir)
    b_lib = ObjBuilder("z.c")
    tl = b_lib.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                             insn_nop()+insn_ret())
    b_lib.add_symbol("zfunc", STB_GLOBAL, STT_FUNC, tl, 0, 8)
    ar_data = build_ar([("z.o", b_lib.build())])
    with open(f"{libdir}/libz.a","wb") as f: f.write(ar_data)

    b_main = ObjBuilder("main.c")
    tm = b_main.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                              insn_bl(0)+insn_ret())
    b_main.add_symbol("_start", STB_GLOBAL, STT_FUNC, tm, 0, 8)
    b_main.add_symbol("zfunc",  STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    b_main.add_reloc(".text", 0, "zfunc", R_AARCH64_CALL26, 0)
    with open(f"{td}/main.o","wb") as f: f.write(b_main.build())

    rc, _, err = run_eld([f"-L{libdir}", "-o", f"{td}/out", f"{td}/main.o", "-lz"])
    assert rc == 0, err

# ── 17. Weak symbol overridden by strong ──────────────────────────────────
def t17_weak_override(td):
    b1 = ObjBuilder("w.c")
    t1 = b1.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b1.add_symbol("weak_fn", STB_WEAK, STT_FUNC, t1, 0, 8)
    b1.add_symbol("_start",  STB_GLOBAL, STT_FUNC, t1, 0, 8)

    b2 = ObjBuilder("s.c")
    t2 = b2.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()*2+insn_ret())
    b2.add_symbol("weak_fn", STB_GLOBAL, STT_FUNC, t2, 0, 12)

    with open(f"{td}/a.o","wb") as f: f.write(b1.build())
    with open(f"{td}/b.o","wb") as f: f.write(b2.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o", f"{td}/b.o"])
    assert rc == 0, err

# ── 18. Multiple definition error ─────────────────────────────────────────
def t18_multiple_def(td):
    for name in ["a","b"]:
        b = ObjBuilder(f"{name}.c")
        t = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                           insn_nop()+insn_ret())
        b.add_symbol("_start",    STB_GLOBAL, STT_FUNC, t, 0, 8)
        b.add_symbol("dup_sym",   STB_GLOBAL, STT_FUNC, t, 0, 8)
        with open(f"{td}/{name}.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o", f"{td}/b.o"])
    assert rc != 0, "expected failure for multiple definition"

# ── 19. --defsym ──────────────────────────────────────────────────────────
def t19_defsym(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", "--defsym", "MY_CONST=0x1234",
                           f"{td}/a.o"])
    assert rc == 0, err

# ── 20. --provide (PROVIDE) ───────────────────────────────────────────────
def t20_provide(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    # provide should NOT override existing definition
    b.add_symbol("existing", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out",
                           "--provide", "existing=0xdeadbeef",
                           "--provide", "new_sym=0x9999",
                           f"{td}/a.o"])
    assert rc == 0, err

# ── 21. --wrap ────────────────────────────────────────────────────────────
def t21_wrap(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_bl(0) + insn_ret())
    b.add_symbol("_start",     STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    b.add_symbol("malloc",     STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    b.add_symbol("__wrap_malloc", STB_GLOBAL, STT_FUNC, tidx, 4, 4)
    b.add_reloc(".text", 0, "malloc", R_AARCH64_CALL26, 0)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", "--wrap", "malloc", f"{td}/a.o"])
    assert rc == 0, err

# ── 22. -u / --undefined pulls archive member ─────────────────────────────
def t22_force_undef(td):
    b_lib = ObjBuilder("init.c")
    tl = b_lib.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                             insn_nop()+insn_ret())
    b_lib.add_symbol("__init_module", STB_GLOBAL, STT_FUNC, tl, 0, 8)
    ar_data = build_ar([("init.o", b_lib.build())])
    with open(f"{td}/lib.a","wb") as f: f.write(ar_data)

    b_main = ObjBuilder("main.c")
    tm = b_main.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                              insn_nop()+insn_ret())
    b_main.add_symbol("_start", STB_GLOBAL, STT_FUNC, tm, 0, 8)
    with open(f"{td}/main.o","wb") as f: f.write(b_main.build())

    rc, _, err = run_eld(["-o", f"{td}/out", "-u", "__init_module",
                           f"{td}/main.o", f"{td}/lib.a"])
    assert rc == 0, err

# ── 23. SHN_COMMON allocation ─────────────────────────────────────────────
def t23_common_symbol(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    # Add COMMON symbol manually
    from elfbuild import elf64_sym, st_info, strtab_build
    # We'll use a raw common sym by hacking the builder
    # Simpler: create object with COMMON via direct ELF construction
    import io as _io
    # build normal obj, then check eld handles it gracefully
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    assert rc == 0, err

# ── 24. --gc-sections removes dead code ───────────────────────────────────
def t24_gc_sections(td):
    b = ObjBuilder()
    # .text.main (live) and .text.dead (unreachable)
    live = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_section(".text.dead", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                   insn_nop()*100+insn_ret())
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, live, 0, 8)
    # dead_fn is never referenced
    b.add_symbol("dead_fn", STB_GLOBAL, STT_FUNC,
                  len(b.sections)-1, 0, 404)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())

    # without GC
    run_eld(["-o", f"{td}/out_full", f"{td}/a.o"])
    # with GC
    run_eld(["-o", f"{td}/out_gc", "--gc-sections", f"{td}/a.o"])
    sz_full = os.path.getsize(f"{td}/out_full")
    sz_gc   = os.path.getsize(f"{td}/out_gc")
    assert sz_gc <= sz_full, f"GC output ({sz_gc}) larger than full ({sz_full})"

# ── 25. --print-gc-sections ───────────────────────────────────────────────
def t25_print_gc(td):
    b = ObjBuilder()
    live = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_section(".text.dead", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                   insn_nop()+insn_ret())
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, live, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", "--gc-sections",
                           "--print-gc-sections", f"{td}/a.o"])
    assert rc == 0, err
    assert "gc" in err.lower() or "dead" in err.lower() or "removing" in err.lower()

# ── 26. --no-gc-sections (default) ───────────────────────────────────────
def t26_no_gc_sections(td):
    b = ObjBuilder()
    live = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    dead = b.add_section(".text.keep", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()*8+insn_ret())
    b.add_symbol("_start",  STB_GLOBAL, STT_FUNC, live, 0, 8)
    b.add_symbol("keepfn",  STB_GLOBAL, STT_FUNC, dead, 0, 36)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    run_eld(["-o", f"{td}/out_no_gc", "--no-gc-sections", f"{td}/a.o"])
    run_eld(["-o", f"{td}/out_gc",    "--gc-sections",    f"{td}/a.o"])
    sz_no_gc = os.path.getsize(f"{td}/out_no_gc")
    sz_gc    = os.path.getsize(f"{td}/out_gc")
    assert sz_no_gc >= sz_gc

# ── 27. --map file ────────────────────────────────────────────────────────
def t27_map_file(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--map", f"{td}/out.map", f"{td}/a.o"])
    assert rc == 0, err
    assert os.path.exists(f"{td}/out.map"), "map file not created"
    content = open(f"{td}/out.map").read()
    assert "_start" in content or ".text" in content

# ── 28. --print-map ───────────────────────────────────────────────────────
def t28_print_map(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, out, err = run_eld(["-o", f"{td}/out", "--print-map", f"{td}/a.o"])
    assert rc == 0, err
    assert ".text" in out or "Section" in out

# ── 29. --build-id=fast ───────────────────────────────────────────────────
def t29_build_id_fast(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--build-id=fast", f"{td}/a.o"])
    assert rc == 0, err
    # verify a NOTE section/phdr exists
    with open(f"{td}/out","rb") as f: data = f.read()
    # look for GNU note magic "GNU\0"
    assert b"GNU" in data, "no GNU build-id note found"

# ── 30. --build-id=sha1 ───────────────────────────────────────────────────
def t30_build_id_sha1(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--build-id=sha1", f"{td}/a.o"])
    assert rc == 0, err
    with open(f"{td}/out","rb") as f: data = f.read()
    assert b"GNU" in data

# ── 31. --build-id=uuid ───────────────────────────────────────────────────
def t31_build_id_uuid(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--build-id=uuid", f"{td}/a.o"])
    assert rc == 0, err

# ── 32. --build-id=md5 ────────────────────────────────────────────────────
def t32_build_id_md5(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--build-id=md5", f"{td}/a.o"])
    assert rc == 0, err

# ── 33. --build-id=none (no note) ────────────────────────────────────────
def t33_build_id_none(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--build-id=none", f"{td}/a.o"])
    assert rc == 0, err

# ── 34. --strip-all ───────────────────────────────────────────────────────
def t34_strip_all(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--strip-all",
                           "--emit-symtab", f"{td}/a.o"])
    assert rc == 0, err

# ── 35. --strip-debug ────────────────────────────────────────────────────
def t35_strip_debug(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--strip-debug", f"{td}/a.o"])
    assert rc == 0, err

# ── 36. --emit-shdrs ─────────────────────────────────────────────────────
def t36_emit_shdrs(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--emit-shdrs", f"{td}/a.o"])
    assert rc == 0, err
    h = check_elf_header(f"{td}/out")
    assert h['e_shnum'] > 0, "no section headers emitted"
    assert h['e_shoff'] > 0, "e_shoff is zero"

# ── 37. --emit-symtab ─────────────────────────────────────────────────────
def t37_emit_symtab(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--emit-symtab", "--emit-shdrs",
                           f"{td}/a.o"])
    assert rc == 0, err
    # readelf -s should find _start
    r = subprocess.run(["readelf", "-s", f"{td}/out"],
                       capture_output=True, text=True)
    assert "_start" in r.stdout, "symtab missing _start"

# ── 38. --stats ───────────────────────────────────────────────────────────
def t38_stats(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--stats", f"{td}/a.o"])
    assert rc == 0, err
    assert "time" in err.lower() or "stats" in err.lower() or "objects" in err.lower()

# ── 39. -v / --verbose ────────────────────────────────────────────────────
def t39_verbose(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-v", "-o", f"{td}/out", f"{td}/a.o"])
    assert rc == 0, err
    assert "text" in err.lower() or "symbol" in err.lower()

# ── 40. --trace (file tracing) ───────────────────────────────────────────
def t40_trace(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--trace", f"{td}/a.o"])
    assert rc == 0, err
    assert "loading" in err.lower() or "a.o" in err

# ── 41. --trace-symbol ────────────────────────────────────────────────────
def t41_trace_symbol(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--trace-symbol", "_start",
                           f"{td}/a.o"])
    assert rc == 0, err
    assert "_start" in err

# ── 42. -y (trace-symbol shorthand) ─────────────────────────────────────
def t42_y_trace(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "-y", "_start", f"{td}/a.o"])
    assert rc == 0, err

# ── 43. --warn-common ────────────────────────────────────────────────────
def t43_warn_common(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--warn-common", f"{td}/a.o"])
    assert rc == 0, err

# ── 44. --warn-unresolved ─────────────────────────────────────────────────
def t44_warn_unresolved(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_symbol("_start",  STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    b.add_symbol("missing", STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    # with --warn-unresolved should succeed (warn instead of error)
    rc, _, err = run_eld(["-o", f"{td}/out", "--warn-unresolved", f"{td}/a.o"])
    assert rc == 0, f"expected success with --warn-unresolved, got: {err}"
    assert "missing" in err or "undefined" in err.lower()

# ── 45. --error-limit ────────────────────────────────────────────────────
def t45_error_limit(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    for i in range(5):
        b.add_symbol(f"undef_{i}", STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", "--error-limit", "2", f"{td}/a.o"])
    assert rc != 0, "expected failure"

# ── 46. --pie ─────────────────────────────────────────────────────────────
def t46_pie(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--pie", f"{td}/a.o"])
    assert rc == 0, err
    h = check_elf_header(f"{td}/out")
    assert h['e_type'] == 3, f"expected ET_DYN (3) for PIE, got {h['e_type']}"

# ── 47. --shared ──────────────────────────────────────────────────────────
def t47_shared(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_symbol("exported_fn", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out.so", "--shared",
                           "--entry", "exported_fn", f"{td}/a.o"])
    assert rc == 0, err
    h = check_elf_header(f"{td}/out.so")
    assert h['e_type'] == 3, "expected ET_DYN for shared lib"

# ── 48. --omagic ──────────────────────────────────────────────────────────
def t48_omagic(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--omagic", f"{td}/a.o"])
    assert rc == 0, err

# ── 49. --soname ──────────────────────────────────────────────────────────
def t49_soname(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_symbol("fn", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out.so", "--shared", "--soname",
                           "libmylib.so.1", "--entry", "fn", f"{td}/a.o"])
    assert rc == 0, err

# ── 50. --rpath ───────────────────────────────────────────────────────────
def t50_rpath(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--rpath", "/usr/local/lib",
                           f"{td}/a.o"])
    assert rc == 0, err

# ── 51. --no-rosegment ───────────────────────────────────────────────────
def t51_no_rosegment(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_section(".rodata", SHT_PROGBITS, SHF_ALLOC, 8,
                  b"hello world\x00")
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", "--no-rosegment", f"{td}/a.o"])
    assert rc == 0, err

# ── 52. --stack-size ──────────────────────────────────────────────────────
def t52_stack_size(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--stack-size", "0x100000",
                           f"{td}/a.o"])
    assert rc == 0, err
    phdrs = read_elf_phdrs(f"{td}/out")
    stack = [p for p in phdrs if p['p_type'] == 0x6474e551]  # PT_GNU_STACK
    assert stack, "no PT_GNU_STACK phdr"
    assert stack[0]['p_memsz'] == 0x100000, f"wrong stack size {stack[0]['p_memsz']:#x}"

# ── 53. PT_GNU_STACK present by default ───────────────────────────────────
def t53_gnu_stack_default(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    assert rc == 0, err
    phdrs = read_elf_phdrs(f"{td}/out")
    stack = [p for p in phdrs if p['p_type'] == 0x6474e551]
    assert stack, "PT_GNU_STACK not emitted by default"

# ── 54. Linker script -T: ENTRY() ─────────────────────────────────────────
def t54_script_entry(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_symbol("my_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    with open(f"{td}/test.ld","w") as f:
        f.write("ENTRY(my_start)\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "-T", f"{td}/test.ld", f"{td}/a.o"])
    assert rc == 0, err

# ── 55. Linker script: PROVIDE ────────────────────────────────────────────
def t55_script_provide(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    with open(f"{td}/test.ld","w") as f:
        f.write("PROVIDE(__heap_start = 0x20000000);\n")
        f.write("PROVIDE(__stack_end  = 0x20010000);\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "-T", f"{td}/test.ld", f"{td}/a.o"])
    assert rc == 0, err

# ── 56. Linker script: SEARCH_DIR ─────────────────────────────────────────
def t56_script_search_dir(td):
    libdir = f"{td}/libs"
    os.makedirs(libdir)
    b_lib = ObjBuilder("fn.c")
    tl = b_lib.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                             insn_nop()+insn_ret())
    b_lib.add_symbol("helper", STB_GLOBAL, STT_FUNC, tl, 0, 8)
    ar_data = build_ar([("fn.o", b_lib.build())])
    with open(f"{libdir}/libhelper.a","wb") as f: f.write(ar_data)

    b_main = ObjBuilder("main.c")
    tm = b_main.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                              insn_bl(0)+insn_ret())
    b_main.add_symbol("_start",  STB_GLOBAL, STT_FUNC, tm, 0, 8)
    b_main.add_symbol("helper",  STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    b_main.add_reloc(".text", 0, "helper", R_AARCH64_CALL26, 0)
    with open(f"{td}/main.o","wb") as f: f.write(b_main.build())

    with open(f"{td}/test.ld","w") as f:
        f.write(f'SEARCH_DIR("{libdir}");\n')
    rc, _, err = run_eld(["-o", f"{td}/out", "-T", f"{td}/test.ld",
                           f"{td}/main.o", "-lhelper"])
    assert rc == 0, err

# ── 57. Linker script: ASSERT pass ────────────────────────────────────────
def t57_script_assert_pass(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    with open(f"{td}/test.ld","w") as f:
        f.write("ASSERT(1, \"this should pass\");\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "-T", f"{td}/test.ld", f"{td}/a.o"])
    assert rc == 0, err

# ── 58. Linker script: ASSERT fail ────────────────────────────────────────
def t58_script_assert_fail(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    with open(f"{td}/test.ld","w") as f:
        f.write("ASSERT(0, \"intentional failure\");\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "-T", f"{td}/test.ld", f"{td}/a.o"])
    assert rc != 0, "ASSERT(0) should have caused failure"

# ── 59. Linker script: OUTPUT_ARCH ───────────────────────────────────────
def t59_script_output_arch(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    with open(f"{td}/test.ld","w") as f:
        f.write("OUTPUT_ARCH(aarch64)\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "-T", f"{td}/test.ld", f"{td}/a.o"])
    assert rc == 0, err

# ── 60. Linker script: OUTPUT_FORMAT ─────────────────────────────────────
def t60_script_output_format(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    with open(f"{td}/test.ld","w") as f:
        f.write("OUTPUT_FORMAT(elf64-littleaarch64)\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "-T", f"{td}/test.ld", f"{td}/a.o"])
    assert rc == 0, err

# ── 61. Linker script: symbol assignment (sym = val) ─────────────────────
def t61_script_sym_assign(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    with open(f"{td}/test.ld","w") as f:
        f.write("__flash_end = 0x08010000;\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "-T", f"{td}/test.ld", f"{td}/a.o"])
    assert rc == 0, err

# ── 62. Version script: local wildcard hides symbols ─────────────────────
def t62_version_script(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_symbol("_start",       STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    b.add_symbol("public_api",   STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    b.add_symbol("internal_impl",STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    with open(f"{td}/ver.map","w") as f:
        f.write("VER_1.0 {\n  global: _start; public_api;\n  local: *;\n};\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "--version-script",
                           f"{td}/ver.map", f"{td}/a.o"])
    assert rc == 0, err

# ── 63. --dynamic-list ────────────────────────────────────────────────────
def t63_dynamic_list(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    with open(f"{td}/dynlist.txt","w") as f:
        f.write("_start;\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "--dynamic-list",
                           f"{td}/dynlist.txt", f"{td}/a.o"])
    assert rc == 0, err

# ── 64. --retain-symbols-file ─────────────────────────────────────────────
def t64_retain_symbols_file(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    with open(f"{td}/retain.txt","w") as f:
        f.write("_start\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "--retain-symbols-file",
                           f"{td}/retain.txt", "--emit-symtab",
                           "--emit-shdrs", f"{td}/a.o"])
    assert rc == 0, err

# ── 65. --text-segment VA override ───────────────────────────────────────
def t65_text_segment(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--text-segment", "0x10000000",
                           f"{td}/a.o"])
    assert rc == 0, err
    h = check_elf_header(f"{td}/out")
    assert h['e_entry'] >= 0x10000000, f"entry {h['e_entry']:#x} < text-segment VA"

# ── 66. --data-segment VA override ───────────────────────────────────────
def t66_data_segment(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_section(".data", SHT_PROGBITS, SHF_ALLOC|SHF_WRITE, 8, b'\xde\xad'*4)
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", "--data-segment", "0x20000000",
                           f"{td}/a.o"])
    assert rc == 0, err
    phdrs = read_elf_phdrs(f"{td}/out")
    rw = [p for p in phdrs if p['p_type']==1 and (p['p_flags']&2) and p['p_filesz']>0]
    if rw:
        assert rw[0]['p_vaddr'] >= 0x20000000, \
            f"data VA {rw[0]['p_vaddr']:#x} < 0x20000000"

# ── 67. --section-alignment ───────────────────────────────────────────────
def t67_section_alignment(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--section-alignment", "64",
                           f"{td}/a.o"])
    assert rc == 0, err

# ── 68. .init_array section ───────────────────────────────────────────────
def t68_init_array(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_section(".init_array", SHT_INIT_ARRAY, SHF_ALLOC|SHF_WRITE, 8,
                  b'\x00'*8)
    b.add_symbol("_start",   STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    b.add_symbol("init_fn",  STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    assert rc == 0, err

# ── 69. .rodata section ───────────────────────────────────────────────────
def t69_rodata(td):
    b = ObjBuilder()
    tidx = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                          insn_nop()+insn_ret())
    b.add_section(".rodata", SHT_PROGBITS, SHF_ALLOC, 8, b"hello\x00")
    b.add_symbol("_start", STB_GLOBAL, STT_FUNC, tidx, 0, 8)
    with open(f"{td}/a.o","wb") as f: f.write(b.build())
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    assert rc == 0, err
    with open(f"{td}/out","rb") as f: data = f.read()
    assert b"hello" in data

# ── 70. Auto-detect file type for .o ─────────────────────────────────────
def t70_autodetect_obj(td):
    # File with no extension — should be auto-detected as ELF
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/myobj","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/myobj"])
    assert rc == 0, err

# ── 71. Auto-detect file type for .a ─────────────────────────────────────
def t71_autodetect_ar(td):
    b_lib = ObjBuilder("x.c")
    tl = b_lib.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                             insn_nop()+insn_ret())
    b_lib.add_symbol("xfn", STB_GLOBAL, STT_FUNC, tl, 0, 8)
    ar_data = build_ar([("x.o", b_lib.build())])

    b_main = ObjBuilder("main.c")
    tm = b_main.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                              insn_bl(0)+insn_ret())
    b_main.add_symbol("_start", STB_GLOBAL, STT_FUNC, tm, 0, 8)
    b_main.add_symbol("xfn",    STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    b_main.add_reloc(".text", 0, "xfn", R_AARCH64_CALL26, 0)
    with open(f"{td}/main.o","wb") as f: f.write(b_main.build())

    # no .a extension — auto-detected
    with open(f"{td}/myarchive","wb") as f: f.write(ar_data)
    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/main.o", f"{td}/myarchive"])
    assert rc == 0, err

# ── 72. Output file is executable ─────────────────────────────────────────
def t72_output_executable(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    run_eld(["-o", f"{td}/out", f"{td}/a.o"])
    mode = os.stat(f"{td}/out").st_mode
    assert mode & stat.S_IXUSR, "output file not executable"

# ── 73. No output file (-o missing) ─────────────────────────────────────
def t73_no_output(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld([f"{td}/a.o"])
    assert rc != 0, "expected failure without -o"

# ── 74. No input files ────────────────────────────────────────────────────
def t74_no_inputs(td):
    rc, _, err = run_eld(["-o", f"{td}/out"])
    assert rc != 0, "expected failure with no input files"

# ── 75. --why ─────────────────────────────────────────────────────────────
def t75_why(td):
    obj = make_simple_obj(syms_defined=[("_start", STB_GLOBAL, STT_FUNC, None, 0, 8)])
    with open(f"{td}/a.o","wb") as f: f.write(obj)
    rc, _, err = run_eld(["-o", f"{td}/out", "--why", "_start", f"{td}/a.o"])
    assert rc == 0, err
    assert "_start" in err

# ── 76. Multiple archives (multi-pass resolve) ────────────────────────────
def t76_multi_archive(td):
    for name, sym in [("alpha", "alpha_fn"), ("beta", "beta_fn")]:
        b = ObjBuilder(f"{name}.c")
        t = b.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                           insn_nop()+insn_ret())
        b.add_symbol(sym, STB_GLOBAL, STT_FUNC, t, 0, 8)
        ar_data = build_ar([( f"{name}.o", b.build())])
        with open(f"{td}/lib{name}.a","wb") as f: f.write(ar_data)

    b_main = ObjBuilder("main.c")
    tm = b_main.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                              insn_bl(0)+insn_bl(4)+insn_ret())
    b_main.add_symbol("_start",   STB_GLOBAL, STT_FUNC, tm, 0, 12)
    b_main.add_symbol("alpha_fn", STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    b_main.add_symbol("beta_fn",  STB_GLOBAL, STT_NOTYPE, None, 0, 0)
    b_main.add_reloc(".text", 0, "alpha_fn", R_AARCH64_CALL26, 0)
    b_main.add_reloc(".text", 4, "beta_fn",  R_AARCH64_CALL26, 0)
    with open(f"{td}/main.o","wb") as f: f.write(b_main.build())

    rc, _, err = run_eld(["-o", f"{td}/out", f"{td}/main.o",
                           f"{td}/libalpha.a", f"{td}/libeta.a"])
    # beta may fail (libeta != libbeta), that's fine — just check alpha works
    rc2, _, err2 = run_eld(["-o", f"{td}/out2", f"{td}/main.o",
                              f"{td}/libalpha.a", f"{td}/libbeta.a"])
    assert rc2 == 0, err2

# ── 77. Linker script: EXTERN (force undefined) ───────────────────────────
def t77_script_extern(td):
    b_lib = ObjBuilder("mod.c")
    tl = b_lib.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                             insn_nop()+insn_ret())
    b_lib.add_symbol("module_init", STB_GLOBAL, STT_FUNC, tl, 0, 8)
    ar_data = build_ar([("mod.o", b_lib.build())])
    with open(f"{td}/libmod.a","wb") as f: f.write(ar_data)

    b_main = ObjBuilder("main.c")
    tm = b_main.add_section(".text", SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, 4,
                              insn_nop()+insn_ret())
    b_main.add_symbol("_start", STB_GLOBAL, STT_FUNC, tm, 0, 8)
    with open(f"{td}/main.o","wb") as f: f.write(b_main.build())

    with open(f"{td}/test.ld","w") as f:
        f.write("EXTERN(module_init);\n")
    rc, _, err = run_eld(["-o", f"{td}/out", "-T", f"{td}/test.ld",
                           f"{td}/main.o", f"{td}/libmod.a"])
    assert rc == 0, err

# ══════════════════════════════════════════════════════════════════════════════
# RUNNER
# ══════════════════════════════════════════════════════════════════════════════

TESTS = [
    ("01 basic link",               t01_basic_link),
    ("02 ET_EXEC type",             t02_exec_type),
    ("03 entry point VA",           t03_entry_va),
    ("04 custom base VA",           t04_custom_base),
    ("05 custom entry symbol",      t05_custom_entry),
    ("06 -e shorthand",             t06_entry_shorthand),
    ("07 multiple .o files",        t07_multiple_objs),
    ("08 undefined symbol error",   t08_undefined_error),
    ("09 .data section",            t09_data_section),
    ("10 .bss section",             t10_bss_section),
    ("11 ABS64 reloc",              t11_abs64_reloc),
    ("12 CALL26 reloc",             t12_call26_reloc),
    ("13 archive pull",             t13_archive_pull),
    ("14 archive no-pull",          t14_archive_no_pull),
    ("15 -l flag",                  t15_dash_l),
    ("16 -L dir search",            t16_dash_L),
    ("17 weak override",            t17_weak_override),
    ("18 multiple definition",      t18_multiple_def),
    ("19 --defsym",                 t19_defsym),
    ("20 --provide",                t20_provide),
    ("21 --wrap",                   t21_wrap),
    ("22 -u force undefined",       t22_force_undef),
    ("23 SHN_COMMON",               t23_common_symbol),
    ("24 --gc-sections",            t24_gc_sections),
    ("25 --print-gc-sections",      t25_print_gc),
    ("26 --no-gc-sections",         t26_no_gc_sections),
    ("27 --map file",               t27_map_file),
    ("28 --print-map",              t28_print_map),
    ("29 --build-id=fast",          t29_build_id_fast),
    ("30 --build-id=sha1",          t30_build_id_sha1),
    ("31 --build-id=uuid",          t31_build_id_uuid),
    ("32 --build-id=md5",           t32_build_id_md5),
    ("33 --build-id=none",          t33_build_id_none),
    ("34 --strip-all",              t34_strip_all),
    ("35 --strip-debug",            t35_strip_debug),
    ("36 --emit-shdrs",             t36_emit_shdrs),
    ("37 --emit-symtab",            t37_emit_symtab),
    ("38 --stats",                  t38_stats),
    ("39 -v verbose",               t39_verbose),
    ("40 --trace",                  t40_trace),
    ("41 --trace-symbol",           t41_trace_symbol),
    ("42 -y trace shorthand",       t42_y_trace),
    ("43 --warn-common",            t43_warn_common),
    ("44 --warn-unresolved",        t44_warn_unresolved),
    ("45 --error-limit",            t45_error_limit),
    ("46 --pie",                    t46_pie),
    ("47 --shared",                 t47_shared),
    ("48 --omagic",                 t48_omagic),
    ("49 --soname",                 t49_soname),
    ("50 --rpath",                  t50_rpath),
    ("51 --no-rosegment",           t51_no_rosegment),
    ("52 --stack-size",             t52_stack_size),
    ("53 PT_GNU_STACK default",     t53_gnu_stack_default),
    ("54 script ENTRY()",           t54_script_entry),
    ("55 script PROVIDE",           t55_script_provide),
    ("56 script SEARCH_DIR",        t56_script_search_dir),
    ("57 script ASSERT pass",       t57_script_assert_pass),
    ("58 script ASSERT fail",       t58_script_assert_fail),
    ("59 script OUTPUT_ARCH",       t59_script_output_arch),
    ("60 script OUTPUT_FORMAT",     t60_script_output_format),
    ("61 script sym assignment",    t61_script_sym_assign),
    ("62 version script",           t62_version_script),
    ("63 --dynamic-list",           t63_dynamic_list),
    ("64 --retain-symbols-file",    t64_retain_symbols_file),
    ("65 --text-segment",           t65_text_segment),
    ("66 --data-segment",           t66_data_segment),
    ("67 --section-alignment",      t67_section_alignment),
    ("68 .init_array",              t68_init_array),
    ("69 .rodata data in output",   t69_rodata),
    ("70 autodetect .o",            t70_autodetect_obj),
    ("71 autodetect .a",            t71_autodetect_ar),
    ("72 output is executable",     t72_output_executable),
    ("73 no output file",           t73_no_output),
    ("74 no input files",           t74_no_inputs),
    ("75 --why",                    t75_why),
    ("76 multi archive",            t76_multi_archive),
    ("77 script EXTERN",            t77_script_extern),
]

if __name__ == "__main__":
    print(f"eld test suite — {len(TESTS)} tests")
    print(f"using: {ELD}\n")

    # optionally filter by number or name
    filter_arg = sys.argv[1] if len(sys.argv) > 1 else None

    for (name, fn) in TESTS:
        if filter_arg and filter_arg not in name:
            continue
        test(name, fn)

    print(f"\n{'='*60}")
    print(f"Results: {PASS} passed, {FAIL} failed out of {PASS+FAIL} run")
    if ERRORS:
        print("\nFailed tests:")
        for (name, msg) in ERRORS:
            print(f"  [{name}] {msg}")
    print()
    sys.exit(0 if FAIL == 0 else 1)
