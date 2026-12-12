#!/usr/bin/env python3
# PRISM DIAGNOSTIC + FIX (2026-12-12): applied to native/guest64/29/run64.c at CI build time.
#
# Part 1 (diagnostic): on Meta Horizon trees ~19 services died with SIGSEGV and NO crash
# report, even with AEMU64_CRASH=1 forced on. The fatal handlers installed late (after ELF
# loading) and without SA_ONSTACK. Install them with an alt stack as soon as g_crash is
# known, and mark startup stages in the crash log.
#
# Part 2 (the fix): with part 1, every 139 reported the same pc: the BSS-tail memset in
# load_elf. Meta hollywood binaries carry a pure-BSS PT_LOAD (filesz == 0, e.g.
# hwservicemanager vaddr 0x196c0 memsz 0x248). load_elf never mapped its partial first
# page (reservation is PROT_NONE, anon mmap starts at UP(fe)), so memset(fe, ...) faulted
# inside the runner before any guest code ran. mprotect the BSS range first.
import pathlib

p = pathlib.Path("native/guest64/29/run64.c")
s = p.read_text()

if "prism_early_handlers" not in s:
    helper = r'''
// PRISM DIAGNOSTIC (2026-12-12): see tools/prism_patch.py
static char prism_altstack[65536];
static void prism_marker(const char *what, const char *prog) {
    char lp[600];
    memcpy(lp, g_root, g_rootlen); memcpy(lp + g_rootlen, "/dev/aemu_crash.log", 20);
    int fd = (int)S4(NR_openat, AT_FDCWD, lp, 02101 /*O_WRONLY|O_CREAT|O_APPEND*/, 0600);
    if (fd < 0) return;
    S3(NR_write, fd, "aemu64: prism-marker ", 21);
    S3(NR_write, fd, what, slen(what));
    S3(NR_write, fd, " ", 1);
    S3(NR_write, fd, prog, slen(prog));
    S3(NR_write, fd, "\n", 1);
    S1(NR_close, fd);
}
static void prism_early_handlers(const char *prog) {
    struct { void *ss_sp; int ss_flags; u64 ss_size; } ss = { prism_altstack, 0, sizeof prism_altstack };
    S2(132 /*NR_sigaltstack*/, &ss, 0);
    struct { void *h; u64 flags; void *restorer; u64 mask; } ca = { (void *)fatal_relay, 4 /*SA_SIGINFO*/ | 0x40000000 /*SA_NODEFER*/ | 0x08000000 /*SA_ONSTACK*/, 0, 0 };
    static const int fatal[] = { 11, 7, 4, 6, 8 };
    for (int i = 0; i < 5; i++) S4(NR_rt_sigaction, fatal[i], &ca, 0, 8);
    prism_marker("start", prog);
}

'''
    anchor = 'static void fatal_relay(int sig, void *info, void *uc) {'
    assert s.count(anchor) == 1, "fatal_relay anchor"
    s = s.replace(anchor, helper + anchor)

    old = '    g_crash = env_get(envp, "AEMU64_CRASH") != 0;'
    assert s.count(old) == 1, "g_crash anchor"
    s = s.replace(old, old + '\n    if (g_crash) prism_early_handlers(argv[2]);   // PRISM DIAGNOSTIC')

    old = '    enter_guest((void *)entry, top);'
    assert s.count(old) == 1, "enter_guest anchor"
    s = s.replace(old, '    if (g_crash) prism_marker("entry", g_exe);   // PRISM DIAGNOSTIC\n' + old)

    old = 'struct { void *h; u64 flags; void *restorer; u64 mask; } ca = { (void *)fatal_relay, 4 /*SA_SIGINFO*/ | 0x40000000 /*SA_NODEFER*/, 0, 0 };'
    assert s.count(old) == 1, "late handler anchor"
    s = s.replace(old, 'struct { void *h; u64 flags; void *restorer; u64 mask; } ca = { (void *)fatal_relay, 4 /*SA_SIGINFO*/ | 0x40000000 /*SA_NODEFER*/ | 0x08000000 /*SA_ONSTACK, PRISM DIAGNOSTIC*/, 0, 0 };')
    print("prism patch part 1 applied")

if "PRISM FIX" not in s:
    old = """        if (ph[i].memsz > ph[i].filesz) {
            if ((prot & 2) && UP(fe) > fe) memset((void *)fe, 0, UP(fe) - fe);
            if (me > UP(fe)) S6(NR_mmap, UP(fe), me - UP(fe), prot, 0x32, -1, 0);
        }"""
    new = """        if (ph[i].memsz > ph[i].filesz) {
            // PRISM FIX (2026-12-12): a pure-BSS PT_LOAD (filesz == 0; Meta hollywood binaries
            // have one) never got its partial first page mapped: the reservation is PROT_NONE
            // and the anon mmap below starts at UP(fe), so the tail memset faulted inside the
            // runner before guest code ran (the mass silent 139). mprotect the BSS range
            // first; keeps any previous segment tail sharing the first page.
            if (!ph[i].filesz) S3(NR_mprotect, DN(fe), me - DN(fe), prot);
            if ((prot & 2) && UP(fe) > fe) memset((void *)fe, 0, UP(fe) - fe);
            if (me > UP(fe)) S6(NR_mmap, UP(fe), me - UP(fe), prot, 0x32, -1, 0);
        }"""
    assert s.count(old) == 1, "load_elf BSS anchor"
    s = s.replace(old, new)
    print("prism patch part 2 (BSS fix) applied")

p.write_text(s)
