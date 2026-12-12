#!/usr/bin/env python3
# PRISM DIAGNOSTIC (2026-12-12): applied to native/guest64/29/run64.c at CI build time.
# On Meta Horizon trees ~19 services die with SIGSEGV and NO crash report, even with
# AEMU64_CRASH=1 forced on (SIGABRT reports arrive fine). Either the fault lands before
# the fatal handlers are installed (they go in after ELF loading, far into aemu_main)
# or it is a stack death the handler cannot be delivered on (no SA_ONSTACK). This patch
# installs handlers with an alt stack as soon as g_crash is known and marks startup
# stages in the crash log, so the next death is either reported or bracketed.
import pathlib, sys

p = pathlib.Path("native/guest64/29/run64.c")
s = p.read_text()
if "prism_early_handlers" in s:
    print("prism patch already applied")
    sys.exit(0)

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

p.write_text(s)
print("prism patch applied")
