/* c2count.dll: block / branch / jump-table counters for chosen functions of c2.dll (tools/c2count.py,
 * docs/c2/c2count.md).
 *
 * Loaded by the entry-point cave of the patched c2.dll in work/c2count/<build>/ (the same cave c2trace.dll uses).
 * Without %C2COUNT_PLAN% it does nothing, so the copy compiles exactly like the stock compiler.
 *
 * The plan (made by c2count.py plan) is position-independent code and data: a copy of every chosen function with a
 * counter at each block head and on each branch edge, new jump tables, and the counters. This DLL allocates it,
 * applies its relocations and writes a 5-byte jmp at each patched block head of the original functions. At process
 * detach it writes the counters to %C2COUNT_OUT%\c2count-<pid>-<tick>.bin.
 *
 * plan.bin:  u32 magic 'C2CP', u32 plan_id, u32 c2 image base, u32 blob size, u32 n_abs, u32 n_rel, u32 n_patch,
 *            u32 counters offset (in the blob), u32 n_counters (8 bytes each), u32 n_c2abs
 *            blob; n_abs u32 offsets (add the blob's address); n_rel u32 offsets (the u32 there is an absolute c2 VA:
 *            made a rel32 from the end of that field); n_c2abs u32 offsets (an absolute c2 VA: add c2's load delta);
 *            n_patch records {u32 va, u32 blob offset, u8 expect[5], u8 mask, u8 pad[2]} (the 5 bytes at va must be
 *            expect[] except where the mask bit is set (a relocated byte); a jmp rel32 to blob+offset is written there)
 * c2.dll is ASLR-enabled (DYNAMIC_BASE): every c2 address in the plan is at its preferred base and moves by delta.
 * out .bin:  u32 magic 'C2CO', u32 plan_id, u32 n_counters, u32 status (0 ok), then n_counters u64
 */
typedef unsigned long DWORD; typedef unsigned char BYTE; typedef int BOOL; typedef long LONG;
typedef void *LPVOID, *HANDLE, *HMODULE, *HINSTANCE; typedef unsigned long SIZE_T;
#define WINAPI __stdcall
#define DLL_PROCESS_DETACH 0
#define DLL_PROCESS_ATTACH 1
#define GENERIC_READ 0x80000000
#define GENERIC_WRITE 0x40000000
#define FILE_SHARE_READ 1
#define CREATE_NEW 1
#define OPEN_EXISTING 3
#define INVALID_HANDLE_VALUE ((HANDLE)(long)-1)
#define MEM_COMMIT 0x1000
#define MEM_RESERVE 0x2000
#define PAGE_EXECUTE_READWRITE 0x40
#define PAGE_EXECUTE_READ 0x20
#define PAGE_READWRITE 0x04
__declspec(dllimport) BOOL WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE WINAPI CreateFileA(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL WINAPI DisableThreadLibraryCalls(HMODULE);
__declspec(dllimport) BOOL WINAPI FlushInstructionCache(HANDLE, const void *, SIZE_T);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD WINAPI GetTickCount(void);
__declspec(dllimport) DWORD WINAPI GetEnvironmentVariableA(const char *, char *, DWORD);
__declspec(dllimport) DWORD WINAPI GetFileSize(HANDLE, DWORD *);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(const char *);
__declspec(dllimport) BOOL WINAPI ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
__declspec(dllimport) LPVOID WINAPI VirtualAlloc(LPVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL WINAPI VirtualProtect(LPVOID, SIZE_T, DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);

static BYTE *blob;                 /* the plan's code and tables (executable, not written after setup) */
static BYTE *cnt;                  /* the counters: their own read-write pages. Counter writes on a page that also
                                    * holds code made the x86 emulator (Rosetta under wine) retranslate that code on
                                    * every hit, and multi-threaded compiles hung or crashed (C1001) */
static DWORD plan_id, ncnt, cntoff, status, active;
static char outdir[512];

static DWORD rd32(const BYTE *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((DWORD)p[3] << 24); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

/* status codes (written in the output; c2count.py report names them) */
#define ST_OK 0
#define ST_BASE 1          /* (unused: c2.dll may load anywhere, the plan's c2 addresses move with it) */
#define ST_BYTES 2         /* a patch site's bytes are not the plan's: nothing patched */
#define ST_PLAN 3          /* the plan could not be read */

static void install(BYTE *c2) {
    char path[512]; HANDLE f; DWORD size, got, k, old, *h; BYTE *plan, *p;
    DWORD base, bsize, nabs, nrel, npatch, nc2, delta;
    if (!GetEnvironmentVariableA("C2COUNT_PLAN", path, sizeof path)) return;
    if (!GetEnvironmentVariableA("C2COUNT_OUT", outdir, sizeof outdir)) return;
    active = 1;
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (f == INVALID_HANDLE_VALUE) { status = ST_PLAN; return; }
    size = GetFileSize(f, 0);
    plan = (BYTE *)VirtualAlloc(0, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!plan || !ReadFile(f, plan, size, &got, 0) || got != size || rd32(plan) != 0x50433243) {
        CloseHandle(f); status = ST_PLAN; return;
    }
    CloseHandle(f);
    h = (DWORD *)plan;
    plan_id = h[1]; base = h[2]; bsize = h[3]; nabs = h[4]; nrel = h[5]; npatch = h[6]; cntoff = h[7]; ncnt = h[8];
    nc2 = h[9];
    delta = (DWORD)c2 - base;
    blob = plan + 40;                                   /* run the plan in place (made read + execute below) */
    p = blob + bsize;
    cnt = (BYTE *)VirtualAlloc(0, 8 * ncnt + 8, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!cnt) { status = ST_PLAN; return; }
    for (k = 0; k < npatch; k++) {                      /* check every site before touching any */
        BYTE *rec = p + 4 * (nabs + nrel + nc2) + 16 * k, *at = (BYTE *)(rd32(rec) + delta);
        DWORD j;
        for (j = 0; j < 5; j++)
            if (!(rec[13] & (1 << j)) && at[j] != rec[8 + j]) { status = ST_BYTES; return; }
    }
    for (k = 0; k < nabs; k++) {                        /* blob addresses: a counter's (cntoff and up) is in cnt */
        BYTE *q = blob + rd32(p + 4 * k); DWORD v = rd32(q);
        wr32(q, v >= cntoff ? v - cntoff + (DWORD)cnt : v + (DWORD)blob);
    }
    p += 4 * nabs;
    for (k = 0; k < nrel; k++) { BYTE *q = blob + rd32(p + 4 * k); wr32(q, rd32(q) + delta - ((DWORD)q + 4)); }
    p += 4 * nrel;
    for (k = 0; k < nc2; k++) { BYTE *q = blob + rd32(p + 4 * k); wr32(q, rd32(q) + delta); }
    p += 4 * nc2;
    for (k = 0; k < npatch; k++) {
        BYTE *rec = p + 16 * k, *at = (BYTE *)(rd32(rec) + delta);
        VirtualProtect(at, 5, PAGE_EXECUTE_READWRITE, &old);
        at[0] = 0xe9;
        wr32(at + 1, (DWORD)(blob + rd32(rec + 4)) - ((DWORD)at + 5));
        VirtualProtect(at, 5, old, &old);
    }
    VirtualProtect(plan, size, PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), 0, 0);
}

static void dump(void) {
    char path[600]; HANDLE f; DWORD k, n, pid = GetCurrentProcessId(), t = GetTickCount(), hdr[4], w;
    static const char hex[] = "0123456789abcdef";
    for (n = 0; outdir[n] && n < 512; n++) path[n] = outdir[n];
    for (k = 0; "\\c2count-"[k]; k++) path[n++] = "\\c2count-"[k];
    for (k = 0; k < 8; k++) path[n++] = hex[(pid >> (28 - 4 * k)) & 15];
    path[n++] = '-';
    for (k = 0; k < 8; k++) path[n++] = hex[(t >> (28 - 4 * k)) & 15];
    for (k = 0; ".bin"[k]; k++) path[n++] = ".bin"[k];
    path[n] = 0;
    f = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_NEW, 0, 0);
    if (f == INVALID_HANDLE_VALUE) return;
    hdr[0] = 0x4f433243; hdr[1] = plan_id; hdr[2] = status == ST_OK ? ncnt : 0; hdr[3] = status;
    WriteFile(f, hdr, sizeof hdr, &w, 0);
    if (status == ST_OK && ncnt) WriteFile(f, cnt, 8 * ncnt, &w, 0);
    CloseHandle(f);
}

BOOL WINAPI DllMain(HINSTANCE hi, DWORD reason, LPVOID res) {
    if (reason == DLL_PROCESS_ATTACH) {
        HMODULE c2 = GetModuleHandleA("c2.dll");
        DisableThreadLibraryCalls(hi);
        if (c2) install((BYTE *)c2);
    } else if (reason == DLL_PROCESS_DETACH && active) {
        dump();
    }
    return 1;
}
