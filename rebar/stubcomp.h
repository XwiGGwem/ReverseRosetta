// stubcomp.h — a minimal arm64 -> x86-64 compiler for guest *leaf* functions.
//
// It compiles a small arm64 function into a native x86-64 stub following the
// host System V convention:  int64_t f(uint64_t a0, uint64_t a1)  (args in
// RDI/RSI, result in RAX).  Guest x0/x1 receive the two arguments and the
// guest result (x0) is returned in RAX.  Guest registers live directly in host
// registers — no CPU structure, no register cache, no interpreter dispatch
// inside the generated code — which is what lets a stub run at close to native
// speed.  This is the seed of the rosetta2 engine: the same decode + allocate +
// emit pipeline, grown to whole functions and loops, is the core the block
// JIT's 11-slot register cache could never be.
//
// Deliberately conservative: it recognises the straight-line subset of arm64
// that simple leaf functions (qsort/bsearch comparators, small arithmetic
// helpers) are built from and returns -1 for anything else, so the caller
// falls back to the interpreter.  The contract is "fully correct or not
// compiled at all".

#ifndef STUBCOMP_H
#define STUBCOMP_H

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <sys/mman.h>

typedef int64_t (*rebar_stub)(uint64_t, uint64_t);

// ---------------------------------------------------------------- x86-64 side

enum { HRAX, HRCX, HRDX, HRBX, HRSP, HRBP, HRSI, HRDI, HR8, HR9, HR10, HR11, HR12, HR13, HR14, HR15 };
enum { XC_O, XC_NO, XC_B, XC_AE, XC_E, XC_NE, XC_BE, XC_A, XC_S, XC_NS, XC_P, XC_NP, XC_L, XC_GE, XC_LE, XC_G };

// arm64 condition (4-bit field) -> x86 condition code, or -1.
// arm64 C is the inverse of x86 CF after a subtract (arm64 C = "no borrow"),
// so HS (C=1) becomes AE (CF=0) and LO (C=0) becomes B (CF=1).
static int stub_xcc(int armcond) {
    switch (armcond & 0xF) {
        case 0x0: return XC_E;   case 0x1: return XC_NE;
        case 0x2: return XC_AE;  case 0x3: return XC_B;
        case 0x4: return XC_S;   case 0x5: return XC_NS;
        case 0x6: return XC_O;   case 0x7: return XC_NO;
        case 0x8: return XC_A;   case 0x9: return XC_BE;
        case 0xa: return XC_GE;  case 0xb: return XC_L;
        case 0xc: return XC_G;   case 0xd: return XC_LE;
        default: return -1;
    }
}

// guest register -> host register.  Only what a leaf function realistically
// touches is mapped; a function using anything else is not compiled.
// Register 31 (xzr/wzr) is special: reads give zero, writes are dropped.
// (A function, not an array: HRAX is 0, so an array would confuse it with
// "unmapped".)  Returns -1 when guest register r has no host home.
static int stub_host(int r) {
    switch (r) {
        case 0: return HRAX; case 1: return HRCX; case 2: return HRDX; case 3: return HR8;
        case 8: return HR9;  case 9: return HR10; case 16: return HR11;
        default: return -1;
    }
}

// ------------------------------------------------------------------ emitter

typedef struct { uint8_t *p, *end; bool ovf; } StubE;
static void sb1(StubE *s, uint8_t v)  { if (s->p < s->end) *s->p = v; if (++s->p > s->end) s->ovf = true; }
static void sb4(StubE *s, uint32_t v) { sb1(s, (uint8_t)v); sb1(s, (uint8_t)(v >> 8)); sb1(s, (uint8_t)(v >> 16)); sb1(s, (uint8_t)(v >> 24)); }
static void sb8(StubE *s, uint64_t v) { sb4(s, (uint32_t)v); sb4(s, (uint32_t)(v >> 32)); }

static void srex(StubE *s, int w, int reg, int rm) {
    int r = 0x40 | (w ? 8 : 0) | ((reg & 8) ? 4 : 0) | ((rm & 8) ? 1 : 0);
    if (r != 0x40) sb1(s, (uint8_t)r);
}
static void smodrm_rr(StubE *s, int reg, int rm) { sb1(s, 0xC0 | ((reg & 7) << 3) | (rm & 7)); }
static void smodrm_mem(StubE *s, int reg, int base, int64_t disp) {
    int mod = (disp == 0) ? 0 : (disp >= -128 && disp <= 127) ? 1 : 2;
    sb1(s, (uint8_t)((mod << 6) | ((reg & 7) << 3) | (base & 7)));
    if (mod == 1) sb1(s, (uint8_t)(int8_t)disp); else if (mod == 2) sb4(s, (uint32_t)(int32_t)disp);
}
static void sop_rr(StubE *s, int w, int two, uint8_t op, int reg, int rm) {
    srex(s, w, reg, rm); if (two) sb1(s, 0x0F); sb1(s, op); smodrm_rr(s, reg, rm);
}
static void sop_rm(StubE *s, int w, int two, uint8_t op, int reg, int base, int64_t disp) {
    srex(s, w, reg, base); if (two) sb1(s, 0x0F); sb1(s, op); smodrm_mem(s, reg, base, disp);
}

static void s_mov_rr(StubE *s, int dst, int src, int w)               { sop_rr(s, w, 0, 0x89, src, dst); }        // mov dst, src
static void s_mov_load(StubE *s, int dst, int base, int64_t d, int w) { sop_rm(s, w, 0, 0x8B, dst, base, d); }    // mov dst, [base+d]
static void s_mov_store(StubE *s, int base, int64_t d, int src, int w){ sop_rm(s, w, 0, 0x89, src, base, d); }    // mov [base+d], src
static void s_alu(StubE *s, int w, uint8_t op, int dst, int src)      { sop_rr(s, w, 0, op, src, dst); }          // dst = dst op src
static void s_cmp(StubE *s, int w, int a, int b)                      { sop_rr(s, w, 0, 0x39, b, a); }            // cmp a, b  (a - b)
static void s_not(StubE *s, int w, int r)                             { sop_rr(s, w, 0, 0xF7, 2, r); }            // not r (no flags)
static void s_cmov(StubE *s, int w, int cc, int dst, int src)         { sop_rr(s, w, 1, (uint8_t)(0x40 + cc), dst, src); }
static void s_ret(StubE *s)                                           { sb1(s, 0xC3); }
static void s_xor_rr(StubE *s, int w, int dst, int src)               { sop_rr(s, w, 0, 0x31, src, dst); }        // dst ^= src (flags)
// mov imm -> reg.  v==0 uses xor (clobbers flags); 32-bit zero-extends.
static void s_mov_imm(StubE *s, int w, int dst, uint64_t v) {
    if (v == 0) { s_xor_rr(s, 0, dst, dst); return; }
    if (!w && v <= 0xffffffffu) { srex(s, 0, 0, dst); sb1(s, (uint8_t)(0xB8 + (dst & 7))); sb4(s, (uint32_t)v); return; }
    if (w && v <= 0xffffffffu) { srex(s, 0, 0, dst); sb1(s, (uint8_t)(0xB8 + (dst & 7))); sb4(s, (uint32_t)v); return; }
    srex(s, 1, 0, dst); sb1(s, (uint8_t)(0xB8 + (dst & 7))); sb8(s, v);
}

// ------------------------------------------------------------- arm64 decode

enum { SK_UNSUP = 0, SK_RET, SK_LDR, SK_STR, SK_ALU_SR, SK_CSEL };

typedef struct {
    int kind;
    int rd, rn, rm;      // guest register fields
    int sf;              // 64-bit?
    int cond;            // condition code (CSEL / B.cond)
    int64_t imm;         // offset / immediate
    int sh_type, sh_amt; // shifted-register shift
    int op, flags;       // ALU: op 0=add 1=sub; flags 1=set NZCV
    int csel_inv;        // CSEL: 0 = CSINC, 1 = CSINV
} SIns;

#define SB(i, hi, lo) (((i) >> (lo)) & ((1u << ((hi) - (lo) + 1)) - 1))

static SIns stub_decode(uint32_t i) {
    SIns o; memset(&o, 0, sizeof o); o.kind = SK_UNSUP;
    // RET
    if ((i & 0xFFFFFC1F) == 0xD65F0000) { o.kind = SK_RET; return o; }
    // LDR / STR (immediate, unsigned offset)
    if ((i & 0xFFC00000) == 0xF9400000 || (i & 0xFFC00000) == 0xB9400000) {
        o.kind = SK_LDR; o.sf = (int)((i >> 30) & 1); o.rn = (int)SB(i, 9, 5); o.rd = (int)SB(i, 4, 0);
        o.imm = (int64_t)SB(i, 21, 10) << (o.sf ? 3 : 2); return o;
    }
    if ((i & 0xFFC00000) == 0xF9000000 || (i & 0xFFC00000) == 0xB9000000) {
        o.kind = SK_STR; o.sf = (int)((i >> 30) & 1); o.rn = (int)SB(i, 9, 5); o.rd = (int)SB(i, 4, 0);
        o.imm = (int64_t)SB(i, 21, 10) << (o.sf ? 3 : 2); return o;
    }
    // Data processing -- shifted register: ADD/ADDS/SUB/SUBS.  Group bits 28-24 = 01011.
    if ((i & 0x1F000000) == 0x0B000000) {
        o.kind = SK_ALU_SR; o.sf = (int)((i >> 31) & 1);
        o.rd = (int)SB(i, 4, 0); o.rn = (int)SB(i, 9, 5); o.rm = (int)SB(i, 20, 16);
        o.sh_type = (int)SB(i, 23, 22); o.sh_amt = (int)SB(i, 15, 10);
        o.op = (int)((i >> 30) & 1); o.flags = (int)((i >> 29) & 1);
        return o;
    }
    // Conditional select.  CSINC family base 0x1A8/0x9A8 (CSET is a CSINC alias);
    // CSINV family base 0x5A8/0xDA8.
    if ((i & 0xFFE00000) == 0x1A800000 || (i & 0xFFE00000) == 0x9A800000) {
        o.kind = SK_CSEL; o.sf = (int)((i >> 31) & 1); o.rd = (int)SB(i, 4, 0); o.rn = (int)SB(i, 9, 5);
        o.rm = (int)SB(i, 20, 16); o.cond = (int)SB(i, 15, 12); o.csel_inv = 0; return o;
    }
    if ((i & 0xFFE00000) == 0x5A800000 || (i & 0xFFE00000) == 0xDA800000) {
        o.kind = SK_CSEL; o.sf = (int)((i >> 31) & 1); o.rd = (int)SB(i, 4, 0); o.rn = (int)SB(i, 9, 5);
        o.rm = (int)SB(i, 20, 16); o.cond = (int)SB(i, 15, 12); o.csel_inv = 1; return o;
    }
    return o;
}

// ------------------------------------------------------------------ compile

// Compile the guest function at gpc into native code written to buf (cap bytes).
// Returns the code length, or -1 if the function is not compilable (the caller
// then falls back to the interpreter).  Stub signature: int64_t f(uint64_t, uint64_t).
static long stub_compile(uint64_t gpc, uint8_t *buf, long cap) {
    // ---- pass 1: decode, check feasibility, collect used guest registers ----
    uint32_t insns[128];
    int n = 0;
    bool saw_ret = false;
    uint32_t used = 0;                       // guest registers read or written (except 31)
    for (; n < 128; n++) {
        uint32_t w;
        memcpy(&w, (const uint8_t *)gpc + 4 * (size_t)n, 4);
        SIns d = stub_decode(w);
        if (d.kind == SK_UNSUP) return -1;
        if (d.kind == SK_RET) { saw_ret = true; break; }   // body is insns[0..n-1]; RET is emitted after the loop
        if (d.kind == SK_STR) return -1;     // stores need a valid guest base; keep it simple for now
        insns[n] = w;
        if (d.rd != 31 && d.kind != SK_LDR) used |= 1u << d.rd;             // written
        if (d.rd != 31 && d.kind == SK_LDR) used |= 1u << d.rd;
        if (d.rn != 31) used |= 1u << d.rn;
        if (d.kind == SK_ALU_SR || d.kind == SK_CSEL) { if (d.rm != 31) used |= 1u << d.rm; }
    }
    if (!saw_ret || n == 0) return -1;
    used |= 1u << 0; used |= 1u << 1;        // x0/x1 are the args and the result: always live
    for (int r = 0; r < 32; r++) if ((used >> r & 1) && stub_host(r) < 0) return -1;

    // ---- host registers in use, and a scratch (zero) register ----
    bool hused[16] = { false };
    hused[stub_host(0)] = true; hused[stub_host(1)] = true;
    for (int r = 0; r < 32; r++) if ((used >> r & 1) && stub_host(r) >= 0) hused[stub_host(r)] = true;
    int scratch = -1;
    const int cand[7] = { HRDX, HRSI, HRDI, HR8, HR11, HR9, HR10 };
    for (int k = 0; k < 7; k++) if (!hused[cand[k]]) { scratch = cand[k]; break; }
    if (scratch < 0) return -1;

    // ---- pass 2: emit ----
    StubE s = { buf, buf + cap, false };
    s_mov_rr(&s, stub_host(0), HRDI, 1);                   // x0 = a0
    s_mov_rr(&s, stub_host(1), HRSI, 1);                   // x1 = a1
    s_mov_imm(&s, 0, scratch, 0);                          // scratch = 0 (after the arg loads, in case scratch is RSI/RDI; clobbers flags, fine at entry)
    bool flags_live = false;                               // x86 flags hold a live arm64 NZCV?

    for (int k = 0; k < n; k++) {
        SIns d = stub_decode(insns[k]);
        int w = d.sf;                                      // 1 = 64-bit
        switch (d.kind) {
            case SK_LDR: {
                if (d.rn == 31) return -1;
                s_mov_load(&s, stub_host(d.rd), stub_host(d.rn), d.imm, w);   // mov does not touch flags
                break;
            }
            case SK_ALU_SR: {
                if (d.sh_amt != 0 || d.sh_type != 0) return -1;   // only the unshifted form for now
                if (d.rn == 31 || d.rm == 31) return -1;
                int rhn = stub_host(d.rn), rhm = stub_host(d.rm);
                if (d.rd == 31) {
                    if (d.op != 1) return -1;                       // CMN needs a temp; skip
                    s_cmp(&s, w, rhn, rhm);                         // cmp rn, rm -> sets flags
                    flags_live = true;
                } else {
                    if (!d.flags && flags_live) return -1;          // ADD/SUB would clobber live flags
                    int rdh = stub_host(d.rd);
                    if (rdh != rhn) s_mov_rr(&s, rdh, rhn, w);
                    if (d.op == 0) s_alu(&s, w, 0x01, rdh, rhm);    // add
                    else           s_alu(&s, w, 0x29, rdh, rhm);    // sub
                    flags_live = (bool)d.flags;
                }
                break;
            }
            case SK_CSEL: {
                int xcc = stub_xcc(d.cond);
                if (xcc < 0 || d.rd == 31) return -1;
                int rdh = stub_host(d.rd);
                bool rn_zero = (d.rn == 31), rm_zero = (d.rm == 31);
                int rhn = rn_zero ? -1 : stub_host(d.rn);
                int rhm = rm_zero ? -1 : stub_host(d.rm);
                if (d.csel_inv == 0) {
                    // CSINC: rd = cond ? rn : (rm + 1).  rm+1 needs a flag-preserving add,
                    // so only the CSET shape (rm = wzr, else-value = 1) is handled here.
                    if (!rm_zero) return -1;
                    s_mov_imm(&s, w, rdh, 1);                       // else value = 1 (no flags)
                    if (rn_zero) s_cmov(&s, w, xcc, rdh, scratch);  // then value = 0
                    else         s_cmov(&s, w, xcc, rdh, rhn);
                } else {
                    // arm64 CSINV Wd,Wn,Wm,cond = "if cond then Wd=Wn else Wd=~Wm".
                    // So the then-value is rn and the else-value is ~rm.
                    // (mov / not leave the flags intact for the cmov.)
                    if (rm_zero) s_mov_imm(&s, w, rdh, w ? ~0ull : ~0u);    // else = ~wzr
                    else { s_mov_rr(&s, rdh, rhm, w); s_not(&s, w, rdh); }  // else = ~rm
                    if (rn_zero) s_cmov(&s, w, xcc, rdh, scratch);          // then = rn (wzr reads as 0)
                    else         s_cmov(&s, w, xcc, rdh, rhn);              // then = rn
                }
                // cmov/setcc leave the flags untouched, so flags_live is unchanged
                break;
            }
            default: return -1;
        }
    }
    s_ret(&s);
    if (s.ovf) return -1;
    return (long)(s.p - buf);
}

// ------------------------------------------------------------------- cache

typedef struct { uint64_t fn; rebar_stub stub; } StubEnt;
static StubEnt g_stub_tab[512];
static int g_stub_n;
static uint8_t *g_stub_pool, *g_stub_top, *g_stub_end;

static rebar_stub stub_make(uint64_t fn) {
    if (!g_stub_pool) {
        g_stub_pool = mmap(NULL, 1 << 16, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE, -1, 0);
        if (g_stub_pool == MAP_FAILED) return NULL;
        g_stub_top = g_stub_pool; g_stub_end = g_stub_pool + (1 << 16);
    }
    uint8_t scratchbuf[4096];
    long len = stub_compile(fn, scratchbuf, sizeof scratchbuf);
    if (len <= 0 || g_stub_top + len > g_stub_end) return NULL;
    memcpy(g_stub_top, scratchbuf, (size_t)len);
    rebar_stub st = (rebar_stub)(uintptr_t)g_stub_top;
    g_stub_top += (size_t)len;
    if (g_stub_n < 512) { g_stub_tab[g_stub_n].fn = fn; g_stub_tab[g_stub_n].stub = st; g_stub_n++; }
    return st;
}

static rebar_stub stub_get(uint64_t fn) {
    for (int k = 0; k < g_stub_n; k++) if (g_stub_tab[k].fn == fn) return g_stub_tab[k].stub;
    return stub_make(fn);
}

#endif // STUBCOMP_H