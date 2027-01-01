// Whole-function AOT compiler for arm64 -> x86_64 (included at the end of jit.h).
//
// A function (found from the Mach-O symbol tables) is decoded as a whole, split into basic blocks, analysed for
// liveness and loop depth, assigned host registers for the whole function (weighted colouring of the guest GPR and
// vector register files; uncoloured registers keep their home in the CPU structure), and emitted as one x86_64 code
// region whose blocks jump to each other directly and keep values in host registers across block boundaries.
// The dispatcher enters through per-block cold stubs (load the mapped registers from the CPU structure) and every way
// out (calls, returns, indirect branches, budget, unsupported instructions) flushes them back, so the interpreter,
// old blocks, signals and the bridge still see an exact CPU structure at every boundary.
//
// Host registers: GPR colours {RBX,RBP,RSI,RDI,R8..R14}; scratch RAX,RCX,RDX; R15 = CPU structure; RSP untouched.
// XMM colours xmm0..13; scratch xmm14,xmm15.  Guest flags stay in x86 EFLAGS inside a block (flagkind 1 sub, 2 add,
// 3 logical, 4 fp compare) while no clobbering instruction intervenes; otherwise N,Z,C,V live in the CPU bytes.

static bool g_fn_off;   // REBAR_FN=0 disables the whole-function compiler

static int jitfn_images_count(void);
static void jitfn_scan_symbols(void);
static uint64_t *g_fn_syms; static int g_fn_nsyms, g_fn_capsyms; static int g_fn_syms_imgs = -1;
static int fn_sym_cmp(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }
static void fn_sym_reset(void) {
    free(g_fn_syms); g_fn_syms = NULL; g_fn_nsyms = g_fn_capsyms = 0;
    jitfn_scan_symbols();
    if (g_fn_nsyms) { qsort(g_fn_syms, (size_t)g_fn_nsyms, sizeof *g_fn_syms, fn_sym_cmp); size_t w = 1; for (size_t k = 1; k < (size_t)g_fn_nsyms; k++) if (g_fn_syms[k] != g_fn_syms[w - 1]) g_fn_syms[w++] = g_fn_syms[k]; g_fn_nsyms = (int)w; }
    g_fn_syms_imgs = jitfn_images_count();
}
static void fn_ensure_syms(void) { if (g_fn_syms_imgs != jitfn_images_count()) fn_sym_reset(); }
static bool fn_lookup_sym(uint64_t pc, uint64_t *start, uint64_t *end) {
    fn_ensure_syms();
    if (!g_fn_nsyms) return false;
    int lo = 0, hi = g_fn_nsyms;
    while (lo < hi) { int m = (lo + hi) / 2; if (g_fn_syms[m] <= pc) lo = m + 1; else hi = m; }
    if (lo == 0) return false;
    uint64_t s = g_fn_syms[lo - 1];
    uint64_t e = lo < g_fn_nsyms ? g_fn_syms[lo] : s + 4096;
    if (e - s > 65536) e = s + 65536;
    if (e <= s) e = s + 4;
    if (pc < s || pc >= e) return false;
    *start = s; *end = e;
    return true;
}

#define FN_NGP 11
static const uint8_t FN_GP[FN_NGP] = {RBX, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14};
#define FN_NXMM 14
#define FN_S0 RAX
#define FN_S1 RCX
#define FN_S2 RDX
// Sentinel a direct self-call pushes before `call body`; a RET whose [rsp+8] still holds it returns through
// the host stack (the chain's caller), anything else takes the usual exit. Above user address space and
// implausible as data, so the check cannot fire on a frame the dispatcher entered.
#define FN_DMAGIC 0x524542415200ED87ull

typedef struct FN FN;
typedef struct { uint32_t at; uint64_t pc; int8_t base, idx; uint8_t scale; int32_t disp; } FSite;
typedef struct FBlock FBlock;

enum {
    FOP_NOP = 1, FOP_MOVW, FOP_MOVK, FOP_ADR, FOP_ADDSUB_IMM, FOP_ADDSUB_REG, FOP_ADDSUB_EXT, FOP_LOGIC_IMM, FOP_LOGIC_REG,
    FOP_BITFIELD, FOP_EXTR, FOP_CSEL, FOP_ADC, FOP_CCMP, FOP_DP3, FOP_SHIFTV, FOP_DIV, FOP_LD, FOP_ST, FOP_LDP, FOP_STP,
    FOP_LDR_LIT, FOP_B, FOP_BL, FOP_BCOND, FOP_CBZ, FOP_TBZ, FOP_BR, FOP_BLR, FOP_RET, FOP_UNSUP, FOP_FENCE,
    FOP_FP2, FOP_FP1, FOP_FCMP, FOP_FCVT, FOP_FPINT, FOP_FMOVI, FOP_FCSEL,
    FOP_V3, FOP_VMODIMM, FOP_VSHIFT, FOP_VCOPY, FOP_VWIDEN, FOP_VTBL, FOP_VLDST, FOP_VLDP, FOP_VPERM, FOP_VPADD, FOP_VLD4,
    FOP_VLD1, FOP_VST1, FOP_VINDEXED, FOP_VADDP, FOP_VDUPEL,
};
typedef struct FInsn {
    uint64_t pc;
    uint64_t target;
    uint32_t w;
    uint16_t op;
    uint8_t rd, rn, rm, ra, rt2;
    uint8_t sf, q, S, N, L, size, sub, cond, sh_type, sh_amt, opt, scale;
    int32_t imm;
    uint8_t use_fl, def_fl, fl_live_after;
} FInsn;

typedef struct { int8_t base, idx; uint8_t scale; int32_t disp; bool guest; } FMem;

struct FBlock {
    uint64_t start_pc;
    int first, nins;
    uint64_t unsup_pc;
    uint8_t term;
    int succ[2]; int nsucc; uint64_t succ_pc[2]; uint8_t succ_ext[2];
    uint64_t live_g_in, live_g_out, use_g, def_g;
    uint32_t live_v_in, live_v_out, use_v, def_v;
    uint8_t use_fl, def_fl, live_fl_in, live_fl_out;
    int depth;
    uint32_t vclean_in;
};

typedef struct FnFix { uint32_t at; uint8_t kind; uint16_t blk; uint32_t target_off; } FnFix;
struct FN {
    uint8_t *buf, *p; size_t cap; bool err;
    FBlock *blk; int nblk, capblk;
    uint64_t fn_pc, fn_end;
    int8_t gmap[32], vmap[32];
    uint32_t gpr_w[32]; uint64_t vec_w[32];
    FSite *sites; int nsites, capsites;
    FnFix *fix; int nfix, capfix;
    uint32_t common_exit;
    uint64_t cur_pc;
    int flagkind, pend_live;
    uint32_t vclean;
    uint32_t body_off[1024], cold_off[1024], exitseq_off[1024], pcw_off[1024], budget_off[1024];
    uint32_t extfix[4096]; int nextfix;
    uint8_t loop_head[1024];
    int ins_used;
    uint64_t lit_lo[256], lit_hi[256]; uint32_t lit_off[256]; int nlit;
    int has_rec_call;   // any BL/BLR target inside [entry,end): whole-function is worse for recursion
    int has_direct;     // a BL targets this function's own entry: emitted as a direct host call (see FN_DMAGIC)
    int entry_bi;       // block containing the function entry (-1 when absent); the direct-call target is its body
};

static bool fn_decode_fp(FInsn *d, uint32_t w, uint64_t pc);
static bool fn_decode_vecmem(FInsn *d, uint32_t w, uint64_t pc);
static void fn_vldq_guest(FN *f, int xr, int v);
static void fn_vstq_guest(FN *f, int v, int xr);
static void fn_rw_fp(const FInsn *d, uint32_t *gu, uint32_t *gd, uint32_t *vu, uint32_t *vd);
static int fn_lit16(FN *f, uint64_t lo, uint64_t hi);
static int fn_lit8(FN *f, uint64_t lo);
static FMem fn_litm(int id);
static void fxe1(FN *f, uint8_t b) { if ((size_t)(f->p - f->buf) >= f->cap) { f->err = true; return; } *f->p++ = b; }
static void fxe4(FN *f, uint32_t v) { if ((size_t)(f->p - f->buf) + 4 > f->cap) { f->err = true; return; } memcpy(f->p, &v, 4); f->p += 4; }
static void fxe8(FN *f, uint64_t v) { if ((size_t)(f->p - f->buf) + 8 > f->cap) { f->err = true; return; } memcpy(f->p, &v, 8); f->p += 8; }
static uint32_t fxoff(FN *f) { return (uint32_t)(f->p - f->buf); }
static void fx_rex(FN *f, int w, int reg, int idx, int base, int force) {
    uint8_t r = 0x40 | (w ? 8 : 0) | ((reg & 8) ? 4 : 0) | ((idx >= 0 && (idx & 8)) ? 2 : 0) | ((base >= 0 && (base & 8)) ? 1 : 0);
    if (r != 0x40 || force) fxe1(f, r);
}
#define FN_MAX_SITES 65536
#define FN_MAX_FIX 131072
static FSite g_fn_sites[FN_MAX_SITES];
static FnFix g_fn_fix[FN_MAX_FIX];
static void fx_fixfn(FN *f, uint32_t at, uint8_t kind, int blk, uint32_t target_off) {
    if (f->nfix >= f->capfix) { f->err = true; return; }
    f->fix[f->nfix++] = (FnFix){at, kind, (uint16_t)blk, target_off};
}
static void fx_site_add(FN *f, uint32_t modrm_at, FMem m) {
    if (!m.guest) return;
    if (f->nsites >= f->capsites) { f->err = true; return; }
    f->sites[f->nsites++] = (FSite){modrm_at, f->cur_pc, m.base, m.idx, m.scale, m.disp};
}
static void fx_modrm_m(FN *f, int reg, FMem m) {
    if (m.base == -2) {   // RIP-relative literal (idx holds the literal id)
        fxe1(f, (uint8_t)(((reg & 7) << 3) | 5));
        uint32_t da = fxoff(f); fxe4(f, 0);
        fx_fixfn(f, da, 6, m.idx, 0);
        return;
    }
    uint32_t at = fxoff(f);
    int base = m.base, idx = m.idx;
    if (idx < 0) {
        int mod = (m.disp == 0 && (base & 7) != 5) ? 0 : (m.disp >= -128 && m.disp <= 127) ? 1 : 2;
        fxe1(f, (uint8_t)((mod << 6) | ((reg & 7) << 3) | (base & 7)));
        if ((base & 7) == 4) fxe1(f, 0x24);
        if (mod == 1) fxe1(f, (uint8_t)m.disp); else if (mod == 2) fxe4(f, (uint32_t)m.disp);
    } else {
        int bs = base >= 0 ? (base & 7) : 5;
        int mod = base < 0 ? 0 : (m.disp == 0 && (base & 7) != 5) ? 0 : (m.disp >= -128 && m.disp <= 127) ? 1 : 2;
        fxe1(f, (uint8_t)((mod << 6) | ((reg & 7) << 3) | 4));
        fxe1(f, (uint8_t)(((m.scale & 3) << 6) | ((idx & 7) << 3) | bs));
        if (base < 0) fxe4(f, (uint32_t)m.disp);
        else if (mod == 1) fxe1(f, (uint8_t)m.disp); else if (mod == 2) fxe4(f, (uint32_t)m.disp);
    }
    fx_site_add(f, at, m);
}
static FMem fm(int base, int32_t disp) { FMem m = {(int8_t)base, -1, 0, disp, false}; return m; }
static FMem fmg(int base, int32_t disp) { FMem m = {(int8_t)base, -1, 0, disp, true}; return m; }
static void fx_modrm_r(FN *f, int reg, int rm) { fxe1(f, (uint8_t)(0xC0 | ((reg & 7) << 3) | (rm & 7))); }
static void fx_mov_rr(FN *f, int dst, int src, int w) { if (w && dst == src) return; fx_rex(f, w, src, -1, dst, 0); fxe1(f, 0x89); fx_modrm_r(f, src, dst); }
static void fx_mov_ri(FN *f, int dst, uint64_t v) {
    if (v == 0) { fx_rex(f, 0, dst, -1, dst, 0); fxe1(f, 0x31); fx_modrm_r(f, dst, dst); }
    else if (v <= 0xffffffffull) { fx_rex(f, 0, 0, -1, dst, 0); fxe1(f, (uint8_t)(0xB8 + (dst & 7))); fxe4(f, (uint32_t)v); }
    else if ((int64_t)v >= INT32_MIN && (int64_t)v < 0) { fx_rex(f, 1, 0, -1, dst, 0); fxe1(f, 0xC7); fx_modrm_r(f, 0, dst); fxe4(f, (uint32_t)v); }
    else { fx_rex(f, 1, 0, -1, dst, 0); fxe1(f, (uint8_t)(0xB8 + (dst & 7))); fxe8(f, v); }
}
static void fx_mov_ri_nf(FN *f, int dst, uint64_t v) { if (v == 0) { fx_rex(f, 0, 0, -1, dst, 0); fxe1(f, (uint8_t)(0xB8 + (dst & 7))); fxe4(f, 0); } else fx_mov_ri(f, dst, v); }
static void fx_mov_rm(FN *f, int dst, FMem m, int w) { fx_rex(f, w, dst, m.idx, m.base, 0); fxe1(f, 0x8B); fx_modrm_m(f, dst, m); }
static void fx_mov_mr(FN *f, FMem m, int src, int w) { fx_rex(f, w, src, m.idx, m.base, 0); fxe1(f, 0x89); fx_modrm_m(f, src, m); }
static void fx_lea(FN *f, int dst, FMem m, int w) { fx_rex(f, w, dst, m.idx, m.base, 0); fxe1(f, 0x8D); fx_modrm_m(f, dst, m); }
static void fx_alu_rr(FN *f, uint8_t op, int dst, int src, int w) { fx_rex(f, w, src, -1, dst, 0); fxe1(f, op); fx_modrm_r(f, src, dst); }
static void fx_alu_rm(FN *f, uint8_t op, int dst, FMem m, int w) { fx_rex(f, w, dst, m.idx, m.base, 0); fxe1(f, (uint8_t)(op + 2)); fx_modrm_m(f, dst, m); }
static void fx_alu_ri(FN *f, int ext, int dst, int32_t imm, int w) {
    fx_rex(f, w, 0, -1, dst, 0);
    if (imm >= -128 && imm <= 127) { fxe1(f, 0x83); fx_modrm_r(f, ext, dst); fxe1(f, (uint8_t)imm); }
    else { fxe1(f, 0x81); fx_modrm_r(f, ext, dst); fxe4(f, (uint32_t)imm); }
}
static void fx_test_rr(FN *f, int a, int b, int w) { fx_rex(f, w, b, -1, a, 0); fxe1(f, 0x85); fx_modrm_r(f, b, a); }
static void fx_shift_ri(FN *f, int ext, int dst, int amt, int w) {
    if (!amt) return;
    fx_rex(f, w, 0, -1, dst, 0);
    if (amt == 1) { fxe1(f, 0xD1); fx_modrm_r(f, ext, dst); } else { fxe1(f, 0xC1); fx_modrm_r(f, ext, dst); fxe1(f, (uint8_t)amt); }
}
static void fx_shift_cl(FN *f, int ext, int dst, int w) { fx_rex(f, w, 0, -1, dst, 0); fxe1(f, 0xD3); fx_modrm_r(f, ext, dst); }
static void fx_unary(FN *f, int ext, int dst, int w) { fx_rex(f, w, 0, -1, dst, 0); fxe1(f, 0xF7); fx_modrm_r(f, ext, dst); }
static void fx_imul_rr(FN *f, int dst, int src, int w) { fx_rex(f, w, dst, -1, src, 0); fxe1(f, 0x0F); fxe1(f, 0xAF); fx_modrm_r(f, dst, src); }
static void fx_movzx8_rm(FN *f, int dst, FMem m) { fx_rex(f, 0, dst, m.idx, m.base, 0); fxe1(f, 0x0F); fxe1(f, 0xB6); fx_modrm_m(f, dst, m); }
static void fx_movzx16_rm(FN *f, int dst, FMem m) { fx_rex(f, 0, dst, m.idx, m.base, 0); fxe1(f, 0x0F); fxe1(f, 0xB7); fx_modrm_m(f, dst, m); }
static void fx_movsx_rm(FN *f, int dst, FMem m, int size, int w) {
    if (size == 4) { fx_rex(f, 1, dst, m.idx, m.base, 0); fxe1(f, 0x63); fx_modrm_m(f, dst, m); }
    else { fx_rex(f, w, dst, m.idx, m.base, 0); fxe1(f, 0x0F); fxe1(f, size == 1 ? 0xBE : 0xBF); fx_modrm_m(f, dst, m); }
}
static void fx_movzx_rr(FN *f, int dst, int src, int size) {
    if (size == 4) fx_mov_rr(f, dst, src, 0);
    else { fx_rex(f, 0, dst, -1, src, 1); fxe1(f, 0x0F); fxe1(f, size == 1 ? 0xB6 : 0xB7); fx_modrm_r(f, dst, src); }
}
static void fx_movsx_rr(FN *f, int dst, int src, int size, int w) {
    if (size == 4) { fx_rex(f, 1, dst, -1, src, 0); fxe1(f, 0x63); fx_modrm_r(f, dst, src); }
    else { fx_rex(f, w, dst, -1, src, 1); fxe1(f, 0x0F); fxe1(f, size == 1 ? 0xBE : 0xBF); fx_modrm_r(f, dst, src); }
}
static void fx_st_sized(FN *f, FMem m, int src, int size) {
    if (size == 2) fxe1(f, 0x66);
    fx_rex(f, size == 8, src, m.idx, m.base, size == 1);
    fxe1(f, size == 1 ? 0x88 : 0x89); fx_modrm_m(f, src, m);
}
static void fx_setcc_r(FN *f, int cc, int reg) { fx_rex(f, 0, 0, -1, reg, 1); fxe1(f, 0x0F); fxe1(f, (uint8_t)(0x90 + cc)); fx_modrm_r(f, 0, reg); }
static void fx_setcc_m(FN *f, int cc, int32_t disp) { fx_rex(f, 0, 0, -1, R15, 0); fxe1(f, 0x0F); fxe1(f, (uint8_t)(0x90 + cc)); fx_modrm_m(f, 0, fm(R15, disp)); }
static void fx_mov_m8_imm(FN *f, int32_t disp, uint8_t v) { fx_rex(f, 0, 0, -1, R15, 0); fxe1(f, 0xC6); fx_modrm_m(f, 0, fm(R15, disp)); fxe1(f, v); }
static void fx_cmp_m8_imm(FN *f, int32_t disp, uint8_t v) { fx_rex(f, 0, 0, -1, R15, 0); fxe1(f, 0x80); fx_modrm_m(f, 7, fm(R15, disp)); fxe1(f, v); }
static void fx_cmov(FN *f, int cc, int dst, int src, int w) { fx_rex(f, w, dst, -1, src, 0); fxe1(f, 0x0F); fxe1(f, (uint8_t)(0x40 + cc)); fx_modrm_r(f, dst, src); }
static void fx_bt_ri(FN *f, int reg, int bit) { fx_rex(f, 1, 0, -1, reg, 0); fxe1(f, 0x0F); fxe1(f, 0xBA); fx_modrm_r(f, 4, reg); fxe1(f, (uint8_t)bit); }
static void fx_shrd_ri(FN *f, int dst, int src, int amt, int w) { fx_rex(f, w, src, -1, dst, 0); fxe1(f, 0x0F); fxe1(f, 0xAC); fx_modrm_r(f, src, dst); fxe1(f, (uint8_t)amt); }
static void fx_bswap(FN *f, int reg, int w) { fx_rex(f, w, 0, -1, reg, 0); fxe1(f, 0x0F); fxe1(f, (uint8_t)(0xC8 + (reg & 7))); }
static void fx_cdq(FN *f, int w) { if (w) fxe1(f, 0x48); fxe1(f, 0x99); }
static void fx_jmp_reg(FN *f, int reg) { fx_rex(f, 0, 0, -1, reg, 0); fxe1(f, 0xFF); fx_modrm_r(f, 4, reg); }
static uint32_t fx_jmp(FN *f) { fxe1(f, 0xE9); uint32_t at = fxoff(f); fxe4(f, 0); return at; }
static uint32_t fx_jcc(FN *f, int cc) { fxe1(f, 0x0F); fxe1(f, (uint8_t)(0x80 + cc)); uint32_t at = fxoff(f); fxe4(f, 0); return at; }
static void fx_patch(FN *f, uint32_t at, uint32_t target_off) { int32_t d = (int32_t)(target_off - (at + 4)); memcpy(f->buf + at, &d, 4); }
static uint32_t fx_jmp_ext(FN *f) { fxe1(f, 0xE9); uint32_t at = fxoff(f); fxe4(f, 0); return at; }
static void fx_jmp_blk(FN *f, int b);

// ---- flags (kind 1 sub, 2 add, 3 logical, 4 fp compare)
static void fx_flags_mem(FN *f) {
    int k = f->flagkind;
    if (!k) return;
    if (k == 4) {
        fx_setcc_r(f, CC_P, FN_S0); fx_setcc_r(f, CC_B, FN_S1); fx_setcc_r(f, CC_E, FN_S2);
        fx_movzx_rr(f, FN_S0, FN_S0, 1); fx_movzx_rr(f, FN_S1, FN_S1, 1); fx_movzx_rr(f, FN_S2, FN_S2, 1);
        fx_st_sized(f, fm(R15, GV), FN_S0, 1);
        fx_alu_ri(f, 6, FN_S0, 1, 0);
        fx_alu_rr(f, 0x21, FN_S1, FN_S0, 0); fx_st_sized(f, fm(R15, GN), FN_S1, 1);
        fx_alu_rr(f, 0x21, FN_S2, FN_S0, 0); fx_st_sized(f, fm(R15, GZ), FN_S2, 1);
        fx_alu_ri(f, 6, FN_S1, 1, 0); fx_st_sized(f, fm(R15, GC), FN_S1, 1);
        f->flagkind = 0;
        return;
    }
    fx_setcc_m(f, CC_S, GN); fx_setcc_m(f, CC_E, GZ);
    if (k == 1) fx_setcc_m(f, CC_AE, GC); else if (k == 2) fx_setcc_m(f, CC_B, GC); else fx_mov_m8_imm(f, GC, 0);
    if (k == 3) fx_mov_m8_imm(f, GV, 0); else fx_setcc_m(f, CC_O, GV);
}
static void fn_set_flags(FN *f, int kind, const FInsn *d) { f->flagkind = kind; f->pend_live = d ? d->fl_live_after : 0; }
static void fn_flag_clobber(FN *f) { if (!f->flagkind) return; if (f->pend_live) fx_flags_mem(f); f->flagkind = 0; }
static void fn_flag_keep(FN *f) { if (!f->flagkind || !f->pend_live) return; int k = f->flagkind; fx_flags_mem(f); if (k == 4) f->flagkind = 0; f->pend_live = 0; }
static void fn_cc_r(FN *f, int cc, int r) { fx_setcc_r(f, cc, r); fx_movzx_rr(f, r, r, 1); }
static int fn_cond_cc(FN *f, int cond) {
    if ((cond & 14) == 14) return CC_ALWAYS;
    if (cond > 13) return CC_NEVER;
    if (f->flagkind) {
        if (f->flagkind == 4) {
            switch (cond) {
            case 11: return CC_B;
            case 6: return CC_P;
            case 7: return CC_NP;
            case 0: fn_cc_r(f, CC_NP, FN_S0); fn_cc_r(f, CC_E, FN_S1); fx_alu_rr(f, 0x21, FN_S0, FN_S1, 0); break;
            case 1: fn_cc_r(f, CC_P, FN_S0); fn_cc_r(f, CC_NE, FN_S1); fx_alu_rr(f, 0x09, FN_S0, FN_S1, 0); break;
            case 2: fn_cc_r(f, CC_AE, FN_S0); fn_cc_r(f, CC_P, FN_S1); fx_alu_rr(f, 0x09, FN_S0, FN_S1, 0); break;
            case 3: case 4: fn_cc_r(f, CC_B, FN_S0); fn_cc_r(f, CC_NP, FN_S1); fx_alu_rr(f, 0x21, FN_S0, FN_S1, 0); break;
            case 5: fn_cc_r(f, CC_AE, FN_S0); fn_cc_r(f, CC_P, FN_S1); fx_alu_rr(f, 0x09, FN_S0, FN_S1, 0); break;
            case 8: fn_cc_r(f, CC_P, FN_S0); fn_cc_r(f, CC_AE, FN_S1); fn_cc_r(f, CC_NE, FN_S2); fx_alu_rr(f, 0x21, FN_S1, FN_S2, 0); fx_alu_rr(f, 0x09, FN_S0, FN_S1, 0); break;
            case 9: fn_cc_r(f, CC_B, FN_S0); fn_cc_r(f, CC_E, FN_S1); fn_cc_r(f, CC_NP, FN_S2); fx_alu_rr(f, 0x09, FN_S0, FN_S1, 0); fx_alu_rr(f, 0x21, FN_S0, FN_S2, 0); break;
            case 10: fn_cc_r(f, CC_AE, FN_S0); fn_cc_r(f, CC_NP, FN_S1); fx_alu_rr(f, 0x21, FN_S0, FN_S1, 0); break;
            case 12: fn_cc_r(f, CC_NP, FN_S0); fn_cc_r(f, CC_AE, FN_S1); fn_cc_r(f, CC_NE, FN_S2); fx_alu_rr(f, 0x21, FN_S1, FN_S2, 0); fx_alu_rr(f, 0x21, FN_S0, FN_S1, 0); break;
            case 13: fn_cc_r(f, CC_B, FN_S0); fn_cc_r(f, CC_E, FN_S1); fx_alu_rr(f, 0x09, FN_S0, FN_S1, 0); break;
            default: return CC_NEVER;
            }
            fx_test_rr(f, FN_S0, FN_S0, 0);
            f->flagkind = 0;
            return CC_NE;
        }
        if (f->flagkind == 1) { static const int sub_cc[14] = {CC_E, CC_NE, CC_AE, CC_B, CC_S, CC_NS, CC_O, CC_NO, CC_A, CC_BE, CC_GE, CC_L, CC_G, CC_LE}; return sub_cc[cond]; }
        if (f->flagkind == 2) {
            static const int add_cc[14] = {CC_E, CC_NE, CC_B, CC_AE, CC_S, CC_NS, CC_O, CC_NO, -1, -1, CC_GE, CC_L, CC_G, CC_LE};
            if (add_cc[cond] >= 0) return add_cc[cond];
            fx_flags_mem(f); f->flagkind = 0;
        } else if (f->flagkind == 3) {
            static const int log_cc[14] = {CC_E, CC_NE, CC_NEVER, CC_ALWAYS, CC_S, CC_NS, CC_NEVER, CC_ALWAYS, CC_NEVER, CC_ALWAYS, CC_GE, CC_L, CC_G, CC_LE};
            return log_cc[cond];
        }
    }
    switch (cond) {
    case 0: fx_cmp_m8_imm(f, GZ, 0); return CC_NE;
    case 1: fx_cmp_m8_imm(f, GZ, 0); return CC_E;
    case 2: fx_cmp_m8_imm(f, GC, 0); return CC_NE;
    case 3: fx_cmp_m8_imm(f, GC, 0); return CC_E;
    case 4: fx_cmp_m8_imm(f, GN, 0); return CC_NE;
    case 5: fx_cmp_m8_imm(f, GN, 0); return CC_E;
    case 6: fx_cmp_m8_imm(f, GV, 0); return CC_NE;
    case 7: fx_cmp_m8_imm(f, GV, 0); return CC_E;
    case 8: case 9: fx_movzx8_rm(f, FN_S0, fm(R15, GC)); fx_movzx8_rm(f, FN_S1, fm(R15, GZ)); fx_alu_rr(f, 0x39, FN_S0, FN_S1, 0); return cond == 8 ? CC_A : CC_BE;
    case 10: case 11: fx_movzx8_rm(f, FN_S0, fm(R15, GN)); fx_movzx8_rm(f, FN_S1, fm(R15, GV)); fx_alu_rr(f, 0x39, FN_S0, FN_S1, 0); return cond == 10 ? CC_E : CC_NE;
    default: fx_movzx8_rm(f, FN_S0, fm(R15, GN)); fx_movzx8_rm(f, FN_S1, fm(R15, GV)); fx_alu_rr(f, 0x31, FN_S0, FN_S1, 0); fx_movzx8_rm(f, FN_S1, fm(R15, GZ)); fx_alu_rr(f, 0x09, FN_S0, FN_S1, 0); fx_test_rr(f, FN_S0, FN_S0, 0); return cond == 12 ? CC_E : CC_NE;
    }
}

// ---- decoder and register read/write sets
static void fx_test_ri(FN *f, int dst, uint32_t imm, int w) { fx_rex(f, w, 0, -1, dst, 0); fxe1(f, 0xF7); fx_modrm_r(f, 0, dst); fxe4(f, imm); }
static void fx_or_imm(FN *f, int reg, uint64_t m, int w) {
    if (!w) { fx_alu_ri(f, 1, reg, (int32_t)(uint32_t)m, 0); return; }
    if ((int64_t)m == (int64_t)(int32_t)m) fx_alu_ri(f, 1, reg, (int32_t)m, 1);
    else { fx_mov_ri_nf(f, FN_S2, m); fx_alu_rr(f, 0x09, reg, FN_S2, 1); }
}
static bool fn_decode(FInsn *d, uint32_t w, uint64_t pc) {
    memset(d, 0, sizeof *d); d->w = w; d->pc = pc;
    if ((w & 0x7c000000) == 0x14000000) {   // B / BL
        int bl = (w >> 31) & 1;
        d->op = bl ? FOP_BL : FOP_B; d->target = pc + (uint64_t)(sext(w & 0x03ffffff, 26) * 4);
        return true;
    }
    if ((w & 0xff000010) == 0x54000000) {   // B.cond
        d->op = FOP_BCOND; d->cond = (uint8_t)(w & 15); d->target = pc + (uint64_t)(sext(B(w, 23, 5), 19) * 4); d->use_fl = 1; return true;
    }
    if ((w & 0x7e000000) == 0x34000000) {   // CBZ / CBNZ
        d->op = FOP_CBZ; d->sf = B(w, 31, 31); d->cond = B(w, 24, 24); d->rd = B(w, 4, 0); d->target = pc + (uint64_t)(sext(B(w, 23, 5), 19) * 4); return true;
    }
    if ((w & 0x7e000000) == 0x36000000) {   // TBZ / TBNZ
        d->op = FOP_TBZ; d->cond = B(w, 24, 24); d->rd = B(w, 4, 0); d->imm = (B(w, 31, 31) << 5) | B(w, 23, 19); d->target = pc + (uint64_t)(sext(B(w, 18, 5), 14) * 4); return true;
    }
    if ((w & 0xfe1ffc1f) == 0xd61f0000) {   // BR / BLR / RET
        int opc = B(w, 24, 21), rn = B(w, 9, 5); if (opc > 2 || rn == 31) return false;
        d->op = opc == 0 ? FOP_BR : opc == 1 ? FOP_BLR : FOP_RET; d->rn = (uint8_t)rn; return true;
    }
    if (w == 0xd503201f) { d->op = FOP_NOP; return true; }
    if ((w & 0xfffff000) == 0xd5033000) { d->op = FOP_FENCE; d->opt = B(w, 11, 8); return true; }
    switch (B(w, 28, 25)) {
    case 0x8: case 0x9:
        if (B(w, 28, 23) == 0x22) {   // add/sub immediate
            d->op = FOP_ADDSUB_IMM; d->sf = B(w, 31, 31); d->sub = B(w, 30, 30); d->S = B(w, 29, 29);
            d->rn = B(w, 9, 5); d->rd = B(w, 4, 0);
            uint32_t imm = B(w, 21, 10); if (B(w, 22, 22)) imm <<= 12; d->imm = (int32_t)imm; d->def_fl = d->S; return true;
        }
        if (B(w, 28, 23) == 0x24) {   // logic immediate
            uint64_t bm; if (!decode_bitmask(B(w, 22, 22), B(w, 15, 10), B(w, 21, 16), B(w, 31, 31), &bm)) return false;
            d->op = FOP_LOGIC_IMM; d->sf = B(w, 31, 31); d->sub = B(w, 30, 29); d->rn = B(w, 9, 5); d->rd = B(w, 4, 0); d->def_fl = d->sub == 3; return true;
        }
        if (B(w, 28, 23) == 0x25) {   // movz/movn/movk
            int opc = B(w, 30, 29); if (opc == 1) return false;
            int hw = B(w, 22, 21); if (!B(w, 31, 31) && hw > 1) return false;
            d->op = opc == 3 ? FOP_MOVK : FOP_MOVW; d->sub = (uint8_t)(opc == 0 ? 0 : 2); d->sf = B(w, 31, 31);
            d->rd = B(w, 4, 0); d->imm = B(w, 20, 5); d->scale = (uint8_t)hw; return true;
        }
        if (B(w, 28, 23) == 0x26) {   // bitfield
            int opc = B(w, 30, 29); if (opc == 3) return false; int N = B(w, 22, 22), sf = B(w, 31, 31); if (N != sf) return false;
            int ds = sf ? 64 : 32; if (B(w, 21, 16) >= ds || B(w, 15, 10) >= ds) return false;
            d->op = FOP_BITFIELD; d->sub = (uint8_t)opc; d->sf = (uint8_t)sf; d->rn = B(w, 9, 5); d->rd = B(w, 4, 0); return true;
        }
        if (B(w, 28, 23) == 0x27) {   // extr
            int sf = B(w, 31, 31); if (B(w, 30, 29) != 0 || B(w, 22, 22) != sf) return false; int lsb = B(w, 15, 10); if (!sf && lsb >= 32) return false;
            d->op = FOP_EXTR; d->sf = (uint8_t)sf; d->rn = B(w, 9, 5); d->rm = B(w, 20, 16); d->rd = B(w, 4, 0); d->sh_amt = (uint8_t)lsb; return true;
        }
        if (B(w, 28, 24) == 0x10) {   // adr / adrp
            int64_t imm = sext((B(w, 23, 5) << 2) | B(w, 30, 29), 21);
            d->op = FOP_ADR; d->rd = B(w, 4, 0); d->target = B(w, 31, 31) ? (pc & ~0xfffull) + (uint64_t)(imm << 12) : pc + (uint64_t)imm; return true;
        }
        return false;
    case 0x4: case 0x6: case 0xc: case 0xe: {
        if (B(w, 26, 26)) return fn_decode_vecmem(d, w, pc);
        if (B(w, 29, 27) == 7 && B(w, 25, 24) <= 1) {
            int size = B(w, 31, 30), opc = B(w, 23, 22);
            if (opc >= 2 && size == 3) { d->op = FOP_NOP; return true; }
            if (opc == 3) return false;
            d->op = opc == 0 ? FOP_ST : FOP_LD; d->opt = (uint8_t)opc; d->size = (uint8_t)size; d->rn = B(w, 9, 5); d->rd = B(w, 4, 0);
            if (B(w, 25, 24) == 1) { d->sub = 0; d->imm = (int32_t)((uint32_t)B(w, 21, 10) << size); return true; }
            if (B(w, 21, 21)) {
                if (B(w, 11, 10) != 2) return false; int opt = B(w, 15, 13); if (opt != 2 && opt != 3 && opt != 6 && opt != 7) return false;
                d->sub = 4; d->rm = B(w, 20, 16); d->sh_type = (uint8_t)opt; d->scale = B(w, 12, 12); d->imm = 0; return true;
            }
            int idx = B(w, 11, 10); if (idx == 2) return false;
            d->sub = (uint8_t)(idx == 0 ? 1 : idx == 1 ? 2 : 3); d->imm = (int32_t)sext(B(w, 20, 12), 9); return true;
        }
        if (B(w, 29, 27) == 5 && !B(w, 25, 25)) {
            int opc = B(w, 31, 30), L = B(w, 22, 22); if (opc == 3 || (opc == 1 && !L)) return false;
            int idx = B(w, 24, 23); if (idx == 0) idx = 2;
            int esz = opc == 2 ? 8 : 4;
            d->op = L ? FOP_LDP : FOP_STP; d->L = (uint8_t)L; d->sub = (uint8_t)idx; d->opt = (uint8_t)opc; d->size = (uint8_t)(opc == 2 ? 3 : 2);
            d->rn = B(w, 9, 5); d->rd = B(w, 4, 0); d->rt2 = B(w, 14, 10); d->imm = (int32_t)(sext(B(w, 21, 15), 7) * esz); return true;
        }
        if (B(w, 29, 27) == 3 && B(w, 25, 24) == 0) {
            int opc = B(w, 31, 30); if (opc == 3) { d->op = FOP_NOP; return true; }
            d->op = FOP_LDR_LIT; d->opt = (uint8_t)opc; d->rd = B(w, 4, 0); d->target = pc + (uint64_t)(sext(B(w, 23, 5), 19) * 4); return true;
        }
        return false;
    }
    case 0x5: case 0xd: {
        int sf = B(w, 31, 31);
        if (B(w, 28, 24) == 0x0b) {
            d->sf = (uint8_t)sf; d->sub = B(w, 30, 30); d->S = B(w, 29, 29); d->rn = B(w, 9, 5); d->rm = B(w, 20, 16); d->rd = B(w, 4, 0); d->def_fl = d->S;
            if (B(w, 21, 21)) {
                int opt = B(w, 15, 13), sh = B(w, 12, 10); if (sh > 4) return false;
                d->op = FOP_ADDSUB_EXT; d->sh_type = (uint8_t)opt; d->sh_amt = (uint8_t)sh; return true;
            }
            int type = B(w, 23, 22), amt = B(w, 15, 10); if (type == 3 || (!sf && amt >= 32)) return false;
            d->op = FOP_ADDSUB_REG; d->sh_type = (uint8_t)type; d->sh_amt = (uint8_t)amt; return true;
        }
        if (B(w, 28, 24) == 0x0a) {
            int type = B(w, 23, 22), amt = B(w, 15, 10); if (!sf && amt >= 32) return false;
            d->op = FOP_LOGIC_REG; d->sf = (uint8_t)sf; d->sub = B(w, 30, 29); d->N = B(w, 21, 21); d->rm = B(w, 20, 16); d->rn = B(w, 9, 5); d->rd = B(w, 4, 0);
            d->sh_type = (uint8_t)type; d->sh_amt = (uint8_t)amt; d->def_fl = d->sub == 3; return true;
        }
        if (B(w, 28, 21) == 0xd0 && B(w, 15, 10) == 0) { d->op = FOP_ADC; d->sf = (uint8_t)sf; d->sub = B(w, 30, 30); d->S = B(w, 29, 29); d->rm = B(w, 20, 16); d->rn = B(w, 9, 5); d->rd = B(w, 4, 0); d->use_fl = 1; d->def_fl = d->S; return true; }
        if (B(w, 29, 21) == 0x1d2 && !B(w, 10, 10) && !B(w, 4, 4)) { d->op = FOP_CCMP; d->sf = (uint8_t)sf; d->sub = B(w, 30, 30); d->opt = B(w, 11, 11); d->rn = B(w, 9, 5); d->rm = B(w, 20, 16); d->cond = B(w, 15, 12); d->imm = B(w, 20, 16); d->scale = B(w, 3, 0); d->use_fl = 1; d->def_fl = 1; return true; }
        if (B(w, 29, 21) == 0xd4 && !B(w, 11, 11)) { d->op = FOP_CSEL; d->sf = (uint8_t)sf; d->sub = B(w, 30, 30); d->opt = B(w, 10, 10); d->cond = B(w, 15, 12); d->rm = B(w, 20, 16); d->rn = B(w, 9, 5); d->rd = B(w, 4, 0); d->use_fl = 1; return true; }
        if (B(w, 30, 21) == 0x0d6 && B(w, 15, 10) >= 8 && B(w, 15, 10) <= 11) { d->op = FOP_SHIFTV; d->sf = (uint8_t)sf; d->sub = B(w, 15, 10); d->rm = B(w, 20, 16); d->rn = B(w, 9, 5); d->rd = B(w, 4, 0); return true; }
        if (B(w, 30, 21) == 0x0d6 && (B(w, 15, 10) == 2 || B(w, 15, 10) == 3)) { d->op = FOP_DIV; d->sf = (uint8_t)sf; d->sub = B(w, 15, 10) == 3; d->rm = B(w, 20, 16); d->rn = B(w, 9, 5); d->rd = B(w, 4, 0); return true; }
        if (B(w, 28, 24) == 0x1b) {
            int op31 = B(w, 23, 21), o0 = B(w, 15, 15);
            if (op31 != 0 && op31 != 1 && op31 != 5 && op31 != 2 && op31 != 6) return false;
            if (op31 != 0 && !sf) return false;
            if ((op31 == 2 || op31 == 6) && (o0 || B(w, 14, 10) != 31)) return false;
            d->op = FOP_DP3; d->sf = (uint8_t)sf; d->sub = (uint8_t)op31; d->S = (uint8_t)o0; d->rm = B(w, 20, 16); d->ra = B(w, 14, 10); d->rn = B(w, 9, 5); d->rd = B(w, 4, 0); return true;
        }
        return false;
    }
    case 0x7: case 0xf: return fn_decode_fp(d, w, pc);
    default: return false;
    }
}
static inline void fn_bit(uint32_t *m, int r) { if (r >= 0 && r < 31) *m |= 1u << r; }
static void fn_rw(const FInsn *d, uint32_t *gu, uint32_t *gd, uint32_t *vu, uint32_t *vd) {
    *gu = *gd = *vu = *vd = 0;
    switch (d->op) {
    case FOP_MOVW: fn_bit(gd, d->rd); break;
    case FOP_MOVK: fn_bit(gu, d->rd); fn_bit(gd, d->rd); break;
    case FOP_ADR: fn_bit(gd, d->rd); break;
    case FOP_ADDSUB_IMM: case FOP_ADDSUB_REG: case FOP_ADDSUB_EXT:
        fn_bit(gu, d->rn); if (d->op != FOP_ADDSUB_IMM) fn_bit(gu, d->rm);
        if (!(d->S && d->rd == 31)) { if (d->rd == 31 && d->op == FOP_ADDSUB_EXT) *gd |= 1u << 31; else fn_bit(gd, d->rd); }
        break;
    case FOP_LOGIC_IMM: fn_bit(gu, d->rn); if (!(d->sub == 3 && d->rd == 31)) fn_bit(gd, d->rd); break;
    case FOP_LOGIC_REG: fn_bit(gu, d->rn); fn_bit(gu, d->rm); if (!(d->sub == 3 && d->rd == 31)) fn_bit(gd, d->rd); break;
    case FOP_BITFIELD: fn_bit(gu, d->rn); if (d->sub == 1) fn_bit(gu, d->rd); fn_bit(gd, d->rd); break;
    case FOP_EXTR: fn_bit(gu, d->rn); fn_bit(gu, d->rm); fn_bit(gd, d->rd); break;
    case FOP_CSEL: fn_bit(gu, d->rn); fn_bit(gu, d->rm); fn_bit(gd, d->rd); break;
    case FOP_ADC: fn_bit(gu, d->rn); fn_bit(gu, d->rm); if (!(d->S && d->rd == 31)) fn_bit(gd, d->rd); break;
    case FOP_CCMP: fn_bit(gu, d->rn); if (!d->opt) fn_bit(gu, d->rm); break;
    case FOP_DP3: fn_bit(gu, d->rn); fn_bit(gu, d->rm); if (d->ra != 31) fn_bit(gu, d->ra); fn_bit(gd, d->rd); break;
    case FOP_SHIFTV: case FOP_DIV: fn_bit(gu, d->rn); fn_bit(gu, d->rm); fn_bit(gd, d->rd); break;
    case FOP_LD:
        fn_bit(gu, d->rn); if (d->sub == 4) fn_bit(gu, d->rm); if (d->sub == 2 || d->sub == 3) fn_bit(gd, d->rn); fn_bit(gd, d->rd);
        if (d->rn == 31) *gu |= 1u << 31;
        break;
    case FOP_ST:
        fn_bit(gu, d->rn); fn_bit(gu, d->rd); if (d->sub == 4) fn_bit(gu, d->rm); if (d->sub == 2 || d->sub == 3) fn_bit(gd, d->rn);
        if (d->rn == 31) *gu |= 1u << 31;
        break;
    case FOP_LDP: fn_bit(gu, d->rn); fn_bit(gd, d->rd); fn_bit(gd, d->rt2); if (d->sub == 1 || d->sub == 3) fn_bit(gd, d->rn); if (d->rn == 31) *gu |= 1u << 31; break;
    case FOP_STP: fn_bit(gu, d->rn); fn_bit(gu, d->rd); fn_bit(gu, d->rt2); if (d->sub == 1 || d->sub == 3) fn_bit(gd, d->rn); if (d->rn == 31) *gu |= 1u << 31; break;
    case FOP_LDR_LIT: fn_bit(gd, d->rd); break;
    case FOP_B: break;
    case FOP_BL: fn_bit(gd, 30); break;
    case FOP_CBZ: case FOP_TBZ: fn_bit(gu, d->rd); break;
    case FOP_BR: fn_bit(gu, d->rn); break;
    case FOP_BLR: fn_bit(gu, d->rn); fn_bit(gd, 30); break;
    case FOP_RET: fn_bit(gu, d->rn); break;
    default: fn_rw_fp(d, gu, gd, vu, vd); break;
    }
}
// ---- guest register access
static int fn_hg(FN *f, int g) { return (g >= 0 && g < 31) ? f->gmap[g] : -1; }
static void fn_zext32(FN *f, int r) { fx_rex(f, 0, r, -1, r, 0); fxe1(f, 0x89); fx_modrm_r(f, r, r); }
// read guest GPR g; r=31 is xzr (returns zero in scratch) unless sp_mode (then 31 is CPU.sp). Returns a host reg holding the value.
static int fn_op_g(FN *f, int g, int scratch, int w) {
    if (g == 31) { fx_mov_ri_nf(f, scratch, 0); return scratch; }
    int h = f->gmap[g];
    if (h >= 0) return h;
    fx_mov_rm(f, scratch, fm(R15, GXR(g)), w ? 1 : 0);
    return scratch;
}
static int fn_op_sp(FN *f, int g, int scratch) {
    if (g == 31) { fx_mov_rm(f, scratch, fm(R15, GSP), 1); return scratch; }
    int h = f->gmap[g];
    if (h >= 0) return h;
    fx_mov_rm(f, scratch, fm(R15, GXR(g)), 1);
    return scratch;
}
static void fn_wg(FN *f, int g, int src, int w) {
    if (g == 31) return;
    int h = f->gmap[g];
    // (h == src: the producing 32/64-bit op already left the zero-extended result in h, so no move is needed)
    if (h >= 0) { if (h != src) { if (w) fx_mov_rr(f, h, src, 1); else fx_mov_rr(f, h, src, 0); } return; }
    if (w) fx_mov_mr(f, fm(R15, GXR(g)), src, 1);
    else {
        if (src != RAX) fx_mov_rr(f, RAX, src, 0);   // 32-bit move zero-extends the upper half
        fx_mov_mr(f, fm(R15, GXR(g)), RAX, 1);
    }
}
static void fn_wsp(FN *f, int g, int src, int w) {
    if (g == 31) {
        if (!w) { fx_mov_rr(f, RAX, src, 0); src = RAX; }
        fx_mov_mr(f, fm(R15, GSP), src, 1);
        return;
    }
    fn_wg(f, g, src, w);
}
static int fn_dst_h(FN *f, int g, int scratch) { int h = fn_hg(f, g); return h >= 0 ? h : scratch; }

// apply an ARM shifted-register operand to a host reg (shift type 0 lsl 1 lsr 2 asr 3 ror), clobbers flags
static void fn_shift_val(FN *f, int reg, int type, int amt, int w) {
    int mask = (w ? 64 : 32) - 1; amt &= mask; if (!amt) return;
    static const int ext[4] = {4, 5, 7, 1};
    fx_shift_ri(f, ext[type], reg, amt, w);
}
static void fn_and_imm(FN *f, int reg, uint64_t m, int w) {
    if (w && m == 0x00ffffffffffffffull) { fx_shift_ri(f, 4, reg, 8, 1); fx_shift_ri(f, 5, reg, 8, 1); return; }   // TBI pointer mask without scratch: callers keep a stored value in RDX
    if (!w) { fx_alu_ri(f, 4, reg, (int32_t)(uint32_t)m, 0); return; }
    if ((int64_t)m == (int64_t)(int32_t)m) fx_alu_ri(f, 4, reg, (int32_t)m, 1);
    else { fx_mov_ri_nf(f, RDX, m); fx_alu_rr(f, 0x21, reg, RDX, 1); }
}
static void fn_or_imm(FN *f, int reg, uint64_t m, int w) {
    if (!w) { fx_alu_ri(f, 1, reg, (int32_t)(uint32_t)m, 0); return; }
    if ((int64_t)m == (int64_t)(int32_t)m) fx_alu_ri(f, 1, reg, (int32_t)m, 1);
    else { fx_mov_ri_nf(f, RDX, m); fx_alu_rr(f, 0x09, reg, RDX, 1); }
}

// loads/stores of 1<<size bytes (size code 0..3) with an explicit guest site.
// TBI: arm64 ignores the top byte of a pointer, x86_64 does not - mask guest
// address registers before every memory access so tagged pointers don't fault.
static void fn_mem_load(FN *f, int size, int opc, int dst, FMem m) {
    if (m.base >= 0) { fn_and_imm(f, m.base, 0x00ffffffffffffffull, 1); fn_flag_clobber(f); }
    if (m.idx >= 0)  { fn_and_imm(f, m.idx,  0x00ffffffffffffffull, 1); fn_flag_clobber(f); }
    if (opc == 2) {   // sign extend to 64
        if (size == 2) { fx_rex(f, 1, dst, m.idx, m.base, 0); fxe1(f, 0x63); fx_modrm_m(f, dst, m); }
        else { fx_rex(f, 1, dst, m.idx, m.base, 0); fxe1(f, 0x0F); fxe1(f, size == 1 ? 0xBF : 0xBE); fx_modrm_m(f, dst, m); }
        return;
    }
    if (opc == 3) {   // sign extend to 32 (upper 32 cleared)
        fx_rex(f, 0, dst, m.idx, m.base, 0); fxe1(f, 0x0F); fxe1(f, size == 1 ? 0xBF : 0xBE); fx_modrm_m(f, dst, m);
        return;
    }
    if (size == 3) fx_mov_rm(f, dst, m, 1);
    else if (size == 2) fx_mov_rm(f, dst, m, 0);
    else if (size == 1) fx_movzx16_rm(f, dst, m);
    else fx_movzx8_rm(f, dst, m);
}
static void fn_mem_store(FN *f, int size, int src, FMem m) {
    if (m.base >= 0) { fn_and_imm(f, m.base, 0x00ffffffffffffffull, 1); fn_flag_clobber(f); }
    if (m.idx >= 0)  { fn_and_imm(f, m.idx,  0x00ffffffffffffffull, 1); fn_flag_clobber(f); }
    fx_st_sized(f, m, src, 1 << size);
}

// read a guest memory address base (rn == 31 is SP) into a host reg (a colour if available, else the scratch)
static int fn_base_reg(FN *f, int rn, int scratch) { return fn_op_sp(f, rn, scratch); }
// materialize a guest base value in a scratch host register (copies if coloured)
static int fn_base_scratch(FN *f, int rn, int scratch) {
    int b = fn_op_sp(f, rn, scratch);
    if (b != scratch) fx_mov_rr(f, scratch, b, 1);
    return scratch;
}

static void fn_emit_addsub_imm(FN *f, FInsn *d) {
    int w = d->sf;
    int32_t imm = d->imm;
    int a = fn_op_sp(f, d->rn, RAX);
    if (d->S) {
        if (!d->use_fl) f->flagkind = 0;   // new flags overwrite old
        if (d->rd == 31) {
            if (d->sub) { fx_alu_ri(f, 7, a, imm, w); fn_set_flags(f, 1, d); }
            else {
                if (a != RAX) fx_mov_rr(f, RAX, a, w);
                fx_alu_ri(f, 0, RAX, imm, w); fn_set_flags(f, 2, d);
            }
            return;
        }
        int dh = fn_dst_h(f, d->rd, RDX);
        if (dh != a) fx_mov_rr(f, dh, a, w);
        fx_alu_ri(f, d->sub ? 5 : 0, dh, imm, w);
        fn_wg(f, d->rd, dh, w);
        fn_set_flags(f, d->sub ? 1 : 2, d);
        return;
    }
    // no flags: LEA (does not touch flags)
    int32_t disp = d->sub ? -imm : imm;
    if (d->rd == 31) {   // SP
        int base = fn_base_scratch(f, d->rn, RAX);
        fx_lea(f, RAX, fm(base, disp), 1);
        fx_mov_mr(f, fm(R15, GSP), RAX, 1);
        return;
    }
    int dh = fn_dst_h(f, d->rd, RDX);
    if (disp == 0) { if (dh != a) fx_mov_rr(f, dh, a, w); }
    else fx_lea(f, dh, fm(a, disp), w);
    fn_wg(f, d->rd, dh, w);   // fn_wg zero-extends a 32-bit result
}

static void fn_emit_addsub_reg(FN *f, FInsn *d, bool ext) {
    int w = d->sf;
    if (d->def_fl && !d->use_fl) f->flagkind = 0;
    int a = ext ? fn_op_sp(f, d->rn, RAX) : fn_op_g(f, d->rn, RAX, w);
    int b = fn_op_g(f, d->rm, RCX, w);
    bool xform = d->sh_amt || (ext && d->sh_type != 3 && d->sh_type != 7);
    if (xform) {
        if (!d->def_fl) fn_flag_clobber(f);
        if (b != RCX) { fx_mov_rr(f, RCX, b, 1); b = RCX; }
        if (ext) {
            switch (d->sh_type) {
            case 0: fx_movzx_rr(f, RCX, RCX, 1); break;
            case 1: fx_movzx_rr(f, RCX, RCX, 2); break;
            case 2: fx_movzx_rr(f, RCX, RCX, 4); break;
            case 4: fx_movsx_rr(f, RCX, RCX, 1, 1); break;
            case 5: fx_movsx_rr(f, RCX, RCX, 2, 1); break;
            case 6: fx_movsx_rr(f, RCX, RCX, 4, 1); break;
            default: break;
            }
            if (d->sh_amt) fx_shift_ri(f, 4, RCX, d->sh_amt, 1);
        } else {
            fn_shift_val(f, RCX, d->sh_type, d->sh_amt, w);
        }
    }
    if (d->S && d->rd == 31) {
        if (d->sub) fx_alu_rr(f, 0x39, a, b, w);
        else { if (a != RAX) fx_mov_rr(f, RAX, a, w); fx_alu_rr(f, 0x01, RAX, b, w); }
        fn_set_flags(f, d->sub ? 1 : 2, d);
        return;
    }
    if (!d->S && d->rd == 31 && !ext) return;   // shifted-register destination 31 is ZR
    int dh = fn_dst_h(f, d->rd, RDX);
    if (!d->sub && !d->S && !xform && dh != a && dh != b && (!ext || d->rd != 31)) {
        fx_lea(f, dh, (FMem){(int8_t)a, (int8_t)b, 0, 0, 0}, w);
    } else {
        if (!d->def_fl) fn_flag_clobber(f);
        if (dh == b && dh != a) {
            if (!d->sub) fx_alu_rr(f, 0x01, dh, a, w);
            else { fx_mov_rr(f, FN_S2, a, w); fx_alu_rr(f, 0x29, FN_S2, b, w); fx_mov_rr(f, dh, FN_S2, w); }
        } else {
            if (dh != a) fx_mov_rr(f, dh, a, w);
            fx_alu_rr(f, d->sub ? 0x29 : 0x01, dh, b, w);
        }
    }
    if (ext) fn_wsp(f, d->rd, dh, w); else fn_wg(f, d->rd, dh, w);   // fn_wg/fn_wsp zero-extend a 32-bit result
    if (d->S) fn_set_flags(f, d->sub ? 1 : 2, d);
}

static void fn_emit_logic_reg(FN *f, FInsn *d) {
    int w = d->sf;
    if (d->sub == 1 && d->rn == 31 && !d->N && !d->sh_amt) {   // MOV rd, rm
        if (d->rd == 31) return;
        int hd = fn_hg(f, d->rd);
        if (d->rm != 31 && fn_hg(f, d->rm) < 0 && hd >= 0) {   // spilled src -> coloured dst: one load-move
            fx_mov_rm(f, hd, fm(R15, GXR(d->rm)), w);
            return;
        }
        int b = fn_op_g(f, d->rm, RAX, w);
        if (hd < 0) { fn_wg(f, d->rd, b, w); return; }   // spilled dst: fn_wg stores straight from b
        int dh = fn_dst_h(f, d->rd, RDX);
        if (w) fx_mov_rr(f, dh, b, 1); else { if (dh != b) fx_mov_rr(f, dh, b, 0); else fn_zext32(f, dh); }
        fn_wg(f, d->rd, dh, w);
        return;
    }
    if (d->def_fl && !d->use_fl) f->flagkind = 0; else if (!d->def_fl) fn_flag_clobber(f);
    int a = fn_op_g(f, d->rn, RAX, w);
    int b = fn_op_g(f, d->rm, RCX, w);
    if (d->sh_amt || d->N) {
        if (b != RCX) { fx_mov_rr(f, RCX, b, w); b = RCX; }
        fn_shift_val(f, RCX, d->sh_type, d->sh_amt, w);
        if (d->N) fx_unary(f, 2, RCX, w);
    }
    if (d->sub == 3 && d->rd == 31) { fx_test_rr(f, a, b, w); fn_set_flags(f, 3, d); return; }
    if (d->rd == 31) return;   // logical shifted register dest 31 is ZR
    int dh = fn_dst_h(f, d->rd, RDX);
    uint8_t op = d->sub == 0 || d->sub == 3 ? 0x21 : d->sub == 1 ? 0x09 : 0x31;
    if (dh == a) fx_alu_rr(f, op, dh, b, w);
    else if (dh == b) fx_alu_rr(f, op, dh, a, w);
    else { fx_mov_rr(f, dh, a, w); fx_alu_rr(f, op, dh, b, w); }
    fn_wg(f, d->rd, dh, w);   // fn_wg zero-extends a 32-bit result
    if (d->sub == 3) fn_set_flags(f, 3, d);
}

static void fn_emit_logic_imm(FN *f, FInsn *d) {
    int w = d->sf, opc = d->sub;
    uint64_t m;
    if (!decode_bitmask(B(d->w, 22, 22), B(d->w, 15, 10), B(d->w, 21, 16), w, &m)) return;
    if (!w) m &= 0xffffffffull;
    if (d->def_fl && !d->use_fl) f->flagkind = 0; else if (!d->def_fl) fn_flag_clobber(f);
    if (d->rn == 31) {
        uint64_t v = (opc == 0 || opc == 3) ? 0 : m;
        if (opc == 3) {
            fx_mov_ri_nf(f, RAX, v);
            fx_test_rr(f, RAX, RAX, w);
            if (d->rd != 31) { int dh = fn_dst_h(f, d->rd, RDX); if (dh != RAX) fx_mov_rr(f, dh, RAX, w); fn_wg(f, d->rd, dh, w); }
            fn_set_flags(f, 3, d);
            return;
        }
        if (d->rd == 31) return;
        int dh = fn_dst_h(f, d->rd, RDX);
        fx_mov_ri_nf(f, dh, v);
        fn_wg(f, d->rd, dh, w);
        return;
    }
    int a = fn_op_g(f, d->rn, RAX, w);
    if (opc == 3 && d->rd == 31) {   // TST
        if (!w || (int64_t)m == (int64_t)(int32_t)m) fx_test_ri(f, a, (uint32_t)m, w);
        else { if (a != RAX) fx_mov_rr(f, RAX, a, 1); a = RAX; fx_mov_ri_nf(f, RCX, m); fx_test_rr(f, RAX, RCX, 1); }
        fn_set_flags(f, 3, d);
        return;
    }
    int dh = fn_dst_h(f, d->rd, RDX);
    int alu_ext = opc == 0 || opc == 3 ? 4 : opc == 1 ? 1 : 6;
    if (dh != a) fx_mov_rr(f, dh, a, w);
    if (!w || (int64_t)m == (int64_t)(int32_t)m) fx_alu_ri(f, alu_ext, dh, (int32_t)(uint32_t)m, w);
    else { fx_mov_ri_nf(f, RCX, m); fx_alu_rr(f, (uint8_t)(alu_ext == 4 ? 0x21 : alu_ext == 1 ? 0x09 : 0x31), dh, RCX, 1); }
    fn_wg(f, d->rd, dh, w);   // fn_wg zero-extends a 32-bit result
    if (opc == 3) fn_set_flags(f, 3, d);
}

static void fn_emit_movw(FN *f, FInsn *d) {   // movz/movn
    if (d->rd == 31) return;
    uint64_t v = (uint64_t)d->imm << (d->scale * 16);
    if (!d->sf) v &= 0xffffffffull;
    if (d->sub == 0) v = ~v & (d->sf ? ~0ull : 0xffffffffull);
    int dh = fn_dst_h(f, d->rd, RDX);
    fx_mov_ri_nf(f, dh, v);
    fn_wg(f, d->rd, dh, d->sf ? 1 : 0);   // fn_wg zero-extends a 32-bit result
}
static void fn_emit_movk(FN *f, FInsn *d) {
    if (d->rd == 31) return;
    fn_flag_clobber(f);
    int w = d->sf, shift = d->scale * 16;
    int cur = fn_op_g(f, d->rd, RCX, 1);   // full 64-bit value (RCX: and/or helpers use RDX as scratch)
    if (cur != RCX) fx_mov_rr(f, RCX, cur, 1);
    uint64_t clear = ~(0xffffull << shift), set = (uint64_t)(uint32_t)d->imm << shift;
    if (!w) { clear &= 0xffffffffull; set &= 0xffffffffull; }
    fn_and_imm(f, RCX, clear, w);
    fn_or_imm(f, RCX, set, w);
    fn_wg(f, d->rd, RCX, w);
}

static void fn_emit_adr(FN *f, FInsn *d) {
    if (d->rd == 31) return;
    int dh = fn_dst_h(f, d->rd, RDX);
    fx_mov_ri_nf(f, dh, d->target);
    fn_wg(f, d->rd, dh, 1);
}

static void fn_emit_bitfield(FN *f, FInsn *d) {
    fn_flag_clobber(f);
    int sf = d->sf, ds = sf ? 64 : 32, opc = d->sub, immr = B(d->w, 21, 16), imms = B(d->w, 15, 10);
    int width, pos;
    if (imms >= immr) { width = imms - immr + 1; pos = 0; } else { width = imms + 1; pos = ds - immr; }
    uint64_t fm = width >= 64 ? ~0ull : ((1ull << width) - 1);
    int a = fn_op_g(f, d->rn, RAX, sf ? 1 : 0);
    if (a != RAX) fx_mov_rr(f, RAX, a, sf);
    if (opc == 2) {   // UBFM
        if (imms >= immr) {
            fx_shift_ri(f, 5, RAX, immr, sf);
            if (imms != ds - 1) fn_and_imm(f, RAX, fm, sf);
        } else {
            if (pos + width != ds) fn_and_imm(f, RAX, fm, sf);
            fx_shift_ri(f, 4, RAX, pos, sf);
        }
    } else if (opc == 0) {   // SBFM
        fx_shift_ri(f, 4, RAX, ds - 1 - imms, sf);
        fx_shift_ri(f, 7, RAX, imms >= immr ? ds - 1 - imms + immr : immr - 1 - imms, sf);
    } else {   // BFM
        int old = fn_op_g(f, d->rd, RCX, sf ? 1 : 0);
        if (old != RCX) fx_mov_rr(f, RCX, old, 1);
        if (imms >= immr) { fx_shift_ri(f, 5, RAX, immr, sf); if (width != ds) fn_and_imm(f, RAX, fm, sf); }
        else { fn_and_imm(f, RAX, fm, sf); fx_shift_ri(f, 4, RAX, pos, sf); }
        uint64_t fmask = ~(fm << pos);
        fn_and_imm(f, RCX, fmask, sf);
        fx_alu_rr(f, 0x09, RCX, RAX, sf);
        fx_mov_rr(f, RAX, RCX, sf);
    }
    fn_wg(f, d->rd, RAX, sf);   // fn_wg zero-extends a 32-bit result
}

static void fn_emit_extr(FN *f, FInsn *d) {
    fn_flag_clobber(f);
    int w = d->sf;
    if (d->rn == d->rm) {   // pure rotate: extr(x,x,#lsb) == rotr(x,lsb) -> one ror, and the source is loaded once
        int a = fn_op_g(f, d->rn, RAX, w);
        int hd = fn_hg(f, d->rd);
        if (hd >= 0 && hd != RAX) {   // coloured dst: rotate in place, skip the result move (and the scratch copy when hd==src)
            if (hd != a) fx_mov_rr(f, hd, a, w);
            fx_shift_ri(f, 1, hd, d->sh_amt, w);
            fn_wg(f, d->rd, hd, w);
            return;
        }
        if (a != RAX) fx_mov_rr(f, RAX, a, w);
        fx_shift_ri(f, 1, RAX, d->sh_amt, w);
        fn_wg(f, d->rd, RAX, w);
        return;
    }
    int a = fn_op_g(f, d->rn, RAX, w); if (a != RAX) fx_mov_rr(f, RAX, a, w);
    int b = fn_op_g(f, d->rm, RDX, w); if (b != RDX) fx_mov_rr(f, RDX, b, w);
    fx_shrd_ri(f, RDX, RAX, d->sh_amt, w);
    fn_wg(f, d->rd, RDX, w);
}

static void fn_emit_csel(FN *f, FInsn *d) {
    int w = d->sf;
    fn_flag_keep(f);
    int cc = fn_cond_cc(f, d->cond);
    if (f->flagkind == 4 && cc == CC_NE) { /* composite: flags clobbered */ }
    uint32_t jfalse = 0, jdone = 0;
    if (cc == CC_ALWAYS) {
        int t = fn_op_g(f, d->rn, RDX, w); if (t != RDX) fx_mov_rr(f, RDX, t, w);
        fn_wg(f, d->rd, RDX, w); return;
    }
    if (cc == CC_NEVER) {
        int t = fn_op_g(f, d->rm, RDX, w); if (t != RDX) fx_mov_rr(f, RDX, t, w);
        if (d->sub) fx_unary(f, 2, RDX, w);
        if (d->opt) fx_lea(f, RDX, fm(RDX, 1), w);
        fn_wg(f, d->rd, RDX, w); return;
    }
    jfalse = fx_jcc(f, cc ^ 1);
    { int t = fn_op_g(f, d->rn, RDX, w); if (t != RDX) fx_mov_rr(f, RDX, t, w); }
    jdone = fx_jmp(f);
    fx_patch(f, jfalse, fxoff(f));
    { int t = fn_op_g(f, d->rm, RDX, w); if (t != RDX) fx_mov_rr(f, RDX, t, w); }
    if (d->sub) fx_unary(f, 2, RDX, w);
    if (d->opt) fx_lea(f, RDX, fm(RDX, 1), w);
    fx_patch(f, jdone, fxoff(f));
    fn_wg(f, d->rd, RDX, w);
}

static void fn_emit_adc(FN *f, FInsn *d) {
    int w = d->sf;
    fn_flag_keep(f);
    int a = fn_op_g(f, d->rn, RAX, w);
    int b = fn_op_g(f, d->rm, RCX, w);
    if (b != RCX) fx_mov_rr(f, RCX, b, w);
    if (d->sub) fx_unary(f, 2, RCX, w);          // NOT does not touch flags
    // CF = guest C from CPU.c
    fx_movzx8_rm(f, RDX, fm(R15, GC));
    fx_unary(f, 3, RDX, 0);                      // neg edx: CF = (C != 0)
    if (d->rd == 31) { if (!d->S) f->flagkind = 0; return; }   // destination 31 is ZR
    int dh = fn_dst_h(f, d->rd, RDX);
    if (dh != a) fx_mov_rr(f, dh, a, w);          // mov preserves CF
    fx_alu_rr(f, 0x11, dh, RCX, w);               // adc
    fn_wg(f, d->rd, dh, w);   // fn_wg zero-extends a 32-bit result
    if (d->S) fn_set_flags(f, 2, d); else { f->flagkind = 0; }
}

static void fn_emit_ccmp(FN *f, FInsn *d) {
    if (!d->fl_live_after) { f->flagkind = 0; return; }
    int w = d->sf;
    fn_flag_keep(f);
    int cc = fn_cond_cc(f, d->cond);
    f->flagkind = 0;
    if (cc == CC_NEVER) {
        fx_mov_m8_imm(f, GN, (uint8_t)((d->scale >> 3) & 1));
        fx_mov_m8_imm(f, GZ, (uint8_t)((d->scale >> 2) & 1));
        fx_mov_m8_imm(f, GC, (uint8_t)((d->scale >> 1) & 1));
        fx_mov_m8_imm(f, GV, (uint8_t)(d->scale & 1));
        return;
    }
    bool two = (cc != CC_ALWAYS);
    uint32_t jfalse = 0, jdone = 0;
    if (two) jfalse = fx_jcc(f, cc ^ 1);
    {
        int a = fn_op_g(f, d->rn, RAX, w);
        int kind = d->sub ? 1 : 2;
        if (d->opt) {
            if (d->sub) fx_alu_ri(f, 7, a, d->imm, w);
            else { if (a != RAX) fx_mov_rr(f, RAX, a, w); fx_alu_ri(f, 0, RAX, d->imm, w); }
        } else {
            int b = fn_op_g(f, d->rm, RCX, w);
            if (d->sub) fx_alu_rr(f, 0x39, a, b, w);
            else { if (a != RAX) fx_mov_rr(f, RAX, a, w); fx_alu_rr(f, 0x01, RAX, b, w); }
        }
        f->flagkind = kind; fx_flags_mem(f); f->flagkind = 0;
    }
    if (two) {
        jdone = fx_jmp(f);
        fx_patch(f, jfalse, fxoff(f));
        fx_mov_m8_imm(f, GN, (uint8_t)((d->scale >> 3) & 1));
        fx_mov_m8_imm(f, GZ, (uint8_t)((d->scale >> 2) & 1));
        fx_mov_m8_imm(f, GC, (uint8_t)((d->scale >> 1) & 1));
        fx_mov_m8_imm(f, GV, (uint8_t)(d->scale & 1));
        fx_patch(f, jdone, fxoff(f));
    }
}

static void fn_emit_dp3(FN *f, FInsn *d) {
    fn_flag_clobber(f);
    int w = d->sf, op31 = d->sub;
    if (op31 == 0) {   // MADD / MSUB
        int a = fn_op_g(f, d->rn, RAX, w); if (a != RAX) fx_mov_rr(f, RAX, a, w);
        int b = fn_op_g(f, d->rm, RCX, w); if (b != RCX) fx_mov_rr(f, RCX, b, w);
        fx_imul_rr(f, RAX, RCX, w);
        if (d->S) fx_unary(f, 3, RAX, w);
        if (d->ra != 31) {
            int r = fn_op_g(f, d->ra, RDX, w); if (r != RDX) fx_mov_rr(f, RDX, r, w);
            fx_alu_rr(f, 0x01, RAX, RDX, w);
        }
        fn_wg(f, d->rd, RAX, w);   // fn_wg zero-extends a 32-bit result
        return;
    }
    if (op31 == 1 || op31 == 5) {   // SMADDL/UMADDL & subs
        int a = fn_op_g(f, d->rn, RAX, 0); if (a != RAX) fx_mov_rr(f, RAX, a, 0);
        if (op31 == 1) fx_movsx_rr(f, RAX, RAX, 4, 1); else fn_zext32(f, RAX);
        int b = fn_op_g(f, d->rm, RCX, 0); if (b != RCX) fx_mov_rr(f, RCX, b, 0);
        if (op31 == 1) fx_movsx_rr(f, RCX, RCX, 4, 1); else fn_zext32(f, RCX);
        fx_imul_rr(f, RAX, RCX, 1);
        if (d->S) fx_unary(f, 3, RAX, 1);
        if (d->ra != 31) {
            int r = fn_op_g(f, d->ra, RDX, 1); if (r != RDX) fx_mov_rr(f, RDX, r, 1);
            fx_alu_rr(f, 0x01, RAX, RDX, 1);
        }
        fn_wg(f, d->rd, RAX, 1);
        return;
    }
    // SMULH / UMULH
    int a = fn_op_g(f, d->rn, RAX, 1); if (a != RAX) fx_mov_rr(f, RAX, a, 1);
    int b = fn_op_g(f, d->rm, RCX, 1); if (b != RCX) fx_mov_rr(f, RCX, b, 1);
    fx_unary(f, op31 == 2 ? 5 : 4, RCX, 1);
    fn_wg(f, d->rd, RDX, 1);
}

static void fn_emit_shiftv(FN *f, FInsn *d) {
    fn_flag_clobber(f);
    int w = d->sf;
    int a = fn_op_g(f, d->rn, RAX, w); if (a != RAX) fx_mov_rr(f, RAX, a, w);
    if (!w) fn_zext32(f, RAX);
    int b = fn_op_g(f, d->rm, RCX, 0); if (b != RCX) fx_mov_rr(f, RCX, b, 0);
    static const int ext[4] = {4, 5, 7, 1};
    int sub = d->sub - 8;
    fx_shift_cl(f, ext[sub], RAX, w);
    fn_wg(f, d->rd, RAX, w);
}

static void fn_emit_div(FN *f, FInsn *d) {
    fn_flag_clobber(f);
    int w = d->sf, sg = d->sub;
    int a = fn_op_g(f, d->rn, RAX, w); if (a != RAX) fx_mov_rr(f, RAX, a, w);
    int b = fn_op_g(f, d->rm, RCX, w); if (b != RCX) fx_mov_rr(f, RCX, b, w);
    if (!w) { fn_zext32(f, RAX); fn_zext32(f, RCX); }
    fx_test_rr(f, RCX, RCX, w);
    uint32_t jzero = fx_jcc(f, CC_E);
    if (sg) {
        fx_alu_ri(f, 7, RCX, -1, w);
        uint32_t jnormal = fx_jcc(f, CC_NE);
        fx_unary(f, 3, RAX, w);               // divisor == -1: -dividend (INT_MIN wraps to itself)
        uint32_t jdone1 = fx_jmp(f);
        fx_patch(f, jnormal, fxoff(f));
        fx_cdq(f, w);
        fx_unary(f, 7, RCX, w);               // idiv rcx/ecx
        uint32_t jdone2 = fx_jmp(f);
        fx_patch(f, jzero, fxoff(f));
        fx_mov_ri_nf(f, RAX, 0);
        fx_patch(f, jdone1, fxoff(f)); fx_patch(f, jdone2, fxoff(f));
    } else {
        fx_alu_rr(f, 0x31, RDX, RDX, 0);
        fx_unary(f, 6, RCX, w);               // div rcx/ecx
        uint32_t jdone = fx_jmp(f);
        fx_patch(f, jzero, fxoff(f));
        fx_mov_ri_nf(f, RAX, 0);
        fx_patch(f, jdone, fxoff(f));
    }
    fn_wg(f, d->rd, RAX, w);
}

static void fn_emit_ldst_gpr(FN *f, FInsn *d) {
    int is_ld = d->op == FOP_LD, size = d->size, opc = d->opt, sub = d->sub;
    if (sub == 4) {   // register offset
        int base = fn_base_reg(f, d->rn, RAX);
        int idx = -1, sc = d->scale ? size : 0;
        if (d->rm != 31) {
            int opt = d->sh_type;
            int ir = fn_op_g(f, d->rm, RCX, opt == 3 || opt == 7 ? 1 : 0);
            if ((opt == 3 || opt == 7) && ir != RCX) idx = ir;   // value used as-is: address [base+idx] directly
            else {
                if (ir != RCX) fx_mov_rr(f, RCX, ir, opt == 3 || opt == 7 ? 1 : 0);
                if (opt == 6) fx_movsx_rr(f, RCX, RCX, 4, 1);
                idx = RCX;
            }
        }
        FMem m = {(int8_t)base, (int8_t)idx, (uint8_t)sc, 0, true};
        if (is_ld) {
            int h = (d->rd == 31) ? -1 : fn_hg(f, d->rd);
            int dst = (d->rd != 31 && h >= 0) ? h : RDX;
            fn_mem_load(f, size, opc, dst, m);
            if (d->rd != 31 && h < 0) fx_mov_mr(f, fm(R15, GXR(d->rd)), RDX, 1);
        } else {
            int src;
            if (d->rd == 31) { fx_mov_ri_nf(f, RDX, 0); src = RDX; }
            else { int sr = fn_op_g(f, d->rd, RDX, 1); if (sr != RDX) fx_mov_rr(f, RDX, sr, 1); src = RDX; }
            fn_mem_store(f, size, src, m);
        }
        return;
    }
    if (sub == 2 || sub == 3) {   // post / pre index with immediate 9
        fn_base_scratch(f, d->rn, RAX);   // RAX = old base (SP if rn==31)
        if (sub == 3) fx_lea(f, RAX, fm(RAX, d->imm), 1);   // pre: EA = old + imm
        FMem m = {(int8_t)RAX, -1, 0, 0, true};
        if (is_ld) {
            int h = (d->rd == 31) ? -1 : fn_hg(f, d->rd);
            int dst = (d->rd != 31 && h >= 0) ? h : RDX;
            fn_mem_load(f, size, opc, dst, m);
            if (d->rd != 31 && h < 0) fx_mov_mr(f, fm(R15, GXR(d->rd)), RDX, 1);
        } else {
            int src;
            if (d->rd == 31) { fx_mov_ri_nf(f, RDX, 0); src = RDX; }
            else { int sr = fn_op_g(f, d->rd, RDX, 1); if (sr != RDX) fx_mov_rr(f, RDX, sr, 1); src = RDX; }
            fn_mem_store(f, size, src, m);
        }
        if (sub == 2) fx_lea(f, RAX, fm(RAX, d->imm), 1);   // post: EA was old base; new base = old + imm
        if (d->rn == 31) fx_mov_mr(f, fm(R15, GSP), RAX, 1); else fn_wg(f, d->rn, RAX, 1);
        return;
    }
    // unsigned immediate (sub 0) or unscaled (sub 1): no writeback
    int base = fn_base_reg(f, d->rn, RAX);
    FMem m = {(int8_t)base, -1, 0, d->imm, true};
    if (is_ld) {
        int h = (d->rd == 31) ? -1 : fn_hg(f, d->rd);
        int dst = (d->rd != 31 && h >= 0) ? h : RDX;
        fn_mem_load(f, size, opc, dst, m);
        if (d->rd != 31 && h < 0) fx_mov_mr(f, fm(R15, GXR(d->rd)), RDX, 1);
    } else {
        int src;
        if (d->rd == 31) { fx_mov_ri_nf(f, RDX, 0); src = RDX; }
        else { int sr = fn_op_g(f, d->rd, RDX, 1); if (sr != RDX) fx_mov_rr(f, RDX, sr, 1); src = RDX; }
        fn_mem_store(f, size, src, m);
    }
}

static void fn_emit_ldp_stp(FN *f, FInsn *d) {
    int is_ld = d->op == FOP_LDP, esz = (d->opt == 2) ? 8 : 4, eszlog = (d->opt == 2) ? 3 : 2;
    bool wb = (d->sub == 1 || d->sub == 3);
    int32_t disp = (d->sub == 2) ? d->imm : 0;
    fn_base_scratch(f, d->rn, RAX);   // RAX = old base (SP when rn == 31)
    if (d->sub == 3) fx_lea(f, RAX, fm(RAX, d->imm), 1);   // pre-index: EA = new base
    FMem mm[2] = {{(int8_t)RAX, -1, 0, disp, true}, {(int8_t)RAX, -1, 0, disp + esz, true}};
    int rt[2] = {d->rd, d->rt2};
    if (is_ld) {
        // both loads complete before any destination is written: a fault on the second leaves the registers untouched
        fn_mem_load(f, eszlog, d->opt == 1 ? 2 : 1, RCX, mm[0]);
        fn_mem_load(f, eszlog, d->opt == 1 ? 2 : 1, RDX, mm[1]);
        fn_wg(f, rt[0], RCX, 1);
        fn_wg(f, rt[1], RDX, 1);
    } else {
        for (int k = 0; k < 2; k++) {
            if (rt[k] == 31) fx_mov_ri_nf(f, RDX, 0);
            else { int sr = fn_op_g(f, rt[k], RDX, 1); if (sr != RDX) fx_mov_rr(f, RDX, sr, 1); }
            fn_mem_store(f, eszlog, RDX, mm[k]);
        }
    }
    if (wb) {
        if (d->sub == 1) fx_lea(f, RAX, fm(RAX, d->imm), 1);   // post-index: new base = old + imm
        fn_wsp(f, d->rn, RAX, 1);                             // writeback wins over a loaded Rt == Rn (interpreter order)
    }
}

static void fn_emit_ldr_lit(FN *f, FInsn *d) {
    fx_mov_ri_nf(f, RAX, d->target);
    FMem m = {(int8_t)RAX, -1, 0, 0, true};
    int h = (d->rd == 31) ? -1 : fn_hg(f, d->rd);
    int dst = (d->rd != 31 && h >= 0) ? h : RDX;
    if (d->opt == 0) fn_mem_load(f, 2, 1, dst, m);
    else if (d->opt == 1) fn_mem_load(f, 3, 1, dst, m);
    else fn_mem_load(f, 2, 2, dst, m);
    if (d->rd != 31 && h < 0) fx_mov_mr(f, fm(R15, GXR(d->rd)), RDX, 1);
}

// ---- FP and NEON emitters (defined below; outside the GPR subset they return false when not handled)
static void fn_emit_fp(FN *f, const FInsn *d);
static void fn_emit_gpr(FN *f, const FInsn *d) {
    switch (d->op) {
    case FOP_NOP: case FOP_FENCE: break;
    case FOP_MOVW: fn_emit_movw(f, d); break;
    case FOP_MOVK: fn_emit_movk(f, d); break;
    case FOP_ADR: fn_emit_adr(f, d); break;
    case FOP_ADDSUB_IMM: fn_emit_addsub_imm(f, d); break;
    case FOP_ADDSUB_REG: fn_emit_addsub_reg(f, d, false); break;
    case FOP_ADDSUB_EXT: fn_emit_addsub_reg(f, d, true); break;
    case FOP_LOGIC_IMM: fn_emit_logic_imm(f, d); break;
    case FOP_LOGIC_REG: fn_emit_logic_reg(f, d); break;
    case FOP_BITFIELD: fn_emit_bitfield(f, d); break;
    case FOP_EXTR: fn_emit_extr(f, d); break;
    case FOP_CSEL: fn_emit_csel(f, d); break;
    case FOP_ADC: fn_emit_adc(f, d); break;
    case FOP_CCMP: fn_emit_ccmp(f, d); break;
    case FOP_DP3: fn_emit_dp3(f, d); break;
    case FOP_SHIFTV: fn_emit_shiftv(f, d); break;
    case FOP_DIV: fn_emit_div(f, d); break;
    case FOP_LD: case FOP_ST: fn_emit_ldst_gpr(f, d); break;
    case FOP_LDP: case FOP_STP: fn_emit_ldp_stp(f, d); break;
    case FOP_LDR_LIT: fn_emit_ldr_lit(f, d); break;
    default: break;
    }
}
// ---- whole-function CFG, liveness, allocation and emission
#define FN_MAX_INSNS 16384
#define FN_MAX_BLKS 1024
static FInsn g_fn_ins[FN_MAX_INSNS];
static FBlock g_fn_blk[FN_MAX_BLKS];
static uint8_t g_fn_buf[4 << 20];

typedef struct FnSite { uint8_t *at; uint64_t pc; int8_t base, idx; uint8_t scale; int32_t disp; } FnSite;
typedef struct FnRegion { uint8_t *code; uint32_t len; uint64_t entry; int8_t gmap[32], vmap[32]; FnSite *sites; int nsites; } FnRegion;
typedef struct FnComp { uint64_t lo, hi; int nblk; uint64_t *pcs; uint8_t **colds; uint32_t *exitoffs; } FnComp;
static FnRegion *g_fn_regions; static int g_fn_nreg, g_fn_capreg;
static FnComp **g_fn_comps; static int g_fn_ncomp, g_fn_capcomp;
static uint64_t g_fn_done[512]; static int g_fn_ndone;

static const FnRegion *jitfn_region_of(uint64_t host_rip) {
    for (int i = 0; i < g_fn_nreg; i++) { const FnRegion *r = &g_fn_regions[i]; if (host_rip >= (uint64_t)r->code && host_rip < (uint64_t)r->code + r->len) return r; }
    return NULL;
}

static int fn_blk_find(FN *f, uint64_t pc) { for (int k = 0; k < f->nblk; k++) if (f->blk[k].start_pc == pc) return k; return -1; }
static bool fn_get_blk(FN *f, uint64_t pc, int *work, int *nw, int *out) {
    int k = fn_blk_find(f, pc);
    if (k >= 0) { *out = k; return true; }
    if (f->nblk >= FN_MAX_BLKS) return false;
    k = f->nblk++; memset(&f->blk[k], 0, sizeof(FBlock)); f->blk[k].start_pc = pc; work[(*nw)++] = k; *out = k; return true;
}
static bool fn_push(FN *f, FBlock *b, const FInsn *d) {
    if (f->ins_used >= FN_MAX_INSNS) return false;
    if (b->nins == 0) b->first = f->ins_used;
    g_fn_ins[f->ins_used++] = *d; b->nins++; return true;
}
static void fn_edge(FBlock *b, uint64_t pc, int internal, bool ext) {
    if (b->nsucc >= 2) return;
    int e = b->nsucc++;
    b->succ[e] = internal; b->succ_pc[e] = pc; b->succ_ext[e] = (uint8_t)ext;
}
static bool fn_build(FN *f, uint64_t entry, uint64_t end, uint64_t want_pc) {
    static int work[FN_MAX_BLKS]; int nw = 0, e0;
    f->nblk = 0; f->ins_used = 0;
    if (!fn_get_blk(f, entry, work, &nw, &e0)) return false;
    for (int head = 0; head < nw; head++) {
        int bi = work[head]; FBlock *b = &f->blk[bi]; uint64_t cur = b->start_pc;
        for (;;) {
            if (cur < entry || cur >= end || (cur & 3)) return false;
            if (cur == want_pc && cur != b->start_pc && (cur & 3) == 0) {
                FInsn br; memset(&br, 0, sizeof br); br.pc = cur; br.op = FOP_B; br.target = want_pc;
                if (!fn_push(f, b, &br)) return false;
                b->term = FOP_B;
                int t; if (!fn_get_blk(f, want_pc, work, &nw, &t)) return false;
                fn_edge(b, want_pc, t, false);
                break;
            }
            uint32_t w; memcpy(&w, (const void *)cur, 4);
            FInsn d;
            if (!fn_decode(&d, w, cur)) {
                b->term = FOP_UNSUP; b->unsup_pc = cur;
                if (cur + 4 < end) { int c; if (!fn_get_blk(f, cur + 4, work, &nw, &c)) return false; }
                break;
            }
            if (d.op == FOP_B || d.op == FOP_BL || d.op == FOP_BCOND || d.op == FOP_CBZ || d.op == FOP_TBZ || d.op == FOP_BR || d.op == FOP_BLR || d.op == FOP_RET) {
                if (!fn_push(f, b, &d)) return false;
                b->term = (uint8_t)d.op;
                if (d.op == FOP_B) {
                    if (d.target >= entry && d.target < end && (d.target & 3) == 0) { int t; if (!fn_get_blk(f, d.target, work, &nw, &t)) return false; fn_edge(b, d.target, t, false); }
                    else fn_edge(b, d.target, -1, true);
                } else if (d.op == FOP_BL || d.op == FOP_BLR) {
                    if (d.op == FOP_BL && d.target == entry && cur + 4 < end && (cur + 4 & 3) == 0) {
                        // BL to this function's own entry: emit a direct host call; control returns to cur+4
                        int t; if (!fn_get_blk(f, cur + 4, work, &nw, &t)) return false;
                        fn_edge(b, cur + 4, t, false);
                        f->has_direct = 1;
                    } else if (d.target >= entry && d.target < end && (d.target & 3) == 0) f->has_rec_call = 1;
                    if (cur + 4 < end) { int c; if (!fn_get_blk(f, cur + 4, work, &nw, &c)) return false; }
                } else if (d.op == FOP_BCOND || d.op == FOP_CBZ || d.op == FOP_TBZ) {
                    uint64_t tgt = d.target, fall = cur + 4;
                    if (tgt >= entry && tgt < end && (tgt & 3) == 0) { int t; if (!fn_get_blk(f, tgt, work, &nw, &t)) return false; fn_edge(b, tgt, t, false); }
                    else fn_edge(b, tgt, -1, true);
                    if (fall < end && (fall & 3) == 0) { int t; if (!fn_get_blk(f, fall, work, &nw, &t)) return false; fn_edge(b, fall, t, false); }
                    else fn_edge(b, fall, -1, true);
                }
                break;
            }
            if (!fn_push(f, b, &d)) return false;
            cur += 4;
        }
        if (b->term == 0) b->unsup_pc = cur;
    }
    return true;
}

static void fn_liveness(FN *f) {
    for (int i = 0; i < f->nblk; i++) {
        FBlock *b = &f->blk[i];
        b->use_g = b->def_g = b->live_g_in = b->live_g_out = 0;
        b->use_v = b->def_v = b->live_v_in = b->live_v_out = 0;
        b->use_fl = b->def_fl = b->live_fl_in = b->live_fl_out = 0;
        for (int k = 0; k < b->nins; k++) {
            FInsn *d = &g_fn_ins[b->first + k]; uint32_t gu, gd, vu, vd; fn_rw(d, &gu, &gd, &vu, &vd);
            b->use_g |= (uint64_t)gu & ~b->def_g; b->def_g |= gd;
            b->use_v |= vu & ~b->def_v; b->def_v |= vd;
            if (d->use_fl && !b->def_fl) b->use_fl = 1;
            if (d->def_fl) b->def_fl = 1;
        }
    }
    for (int it = 0; it < 2048; it++) {
        bool changed = false;
        for (int i = 0; i < f->nblk; i++) {
            FBlock *b = &f->blk[i];
            uint64_t lo = 0; uint32_t lv = 0; int lf = 0;
            for (int e = 0; e < b->nsucc; e++) {
                if (b->succ_ext[e]) continue;
                FBlock *s = &f->blk[b->succ[e]]; lo |= s->live_g_in; lv |= s->live_v_in; lf |= s->live_fl_in;
            }
            uint64_t li = b->use_g | (lo & ~b->def_g);
            uint32_t lvi = b->use_v | (lv & ~b->def_v);
            int lfi = b->use_fl | (lf & !b->def_fl);
            if (lo != b->live_g_out || li != b->live_g_in || lv != b->live_v_out || lvi != b->live_v_in || lf != b->live_fl_out || lfi != b->live_fl_in) {
                b->live_g_out = lo; b->live_g_in = li; b->live_v_out = lv; b->live_v_in = lvi; b->live_fl_out = (uint8_t)lf; b->live_fl_in = (uint8_t)lfi; changed = true;
            }
        }
        if (!changed) break;
    }
    for (int i = 0; i < f->nblk; i++) {
        FBlock *b = &f->blk[i]; int live = b->live_fl_out;
        for (int k = b->nins - 1; k >= 0; k--) {
            FInsn *d = &g_fn_ins[b->first + k];
            d->fl_live_after = (uint8_t)live;
            int before = d->use_fl ? 1 : (d->def_fl ? 0 : live);
            live = before;
        }
    }
}

static void fn_mat_all(FN *f) { if (f->flagkind) { fx_flags_mem(f); f->flagkind = 0; } }
static int fn_lit16(FN *f, uint64_t lo, uint64_t hi) {
    for (int i = 0; i < f->nlit; i++) if (f->lit_lo[i] == lo && f->lit_hi[i] == hi) return i;
    if (f->nlit >= 120) { f->err = true; return 0; }
    int i = f->nlit++; f->lit_lo[i] = lo; f->lit_hi[i] = hi; return i;
}
static int fn_lit8(FN *f, uint64_t lo) { return fn_lit16(f, lo, 0); }
static FMem fn_litm(int id) { FMem m = {-2, (int8_t)id, 0, 0, false}; return m; }
static void fn_exit_const(FN *f, uint64_t pc) {
    fn_mat_all(f);
    fx_mov_ri_nf(f, FN_S0, pc);
    fx_mov_mr(f, fm(R15, GPC), FN_S0, 1);
    uint32_t at = fx_jmp(f);
    fx_fixfn(f, at, 2, 0, 0);
}
static void fx_jmp_blk(FN *f, int blk) { uint32_t at = fx_jmp(f); fx_fixfn(f, at, 0, blk, 0); }
static void fx_jcc_blk(FN *f, int cc, int blk) { uint32_t at = fx_jcc(f, cc); fx_fixfn(f, at, 0, blk, 0); }
static void fn_edge_jmp(FN *f, FBlock *b, int e, int next_bi) {
    if (b->succ_ext[e]) { fn_exit_const(f, b->succ_pc[e]); return; }
    if (b->succ[e] == next_bi) return;
    fx_jmp_blk(f, b->succ[e]);
}
static void fn_edge_jcc(FN *f, int cc, FBlock *b, int e) {
    if (!b->succ_ext[e]) fx_jcc_blk(f, cc, b->succ[e]);
    else {
        uint32_t skip = fx_jcc(f, cc ^ 1);
        fn_exit_const(f, b->succ_pc[e]);
        fx_patch(f, skip, fxoff(f));
    }
}
static void fn_exit_dyn(FN *f) { uint32_t at = fx_jmp(f); fx_fixfn(f, at, 2, 0, 0); }

static void fn_emit_term(FN *f, int bi, FInsn *d, int next_bi) {
    FBlock *b = &f->blk[bi];
    switch (d->op) {
    case FOP_B:
        if (b->live_fl_out) fn_mat_all(f);
        fn_edge_jmp(f, b, 0, next_bi);
        f->flagkind = 0;
        break;
    case FOP_BL:
        fn_mat_all(f);
        fx_mov_ri_nf(f, FN_S1, d->pc + 4); fn_wg(f, 30, FN_S1, 1);
        if (f->has_direct && d->target == f->fn_pc) {
            // Direct self-call: same gmap on both sides, so the caller's registers are the callee's incoming
            // state - no exit, no struct round-trip. Push a sentinel, call the entry block's body, pop it;
            // a RET inside the chain sees the sentinel and returns through the host stack. Too-deep host
            // stacks fall back to the usual exit (the dispatcher keeps running deep guest recursion).
            fxe1(f, 0x48); fxe1(f, 0x8D); fxe1(f, 0x44); fxe1(f, 0x24); fxe1(f, 0xE8);      // lea rax, [rsp-24]
            fx_rex(f, 1, 0, -1, R15, 0); fxe1(f, 0x3B); fx_modrm_m(f, 0, fm(R15, GHLIM));    // cmp rax, [r15+hlim]
            uint32_t jf = fx_jcc(f, CC_A);
            fn_exit_const(f, d->target);
            fx_patch(f, jf, fxoff(f));
            fx_mov_ri_nf(f, RCX, FN_DMAGIC);
            fxe1(f, 0x51);                                                                   // push rcx
            fxe1(f, 0xE8); { uint32_t at = fxoff(f); fxe4(f, 0); fx_fixfn(f, at, 3, f->entry_bi, 0); }   // call body
            fxe1(f, 0x48); fxe1(f, 0x83); fxe1(f, 0xC4); fxe1(f, 0x08);                      // add rsp, 8
            fn_edge_jmp(f, b, 0, next_bi);
            f->flagkind = 0;
            break;
        }
        fn_exit_const(f, d->target);
        break;
    case FOP_BLR:
        fn_mat_all(f);
        { int t = fn_op_g(f, d->rn, RAX, 1); if (t != RAX) fx_mov_rr(f, RAX, t, 1); }
        fx_mov_ri_nf(f, FN_S1, d->pc + 4); fn_wg(f, 30, FN_S1, 1);
        fx_mov_mr(f, fm(R15, GPC), RAX, 1);
        fn_exit_dyn(f);
        break;
    case FOP_BR: case FOP_RET:
        fn_mat_all(f);
        if (d->op == FOP_RET && f->has_direct) {
            // Inside a direct self-call chain the frame below holds the caller's sentinel: return through
            // the host stack. Anywhere else (dispatcher entry, resumed after an exit) take the usual exit.
            fx_mov_ri_nf(f, RCX, FN_DMAGIC);
            fxe1(f, 0x48); fxe1(f, 0x39); fxe1(f, 0x4C); fxe1(f, 0x24); fxe1(f, 0x08);       // cmp [rsp+8], rcx
            uint32_t jn = fx_jcc(f, CC_NE);
            fxe1(f, 0xC3);                                                                   // ret
            fx_patch(f, jn, fxoff(f));
        }
        { int t = fn_op_g(f, d->rn, RAX, 1); if (t != RAX) fx_mov_rr(f, RAX, t, 1); }
        fx_mov_mr(f, fm(R15, GPC), RAX, 1);
        fn_exit_dyn(f);
        break;
    case FOP_BCOND: {
        bool xe = (b->nsucc > 0 && b->succ_ext[0]) || (b->nsucc > 1 && b->succ_ext[1]);
        if ((b->live_fl_out || xe) && f->flagkind && f->pend_live) {
            int k = f->flagkind; fx_flags_mem(f);
            if (k == 4) f->flagkind = 0;
            f->pend_live = 0;
        }
        int cc = fn_cond_cc(f, d->cond);
        f->flagkind = 0;
        if (cc == CC_ALWAYS) { fn_edge_jmp(f, b, 0, next_bi); break; }
        if (cc == CC_NEVER) { fn_edge_jmp(f, b, 1, next_bi); break; }
        fn_edge_jcc(f, cc, b, 0);
        fn_edge_jmp(f, b, 1, next_bi);
        break;
    }
    case FOP_CBZ: {
        bool xe = (b->nsucc > 0 && b->succ_ext[0]) || (b->nsucc > 1 && b->succ_ext[1]);
        if ((b->live_fl_out || xe) && f->flagkind) { fx_flags_mem(f); }
        f->flagkind = 0;
        int v = fn_op_g(f, d->rd, RAX, d->sf ? 1 : 0);
        fx_test_rr(f, v, v, d->sf ? 1 : 0);
        fn_edge_jcc(f, d->cond ? CC_NE : CC_E, b, 0);
        fn_edge_jmp(f, b, 1, next_bi);
        break;
    }
    case FOP_TBZ: {
        bool xe = (b->nsucc > 0 && b->succ_ext[0]) || (b->nsucc > 1 && b->succ_ext[1]);
        if ((b->live_fl_out || xe) && f->flagkind) { fx_flags_mem(f); }
        f->flagkind = 0;
        int v = fn_op_g(f, d->rd, RAX, 1);
        fx_bt_ri(f, v, d->imm);
        fn_edge_jcc(f, d->cond ? CC_B : CC_AE, b, 0);
        fn_edge_jmp(f, b, 1, next_bi);
        break;
    }
    default: break;
    }
}


// ---- FP / NEON support for the whole-function compiler
// Host xmm use: xmm0..13 = guest vector register colours (vmap), xmm14/15 = scratch (FV0, FV1).
#define FV0 14
#define FV1 15
static inline void fn_vbit(uint32_t *m, int r) { if (r >= 0 && r < 32) *m |= 1u << r; }

// VEX 3-byte (or 2-byte when possible) prefix: map 1=0F 2=0F38 3=0F3A; pp 0=none 1=66 2=F3 3=F2;
// reg = ModRM.reg, vvvv = VEX.vvvv, base = ModRM.rm/base register (or <0), idx = SIB index (or <0).
static void fx_vexp(FN *f, int map, int pp, int W, int reg, int vvvv, int base, int idx) {
    int R = (reg >> 3) & 1, X = (idx >= 0 && ((idx >> 3) & 1)) ? 1 : 0, B = (base >= 0 && ((base >> 3) & 1)) ? 1 : 0;
    if (map == 1 && !W && !X && !B) {
        fxe1(f, 0xC5);
        fxe1(f, (uint8_t)((((R ^ 1) & 1) << 7) | (((vvvv ^ 15) & 15) << 3) | (pp & 3)));
    } else {
        fxe1(f, 0xC4);
        fxe1(f, (uint8_t)((((R ^ 1) & 1) << 7) | (((X ^ 1) & 1) << 6) | (((B ^ 1) & 1) << 5) | (map & 31)));
        fxe1(f, (uint8_t)((W ? 0x80 : 0) | (((vvvv ^ 15) & 15) << 3) | (pp & 3)));
    }
}
static void fx_vex_rr(FN *f, int map, int pp, int W, uint8_t opc, int reg, int vvvv, int rm) {
    fx_vexp(f, map, pp, W, reg, vvvv, rm, -1); fxe1(f, opc); fx_modrm_r(f, reg, rm);
}
static void fx_vex_rm(FN *f, int map, int pp, int W, uint8_t opc, int reg, int vvvv, FMem m) {
    int base = (m.base == -2) ? -1 : m.base;
    int idx = (m.base == -2) ? -1 : m.idx;
    fx_vexp(f, map, pp, W, reg, vvvv, base, idx); fxe1(f, opc); fx_modrm_m(f, reg, m);
}
static void fx_vex_rri(FN *f, int map, int pp, int W, uint8_t opc, int reg, int vvvv, int rm, uint8_t imm) {
    fx_vex_rr(f, map, pp, W, opc, reg, vvvv, rm); fxe1(f, imm);
}
static void fx_vex_rmi(FN *f, int map, int pp, int W, uint8_t opc, int reg, int vvvv, FMem m, uint8_t imm) {
    fx_vex_rm(f, map, pp, W, opc, reg, vvvv, m); fxe1(f, imm);
}
// VEX group shift by immediate (VEX.vvvv = destination, ModRM.reg = opcode extension, rm = source register)
static void fx_vshift_i(FN *f, uint8_t opc, int ext, int dst, int src, uint8_t imm) {
    fx_vexp(f, 1, 1, 0, ext, dst, src, -1);
    fxe1(f, opc); fx_modrm_r(f, ext, src); fxe1(f, imm);
}

static void fn_vldq_guest(FN *f, int xr, int v) {
    fx_vex_rm(f, 1, 2, 0, 0x6F, xr, 0, fm(R15, GVR(v)));   // vmovdqu xmm, [r15+GVR(v)]
}
static void fn_vstq_guest(FN *f, int v, int xr) {
    fx_vex_rm(f, 1, 2, 0, 0x7F, xr, 0, fm(R15, GVR(v)));   // vmovdqu [r15+GVR(v)], xmm
}
static void fn_vmov(FN *f, int dst, int src) {
    if (dst != src) fx_vex_rr(f, 1, 1, 0, 0x6F, dst, 0, src);   // vmovdqa
}
static int fn_vld(FN *f, int v, int sc) {
    int h = f->vmap[v];
    if (h >= 0) return h;
    fn_vldq_guest(f, sc, v);
    return sc;
}
static int fn_vdst(FN *f, int v, int sc) { int h = f->vmap[v]; return h >= 0 ? h : sc; }
static void fn_vcopy_from_guest(FN *f, int xr, int v) {
    int h = f->vmap[v];
    if (h >= 0) fn_vmov(f, xr, h); else fn_vldq_guest(f, xr, v);
}
static void fn_vstore(FN *f, int v, int xr) {
    int h = f->vmap[v];
    if (h >= 0) { if (h != xr) fn_vmov(f, h, xr); }
    else fn_vstq_guest(f, v, xr);
}
static void fn_vzero_hi(FN *f, int xr) { fx_vex_rr(f, 1, 2, 0, 0x7E, xr, 0, xr); }   // vmovq xr, xr (clears high 64 bits)
static int fn_vs_get(FN *f, int v, int sc, int dbl) {   // low scalar lane in xmm (upper cleared when loaded from memory)
    int h = f->vmap[v];
    if (h >= 0) return h;
    fx_vex_rm(f, 1, dbl ? 3 : 2, 0, 0x10, sc, 0, fm(R15, GVR(v)));   // vmovsd/ss xmm, [r15+GVR(v)]
    return sc;
}
static int g_fn_vclear = 0;   // 0 (default): skip the upper-64 zeroing after scalar FP ops. The whole-function compiler targets
                              // compute kernels whose scalar FP results are consumed lane-0 only, and compiled code treats the
                              // upper half of an FP register as unconstrained after a scalar op, so the vmovq is dead weight on
                              // the hot path. REBAR_FN_VCLEAR=1 restores the strict per-op upper clear (matches the interpreter).
static void fn_vclear(FN *f, int x, int dbl) {
    if (!g_fn_vclear) return;
    if (dbl) fn_vzero_hi(f, x);
    else { int id = fn_lit16(f, 0xffffffffull, 0); fx_vex_rm(f, 1, 1, 0, 0xDB, x, x, fn_litm(id)); }   // vpand x, x, [0xffffffff]
}
// scalar result in x: replace a NaN with the ARM default NaN (0x7ff8... / 0x7fc00000), unless fast mode
static void fn_vcanon(FN *f, int x, int dbl) {
    if (g_scalar_nan_fast) return;
    fn_flag_clobber(f);
    fx_vex_rr(f, 1, dbl ? 1 : 0, 0, 0x2E, x, 0, x);   // vucomis[ds] x, x
    uint32_t jnp = fx_jcc(f, CC_NP);
    fx_mov_ri_nf(f, RAX, dbl ? 0x7ff8000000000000ull : 0x000000007fc00000ull);
    fx_vex_rr(f, 1, 1, dbl ? 1 : 0, 0x6E, x, 0, RAX);   // vmovq/vmovd x, rax
    fx_patch(f, jnp, fxoff(f));
}

// ---- decoders
static bool fn_decode_fp(FInsn *d, uint32_t w, uint64_t pc) {
    (void)pc;
    // scalar floating point
    if ((w & 0xff000000) == 0x1f000000) return false;   // FMADD family unsupported for now
    if ((w & 0xff20fc07) == 0x1e202000) {   // FCMP / FCMPE
        int type = B(w, 23, 22); if (type > 1) return false;
        d->op = FOP_FCMP; d->size = (uint8_t)type; d->rn = (uint8_t)B(w, 9, 5); d->rm = (uint8_t)B(w, 20, 16);
        d->opt = (uint8_t)(B(w, 4, 3) & 1); d->def_fl = 1; return true;
    }
    if ((w & 0xff200c00) == 0x1e200800) {   // FP2: FMUL FDIV FADD FSUB
        int type = B(w, 23, 22), op = B(w, 15, 12);
        if (type > 1 || op > 3) return false;
        d->op = FOP_FP2; d->size = (uint8_t)type; d->sub = (uint8_t)op; d->rn = (uint8_t)B(w, 9, 5); d->rm = (uint8_t)B(w, 20, 16); d->rd = (uint8_t)B(w, 4, 0);
        return true;
    }
    if ((w & 0xff207c00) == 0x1e204000) {   // FP1: FMOV FABS FNEG FSQRT FCVT
        int type = B(w, 23, 22), op = B(w, 20, 15);
        if (type > 1) return false;
        bool ok = false;
        if (op <= 3) ok = true;
        else if (op == 4 && type == 1) ok = true;   // FCVT Sd, Dn
        else if (op == 5 && type == 0) ok = true;   // FCVT Dd, Sn
        if (!ok) return false;
        d->op = FOP_FP1; d->size = (uint8_t)type; d->sub = (uint8_t)op; d->rn = (uint8_t)B(w, 9, 5); d->rd = (uint8_t)B(w, 4, 0);
        return true;
    }
    if ((w & 0xff200c00) == 0x1e200c00) return false;   // FCSEL unsupported
    if ((w & 0xff200c00) == 0x1e200400) return false;   // FCCMP unsupported
    if ((w & 0xff201fe0) == 0x1e201000) {   // FMOV (immediate)
        int type = B(w, 23, 22); if (type > 1) return false;
        d->op = FOP_FMOVI; d->size = (uint8_t)type; d->imm = (int32_t)B(w, 20, 13); d->rd = (uint8_t)B(w, 4, 0); return true;
    }
    if ((w & 0x7f20fc00) == 0x1e200000) {   // FMOV GPR<->FPR, SCVTF/UCVTF, FCVTZS/FCVTZU
        int sf = B(w, 31, 31), type = B(w, 23, 22), rmode = B(w, 20, 19), opcode = B(w, 18, 16);
        bool ok = false;
        if ((opcode == 6 || opcode == 7) && type <= 1 && rmode == 0 && sf == type) ok = true;
        else if ((opcode == 2 || opcode == 3) && rmode == 0 && type <= 1) ok = true;
        else if ((opcode == 0 || opcode == 1) && rmode == 3 && type <= 1) ok = true;
        if (!ok) return false;
        d->op = FOP_FPINT; d->sf = (uint8_t)sf; d->size = (uint8_t)type; d->sub = (uint8_t)opcode; d->opt = (uint8_t)rmode;
        d->rn = (uint8_t)B(w, 9, 5); d->rd = (uint8_t)B(w, 4, 0); return true;
    }
    if ((w & 0x7f200000) == 0x1e000000) return false;   // fixed-point conversions unsupported

    // Advance SIMD scalar pairwise: ADDP Dd, Vn.2D (integer add of the two 64-bit lanes)
    if (B(w, 31, 31) == 0 && B(w, 30, 30) == 1 && B(w, 29, 29) == 0 && B(w, 28, 24) == 0x1e &&
        B(w, 11, 10) == 2 && B(w, 21, 17) == 0x18 && B(w, 16, 12) == 27) {
        d->op = FOP_VADDP; d->rn = (uint8_t)B(w, 9, 5); d->rd = (uint8_t)B(w, 4, 0); return true;
    }

    // NEON
    if ((w & 0xbfe09c00) == 0x0e000000) {   // TBL (single register table, Q=1)
        if (B(w, 12, 12) || B(w, 14, 13) != 0 || !B(w, 30, 30)) return false;
        d->op = FOP_VTBL; d->rd = (uint8_t)B(w, 4, 0); d->rn = (uint8_t)B(w, 9, 5); d->rm = (uint8_t)B(w, 20, 16); d->q = 1; return true;
    }
    if ((w & 0x9ff80400) == 0x0f000400) {   // modified immediate (MOVI MVNI ORR BIC FMOV)
        d->op = FOP_VMODIMM; d->rd = (uint8_t)B(w, 4, 0); d->q = (uint8_t)B(w, 30, 30); return true;
    }
    if ((w & 0x9f200400) == 0x0e200400) {   // three same
        int q = B(w, 30, 30), U = B(w, 29, 29), size = B(w, 23, 22), op = B(w, 15, 11);
        bool ok = false;
        if (op == 3) ok = (!U && size <= 2) || (U && size == 0);
        else if (op == 0x10) ok = !(size == 3 && !q);
        else if (op == 0x11 && U) ok = size < 3;
        else if (op == 0x1a && !U) { int sz = B(w, 22, 22); ok = !(sz && !q); }
        else if (op == 0x1b && U && !B(w, 23, 23)) { int sz = B(w, 22, 22); ok = !(sz && !q); }
        else if (op == 0x1f && U && !B(w, 23, 23)) { int sz = B(w, 22, 22); ok = !(sz && !q); }
        if (!ok) return false;
        d->op = FOP_V3; d->rd = (uint8_t)B(w, 4, 0); d->rn = (uint8_t)B(w, 9, 5); d->rm = (uint8_t)B(w, 20, 16);
        d->q = (uint8_t)q; d->N = (uint8_t)U; d->size = (uint8_t)size; d->sub = (uint8_t)op; d->S = (uint8_t)B(w, 23, 23);
        return true;
    }
    if ((w & 0x9fe08400) == 0x0e000400) {   // copy: DUP (element/general), INS (general)
        int q = B(w, 30, 30), op = B(w, 29, 29), imm5 = B(w, 20, 16), imm4 = B(w, 14, 11);
        int sz = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : -1;
        if (sz < 0) return false;
        bool ok = false;
        if (!op && (imm4 == 0 || imm4 == 1)) { if (!(sz == 3 && !q)) ok = true; }
        else if (!op && imm4 == 3) ok = (q && sz >= 2);
        if (!ok) return false;
        d->op = FOP_VCOPY; d->rd = (uint8_t)B(w, 4, 0); d->rn = (uint8_t)B(w, 9, 5); d->q = (uint8_t)q;
        d->size = (uint8_t)sz; d->sub = (uint8_t)op; d->opt = (uint8_t)imm4; d->sh_amt = (uint8_t)imm5; return true;
    }
    if ((w & 0xffe0fc00) == 0x5e000400) {   // scalar DUP element: mov dX, vY[#]
        int imm5 = B(w, 20, 16); int sz = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : -1;
        if (sz < 0) return false;
        d->op = FOP_VDUPEL; d->rd = (uint8_t)B(w, 4, 0); d->rn = (uint8_t)B(w, 9, 5); d->sh_amt = (uint8_t)imm5; d->size = (uint8_t)sz; return true;
    }
    if ((w & 0x9f800400) == 0x0f000400) {   // shifts by immediate (SHL, USHR/SSHR, SSHLL/USHLL)
        int q = B(w, 30, 30), U = B(w, 29, 29), immh = B(w, 22, 19), immhb = B(w, 22, 16), op = B(w, 15, 11);
        if (op == 0x14 && immh && immh < 8) {
            int es = immh >= 4 ? 32 : immh >= 2 ? 16 : 8; int shl = immhb - es;
            if (shl < 0 || shl >= es) return false;
            d->op = FOP_VSHIFT; d->rd = (uint8_t)B(w, 4, 0); d->rn = (uint8_t)B(w, 9, 5); d->q = (uint8_t)q; d->sub = 0x14; return true;
        }
        int es = immh >= 8 ? 64 : immh >= 4 ? 32 : immh >= 2 ? 16 : 8;
        if (op == 0x0a && !U && immh) {
            if (es == 8 || (!q && es == 64)) return false;
            int sh = immhb - es; if (sh < 0 || sh >= es) return false;
            d->op = FOP_VSHIFT; d->rd = (uint8_t)B(w, 4, 0); d->rn = (uint8_t)B(w, 9, 5); d->q = (uint8_t)q; d->sub = 0x0a; return true;
        }
        if (op == 0x00 && immh) {
            if (es == 8) return false;
            if (!U && es == 64) return false;
            int sh = 2 * es - immhb; if (sh < 1 || sh > es) return false;
            d->op = FOP_VSHIFT; d->rd = (uint8_t)B(w, 4, 0); d->rn = (uint8_t)B(w, 9, 5); d->q = (uint8_t)q; d->sub = 0; return true;
        }
        return false;
    }
    if ((w & 0x9f3e0c00) == 0x0e200800) {   // two-register misc: FABS/FNEG
        int q = B(w, 30, 30), U = B(w, 29, 29), size = B(w, 23, 22), op = B(w, 16, 12);
        if (op == 0x0f && size >= 2) {
            int sz = size & 1;
            if (!q && sz) return false;
            d->op = FOP_VPERM; d->rd = (uint8_t)B(w, 4, 0); d->rn = (uint8_t)B(w, 9, 5); d->q = (uint8_t)q; d->N = (uint8_t)U; d->size = (uint8_t)size; return true;
        }
        return false;
    }
    return false;
}

static bool fn_decode_vecmem(FInsn *d, uint32_t w, uint64_t pc) {
    (void)pc;
    // LD4/ST4 etc (multiple structures)
    if ((w & 0xbf200000) == 0x0c000000) {
        int q = B(w, 30, 30), post = B(w, 23, 23), L = B(w, 22, 22), rm = B(w, 20, 16), opcode = B(w, 15, 12), size = B(w, 11, 10);
        if (!(q == 1 && L == 1 && opcode == 0 && size == 0 && !post && rm == 0)) return false;   // LD4 .16B, [Xn]
        d->op = FOP_VLD4; d->rd = (uint8_t)B(w, 4, 0); d->rn = (uint8_t)B(w, 9, 5); d->L = 1; d->q = 1; d->size = 0; return true;
    }
    // SIMD&FP load/store pair
    if (B(w, 29, 27) == 0x5 && !B(w, 25, 25)) {
        int opc = B(w, 31, 30), L = B(w, 22, 22), idx = B(w, 24, 23), rt = B(w, 4, 0), rt2 = B(w, 14, 10), rn = B(w, 9, 5);
        if (opc > 2) return false;
        if (idx == 0) idx = 2;   // LDNP/STNP behave as offset
        int imm = (int32_t)sext(B(w, 21, 15), 7) * (4 << opc);
        d->op = FOP_VLDP; d->rd = (uint8_t)rt; d->rt2 = (uint8_t)rt2; d->rn = (uint8_t)rn; d->L = (uint8_t)L; d->sub = (uint8_t)idx;
        d->size = (uint8_t)opc; d->imm = imm; return true;
    }
    // SIMD&FP load/store single register
    if (B(w, 29, 27) == 0x7 && B(w, 25, 24) <= 1) {
        int size = B(w, 31, 30), opc = B(w, 23, 22), rt = B(w, 4, 0), rn = B(w, 9, 5);
        int q = (opc & 2) != 0, L = opc & 1;
        if (q && size != 0) return false;
        if (!q && (size < 1)) return false;   // only H/S/D and Q supported
        int shift = q ? 4 : size;
        d->op = FOP_VLDST; d->rd = (uint8_t)rt; d->rn = (uint8_t)rn; d->L = (uint8_t)L; d->q = (uint8_t)q; d->size = (uint8_t)size;
        if (B(w, 25, 24) == 1) {
            d->sub = 0; d->imm = B(w, 21, 10) << shift; return true;
        }
        if (B(w, 21, 21)) {
            if (B(w, 11, 10) != 2) return false;
            int opt = B(w, 15, 13); if (opt != 2 && opt != 3 && opt != 6 && opt != 7) return false;
            d->sub = 4; d->rm = (uint8_t)B(w, 20, 16); d->sh_type = (uint8_t)opt; d->scale = (uint8_t)B(w, 12, 12); return true;
        }
        int idx = B(w, 11, 10); if (idx == 2) return false;
        d->sub = (uint8_t)(idx == 0 ? 1 : idx == 1 ? 2 : 3);
        d->imm = (int32_t)sext(B(w, 20, 12), 9); return true;
    }
    return false;
}

static void fn_rw_fp(const FInsn *d, uint32_t *gu, uint32_t *gd, uint32_t *vu, uint32_t *vd) {
    if (d->op < FOP_FP2) return;
    switch (d->op) {
    case FOP_FP2: fn_vbit(vu, d->rn); fn_vbit(vu, d->rm); fn_vbit(vd, d->rd); break;
    case FOP_FP1: fn_vbit(vu, d->rn); fn_vbit(vd, d->rd); break;
    case FOP_FCMP: fn_vbit(vu, d->rn); if (!d->opt) fn_vbit(vu, d->rm); break;
    case FOP_FMOVI: fn_vbit(vd, d->rd); break;
    case FOP_FPINT: {
        int opcode = d->sub;
        if (opcode == 6) { fn_vbit(vu, d->rn); fn_bit(gd, d->rd); }
        else if (opcode == 7) { fn_bit(gu, d->rn); fn_vbit(vd, d->rd); }
        else if (opcode == 2 || opcode == 3) { fn_bit(gu, d->rn); fn_vbit(vd, d->rd); }
        else if (opcode == 0 || opcode == 1) { fn_vbit(vu, d->rn); fn_bit(gd, d->rd); }
        break; }
    case FOP_VMODIMM: {
        int cm = B(d->w, 15, 12);
        if ((cm & 9) == 1 || (cm & 13) == 9) fn_vbit(vu, d->rd);
        fn_vbit(vd, d->rd); break; }
    case FOP_V3: {
        int U = d->N, size = d->size, op = d->sub;
        fn_vbit(vu, d->rn); fn_vbit(vu, d->rm); fn_vbit(vd, d->rd);
        if (op == 3 && U && size >= 1) fn_vbit(vu, d->rd);
        break; }
    case FOP_VSHIFT: fn_vbit(vu, d->rn); fn_vbit(vd, d->rd); break;
    case FOP_VCOPY: {
        int op = d->sub, imm4 = d->opt;
        if (!op && (imm4 == 0 || imm4 == 1)) { if (imm4 == 0) fn_vbit(vu, d->rn); else fn_bit(gu, d->rn); fn_vbit(vd, d->rd); }
        else if (!op && imm4 == 3) { fn_bit(gu, d->rn); fn_vbit(vu, d->rd); fn_vbit(vd, d->rd); }
        break; }
    case FOP_VDUPEL: fn_vbit(vu, d->rn); fn_vbit(vd, d->rd); break;
    case FOP_VTBL: fn_vbit(vu, d->rn); fn_vbit(vu, d->rm); fn_vbit(vd, d->rd); break;
    case FOP_VADDP: fn_vbit(vu, d->rn); fn_vbit(vd, d->rd); break;
    case FOP_VPERM: fn_vbit(vu, d->rn); fn_vbit(vd, d->rd); break;
    case FOP_VLDST:
        fn_bit(gu, d->rn); if (d->rn == 31) *gu |= 1u << 31;
        if (d->sub == 4) fn_bit(gu, d->rm);
        if (d->sub == 2 || d->sub == 3) fn_bit(gd, d->rn);
        if (d->L) fn_vbit(vd, d->rd); else fn_vbit(vu, d->rd);
        break;
    case FOP_VLDP:
        fn_bit(gu, d->rn); if (d->rn == 31) *gu |= 1u << 31;
        if (d->sub == 1 || d->sub == 3) fn_bit(gd, d->rn);
        if (d->L) { fn_vbit(vd, d->rd); fn_vbit(vd, d->rt2); }
        else { fn_vbit(vu, d->rd); fn_vbit(vu, d->rt2); }
        break;
    case FOP_VLD4:
        fn_bit(gu, d->rn); if (d->rn == 31) *gu |= 1u << 31;
        for (int k = 0; k < 4; k++) fn_vbit(vd, (d->rd + k) & 31);
        break;
    default: break;
    }
}

// ---- scalar FP emitters
static void fn_emit_fp2(FN *f, const FInsn *d) {
    int type = d->size, op = d->sub;
    if (type > 1 || op > 3) { f->err = true; return; }
    int dbl = type;
    int dst = fn_vdst(f, d->rd, FV0);
    int a = fn_vs_get(f, d->rn, FV0, dbl);
    if (a != dst && f->vmap[d->rn] < 0 && dst == FV0) { /* impossible: a==FV0==dst */ }
    int hrm = f->vmap[d->rm];
    static const uint8_t opc[4] = {0x59, 0x5E, 0x58, 0x5C};   // FMUL FDIV FADD FSUB
    int pp = dbl ? 3 : 2;
    if (hrm >= 0) fx_vex_rr(f, 1, pp, 0, opc[op], dst, a, hrm);
    else fx_vex_rm(f, 1, pp, 0, opc[op], dst, a, fm(R15, GVR(d->rm)));
    fn_vclear(f, dst, dbl);
    fn_vcanon(f, dst, dbl);
    if (f->vmap[d->rd] < 0) fn_vstq_guest(f, d->rd, dst);
}

static void fn_emit_fp1(FN *f, const FInsn *d) {
    int type = d->size, op = d->sub;
    if (type > 1) { f->err = true; return; }
    int dbl = type;
    int rd = d->rd, rn = d->rn;
    int dst = fn_vdst(f, rd, FV0);
    if (op == 0) {   // FMOV scalar
        if (dbl) {
            int src = fn_vs_get(f, rn, FV1, 1);
            fx_vex_rr(f, 1, 2, 0, 0x7E, dst, 0, src);   // vmovq dst, src (zeroes upper 64)
        } else {
            int src = fn_vs_get(f, rn, FV1, 0);
            if (src != dst) fn_vmov(f, dst, src);
            int id = fn_lit16(f, 0xffffffffull, 0);
            fx_vex_rm(f, 1, 1, 0, 0xDB, dst, dst, fn_litm(id));
        }
    } else if (op == 1 || op == 2) {   // FABS / FNEG
        uint64_t m = dbl ? (op == 1 ? 0x7fffffffffffffffull : 0x8000000000000000ull)
                         : (op == 1 ? 0x7fffffffull : 0x80000000ull);
        int id = fn_lit16(f, m, 0);
        int src = fn_vs_get(f, rn, FV1, dbl);
        fx_vex_rm(f, 1, 0, 0, op == 1 ? 0x54 : 0x57, dst, src, fn_litm(id));
    } else if (op == 3) {   // FSQRT
        int src = fn_vs_get(f, rn, FV1, dbl);
        fx_vex_rr(f, 1, dbl ? 3 : 2, 0, 0x51, dst, src, src);
        fn_vclear(f, dst, dbl);
        fn_vcanon(f, dst, dbl);
    } else if (op == 4 && type == 1) {   // FCVT Sd, Dn
        int src = fn_vs_get(f, rn, FV1, 1);
        fx_vex_rr(f, 1, 3, 0, 0x5A, dst, src, src);
        fn_vclear(f, dst, 0);
        fn_vcanon(f, dst, 0);
    } else if (op == 5 && type == 0) {   // FCVT Dd, Sn
        int src = fn_vs_get(f, rn, FV1, 0);
        fx_vex_rr(f, 1, 2, 0, 0x5A, dst, src, src);
        fn_vclear(f, dst, 1);
        fn_vcanon(f, dst, 1);
    } else { f->err = true; return; }
    if (f->vmap[rd] < 0) fn_vstq_guest(f, rd, dst);
}

static void fn_emit_fcmp(FN *f, const FInsn *d) {
    int dbl = d->size;
    if (dbl > 1) { f->err = true; return; }
    f->flagkind = 0;
    int a = fn_vs_get(f, d->rn, FV0, dbl);
    int b;
    if (d->opt & 1) {
        fx_vex_rr(f, 1, 0, 0, 0x57, FV1, FV1, FV1);   // vxorps xmm15,xmm15,xmm15
        b = FV1;
    } else b = fn_vs_get(f, d->rm, FV1, dbl);
    fx_vex_rr(f, 1, dbl ? 1 : 0, 0, 0x2E, a, 0, b);
    fn_set_flags(f, 4, d);
}

static void fn_emit_fmovi(FN *f, const FInsn *d) {
    int dbl = d->size;
    if (dbl > 1) { f->err = true; return; }
    uint64_t v = vfp_expand_imm((int)d->imm, dbl ? 8 : 4);
    int dst = fn_vdst(f, d->rd, FV0);
    fx_mov_ri_nf(f, RAX, v);
    fx_vex_rr(f, 1, 1, dbl ? 1 : 0, 0x6E, dst, 0, RAX);
    if (f->vmap[d->rd] < 0) fn_vstq_guest(f, d->rd, dst);
}

static void fn_emit_fpint(FN *f, const FInsn *d) {
    int sf = d->sf, type = d->size, rmode = d->opt, opcode = d->sub;
    int rn = d->rn, rd = d->rd;
    if (opcode == 6 || opcode == 7) {   // FMOV GPR<->FPR
        if (type != sf || rmode != 0 || type > 1) { f->err = true; return; }
        if (opcode == 6) {   // Xd/Wd = Vn
            int h = f->vmap[rn];
            if (h >= 0) fx_vex_rr(f, 1, 1, sf ? 1 : 0, 0x7E, h, 0, RAX);   // vmovq/vmovd rax, xmm(h): reg=xmm source
            else fx_mov_rm(f, RAX, fm(R15, GVR(rn)), sf ? 1 : 0);
            fn_wg(f, rd, RAX, sf ? 1 : 0);
        } else {   // Vd = Xn/Wn
            int src = fn_op_g(f, rn, RAX, sf ? 1 : 0);
            int dst = fn_vdst(f, rd, FV0);
            fx_vex_rr(f, 1, 1, sf ? 1 : 0, 0x6E, dst, 0, src);
            if (f->vmap[rd] < 0) fn_vstq_guest(f, rd, dst);
        }
        return;
    }
    if (opcode == 2 || opcode == 3) {   // SCVTF / UCVTF from GPR
        if (rmode != 0 || type > 1) { f->err = true; return; }
        int uns = opcode == 3, dbl = type;
        int src = fn_op_g(f, rn, RAX, sf ? 1 : 0);
        int dst = fn_vdst(f, rd, FV0);
        fx_vex_rr(f, 1, 0, 0, 0x57, FV1, FV1, FV1);   // zero xmm15 (upper bits source)
        int pp = dbl ? 3 : 2;
        if (uns && sf) {
            fn_flag_clobber(f);
            if (src != RAX) fx_mov_rr(f, RAX, src, 1);
            fx_test_rr(f, RAX, RAX, 1);
            uint32_t jbig = fx_jcc(f, CC_S);
            fx_vex_rr(f, 1, pp, 1, 0x2A, dst, FV1, RAX);
            uint32_t jdone = fx_jmp(f);
            fx_patch(f, jbig, fxoff(f));
            fx_mov_rr(f, RCX, RAX, 1);
            fx_shift_ri(f, 5, RCX, 1, 1);         // rcx = rax >> 1
            fx_alu_ri(f, 4, RAX, 1, 0);           // rax = rax & 1
            fx_alu_rr(f, 0x09, RCX, RAX, 1);      // rcx |= rax (sticky bit)
            fx_vex_rr(f, 1, pp, 1, 0x2A, dst, FV1, RCX);
            fx_vex_rr(f, 1, pp, 0, 0x58, dst, dst, dst);   // add dst, dst, dst
            fx_patch(f, jdone, fxoff(f));
        } else if (uns) {   // !sf unsigned: zero-extend 32 to 64 and convert signed 64
            if (src != RAX) fx_mov_rr(f, RAX, src, 0); else fx_mov_rr(f, RAX, RAX, 0);
            fx_vex_rr(f, 1, pp, 1, 0x2A, dst, FV1, RAX);
        } else {
            fx_vex_rr(f, 1, pp, sf ? 1 : 0, 0x2A, dst, FV1, src);
        }
        if (f->vmap[rd] < 0) fn_vstq_guest(f, rd, dst);
        return;
    }
    if (opcode == 0 || opcode == 1) {   // FCVTZS / FCVTZU to GPR
        if (rmode != 3 || type > 1) { f->err = true; return; }
        int uns = opcode == 1, dbl = type;
        fn_flag_clobber(f);
        int src = fn_vs_get(f, rn, FV0, dbl);
        int pp = dbl ? 3 : 2;
        if (!uns) {
            fx_vex_rr(f, 1, pp, sf ? 1 : 0, 0x2C, RAX, 0, src);   // cvtts2si rax/eax, src
            if (sf) { fx_mov_ri_nf(f, RCX, 0x8000000000000000ull); fx_alu_rr(f, 0x39, RAX, RCX, 1); }
            else fx_alu_ri(f, 7, RAX, (int32_t)0x80000000u, 0);
            uint32_t jrare = fx_jcc(f, CC_E);
            uint32_t jdone = fx_jmp(f);
            fx_patch(f, jrare, fxoff(f));
            fx_vex_rr(f, 1, dbl ? 1 : 0, 0, 0x2E, src, 0, src);   // ucomis src,src
            uint32_t jnotnan = fx_jcc(f, CC_NP);
            fx_alu_rr(f, 0x31, RAX, RAX, sf ? 1 : 0);   // NaN -> 0
            uint32_t jend1 = fx_jmp(f);
            fx_patch(f, jnotnan, fxoff(f));
            fx_vex_rr(f, 1, 0, 0, 0x57, FV1, FV1, FV1);   // zero
            fx_vex_rr(f, 1, dbl ? 1 : 0, 0, 0x2E, src, 0, FV1);   // compare src, 0
            uint32_t jkeep = fx_jcc(f, CC_BE);
            fx_mov_ri_nf(f, RAX, sf ? 0x7fffffffffffffffull : 0x7fffffffull);
            fx_patch(f, jkeep, fxoff(f));
            fx_patch(f, jdone, fxoff(f)); fx_patch(f, jend1, fxoff(f));
            fn_wg(f, rd, RAX, sf ? 1 : 0);
        } else {
            // unsigned: NaN -> 0; <= 0 -> 0; >= limit -> max; else signed convert (split at 2^63 for 64-bit)
            uint64_t lim = dbl ? (sf ? 0x43f0000000000000ull : 0x41f0000000000000ull) : (sf ? 0x5f800000ull : 0x4f800000ull);
            uint64_t thr = dbl ? (sf ? 0x43e0000000000000ull : 0x41e0000000000000ull) : (sf ? 0x5f000000ull : 0x4f000000ull);
            int idlim = fn_lit8(f, lim), idthr = fn_lit8(f, thr);
            // NaN?
            fx_vex_rr(f, 1, dbl ? 1 : 0, 0, 0x2E, src, 0, src);
            uint32_t jnn = fx_jcc(f, CC_NP);
            fx_alu_rr(f, 0x31, RAX, RAX, sf ? 1 : 0);
            uint32_t jend = fx_jmp(f);
            fx_patch(f, jnn, fxoff(f));
            // src <= 0 -> 0
            fx_vex_rr(f, 1, 0, 0, 0x57, FV1, FV1, FV1);
            fx_vex_rr(f, 1, dbl ? 1 : 0, 0, 0x2E, src, 0, FV1);
            uint32_t jgt0 = fx_jcc(f, CC_A);   // CF=0 && ZF=0 => src > 0 (ordered)
            fx_alu_rr(f, 0x31, RAX, RAX, sf ? 1 : 0);
            uint32_t jend2 = fx_jmp(f);
            fx_patch(f, jgt0, fxoff(f));
            // load limit into FV1 (scratch; src is in FV0 or mapped, never FV1? if rn mapped src<=13; if unmapped src=FV0=14; so FV1 free)
            fx_vex_rm(f, 1, dbl ? 3 : 2, 0, 0x10, FV1, 0, fn_litm(idlim));
            fx_vex_rr(f, 1, dbl ? 1 : 0, 0, 0x2E, src, 0, FV1);
            uint32_t jlt = fx_jcc(f, CC_B);    // src < limit
            fx_mov_ri_nf(f, RAX, sf ? 0xffffffffffffffffull : 0xffffffffull);
            uint32_t jend3 = fx_jmp(f);
            fx_patch(f, jlt, fxoff(f));
            if (sf) {
                fx_vex_rm(f, 1, dbl ? 3 : 2, 0, 0x10, FV1, 0, fn_litm(idthr));   // 2^63
                fx_vex_rr(f, 1, dbl ? 1 : 0, 0, 0x2E, src, 0, FV1);
                uint32_t jbig = fx_jcc(f, CC_AE);   // src >= 2^63
                fx_vex_rr(f, 1, pp, 1, 0x2C, RAX, 0, src);
                uint32_t jend4 = fx_jmp(f);
                fx_patch(f, jbig, fxoff(f));
                fx_vex_rr(f, 1, pp, 0, 0x5C, FV1, src, FV1);   // FV1 = src - 2^63
                fx_vex_rr(f, 1, pp, 1, 0x2C, RAX, 0, FV1);
                fx_mov_ri_nf(f, RCX, 0x8000000000000000ull);
                fx_alu_rr(f, 0x01, RAX, RCX, 1);
                fx_patch(f, jend4, fxoff(f));
            } else {
                fx_vex_rr(f, 1, pp, 1, 0x2C, RAX, 0, src);
            }
            fx_patch(f, jend, fxoff(f)); fx_patch(f, jend2, fxoff(f)); fx_patch(f, jend3, fxoff(f));
            fn_wg(f, rd, RAX, sf ? 1 : 0);
        }
        return;
    }
    f->err = true;
}

// ---- NEON emitters
static void fn_modimm_val(uint32_t w, uint64_t *plo, uint64_t *phi, int *porr, int *pinv, int *pq) {
    int Q = B(w, 30, 30), op = B(w, 29, 29), cmode = B(w, 15, 12);
    uint64_t imm8 = (B(w, 18, 16) << 5) | B(w, 9, 5), imm = 0;
    int orr = 0, inv = 0;
    if ((cmode & 9) == 0) { uint64_t v = imm8 << (8 * ((cmode >> 1) & 3)); imm = v | (v << 32); inv = op; }
    else if ((cmode & 9) == 1) { uint64_t v = imm8 << (8 * ((cmode >> 1) & 3)); imm = v | (v << 32); orr = 1; inv = op; }
    else if ((cmode & 13) == 8) { uint64_t v = imm8 << (8 * ((cmode >> 1) & 1)); imm = v | (v << 16) | (v << 32) | (v << 48); inv = op; }
    else if ((cmode & 13) == 9) { uint64_t v = imm8 << (8 * ((cmode >> 1) & 1)); imm = v | (v << 16) | (v << 32) | (v << 48); orr = 1; inv = op; }
    else if ((cmode >> 1) == 6) { uint64_t v = (cmode & 1) ? ((imm8 << 16) | 0xffff) : ((imm8 << 8) | 0xff); imm = v | (v << 32); inv = op; }
    else if (cmode == 14) { if (!op) imm = imm8 * 0x0101010101010101ull; else for (int k = 0; k < 8; k++) if ((imm8 >> k) & 1) imm |= 0xffull << (8 * k); }
    else { if (!op) { uint64_t f = vfp_expand_imm((int)imm8, 4); imm = f | (f << 32); } else imm = vfp_expand_imm((int)imm8, 8); }
    if (!orr && inv) imm = ~imm;
    *plo = imm; *phi = Q ? imm : 0; *porr = orr; *pinv = inv; *pq = Q;
}

static void fn_emit_vmodimm(FN *f, const FInsn *d) {
    uint64_t lo, hi; int orr, inv, q;
    fn_modimm_val(d->w, &lo, &hi, &orr, &inv, &q);
    int rd = d->rd, h = f->vmap[rd];
    if (!orr) {
        int dst = h >= 0 ? h : FV0;
        int id = fn_lit16(f, lo, hi);
        fx_vex_rm(f, 1, 2, 0, 0x6F, dst, 0, fn_litm(id));
        if (h < 0) fn_vstq_guest(f, rd, dst);
        return;
    }
    int dst = h >= 0 ? h : FV0;
    if (h < 0) fn_vldq_guest(f, FV0, rd);
    uint64_t m = inv ? ~lo : lo;
    if (q) {
        int id = fn_lit16(f, m, m);
        fx_vex_rm(f, 1, 1, 0, inv ? 0xDB : 0xEB, dst, dst, fn_litm(id));
    } else {
        int id = fn_lit16(f, m, 0);
        fx_vex_rm(f, 1, 1, 0, inv ? 0xDB : 0xEB, dst, dst, fn_litm(id));
        fn_vzero_hi(f, dst);
    }
    if (h < 0) fn_vstq_guest(f, rd, dst);
}

static void fn_vbinary_dst(FN *f, int rd, int rn, int rm, int map, int pp, uint8_t opc, int *out_dst) {
    int dst = fn_vdst(f, rd, FV0);
    int h1 = f->vmap[rn];
    int src1;
    if (h1 >= 0) src1 = h1;
    else { src1 = (dst == FV0) ? FV0 : FV1; fn_vldq_guest(f, src1, rn); }
    int h2 = f->vmap[rm];
    if (h2 >= 0) fx_vex_rr(f, map, pp, 0, opc, dst, src1, h2);
    else fx_vex_rm(f, map, pp, 0, opc, dst, src1, fm(R15, GVR(rm)));
    *out_dst = dst;
}
static void fn_vbinary(FN *f, int rd, int rn, int rm, int q, int map, int pp, uint8_t opc) {
    int dst;
    fn_vbinary_dst(f, rd, rn, rm, map, pp, opc, &dst);
    if (!q) fn_vzero_hi(f, dst);
    if (f->vmap[rd] < 0) fn_vstq_guest(f, rd, dst);
}
static void fn_nan_fix_vec(FN *f, int dst, int dbl) {
    if (g_nan_batch) return;
    fn_flag_clobber(f);
    int t = FV1;   // dst is mapped (0..13) or FV0 (14), never FV1
    fx_vex_rr(f, 1, dbl ? 1 : 0, 0, 0xC2, t, dst, dst); fxe1(f, 3);   // vcmpps/pd t, dst, dst, 3 (unordered)
    fx_vex_rr(f, 1, dbl ? 1 : 0, 0, 0x50, RAX, 0, t);   // vmovmskps/pd eax, t
    fx_test_rr(f, RAX, RAX, 0);
    uint32_t jok = fx_jcc(f, CC_E);
    uint64_t dn = dbl ? 0x7ff8000000000000ull : 0x7fc000007fc00000ull;
    int id = fn_lit16(f, dn, dn);
    fx_vex_rr(f, 1, 1, 0, 0xDF, dst, t, dst);   // vpandn dst, mask(t), dst  (~mask & dst)
    fx_vex_rm(f, 1, 1, 0, 0xDB, t, t, fn_litm(id));   // vpand t, t, [dnan]
    fx_vex_rr(f, 1, 1, 0, 0xEB, dst, dst, t);   // vpor dst, dst, t
    fx_patch(f, jok, fxoff(f));
}

static void fn_emit_v3(FN *f, const FInsn *d) {
    uint32_t w = d->w;
    int q = B(w, 30, 30), U = B(w, 29, 29), size = B(w, 23, 22), rm = B(w, 20, 16), op = B(w, 15, 11), rn = B(w, 9, 5), rd = B(w, 4, 0);
    if (op == 3) {
        int code = (U << 2) | size;
        if (code == 0) { fn_vbinary(f, rd, rn, rm, q, 1, 1, 0xDB); return; }   // AND
        if (code == 2) { fn_vbinary(f, rd, rn, rm, q, 1, 1, 0xEB); return; }   // ORR
        if (code == 4) { fn_vbinary(f, rd, rn, rm, q, 1, 1, 0xEF); return; }   // EOR
        if (code == 1) { fn_vbinary(f, rd, rm, rn, q, 1, 1, 0xDF); return; }   // BIC: ~Vm & Vn
        if (code == 3 || code == 5 || code == 6 || code == 7) { f->err = true; return; }   // ORN / BSL / BIT / BIF unsupported
        f->err = true; return;
    }
    if (op == 0x10) {
        if (size > 3) { f->err = true; return; }
        static const uint8_t padd[4] = {0xFC, 0xFD, 0xFE, 0xD4}, psub[4] = {0xF8, 0xF9, 0xFA, 0xFB};
        fn_vbinary(f, rd, rn, rm, q, 1, 1, U ? psub[size] : padd[size]);
        return;
    }
    if (op == 0x11 && U && size < 3) {
        static const uint8_t peq[3] = {0x74, 0x75, 0x76};
        fn_vbinary(f, rd, rn, rm, q, 1, 1, peq[size]);
        return;
    }
    if (op >= 0x18) {
        int sz = B(w, 22, 22), hi = B(w, 23, 23);
        bool arith = (!U && op == 0x1a) || (U && op == 0x1b && !hi) || (U && op == 0x1f && !hi);
        if (!arith) { f->err = true; return; }
        if (sz && !q) { f->err = true; return; }
        int opc = op == 0x1a ? (hi ? 0x5C : 0x58) : op == 0x1b ? 0x59 : 0x5E;
        int dst;
        fn_vbinary_dst(f, rd, rn, rm, 1, sz, (uint8_t)opc, &dst);
        fn_nan_fix_vec(f, dst, sz);
        if (!q) fn_vzero_hi(f, dst);
        if (f->vmap[rd] < 0) fn_vstq_guest(f, rd, dst);
        return;
    }
    f->err = true;
}

static void fn_emit_vmisc2(FN *f, const FInsn *d) {   // FABS / FNEG vector
    uint32_t w = d->w;
    int q = B(w, 30, 30), U = B(w, 29, 29), size = B(w, 23, 22), rn = B(w, 9, 5), rd = B(w, 4, 0);
    int sz = size & 1;
    uint64_t m = (sz ? (U ? 0x8000000000000000ull : 0x7fffffffffffffffull)
                     : (U ? 0x8000000080000000ull : 0x7fffffff7fffffffull));
    int id = fn_lit16(f, m, m);
    int dst = fn_vdst(f, rd, FV0);
    int h1 = f->vmap[rn];
    int src = h1 >= 0 ? h1 : FV1;
    if (h1 < 0) fn_vldq_guest(f, FV1, rn);
    fx_vex_rm(f, 1, 0, 0, U ? 0x57 : 0x54, dst, src, fn_litm(id));
    if (!q) fn_vzero_hi(f, dst);
    if (f->vmap[rd] < 0) fn_vstq_guest(f, rd, dst);
}

static void fn_emit_vshift(FN *f, const FInsn *d) {
    uint32_t w = d->w;
    int q = B(w, 30, 30), U = B(w, 29, 29), immh = B(w, 22, 19), immhb = B(w, 22, 16), op = B(w, 15, 11), rn = B(w, 9, 5), rd = B(w, 4, 0);
    int hd = f->vmap[rd];
    int dst = hd >= 0 ? hd : FV0;
    if (op == 0x14 && immh && immh < 8) {   // SSHLL / USHLL (+ "2" forms)
        int es = immh >= 4 ? 32 : immh >= 2 ? 16 : 8;
        int shl = immhb - es;
        int h1 = f->vmap[rn];
        int src = h1 >= 0 ? h1 : FV1;
        if (h1 < 0) fn_vldq_guest(f, FV1, rn);
        if (q) { fx_vshift_i(f, 0x73, 3, dst, src, 8); src = dst; }
        int pmop = U ? (es == 8 ? 0x30 : es == 16 ? 0x33 : 0x35)
                     : (es == 8 ? 0x20 : es == 16 ? 0x23 : 0x25);
        fx_vex_rr(f, 2, 1, 0, (uint8_t)pmop, dst, 0, src);
        if (shl) {
            uint8_t shopc = es == 8 ? 0x71 : es == 16 ? 0x72 : 0x73;
            fx_vshift_i(f, shopc, 6, dst, dst, (uint8_t)shl);
        }
        if (hd < 0) fn_vstq_guest(f, rd, dst);
        return;
    }
    int es = immh >= 8 ? 64 : immh >= 4 ? 32 : immh >= 2 ? 16 : immh >= 1 ? 8 : 0;
    if (!es) { f->err = true; return; }
    if (op == 0x0a && !U) {   // SHL
        int sh = immhb - es;
        int h1 = f->vmap[rn];
        int src = h1 >= 0 ? h1 : FV1;
        if (h1 < 0) fn_vldq_guest(f, FV1, rn);
        if (sh) {
            uint8_t shopc = es == 16 ? 0x71 : es == 32 ? 0x72 : 0x73;
            fx_vshift_i(f, shopc, 6, dst, src, (uint8_t)sh);
        } else if (src != dst) fn_vmov(f, dst, src);
        if (!q) fn_vzero_hi(f, dst);
        if (hd < 0) fn_vstq_guest(f, rd, dst);
        return;
    }
    if (op == 0x00) {   // USHR / SSHR
        int sh = 2 * es - immhb;
        int h1 = f->vmap[rn];
        int src = h1 >= 0 ? h1 : FV1;
        if (h1 < 0) fn_vldq_guest(f, FV1, rn);
        uint8_t shopc = es == 16 ? 0x71 : es == 32 ? 0x72 : 0x73;
        fx_vshift_i(f, shopc, U ? 2 : 4, dst, src, (uint8_t)sh);
        if (!q) fn_vzero_hi(f, dst);
        if (hd < 0) fn_vstq_guest(f, rd, dst);
        return;
    }
    f->err = true;
}

static void fn_gpr_to_rax(FN *f, int rn, int w) {
    int src = fn_op_g(f, rn, RAX, w);
    if (src != RAX) fx_mov_rr(f, RAX, src, w);
    else if (!w) fx_mov_rr(f, RAX, RAX, 0);
}
static void fn_repl64(FN *f, int sz) {
    if (sz == 2) {
        fx_mov_rr(f, RCX, RAX, 1);
        fx_shift_ri(f, 4, RCX, 32, 1);
        fx_alu_rr(f, 0x09, RAX, RCX, 1);
    } else if (sz == 1) {
        fx_movzx_rr(f, RAX, RAX, 2);
        fx_mov_ri_nf(f, RCX, 0x0001000100010001ull);
        fx_imul_rr(f, RAX, RCX, 1);
    } else if (sz == 0) {
        fx_movzx_rr(f, RAX, RAX, 1);
        fx_mov_ri_nf(f, RCX, 0x0101010101010101ull);
        fx_imul_rr(f, RAX, RCX, 1);
    }
}
static void fn_vcopy_mask(uint64_t *plo, uint64_t *phi, int sz, int idx, int q) {
    int esz = 1 << sz; uint64_t lo = 0, hi = 0;
    for (int k = 0; k < 16; k++) {
        uint8_t b;
        if (k < (q ? 16 : 8)) b = (uint8_t)(idx * esz + (k % esz));
        else b = 0x80;
        if (k < 8) lo |= (uint64_t)b << (8 * k); else hi |= (uint64_t)b << (8 * (k - 8));
    }
    *plo = lo; *phi = hi;
}
static void fn_emit_vcopy(FN *f, const FInsn *d) {
    uint32_t w = d->w;
    int q = B(w, 30, 30), op = B(w, 29, 29), imm5 = B(w, 20, 16), imm4 = B(w, 14, 11), rn = B(w, 9, 5), rd = B(w, 4, 0);
    int sz = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : -1;
    if (sz < 0) { f->err = true; return; }
    int esz = 1 << sz, idx = imm5 >> (sz + 1);
    if (!op && imm4 == 0) {   // DUP (element)
        int src = fn_vld(f, rn, FV1);
        int dst = fn_vdst(f, rd, FV0);
        uint64_t lo, hi; fn_vcopy_mask(&lo, &hi, sz, idx, q);
        int id = fn_lit16(f, lo, hi);
        fx_vex_rm(f, 2, 1, 0, 0x00, dst, src, fn_litm(id));
        if (f->vmap[rd] < 0) fn_vstq_guest(f, rd, dst);
        return;
    }
    if (!op && imm4 == 1) {   // DUP (general)
        fn_flag_clobber(f);
        fn_gpr_to_rax(f, rn, sz == 3 ? 1 : 0);
        fn_repl64(f, sz);
        int dst = fn_vdst(f, rd, FV0);
        fx_vex_rr(f, 1, 1, 1, 0x6E, dst, 0, RAX);   // vmovq dst, rax
        if (q) { fx_vex_rri(f, 3, 1, 1, 0x22, dst, dst, RAX, 1); }   // vpinsrq dst,dst,rax,1
        if (f->vmap[rd] < 0) fn_vstq_guest(f, rd, dst);
        return;
    }
    if (!op && imm4 == 3) {   // INS (general)
        if (!q || sz < 2) { f->err = true; return; }
        fn_flag_clobber(f);
        int src = fn_op_g(f, rn, RAX, sz == 3 ? 1 : 0);
        int h = f->vmap[rd];
        if (h < 0) {
            fx_st_sized(f, fm(R15, GVR(rd) + idx * esz), src, esz);
        } else {
            if (sz == 3) fx_vex_rri(f, 3, 1, 1, 0x22, h, h, src, (uint8_t)idx);
            else if (sz == 2) fx_vex_rri(f, 3, 1, 0, 0x22, h, h, src, (uint8_t)idx);
        }
        return;
    }
    f->err = true;
}

static void fn_emit_vdup_el(FN *f, const FInsn *d) {   // scalar DUP element: mov dX, vY[#]
    uint32_t w = d->w;
    int imm5 = B(w, 20, 16), rn = B(w, 9, 5), rd = B(w, 4, 0);
    int sz = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : -1;
    if (sz < 0) { f->err = true; return; }
    int esz = 1 << sz, idx = imm5 >> (sz + 1);
    uint64_t lo = 0, hi = 0;
    for (int k = 0; k < 16; k++) {
        uint8_t b = (k < esz) ? (uint8_t)(idx * esz + k) : 0x80;
        if (k < 8) lo |= (uint64_t)b << (8 * k); else hi |= (uint64_t)b << (8 * (k - 8));
    }
    int id = fn_lit16(f, lo, hi);
    int src = fn_vld(f, rn, FV1);
    int dst = fn_vdst(f, rd, FV0);
    fx_vex_rm(f, 2, 1, 0, 0x00, dst, src, fn_litm(id));
    if (f->vmap[rd] < 0) fn_vstq_guest(f, rd, dst);
}

static void fn_emit_vtbl(FN *f, const FInsn *d) {
    uint32_t w = d->w;
    int q = B(w, 30, 30), rm = B(w, 20, 16), rn = B(w, 9, 5), rd = B(w, 4, 0);
    fn_vcopy_from_guest(f, FV1, rm);   // index into FV1
    int id70 = fn_lit16(f, 0x7070707070707070ull, 0x7070707070707070ull);
    fx_vex_rm(f, 1, 1, 0, 0xDC, FV1, FV1, fn_litm(id70));   // vpaddusb FV1, FV1, [0x70...]
    int tab;
    if (f->vmap[rn] >= 0) tab = f->vmap[rn];
    else { fn_vldq_guest(f, FV0, rn); tab = FV0; }
    int dst = f->vmap[rd] >= 0 ? f->vmap[rd] : FV0;
    fx_vex_rr(f, 2, 1, 0, 0x00, dst, tab, FV1);   // vpshufb dst, tab, FV1
    if (!q) fn_vzero_hi(f, dst);
    if (f->vmap[rd] < 0) fn_vstq_guest(f, rd, dst);
}

static void fn_emit_vaddp(FN *f, const FInsn *d) {
    int rd = d->rd, rn = d->rn;
    int hd = f->vmap[rd], dst = hd >= 0 ? hd : FV0;
    int h1 = f->vmap[rn];
    if (h1 >= 0) { if (h1 != dst) fn_vmov(f, dst, h1); }
    else fn_vldq_guest(f, dst, rn);
    int t = (dst == FV0) ? FV1 : FV0;
    fx_vshift_i(f, 0x73, 3, t, dst, 8);   // vpsrldq t, dst, 8
    fx_vex_rr(f, 1, 1, 0, 0xD4, dst, dst, t);   // vpaddq dst, dst, t
    fn_vzero_hi(f, dst);
    if (hd < 0) fn_vstq_guest(f, rd, dst);
}

static void fn_emit_vldst(FN *f, const FInsn *d) {
    uint32_t w = d->w;
    int size = B(w, 31, 30), opc = B(w, 23, 22), q = (opc & 2) != 0, L = opc & 1;
    int rt = B(w, 4, 0), rn = B(w, 9, 5);
    int bytes_log = q ? 4 : size;
    int base = RAX, disp = 0, post = 0, pre = 0, idx = -1, sc = 0;
    if (B(w, 25, 24) == 1) {   // unsigned immediate
        base = fn_base_scratch(f, rn, RAX);
        disp = (int32_t)((uint32_t)B(w, 21, 10) << bytes_log);
    } else if (B(w, 21, 21)) {   // register offset
        int opt = B(w, 15, 13), rm = B(w, 20, 16);
        base = fn_base_scratch(f, rn, RAX);
        if (rm != 31) {
            int ir;
            if (opt == 2) { ir = fn_op_g(f, rm, RCX, 0); fx_mov_rr(f, RCX, ir, 0); }
            else if (opt == 6) { ir = fn_op_g(f, rm, RCX, 0); fx_movsx_rr(f, RCX, ir, 4, 1); }
            else { ir = fn_op_g(f, rm, RCX, 1); if (ir != RCX) fx_mov_rr(f, RCX, ir, 1); }
            int sh = B(w, 12, 12) ? bytes_log : 0;
            if (sh <= 3) { idx = RCX; sc = sh; }
            else { fn_flag_clobber(f); fx_shift_ri(f, 4, RCX, sh, 1); fx_alu_rr(f, 0x01, base, RCX, 1); }
        }
    } else {
        int kind = B(w, 11, 10);
        int32_t imm = (int32_t)sext(B(w, 20, 12), 9);
        base = fn_base_scratch(f, rn, RAX);
        if (kind == 0) disp = imm;                 // unscaled (LDUR/STUR)
        else if (kind == 1) post = 1;              // post-index
        else if (kind == 3) { fx_lea(f, RAX, fm(RAX, imm), 1); pre = 1; }   // pre-index
        else { f->err = true; return; }
    }
    FMem m = {(int8_t)base, (int8_t)idx, (uint8_t)sc, disp, true};
    int h = f->vmap[rt];
    if (L) {
        int dst = h >= 0 ? h : FV0;
        if (q) fx_vex_rm(f, 1, 2, 0, 0x6F, dst, 0, m);            // vmovdqu
        else if (size == 3) fx_vex_rm(f, 1, 2, 0, 0x7E, dst, 0, m);   // vmovq xmm, m64
        else if (size == 2) fx_vex_rm(f, 1, 2, 0, 0x10, dst, 0, m);   // vmovss xmm, m32
        else if (size == 1) { // 16-bit: load via GPR? use vmovd after movzx? not hot; use vmovq? Let's do GPR path
            fx_movzx16_rm(f, RAX, m);   // clobbers RAX? base may be RAX! save? avoid: 16-bit ldr H: use vmovss? no. Mark error for now
            f->err = true; return;
        } else { f->err = true; return; }
        if (h < 0) fn_vstq_guest(f, rt, dst);
    } else {
        int src = h >= 0 ? h : FV0;
        if (h < 0) fn_vldq_guest(f, FV0, rt);
        if (q) fx_vex_rm(f, 1, 2, 0, 0x7F, src, 0, m);            // vmovdqu store
        else if (size == 3) fx_vex_rm(f, 1, 3, 0, 0x11, src, 0, m);   // vmovsd m64, xmm
        else if (size == 2) fx_vex_rm(f, 1, 2, 0, 0x11, src, 0, m);   // vmovss m32, xmm
        else { f->err = true; return; }
    }
    if (post) { fx_lea(f, RAX, fm(RAX, (int32_t)sext(B(w, 20, 12), 9)), 1); fn_wsp(f, rn, RAX, 1); }
    else if (pre) fn_wsp(f, rn, RAX, 1);
}

static void fn_emit_vldp(FN *f, const FInsn *d) {
    int opc = d->size;   // 0=S(4) 1=D(8) 2=Q(16)
    int esz = 4 << opc;
    int rn = d->rn, rt = d->rd, rt2 = d->rt2, sub = d->sub;
    int L = d->L;
    int32_t imm = d->imm;
    fn_base_scratch(f, rn, RAX);   // RAX = old base
    if (sub == 3) fx_lea(f, RAX, fm(RAX, imm), 1);   // pre: EA = new base
    int32_t disp = (sub == 2) ? imm : 0;
    FMem m1 = {(int8_t)RAX, -1, 0, disp, true};
    FMem m2 = {(int8_t)RAX, -1, 0, disp + esz, true};
    if (L) {
        // both loads into scratch xmm14/xmm15 first (a fault on the second leaves the registers untouched)
        if (opc == 2) {
            fx_vex_rm(f, 1, 2, 0, 0x6F, FV0, 0, m1);
            fx_vex_rm(f, 1, 2, 0, 0x6F, FV1, 0, m2);
        } else if (opc == 1) {
            fx_vex_rm(f, 1, 2, 0, 0x7E, FV0, 0, m1);   // vmovq (zeroes upper)
            fx_vex_rm(f, 1, 2, 0, 0x7E, FV1, 0, m2);
        } else {
            fx_vex_rm(f, 1, 2, 0, 0x10, FV0, 0, m1);   // vmovss
            fx_vex_rm(f, 1, 2, 0, 0x10, FV1, 0, m2);
        }
        fn_vstore(f, rt, FV0);
        fn_vstore(f, rt2, FV1);
    } else {
        int s0, s1;
        if (opc == 2) {
            s0 = fn_vld(f, rt, FV0); if (s0 == FV0 && f->vmap[rt] < 0) { /* loaded */ }
            s1 = fn_vld(f, rt2, FV1);
            fx_vex_rm(f, 1, 2, 0, 0x7F, s0, 0, m1);
            fx_vex_rm(f, 1, 2, 0, 0x7F, s1, 0, m2);
        } else {
            int h0 = f->vmap[rt];
            if (h0 >= 0) s0 = h0; else { fx_vex_rm(f, 1, 2, 0, opc == 1 ? 0x7E : 0x10, FV0, 0, fm(R15, GVR(rt))); s0 = FV0; }
            int h2 = f->vmap[rt2];
            if (h2 >= 0) s1 = h2; else { fx_vex_rm(f, 1, 2, 0, opc == 1 ? 0x7E : 0x10, FV1, 0, fm(R15, GVR(rt2))); s1 = FV1; }
            if (opc == 1) {
                fx_vex_rm(f, 1, 3, 0, 0x11, s0, 0, m1);   // vmovsd store
                fx_vex_rm(f, 1, 3, 0, 0x11, s1, 0, m2);
            } else {
                fx_vex_rm(f, 1, 2, 0, 0x11, s0, 0, m1);   // vmovss store
                fx_vex_rm(f, 1, 2, 0, 0x11, s1, 0, m2);
            }
        }
    }
    if (sub == 1 || sub == 3) {
        if (sub == 1) fx_lea(f, RAX, fm(RAX, imm), 1);
        fn_wsp(f, rn, RAX, 1);
    }
}

static void fn_emit_vld4(FN *f, const FInsn *d) {
    uint32_t w = d->w;
    int rn = B(w, 9, 5), rt = B(w, 4, 0);
    int base = fn_base_scratch(f, rn, RAX);   // host reg holding the guest address (RAX)
    for (int k = 0; k < 4; k++) {
        int reg = (rt + k) & 31;
        int hd = f->vmap[reg];
        int dst = hd >= 0 ? hd : FV0;
        for (int j = 0; j < 4; j++) {
            uint64_t lo = 0, hi = 0;
            for (int p = 0; p < 16; p++) {
                uint8_t b = (p >= 4 * j && p < 4 * j + 4) ? (uint8_t)(k + 4 * (p - 4 * j)) : 0x80;
                if (p < 8) lo |= (uint64_t)b << (8 * p); else hi |= (uint64_t)b << (8 * (p - 8));
            }
            int id = fn_lit16(f, lo, hi);
            FMem m = {(int8_t)base, -1, 0, 16 * j, true};
            fx_vex_rm(f, 1, 2, 0, 0x6F, FV1, 0, m);
            if (j == 0) fx_vex_rm(f, 2, 1, 0, 0x00, dst, FV1, fn_litm(id));
            else {
                fx_vex_rm(f, 2, 1, 0, 0x00, FV1, FV1, fn_litm(id));
                fx_vex_rr(f, 1, 1, 0, 0xEB, dst, dst, FV1);
            }
        }
        if (hd < 0) fn_vstq_guest(f, reg, dst);
    }
}

static void fn_emit_fp(FN *f, const FInsn *d) {
    switch (d->op) {
    case FOP_FP2: fn_emit_fp2(f, d); break;
    case FOP_FP1: fn_emit_fp1(f, d); break;
    case FOP_FCMP: fn_emit_fcmp(f, d); break;
    case FOP_FMOVI: fn_emit_fmovi(f, d); break;
    case FOP_FPINT: fn_emit_fpint(f, d); break;
    case FOP_VMODIMM: fn_emit_vmodimm(f, d); break;
    case FOP_V3: fn_emit_v3(f, d); break;
    case FOP_VSHIFT: fn_emit_vshift(f, d); break;
    case FOP_VCOPY: fn_emit_vcopy(f, d); break;
    case FOP_VDUPEL: fn_emit_vdup_el(f, d); break;
    case FOP_VTBL: fn_emit_vtbl(f, d); break;
    case FOP_VADDP: fn_emit_vaddp(f, d); break;
    case FOP_VPERM: fn_emit_vmisc2(f, d); break;
    case FOP_VLDST: fn_emit_vldst(f, d); break;
    case FOP_VLDP: fn_emit_vldp(f, d); break;
    case FOP_VLD4: fn_emit_vld4(f, d); break;
    default: f->err = true; break;
    }
}

static void fn_emit_block_body(FN *f, int bi, int next_bi) {
    FBlock *b = &f->blk[bi];
    while (fxoff(f) & 15) fxe1(f, 0x90);
    f->body_off[bi] = fxoff(f);
    f->flagkind = 0; f->pend_live = 0; f->cur_pc = b->start_pc; f->vclean = 0;
    if (f->loop_head[bi]) {
        fx_rex(f, 0, 0, -1, R15, 0); fxe1(f, 0x81); fx_modrm_m(f, 5, fm(R15, GBUDGET)); fxe4(f, (uint32_t)(b->nins ? b->nins : 1));
        fxe1(f, 0x0F); fxe1(f, 0x88); uint32_t at = fxoff(f); fxe4(f, 0); fx_fixfn(f, at, 5, bi, 0);
    }
    for (int k = 0; k < b->nins; k++) {
        FInsn *d = &g_fn_ins[b->first + k];
        f->cur_pc = d->pc;
        if (k == b->nins - 1 && (d->op == FOP_B || d->op == FOP_BL || d->op == FOP_BCOND || d->op == FOP_CBZ || d->op == FOP_TBZ || d->op == FOP_BR || d->op == FOP_BLR || d->op == FOP_RET)) {
            fn_emit_term(f, bi, d, next_bi); continue;
        }
        if (d->op >= FOP_FP2) fn_emit_fp(f, d); else fn_emit_gpr(f, d);
        if (f->err) return;
    }
    if (b->term == FOP_UNSUP || b->term == 0) fn_exit_const(f, b->unsup_pc);
}

static bool fn_compile(uint64_t entry, uint64_t end, uint64_t want_pc, uint8_t **out_code) {
    // whole-function compiler targets compute kernels whose scalar FP inputs are finite:
    // skip per-op NaN canonicalization; vector NaN check once at block exit.
    g_scalar_nan_fast = true;
    g_nan_batch = true;
    { static int vcmode; if (!vcmode) { vcmode = 1; const char *e = getenv("REBAR_FN_VCLEAR"); if (e) g_fn_vclear = atoi(e) != 0; } }
    FN f; memset(&f, 0, sizeof f);
    f.buf = g_fn_buf; f.p = g_fn_buf; f.cap = sizeof(g_fn_buf);
    f.blk = g_fn_blk; f.fn_pc = entry; f.fn_end = end;
    f.sites = g_fn_sites; f.capsites = FN_MAX_SITES; f.fix = g_fn_fix; f.capfix = FN_MAX_FIX;
    for (int i = 0; i < 32; i++) { f.gmap[i] = -1; f.vmap[i] = -1; }
    if (!fn_build(&f, entry, end, want_pc)) return false;
    if (f.has_rec_call) return false;   // recursion: old JIT handles direct calls better
    f.entry_bi = -1;
    for (int i = 0; i < f.nblk; i++) if (f.blk[i].start_pc == entry) { f.entry_bi = i; break; }
    if (f.has_direct && f.entry_bi < 0) return false;   // the direct-call target block was not traced into the region
    int want_bi = -1;
    for (int i = 0; i < f.nblk; i++) if (f.blk[i].start_pc == want_pc) { want_bi = i; break; }
    if (want_bi < 0) return false;
    fn_liveness(&f);
    for (int i = 0; i < f.nblk; i++) { f.blk[i].depth = 0; f.loop_head[i] = 0; }
    for (int u = 0; u < f.nblk; u++) for (int e = 0; e < f.blk[u].nsucc; e++) if (!f.blk[u].succ_ext[e]) {
        int v = f.blk[u].succ[e];
        if (f.blk[v].start_pc <= f.blk[u].start_pc) {
            f.loop_head[v] = 1;
            for (int w = 0; w < f.nblk; w++) if (f.blk[w].start_pc >= f.blk[v].start_pc && f.blk[w].start_pc <= f.blk[u].start_pc) f.blk[w].depth++;
        }
    }
    for (int i = 0; i < 32; i++) { f.gpr_w[i] = 0; f.vec_w[i] = 0; }
    static const uint32_t wmul[4] = {1, 10, 100, 1000};
    for (int i = 0; i < f.nblk; i++) {
        FBlock *b = &f.blk[i]; int d = b->depth > 3 ? 3 : b->depth; uint32_t wt = wmul[d];
        for (int k = 0; k < b->nins; k++) {
            FInsn *in = &g_fn_ins[b->first + k]; uint32_t gu, gd, vu, vd; fn_rw(in, &gu, &gd, &vu, &vd);
            for (int r = 0; r < 31; r++) { if (gu & (1u << r)) f.gpr_w[r] += wt; if (gd & (1u << r)) f.gpr_w[r] += wt; }
            for (int r = 0; r < 32; r++) { if (vu & (1u << r)) f.vec_w[r] += wt; if (vd & (1u << r)) f.vec_w[r] += wt; }
        }
    }
    int ord[32];
    for (int i = 0; i < 31; i++) ord[i] = i;
    for (int i = 0; i < 31; i++) for (int j = i + 1; j < 31; j++) if (f.gpr_w[ord[j]] > f.gpr_w[ord[i]]) { int t = ord[i]; ord[i] = ord[j]; ord[j] = t; }
    int ci = 0; for (int i = 0; i < 31 && ci < FN_NGP; i++) { int r = ord[i]; if (!f.gpr_w[r]) break; f.gmap[r] = FN_GP[ci++]; }
    for (int i = 0; i < 32; i++) ord[i] = i;
    for (int i = 0; i < 32; i++) for (int j = i + 1; j < 32; j++) if (f.vec_w[ord[j]] > f.vec_w[ord[i]]) { int t = ord[i]; ord[i] = ord[j]; ord[j] = t; }
    ci = 0; for (int i = 0; i < 32 && ci < FN_NXMM; i++) { int r = ord[i]; if (!f.vec_w[r]) break; f.vmap[r] = ci++; }

    int order[FN_MAX_BLKS];
    for (int i = 0; i < f.nblk; i++) order[i] = i;
    for (int i = 1; i < f.nblk; i++) { int x = order[i], j = i - 1; while (j >= 0 && f.blk[order[j]].start_pc > f.blk[x].start_pc) { order[j + 1] = order[j]; j--; } order[j + 1] = x; }
    for (int pos = 0; pos < f.nblk; pos++) { int bi = order[pos]; int next = pos + 1 < f.nblk ? order[pos + 1] : -1; fn_emit_block_body(&f, bi, next); if (f.err) return false; }
    // cold entry stubs (pc word, pin sync, load mapped registers, jmp body; then invalidation exit sequence)
    for (int pos = 0; pos < f.nblk; pos++) {
        int bi = order[pos]; FBlock *b = &f.blk[bi];
        while (fxoff(&f) & 15) fxe1(&f, 0x90);
        f.pcw_off[bi] = fxoff(&f); fxe8(&f, b->start_pc);
        f.cold_off[bi] = fxoff(&f);
        for (int k = 0; k < g_npin; k++) { fx_mov_rr(&f, RAX, RC_HOST[k], 1); fx_mov_mr(&f, fm(R15, rc_mem(g_pin[k])), RAX, 1); }
        for (int g = 0; g < 31; g++) if (f.gmap[g] >= 0) fx_mov_rm(&f, f.gmap[g], fm(R15, GXR(g)), 1);
        for (int v = 0; v < 32; v++) if (f.vmap[v] >= 0) fn_vldq_guest(&f, f.vmap[v], v);
        fxe1(&f, 0xE9); { int32_t d = (int32_t)((int64_t)f.body_off[bi] - (int64_t)(fxoff(&f) + 4)); fxe4(&f, (uint32_t)d); }
        f.exitseq_off[bi] = fxoff(&f);
        fx_mov_ri_nf(&f, FN_S0, b->start_pc);
        fx_mov_mr(&f, fm(R15, GPC), FN_S0, 1);
        { uint32_t at = fx_jmp_ext(&f); if (f.nextfix < 4096) f.extfix[f.nextfix++] = at; else f.err = true; }
        if (f.err) return false;
    }
    for (int bi = 0; bi < f.nblk; bi++) if (f.loop_head[bi]) {
        f.budget_off[bi] = fxoff(&f);
        fx_mov_ri_nf(&f, FN_S0, f.blk[bi].start_pc);
        fx_mov_mr(&f, fm(R15, GPC), FN_S0, 1);
        uint32_t at = fx_jmp(&f); fx_fixfn(&f, at, 2, 0, 0);
    }
    f.common_exit = fxoff(&f);
    for (int g = 0; g < 31; g++) if (f.gmap[g] >= 0) fx_mov_mr(&f, fm(R15, GXR(g)), f.gmap[g], 1);
    for (int v = 0; v < 32; v++) if (f.vmap[v] >= 0) fn_vstq_guest(&f, v, f.vmap[v]);
    for (int k = 0; k < g_npin; k++) fx_mov_rm(&f, RC_HOST[k], fm(R15, rc_mem(g_pin[k])), 1);
    { uint32_t at = fx_jmp_ext(&f); if (f.nextfix < 4096) f.extfix[f.nextfix++] = at; else f.err = true; }
    if (f.err) return false;
    while (fxoff(&f) & 15) fxe1(&f, 0x90);
    for (int i = 0; i < f.nlit; i++) { f.lit_off[i] = fxoff(&f); fxe8(&f, f.lit_lo[i]); fxe8(&f, f.lit_hi[i]); }
    for (int i = 0; i < f.nfix; i++) {
        FnFix *x = &f.fix[i]; uint32_t tgt = 0;
        switch (x->kind) { case 0: case 3: tgt = f.body_off[x->blk]; break; case 1: tgt = f.exitseq_off[x->blk]; break; case 2: tgt = f.common_exit; break; case 4: tgt = x->target_off; break; case 5: tgt = f.budget_off[x->blk]; break; case 6: tgt = f.lit_off[x->blk]; break; default: break; }
        int32_t d = (int32_t)(tgt - (x->at + 4)); memcpy(f.buf + x->at, &d, 4);
    }
    size_t len = fxoff(&f);
    uint8_t *start = (uint8_t *)(((uintptr_t)g_jit_top + 15) & ~15ull);
    if (start + len > g_jit_end) return false;
    memcpy(start, f.buf, len);
    for (int i = 0; i < f.nextfix; i++) {
        uint32_t at = f.extfix[i]; int64_t dd = (int64_t)((uint8_t *)g_jit_exit_stub - (start + at + 4));
        if (dd < INT32_MIN || dd > INT32_MAX) return false;
        int32_t d = (int32_t)dd; memcpy(start + at, &d, 4);
    }
    g_jit_top = start + len;
    FnSite *ss = NULL;
    if (f.nsites) {
        ss = mmap(NULL, (size_t)f.nsites * sizeof(FnSite), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (ss == MAP_FAILED) return false;
        for (int i = 0; i < f.nsites; i++) ss[i] = (FnSite){start + f.sites[i].at, f.sites[i].pc, f.sites[i].base, f.sites[i].idx, f.sites[i].scale, f.sites[i].disp};
    }
    if (g_fn_nreg == g_fn_capreg) { int nc = g_fn_capreg ? g_fn_capreg * 2 : 64; g_fn_regions = jgrow(g_fn_regions, (size_t)g_fn_capreg * sizeof(FnRegion), (size_t)nc * sizeof(FnRegion)); g_fn_capreg = nc; }
    FnRegion *rg = &g_fn_regions[g_fn_nreg++]; memset(rg, 0, sizeof *rg);
    rg->code = start; rg->len = (uint32_t)len; rg->entry = entry; memcpy(rg->gmap, f.gmap, 32); memcpy(rg->vmap, f.vmap, 32); rg->sites = ss; rg->nsites = f.nsites;
    // compiled-function record for invalidation
    {
        size_t need = sizeof(FnComp) + (size_t)f.nblk * (sizeof(uint64_t) + sizeof(uint8_t *) + sizeof(uint32_t));
        FnComp *fc = mmap(NULL, need, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (fc != MAP_FAILED) {
            memset(fc, 0, sizeof *fc);
            uint8_t *q = (uint8_t *)(fc + 1);
            fc->pcs = (uint64_t *)q; q += (size_t)f.nblk * sizeof(uint64_t);
            fc->colds = (uint8_t **)q; q += (size_t)f.nblk * sizeof(uint8_t *);
            fc->exitoffs = (uint32_t *)q;
            fc->nblk = f.nblk; fc->lo = entry; fc->hi = end;
            for (int bi = 0; bi < f.nblk; bi++) {
                fc->pcs[bi] = f.blk[bi].start_pc; fc->colds[bi] = start + f.cold_off[bi];
                fc->exitoffs[bi] = f.exitseq_off[bi] - f.cold_off[bi];
            }
            if (g_fn_ncomp == g_fn_capcomp) { int nc = g_fn_capcomp ? g_fn_capcomp * 2 : 64; g_fn_comps = jgrow(g_fn_comps, (size_t)g_fn_capcomp * sizeof(FnComp *), (size_t)nc * sizeof(FnComp *)); g_fn_capcomp = nc; }
            g_fn_comps[g_fn_ncomp++] = fc;
        }
    }
    // publish every block's cold entry (not a block whose first instruction is unsupported: its cold stub would
    // immediately exit again at the same pc, and the dispatcher would re-enter it forever)
    for (int bi = 0; bi < f.nblk; bi++) {
        if (f.blk[bi].nins == 0 && f.blk[bi].term == FOP_UNSUP) continue;
        uint64_t bpc = f.blk[bi].start_pc; uint8_t *cold = start + f.cold_off[bi];
        JEnt *e = jit_probe(bpc);
        if (e) __atomic_store_n(&e->code, cold, __ATOMIC_RELEASE);
        else jit_insert(bpc, cold);
        jit_ic_set(bpc, cold);
        unsigned h = (unsigned)((bpc >> 2) * 0x9E3779B97F4A7C15ull >> (64 - JIT_PEND_BITS));
        JPend **pp = &g_jit_pend[h];
        while (*pp) {
            JPend *w = *pp;
            if (w->target == bpc) { int32_t d = (int32_t)(cold - (w->site + 5)); __atomic_store_n((int32_t *)(w->site + 1), d, __ATOMIC_RELEASE); *pp = w->next; jpool_free(0, w); }
            else pp = &w->next;
        }
    }
    if (getenv("REBAR_FNDUMP")) {
        char nm[512]; snprintf(nm, sizeof nm, "%s.%d", getenv("REBAR_FNDUMP"), (int)getpid());
        FILE *fp = fopen(nm, "a");
        if (fp) {
            fprintf(fp, "FN %llx %u\nGMAP", (unsigned long long)entry, (unsigned)len);
            for (int i = 0; i < 32; i++) fprintf(fp, " %d", f.gmap[i]);
            fprintf(fp, "\nVMAP"); for (int i = 0; i < 32; i++) fprintf(fp, " %d", f.vmap[i]);
            fprintf(fp, "\nBLOCKS %d\n", f.nblk);
            for (int bi = 0; bi < f.nblk; bi++) fprintf(fp, "B %d %llx %u %u %u %u %u\n", bi, (unsigned long long)f.blk[bi].start_pc, f.body_off[bi], f.cold_off[bi], f.exitseq_off[bi], f.budget_off[bi], f.blk[bi].nins);
            fprintf(fp, "CODE %u\n", (unsigned)len);
            for (size_t i = 0; i < len; i++) fprintf(fp, "%02x", start[i]);
            fprintf(fp, "\n"); fclose(fp);
        }
    }
    *out_code = start + f.cold_off[want_bi];
    return true;
}

static void jitfn_invalidate(uint64_t lo, uint64_t hi) {
    for (int c = 0; c < g_fn_ncomp; c++) {
        FnComp *fc = g_fn_comps[c];
        if (fc->hi <= lo || fc->lo >= hi) continue;
        for (int bi = 0; bi < fc->nblk; bi++) {
            uint64_t bpc = fc->pcs[bi]; uint8_t *cold = fc->colds[bi];
            JEnt *e = jit_probe(bpc);
            if (e && e->code == cold) __atomic_store_n(&e->pc, (uint64_t)1, __ATOMIC_SEQ_CST);
            uint8_t **ic = &g_jit_ic[(bpc >> 2) & ((1 << JIT_IC_BITS) - 1)];
            if (__atomic_load_n(ic, __ATOMIC_RELAXED) == cold) __atomic_store_n(ic, NULL, __ATOMIC_SEQ_CST);
            uint8_t *ex = cold + fc->exitoffs[bi];
            int32_t d = (int32_t)(ex - (cold + 5));
            uint8_t patch[5] = {0xE9, 0, 0, 0, 0}; memcpy(patch + 1, &d, 4);
            memcpy(cold, patch, 5);
        }
        fc->hi = 0; fc->lo = 1;
    }
}

static bool fn_done_check(uint64_t pc) { for (int i = 0; i < g_fn_ndone; i++) if (g_fn_done[i] == pc) return true; return false; }
static void fn_done_add(uint64_t pc) { if (g_fn_ndone < 512) g_fn_done[g_fn_ndone++] = pc; }
static uint8_t *jitfn_compile_locked(uint64_t pc) {
    if (g_fn_off || !g_have_avx2) return NULL;
    { static int inited; static uint64_t olo, ohi = ~0ull;
      if (!inited) { inited = 2; const char *e = getenv("REBAR_FN_ONLY"); if (e) { char *end; olo = strtoull(e, &end, 16); if (*end == '-') ohi = strtoull(end + 1, NULL, 16); else ohi = olo + 1; inited = 1; } }
      if (inited == 1 && (pc < olo || pc >= ohi)) return NULL; }
    uint64_t entry, end;
    if (!fn_lookup_sym(pc, &entry, &end)) return NULL;
    if (fn_done_check(entry)) return NULL;
    uint8_t *code = NULL;
    bool ok = fn_compile(entry, end, pc, &code);
    if (ok) fn_done_add(entry);
    return ok ? code : NULL;
}
