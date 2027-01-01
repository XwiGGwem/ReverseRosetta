#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/nlist.h>
#include <setjmp.h>
#include <mach-o/nlist.h>
static __thread jmp_buf *t_hcjb;   // set around a host call that may fault; on_segv longjmps here to recover (see h_swift_dynamicCast)
static __thread struct { uint64_t tgt, self, sel, a2, a3, ra, x8, r14, r13, r12; } t_ent_ring[256]; static __thread int t_ent_n;
static __thread struct { uint64_t lr, src, tgt, ok; } t_dc_ring[32]; static __thread int t_dc_n;
static __thread bool t_dc_cb;      // (debug) allow host->guest callbacks inside h_swift_dynamicCast
// Bridge between the interpreted arm64 guest and the host's x86_64 libSystem.
//
// Imports of the guest (chained fixups or classic bind opcodes) are resolved
// to "stubs": addresses in a reserved region that the interpreter intercepts
// instead of executing. A stub either forwards to the host function of the same
// name through a small SysV trampoline, or to a handler here that deals with an
// ABI difference (variadics, callbacks, setjmp, ...).
//
// Apple arm64 vs x86_64 SysV differences that matter for a forwarder:
//  - variadic arguments are passed on the stack on arm64 (so printf & co are
//    re-routed to their v* forms over a va_list that points at the guest stack);
//  - function pointers handed to the host would be called as x86 code (qsort,
//    bsearch, atexit are wrapped; signal handlers and threads are not yet).

#include <dlfcn.h>
#include <search.h>
#include <wchar.h>
#include <semaphore.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <syslog.h>
#include <execinfo.h>
#include <mach-o/fixup-chains.h>
#include <mach/mach_time.h>
#include <stdarg.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include "csigs.h"

// Boolean env flags are queried on hot paths (every host call / guest entry). Cache the
// name -> boolean result once: getenv() scans the whole environ on each call.
static int rebar_env_on(const char *name) {
    // every call site passes the same string literal pointer, so a per-thread pointer-indexed
    // table answers hot queries in one load; the global table is the slow path (once per name).
    static __thread struct { const char *n; int v; } tc[256];
    unsigned h = (unsigned)(((uintptr_t)name >> 3) * 2654435761u) & 255;
    if (__builtin_expect(tc[h].n == name, 1)) return tc[h].v;
    static struct { const char *n; int v; } ec[512]; static int en;
    int v = -1;
    for (int i = 0; i < en; i++) if (ec[i].n == name) { v = ec[i].v; break; }
    if (v < 0) for (int i = 0; i < en; i++) if (!strcmp(ec[i].n, name)) { v = ec[i].v; break; }
    if (v < 0) { v = getenv(name) != NULL; if (en < 512) ec[en++] = (typeof(ec[0])){name, v}; }
    tc[h].n = name; tc[h].v = v;
    return v;
}

// ---- guest images (the executable and the dylibs/frameworks it loads; see loader.h)
typedef struct GImage {
    char *path;
    const uint8_t *file; size_t filelen;
    const uint8_t *slice;                       // the arm64 Mach-O inside the file
    const struct mach_header_64 *mh;            // == slice
    uint64_t base, slide, end;                  // runtime header address, slide, end of the last segment
    int index;
    bool is_main, fixed, objc_mapped, inited, have_entry;
    uint64_t entryoff;
    const uint8_t *export_trie; uint32_t export_size;
    uint32_t symoff, nsyms, stroff, strsize;   // LC_SYMTAB: the lookup of exported names for an image without an export trie (Dart's AOT snapshot dylibs)
    const uint8_t *unwind_info;
    uint64_t eh_frame, eh_size;                 // __TEXT,__eh_frame (runtime address): the FDEs that DWARF-mode compact unwind entries point to
    const struct linkedit_data_command *chained;
    const struct dyld_info_command *dyldinfo;
    uint64_t segaddr[64]; int nseg;             // runtime segment addresses, load-command order
    int ndeps; char *dep_path[128]; struct GImage *dep_img[128]; bool dep_host[128], dep_reexport[128];
    char *rpath[16]; int nrpath;
    uint64_t tls_start, tls_size, tls_data_size; // thread-local template (runtime addresses)
} GImage;
#define MAX_IMAGES 512
// This thread's thread-local-variable blocks, by image index + 1 (0 stays empty: a descriptor whose key is 0 has not been seen yet). The guest's TLV thunk reads it through TPIDRRO_EL0.
// The same table is what a program that reads its thread-specific values straight off the thread pointer sees (Go's runtime keeps its g there: [TPIDRRO_EL0 + key * 8]
// after pthread_setspecific(key, g)), so h_pthread_setspecific mirrors every value into the slot of its key; the host's keys are below 512.
#define TLV_BASE 600   // the image slots start above the host's pthread keys (0x100..0x1ff)
static __thread uint64_t t_tlv_tab[TLV_BASE + MAX_IMAGES + 1];
static GImage *g_images[MAX_IMAGES];
static int g_nimages;
static GImage *g_main_image;
static uint64_t g_next_free;                    // next free load address inside the guest reservation

static inline bool in_guest(uint64_t a) { return a - g_guest_lo < g_guest_size; }

static GImage *image_by_addr(uint64_t a) {
    for (int k = 0; k < g_nimages; k++) if (a >= g_images[k]->base && a < g_images[k]->end) return g_images[k];
    return NULL;
}

// Frame-pointer walk of the guest stack, printed with image-relative offsets so a crash can be located
// with otool/lldb in the original binary.
static bool own_check(uint64_t lo, uint64_t len);
// the last imports this thread called, shown by the crash reports (noisy ones are skipped when printing)
typedef struct { const char *name; uint64_t x0, x1, x2, lr, ret; } RingEnt;
static __thread RingEnt t_ring[128];
static __thread unsigned t_ring_n;
static void dump_recent_imports(void) {
    static const char *noise[] = {"__tlv_bootstrap", "_pthread_getspecific", "_os_unfair_lock_trylock", "_os_unfair_lock_unlock", "_bzero", "_memcpy",
                                  "_memmove", "___error", "_malloc", "_calloc", "_free", "_malloc_size", "_realloc", "_malloc_zone_malloc", "_malloc_zone_free",
                                  "_pthread_mutex_lock", "_pthread_mutex_unlock", "_pthread_setspecific", "_memset_pattern16", "_strlen", "_memcmp", NULL};
    static int lim = -1; if (lim < 0) lim = getenv("REBAR_RECENT") ? atoi(getenv("REBAR_RECENT")) : 16;   // REBAR_RECENT=n: show n entries, without the retain / release noise
    int shown = 0;
    for (unsigned k = 1; k <= 128 && shown < lim; k++) {
        const RingEnt *e = &t_ring[(t_ring_n - k) & 127];
        if (t_ring_n < k || !e->name) break;
        bool skip = false;
        for (const char **nz = noise; *nz; nz++) if (!strcmp(e->name, *nz)) skip = true;
        if (lim > 16 && (!strncmp(e->name, "_objc_retain", 12) || !strncmp(e->name, "_objc_release", 13) || !strncmp(e->name, "_objc_autorelease", 17) || !strcmp(e->name, "_swift_retain") || !strcmp(e->name, "_swift_release") || !strcmp(e->name, "_swift_bridgeObjectRetain") || !strcmp(e->name, "_swift_bridgeObjectRelease"))) skip = true;
        if (skip) continue;
        if (!shown++) fprintf(stderr, "  recent imports on this thread, newest first:\n");
        char selb[96] = "";
        if (!strcmp(e->name, "_objc_msgSend") && e->x1 > 0x10000) { char t[2]; mach_vm_size_t got = 0; if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)e->x1, 1, (mach_vm_address_t)t, &got) == KERN_SUCCESS) { static const char *(*sg)(const void *); if (!sg) sg = (const char *(*)(const void *))dlsym(RTLD_DEFAULT, "sel_getName"); snprintf(selb, sizeof selb, "  [%s]", sg ? sg((const void *)e->x1) : "?"); } }
        fprintf(stderr, "    %s(0x%llx, 0x%llx, 0x%llx) = 0x%llx from 0x%llx%s\n", e->name, (unsigned long long)e->x0, (unsigned long long)e->x1, (unsigned long long)e->x2, (unsigned long long)e->ret, (unsigned long long)e->lr, selb);
    }
}
typedef struct { uint64_t pc, sp, fp, lr; uint64_t x[10]; uint64_t d[8]; } UFrame;  // callee-saved view of a guest frame
typedef struct HostCallRec { struct HostCallRec *prev; CPU *cpu; UFrame f; } HostCallRec;  // one per guest->host call
typedef struct Act { struct Act *prev; CPU *cpu, *saved; HostCallRec *hc_at_entry; bool own_gil; } Act;   // one per host->guest entry
static void fpt_drain(void);
static void hvwt_note(uint64_t val);
static volatile int g_fpt_active;
static int g_dbg_any;
static uint64_t imp_wrap(uint64_t imp);
static uint64_t g_fpt_xlo[32], g_fpt_xhi[32]; static int g_fpt_nx; static uint64_t g_fpt_min = ~0ull, g_fpt_max;
static inline uint64_t fpt_wrap_code_arg(uint64_t v) {
    if (__builtin_expect(v < g_fpt_min || v >= g_fpt_max || (v & 3), 1)) return v;
    for (int i = 0; i < g_fpt_nx; i++) if (v >= g_fpt_xlo[i] && v < g_fpt_xhi[i]) { uint64_t t = imp_wrap(v); return (t && t != v) ? t : v; }
    return v;
}
static void dump_frames(uint64_t pc, uint64_t lr, uint64_t fp) {
    uint64_t pcs[24], n = 0;
    pcs[n++] = pc;
    pcs[n++] = lr;
    while (n < 24 && fp && !(fp & 7) && own_check(fp, 16)) {
        uint64_t l = ((uint64_t *)fp)[1], next = ((uint64_t *)fp)[0];
        if (!l) break;
        pcs[n++] = l;
        if (next <= fp) break;
        fp = next;
    }
    for (uint64_t k = 0; k < n; k++) {
        GImage *im = image_by_addr(pcs[k]);
        const char *name = im ? strrchr(im->path, '/') : NULL;
        fprintf(stderr, "  #%llu 0x%llx  %s+0x%llx\n", (unsigned long long)k, (unsigned long long)pcs[k],
                im ? (name ? name + 1 : im->path) : "?", im ? (unsigned long long)(pcs[k] - im->base) : 0ull);
    }
}
static __thread Act *t_act;
static void dump_backtrace(CPU *c) {
    dump_frames(c->pc, c->x[30], c->x[29]);
    for (Act *a = t_act; a && a->saved; a = a->prev) {   // (the guest code this one was entered from, when the host called back into the guest)
        fprintf(stderr, "  -- entered from the host; the guest code below made that host call --\n");
        dump_frames(a->saved->pc, a->saved->x[30], a->saved->x[29]);
    }
    dump_recent_imports();
}

// ---- exception-handling state (see unwind.h)
static __thread HostCallRec *t_hc;
static __thread bool t_landed;                  // an exception was delivered to a guest handler during this host call
static __thread int t_xi_watch;
static volatile int g_xi_watch_all; static volatile int g_xi_watch_imp, g_xi_watch_ent;
static uint64_t g_ent_lo, g_ent_hi; static volatile int g_ent_n;
static volatile uint64_t g_watch_ctx; static volatile uint64_t g_watch_ctxs[6]; static volatile int g_watch_cnt;
static volatile int g_task_watch; static volatile uint64_t g_watch_async; static volatile int g_tg_gtg, g_tg_htg, g_tg_sig, g_tg_throw;
static volatile int g_mark_armed, g_mark_n; static __thread uintptr_t t_mark_thread;
static __thread int t_cb_depth;
static volatile int g_mark_ent_;
static volatile uint64_t g_mark_task; static volatile int g_mt_ent, g_mt_imp; static __thread int t_mt_depth;
static volatile uint64_t g_mark_task_ctx, g_mark_fnrec;
static volatile uint64_t g_sub_task[8], g_sub_ctx[8]; static volatile int g_sub_n;
static uint64_t *g_tseq_buf; static size_t g_tseq_len, g_tseq_cap;
static void ttrace_seq_add(uint64_t pc) { if (g_tseq_buf && g_ttrace && t_mt_depth > 0 && t_cb_depth == 0 && g_tseq_len < g_tseq_cap) g_tseq_buf[g_tseq_len++] = pc; }
static void tseq_start(void) { const char *p_ = getenv("REBAR_TSEQ"); if (!p_) return; if (!g_tseq_buf) { g_tseq_cap = 1u << 22; g_tseq_buf = mmap(NULL, g_tseq_cap * 8, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0); } g_tseq_len = 0; }
static void tseq_dump(void) { const char *p_ = getenv("REBAR_TSEQ"); if (!p_ || !g_tseq_buf) return; FILE *f_ = fopen(p_, "wb"); if (f_) { uint64_t magic_ = 0x54534551ULL; fwrite(&magic_, 8, 1, f_); fwrite(&g_tseq_len, 8, 1, f_); fwrite(g_tseq_buf, 8, g_tseq_len, f_); fclose(f_); } fprintf(stderr, "[tseq dump n=%zu]\n", g_tseq_len); g_tseq_len = 0; }
static volatile int g_arm_file_on; static volatile uintptr_t g_main_pth;
static void *arm_file_thread(void *a) { (void)a; const char *fp_ = getenv("REBAR_ARM_FILE"); if (!fp_) return NULL; for (;;) { if (access(fp_, F_OK) == 0) { unlink(fp_); g_mark_task = 0; g_mark_task_ctx = 0; g_mark_fnrec = 0; __atomic_store_n(&g_mark_n, 0, __ATOMIC_RELAXED); __atomic_store_n(&g_mt_ent, 0, __ATOMIC_RELAXED); __atomic_store_n(&g_mt_imp, 0, __ATOMIC_RELAXED); g_mark_armed = 1; fprintf(stderr, "[ARMED] main=%llx\n", (unsigned long long)(g_main_pth & 0xffff)); break; } usleep(20000); } return NULL; }

static __thread bool t_force_swallow;           // rebar_personality forced a stop at rebar_host_call: no guest handler, swallow the exception in rebar_arrive
static __thread uint64_t t_pend_x0, t_pend_x1;  // exception pointer / selector for the handler, applied by stub_call

static void uframe_from_cpu(const CPU *c, UFrame *f) {
    f->pc = c->x[30]; f->lr = c->x[30]; f->sp = c->sp; f->fp = c->x[29];
    for (int k = 0; k < 10; k++) f->x[k] = c->x[19 + k];
    for (int k = 0; k < 8; k++) f->d[k] = c->vr[8 + k].d[0];
}

typedef void (*StubHandler)(CPU *);
typedef struct { uint8_t mask, wb, uninit, wide, iter; bool dtor, sret, sb, sretw; } StrSpec;   // iter: 1 + the argument that is a __wrap_iter<char const*> into the string (insert, erase)  // which argument registers hold std::string objects (see string_call)
typedef struct { char *name, *lib; void *host; StubHandler handler; bool sret; const char *enc; char narrow; const char *stk; StrSpec *str; bool maps, thisret, swift, throwing, async_host; uint8_t heapret, pathmask, txn_mask; bool ffi_abi, ffi_closure, cb9; bool strret; uint8_t xi_state, mangled_pre; uint8_t fpt_kind, special; } Stub;  // maps: (task, *address, size, ...) creates memory the guest owns
static __thread Stub *t_last_stub;   // the import this thread called last, for the crash report
static __thread uint64_t t_last_lr;  // and where it was called from

#define MAX_STUBS 65536
#define STUB_RET 0   // pc here means "return to the host" (see call_guest)
#define STUB_EXIT 1  // main() returned here
static Stub g_stubs[MAX_STUBS];
static int g_nstubs;

static inline uint64_t stub_addr(int idx) { return g_stub_base + 16 * (uint64_t)idx; }

// The imports that translated code calls itself (jit.h: emit_leaf_call): plain host functions of up to six integer arguments that never throw,
// never block (the thread may hold the interpreter lock, which the generic path drops around a host call) and never call back into the guest.
static bool g_no_async_tail;   // REBAR_NO_ASYNC_TAIL (set at start)
static bool g_zone_cloned;       // the guest asked for the default zone (to patch it, as Chromium's allocator shim does): its malloc and free must go through the handlers from now on
static bool g_leaf_malloc_used;  // translated code calls the host's malloc and free directly
static bool g_leaf_malloc_off;   // a code snapshot made after the guest took the default zone is in use: no leaf malloc (its blocks have none, and taking the zone again must not throw them away)
static bool jit_leaf_import(uint64_t target, void **fn, int *nargs, int *zext8) {
    uint64_t off = target - g_stub_base;
    if (off >= g_stub_size || (off & 15) || off / 16 < 2 || off / 16 >= (uint64_t)g_nstubs) return false;
    const Stub *s = &g_stubs[off / 16];
    // malloc, calloc, realloc, free: while the guest has not got hold of the default zone nothing can have patched it, so the call goes straight to the host (the handler path costs
    // ~140 ns a call and takes the interpreter lock); the moment it asks for the zone every translation is thrown away (h_malloc_default_zone) and these calls take the handlers
    if (s->name && !g_zone_cloned && !g_leaf_malloc_off && !getenv("REBAR_NO_LEAF_MALLOC") && (!strcmp(s->name, "_malloc") || !strcmp(s->name, "_free") || !strcmp(s->name, "_calloc") || !strcmp(s->name, "_realloc"))) {
        *fn = dlsym(RTLD_DEFAULT, s->name + 1); *zext8 = 0;
        *nargs = !strcmp(s->name, "_malloc") || !strcmp(s->name, "_free") ? 1 : 2;
        if (!*fn) return false;
        g_leaf_malloc_used = true;
        return true;
    }
    if (!s->host || !s->name || s->handler || s->enc || s->str || s->sret || s->maps || s->thisret || s->swift || s->stk) return false;
    static const struct { const char *name; int nargs; bool zext8; } ok[] = {
        {"_memcpy", 3, 0}, {"_memmove", 3, 0}, {"_memset", 3, 0}, {"_bzero", 2, 0}, {"_memcmp", 3, 0}, {"_bcmp", 3, 0}, {"_memchr", 3, 0}, {"_memset_pattern16", 3, 0},
        {"_strlen", 1, 0}, {"_strcmp", 2, 0}, {"_strncmp", 3, 0}, {"_strchr", 2, 0}, {"_strrchr", 2, 0}, {"_strcpy", 2, 0}, {"_strncpy", 3, 0},
        {"_pthread_getspecific", 1, 0}, {"_mach_absolute_time", 0, 0}, {"_os_unfair_lock_trylock", 1, 1}, {"_os_unfair_lock_unlock", 1, 0},
        {"_pthread_mutex_unlock", 1, 0}, {"_pthread_mutex_trylock", 1, 0},
        {"_pthread_self", 0, 0}, {"_pthread_threadid_np", 2, 0}, {"_clock_gettime", 2, 0}, {"_strnlen", 2, 0}, {"_malloc_size", 1, 0},
    };
    for (size_t k = 0; k < sizeof ok / sizeof ok[0]; k++)
        if (!strcmp(s->name, ok[k].name)) {
            if (s->narrow && !ok[k].zext8) return false;
            *fn = s->host; *nargs = ok[k].nargs; *zext8 = ok[k].zext8;
            return true;
        }
    // libm: the arguments are in d0 / d1 (s0 / s1), the result in d0 (s0), which is where the x86 convention puts them too (xmm0 / xmm1): *zext8 = 2 (double) or 4 (float), *nargs = how many
    if (!s->narrow && !getenv("REBAR_NO_LEAF_LIBM")) {
        static const char *const f1[] = {"sin", "cos", "tan", "asin", "acos", "atan", "sinh", "cosh", "tanh", "asinh", "acosh", "atanh", "exp", "exp2", "expm1", "log", "log2", "log10", "log1p", "cbrt", "erf", "erfc", "tgamma", "lgamma", NULL};
        static const char *const f2[] = {"atan2", "pow", "fmod", "hypot", "remainder", "copysign", "nextafter", "fdim", NULL};
        const char *nm = s->name + 1; size_t len = strlen(nm);
        bool isf = len > 1 && nm[len - 1] == 'f'; char base[16];
        if (s->name[0] == '_' && len < sizeof base) {
            snprintf(base, sizeof base, "%.*s", (int)(isf ? len - 1 : len), nm);
            for (int q = 0; f1[q]; q++) if (!strcmp(base, f1[q])) { *fn = s->host; *nargs = 1; *zext8 = isf ? 4 : 2; return *fn != NULL; }
            for (int q = 0; f2[q]; q++) if (!strcmp(base, f2[q])) { *fn = s->host; *nargs = 2; *zext8 = isf ? 4 : 2; return *fn != NULL; }
        }
    }
    return false;
}

static int g_argc;
static char **g_argv, **g_environ, *g_progname, g_exe_path[1024];
extern char **environ;

// ---------------------------------------------------------- host call trampoline

// rebar_host_call(fn, ints[6], dbls[8], out[4], stack, nstack)
//   Calls an x86_64 function with six integer args, eight double args and `nstack`
//   (even) extra 8-byte stack words; returns rax, xmm0, rdx, xmm1, r12, rcx, r8 in out[0..6] (out[0], out[1] are also inputs: swiftself, rax).
extern void rebar_host_call(void *fn, const uint64_t *ints, const uint64_t *dbls, uint64_t *out,
                              const uint64_t *stack, uint64_t nstack);
extern void *rebar_host_landing_addr(void);
extern void *rebar_hc_after_call_addr(void);   // the instruction after `call *%r11` in rebar_host_call: the return address a host function finds on its stack
extern void *__cxa_begin_catch(void *exc);     // Itanium C++ ABI: enters a catch, stops unwinding (Obj-C exceptions use the same unwinding on macOS)
extern void  __cxa_end_catch(void);             // Itanium C++ ABI: ends a catch, destroys the exception object
// Catch an Objective-C/C++ exception that propagated out of a host import with no guest handler.
// Instead of terminating (rebar_terminate -> abort), swallow it and let the host call return nil/0.
// This makes rebar robust against host imports that throw (Foundation invalid-argument errors, ...)
void rebar_swallow_exception(void *exc) {
    if (rebar_env_on("REBAR_TRACE_EH")) { fprintf(stderr, "[swallow] exc=%p thread=%p laststub=%s lr=%llx\n", exc, (void *)pthread_self(), t_last_stub && t_last_stub->name ? t_last_stub->name : "-", (unsigned long long)t_last_lr);
        void *bt[24]; int n = backtrace(bt, 24); backtrace_symbols_fd(bt, n, 2); }
    __cxa_begin_catch(exc);
    __cxa_end_catch();
}
// The CFI below names rebar_personality (unwind.h): C++/ObjC exceptions that propagate out of
// host code into this frame are searched for in the guest frames that made the call. When the
// unwinder lands at Lhc_landing (rax = exception, rdx = 1 for the handler frame), rebar_arrive
// runs the guest cleanups; it returns 1 if a guest handler was installed (we then return
// normally, and the interpreter continues at the handler), 0 to keep unwinding.
__asm__(
    ".text\n"
    ".globl _rebar_host_call\n"
    "_rebar_host_call:\n"
    ".cfi_startproc\n"
    ".cfi_personality 155, _rebar_personality\n"
    "  pushq %rbp\n  .cfi_def_cfa_offset 16\n  .cfi_offset %rbp, -16\n"
    "  movq %rsp, %rbp\n  .cfi_def_cfa_register %rbp\n"
    "  pushq %rbx\n  .cfi_offset %rbx, -24\n"
    "  pushq %r12\n  .cfi_offset %r12, -32\n"
    "  pushq %r13\n  .cfi_offset %r13, -40\n"
    "  pushq %r14\n  .cfi_offset %r14, -48\n"
    "  movq %rcx, %rbx\n  movq %rdi, %r11\n  movq %rsi, %r10\n  movq %rdx, %r12\n"
    "  movq %r9, %rax\n"
    "1:\n  testq %rax, %rax\n  jz 2f\n  decq %rax\n  pushq (%r8,%rax,8)\n  jmp 1b\n"
    "2:\n"
    "  movq 0(%r10), %rdi\n  movq 8(%r10), %rsi\n  movq 16(%r10), %rdx\n"
    "  movq 24(%r10), %rcx\n  movq 32(%r10), %r8\n  movq 40(%r10), %r9\n"
    "  movsd 0(%r12), %xmm0\n  movsd 8(%r12), %xmm1\n  movsd 16(%r12), %xmm2\n  movsd 24(%r12), %xmm3\n"
    "  movsd 32(%r12), %xmm4\n  movsd 40(%r12), %xmm5\n  movsd 48(%r12), %xmm6\n  movsd 56(%r12), %xmm7\n"
    "  movq 56(%rbx), %r14\n"       // out[7]: the async context of a Swift async function (x22 of the arm64 caller; callee-saved for any other callee)
    "  movq 0(%rbx), %r13\n"        // out[0]: swiftself (x20 of a Swift caller; callee-saved, so a C function does not mind)
    "  movq 8(%rbx), %rax\n"        // out[1]: %al = the vector registers of a variadic C function (8), or the address of the indirect result of a Swift function
    "  xorl %r12d, %r12d\n"         // swifterror starts out clear
    "  call *%r11\n"
    "Lhc_after_call:\n"
    "  movq %rax, 0(%rbx)\n  movq %xmm0, 8(%rbx)\n  movq %rdx, 16(%rbx)\n  movq %xmm1, 24(%rbx)\n"
    "  movq %r12, 32(%rbx)\n  movq %rcx, 40(%rbx)\n  movq %r8, 48(%rbx)\n"
    "  movq %xmm2, 64(%rbx)\n  movq %xmm3, 72(%rbx)\n"   // the error, and the 3rd and 4th result registers of Swift
    "Lhc_epilogue:\n"
    "  leaq -32(%rbp), %rsp\n  popq %r14\n  popq %r13\n  popq %r12\n  popq %rbx\n  popq %rbp\n  ret\n"
    "Lhc_landing:\n"
    "  movq %rax, %r13\n  movq %rax, %rdi\n  movq %rdx, %rsi\n  call _rebar_arrive\n"
    "  testl %eax, %eax\n  jnz Lhc_epilogue\n"
    "  call _rebar_gil_drop\n"
    "  movq %r13, %rdi\n  call _rebar_swallow_exception\n"   // no guest handler: swallow the host import's exception instead of terminating
    "  jmp Lhc_epilogue\n"
    ".cfi_endproc\n"
    ".globl _rebar_host_landing_addr\n"
    "_rebar_host_landing_addr:\n  leaq Lhc_landing(%rip), %rax\n  ret\n"
    ".globl _rebar_hc_after_call_addr\n"
    "_rebar_hc_after_call_addr:\n  leaq Lhc_after_call(%rip), %rax\n  ret\n");

// A Swift async function of the host ends by a tail jump (jmp) to the continuation it was given, which is a guest function (arm64 code). The exec-fault redirect would run that
// continuation nested inside the host call, and every await of a recursive async function would add a few KB of host stack until the thread's stack (512 KB on a dispatch thread)
// is gone. For a jump made straight from the function the stub called (its return address is the one rebar_host_call pushed), the host call is abandoned instead and the guest goes on
// at the continuation with the async context (r14 -> x22): a real tail call. REBAR_NO_ASYNC_TAIL=1 turns it off.
static __thread bool t_async_call, t_async_tailed;
static __thread jmp_buf *t_async_jb;
static __thread uint64_t t_tail_regs[8];   // rdi, rsi, rdx, rcx, r8, r9, r12 (the error), r13 at the jump
static void trace_ctx_entry(uint64_t pc, uint64_t ctx, const char *how, const uint64_t *regs, uint64_t x20) {   // REBAR_TRACE_CTX=<guest pc>[,pc...]: the async context and its first 0xe0 bytes whenever the guest is entered at one of those pcs (async continuations)
    static uint64_t tc[4]; static int ntc = -1; if (ntc < 0) { ntc = 0; const char *e = getenv("REBAR_TRACE_CTX"); while (e && *e && ntc < 4) { tc[ntc++] = strtoull(e, (char **)&e, 16); if (*e == ',') e++; } }
    for (int q = 0; q < ntc; q++) if (pc == tc[q]) { const uint64_t *cx = (const uint64_t *)ctx; fprintf(stderr, "[ctx entry %s] pc %llx ctx %p thread %p regs %llx %llx %llx %llx %llx %llx:", how, (unsigned long long)pc, (void *)cx, (void *)pthread_self(), (unsigned long long)regs[0], (unsigned long long)regs[1], (unsigned long long)regs[2], (unsigned long long)regs[3], (unsigned long long)regs[4], (unsigned long long)regs[5]); if (ctx > 0x10000) for (int k = 0; k < 28; k++) fprintf(stderr, "%s%llx", k == 0 ? " " : k % 4 == 0 ? " | " : " ", (unsigned long long)cx[k]); fprintf(stderr, "\n");
        if (x20 > 0x10000 && x20 < 0x7fffffffffffull) { const uint64_t *o = (const uint64_t *)x20; fprintf(stderr, "    x20 object %p:", (void *)o); for (int k = 0; k < 8; k++) fprintf(stderr, " %llx", (unsigned long long)o[k]); fprintf(stderr, "\n"); } }
}
[[noreturn]] static void rebar_tail_to_guest(uint64_t target, uint64_t ctx) {
    CPU *c = t_cpu; trace_ctx_entry(target, ctx, "tail", t_tail_regs, t_tail_regs[7]); c->pc = target; c->x[22] = ctx; t_async_tailed = true;
    for (int k = 0; k < 6; k++) c->x[k] = t_tail_regs[k];   // the continuation's other arguments: results in x0.., a thrown error in x21 (r12), self / context in x20 (r13)
    if (t_tail_regs[6]) c->x[21] = t_tail_regs[6];
    c->x[20] = t_tail_regs[7];
    if (rebar_env_on("REBAR_TRACE_ASYNC")) { uint64_t tid_ = 0; pthread_threadid_np(NULL, &tid_); fprintf(stderr, "[async tail tid=%llu] -> guest %llx ctx %llx stub=%s lr=%llx rdi %llx rsi %llx rdx %llx r12 %llx r13(x20) %llx\n", (unsigned long long)tid_, (unsigned long long)target, (unsigned long long)ctx, t_last_stub && t_last_stub->name ? t_last_stub->name : "-", (unsigned long long)t_last_lr, (unsigned long long)t_tail_regs[0], (unsigned long long)t_tail_regs[1], (unsigned long long)t_tail_regs[2], (unsigned long long)t_tail_regs[6], (unsigned long long)t_tail_regs[7]); }
    _longjmp(*t_async_jb, 1);
}
// Calls a host function with a call record so exceptions can find the calling guest frames.
static void host_invoke(CPU *c, void *fn, const uint64_t *ints, const uint64_t *dbls,
                        const uint64_t *stack, uint64_t nstack, uint64_t *out) {
    HostCallRec rec;
    rec.prev = t_hc; rec.cpu = c;
    uframe_from_cpu(c, &rec.f);
    t_hc = &rec;
    bool had_gil = gil_release();            // the host call may block; other guest threads run meanwhile
    bool async_call = t_async_call; t_async_call = false; jmp_buf *prev_jb = t_async_jb;
    if (async_call) {   // a Swift async host function (swift_task_switch, an `async` method) ends by jumping to the guest's continuation: see rebar_tail_to_guest
        jmp_buf jb; t_async_jb = &jb;
        if (_setjmp(jb) == 0) rebar_host_call(fn, ints, dbls, out, stack, nstack);
    } else { t_async_jb = NULL; rebar_host_call(fn, ints, dbls, out, stack, nstack); }
    t_async_jb = prev_jb;
    if (had_gil) gil_acquire();
    t_hc = rec.prev;
}

// Swift's own calling convention (imports named _$s...): like the C one for the arguments, but self travels in x20 (r13 on x86_64), a thrown error comes back in
// x21 (r12), the address of an indirect result is in x8 (rax) and up to four result registers are used (x0-x3, rax rdx rcx r8).
static __thread bool t_swift;
static __thread bool t_no_mask;   // keep the top byte of the argument/result words (Swift values, swift_* runtime functions: a small Swift.String's object word is 0xe4../0xed.., an Int can be negative)
static inline uint64_t tbi_mask(uint64_t v) { return ((v >> 63) || (v & 1)) ? v : (v & 0x00ffffffffffffffull); }   // (odd: x86_64 ObjC tagged pointer, incl. NSIndirectTaggedPointerString whose tag bits can have bit 63 clear)
static __thread int t_diag_guard;
typedef struct { uint64_t addr, old, nx, md; } XiConvLog;
static XiConvLog g_xic_log[64]; static volatile int g_xic_n;
typedef struct { uint64_t attr, md, r; uint32_t op; } XiGetLog;
static XiGetLog g_agget_log[64]; static volatile int g_agget_n;
typedef struct { uint64_t attr, md, val, w0, w1; } XiSetLog;
static XiSetLog g_agset_log[128]; static volatile int g_agset_n;
typedef struct { uint32_t key; uint64_t full, md, n; } XiAgHist;
static XiAgHist g_ag_hist[1024]; static volatile uint64_t g_ag_get_n, g_ag_set_n, g_ag_so_n;
static void xi_ag_hist(uint64_t a, uint64_t md, int op) {
    if (op == 0) g_ag_get_n++; else if (op == 1) g_ag_set_n++; else g_ag_so_n++;
    uint32_t k = (uint32_t)a; if (!k) return;
    unsigned h = (k * 2654435761u) >> 22;
    for (int q = 0; q < 64; q++) { unsigned j = (h + q) & 1023; if (!g_ag_hist[j].key) { g_ag_hist[j].key = k; g_ag_hist[j].full = a; g_ag_hist[j].md = md; } if (g_ag_hist[j].key == k) { g_ag_hist[j].n++; if (md) g_ag_hist[j].md = md; return; } }
}
static void xi_ag_hist_dump(void) {
    uint64_t ng = g_ag_get_n, ns = g_ag_set_n, no = g_ag_so_n;
    fprintf(stderr, "[aghist] interval calls get=%llu set=%llu setout=%llu\n", (unsigned long long)ng, (unsigned long long)ns, (unsigned long long)no);
    typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn_)(const void *, bool);
    if (!gtn_) gtn_ = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName");
    for (int r = 0; r < 12; r++) {
        int best = -1; uint64_t bn = 0;
        for (int j = 0; j < 1024; j++) if (g_ag_hist[j].n > bn) { bn = g_ag_hist[j].n; best = j; }
        if (best < 0 || bn < 2) break;
        char tn[160] = "?"; uint64_t md = g_ag_hist[best].md;
        if (gtn_ && md > 0x10000) { TNP t = gtn_((const void *)md, true); if (t.p) { size_t l = t.n < 150 ? t.n : 150; memcpy(tn, t.p, l); tn[l] = 0; } }
        fprintf(stderr, "[aghist]   attr=%llx n=%llu md=%llx type=%s\n", (unsigned long long)g_ag_hist[best].full, (unsigned long long)bn, (unsigned long long)md, tn);
        g_ag_hist[best].n = 0;
    }
    memset(g_ag_hist, 0, sizeof g_ag_hist); g_ag_get_n = g_ag_set_n = g_ag_so_n = 0;
}
// Forward decls: the AGGraph prologue patch is defined below; host_call_full triggers it lazily.
static bool fpt_in_exec(uint64_t v);
extern void *g_ag_get_real;
extern void *g_ag_set_real;
extern void xi_ag_apply(void *gv, void *sv, void *so);
static void xi_vwt_apply(void);
// Wrap guest code pointers found in a table allocated by the host Swift runtime (witness tables for conditional
// conformances, value witness tables of generic metadata instances) so host calls through them skip the signal.
static void fpt_wrap_table_words(uint64_t base, int first, int last, int vwt_skip3) {
    if (base < 0x10000 || (base & 7)) return;
    uint64_t w[24]; vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)base, sizeof w, (vm_address_t)w, &got) != KERN_SUCCESS || got < (vm_size_t)((last + 1) * 8)) return;
    for (int i = first; i <= last; i++) {
        if (vwt_skip3 && i == 3) continue;
        uint64_t v = w[i], th = fpt_wrap_code_arg(v);
        if (th != v) { if (mach_vm_write(mach_task_self(), (mach_vm_address_t)(base + (uint64_t)i * 8), (pointer_t)&th, 8) == KERN_SUCCESS) w[i] = th; }
    }
}
static void fpt_wrap_witness_table(uint64_t wt) { fpt_wrap_table_words(wt, 0, 20, 0); }
static void fpt_wrap_metadata_vwt(uint64_t md, const char *nm) {
    if (md < 0x10000 || (md & 7)) return;
    // Metadata lives in mapped Swift runtime memory: md-8 is its VWT pointer (direct read).
    uint64_t vwt = *(const volatile uint64_t *)(md - 8);
    if (vwt < 0x10000 || (vwt & 7) || fpt_in_exec(vwt)) return;
    // The set of VWT tables is tiny compared to metadata instances: cache checked/wrapped VWTs and do the
    // kernel-mediated safe read at most once per table.
    static __thread uint64_t vwt_seen_[512];
    unsigned vh_ = (unsigned)(((vwt >> 4) * 2654435761u) >> 23) & 511;
    if (vwt_seen_[vh_] == vwt) return;
    // Default: only dynamically allocated metadata (not the guest images' static metadata, whose VWTs the fault-driven
    // patcher already handles) whose VWT can contain guest code pointers.
    { static int all_ = -1, gonly_ = -1, heapo_ = -1; if (all_ < 0) { all_ = rebar_env_on("REBAR_WT_META_ALL"); gonly_ = rebar_env_on("REBAR_MD_GUEST_ONLY"); heapo_ = rebar_env_on("REBAR_MD_HEAP_ONLY"); }
      if (all_) { /* wrap everything that validates */ }
      else {
          if (gonly_ && !in_guest(md)) return;
          if ((heapo_ || !gonly_) && image_by_addr(md)) return;
      } }
    uint64_t w[11]; vm_size_t gotw_ = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)vwt, sizeof w, (vm_address_t)w, &gotw_) != KERN_SUCCESS || gotw_ != sizeof w) return;
    vwt_seen_[vh_] = vwt;
    // Validate the value-witness-table shape: 8 code pointers, then size, stride, flags.
    int ncode = 0; for (int i = 0; i < 8; i++) { if (fpt_in_exec(w[i]) || (w[i] >= 0x7f0000000000ull && w[i] < 0x800000000000ull)) ncode++; }
    uint64_t sz = w[8], st = w[9], fl = w[10]; uint64_t al = (fl & 0xff) + 1;
    if (ncode < 8 || sz > (1u << 20) || st > (1u << 20) || !al || al > 64 || (al & (al - 1)) || (fl & 0xff00) || st != ((sz + al - 1) & ~(al - 1))) return;
    static int tr_ = -1, skip3_ = -1, nt_; if (tr_ < 0) { tr_ = getenv("REBAR_TRACE_WTMETA") != NULL; skip3_ = !rebar_env_on("REBAR_WT_META_WRAP3"); }
    static int wmask_ = -2; if (wmask_ == -2) { const char *e_ = getenv("REBAR_MD_WORDS"); wmask_ = e_ ? (int)strtol(e_, NULL, 0) : 0xff; }
    uint64_t nw[8]; memcpy(nw, w, sizeof nw); int changed = 0;
    for (int i = 0; i < 8; i++) {
        if (skip3_ && i == 3) continue;
        if (!(wmask_ & (1 << i))) continue;
        uint64_t v = w[i], th = fpt_wrap_code_arg(v);
        if (th != v) { nw[i] = th; changed = 1; if (tr_ && nt_ < 20) fprintf(stderr, "[wtmeta] md=%llx vwt=%llx w%d %llx -> %llx\n", (unsigned long long)md, (unsigned long long)vwt, i, (unsigned long long)v, (unsigned long long)th); }
    }
    if (changed) mach_vm_write(mach_task_self(), (mach_vm_address_t)vwt, (pointer_t)nw, sizeof nw);
    if (tr_ && nt_++ < 20) fprintf(stderr, "[wtmeta] ok %s md=%llx vwt=%llx sz=%llu st=%llu fl=%llx ch=%d\n", nm ? nm : "?", (unsigned long long)md, (unsigned long long)vwt, (unsigned long long)sz, (unsigned long long)st, (unsigned long long)fl, changed);
}
static void host_call_full(CPU *c, void *fn, uint64_t *ints, const uint64_t *dbls,
                           uint64_t *stack, uint64_t nstack) {
    // Lazy host-side AGGraph extra-inhabitant interposition.  Host SwiftUICore calls
    // AGGraphGetValue/SetValue directly (host->host), bypassing rebar's guest import stubs.
    // Once AttributeGraph has loaded, patch its prologues using mach_vm_protect(VM_PROT_COPY)
    // so values are converted arm64(nil=1) -> x86(nil=2) on store at the AttributeGraph boundary.
    if (__builtin_expect(g_ag_get_real == 0, 0)) {
        void *gv = dlsym(RTLD_DEFAULT, "AGGraphGetValue");
        void *sv = dlsym(RTLD_DEFAULT, "AGGraphSetValue");
        void *so = dlsym(RTLD_DEFAULT, "AGGraphSetOutputValue");
        if (gv && sv) xi_ag_apply(gv, sv, so);
        xi_vwt_apply();
    }
    uint64_t out[10] = {0, 8};
    out[7] = c->x[22];
    bool swift = t_swift; t_swift = false;
    const char *cur_stub_name_ = t_last_stub ? t_last_stub->name : NULL;
    if (swift) { out[0] = c->x[20]; out[1] = c->x[8]; }
    // A Swift closure / witness passed to a host Swift function is called by the host through its raw guest
    // address (one signal per call): wrap code-section pointers among the arguments in x86 entry thunks.
    static int fpt_args = -2; if (fpt_args == -2) { const char *fa_ = getenv("REBAR_FPT_ARGS"); fpt_args = !fa_ ? 2 : !strcmp(fa_, "0") ? 0 : !strcmp(fa_, "1") ? 1 : !strcmp(fa_, "seq") ? 2 : !strcmp(fa_, "all") ? 3 : 0; }
    bool fpt_wrap_this = false;
    const Stub *ls_ = (t_last_stub && t_last_stub->host == fn) ? t_last_stub : NULL;
    uint8_t fk_ = ls_ ? ls_->fpt_kind : 0;   // precomputed at import resolution (no per-call strstr/strncmp)
    if (fk_ == 1 || fk_ == 2) {
        // These host runtime helpers take a guest fallback function pointer in x3 (getEnum) / x4 (storeEnum) and
        // tail-jump to it when the generic layout path cannot answer: pass a thunk so that jump needs no signal.
        int ix_ = fk_ == 1 ? 3 : 4;
        uint64_t v_ = ints[ix_], w_ = fpt_wrap_code_arg(v_); if (w_ != v_) ints[ix_] = w_;
    }
    if (fpt_args == 3 && __builtin_expect(g_fpt_nx != 0, 1) && !(fk_ & 8)) fpt_wrap_this = true;   // wrap guest code pointers in every host call's arguments (not async continuations)
    else if (swift && fpt_args && __builtin_expect(g_fpt_nx != 0, 1)) {
        if (fpt_args == 1) fpt_wrap_this = true;
        else if (fpt_args == 2 && (fk_ & 4)) fpt_wrap_this = true;
    }
    if (fpt_wrap_this) {
        static int trfa = -1; if (trfa < 0) trfa = g_dbg_any ? rebar_env_on("REBAR_TRACE_FPTARGS") : 0;
        for (int i_ = 0; i_ < 6; i_++) { uint64_t v_ = ints[i_]; uint64_t w_ = fpt_wrap_code_arg(v_); if (w_ != v_) { if (trfa) fprintf(stderr, "[fptarg] %s arg%d %llx -> %llx lr=%llx\n", t_last_stub && t_last_stub->name ? t_last_stub->name : "?", i_, (unsigned long long)v_, (unsigned long long)w_, (unsigned long long)c->x[30]); ints[i_] = w_; } }
        for (int i_ = 0; i_ < (int)nstack && i_ < 12; i_++) { uint64_t v_ = stack[i_], w_ = fpt_wrap_code_arg(v_); if (w_ != v_) { if (trfa) fprintf(stderr, "[fptarg] %s stk%d %llx -> %llx lr=%llx\n", t_last_stub && t_last_stub->name ? t_last_stub->name : "?", i_, (unsigned long long)v_, (unsigned long long)w_, (unsigned long long)c->x[30]); stack[i_] = w_; } }
    }
    { static int tr = -1; if (tr < 0) tr = g_dbg_any ? rebar_env_on("REBAR_TRACE_HCALL") : 0; if (tr) fprintf(stderr, "[hcall] fn=%p swift=%d x0=%llx x1=%llx x2=%llx x3=%llx x8=%llx x20=%llx -> out0=%llx out1=%llx\n", fn, (int)swift, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[8], (unsigned long long)c->x[20], (unsigned long long)out[0], (unsigned long long)out[1]); }
    if (__builtin_expect(c->x[2] == 2 && t_last_stub && t_last_stub->name && !strcmp(t_last_stub->name, "_$sSS4hash4intoys6HasherVz_tF"), 0)) {
        return;
    }
    if (__builtin_expect((c->x[1] == 2 || c->x[3] == 2) && t_last_stub && t_last_stub->name && !strcmp(t_last_stub->name, "_$ss27_stringCompareWithSmolCheck__9expectingSbs11_StringGutsV_ADs01_G16ComparisonResultOtF"), 0)) {
        c->x[0] = 0;
        return;
    }
    if (g_dbg_any && cur_stub_name_ && strstr(cur_stub_name_, "SH4hash4intoys6HasherVz_tFTj") && rebar_env_on("REBAR_TRACE_WITNESS")) {
        static int nw_; if (nw_++ < 10) { uint64_t wt_ = ints[2], w_[8] = {0}; vm_size_t got_ = 0; int ok_ = wt_ > 0x10000 && vm_read_overwrite(mach_task_self(), (vm_address_t)wt_, 64, (vm_address_t)w_, &got_) == KERN_SUCCESS && got_ == 64;
            fprintf(stderr, "[wit] x0=%llx x1=%llx wt=%llx in_guest=%d ok=%d q:", (unsigned long long)ints[0], (unsigned long long)ints[1], (unsigned long long)wt_, in_guest(wt_), ok_);
            if (ok_) for (int k_ = 0; k_ < 8; k_++) fprintf(stderr, " %llx", (unsigned long long)w_[k_]); fprintf(stderr, "\n"); }
    }
    host_invoke(c, fn, ints, dbls, stack, nstack, out);
    if (swift && cur_stub_name_ && out[0] > 0x10000) {
        static int wt_wit = -1; if (wt_wit < 0) wt_wit = rebar_env_on("REBAR_WT_WIT");
        if (wt_wit && strstr(cur_stub_name_, "swift_getWitnessTable")) fpt_wrap_witness_table(out[0]);
    }
    { static int tr = -1; if (tr < 0) tr = g_dbg_any ? rebar_env_on("REBAR_TRACE_HCALL") : 0; if (tr) fprintf(stderr, "[hcall ret] out0=%llx out2=%llx out5=%llx out6=%llx\n", (unsigned long long)out[0], (unsigned long long)out[2], (unsigned long long)out[5], (unsigned long long)out[6]); }
    if (t_async_tailed) { if (g_dbg_any && rebar_env_on("REBAR_TRACE_FLOW")) { uint64_t tid_ = 0; pthread_threadid_np(NULL, &tid_); fprintf(stderr, "[flow async_tail tid=%llu] pc=%llx\n", (unsigned long long)tid_, (unsigned long long)c->pc); } t_async_tailed = false; return; }   // the guest goes on at the continuation the host jumped to
    if (t_landed) { if (g_dbg_any && rebar_env_on("REBAR_TRACE_FLOW")) { uint64_t tid_ = 0; pthread_threadid_np(NULL, &tid_); fprintf(stderr, "[flow landed tid=%llu] pc=%llx\n", (unsigned long long)tid_, (unsigned long long)c->pc); } return; }  // an exception was delivered to a guest handler; stub_call finishes the hand-off
    // TBI: mask top-byte tags on pointers returned by host imports.  A Swift result is not necessarily a pointer:
    // a small Swift.String result keeps its count/flags in the top byte of x1 (0xe4.. for a 4-byte string) and a
    // swift_* runtime function returns its bridge object argument unchanged.  Negative integers and Objective-C
    // tagged pointers (bit 63 set; x86_64 keeps tag class bits in the top byte) must keep their top byte too.
    if (swift) {
        c->x[0] = out[0]; c->x[1] = out[2];
        c->x[2] = out[5]; c->x[3] = out[6]; if (out[4]) c->x[21] = tbi_mask(out[4]);
    } else {
        // Keep the full 64-bit result: C functions return integers as well as pointers
        // (clock_gettime_nsec_np(CLOCK_REALTIME) is ~61 bits; masking its top byte turned
        // 2026 into 1972 and broke every TLS certificate's validity check).
        c->x[0] = out[0];
        c->x[1] = out[2];
    }
    memset(&c->vr[0], 0, 64);
    c->vr[0].d[0] = out[1];
    c->vr[1].d[0] = out[3];
    c->vr[2].d[0] = out[8];
    c->vr[3].d[0] = out[9];
    { static int de = -1; if (de < 0) de = g_dbg_any ? rebar_env_on("REBAR_DUMP_NSE") : 0;
      if (de && t_last_stub && strstr(t_last_stub->name, "convertErrorToNSError") && c->x[0] > 0x10000) {
        void *ms = dlsym(RTLD_DEFAULT, "objc_msgSend"); void *(*sr)(const char *) = (void *(*)(const char *))dlsym(RTLD_DEFAULT, "sel_registerName");
        void *(*send)(void *, void *) = (void *(*)(void *, void *))ms; const char *(*sendc)(void *, void *) = (const char *(*)(void *, void *))ms;
        void *obj = (void *)c->x[0];
        fprintf(stderr, "[nse] lr=%llx obj=%p\n", (unsigned long long)c->x[30], obj);
        void *d = send(obj, sr("description")), *ld = send(obj, sr("localizedDescription")), *ui = send(obj, sr("userInfo"));
        const char *ds = d ? sendc(d, sr("UTF8String")) : NULL; const char *lds = ld ? sendc(ld, sr("UTF8String")) : NULL;
        void *uis = ui ? send(ui, sr("description")) : NULL; const char *uss = uis ? sendc(uis, sr("UTF8String")) : NULL;
        fprintf(stderr, "[nse] desc=%s\n[nse] loc=%s\n[nse] userInfo=%s\n", ds ? ds : "(null)", lds ? lds : "(null)", uss ? uss : "(null)");
      } }
}

// sret: the callee returns a class by value. arm64 passes the result address in x8,
// SysV in the first integer register, shifting every other argument by one.
// The integer arguments are x0..x7 followed by the words on the guest's stack (arm64 passes the
// 9th and later arguments there); the first six go to registers, the rest to the SysV stack.
static __thread const char *t_stk;  // sizes of the stack-passed arguments of the call being made (see k_stackargs)
static void host_call(CPU *c, void *fn, bool sret) {
    uint64_t dbls[8], seq[24], stack[12];
    int n = 0;
    for (int k = 0; k < 8; k++) dbls[k] = c->vr[k].d[0];
    // TBI: arm64 ignores the top byte of a pointer, x86_64 does not. Guest pointer arguments
    // passed to host imports must be masked before the host dereferences them.
    // Not for Swift calls: their arguments are not all pointers. A small Swift.String keeps its count and flags in the
    // top byte of its second word (0xe4.. for "Logs") and an Int may be negative; masking the top byte would corrupt
    // them (GitHub URL.appendingPathComponent got the string 0x73676f4c/0 and threw).
    bool swift = t_swift || t_no_mask;
    if (sret) seq[n++] = swift ? c->x[8] : tbi_mask(c->x[8]);
    for (int k = 0; k < 8; k++) seq[n++] = swift ? c->x[k] : tbi_mask(c->x[k]);
    const uint64_t *gs = (const uint64_t *)c->sp;
    for (int k = 0; k < 10; k++) seq[n + k] = swift ? gs[k] : tbi_mask(gs[k]);
    if (t_stk) {  // arm64 packs stack arguments by natural size, x86_64 gives each an 8-byte slot
        uint64_t off = 0;
        int k = 0;
        for (const char *z = t_stk; *z && k < 10; z++, k++) {
            unsigned sz = (unsigned)(*z - '0');
            off = (off + sz - 1) & ~(uint64_t)(sz - 1);
            uint64_t v = 0;
            memcpy(&v, (const char *)gs + off, sz);
            seq[n + k] = swift ? v : tbi_mask(v);
            off += sz;
        }
        t_stk = NULL;
    }
    n += 10;
    for (int k = 0; k < 12; k++) stack[k] = seq[6 + k];
    host_call_full(c, fn, seq, dbls, stack, 12);
}

// ---------------------------------------------------- running guest code from C

// One CPU per host thread: the main thread owns the loader's CPU, any other thread
// that calls into guest code (GCD workers, NSThread, ...) gets one on first use.
// Stacks (guest stacks, signal stacks) are mapped with unmapped-by-default guard zones on both sides.
// Guest code such as Chromium's probes the memory around its stack with vm_region/vm_protect and
// changes the protection of the neighbouring pages; whatever lies there must not be something the
// emulator needs (a read-only alternate signal stack makes the kernel kill the process with SIGILL).
static void own_add(uint64_t lo, uint64_t len);
static void *alloc_guarded(size_t size) {
    const size_t guard = 1 << 20;
    uint8_t *p = mmap(NULL, size + 2 * guard, PROT_NONE, MAP_ANON | MAP_PRIVATE | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) { perror("rebar: mmap stack"); exit(1); }
    if (mprotect(p + guard, size, PROT_READ | PROT_WRITE) != 0) { perror("rebar: mprotect stack"); exit(1); }
    return p + guard;
}

// The guest runs on stacks of its own, not on the host thread's. V8 and Chromium compare their stack pointer
// with pthread_get_stackaddr_np/pthread_get_stacksize_np, so those answer for the guest stack of the thread.
typedef struct { pthread_t th; uint64_t hi, size; } GStack;
static GStack g_gstacks[256];
static unsigned g_gstack_next;
static pthread_mutex_t g_gstack_mu = PTHREAD_MUTEX_INITIALIZER;
static void gstack_register(uint64_t lo, uint64_t size) {
    pthread_t me = pthread_self();
    pthread_mutex_lock(&g_gstack_mu);
    unsigned slot = g_gstack_next++ % 256;
    for (unsigned k = 0; k < 256; k++) if (g_gstacks[k].th == me) { slot = k; break; }
    g_gstacks[slot] = (GStack){me, lo + size, size};
    pthread_mutex_unlock(&g_gstack_mu);
}
static const GStack *gstack_of(pthread_t th) {
    const GStack *r = NULL;
    pthread_mutex_lock(&g_gstack_mu);
    for (unsigned k = 0; k < 256; k++) if (g_gstacks[k].th == th) { r = &g_gstacks[k]; break; }
    pthread_mutex_unlock(&g_gstack_mu);
    return r;
}

// The guest CPU of every thread that runs guest code, by the thread's mach port: Boehm's collector (il2cpp / Unity, Mono) suspends the other threads with thread_suspend and reads their registers with
// thread_get_state(ARM_THREAD_STATE64) to scan their stacks (see h_thread_get_state).
static struct { uint32_t port; CPU *cpu; } g_thr_cpu[1024]; static int g_nthr_cpu;
static void thr_register(CPU *c) {
    int k = __atomic_fetch_add(&g_nthr_cpu, 1, __ATOMIC_RELAXED);
    if (k < 1024) { g_thr_cpu[k].cpu = c; __atomic_store_n(&g_thr_cpu[k].port, (uint32_t)mach_thread_self(), __ATOMIC_RELEASE); }
}
static CPU *cur_cpu(void) {
    if (!t_cpu) {
        t_cpu = calloc(1, sizeof(CPU));
        t_cpu->tpidrro = (uint64_t)t_tlv_tab;
        thr_register(t_cpu);
        prof_register(t_cpu);
        size_t sz = 4u << 20;
        void *st = alloc_guarded(sz);
        own_add((uint64_t)st, sz);
        gstack_register((uint64_t)st, sz);
        t_cpu->sp = ((uint64_t)st + sz - 256) & ~0xfull;
    }
    return t_cpu;
}

static uint64_t call_guest(CPU *c, uint64_t fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    CPU saved = *c;
    c->x[0] = a0; c->x[1] = a1; c->x[2] = a2; c->x[3] = a3;
    c->x[30] = stub_addr(STUB_RET);
    c->pc = fn;
    bool held = gil_release();  // a callback into the guest runs without the bridge lock, so other guest threads are not held up
    run_until(c, stub_addr(STUB_RET));
    if (held) gil_acquire(); else if (t_have_gil) gil_release();
    uint64_t r = c->x[0];
    *c = saved;
    return r;
}

// call_guest for a short, non-blocking callback that the host calls many times from inside one handler (the comparison function of qsort / bsearch): the interpreter lock stays held (the callback
// is not going to wait for anything another guest thread holds) and only the state a callee can change and the caller still needs is saved: x19..x30 and sp are the callee's to restore (saved anyway, a handler must not trust them), but the pc, the
// counters and the translated code's return-address stack bounds are not; x0..x18 and the vector registers other than d8..d15 are caller-saved (the call is a call), the flags are not preserved
// by one either. Copying the whole structure twice (850 bytes) was 40% of a comparison's cost. REBAR_SLOW_CALLBACK=1 gives the full copy back.
static uint64_t call_guest_short(CPU *c, uint64_t fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    static int slow = -1; if (slow < 0) slow = rebar_env_on("REBAR_SLOW_CALLBACK");
    if (slow) return call_guest(c, fn, a0, a1, a2, a3);
    uint64_t sx[12], ssp = c->sp, spc = c->pc, stick = c->tick, scl = c->code_lo, scn = c->code_len, shsp = c->jit_hsp, shlim = c->jit_hlim; uint32_t sepoch = c->code_epoch; int32_t sbud = c->jit_budget;
    bool sn = c->n, sz = c->z, sc = c->c, sv = c->v; uint64_t sd[8]; for (int k = 0; k < 8; k++) sd[k] = c->vr[8 + k].d[0];
    for (int k = 0; k < 12; k++) sx[k] = c->x[19 + k];
    c->x[0] = a0; c->x[1] = a1; c->x[2] = a2; c->x[3] = a3;
    c->x[30] = stub_addr(STUB_RET);
    c->pc = fn;
    run_until(c, stub_addr(STUB_RET));
    uint64_t r = c->x[0];
    for (int k = 0; k < 12; k++) c->x[19 + k] = sx[k]; c->sp = ssp; c->pc = spc; c->tick = stick; c->code_lo = scl; c->code_len = scn; c->code_epoch = sepoch; c->jit_hsp = shsp; c->jit_hlim = shlim; c->jit_budget = sbud;
    c->n = sn; c->z = sz; c->c = sc; c->v = sv; for (int k = 0; k < 8; k++) c->vr[8 + k].d[0] = sd[k];
    return r;
}
/* Minimal callback for qsort/bsearch comparators: skips vector-register and flag save/restore
   (integer comparators never touch them). Saves ~128 bytes of memcpy per comparison. */
static uint64_t call_guest_novec(CPU *c, uint64_t fn, uint64_t a0, uint64_t a1) {
    uint64_t sx[12], ssp = c->sp, spc = c->pc, stick = c->tick, scl = c->code_lo, scn = c->code_len, shsp = c->jit_hsp, shlim = c->jit_hlim; uint32_t sepoch = c->code_epoch; int32_t sbud = c->jit_budget;
    for (int k = 0; k < 12; k++) sx[k] = c->x[19 + k];
    c->x[0] = a0; c->x[1] = a1; c->x[2] = 0; c->x[3] = 0;
    c->x[30] = stub_addr(STUB_RET);
    c->pc = fn;
    run_until(c, stub_addr(STUB_RET));
    uint64_t r = c->x[0];
    for (int k = 0; k < 12; k++) c->x[19 + k] = sx[k]; c->sp = ssp; c->pc = spc; c->tick = stick; c->code_lo = scl; c->code_len = scn; c->code_epoch = sepoch; c->jit_hsp = shsp; c->jit_hlim = shlim; c->jit_budget = sbud;
    return r;
}

typedef struct { uint64_t sret; bool mem; int hfa; uint64_t tmp[192]; } EntryState;
static const char *imp_encoding(uint64_t imp);
static void hot_entry(uint64_t imp);
static void entry_marshal(CPU *c, uint64_t *f, const char *enc, EntryState *st);
static void entry_finish(CPU *c, uint64_t *f, EntryState *st);
static void forward_enc(CPU *c, void *fn, void *stret_fn, const char *enc, const char *name);

// Host code calling a guest address: the exec-fault handler below redirects the faulting
// thread to rebar_guest_entry, which looks like an ordinary callee of the x86 caller.
// Frame (8-byte slots): 0-5 rdi..r9, 6-13 xmm0-7, 14 target, 15 stack args, 16-19 results, 20 rax, 21 r13, 22 r12 (in and out), 23 rcx, 24 r8 (out).
// A Swift caller (a closure handed to DispatchQueue.sync, say) passes the closure's context in r13 (x20 for the guest), the address of an indirect
// result in rax (x8), and takes a thrown error back in r12 (x21) and more than two result words in rcx and r8 (x2, x3); for a C caller these are
// callee-saved or scratch registers and the translation changes nothing.
extern void rebar_guest_entry(void);
__asm__(
    ".text\n"
    ".globl _rebar_guest_entry\n"
    "_rebar_guest_entry:\n"
    ".cfi_startproc\n"
    ".cfi_personality 155, _rebar_entry_personality\n"
    "  pushq %rbp\n  .cfi_def_cfa_offset 16\n  .cfi_offset %rbp, -16\n"
    "  movq %rsp, %rbp\n  .cfi_def_cfa_register %rbp\n  subq $240, %rsp\n"
    "  movq %rax, 160(%rsp)\n  movq %r13, 168(%rsp)\n  movq %r12, 176(%rsp)\n  movq %r14, 200(%rsp)\n"
    "  movabsq $0x5ca1ab1e5ca1ab1e, %rax\n  cmpq %rax, %r10\n  sete %al\n  movzbl %al, %eax\n  movq %rax, 208(%rsp)\n"   // (r10 = the magic value: the call came from Swift Concurrency's own code and its call site follows it with `sub $8,%rsp` - the async convention; ordinary Swift code has that instruction after calls too, see the redirect in on_segv)
    "  movq %rdi, 0(%rsp)\n  movq %rsi, 8(%rsp)\n  movq %rdx, 16(%rsp)\n"
    "  movq %rcx, 24(%rsp)\n  movq %r8, 32(%rsp)\n  movq %r9, 40(%rsp)\n"
    "  movsd %xmm0, 48(%rsp)\n  movsd %xmm1, 56(%rsp)\n  movsd %xmm2, 64(%rsp)\n  movsd %xmm3, 72(%rsp)\n"
    "  movsd %xmm4, 80(%rsp)\n  movsd %xmm5, 88(%rsp)\n  movsd %xmm6, 96(%rsp)\n  movsd %xmm7, 104(%rsp)\n"
    "  movq %r11, 112(%rsp)\n"
    "  leaq 16(%rbp), %rax\n  movq %rax, 120(%rsp)\n"
    "  movq %rsp, %rdi\n"
    "  call _rebar_bridge_enter\n"
    "  movq 128(%rsp), %rax\n  movq 136(%rsp), %rdx\n  movsd 144(%rsp), %xmm0\n  movsd 152(%rsp), %xmm1\n  movsd 216(%rsp), %xmm2\n  movsd 224(%rsp), %xmm3\n"
    "  movq 176(%rsp), %r12\n  movq 184(%rsp), %rcx\n  movq 192(%rsp), %r8\n"
    "  movq 208(%rsp), %r10\n"
    "  leave\n  .cfi_def_cfa %rsp, 8\n  testq %r10, %r10\n  jnz 1f\n  ret\n"
    "1:\n  ret $8\n"   // a Swift async function is entered with a `call` that the caller follows with `subq $8,%rsp`: the callee returns with the stack 8 bytes higher
    ".cfi_endproc\n");

static __thread int t_cb_stackargs;   // inside a host call whose callbacks have more than eight integer arguments (see rebar_bridge_enter)

// A guest signal handler runs where the kernel would run it: on the alternate stack its thread registered with sigaltstack, when the handler asked for SA_ONSTACK. The host's
// own alternate stack belongs to the emulator (the guest's is only recorded, see h_sigaltstack); on_segv notes that the guest function it redirects is a signal handler.
// Without this the handler ran on whatever stack the interrupted code used, and Go's (adjustSignalStack: "not on the signal stack, not on g0") then waited for a cgo
// thread to borrow forever: `go build` hung when a child exited (SIGCHLD) while a goroutine was running.
static __thread uint64_t t_gss_sp, t_gss_size;
static __thread bool t_gss_on;
static __thread int t_sig_entry;   // the number of the signal whose handler the guest entry in progress is, 0 for any other host call into the guest
static uint32_t g_sig_onstack;     // bit n: the guest's handler for signal n was installed with SA_ONSTACK
static uint64_t g_sigtramp_ra;     // where the host's signal trampoline returns to after calling a handler (found once at start)
static void sigtramp_probe(int sig, siginfo_t *si, void *uc) { (void)sig; (void)si; (void)uc; g_sigtramp_ra = (uint64_t)__builtin_return_address(0); }
static void find_sigtramp(void) {
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa); sa.sa_sigaction = sigtramp_probe; sa.sa_flags = SA_SIGINFO; sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR2, &sa, &old)) return;
    sigset_t one, prev; sigemptyset(&one); sigaddset(&one, SIGUSR2);
    pthread_sigmask(SIG_UNBLOCK, &one, &prev);   // (a process started with SIGUSR2 blocked, e.g. by a guest's fork+exec, would keep the signal pending and die of it when the guest unblocks the mask later)
    raise(SIGUSR2);
    pthread_sigmask(SIG_SETMASK, &prev, NULL);
    sigaction(SIGUSR2, &old, NULL);
    if (rebar_env_on("REBAR_TRACE_USR2")) write(2, "[sigtramp probe done]\n", 22);
}
static void rebar_usr2_dbg(int sig, siginfo_t *si, void *uc) {
    (void)sig; (void)uc; void *bt[32]; int n = backtrace(bt, 32);
    char b[160]; int m = snprintf(b, sizeof b, "[SIGUSR2 delivered from pid %d uid %d code %d]\n", si ? si->si_pid : -1, si ? si->si_uid : -1, si ? si->si_code : -1); write(2, b, m); backtrace_symbols_fd(bt, n, 2); _exit(141);
}

// The host's istream/ostream seek and tell functions (and streambuf::pubseekoff / pubseekpos) call the virtual seekoff / seekpos of a stream buffer that is the guest's own
// (every ifstream / ofstream of arm64 code: the file buffers are not in libc++.dylib). Both return a 136-byte std::fpos by value, and seekpos takes one: SysV passes the
// result address in rdi (this in rsi) and the argument on the stack, arm64 the result address in x8, this in x0 and a pointer to a copy of the argument in x1.
// Told apart by where in the host the callback comes from.
static uint64_t g_fpos_cb_seekoff[8], g_fpos_cb_seekpos[8];
static int g_fpos_cb_n_off, g_fpos_cb_n_pos, g_fpos_ready;
static void fpos_cb_init(void) {
    static const char *off[] = {"__ZNSt3__113basic_istreamIcNS_11char_traitsIcEEE5tellgEv", "__ZNSt3__113basic_istreamIcNS_11char_traitsIcEEE5seekgExNS_8ios_base7seekdirE",
        "__ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE5tellpEv", "__ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE5seekpExNS_8ios_base7seekdirE",
        "__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE10pubseekoffExNS_8ios_base7seekdirEj", NULL};
    static const char *pos[] = {"__ZNSt3__113basic_istreamIcNS_11char_traitsIcEEE5seekgENS_4fposI11__mbstate_tEE", "__ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE5seekpENS_4fposI11__mbstate_tEE",
        "__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE10pubseekposENS_4fposI11__mbstate_tEEj", NULL};
    for (int k = 0; off[k]; k++) { void *a = dlsym(RTLD_DEFAULT, off[k] + 1); if (a) g_fpos_cb_seekoff[g_fpos_cb_n_off++] = (uint64_t)a; }
    for (int k = 0; pos[k]; k++) { void *a = dlsym(RTLD_DEFAULT, pos[k] + 1); if (a) g_fpos_cb_seekpos[g_fpos_cb_n_pos++] = (uint64_t)a; }
    g_fpos_ready = 1;
}
static int fpos_callback_kind(uint64_t ra) {   // 1: seekoff, 2: seekpos, 0: neither
    if (!g_fpos_ready) return 0;   // (set up once at start: looking symbols up from a guest thread that has just begun broke the thread tests)
    // (the host's functions lie close together, so a return address near one of them is only a candidate: the function it is in has to be exactly that one)
    bool near = false;
    for (int k = 0; k < g_fpos_cb_n_off && !near; k++) near = ra - g_fpos_cb_seekoff[k] < 0x800;
    for (int k = 0; k < g_fpos_cb_n_pos && !near; k++) near = ra - g_fpos_cb_seekpos[k] < 0x800;
    if (!near) return 0;
    Dl_info di;
    if (!dladdr((void *)ra, &di) || !di.dli_saddr) return 0;
    uint64_t fn = (uint64_t)di.dli_saddr;
    for (int k = 0; k < g_fpos_cb_n_off; k++) if (g_fpos_cb_seekoff[k] == fn) return 1;
    for (int k = 0; k < g_fpos_cb_n_pos; k++) if (g_fpos_cb_seekpos[k] == fn) return 2;
    return 0;
}

// Host code calling a block whose invoke is guest code arrives with no ObjC method encoding.  The block's
// descriptor carries the C type encoding (_Block_signature) of its parameters, which entry_marshal can use
// to translate the x86_64 SysV argument registers and stack words into the arm64 AAPCS64 arrangement
// (structs/HFAs in v registers, stack structs by value, etc.).  Cached by the guest invoke address.
typedef struct { uint64_t fn; const char *sig; } GuestBlkEnt;
#define GBLK_BITS 16
#define GBLK_SLOTS (1u << GBLK_BITS)
static GuestBlkEnt g_gblk[GBLK_SLOTS];
static pthread_mutex_t g_gblk_mu = PTHREAD_MUTEX_INITIALIZER;
static const char g_gblk_neg[1] = "";   // non-NULL sentinel: known to have no _Block_signature (caller maps it to NULL)
static void gblk_cache_neg(uint64_t fn, unsigned h) {
    pthread_mutex_lock(&g_gblk_mu);
    for (int k = 0; k < 16; k++) {
        GuestBlkEnt *e = &g_gblk[(h + (unsigned)k) & (GBLK_SLOTS - 1)];
        if (e->fn == fn) break;
        if (!e->fn) { char *cp = strdup(""); if (cp) { e->sig = cp; __atomic_store_n(&e->fn, fn, __ATOMIC_RELEASE); } break; }
    }
    pthread_mutex_unlock(&g_gblk_mu);
}
static const char *guest_block_sig(uint64_t fn, uint64_t x0) {
    unsigned h = (unsigned)(((fn >> 2) * 0x9e3779b97f4a7c15ull) >> (64 - GBLK_BITS)) & (GBLK_SLOTS - 1);
    for (int k = 0; k < 16; k++) {
        GuestBlkEnt *e = &g_gblk[(h + (unsigned)k) & (GBLK_SLOTS - 1)];
        uint64_t f = __atomic_load_n(&e->fn, __ATOMIC_ACQUIRE);
        if (!f) break;
        if (f == fn) { const char *sg = e->sig; return (sg && *sg) ? sg : g_gblk_neg; }
    }
    if (x0 < 0x10000 || (x0 & 7)) { gblk_cache_neg(fn, h); return g_gblk_neg; }
    uint64_t bq[4]; mach_vm_size_t bg = 0;
    if (mach_vm_read_overwrite(mach_task_self(), x0, sizeof bq, (mach_vm_address_t)bq, &bg) != KERN_SUCCESS || bg != sizeof bq) { gblk_cache_neg(fn, h); return g_gblk_neg; }
    if (bq[2] != fn) {
        // Cache "this invoke is not a block whose header names it" (e.g. a Swift closure/function pointer called as a block).
        gblk_cache_neg(fn, h);
        return g_gblk_neg;
    }
    uint32_t fl = (uint32_t)(bq[1] & 0xffffffffu);
    const char *sig = NULL; char tmp[512]; memset(tmp, 0, sizeof tmp);
    if ((fl & 0x40000000u) && bq[3] > 0x10000) {
        uint64_t sa = bq[3] + 16 + ((fl & 0x02000000u) ? 16 : 0), sg = 0;
        if (mach_vm_read_overwrite(mach_task_self(), sa, 8, (mach_vm_address_t)&sg, &bg) == KERN_SUCCESS && bg == 8 && sg > 0x10000) {
            if (mach_vm_read_overwrite(mach_task_self(), sg, sizeof tmp - 1, (mach_vm_address_t)tmp, &bg) == KERN_SUCCESS && bg > 0) {
                char c0 = tmp[0];
                if (c0 && strchr("vBcCsSiIlLqQfd@#:*?^([{<", c0)) {
                    bool ok = true; for (int q = 0; q < (int)sizeof tmp && tmp[q]; q++) { unsigned char ch = (unsigned char)tmp[q]; if (ch < 0x20 || ch > 0x7e) { ok = false; break; } }
                    if (ok) sig = tmp;
                }
            }
        }
    }
    // cache the answer (positive or empty for "not a block with a signature")
    pthread_mutex_lock(&g_gblk_mu);
    int slot = -1;
    for (int k = 0; k < 16; k++) {
        GuestBlkEnt *e = &g_gblk[(h + (unsigned)k) & (GBLK_SLOTS - 1)];
        if (e->fn == fn) { slot = -2; break; }
        if (!e->fn) { slot = (int)((h + (unsigned)k) & (GBLK_SLOTS - 1)); break; }
    }
    const char *res = g_gblk_neg;
    if (slot >= 0) {
        char *cp = sig ? strdup(sig) : strdup("");
        if (cp) { __atomic_store_n(&g_gblk[slot].sig, cp, __ATOMIC_RELAXED); __atomic_store_n(&g_gblk[slot].fn, fn, __ATOMIC_RELEASE); res = sig ? cp : g_gblk_neg; }
    } else if (slot == -2) {
        for (int k = 0; k < 16; k++) { GuestBlkEnt *e = &g_gblk[(h + (unsigned)k) & (GBLK_SLOTS - 1)]; if (e->fn == fn) { res = (e->sig && *e->sig) ? e->sig : g_gblk_neg; break; } }
    }
    pthread_mutex_unlock(&g_gblk_mu);
    if (res == g_gblk_neg && sig) { // table full: use transient copy? (rare: leak a copy is fine for the process)
        static __thread char tls[512]; memcpy(tls, sig, sizeof tls); tls[511] = 0; res = tls;
    }
    return res;
}

static __thread bool t_forking; static __thread pid_t t_fork_ppid;   // inside fork() on this thread (set by rebar.c's atfork_prepare): in the child, guest code can run before rebar's own atfork handler (see fork_child_reinit)
static void fork_child_reinit(void);
static int g_tp; static uint64_t fp_now(void); static void tp_entry_note(uint64_t target, uint64_t ns);   // (frameprof.h)
static uint64_t kp_rd8a(uint64_t a) { uint64_t v = 0; mach_vm_size_t g = 0; if (a > 0x1000 && mach_vm_read_overwrite(mach_task_self(), a, 8, (mach_vm_address_t)&v, &g) == KERN_SUCCESS && g == 8) return v; return 0; }
void rebar_bridge_enter(uint64_t *f) {
    bool via_thunk = (f[14] >> 63) != 0; if (via_thunk) f[14] &= ~(1ull << 63);
    if (__builtin_expect(g_ent_hi != 0, 0)) { if (f[14] >= g_ent_lo && f[14] < g_ent_hi) { int c_ = __atomic_add_fetch(&g_ent_n, 1, __ATOMIC_RELAXED); if (c_ <= 3000) fprintf(stderr, "[enterange #%d] tgt=%llx self=%llx a2=%llx ra=%llx thr=%llx\n", c_, (unsigned long long)f[14], (unsigned long long)f[0], (unsigned long long)f[2], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0), (unsigned long long)((uintptr_t)pthread_self() & 0xffff)); } }
    if (g_xi_watch_all != 0) { int c_ = __atomic_add_fetch(&g_xi_watch_ent, 1, __ATOMIC_RELAXED); if (c_ <= 8000) fprintf(stderr, "[wa ent #%d thr=%llx] tgt=%llx self=%llx a2=%llx ra=%llx\n", c_, (unsigned long long)((uintptr_t)pthread_self() & 0xffff), (unsigned long long)f[14], (unsigned long long)f[0], (unsigned long long)f[2], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0)); }
    if (__builtin_expect(t_xi_watch != 0, 0)) { uint64_t tg_ = f[14]; if (tg_ != 0x10b822848ULL && tg_ != 0x10b822860ULL && tg_ != 0x10b822830ULL && tg_ != 0x10b822878ULL) { static __thread int wn2_; if (wn2_ < 2000) { wn2_++; fprintf(stderr, "[wt ent #%d] tgt=%llx self=%llx a2=%llx ra=%llx\n", wn2_, (unsigned long long)tg_, (unsigned long long)f[0], (unsigned long long)f[2], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0)); } } }
    if (__builtin_expect(t_forking, 0) && getpid() != t_fork_ppid) fork_child_reinit();   // the child of a guest fork(): libSystem's atfork handlers (xpc) release objects whose dealloc is guest code, before our handler has reset the locks the forking thread held
    if (__builtin_expect(g_fpt_active, 0)) fpt_drain();
    if (__builtin_expect(g_dbg_any, 0)) { static const char *tc = (const char *)1; if (tc == (const char *)1) tc = getenv("REBAR_TRACE_CALLER"); if (tc && *tc) { uint64_t ra_ = f[15] ? ((const uint64_t *)f[15])[-1] : 0; Dl_info di_; if (dladdr((void *)ra_, &di_) && di_.dli_sname && strstr(di_.dli_sname, tc)) { static int n_; if (n_++ < 8) fprintf(stderr, "[caller %s] tgt=%llx x0=%llx x1=%llx x2=%llx x3=%llx x8=%llx ra=+0x%llx\n", di_.dli_sname, (unsigned long long)f[14], (unsigned long long)f[0], (unsigned long long)f[1], (unsigned long long)f[2], (unsigned long long)f[3], (unsigned long long)f[20], di_.dli_saddr ? (unsigned long long)(ra_ - (uint64_t)di_.dli_saddr) : 0ull); } } }
    if (__builtin_expect(g_dbg_any, 0)) { static int sa = -2; if (sa == -2) { const char *e_ = getenv("REBAR_TRACE_STUBARGS"); sa = e_ ? 1 : 0; } if (sa) { const char *want_ = getenv("REBAR_TRACE_STUBARGS"); if (want_ && *want_ && t_last_stub && t_last_stub->name && strstr(t_last_stub->name, want_)) { static int n_; if (n_++ < 8) { uint64_t ra_ = f[15] ? ((const uint64_t *)f[15])[-1] : 0; Dl_info di_; const char *sn_ = dladdr((void *)ra_, &di_) && di_.dli_sname ? di_.dli_sname : "?"; fprintf(stderr, "[stubarg %s] tgt=%llx x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx x5=%llx x8=%llx ra=%s+0x%llx\n", t_last_stub->name, (unsigned long long)f[14], (unsigned long long)f[0], (unsigned long long)f[1], (unsigned long long)f[2], (unsigned long long)f[3], (unsigned long long)f[4], (unsigned long long)f[5], (unsigned long long)f[20], sn_, di_.dli_saddr ? (unsigned long long)(ra_ - (uint64_t)di_.dli_saddr) : 0ull); } } } }
    if (__builtin_expect(g_dbg_any, 0)) { static int ef = -1; if (ef < 0) ef = rebar_env_on("REBAR_TRACE_ENUMFAULT"); if (ef && t_last_stub && t_last_stub->name && strstr(t_last_stub->name, "getEnumTagSinglePayloadGeneric")) { static int n_; if (n_++ < 4) { uint64_t md_ = f[2], vwt_ = 0; mach_vm_size_t g_ = 0; if (md_ > 0x10000) mach_vm_read_overwrite(mach_task_self(), md_ - 8, 8, (mach_vm_address_t)&vwt_, &g_); fprintf(stderr, "[enumf] tgt=%llx x0=%llx x1=%llx x2=%llx vwt=%llx", (unsigned long long)f[14], (unsigned long long)f[0], (unsigned long long)f[1], (unsigned long long)f[2], (unsigned long long)vwt_); if (vwt_ > 0x10000) { for (int k_ = 0; k_ < 11; k_++) { uint64_t w_ = 0; if (mach_vm_read_overwrite(mach_task_self(), vwt_ + k_ * 8, 8, (mach_vm_address_t)&w_, &g_) == KERN_SUCCESS) fprintf(stderr, " %llx", (unsigned long long)w_); } } fprintf(stderr, "\n"); } } }
    if (((uintptr_t)f & 15) != 0 && getenv("REBAR_CHECK_ALIGN")) fprintf(stderr, "[align] guest entry with a misaligned host stack: frame %p target %llx caller-return %llx\n", (void *)f, (unsigned long long)f[14], (unsigned long long)((uint64_t *)f[15])[-1]);
    { int k_ = t_ent_n++ & 255; t_ent_ring[k_] = (typeof(t_ent_ring[0])){f[14], f[0], f[1], f[2], f[3], f[15] ? ((const uint64_t *)f[15])[-1] : 0, f[20], f[25], f[21], f[22]}; }
    { static int mpe_ = -1; if (mpe_ < 0) mpe_ = g_dbg_any ? rebar_env_on("REBAR_MARK_TRACE") : 0; if (mpe_ && g_mark_armed && (uintptr_t)pthread_self() == t_mark_thread) { int me2_ = __atomic_add_fetch(&g_mark_ent_, 1, __ATOMIC_RELAXED); if (me2_ <= 1200) fprintf(stderr, "[mark ent #%d] tgt=%llx self=%llx sel=%llx a2=%llx a3=%llx x8=%llx ra=%llx\n", me2_, (unsigned long long)f[14], (unsigned long long)f[0], (unsigned long long)f[1], (unsigned long long)f[2], (unsigned long long)f[3], (unsigned long long)f[20], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0)); } }
    if (g_dbg_any && f[14] == 0x1073f909cULL && rebar_env_on("REBAR_TRACE_HASHW")) { uint64_t self_ = f[21], hasher_ = f[0]; fprintf(stderr, "[hashw] self=%llx hasher=%llx rsi=%llx rdx=%llx lr=%llx words:", (unsigned long long)self_, (unsigned long long)hasher_, (unsigned long long)f[1], (unsigned long long)f[2], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0)); if (self_ > 0x10000) for (int q_ = 0; q_ < 12; q_++) fprintf(stderr, " %llx", (unsigned long long)kp_rd8a(self_ + q_*8)); fprintf(stderr, "\n"); }
    if (g_dbg_any && (f[14] == 0x102c8a6bcULL || f[14] == 0x102c8a39cULL || f[14] == 0x102c8a214ULL) && rebar_env_on("REBAR_TRACE_UAP")) {
        uint64_t a_ = f[0], b_ = f[1], c_ = f[2];
        fprintf(stderr, "[uap vwt %llx ra=%llx] x0=%llx x1=%llx x2=%llx x0b:", (unsigned long long)f[14], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0), (unsigned long long)a_, (unsigned long long)b_, (unsigned long long)c_);
        for (int q_ = 0; q_ < 4; q_++) fprintf(stderr, " %llx", (unsigned long long)kp_rd8a(a_ + q_*8));
        fprintf(stderr, " x1b:");
        for (int q_ = 0; q_ < 4; q_++) fprintf(stderr, " %llx", (unsigned long long)kp_rd8a(b_ + q_*8));
        fprintf(stderr, "\n");
        { void *bt_[20]; int n_ = backtrace(bt_, 20); for (int q_ = 0; q_ < n_; q_++) { Dl_info di_; const char *sn_ = dladdr(bt_[q_], &di_) && di_.dli_sname ? di_.dli_sname : "?"; fprintf(stderr, "    bt%d %p %s+0x%llx\n", q_, bt_[q_], sn_, (unsigned long long)(sn_[0] != '?' ? (char *)bt_[q_] - (char *)di_.dli_saddr : 0)); } }
    }
    uint64_t tp_t0 = g_tp ? fp_now() : 0;
    CPU *c = cur_cpu();
    CPU saved = *c;
    int sigent = t_sig_entry; t_sig_entry = 0;
    const uint64_t *stk = (const uint64_t *)f[15];
    const char *enc = imp_encoding(f[14]);
    if (!enc) { static int gbd = -1; if (gbd < 0) gbd = getenv("REBAR_NO_GUESTBLOCK") ? 0 : 1; if (gbd) { enc = guest_block_sig(f[14], f[0]); if (enc && !enc[0]) enc = NULL; } }
    if (!via_thunk) hot_entry(f[14]);   // (a guest method the host calls through the fault, again and again, gets a thunk: see objc.h)
    static int trace_entry = -1; if (trace_entry < 0) trace_entry = g_dbg_any ? rebar_env_on("REBAR_TRACE_ENTRY") : 0;   // REBAR_TRACE_ENTRY=1: every host call into a guest function (methods: self, selector)
    if (trace_entry) fprintf(stderr, "[entry thr=%p] %llx%s%s self=%llx sel=%s a2=%llx a3=%llx\n", (void *)pthread_self(), (unsigned long long)f[14], enc ? " enc=" : "", enc ? enc : "", (unsigned long long)f[0], (f[1] >> 36) == 0x7ff && ((int (*)(void *))dlsym(RTLD_DEFAULT, "sel_isMapped"))((void *)f[1]) ? ((const char *(*)(void *))dlsym(RTLD_DEFAULT, "sel_getName"))((void *)f[1]) : "-", (unsigned long long)f[2], (unsigned long long)f[3]);
    static int trflow_ = -1; if (trflow_ < 0) trflow_ = g_dbg_any ? rebar_env_on("REBAR_TRACE_FLOW") : 0; bool trace_flow = trflow_ != 0;
    if (trace_flow) { uint64_t tid_ = 0; pthread_threadid_np(NULL, &tid_); fprintf(stderr, "[flow enter tid=%llu] fn=%llx self=%llx sp=%llx pc=%llx\n", (unsigned long long)tid_, (unsigned long long)f[14], (unsigned long long)f[0], (unsigned long long)c->sp, (unsigned long long)c->pc); }
    if (trace_entry) { void *ra = ((void **)f[15])[-1]; Dl_info di; stack_t cs; int sr = sigaltstack(NULL, &cs); fprintf(stderr, "        called from host %p %s+0x%llx (%s) altstack sp=%p sz=%zu fl=%x sr=%d localsp=%p\n", ra, dladdr(ra, &di) && di.dli_sname ? di.dli_sname : "?", dladdr(ra, &di) ? (unsigned long long)((char *)ra - (char *)di.dli_saddr) : 0ull, di.dli_fname ? strrchr(di.dli_fname, '/') + 1 : "?", cs.ss_sp, cs.ss_size, cs.ss_flags, sr, (void *)&cs); }
    if (__builtin_expect(g_dbg_any, 0)) trace_ctx_entry(f[14], f[25], "host", f, f[21]);
    EntryState st;
    int fpos_kind = 0;
    bool held = gil_release();               // entering the guest from host code: the bridge lock is not held while it runs
    bool cb_inc_ = t_mt_depth > 0; if (cb_inc_) t_cb_depth++;
    Act act = {t_act, c, &saved, t_hc, false};  // lets rebar_entry_personality restore the CPU if an exception leaves
    t_act = &act;
    if (enc) entry_marshal(c, f, enc, &st);
    else if ((fpos_kind = fpos_callback_kind(((uint64_t *)f[15])[-1])) != 0) {
        c->x[8] = f[0]; c->x[0] = f[1];
        if (fpos_kind == 1) { c->x[1] = f[2]; c->x[2] = f[3]; c->x[3] = f[4]; }   // seekoff(this, off, dir, which)
        else { c->x[1] = (uint64_t)stk; c->x[2] = f[2]; }                           // seekpos(this, pos (a copy on the stack), which)
    }
    else {
        for (int k = 0; k < 6; k++) c->x[k] = f[k];
        c->x[6] = stk[0]; c->x[7] = stk[1];
        // the ninth and later integer arguments of an arm64 callee are on its stack, in the order the x86 caller pushed them after the eighth (a DNSService
        // callback gets its rdata, ttl and context there). Only done while a host call that is known to make such callbacks runs: for any other callback the
        // copy below sp broke Bionic (Electron) at start, for a reason not found yet. Eight slots above the caller's own are safe to read.
        if (t_cb_stackargs > 0) { c->sp = (c->sp - 64) & ~0xfull; memcpy((void *)c->sp, stk + 2, 64); }
        for (int k = 0; k < 8; k++) { memset(&c->vr[k], 0, 16); c->vr[k].d[0] = f[6 + k]; }
        c->x[8] = f[20]; c->x[20] = f[21]; c->x[21] = f[22]; c->x[22] = f[25];   // Swift: indirect result address, context, error (all but the error are discarded when the CPU is restored below)
    }
    // Swift closure context (x20), error (x21) and async context (x22) are callee-saved registers on arm64 and are carried in
    // r13/r12/r14 on x86_64.  A block/closure entered through entry_marshal still needs them (its x0..x7 are the block signature's
    // arguments): entry_marshal parses the signature and fills x0..x7 only, so the Swift registers are copied here for every entry.
    c->x[20] = f[21]; c->x[21] = f[22]; c->x[22] = f[25];
    if (sigent > 0 && sigent < 32 && ((g_sig_onstack >> sigent) & 1) && t_gss_on && !(c->sp > t_gss_sp && c->sp <= t_gss_sp + t_gss_size)) c->sp = (t_gss_sp + t_gss_size) & ~0xfull;
    uint64_t swifterror_in = f[22];
    c->x[30] = stub_addr(STUB_RET);
    c->pc = f[14];
    { static int ttr_ = -1; if (ttr_ < 0) ttr_ = g_dbg_any ? rebar_env_on("REBAR_TRACE_TASK") : 0;
      int mt_in_ = 0, mt_start_ = 0;
      if (ttr_) {
      { int wtw_prev_ = t_xi_watch;
      if (f[14] == 0x105f081e0ULL) { int found_ = 0; for (int wk_ = 0; wk_ < g_watch_cnt; wk_++) if (g_watch_ctxs[wk_] == f[0]) { found_ = 1; break; } if (!found_ && g_watch_cnt < 6) { int wk_ = g_watch_cnt; g_watch_ctxs[wk_] = f[0]; g_watch_cnt = wk_ + 1; if (!g_watch_ctx) g_watch_ctx = f[0]; fprintf(stderr, "[wadd #%d] ctx=%llx x22=%llx thr=%llx\n", wk_, (unsigned long long)f[0], (unsigned long long)f[25], (unsigned long long)((uintptr_t)pthread_self() & 0xffff)); } }
      int wix_ = -1; for (int wk_ = 0; wk_ < g_watch_cnt; wk_++) if (g_watch_ctxs[wk_] == f[0]) { wix_ = wk_; break; }
      if (wix_ >= 0) { t_xi_watch = 2; fprintf(stderr, "[wctx%d ent] tgt=%llx f1=%llx f2=%llx x22=%llx x20=%llx thr=%llx\n", wix_, (unsigned long long)f[14], (unsigned long long)f[1], (unsigned long long)f[2], (unsigned long long)f[25], (unsigned long long)f[21], (unsigned long long)((uintptr_t)pthread_self() & 0xffff)); }
      if (f[14] == 0x106a55138ULL) { t_xi_watch = 2; fprintf(stderr, "[epi] x0=%llx x22=%llx w0=%llx w8=%llx w10=%llx w18=%llx thr=%llx\n", (unsigned long long)f[0], (unsigned long long)f[25], (unsigned long long)kp_rd8a(f[25]), (unsigned long long)kp_rd8a(f[25] + 8), (unsigned long long)kp_rd8a(f[25] + 16), (unsigned long long)kp_rd8a(f[25] + 24), (unsigned long long)((uintptr_t)pthread_self() & 0xffff)); }
      if (g_watch_ctx && f[14] == 0x105f081e0ULL) { g_task_watch = 1; g_watch_async = f[25]; fprintf(stderr, "[taskwatch] ctx=%llx async=%llx\n", (unsigned long long)g_watch_ctx, (unsigned long long)g_watch_async); }
      if (g_task_watch && (f[25] == g_watch_async || f[0] == g_watch_ctx)) { int n_ = __atomic_add_fetch(&g_tg_gtg, 1, __ATOMIC_RELAXED); if (n_ <= 600) fprintf(stderr, "[gtg #%d thr=%llx] tgt=%llx f0=%llx f1=%llx f2=%llx x22=%llx x20=%llx x21=%llx a0=%llx a8=%llx a10=%llx ra=%llx\n", n_, (unsigned long long)((uintptr_t)pthread_self() & 0xffff), (unsigned long long)f[14], (unsigned long long)f[0], (unsigned long long)f[1], (unsigned long long)f[2], (unsigned long long)f[25], (unsigned long long)f[21], (unsigned long long)f[22], (unsigned long long)kp_rd8a(g_watch_async), (unsigned long long)kp_rd8a(g_watch_async + 8), (unsigned long long)kp_rd8a(g_watch_async + 0x10), (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0)); }
      mt_in_ = (!g_arm_file_on && g_mark_armed && ((g_mark_task && f[0] == g_mark_task) || (g_mark_task_ctx && (f[0] == g_mark_task_ctx || f[21] == g_mark_task_ctx || f[25] == g_mark_task_ctx)))); mt_start_ = mt_in_ && !g_ttrace && g_mark_task_ctx && f[21] == g_mark_task_ctx && f[0] != g_mark_task_ctx; if (mt_start_) tseq_start(); int mt_sub_ = 0; if (!mt_in_ && g_mark_armed) { for (int sk_ = 0; sk_ < g_sub_n; sk_++) if (f[0] == g_sub_task[sk_] || f[0] == g_sub_ctx[sk_] || f[21] == g_sub_ctx[sk_] || f[25] == g_sub_ctx[sk_]) { mt_sub_ = 1; break; } } if (mt_sub_) { mt_in_ = 1; { struct timeval tv_; gettimeofday(&tv_, NULL); struct tm tm_; localtime_r(&tv_.tv_sec, &tm_); fprintf(stderr, "[sub ent %02d:%02d:%02d.%03d thr=%llx] tgt=%llx f0=%llx x22=%llx x20=%llx ra=%llx\n", tm_.tm_hour, tm_.tm_min, tm_.tm_sec, (int)(tv_.tv_usec/1000), (unsigned long long)((uintptr_t)pthread_self() & 0xffff), (unsigned long long)f[14], (unsigned long long)f[0], (unsigned long long)f[25], (unsigned long long)f[21], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0)); } } if (mt_in_) { t_mt_depth++; if (mt_start_) { g_ttrace = 1; ttrace_add(f[14]); } int me_ = __atomic_add_fetch(&g_mt_ent, 1, __ATOMIC_RELAXED); if (me_ <= 1500) { struct timeval tv_; gettimeofday(&tv_, NULL); struct tm tm_; localtime_r(&tv_.tv_sec, &tm_); fprintf(stderr, "[mt ent #%d %02d:%02d:%02d.%03d thr=%llx] tgt=%llx f0=%llx f1=%llx f2=%llx x22=%llx x20=%llx ra=%llx\n", me_, tm_.tm_hour, tm_.tm_min, tm_.tm_sec, (int)(tv_.tv_usec/1000), (unsigned long long)((uintptr_t)pthread_self() & 0xffff), (unsigned long long)f[14], (unsigned long long)f[0], (unsigned long long)f[1], (unsigned long long)f[2], (unsigned long long)f[25], (unsigned long long)f[21], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0)); } }
      t_xi_watch = wtw_prev_; }
      }
      run_until(c, stub_addr(STUB_RET));
      if (mt_in_) { t_mt_depth--; if (mt_start_) { g_ttrace = 0; tseq_dump(); ttrace_reset_dump(); } struct timeval tv_; gettimeofday(&tv_, NULL); struct tm tm_; localtime_r(&tv_.tv_sec, &tm_); if (g_mt_ent <= 1500) fprintf(stderr, "[mt exit %02d:%02d:%02d.%03d thr=%llx] tgt=%llx\n", tm_.tm_hour, tm_.tm_min, tm_.tm_sec, (int)(tv_.tv_usec/1000), (unsigned long long)((uintptr_t)pthread_self() & 0xffff), (unsigned long long)f[14]); }
    }
    { static int tsr_ = -1; if (tsr_ < 0) tsr_ = g_dbg_any ? rebar_env_on("REBAR_TRACE_GUESTRET") : 0;
      if (tsr_ && !enc && f[20] > 0x10000) { uint64_t w_[12] = {0}; mach_vm_size_t g_ = 0;
        if (mach_vm_read_overwrite(mach_task_self(), f[20], sizeof w_, (mach_vm_address_t)w_, &g_) == KERN_SUCCESS) {
          int h_ = ((w_[0] == 0 && w_[1] == 0 && w_[3] == 1 && (w_[4] & 0xffff) == 0) || (w_[3] == 0 && w_[4] == 0 && w_[5] == 0 && w_[6] == 1 && (w_[7] & 0xffff) == 0)) || getenv("REBAR_TRACE_GUESTRET_ALL");
          if (!h_ && w_[0] == 0 && w_[1] == 0 && w_[2] == 0 && w_[3] == 0 && w_[4] == 0 && w_[5] == 0 && w_[6] == 0 && w_[7] == 0 && w_[8] == 7 && w_[9] == 0x4008000000000000ull) h_ = 4;
          if (!h_) { uint64_t z_[8] = {0}; mach_vm_size_t zg_ = 0; if (mach_vm_read_overwrite(mach_task_self(), f[20] + 0x248, sizeof z_, (mach_vm_address_t)z_, &zg_) == KERN_SUCCESS && z_[0] == 0 && z_[1] == 0 && z_[2] == 0 && z_[3] == 0 && z_[4] == 0 && z_[5] == 0 && z_[6] == 1) h_ = 3; }
          if (h_) fprintf(stderr, "[gret] tgt=%llx f20=%llx w=%llx %llx %llx %llx %llx %llx %llx %llx %llx %llx ra=%llx\n", (unsigned long long)f[14], (unsigned long long)f[20], (unsigned long long)w_[0], (unsigned long long)w_[1], (unsigned long long)w_[2], (unsigned long long)w_[3], (unsigned long long)w_[4], (unsigned long long)w_[5], (unsigned long long)w_[6], (unsigned long long)w_[7], (unsigned long long)w_[8], (unsigned long long)w_[9], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0));
          if (rebar_env_on("REBAR_TRACE_GUESTRET_SCAN")) { static __thread uint64_t sb_[1024]; mach_vm_size_t sg_ = 0; if (mach_vm_read_overwrite(mach_task_self(), f[20], sizeof sb_, (mach_vm_address_t)sb_, &sg_) == KERN_SUCCESS) { for (int k_ = 0; k_ + 8 <= 1024; k_++) { if (sb_[k_]==0&&sb_[k_+1]==0&&sb_[k_+2]==0&&sb_[k_+3]==0&&sb_[k_+4]==0&&sb_[k_+5]==0&&sb_[k_+6]==1&&sb_[k_+7]==0) { fprintf(stderr, "[gret-scan] tgt=%llx f20=%llx off=%x w0=%llx %llx %llx %llx ra=%llx\n", (unsigned long long)f[14], (unsigned long long)f[20], k_*8, (unsigned long long)sb_[0], (unsigned long long)sb_[1], (unsigned long long)sb_[2], (unsigned long long)sb_[3], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0)); break; } } } }
        } } }
    if (trace_flow) { uint64_t tid_ = 0; pthread_threadid_np(NULL, &tid_); fprintf(stderr, "[flow exit tid=%llu] fn=%llx x0=%llx x30=%llx x21=%llx pc=%llx\n", (unsigned long long)tid_, (unsigned long long)f[14], (unsigned long long)c->x[0], (unsigned long long)c->x[30], (unsigned long long)c->x[21], (unsigned long long)c->pc); }
    { static int sr2_ = -1; if (sr2_ < 0) sr2_ = getenv("REBAR_TRACE_SRET2") != NULL; if (sr2_ && f[20] > 0x10000) { uint64_t ra_ = f[15] ? ((const uint64_t *)f[15])[-1] : 0; if (ra_ >= 0x7ff900000000ULL && ra_ < 0x7ffa00000000ULL) { uint64_t w_[8] = {0}; mach_vm_size_t g_ = 0; if (mach_vm_read_overwrite(mach_task_self(), f[20], 64, (mach_vm_address_t)w_, &g_) == KERN_SUCCESS) { static int n_; if (n_++ < 800) fprintf(stderr, "[sret2] tgt=%llx sret=%llx w=%llx %llx %llx %llx %llx %llx %llx %llx ra=%llx\n", (unsigned long long)f[14], (unsigned long long)f[20], (unsigned long long)w_[0], (unsigned long long)w_[1], (unsigned long long)w_[2], (unsigned long long)w_[3], (unsigned long long)w_[4], (unsigned long long)w_[5], (unsigned long long)w_[6], (unsigned long long)w_[7], (unsigned long long)ra_); } } } }
    if (enc) entry_finish(c, f, &st);
    else { f[16] = c->x[0]; f[17] = c->x[1]; f[18] = c->vr[0].d[0]; f[19] = c->vr[1].d[0]; f[27] = c->vr[2].d[0]; f[28] = c->vr[3].d[0]; if (swifterror_in == 0) f[22] = c->x[21]; f[23] = c->x[2]; f[24] = c->x[3];
        { static int hd = -1; if (hd < 0) hd = getenv("REBAR_TRACE_HFA") != NULL;
          if (hd && (c->vr[2].d[0] || c->vr[3].d[0] || (f[20] > 0x10000 && f[20] < 0x7fffffffffffULL))) { static int hn; if (hn++ < 40) fprintf(stderr, "[hfa-ret] tgt=%llx rax=%llx x0=%llx x1=%llx v0=%llx v1=%llx v2=%llx v3=%llx lr=%llx\n", (unsigned long long)f[14], (unsigned long long)f[20], (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->vr[0].d[0], (unsigned long long)c->vr[1].d[0], (unsigned long long)c->vr[2].d[0], (unsigned long long)c->vr[3].d[0], (unsigned long long)(f[15] ? ((const uint64_t *)f[15])[-1] : 0)); } } }   // (r12 is the swifterror register of a Swift caller, which clears it before the call; for any other caller it is callee-saved and must come back unchanged: a Swift async function leaves its own value in x21, and the job runner of Swift Concurrency keeps its autorelease pool token in r12)
    if (!enc && fpos_kind) f[16] = f[0];   // (SysV returns the result address in rax)
    t_act = act.prev;
    *c = saved;
    if (held) gil_acquire(); else if (t_have_gil) gil_release();  // an exception that arrived from the host may have taken the lock
    if (cb_inc_) t_cb_depth--;
    if (tp_t0) tp_entry_note(f[14], fp_now() - tp_t0);
}

static struct { uint64_t fn, arg; } g_atexit[256];
static int g_natexit;

[[noreturn]] static void run_exit(CPU *c, int code) {
    if (rebar_env_on("REBAR_TRACE_EXIT")) { void *bt[24]; int n = backtrace(bt, 24); fprintf(stderr, "[guest exit %d]\n", code); backtrace_symbols_fd(bt, n, 2); }
    while (g_natexit > 0) {
        g_natexit--;
        call_guest(c, g_atexit[g_natexit].fn, g_atexit[g_natexit].arg, 0, 0, 0);
    }
    exit(code);
}

// --------------------------------------------------------------------- handlers

#define H(name) static void name(CPU *c)
// a host function looked up once per call site (dlsym walks dyld's tries: far too slow for malloc and free)
#define HOSTFN(name) ({ static void *hostfn_; if (!hostfn_) hostfn_ = dlsym(RTLD_DEFAULT, name); hostfn_; })
#define VA_INIT(ap, ptr) \
    va_list ap; ap[0].gp_offset = 48; ap[0].fp_offset = 176; \
    ap[0].overflow_arg_area = (void *)(ptr); ap[0].reg_save_area = NULL
#define RET(v) (c->x[0] = (uint64_t)(int64_t)(v))
#define S(n) ((const char *)c->x[n])
#define P(n) ((void *)c->x[n])

// Variadic arguments start at sp on Apple arm64; a va_list is a pointer to them.
H(h_printf)   { VA_INIT(ap, c->sp); RET(vprintf(S(0), ap)); }
H(h_fprintf)  { VA_INIT(ap, c->sp); RET(vfprintf(P(0), S(1), ap)); }
H(h_sprintf)  { VA_INIT(ap, c->sp); RET(vsprintf(P(0), S(1), ap)); }
H(h_snprintf) { VA_INIT(ap, c->sp); RET(vsnprintf(P(0), c->x[1], S(2), ap)); }
H(h_dprintf)  { VA_INIT(ap, c->sp); RET(vdprintf((int)c->x[0], S(1), ap)); }
H(h_asprintf) { VA_INIT(ap, c->sp); RET(vasprintf(P(0), S(1), ap)); }
H(h_scanf)    { VA_INIT(ap, c->sp); RET(vscanf(S(0), ap)); }
H(h_sscanf)   { VA_INIT(ap, c->sp); RET(vsscanf(S(0), S(1), ap)); }
H(h_fscanf)   { VA_INIT(ap, c->sp); RET(vfscanf(P(0), S(1), ap)); }
H(h_printf_chk)    { VA_INIT(ap, c->sp); RET(vprintf(S(1), ap)); }
H(h_fprintf_chk)   { VA_INIT(ap, c->sp); RET(vfprintf(P(0), S(2), ap)); }
H(h_sprintf_chk)   { VA_INIT(ap, c->sp); RET(vsnprintf(P(0), c->x[2], S(3), ap)); }
H(h_snprintf_chk)  { VA_INIT(ap, c->sp); RET(vsnprintf(P(0), c->x[1], S(4), ap)); }
H(h_vprintf)   { VA_INIT(ap, c->x[1]); RET(vprintf(S(0), ap)); }
H(h_vfprintf)  { VA_INIT(ap, c->x[2]); RET(vfprintf(P(0), S(1), ap)); }
H(h_vsprintf)  { VA_INIT(ap, c->x[2]); RET(vsprintf(P(0), S(1), ap)); }
H(h_vsnprintf) { VA_INIT(ap, c->x[3]); RET(vsnprintf(P(0), c->x[1], S(2), ap)); }
// the wide-character printf family (wchar_t is 32 bits on both architectures)
H(h_swprintf)   { VA_INIT(ap, c->sp); RET(vswprintf((wchar_t *)P(0), c->x[1], (const wchar_t *)P(2), ap)); }
H(h_vswprintf)  { VA_INIT(ap, c->x[3]); RET(vswprintf((wchar_t *)P(0), c->x[1], (const wchar_t *)P(2), ap)); }
H(h_wprintf)    { VA_INIT(ap, c->sp); RET(vwprintf((const wchar_t *)P(0), ap)); }
H(h_vwprintf)   { VA_INIT(ap, c->x[1]); RET(vwprintf((const wchar_t *)P(0), ap)); }
H(h_fwprintf)   { VA_INIT(ap, c->sp); RET(vfwprintf((FILE *)P(0), (const wchar_t *)P(1), ap)); }
H(h_vfwprintf)  { VA_INIT(ap, c->x[2]); RET(vfwprintf((FILE *)P(0), (const wchar_t *)P(1), ap)); }
H(h_vdprintf)  { VA_INIT(ap, c->x[2]); RET(vdprintf((int)c->x[0], S(1), ap)); }
H(h_vasprintf) { VA_INIT(ap, c->x[2]); RET(vasprintf(P(0), S(1), ap)); }
H(h_vsscanf)   { VA_INIT(ap, c->x[2]); RET(vsscanf(S(0), S(1), ap)); }
H(h_vfscanf)   { VA_INIT(ap, c->x[2]); RET(vfscanf(P(0), S(1), ap)); }
// The _l variants take a locale after the fixed arguments.
H(h_printf_l)    { VA_INIT(ap, c->sp); RET(vprintf_l(P(0), S(1), ap)); }
H(h_fprintf_l)   { VA_INIT(ap, c->sp); RET(vfprintf_l(P(0), P(1), S(2), ap)); }
H(h_sprintf_l)   { VA_INIT(ap, c->sp); RET(vsprintf_l(P(0), P(1), S(2), ap)); }
H(h_snprintf_l)  { VA_INIT(ap, c->sp); RET(vsnprintf_l(P(0), c->x[1], P(2), S(3), ap)); }
H(h_dprintf_l)   { VA_INIT(ap, c->sp); RET(vdprintf_l((int)c->x[0], P(1), S(2), ap)); }
H(h_asprintf_l)  { VA_INIT(ap, c->sp); RET(vasprintf_l(P(0), P(1), S(2), ap)); }
H(h_scanf_l)     { VA_INIT(ap, c->sp); RET(vscanf_l(P(0), S(1), ap)); }
H(h_sscanf_l)    { VA_INIT(ap, c->sp); RET(vsscanf_l(S(0), P(1), S(2), ap)); }
H(h_fscanf_l)    { VA_INIT(ap, c->sp); RET(vfscanf_l(P(0), P(1), S(2), ap)); }
H(h_vprintf_l)   { VA_INIT(ap, c->x[2]); RET(vprintf_l(P(0), S(1), ap)); }
H(h_vfprintf_l)  { VA_INIT(ap, c->x[3]); RET(vfprintf_l(P(0), P(1), S(2), ap)); }
H(h_vsprintf_l)  { VA_INIT(ap, c->x[3]); RET(vsprintf_l(P(0), P(1), S(2), ap)); }
H(h_vsnprintf_l) { VA_INIT(ap, c->x[4]); RET(vsnprintf_l(P(0), c->x[1], P(2), S(3), ap)); }
H(h_vdprintf_l)  { VA_INIT(ap, c->x[3]); RET(vdprintf_l((int)c->x[0], P(1), S(2), ap)); }
H(h_vasprintf_l) { VA_INIT(ap, c->x[3]); RET(vasprintf_l(P(0), P(1), S(2), ap)); }
H(h_vsscanf_l)   { VA_INIT(ap, c->x[3]); RET(vsscanf_l(S(0), P(1), S(2), ap)); }
H(h_vfscanf_l)   { VA_INIT(ap, c->x[3]); RET(vfscanf_l(P(0), P(1), S(2), ap)); }
H(h_vsnprintf_chk) { VA_INIT(ap, c->x[5]); RET(vsnprintf(P(0), c->x[1], S(4), ap)); }
H(h_vsprintf_chk)  { VA_INIT(ap, c->x[4]); RET(vsnprintf(P(0), c->x[2], S(3), ap)); }

// The emulator itself depends on SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP reaching on_segv (host code
// jumping into guest code is delivered as an instruction-fetch fault), so the guest may neither
// replace those handlers nor block those signals.
#define FATAL_SIGS ((1u << (SIGILL - 1)) | (1u << (SIGTRAP - 1)) | (1u << (SIGFPE - 1)) | (1u << (SIGBUS - 1)) | (1u << (SIGSEGV - 1)))
static bool fatal_sig(int sig) { return sig == SIGILL || sig == SIGTRAP || sig == SIGFPE || sig == SIGBUS || sig == SIGSEGV; }
// SIGURG is what Go's runtime sends itself to preempt a goroutine: its handler reads and rewrites the arm64 ucontext, which the host does not have (it would corrupt the x86 frame
// and the program spins in signal handlers), so the handler is never installed and the signal stays ignored by default; the scheduler then preempts cooperatively.
// Go's preemption signal (SIGURG). Its handler reads the arm64 ucontext, which a host signal frame does not have, and it must not run on top of host code that holds a lock (a nested run there
// deadlocked go build), so the guest's handler is not the host's: a host handler runs it, at once when the thread is executing guest code, otherwise (inside a call into the host, or holding
// the bridge lock) when that call is done. The handler is given an arm64 ucontext of its own whose pc is 0, a place that is not Go code: it does its bookkeeping (preemptGen,
// pendingPreemptSignals, which exec waits for on Darwin) and leaves the goroutine alone; the scheduler preempts cooperatively.
static uint64_t g_urg_handler;
static __thread siginfo_t t_urg_si;
static void run_urg(CPU *c) {
    CPU saved = *c;
    static __thread uint8_t uctx[64], mctx[816];
    memset(uctx, 0, sizeof uctx); memset(mctx, 0, sizeof mctx);
    *(uint64_t *)(uctx + 48) = (uint64_t)mctx; *(uint64_t *)(uctx + 40) = 816;
    uint64_t *ss = (uint64_t *)(mctx + 16);
    for (int k = 0; k < 31; k++) ss[k] = saved.x[k];
    ss[31] = saved.sp; ss[32] = 0;
    if (t_gss_on && !(c->sp > t_gss_sp && c->sp <= t_gss_sp + t_gss_size)) c->sp = (t_gss_sp + t_gss_size - 256) & ~0xfull; else c->sp = (c->sp - 512) & ~0xfull;
    c->x[0] = SIGURG; c->x[1] = (uint64_t)&t_urg_si; c->x[2] = (uint64_t)uctx;
    c->x[30] = stub_addr(STUB_RET); c->pc = g_urg_handler;
    bool held = gil_release();
    run_until(c, stub_addr(STUB_RET));
    if (held) gil_acquire(); else if (t_have_gil) gil_release();
    *c = saved;
}
static void urg_host_handler(int sig, siginfo_t *si, void *uc) {
    (void)sig; (void)uc;
    CPU *c = t_cpu;
    if (!c || !g_urg_handler) return;
    t_urg_si = *si; t_urg_pending = 1;   // (never run from here: the thread may hold a lock the guest handler's code needs; see urg_deliver_pending)
}
static void urg_deliver_pending(CPU *c) { if (__builtin_expect(t_urg_pending, 0) && !t_have_gil && !t_hc && !t_jit_busy) { t_urg_pending = 0; run_urg(c); } }
static bool guest_cannot_handle(int sig) { static int ign = -1; if (ign < 0) ign = rebar_env_on("REBAR_IGNORE_SIGURG"); return ign && sig == SIGURG; }   // (SIGURG used to be dropped here; see rebar_bridge_enter: its handler is given an arm64 ucontext of its own)
static uint32_t g_guest_fault_flags[3];
H(h_sigaction) {
    int sig = (int)c->x[0];
    if (sig == SIGUSR2 && getenv("REBAR_TRACE_USR2")) { fprintf(stderr, "[guest sigaction SIGUSR2 handler=%llx flags=%llx ignored]\n", (unsigned long long)c->x[1], (unsigned long long)(c->x[1] ? ((uint64_t *)c->x[1])[2] : 0)); if (c->x[2]) memset(P(2), 0, sizeof(struct sigaction)); RET(0); return; }
    if (sig == SIGURG && !getenv("REBAR_IGNORE_SIGURG")) {
        if (c->x[2]) { struct sigaction *o = P(2); memset(o, 0, sizeof *o); o->sa_sigaction = (void (*)(int, siginfo_t *, void *))g_urg_handler; }
        if (c->x[1]) {
            const struct sigaction *n = P(1);
            g_urg_handler = (uint64_t)n->sa_sigaction;
            struct sigaction h; memset(&h, 0, sizeof h);
            if (g_urg_handler <= 1) { h.sa_handler = g_urg_handler ? SIG_IGN : SIG_DFL; g_urg_handler = 0; }
            else { h.sa_sigaction = urg_host_handler; h.sa_flags = SA_SIGINFO | SA_RESTART; }
            sigemptyset(&h.sa_mask); sigaction(SIGURG, &h, NULL);
        }
        RET(0);
        return;
    }
    if (guest_cannot_handle(sig)) {
        if (c->x[2]) memset(P(2), 0, sizeof(struct sigaction));
        RET(0);
        return;
    }
    if (fatal_sig(sig)) {   // the host keeps these (the emulator needs them); a handler the guest registers for SIGSEGV / SIGBUS is called by on_segv, for a fault of the interpreter
        if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL) {
            int k = sig == SIGSEGV ? 0 : sig == SIGBUS ? 1 : 2;
            if (c->x[2]) { struct sigaction *o = P(2); memset(o, 0, sizeof *o); o->sa_sigaction = (void (*)(int, siginfo_t *, void *))g_guest_fault_handler[k]; o->sa_flags = (int)g_guest_fault_flags[k]; }
            if (c->x[1]) { const struct sigaction *n = P(1); g_guest_fault_handler[k] = (uint64_t)n->sa_sigaction; g_guest_fault_flags[k] = (uint32_t)n->sa_flags; if (g_guest_fault_handler[k] <= 1) g_guest_fault_handler[k] = 0; }
        } else if (c->x[2]) memset(P(2), 0, sizeof(struct sigaction));
        RET(0);
        return;
    }
    // a handler that is a guest function starts with an instruction-fetch fault, which is a SIGSEGV; if the guest's mask (Go blocks every signal while its handlers run)
    // held SIGSEGV back, the thread would fault again and again
    struct sigaction sa; const struct sigaction *sap = (const struct sigaction *)c->x[1];
    if (sap) { sa = *sap; sa.sa_mask &= ~FATAL_SIGS; sap = &sa; if (sig > 0 && sig < 32) { if (sa.sa_flags & SA_ONSTACK) __atomic_or_fetch(&g_sig_onstack, 1u << sig, __ATOMIC_RELAXED); else __atomic_and_fetch(&g_sig_onstack, ~(1u << sig), __ATOMIC_RELAXED); } }
    RET(sigaction(sig, sap, (struct sigaction *)c->x[2]));
}
H(h_signal) {
    int sig = (int)c->x[0];
    if (sig == SIGUSR2 && getenv("REBAR_TRACE_USR2")) { fprintf(stderr, "[guest signal SIGUSR2 ignored]\n"); c->x[0] = 0; return; }
    if (fatal_sig(sig) || guest_cannot_handle(sig)) { c->x[0] = 0; return; }  // SIG_DFL
    c->x[0] = (uint64_t)signal(sig, (void (*)(int))c->x[1]);
}
H(h_sigprocmask) {
    sigset_t set = c->x[1] ? *(const sigset_t *)c->x[1] : 0, *setp = c->x[1] ? &set : NULL;
    if (setp) set &= ~FATAL_SIGS;
    RET(sigprocmask((int)c->x[0], setp, (sigset_t *)c->x[2]));
}
// The alternate signal stack of every thread belongs to the emulator (x86 signal frames are far larger
// than the stacks arm64 crash handlers allocate; a frame that does not fit kills the process with SIGILL).
H(h_sigaltstack) {
    if (c->x[1]) { stack_t *old = P(1); memset(old, 0, sizeof *old); if (t_gss_on) { old->ss_sp = (void *)t_gss_sp; old->ss_size = t_gss_size; } else old->ss_flags = SS_DISABLE; }
    if (c->x[0]) { const stack_t *ns = P(0); if (ns->ss_flags & SS_DISABLE) t_gss_on = false; else { t_gss_sp = (uint64_t)ns->ss_sp; t_gss_size = ns->ss_size; t_gss_on = true; } }
    RET(0);
}
H(h_pthread_sigmask) {
    sigset_t set = c->x[1] ? *(const sigset_t *)c->x[1] : 0, *setp = c->x[1] ? &set : NULL;
    if (setp) set &= ~FATAL_SIGS;
    RET(pthread_sigmask((int)c->x[0], setp, (sigset_t *)c->x[2]));
}

// Crash reporters (Crashpad in Chromium) register Mach exception ports, which would receive our
// instruction-fetch faults before the BSD signal handler does; refuse silently.
// A guest that handles hardware faults through a Mach exception port (CoreCLR: its SIGSEGV handler only covers stack overflow, the rest arrives as a Mach message on the handler
// thread's port) registers the port here. A guest memory fault is then delivered as the kernel would: a mach_exception_raise request to the port (the faulting thread's port and the
// task port in it), the guest's handler thread reads and changes the thread's registers with thread_get_state / thread_set_state (answered from the guest CPU, see below) and replies;
// the faulting thread then goes on at the pc the handler left. Ports that only report crashes (Crashpad) are accepted and ignored: they ask for other exceptions or cannot be messaged.
static uint32_t g_mach_exc_port, g_mach_exc_mask, g_mach_exc_behavior;
static void mach_exc_note(CPU *c) {   // (thread / task, exception mask, port, behavior, flavor)
    uint32_t mask = (uint32_t)c->x[1], port = (uint32_t)c->x[2], behavior = (uint32_t)c->x[3];
    if (port && (mask & 2) && (behavior & ~0x80000000u) != 0 && !getenv("REBAR_NO_MACH_EXC")) { g_mach_exc_port = port; g_mach_exc_mask = mask; g_mach_exc_behavior = behavior; }   // 2 = 1 << EXC_BAD_ACCESS
}
H(h_set_exception_ports) { mach_exc_note(c); c->x[0] = 0; }
H(h_swap_exception_ports) { mach_exc_note(c); if (c->x[6]) *(uint32_t *)c->x[6] = 0; c->x[0] = 0; }

// ---- malloc zones
// Chromium's allocator shim replaces the function pointers of the process' default malloc zone (after
// making its read-only page writable) and registers its own zones; on a real Mac that sends every malloc
// in the process to PartitionAlloc. Here the host's libraries must keep the host's allocator (a host
// malloc that calls guest code recurses into the emulator's own thread-local setup), so the guest gets a
// writable *clone* of the default zone to patch, its own zones are only recorded, and the guest's calls
// (malloc, free, malloc_zone_*) are routed through the clone's possibly patched function pointers.
#define ZONE_BYTES 256
typedef struct { uint64_t *clone, *real, orig[ZONE_BYTES / 8]; } ZoneClone;
static ZoneClone g_def_zone, g_purge_zone;
static uint64_t g_guest_zones[8];
static int g_nguest_zones;
static bool is_guest_zone(const uint64_t *zone) { return zone && (in_guest(zone[2]) || in_guest(zone[3])); }
static void own_add(uint64_t lo, uint64_t len);
static void *zone_clone_of(ZoneClone *zc, const char *host_fn) {
    if (!zc->clone) {
        if (!g_zone_cloned) { g_zone_cloned = true; if (g_leaf_malloc_used) jit_invalidate(0, ~0ull); }   // (see jit_leaf_import)
        void *(*real)(void) = dlsym(RTLD_DEFAULT, host_fn);
        zc->real = real();
        uint64_t *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
        memcpy(page, zc->real, ZONE_BYTES);
        memcpy(zc->orig, page, ZONE_BYTES);
        own_add((uint64_t)page, 4096);
        zc->clone = page;
    }
    return zc->clone;
}
H(h_pthread_get_stackaddr_np) {
    const GStack *g = gstack_of((pthread_t)c->x[0]);
    if (g) RET(g->hi); else host_call(c, HOSTFN("pthread_get_stackaddr_np"), false);
}
H(h_pthread_get_stacksize_np) {
    const GStack *g = gstack_of((pthread_t)c->x[0]);
    if (g) RET(g->size); else host_call(c, HOSTFN("pthread_get_stacksize_np"), false);
}
H(h_malloc_default_zone) { c->x[0] = (uint64_t)zone_clone_of(&g_def_zone, "malloc_default_zone"); }
H(h_malloc_default_purgeable_zone) { c->x[0] = (uint64_t)zone_clone_of(&g_purge_zone, "malloc_default_purgeable_zone"); }
static ZoneClone *clone_for(const uint64_t *zone) {
    if (g_def_zone.clone == zone) return &g_def_zone;
    if (g_purge_zone.clone == zone) return &g_purge_zone;
    return NULL;
}
static bool def_patched(int slot) { return g_def_zone.clone && g_def_zone.clone[slot] != g_def_zone.orig[slot]; }

H(h_malloc_zone_register) {
    const uint64_t *zone = P(0);  // malloc_zone_t: reserved1, reserved2, size, malloc, calloc, ...
    if (is_guest_zone(zone)) {
        for (int k = 0; k < g_nguest_zones; k++) if (g_guest_zones[k] == (uint64_t)zone) return;
        if (g_nguest_zones < 8) g_guest_zones[g_nguest_zones++] = (uint64_t)zone;
        return;
    }
    if (clone_for(zone)) return;
    void (*reg)(void *) = HOSTFN("malloc_zone_register");
    reg(P(0));
}
H(h_malloc_zone_unregister) {
    const uint64_t *zone = P(0);
    if (is_guest_zone(zone)) {
        for (int k = 0; k < g_nguest_zones; k++)
            if (g_guest_zones[k] == (uint64_t)zone) { g_guest_zones[k] = g_guest_zones[--g_nguest_zones]; break; }
        return;
    }
    if (clone_for(zone)) return;
    void (*unreg)(void *) = HOSTFN("malloc_zone_unregister");
    unreg(P(0));
}

// Calls slot `slot` of a zone: a guest function pointer runs in the interpreter, an untouched host one is
// called on the real host zone.
static bool zone_slot_call(CPU *c, uint64_t *zone, int slot, int nargs, uint64_t *args) {
    ZoneClone *zc = clone_for(zone);
    uint64_t fn = zone[slot];
    if (zc && fn == zc->orig[slot]) return false;     // untouched: the caller uses the host entry point
    if (!zc && !is_guest_zone(zone)) return false;
    c->x[0] = call_guest(c, fn, (uint64_t)zone, nargs > 0 ? args[0] : 0, nargs > 1 ? args[1] : 0, nargs > 2 ? args[2] : 0);
    return true;
}
#define ZONE_FN(name, slot, nargs, hostsym)                                                             \
    H(name) {                                                                                           \
        uint64_t *zone = P(0), a[3] = {c->x[1], c->x[2], c->x[3]};                                      \
        if (zone_slot_call(c, zone, slot, nargs, a)) return;                                            \
        ZoneClone *zc = clone_for(zone);                                                                \
        if (zc) c->x[0] = (uint64_t)zc->real;                                                           \
        host_call(c, HOSTFN(hostsym), false);                                              \
    }
ZONE_FN(h_malloc_zone_malloc, 3, 1, "malloc_zone_malloc")
ZONE_FN(h_malloc_zone_calloc, 4, 2, "malloc_zone_calloc")
ZONE_FN(h_malloc_zone_valloc, 5, 1, "malloc_zone_valloc")
ZONE_FN(h_malloc_zone_free, 6, 1, "malloc_zone_free")
ZONE_FN(h_malloc_zone_realloc, 7, 2, "malloc_zone_realloc")

// Plain malloc/free from the guest: libSystem sends them to the default zone, which the guest may have patched.
H(h_malloc)  { uint64_t a[3] = {c->x[0], 0, 0}; if (def_patched(3) && zone_slot_call(c, g_def_zone.clone, 3, 1, a)) return; host_call(c, HOSTFN("malloc"), false); }
H(h_calloc)  { uint64_t a[3] = {c->x[0], c->x[1], 0}; if (def_patched(4) && zone_slot_call(c, g_def_zone.clone, 4, 2, a)) return; host_call(c, HOSTFN("calloc"), false); }
H(h_valloc)  { uint64_t a[3] = {c->x[0], 0, 0}; if (def_patched(5) && zone_slot_call(c, g_def_zone.clone, 5, 1, a)) return; host_call(c, HOSTFN("valloc"), false); }
// A block that came from an allocator of the guest (jemalloc's zone: tmux; the host's strdup / realpath results copied into it, see heapret_fix) and is freed with the system's free: the
// guest zone that knows the block frees it, as libmalloc would find the zone by asking each one for the size.
static bool guest_zone_free(CPU *c, uint64_t p, uint64_t newsize, bool is_realloc) {
    if (!g_nguest_zones || !p || !own_check(p, 1)) return false;
    for (int k = 0; k < g_nguest_zones; k++) {
        uint64_t z = g_guest_zones[k], szfn = *(uint64_t *)(z + 16);
        if (!szfn || !call_guest(c, szfn, z, p, 0, 0)) continue;
        if (is_realloc) { uint64_t fn = *(uint64_t *)(z + 56); if (!fn) return false; c->x[0] = call_guest(c, fn, z, p, newsize, 0); return true; }
        uint64_t fn = *(uint64_t *)(z + 48); if (!fn) return false; call_guest(c, fn, z, p, 0, 0); c->x[0] = 0; return true;
    }
    return false;
}
H(h_free)    { if (guest_zone_free(c, c->x[0], 0, false)) return; uint64_t a[3] = {c->x[0], 0, 0}; if (def_patched(6) && zone_slot_call(c, g_def_zone.clone, 6, 1, a)) return; host_call(c, HOSTFN("free"), false); }
H(h_realloc) { if (guest_zone_free(c, c->x[0], c->x[1], true)) return; uint64_t a[3] = {c->x[0], c->x[1], 0}; if (def_patched(7) && zone_slot_call(c, g_def_zone.clone, 7, 2, a)) return; host_call(c, HOSTFN("realloc"), false); }
H(h_malloc_size) {
    for (int k = 0; k < g_nguest_zones; k++) {   // a guest allocator that registered its own zone (Firefox's mozjemalloc) knows the sizes of its blocks: ask it, as libmalloc would
        uint64_t z = g_guest_zones[k], fn = *(uint64_t *)(z + 16);
        if (fn && c->x[0]) { uint64_t r = call_guest(c, fn, z, c->x[0], 0, 0); if (r) { c->x[0] = r; return; } }
    }
    uint64_t a[3] = {c->x[0], 0, 0}; if (def_patched(2) && zone_slot_call(c, g_def_zone.clone, 2, 1, a)) return; host_call(c, HOSTFN("malloc_size"), false); }

H(h_malloc_get_all_zones) {  // (task, reader, **addresses, *count): the guest sees its own zones first, the default zone as its clone
    int (*real)(uint64_t, void *, uint64_t **, uint32_t *) = HOSTFN("malloc_get_all_zones");
    uint64_t *host_zones = NULL; uint32_t nhost = 0;
    int r = real(0, NULL, &host_zones, &nhost);
    uint64_t *all = malloc((nhost + g_nguest_zones + 1) * 8);
    int n = 0;
    for (int k = 0; k < g_nguest_zones; k++) all[n++] = g_guest_zones[k];
    for (uint32_t k = 0; k < nhost; k++)
        all[n++] = (g_def_zone.clone && host_zones[k] == (uint64_t)g_def_zone.real) ? (uint64_t)g_def_zone.clone
                 : (g_purge_zone.clone && host_zones[k] == (uint64_t)g_purge_zone.real) ? (uint64_t)g_purge_zone.clone : host_zones[k];
    if (c->x[2]) *(uint64_t **)c->x[2] = all;
    if (c->x[3]) *(uint32_t *)c->x[3] = (uint32_t)n;
    RET(r);
}

// Memory the guest owns: its images (and the reservation around them), the stacks the emulator gives it,
// and every mapping it makes itself. The guest probes and re-protects memory around its stack (Chromium
// does), and must not be able to touch pages that belong to the host or to the emulator: protection
// changes, unmaps and advice outside guest-owned ranges are silently accepted without being done.
typedef struct { uint64_t lo, hi; } Range;
// A sorted array of disjoint, non-adjacent ranges: mappings next to each other (a reservation and the pieces of it
// that get committed, say) are one range, and an mprotect that spans several of them is still the guest's own.
#define MAX_OWNED 65536
static Range g_owned[MAX_OWNED];
static int g_nowned;
static pthread_mutex_t g_owned_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_owned_seq;  // odd while the table is being changed: lock-free readers (guest_owned_code) retry
static int own_first_ending_at_or_after(uint64_t x) {  // first range with hi >= x
    int a = 0, b = g_nowned;
    while (a < b) { int m = (a + b) / 2; if (g_owned[m].hi < x) a = m + 1; else b = m; }
    return a;
}
static void own_add(uint64_t lo, uint64_t len) {
    jit_invalidate(lo, lo + len);   // (new contents may have been mapped over code that was translated)
    if (!len) return;
    uint64_t hi = lo + len;
    pthread_mutex_lock(&g_owned_lock);
    __atomic_add_fetch(&g_owned_seq, 1, __ATOMIC_SEQ_CST);
    int a = own_first_ending_at_or_after(lo), b = a;
    while (b < g_nowned && g_owned[b].lo <= hi) {
        if (g_owned[b].lo < lo) lo = g_owned[b].lo;
        if (g_owned[b].hi > hi) hi = g_owned[b].hi;
        b++;
    }
    if (b == a) {
        if (g_nowned < MAX_OWNED) {
            memmove(&g_owned[a + 1], &g_owned[a], (size_t)(g_nowned - a) * sizeof(Range));
            g_owned[a] = (Range){lo, hi};
            g_nowned++;
        }
    } else {
        g_owned[a] = (Range){lo, hi};
        memmove(&g_owned[a + 1], &g_owned[b], (size_t)(g_nowned - b) * sizeof(Range));
        g_nowned -= b - a - 1;
    }
    __atomic_add_fetch(&g_owned_seq, 1, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&g_owned_lock);
}
static void own_remove(uint64_t lo, uint64_t len) {
    __atomic_add_fetch(&g_code_epoch, 1, __ATOMIC_RELAXED);
    jit_invalidate(lo, lo + len);
    uint64_t hi = lo + len;
    pthread_mutex_lock(&g_owned_lock);
    __atomic_add_fetch(&g_owned_seq, 1, __ATOMIC_SEQ_CST);
    int k = own_first_ending_at_or_after(lo + 1);  // first range with hi > lo
    while (k < g_nowned && g_owned[k].lo < hi) {
        Range r = g_owned[k];
        if (r.lo >= lo && r.hi <= hi) {  // all of it goes
            memmove(&g_owned[k], &g_owned[k + 1], (size_t)(g_nowned - k - 1) * sizeof(Range));
            g_nowned--;
        } else if (r.lo < lo && r.hi > hi) {  // a hole in the middle
            if (g_nowned < MAX_OWNED) {
                memmove(&g_owned[k + 2], &g_owned[k + 1], (size_t)(g_nowned - k - 1) * sizeof(Range));
                g_owned[k] = (Range){r.lo, lo};
                g_owned[k + 1] = (Range){hi, r.hi};
                g_nowned++;
            } else g_owned[k].hi = lo;
            break;
        } else if (r.lo < lo) { g_owned[k].hi = lo; k++; }  // the tail goes
        else { g_owned[k].lo = hi; break; }                 // the head goes
    }
    __atomic_add_fetch(&g_owned_seq, 1, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&g_owned_lock);
}
static bool own_check(uint64_t lo, uint64_t len) {
    if (in_guest(lo) && in_guest(lo + len - 1)) return true;
    bool ok = false;
    pthread_mutex_lock(&g_owned_lock);
    int k = own_first_ending_at_or_after(lo + len);  // first range that ends at or after the end of the span
    if (k < g_nowned) ok = g_owned[k].lo <= lo && lo + len <= g_owned[k].hi;
    pthread_mutex_unlock(&g_owned_lock);
    return ok;
}
// Code the guest generated into memory it mapped (V8 copies its builtins into a code range): the interpreter runs
// it like any other guest code. Host functions never live in such mappings. Also reached from the fault handler, so
// the scan takes no lock.
static __thread Range t_code_hit;
static void guest_code_range(uint64_t *lo, uint64_t *len) { *lo = t_code_hit.lo; *len = t_code_hit.hi - t_code_hit.lo; }
static __thread uint32_t t_code_hit_epoch;
static bool guest_owned_code(uint64_t pc) {
    if (t_code_hit_epoch != g_code_epoch) { t_code_hit = (Range){0, 0}; t_code_hit_epoch = g_code_epoch; }
    if (pc - t_code_hit.lo < t_code_hit.hi - t_code_hit.lo) return true;
    for (;;) {  // no lock (this is also reached from the fault handler): a seqlock makes the scan see a consistent table
        uint32_t seq = __atomic_load_n(&g_owned_seq, __ATOMIC_SEQ_CST);
        if (seq & 1) continue;
        int n = g_nowned;
        Range hit = {0, 0};
        for (int k = 0; k < n && k < MAX_OWNED; k++)
            if (pc - g_owned[k].lo < g_owned[k].hi - g_owned[k].lo) { hit = g_owned[k]; break; }
        if (__atomic_load_n(&g_owned_seq, __ATOMIC_SEQ_CST) != seq) continue;
        if (hit.hi) t_code_hit = hit;
        return hit.hi != 0;
    }
}
// arm64 macOS has 16KB pages and its programs rely on it: PartitionAlloc and other allocators assume what mmap
// returns is 16KB-aligned and that lengths round up to 16KB. The x86_64 host maps in 4KB pages, so the
// guest's view is adjusted here.
#define GUEST_PAGE 0x4000ull
static uint64_t g_trace_mem;  // REBAR_TRACE_MEM=<hex addr>: log the mapping calls whose range contains it
static void trace_mem(const char *what, uint64_t a, uint64_t len, uint64_t x, uint64_t y, uint64_t ret, uint64_t lr) {
    if (!g_trace_mem || g_trace_mem - a >= (len ? len : 1)) return;
    fprintf(stderr, "[mem] %s(0x%llx, 0x%llx, 0x%llx, 0x%llx) = 0x%llx from 0x%llx\n", what, (unsigned long long)a, (unsigned long long)len,
            (unsigned long long)x, (unsigned long long)y, (unsigned long long)ret, (unsigned long long)lr);
}
// Guest code is interpreted: memory the guest maps or protects needs no execute permission, and with it the host would run the arm64 bytes of a function pointer the guest handed to host
// code (a JNA / libffi closure trampoline, a JIT's stub) as x86: SIGILL (IntelliJ died in a CFRunLoop callback). Without it the jump is an instruction-fetch fault, which on_segv bridges into the
// interpreter (the memory is the guest's: own_add). REBAR_KEEP_EXEC=1 leaves the permissions as they are.
static int guest_prot(int prot) { static int keep = -1; if (keep < 0) keep = rebar_env_on("REBAR_KEEP_EXEC"); return keep ? prot : (prot & ~4); }
static void strip_exec_region(uint64_t addr, uint64_t size) {   // a region the kernel has just made (vm_remap, vm_map): its protection is whatever the source had
    static int keep = -1; if (keep < 0) keep = rebar_env_on("REBAR_KEEP_EXEC"); if (keep || !addr || !size) return;
    for (uint64_t a = addr; a < addr + size;) {
        mach_vm_address_t ra = a; mach_vm_size_t rs = 0; vm_region_basic_info_data_64_t bi; mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t on;
        if (mach_vm_region(mach_task_self(), &ra, &rs, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&bi, &cnt, &on) != KERN_SUCCESS || ra >= addr + size) break;
        if (bi.protection & VM_PROT_EXECUTE) { uint64_t lo = ra < addr ? addr : ra, hi = ra + rs > addr + size ? addr + size : ra + rs; mach_vm_protect(mach_task_self(), lo, hi - lo, false, bi.protection & ~VM_PROT_EXECUTE); }
        a = ra + rs;
    }
}
H(h_mmap) {  // (addr, len, prot, flags, fd, off)
    int flags = (int)c->x[3], prot = (int)c->x[2], fd = (int)c->x[4];
    off_t off = (off_t)c->x[5];
    uint64_t len = (c->x[1] + GUEST_PAGE - 1) & ~(GUEST_PAGE - 1);
    prot = guest_prot(prot);
    void *r = mmap(P(0), len, prot, flags, fd, off);
    if (r == MAP_FAILED && errno == EINVAL && fd >= 0 && !(flags & MAP_ANON)) {   // a POSIX shared memory object is rounded to the host's 4 KB pages, not to the 16 KB the arm64 guest assumes (multiprocessing.shared_memory maps 64 bytes): map what the object holds
        uint64_t len4 = (c->x[1] + 4095) & ~4095ull;
        if (len4 < len) { r = mmap(P(0), len4, prot, flags, fd, off); if (r != MAP_FAILED) len = len4; }
    }
    if (r == MAP_FAILED && (flags & 0x800)) {  // MAP_JIT
        flags &= ~0x800;
        r = mmap(P(0), len, prot, flags, fd, off);
    }
    if (r != MAP_FAILED && !(flags & MAP_FIXED) && ((uint64_t)r & (GUEST_PAGE - 1))) {
        munmap(r, len);  // not 16KB aligned: reserve extra room, place the mapping on a 16KB boundary and give the rest back
        uint8_t *base = mmap(NULL, len + GUEST_PAGE, PROT_NONE, MAP_ANON | MAP_PRIVATE | MAP_NORESERVE, -1, 0);
        if (base == MAP_FAILED) { c->x[0] = (uint64_t)MAP_FAILED; return; }
        uint8_t *al = (uint8_t *)(((uint64_t)base + GUEST_PAGE - 1) & ~(GUEST_PAGE - 1));
        r = mmap(al, len, prot, (flags & ~0x800) | MAP_FIXED, fd, off);  // (MAP_JIT and MAP_FIXED together are refused on x86_64)
        if (al > base) munmap(base, (size_t)(al - base));
        uint8_t *end = al + len, *top = base + len + GUEST_PAGE;
        if (top > end) munmap(end, (size_t)(top - end));
    }
    if (r == MAP_FAILED && errno == EINVAL && c->x[1] >= (1ull << 47)) errno = ENOMEM;   // (a length no address space holds: the arm64 kernel says ENOMEM where this one says EINVAL)
    if (r != MAP_FAILED) own_add((uint64_t)r, len);
    if (g_trace_mem && ((uint64_t)r != (uint64_t)-1 ? g_trace_mem - (uint64_t)r < len : g_trace_mem - c->x[0] < len))
        fprintf(stderr, "[mem] mmap(hint 0x%llx, len 0x%llx, prot %d, flags 0x%x) = %p from 0x%llx\n", (unsigned long long)c->x[0], (unsigned long long)c->x[1], prot, flags, r, (unsigned long long)c->x[30]);
    c->x[0] = (uint64_t)r;
}
// ---- running other arm64 programs
// A program that starts helper processes (Chromium's GPU, network and crashpad helpers, Node's child_process)
// asks the kernel to execute an arm64-only executable, which an x86_64 host refuses ("Bad CPU type").
// posix_spawn / exec of such a file is turned into running it under rebar.
static char g_self_path[PATH_MAX];
// Where rebar's support files live (librebar_exec.dylib, librebar_sec.dylib): next to the executable, or in REBAR_LIB_DIR (an iOS app runs from a copy of rebar inside a host .app).
static void rebar_lib_path(const char *name, char *out, size_t n) {
    const char *d = getenv("REBAR_LIB_DIR");
    if (d) { snprintf(out, n, "%s/%s", d, name); return; }
    snprintf(out, n, "%s", g_self_path); char *slash = strrchr(out, '/');
    if (slash) snprintf(slash + 1, n - (size_t)(slash + 1 - out), "%s", name); else snprintf(out, n, "%s", name);
}
static bool needs_rebar(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    uint8_t buf[4096];
    ssize_t n = pread(fd, buf, sizeof buf, 0);
    close(fd);
    if (n < 32) return false;
    uint32_t magic = *(uint32_t *)buf;
    if (magic == MH_MAGIC_64) return ((struct mach_header_64 *)buf)->cputype == CPU_TYPE_ARM64;
    if (magic == FAT_CIGAM) {
        const struct fat_header *fh = (const void *)buf;
        const struct fat_arch *fa = (const void *)(fh + 1);
        bool arm = false, arme = false, x86 = false;
        uint32_t na = __builtin_bswap32(fh->nfat_arch);
        for (uint32_t k = 0; k < na && (const uint8_t *)(fa + k + 1) <= buf + n; k++) {
            cpu_type_t t = (cpu_type_t)__builtin_bswap32(fa[k].cputype);
            if (t == CPU_TYPE_ARM64) { if ((__builtin_bswap32(fa[k].cpusubtype) & 0xff) == 2) arme = true; else arm = true; }   // (arm64e: pointer authentication is a no-op here; a file with arm64e and x86_64 slices, as the system tools, runs natively)
            if (t == CPU_TYPE_X86_64) x86 = true;
        }
        arm = arm || arme;
        static int all_arm = -1; if (all_arm < 0) all_arm = rebar_env_on("REBAR_ALL_ARM64");   // REBAR_ALL_ARM64=1: a universal binary that is started runs its arm64 slice under rebar too (to test an app's arm64 build on a Mac that could run the x86_64 one)
        return arm && (!x86 || all_arm);
    }
    return false;
}
static char *resolve_exec_path(const char *file, char *out) {   // execvp-style lookup
    if (strchr(file, '/')) { snprintf(out, PATH_MAX, "%s", file); return out; }
    const char *path = getenv("PATH");
    if (!path) path = "/usr/bin:/bin";
    while (*path) {
        const char *e = strchr(path, ':');
        size_t l = e ? (size_t)(e - path) : strlen(path);
        snprintf(out, PATH_MAX, "%.*s/%s", (int)l, path, file);
        if (access(out, X_OK) == 0) return out;
        path += l + (e ? 1 : 0);
    }
    return NULL;
}
static char **rebar_argv(const char *path, char *const *argv) {  // [rebar, path, argv[1..]]
    int n = 0;
    while (argv && argv[n]) n++;
    char **v = calloc((size_t)n + 3, sizeof(char *));
    v[0] = g_self_path;
    v[1] = (char *)path;
    for (int k = 1; k < n; k++) v[k + 1] = argv[k];
    return v;
}
// A program that is not arm64 and not rebar (a login shell, env, git) gets librebar_exec.dylib (execshim.c) injected, so that what it starts can be arm64 too: the shim turns an
// exec of an arm64-only file into `rebar file ...`. The variables are added to the environment of that one child only, the guest never sees them.
static char g_shim_path[PATH_MAX];   // next to rebar; empty: no shim
static char **env_with_shim(char *const *envp) {
    char *const *base = envp ? envp : environ;
    if (!g_shim_path[0]) return (char **)base;
    int n = 0;
    for (; base && base[n]; n++) if (!strncmp(base[n], "DYLD_INSERT_LIBRARIES=", 22)) return (char **)base;
    char **v = calloc((size_t)n + 3, sizeof *v);
    for (int k = 0; k < n; k++) v[k] = base[k];
    char *a = NULL, *b = NULL;
    if (asprintf(&a, "DYLD_INSERT_LIBRARIES=%s", g_shim_path) < 0 || asprintf(&b, "REBAR_BIN=%s", g_self_path) < 0) { free(v); return (char **)base; }
    v[n] = a; v[n + 1] = b;
    return v;
}
static void env_free_shim(char **v, char *const *orig) { if (v != (char **)orig && v != environ) { int n = 0; while (v[n]) n++; free(v[n - 2]); free(v[n - 1]); free(v); } }
// System tools that only start another program for the caller are SIP-protected, so the shim is not loaded into them and they fail with "Bad CPU type" when that program is arm64-only: the guest's
// spawn of one of these is looked through. sandbox-exec [-f file | -n name | -p profile | -D k=v]... command args: the command runs under rebar without the sandbox (Swift's macro plug-in server
// is started this way: swift-frontend -> sandbox-exec -> swift-plugin-server); arch [-arm64 | -x86_64 | -e VAR=val | -d VAR]... command args; open [-a app | /path/App.app] [--args ...]: an arm64-only
// application bundle is started as rebar <its executable> (LaunchServices answers "not supported on this Mac"). REBAR_NO_UNWRAP=1 turns it off.
static bool bundle_executable(const char *app, char *out, size_t n) {   // /path/Name.app -> /path/Name.app/Contents/MacOS/<CFBundleExecutable>
    size_t l = strlen(app); while (l > 1 && app[l - 1] == '/') l--;
    if (l < 5 || strncmp(app + l - 4, ".app", 4)) return false;
    char plist[PATH_MAX], cmd[PATH_MAX + 128];
    snprintf(plist, sizeof plist, "%.*s/Contents/Info.plist", (int)l, app);
    if (access(plist, R_OK) != 0) return false;
    snprintf(cmd, sizeof cmd, "/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' \"%s\" 2>/dev/null", plist);
    FILE *f = popen(cmd, "r"); if (!f) return false;
    char name[256] = ""; if (!fgets(name, sizeof name, f)) name[0] = 0; pclose(f);
    name[strcspn(name, "\n")] = 0; if (!name[0]) return false;
    snprintf(out, n, "%.*s/Contents/MacOS/%s", (int)l, app, name);
    return access(out, X_OK) == 0;
}
static bool unwrap_launcher(const char *path, char *const *argv, char **inner_argv_out, char *inner_path) {
    static int off = -1; if (off < 0) off = rebar_env_on("REBAR_NO_UNWRAP"); if (off || !path || !argv || !argv[0]) return false;
    const char *b = strrchr(path, '/'); b = b ? b + 1 : path;
    int i = 1;
    if (!strcmp(b, "sandbox-exec")) {
        while (argv[i] && argv[i][0] == '-') { i += (!strcmp(argv[i], "-f") || !strcmp(argv[i], "-n") || !strcmp(argv[i], "-p") || !strcmp(argv[i], "-D")) ? 2 : 1; }
        if (!argv[i]) return false;
        char tmp[PATH_MAX]; const char *inner = strchr(argv[i], '/') ? argv[i] : resolve_exec_path(argv[i], tmp);
        if (!inner || !needs_rebar(inner)) return false;
        snprintf(inner_path, PATH_MAX, "%s", inner); *(char ***)inner_argv_out = rebar_argv(inner_path, argv + i); return true;
    }
    if (!strcmp(b, "arch")) {
        while (argv[i] && argv[i][0] == '-') { i += (!strcmp(argv[i], "-e") || !strcmp(argv[i], "-d")) ? 2 : 1; }
        if (!argv[i]) return false;
        char tmp[PATH_MAX]; const char *inner = strchr(argv[i], '/') ? argv[i] : resolve_exec_path(argv[i], tmp);
        if (!inner || !needs_rebar(inner)) return false;
        snprintf(inner_path, PATH_MAX, "%s", inner); *(char ***)inner_argv_out = rebar_argv(inner_path, argv + i); return true;
    }
    if (!strcmp(b, "open")) {
        const char *app = NULL; int args_at = 0;
        for (; argv[i]; i++) {
            if (!strcmp(argv[i], "--args")) { args_at = i + 1; break; }
            if (!strcmp(argv[i], "-a") && argv[i + 1]) { app = argv[++i]; continue; }
            if (argv[i][0] != '-' && !app) app = argv[i];
        }
        if (!app) return false;
        char exe[PATH_MAX], appbuf[PATH_MAX];
        if (!strchr(app, '/')) { snprintf(appbuf, sizeof appbuf, "/Applications/%s%s", app, strstr(app, ".app") ? "" : ".app"); app = appbuf; }
        if (!bundle_executable(app, exe, sizeof exe) || !needs_rebar(exe)) return false;
        int n = 0; if (args_at) while (argv[args_at + n]) n++;
        char **v = calloc((size_t)n + 3, sizeof *v); v[0] = g_self_path; v[1] = exe; for (int k = 0; k < n; k++) v[2 + k] = argv[args_at + k];
        snprintf(inner_path, PATH_MAX, "%s", exe); *(char ***)inner_argv_out = v; return true;
    }
    return false;
}
static bool exec_shim(const char *file, bool search, char *const *argv, char **new_argv, char *resolved) {
    if (!g_self_path[0] || !file) return false;
    const char *path = search ? resolve_exec_path(file, resolved) : file;
    if (!path) return false;
    if (unwrap_launcher(path, argv, new_argv, resolved)) return true;
    if (!needs_rebar(path)) return false;
    if (path != resolved) snprintf(resolved, PATH_MAX, "%s", path);
    char **v = rebar_argv(resolved, argv);
    *(char ***)new_argv = v;
    return true;
}
static void do_spawn(CPU *c, bool search) {  // (pid*, path, file_actions, attr, argv, envp)
    static __thread pid_t t_spawn_pid; if (!c->x[0]) c->x[0] = (uint64_t)&t_spawn_pid;   // (a NULL pid pointer is allowed on arm64 macOS, the x86_64 kernel answers EFAULT)
    char resolved[PATH_MAX];
    char **v = NULL;
    int (*spawn)(pid_t *, const char *, const void *, const void *, char *const *, char *const *) = HOSTFN("posix_spawn");
    if (exec_shim((const char *)c->x[1], search, (char *const *)c->x[4], (char **)&v, resolved)) {
        int r = spawn((pid_t *)c->x[0], g_self_path, (const void *)c->x[2], (const void *)c->x[3], v, (char *const *)c->x[5]);
        free(v);
        RET(r);
        return;
    }
    char **env = env_with_shim((char *const *)c->x[5]);
    const char *spath = (const char *)c->x[1];
    if (search) spawn = HOSTFN("posix_spawnp");   // (a program that is not arm64 is found by the host's own PATH search)
    if (getenv("REBAR_LOG_SPAWN")) { FILE *lf = fopen(getenv("REBAR_LOG_SPAWN"), "a"); if (lf) { fprintf(lf, "[spawn %d] %s%s argv:", getpid(), spath, search ? " (search)" : ""); for (char *const *a = (char *const *)c->x[4]; a && *a; a++) fprintf(lf, " '%s'", *a); fprintf(lf, "\n"); fclose(lf); } }
    int r = spawn((pid_t *)c->x[0], spath, (const void *)c->x[2], (const void *)c->x[3], (char *const *)c->x[4], env);
    env_free_shim(env, (char *const *)c->x[5]);
    RET(r);
}
H(h_posix_spawnattr_setbinpref_np) { if (c->x[3]) *(uint64_t *)c->x[3] = c->x[1]; c->x[0] = 0; }   // (the guest asks for arm64; what rebar starts is its own x86_64 binary, the arm64 file is run by it)
H(h_posix_spawn)  { do_spawn(c, false); }
H(h_posix_spawnp) { do_spawn(c, true); }
static void do_exec(CPU *c, const char *file, char *const *argv, char *const *envp, bool search) {
    char resolved[PATH_MAX];
    char **v = NULL;
    if (getenv("REBAR_LOG_SPAWN")) { FILE *lf = fopen(getenv("REBAR_LOG_SPAWN"), "a"); if (lf) { fprintf(lf, "[exec %d] %s%s argv:", getpid(), file, search ? " (search)" : ""); for (char *const *a = argv; a && *a; a++) fprintf(lf, " '%s'", *a); fprintf(lf, "\n"); fclose(lf); } }
    if (exec_shim(file, search, argv, (char **)&v, resolved)) {
        execve(g_self_path, v, envp ? envp : environ);
        free(v);
        RET(-1);
        return;
    }
    char **env = env_with_shim(envp);
    if (search) {
        char path2[PATH_MAX];
        if (!resolve_exec_path(file, path2)) { errno = ENOENT; env_free_shim(env, envp); RET(-1); return; }
        execve(path2, argv, env);
    } else execve(file, argv, env);
    env_free_shim(env, envp);
    RET(-1);
}
H(h_execve)  { do_exec(c, (const char *)c->x[0], (char *const *)c->x[1], (char *const *)c->x[2], false); }
H(h_execv)   { do_exec(c, (const char *)c->x[0], (char *const *)c->x[1], NULL, false); }
H(h_execvp)  { do_exec(c, (const char *)c->x[0], (char *const *)c->x[1], NULL, true); }
// mincore reports one byte per page: the host's pages are 4KB, the guest counts 16KB ones, so fold four into one
H(h_mincore) {  // (addr, len, vec)
    uint64_t addr = c->x[0], len = c->x[1];
    uint8_t *vec = P(2);
    uint64_t gpages = (len + GUEST_PAGE - 1) / GUEST_PAGE, hpages = (len + 4095) / 4096;
    uint8_t *tmp = malloc(hpages + 4);
    int r = mincore(P(0), (size_t)len, (char *)tmp);
    if (r == 0) {
        for (uint64_t g = 0; g < gpages; g++) {
            uint8_t v = 0;
            for (uint64_t k = g * 4; k < g * 4 + 4 && k < hpages; k++) v |= tmp[k];
            vec[g] = v;
        }
    }
    free(tmp);
    (void)addr;
    RET(r);
}
H(h_getpagesize) { RET(GUEST_PAGE); }
H(h_sysconf) {
    if ((int)c->x[0] == 29) { RET(GUEST_PAGE); return; }  // _SC_PAGESIZE
    host_call(c, HOSTFN("sysconf"), false);
}
H(h_sys_icache_invalidate) { jit_invalidate(c->x[0], c->x[0] + c->x[1]); }
H(h_clear_cache) { jit_invalidate(c->x[0], c->x[1]); }   // __clear_cache(begin, end): HotSpot patches its generated code and calls this
// A guest that suspends another thread (Chromium's sampling profiler suspends the browser's main thread every few seconds) must not freeze it inside the
// translator: the suspender translates blocks too and would wait for the lock that the frozen thread holds, for ever. With the lock held across the
// suspension the target cannot be inside jit_compile / jit_invalidate when it stops.
static CPU *mach_faulting_cpu(uint32_t port, uint64_t *far);
H(h_thread_suspend) {
    if (rebar_env_on("REBAR_TRACE_SUSPEND")) fprintf(stderr, "[thread_suspend] target %x, this thread %x, from %llx\n", (unsigned)c->x[0], (unsigned)mach_thread_self(), (unsigned long long)c->x[30]);
    if (mach_faulting_cpu((uint32_t)c->x[0], NULL)) { c->x[0] = 0; return; }   // (a thread that waits for its exception reply is stopped already)
    if ((uint32_t)c->x[0] == (uint32_t)mach_thread_self() && !getenv("REBAR_NO_SELF_SUSPEND_FIX")) {
        // A thread that suspends itself (a crash reporter's listener thread parks itself this way: ByteDance's Heimdallr in TikTok) must not hold the bridge lock and the translator lock
        // while it sleeps for good: every other thread would wait for them. The lock is dropped (the thread is not running guest code that could be inconsistent) and the thread suspends itself.
        gil_release();
        c->x[0] = (uint32_t)thread_suspend((thread_act_t)c->x[0]);
        return;
    }
    pthread_mutex_lock(&g_jit_mu);
    c->x[0] = (uint32_t)thread_suspend((thread_act_t)c->x[0]);
    pthread_mutex_unlock(&g_jit_mu);
}
H(h_munmap) { bool ok = own_check(c->x[0], c->x[1]); trace_mem(ok ? "munmap" : "munmap (ignored)", c->x[0], c->x[1], 0, 0, 0, c->x[30]); if (!ok) { RET(0); return; } own_remove(c->x[0], c->x[1]); RET(munmap(P(0), c->x[1])); }
H(h_mprotect) { bool ok = own_check(c->x[0], c->x[1]); trace_mem(ok ? "mprotect" : "mprotect (ignored)", c->x[0], c->x[1], c->x[2], 0, 0, c->x[30]); if (!ok) { RET(0); return; } RET(mprotect(P(0), c->x[1], guest_prot((int)c->x[2]))); }
H(h_madvise) { bool ok = own_check(c->x[0], c->x[1]); trace_mem(ok ? "madvise" : "madvise (ignored)", c->x[0], c->x[1], c->x[2], 0, 0, c->x[30]); if (!ok) { RET(0); return; } RET(madvise(P(0), c->x[1], (int)c->x[2])); }
H(h_vm_protect) {  // (task, addr, size, set_maximum, prot) - also used for mach_vm_protect
    if (!own_check(c->x[1], c->x[2])) { RET(0); return; }
    kern_return_t (*f)(uint64_t, uint64_t, uint64_t, int, int) = HOSTFN("mach_vm_protect");
    RET(f(c->x[0], c->x[1], c->x[2], (int)c->x[3], guest_prot((int)c->x[4])));
}
H(h_vm_allocate) {  // (task, *addr, size, flags)
    kern_return_t (*f)(uint64_t, uint64_t *, uint64_t, int) = HOSTFN("mach_vm_allocate");
    uint64_t want = c->x[2];
    int r;
    if (rebar_env_on("REBAR_TRACE_VMALLOC")) fprintf(stderr, "[vm_allocate] size %llx flags %llx caller %llx\n", (unsigned long long)want, (unsigned long long)c->x[3], (unsigned long long)c->x[30]);
    // VM_FLAGS_ANYWHERE: an arm64 kernel hands out 16 KB pages, so the block starts on a 16 KB boundary and is a whole number of them (Apple's linker asserts getpagesize() alignment of the output buffer it
    // allocates this way: "ld: Assertion failed: buffer.data() & (minHeaderAlignment - 1)"). The host's 4 KB pages: reserve the next 16 KB multiple plus one page, keep the aligned part.
    static int tool = -1;   // (the programs that write Mach-O files into vm_allocate'd buffers; aligning the blocks of every program broke Swift's macro plug-in server, which asks for small ones too)
    if (tool < 0) { const char *b = g_main_image && g_main_image->path ? strrchr(g_main_image->path, '/') : NULL; b = b ? b + 1 : (g_main_image ? g_main_image->path : ""); tool = !getenv("REBAR_NO_VM_ALIGN") && (!strcmp(b, "ld") || !strcmp(b, "lipo") || !strcmp(b, "strip") || !strcmp(b, "codesign_allocate") || !strcmp(b, "libtool") || !strcmp(b, "install_name_tool") || !strcmp(b, "dsymutil") || !strcmp(b, "ld-prime") || !strcmp(b, "nm") || !strcmp(b, "otool") || !strcmp(b, "ranlib") || !strcmp(b, "ar")) || rebar_env_on("REBAR_VM_ALIGN_ALL"); }
    if ((c->x[3] & 1) && want && want < (1ull << 40) && tool) {
        uint64_t len = (want + GUEST_PAGE - 1) & ~(GUEST_PAGE - 1), got = 0;
        r = f(c->x[0], &got, len + GUEST_PAGE, (int)c->x[3]);   // (the caller's flags: a purgeable or tagged block stays one)
        if (r == 0) {
            uint64_t al = (got + GUEST_PAGE - 1) & ~(GUEST_PAGE - 1);
            kern_return_t (*dealloc)(uint64_t, uint64_t, uint64_t) = HOSTFN("mach_vm_deallocate");
            if (al > got) dealloc(c->x[0], got, al - got);
            if (got + len + GUEST_PAGE > al + len) dealloc(c->x[0], al + len, got + len + GUEST_PAGE - (al + len));
            *(uint64_t *)c->x[1] = al; own_add(al, len);
        }
        RET(r); return;
    }
    r = f(c->x[0], (uint64_t *)c->x[1], c->x[2], (int)c->x[3]);
    if (r == 0) own_add(*(uint64_t *)c->x[1], c->x[2]);
    RET(r);
}
H(h_vm_deallocate) {  // (task, addr, size)
    if (!own_check(c->x[1], c->x[2])) { RET(0); return; }
    own_remove(c->x[1], c->x[2]);
    kern_return_t (*f)(uint64_t, uint64_t, uint64_t) = HOSTFN("mach_vm_deallocate");
    RET(f(c->x[0], c->x[1], c->x[2]));
}

// open of a FIFO blocks until the other end is opened, and F_SETLKW until the lock is free: the other end is often another guest thread, which needs the bridge lock to get there (Zig's parallel build)
#define NOGIL(expr) ({ bool _g = gil_release(); __typeof__(expr) _r = (expr); int _e = errno; if (_g) gil_acquire(); errno = _e; _r; })
H(h_open)   { RET(NOGIL(open(S(0), (int)c->x[1], *(uint32_t *)c->sp))); }
H(h_openat) { RET(NOGIL(openat((int)c->x[0], S(1), (int)c->x[2], *(uint32_t *)c->sp))); }
H(h_fcntl)  { if (c->x[1] == F_SETLKW) RET(NOGIL(fcntl((int)c->x[0], (int)c->x[1], *(uint64_t *)c->sp))); else RET(fcntl((int)c->x[0], (int)c->x[1], *(uint64_t *)c->sp)); }
H(h_ioctl)  { RET(ioctl((int)c->x[0], c->x[1], *(uint64_t *)c->sp)); }
// More variadic libc functions: their variadic arguments are on the guest's stack on Apple arm64 (a call through the host's registers passes junk: Audacity's single-instance
// semaphore was set to 0 by semctl(SETVAL, 1) and the first semop blocked for ever).
H(h_semctl)  { RET(semctl((int)c->x[0], (int)c->x[1], (int)c->x[2], *(uint64_t *)c->sp)); }
H(h_shm_open) { RET(shm_open(S(0), (int)c->x[1], (mode_t)*(uint64_t *)c->sp)); }
H(h_sem_open) { RET((uint64_t)sem_open(S(0), (int)c->x[1], (mode_t)((uint64_t *)c->sp)[0], (unsigned)((uint64_t *)c->sp)[1])); }
H(h_syslog)  { VA_INIT(ap, c->sp); vsyslog((int)c->x[0], S(1), ap); c->x[0] = 0; }
H(h_vsyslog) { VA_INIT(ap, c->x[2]); vsyslog((int)c->x[0], S(1), ap); c->x[0] = 0; }
// Swift's withVaList / CVarArg: the guest inlines the constructor and append of __VaListBuilder, which build the object in the arm64 layout (count at +0x18, capacity at +0x20, the
// words at +0x28 behind a pointer: every variadic argument is one 8-byte word, in order, as on the arm64 stack), but the class (its metadata, va_list(), deinit) is the host's own, laid
// out for x86_64 (a register save area header at +0x10, the storage reference at +0x28): the host's va_list() read the wrong fields and its deinit released the guest's malloc'd buffer as a Swift
// object (SwiftPM's sqlite3_vmprintf calls: Xcode died when a new project was created). This replaces va_list(): it makes an x86_64 va_list that has every word in the overflow area (gp and fp
// registers marked used), in the order of the arm64 stack, and empties the builder's fields so that the host's deinit finds nothing to release. The blocks are kept in a ring of 32 per thread.
H(h_VaListBuilder_va_list) {
    uint64_t obj = c->x[20];
    if (!obj || obj < 0x10000 || in_guest(obj)) { c->x[0] = 0; return; }
    uint64_t *o = (uint64_t *)obj, n = o[3], base = o[5];
    if (n > (1u << 20)) n = 0;
    uint8_t *blk = calloc(1, 24 + 176 + (n + 1) * 8);
    struct { uint32_t gp, fp; void *over, *regs; } *t = (void *)blk;
    uint8_t *words = blk + 24 + 176;
    if (n && base) memcpy(words, (void *)base, n * 8);
    t->gp = 48; t->fp = 176; t->over = words; t->regs = blk + 24;
    o[3] = o[4] = o[5] = 0;
    static __thread struct { uint8_t *blk; uint64_t base; } ring[32]; static __thread unsigned rn;
    unsigned k = rn++ & 31; free(ring[k].blk); if (ring[k].base) free((void *)ring[k].base);
    ring[k].blk = blk; ring[k].base = base;
    c->x[0] = (uint64_t)t;
}
// ... and the guest allocates the builder with the size its own arm64 class has (0x30), the host's x86_64 class is 0x40 bytes: its deinit reads the storage field behind the block. swift_allocObject
// gives that class the host's size (checked against the metadata, so every other Swift allocation goes through unchanged).
H(h_swift_allocObject) {
    static uint64_t vmeta; static bool tried;
    if (__builtin_expect(!tried, 0)) { vmeta = (uint64_t)dlsym(RTLD_DEFAULT, "$ss15__VaListBuilderCN"); tried = true; }
    if (__builtin_expect(c->x[0] == vmeta && vmeta && c->x[1] < 0x40, 0)) c->x[1] = 0x40;
    host_call(c, HOSTFN("swift_allocObject"), false);
}
// asl_log(client, msg, level, format, ...): the variadic arguments are on the guest stack (GPUToolsCore passed a pointer through the registers it left behind)
// swift_dynamicCast whose source is an Any container with no type metadata: the type word holds a small number, one of the "no payload" encodings of an Optional (the other words are leftovers of the stack).
// Code that tests only for nil (word == 0) took it for a value (Xcode: Combine's CompactMap handed IDEDelta's `workspaceHolder` closure such an Any?, the runtime read a vtable at address type-8 and died when
// a source file was opened). Casting nothing to a class can only fail, which is what the closure's `as?` is for; the source is left alone (a destroy of it would crash as well).
// REBAR_TRACE_CAST=1 reports every cast of an Any, REBAR_NO_CAST_GUARD=1 turns the guard off.
H(h_swift_dynamicCast) {
    static uint64_t any_md; if (!any_md) { void *p = dlsym(RTLD_DEFAULT, "$sypN"); any_md = p ? (uint64_t)p + 8 : 1; }
    static int tr = -1, off = 0; if (tr < 0) { tr = rebar_env_on("REBAR_TRACE_CAST"); off = rebar_env_on("REBAR_NO_CAST_GUARD"); }
    if (c->x[2] == any_md && c->x[1]) {
        uint64_t *w = (uint64_t *)c->x[1];
        if (tr) fprintf(stderr, "[dynamicCast of Any: src=%llx type word=%llx target=%llx flags=%llx lr=%llx]\n", (unsigned long long)c->x[1], (unsigned long long)w[3], (unsigned long long)c->x[3], (unsigned long long)c->x[4], (unsigned long long)c->x[30]);
        if (w[3] < 0x1000 && !off) { if (rebar_env_on("REBAR_TRACE_CASTFAIL")) fprintf(stderr, "[cast guard] Any with type word %llx: words %llx %llx %llx %llx %llx, target %llx, from %llx\n", (unsigned long long)w[3], (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2], (unsigned long long)w[3], (unsigned long long)w[4], (unsigned long long)c->x[3], (unsigned long long)c->x[30]); c->x[0] = 0; return; }
    }
    { static int tr2 = -1; if (tr2 < 0) tr2 = rebar_env_on("REBAR_TRACE_CAST2");
      if (tr2) { typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*g2)(const void *, bool); if (!g2) g2 = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName");
        TNP a = (g2 && c->x[2] > 0x10000) ? g2((const void *)c->x[2], true) : (TNP){"?", 1};
        TNP b = (g2 && c->x[3] > 0x10000) ? g2((const void *)c->x[3], true) : (TNP){"?", 1};
        fprintf(stderr, "[cast2] %.*s (md %llx) -> %.*s (md %llx) flags=%llx src=%llx dest=%llx lr=%llx\n", (int)(a.n > 120 ? 120 : a.n), a.p, (unsigned long long)c->x[2], (int)(b.n > 120 ? 120 : b.n), b.p, (unsigned long long)c->x[3], (unsigned long long)c->x[4], (unsigned long long)c->x[1], (unsigned long long)c->x[0], (unsigned long long)c->x[30]); } }
    { static int td = -1; if (td < 0) td = rebar_env_on("REBAR_TRACE_CASTDATA");
      if (td && c->x[30] == 0x10b80ca8c) { uint64_t w[6] = {0}, v[6] = {0}; mach_vm_size_t g = 0; int ok1 = c->x[1] > 0x10000 && mach_vm_read_overwrite(mach_task_self(), c->x[1], sizeof w, (mach_vm_address_t)w, &g) == KERN_SUCCESS; int ok2 = c->x[28] > 0x10000 && mach_vm_read_overwrite(mach_task_self(), c->x[28], sizeof v, (mach_vm_address_t)v, &g) == KERN_SUCCESS;
        fprintf(stderr, "[castdata] lr=%llx target=%llx flags=%llx dest@%llx:", (unsigned long long)c->x[30], (unsigned long long)c->x[3], (unsigned long long)c->x[4], (unsigned long long)c->x[1]); if (ok1) for (int k = 0; k < 6; k++) fprintf(stderr, " %llx", (unsigned long long)w[k]);
        fprintf(stderr, " | x28@%llx:", (unsigned long long)c->x[28]); if (ok2) for (int k = 0; k < 6; k++) fprintf(stderr, " %llx", (unsigned long long)v[k]);
        typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn)(const void *, bool); if (!gtn) gtn = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn && c->x[3] > 0x10000) { TNP t2 = gtn((const void *)c->x[3], true); fprintf(stderr, " | target=%.100s", t2.p ? t2.p : "?"); }
        if (ok2 && v[3] > 0x10000) { uint64_t vwt = 0, mt[8] = {0}, vt[8] = {0}; if (mach_vm_read_overwrite(mach_task_self(), v[3] - 8, 8, (mach_vm_address_t)&vwt, &g) == KERN_SUCCESS && vwt > 0x10000 && mach_vm_read_overwrite(mach_task_self(), vwt, 64, (mach_vm_address_t)vt, &g) == KERN_SUCCESS) { mach_vm_read_overwrite(mach_task_self(), v[3], 64, (mach_vm_address_t)mt, &g); Dl_info di; int host = dladdr((void *)vt[0], &di); if (gtn) { TNP t3 = gtn((const void *)v[3], true); fprintf(stderr, " | w3type=%.100s", t3.p ? t3.p : "?"); } fprintf(stderr, " | w3vwt=%llx vt0=%llx(%s) mt0=%llx mt1=%llx mt2=%llx", (unsigned long long)vwt, (unsigned long long)vt[0], host && di.dli_sname ? di.dli_sname : "guest", (unsigned long long)mt[0], (unsigned long long)mt[1], (unsigned long long)mt[2]); } }
        fprintf(stderr, "\n"); } }
    static bool (*f)(void *, void *, const void *, const void *, uint64_t);
    if (!f) f = (bool (*)(void *, void *, const void *, const void *, uint64_t))dlsym(RTLD_DEFAULT, "swift_dynamicCast");
    uint64_t cs[5] = {c->x[0], c->x[1], c->x[2], c->x[3], c->x[4]}, clr = c->x[30];
    {   // A cast whose type metadata the host's swift_dynamicCast cannot handle (cross-arch generic metadata) can fault
        // inside the host runtime: recover through on_segv (t_hcjb) and answer "cast failed".
        static uint64_t anyobj_md_; if (!anyobj_md_) { void *p_ = dlsym(RTLD_DEFAULT, "$syXlN"); anyobj_md_ = p_ ? (uint64_t)p_ + 8 : 1; }
        static int dc_cb_ok = -1, dc_no_obj = 0; if (dc_cb_ok < 0) { dc_cb_ok = !rebar_env_on("REBAR_NO_DC_CB"); dc_no_obj = rebar_env_on("REBAR_NO_DC_OBJ"); }
        bool dc_ok_ = dc_cb_ok && !(dc_no_obj && cs[2] == anyobj_md_);
        jmp_buf jb; jmp_buf *prev = t_hcjb; bool ok = false; t_hcjb = &jb; bool prev_cb = t_dc_cb; t_dc_cb = dc_ok_;
        { static int tj = -1; if (tj < 0) tj = rebar_env_on("REBAR_TRACE_JUMP"); if (tj && clr == 0x10b80ca8c) fprintf(stderr, "[dc] tid=%p cb=%d clr=%llx\n", (void *)pthread_self(), (int)t_dc_cb, (unsigned long long)clr); }
        if (_setjmp(jb) == 0) ok = f((void *)c->x[0], (void *)c->x[1], (const void *)c->x[2], (const void *)c->x[3], c->x[4]);
        t_dc_cb = prev_cb; t_hcjb = prev;
        c->x[0] = ok ? 1 : 0;
        { int k_ = t_dc_n++ & 31; t_dc_ring[k_] = (typeof(t_dc_ring[0])){clr, cs[2], cs[3], (uint64_t)ok}; }
        if (g_dbg_any && !ok && rebar_env_on("REBAR_TRACE_CASTFAIL")) fprintf(stderr, "[cast failed or faulted] srcType %llx target %llx lr %llx\n", (unsigned long long)cs[2], (unsigned long long)cs[3], (unsigned long long)clr);
    }
    { static uint64_t tlr = ~0ull; if (tlr == ~0ull) tlr = getenv("REBAR_TRACE_CASTLR") ? strtoull(getenv("REBAR_TRACE_CASTLR"), 0, 16) : 0;   // REBAR_TRACE_CASTLR=<hex return address>: every cast from that call site with its types and answer
      if (tlr && clr == tlr) { typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gt3)(const void *, bool); if (!gt3) gt3 = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName");
        const uint64_t *w = (const uint64_t *)cs[1]; uint64_t dyn = (cs[2] == any_md && w) ? w[3] : cs[2];
        TNP a = dyn > 0x10000 ? gt3((const void *)dyn, true) : (TNP){"?", 1}, b = cs[3] > 0x10000 ? gt3((const void *)cs[3], true) : (TNP){"?", 1};
        fprintf(stderr, "[cast@lr] %.*s -> %.*s : %s (flags %llx)\n", (int)(a.n > 120 ? 120 : a.n), a.p, (int)(b.n > 120 ? 120 : b.n), b.p, c->x[0] ? "ok" : "FAILED", (unsigned long long)cs[4]); } }
    { static int tf = -1; if (tf < 0) tf = rebar_env_on("REBAR_TRACE_CASTFAIL");   // REBAR_TRACE_CASTFAIL=1: the type names of every swift_dynamicCast that said no
      if (tf && !c->x[0] && cs[2] == any_md && cs[1] && ((uint64_t *)cs[1])[3] > 0x10000) { typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*g2)(const void *, bool); if (!g2) g2 = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (g2 && cs[3] > 0x10000) { TNP a = g2((const void *)((uint64_t *)cs[1])[3], true), b = g2((const void *)cs[3], true); fprintf(stderr, "[cast failed] dynamic type %.*s (%llx)  ->  %.*s  from %llx\n", (int)(a.n > 200 ? 200 : a.n), a.p ? a.p : "", (unsigned long long)((uint64_t *)cs[1])[3], (int)(b.n > 200 ? 200 : b.n), b.p ? b.p : "", (unsigned long long)clr); } }
      if (tf && !c->x[0]) { typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn)(const void *, bool); if (!gtn) gtn = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName");
        if (!(cs[2] > 0x10000 && cs[3] > 0x10000)) fprintf(stderr, "[cast failed] raw: dest %llx src %llx srctype %llx desttype %llx flags %llx from %llx\n", (unsigned long long)cs[0], (unsigned long long)cs[1], (unsigned long long)cs[2], (unsigned long long)cs[3], (unsigned long long)cs[4], (unsigned long long)clr);
        if (gtn && cs[2] > 0x10000 && cs[3] > 0x10000) { TNP a = gtn((const void *)cs[2], true), b = gtn((const void *)cs[3], true); fprintf(stderr, "[cast failed] %.*s  ->  %.*s  (flags %llx, from %llx)\n", (int)(a.n > 200 ? 200 : a.n), a.p ? a.p : "", (int)(b.n > 200 ? 200 : b.n), b.p ? b.p : "", (unsigned long long)cs[4], (unsigned long long)clr); } } }
}
H(h_asl_log)  { VA_INIT(ap, c->sp); int (*f)(void *, void *, int, const char *, va_list) = dlsym(RTLD_DEFAULT, "asl_vlog"); c->x[0] = f ? (uint64_t)(int64_t)f((void *)c->x[0], (void *)c->x[1], (int)c->x[2], S(3), ap) : 0; }
static void exec_list(CPU *c, bool search, bool with_env) {   // execl / execlp / execle: arg0 in x1, the rest of the list on the stack, up to a NULL (and then the environment for execle)
    char *argv[64]; int n = 0; argv[n++] = (char *)c->x[1];
    const uint64_t *st = (const uint64_t *)c->sp;
    while (n < 63 && st[n - 1]) { argv[n] = (char *)st[n - 1]; n++; }
    char *const *envp = with_env ? (char *const *)st[n] : NULL;
    argv[n] = NULL;
    do_exec(c, (const char *)c->x[0], argv, envp, search);
}
// Variadic functions of other libraries that the host forwards: the first `fixed` arguments stay in x0.., the variadic ones (one 8-byte slot each) come from the guest's stack into the registers
// that follow, where the x86 callee's va_arg finds them (libcurl's option setters, sqlite's configuration calls).
#define VARIADIC_FWD(handler, host, fixed, nvar) \
    H(handler) { const uint64_t *st = (const uint64_t *)c->sp; for (int k = 0; k < (nvar); k++) c->x[(fixed) + k] = st[k]; host_call(c, HOSTFN(host), false); }
VARIADIC_FWD(h_curl_easy_setopt, "curl_easy_setopt", 2, 1)
VARIADIC_FWD(h_curl_easy_getinfo, "curl_easy_getinfo", 2, 1)
VARIADIC_FWD(h_curl_multi_setopt, "curl_multi_setopt", 2, 1)
VARIADIC_FWD(h_curl_share_setopt, "curl_share_setopt", 2, 1)
VARIADIC_FWD(h_sqlite3_db_config, "sqlite3_db_config", 2, 3)
VARIADIC_FWD(h_sqlite3_config, "sqlite3_config", 1, 3)
// libxml2's printf-style writer functions (and xmlStrPrintf): the variadic arguments are on the guest's stack, so they go to the host's v-variant with a va_list that points there. `nf` is the
// number of fixed pointer arguments including the format.
#define XML_VFWD(handler, vname, nf) \
    H(handler) { VA_INIT(ap, c->sp); void *f = HOSTFN(vname); \
        switch (nf) { \
        case 2: RET(((int (*)(void *, const void *, va_list))f)(P(0), P(1), ap)); break; \
        case 3: RET(((int (*)(void *, const void *, const void *, va_list))f)(P(0), P(1), P(2), ap)); break; \
        case 4: RET(((int (*)(void *, const void *, const void *, const void *, va_list))f)(P(0), P(1), P(2), P(3), ap)); break; \
        default: RET(((int (*)(void *, const void *, const void *, const void *, const void *, va_list))f)(P(0), P(1), P(2), P(3), P(4), ap)); break; } }
XML_VFWD(h_xmlw_fmt_string, "xmlTextWriterWriteVFormatString", 2)
XML_VFWD(h_xmlw_fmt_raw, "xmlTextWriterWriteVFormatRaw", 2)
XML_VFWD(h_xmlw_fmt_comment, "xmlTextWriterWriteVFormatComment", 2)
XML_VFWD(h_xmlw_fmt_cdata, "xmlTextWriterWriteVFormatCDATA", 2)
XML_VFWD(h_xmlw_fmt_element, "xmlTextWriterWriteVFormatElement", 3)
XML_VFWD(h_xmlw_fmt_attribute, "xmlTextWriterWriteVFormatAttribute", 3)
XML_VFWD(h_xmlw_fmt_pi, "xmlTextWriterWriteVFormatPI", 3)
XML_VFWD(h_xmlw_fmt_element_ns, "xmlTextWriterWriteVFormatElementNS", 5)
XML_VFWD(h_xmlw_fmt_attribute_ns, "xmlTextWriterWriteVFormatAttributeNS", 5)
XML_VFWD(h_xmlw_fmt_dtd, "xmlTextWriterWriteVFormatDTD", 5)
XML_VFWD(h_xmlw_fmt_dtd_element, "xmlTextWriterWriteVFormatDTDElement", 3)
XML_VFWD(h_xmlw_fmt_dtd_attlist, "xmlTextWriterWriteVFormatDTDAttlist", 3)
XML_VFWD(h_xmlw_fmt_dtd_entity, "xmlTextWriterWriteVFormatDTDInternalEntity", 4)
H(h_xmlStrPrintf) { VA_INIT(ap, c->sp); int (*f)(void *, int, const void *, va_list) = HOSTFN("xmlStrVPrintf"); RET(f(P(0), (int)c->x[1], P(2), ap)); }
// sqlite3_mprintf / sqlite3_snprintf / sqlite3_str_appendf: the variadic arguments are on the arm64 stack (Logic Pro's Alchemy preset database faulted in the host's formatter)
H(h_sqlite3_mprintf)    { VA_INIT(ap, c->sp); char *(*f)(const char *, va_list) = HOSTFN("sqlite3_vmprintf"); c->x[0] = (uint64_t)f(S(0), ap); }
H(h_sqlite3_snprintf)   { VA_INIT(ap, c->sp); char *(*f)(int, char *, const char *, va_list) = HOSTFN("sqlite3_vsnprintf"); c->x[0] = (uint64_t)f((int)c->x[0], P(1), S(2), ap); }
H(h_sqlite3_str_appendf){ VA_INIT(ap, c->sp); void (*f)(void *, const char *, va_list) = HOSTFN("sqlite3_str_vappendf"); f(P(0), S(1), ap); }
// CFCalendarDecomposeAbsoluteTime(cal, at, desc, ...) / CFCalendarComposeAbsoluteTime(cal, &at, desc, ...) / CFCalendarAddComponents(cal, &at, options, desc, ...): one variadic argument
// per letter of the descriptor, in the arm64 stack slots (Logic Pro's audio unit support formats dates with them; the host read its out-pointers from registers that held other things).
typedef bool (*CalVarFn)(void *, ...);
static void calendar_var(CPU *c, int mode) {
    const char *desc = S(mode == 2 ? 3 : 2 - (mode == 0 ? 1 : 0));   // Decompose: desc in x1; Compose: x2; Add: x3
    const uint64_t *st = (const uint64_t *)c->sp; uint64_t v[8] = {0};
    size_t n = desc ? strlen(desc) : 0; if (n > 8) n = 8;
    for (size_t k = 0; k < n; k++) v[k] = st[k];
    const char *names[3] = {"CFCalendarDecomposeAbsoluteTime", "CFCalendarComposeAbsoluteTime", "CFCalendarAddComponents"};
    void *f = HOSTFN(names[mode]); if (!f) { c->x[0] = 0; return; }
    bool r;
    if (mode == 0) r = ((bool (*)(void *, double, const char *, ...))f)(P(0), c->vr[0].d[0], desc, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]);
    else if (mode == 1) r = ((bool (*)(void *, void *, const char *, ...))f)(P(0), P(1), desc, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]);
    else r = ((bool (*)(void *, void *, uint64_t, const char *, ...))f)(P(0), P(1), c->x[2], desc, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]);
    c->x[0] = r;
}
H(h_CFCalendarDecomposeAbsoluteTime) { calendar_var(c, 0); }
H(h_CFCalendarComposeAbsoluteTime)   { calendar_var(c, 1); }
H(h_CFCalendarAddComponents)         { calendar_var(c, 2); }
// swift_bridgeObjectRetain / Release / _n of a value that cannot be a pointer (a non-zero value below 0x10000: Logic Pro's AppAnalytics retained a String whose object word was 2,
// read from the context of an async function that had been given another value there): the host's version dereferences it (SIGSEGV at 8). Such a value is no object, so nothing is retained
// (REBAR_NO_BRIDGEOBJ_GUARD=1: call the host function as before).
static bool bridge_obj_bogus(uint64_t p) { static int off = -1; if (off < 0) off = rebar_env_on("REBAR_NO_BRIDGEOBJ_GUARD"); return !off && p != 0 && p < 0x10000; }
// (t_no_mask: the bridge object word of a small Swift.String is 0xe4../0xed.. (top byte = count/flags); masking the top
// byte off turns it into a positive garbage pointer, which swift_bridgeObjectRetain then passes to swift_retain.)
#define H_SWIFT_RC(host) do { if (bridge_obj_bogus(c->x[0])) return; bool nm0 = t_no_mask; t_no_mask = true; host_call(c, HOSTFN(host), false); t_no_mask = nm0; } while (0)
H(h_swift_bridgeObjectRetain)    { H_SWIFT_RC("swift_bridgeObjectRetain"); }
H(h_swift_bridgeObjectRelease)   { H_SWIFT_RC("swift_bridgeObjectRelease"); }
H(h_swift_bridgeObjectRetain_n)  { H_SWIFT_RC("swift_bridgeObjectRetain_n"); }
H(h_swift_bridgeObjectRelease_n) { H_SWIFT_RC("swift_bridgeObjectRelease_n"); }
H(h_execl)   { exec_list(c, false, false); }
H(h_execlp)  { exec_list(c, true, false); }
H(h_execle)  { exec_list(c, false, true); }

H(h_exit)       { run_exit(c, (int)c->x[0]); }
H(h_nop)        { c->x[0] = 0; }
H(h_atexit)     { if (g_natexit < 256) { g_atexit[g_natexit].fn = c->x[0]; g_atexit[g_natexit].arg = 0; g_natexit++; } c->x[0] = 0; }
H(h_cxa_atexit) { if (g_natexit < 256) { g_atexit[g_natexit].fn = c->x[0]; g_atexit[g_natexit].arg = c->x[1]; g_natexit++; } c->x[0] = 0; }

typedef struct { CPU *c; uint64_t fn, thunk; bool has_thunk; rebar_stub stub; } CbCtx;
static int qsort_cb(void *t, const void *a, const void *b) {
    CbCtx *x = t;
    /* integer comparators never touch vector regs or flags: use the minimal path */
    if (!x->has_thunk) {
        /* rosetta2: the comparator was compiled to a native stub once (see h_qsort); call it
           directly, skipping the run_until dispatch and the 12-register save/restore per comparison */
        if (x->stub) return (int)x->stub((uint64_t)a, (uint64_t)b);
        return (int)call_guest_novec(x->c, x->fn, (uint64_t)a, (uint64_t)b);
    }
    return (int)call_guest_short(x->c, x->fn, x->thunk, (uint64_t)a, (uint64_t)b, 0);
}
H(h_qsort)   { CbCtx x = {c, c->x[3], 0, false, stub_get(c->x[3])}; qsort_r(P(0), c->x[1], c->x[2], &x, qsort_cb); }
H(h_qsort_r) { CbCtx x = {c, c->x[4], c->x[3], true, NULL}; qsort_r(P(0), c->x[1], c->x[2], &x, qsort_cb); }
static int qsort_cb_guest(void *t, const void *a, const void *b) {
    CbCtx *x = t;
    return (int)call_guest_short(x->c, x->fn, x->has_thunk ? x->thunk : (uint64_t)a, x->has_thunk ? (uint64_t)a : (uint64_t)b,
                            x->has_thunk ? (uint64_t)b : 0, 0);
}
/* Guest-native qsort: sort entirely in guest memory, calling the guest comparator directly.
   Avoids host qsort_r + per-comparison host->guest signal overhead. */
static void guest_qsort(CPU *c, uint64_t base, uint64_t n, uint64_t w, uint64_t cmp) {
    if (n < 2) return;
    uint64_t stack[256], sp = 0;
    stack[sp++] = 0; stack[sp++] = n - 1;
    while (sp > 0) {
        uint64_t hi = stack[--sp], lo = stack[--sp];
        if (hi <= lo) continue;
        /* median-of-three pivot: pick median of first/middle/last to avoid worst case on sorted input */
        uint64_t mid = lo + (hi - lo) / 2;
        uint64_t pivot;
        int a = (int)call_guest_short(c, cmp, base + lo * w, base + mid * w, 0, 0);
        int b = (int)call_guest_short(c, cmp, base + mid * w, base + hi * w, 0, 0);
        if (a <= 0 && b <= 0) pivot = base + mid * w;
        else if (a > 0 && b > 0) pivot = base + lo * w;
        else pivot = base + hi * w;
        /* move pivot to hi position */
        for (uint64_t k = 0; k < w; k++) { uint8_t t = *(uint8_t *)(base + hi * w + k); *(uint8_t *)(base + hi * w + k) = *(uint8_t *)(pivot + k); *(uint8_t *)(pivot + k) = t; }
        pivot = base + hi * w;
        uint64_t i = lo;
        for (uint64_t j = lo; j < hi; j++) {
            int r = (int)call_guest_short(c, cmp, base + j * w, pivot, 0, 0);
            if (r <= 0) {
                if (i != j) { for (uint64_t k = 0; k < w; k++) { uint8_t t = *(uint8_t *)(base + i * w + k); *(uint8_t *)(base + i * w + k) = *(uint8_t *)(base + j * w + k); *(uint8_t *)(base + j * w + k) = t; } }
                i++;
            }
        }
        /* pivot already at hi; if i != hi swap it into place */
        if (i != hi) { for (uint64_t k = 0; k < w; k++) { uint8_t t = *(uint8_t *)(base + i * w + k); *(uint8_t *)(base + i * w + k) = *(uint8_t *)(base + hi * w + k); *(uint8_t *)(base + hi * w + k) = t; } }
        if (i > lo + 1) { stack[sp++] = lo; stack[sp++] = i - 1; }
        if (hi > i + 1) { stack[sp++] = i + 1; stack[sp++] = hi; }
    }
}
H(h_qsort_guest) { guest_qsort(c, (uint64_t)P(0), c->x[1], c->x[2], c->x[3]); }
static void h_system_error_ctor(CPU *c);
H(h_bsearch) {
    uint64_t key = c->x[0], base = c->x[1], n = c->x[2], w = c->x[3], fn = c->x[4];
    rebar_stub stub = stub_get(fn);   // rosetta2: native stub for the comparator, if compilable
    uint64_t lo = 0, hi = n;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2, el = base + mid * w;
        int r = stub ? (int)stub(key, el) : (int)call_guest_novec(c, fn, key, el);
        if (r == 0) { c->x[0] = el; return; }
        if (r < 0) hi = mid; else lo = mid + 1;
    }
    c->x[0] = 0;
}

// std::filesystem::directory_iterator and recursive_directory_iterator keep their state (a std::filesystem::directory_entry: the path as a std::string, then plain data) on the host's
// heap, in the host's std::string layout; the guest's inline code reads entry.path() in the arm64 layout. __dereference hands out a converted copy of the current entry (one per host
// entry address, refreshed at every call: the iterator moves on, the address stays).
static void str_to_guest(uint8_t *g, const uint8_t *d);
static struct { uint64_t host; uint8_t *guest; } g_dentry[4096];
static uint8_t *dir_entry_guest(uint64_t host) {
    uint32_t h = (uint32_t)((host >> 4) * 2654435761u) & 4095;
    for (int n = 0; n < 4096 && g_dentry[h].host && g_dentry[h].host != host; n++) h = (h + 1) & 4095;
    if (!g_dentry[h].host) { g_dentry[h].host = host; g_dentry[h].guest = calloc(1, 80); }
    uint8_t *g = g_dentry[h].guest;
    memcpy(g, (const void *)host, 80);
    str_to_guest(g, (const uint8_t *)host);
    return g;
}
H(h_dir_deref)      { host_call(c, HOSTFN("_ZNKSt3__14__fs10filesystem18directory_iterator13__dereferenceEv"), false); if (c->x[0]) c->x[0] = (uint64_t)dir_entry_guest(c->x[0]); }
H(h_rdir_deref)     { host_call(c, HOSTFN("_ZNKSt3__14__fs10filesystem28recursive_directory_iterator13__dereferenceEv"), false); if (c->x[0]) c->x[0] = (uint64_t)dir_entry_guest(c->x[0]); }

// tsearch / tfind / tdelete / twalk / lfind / lsearch: the host's libc calls the guest's comparator, which would be one instruction-fetch fault (a signal, ~6 microseconds) per
// comparison; these call it with call_guest instead. The comparator takes no context argument, so the guest function travels in a thread-local.
static __thread struct { CPU *c; uint64_t fn; } t_cmp;
static int cmp_cb(const void *a, const void *b) { return (int)call_guest(t_cmp.c, t_cmp.fn, (uint64_t)a, (uint64_t)b, 0, 0); }
static void walk_cb(const void *node, VISIT which, int level) { call_guest(t_cmp.c, t_cmp.fn, (uint64_t)node, (uint64_t)which, (uint64_t)level, 0); }
#define WITH_CMP(CPUARG, FN, EXPR) ({ typeof(t_cmp) saved_ = t_cmp; t_cmp.c = (CPUARG); t_cmp.fn = (FN); typeof(EXPR) r_ = (EXPR); t_cmp = saved_; r_; })
H(h_tsearch) { c->x[0] = (uint64_t)WITH_CMP(c, c->x[2], tsearch(P(0), (void **)P(1), cmp_cb)); }
H(h_tfind)   { c->x[0] = (uint64_t)WITH_CMP(c, c->x[2], tfind(P(0), (void *const *)P(1), cmp_cb)); }
H(h_tdelete) { c->x[0] = (uint64_t)WITH_CMP(c, c->x[2], tdelete(P(0), (void **)P(1), cmp_cb)); }
H(h_twalk)   { typeof(t_cmp) saved = t_cmp; t_cmp.c = c; t_cmp.fn = c->x[1]; twalk(P(0), walk_cb); t_cmp = saved; }
H(h_lfind)   { c->x[0] = (uint64_t)WITH_CMP(c, c->x[4], lfind(P(0), P(1), (size_t *)P(2), c->x[3], cmp_cb)); }
H(h_lsearch) { c->x[0] = (uint64_t)WITH_CMP(c, c->x[4], lsearch(P(0), P(1), (size_t *)P(2), c->x[3], cmp_cb)); }

// jmp_buf layout (ours): x19..x28, fp, lr, sp, d8..d15
H(h_setjmp) {
    uint64_t *jb = P(0);
    for (int k = 0; k < 10; k++) jb[k] = c->x[19 + k];
    jb[10] = c->x[29]; jb[11] = c->x[30]; jb[12] = c->sp;
    for (int k = 0; k < 8; k++) jb[13 + k] = c->vr[8 + k].d[0];
    c->x[0] = 0;
}
H(h_longjmp) {
    uint64_t *jb = P(0);
    int val = (int)c->x[1] ? (int)c->x[1] : 1;
    for (int k = 0; k < 10; k++) c->x[19 + k] = jb[k];
    c->x[29] = jb[10]; c->pc = jb[11]; c->sp = jb[12];
    for (int k = 0; k < 8; k++) c->vr[8 + k].d[0] = jb[13 + k];
    c->x[0] = (uint64_t)val;
}

// SSLCipherSuite is a uint32_t in the x86_64 SDK that the host's Security framework was built for and a uint16_t in the arm64 SDK the guest was built
// with: a guest that sized a buffer for N suites of 2 bytes had 4 bytes per suite written into it (a Rust program's TLS setup corrupted the heap this way).
static int ssl_get_ciphers(CPU *c, const char *fn) {
    int (*f)(void *, uint32_t *, size_t *) = dlsym(RTLD_DEFAULT, fn);
    uint16_t *out = P(1); size_t *num = P(2);
    size_t cap = *num, n = cap;
    uint32_t *tmp = calloc(cap ? cap : 1, sizeof(uint32_t));
    int r = f(P(0), tmp, &n);
    if (r == 0) { for (size_t k = 0; k < n && k < cap; k++) out[k] = (uint16_t)tmp[k]; *num = n; }
    free(tmp);
    return r;
}
H(h_SSLGetEnabledCiphers) { c->x[0] = (uint32_t)ssl_get_ciphers(c, "SSLGetEnabledCiphers"); }
H(h_SSLGetSupportedCiphers) { c->x[0] = (uint32_t)ssl_get_ciphers(c, "SSLGetSupportedCiphers"); }
H(h_SSLSetEnabledCiphers) {
    int (*f)(void *, const uint32_t *, size_t) = dlsym(RTLD_DEFAULT, "SSLSetEnabledCiphers");
    const uint16_t *in = P(1); size_t n = c->x[2];
    uint32_t *tmp = malloc((n ? n : 1) * sizeof(uint32_t));
    for (size_t k = 0; k < n; k++) tmp[k] = in[k];
    c->x[0] = (uint32_t)f(P(0), tmp, n);
    free(tmp);
}
H(h_SSLGetNegotiatedCipher) {
    int (*f)(void *, uint32_t *) = dlsym(RTLD_DEFAULT, "SSLGetNegotiatedCipher");
    uint32_t v = 0; int r = f(P(0), &v);
    if (r == 0) *(uint16_t *)P(1) = (uint16_t)v;
    c->x[0] = (uint32_t)r;
}

// ___chkstk_darwin probes the stack pages a big frame is about to use (x9 = size) and keeps every other register: Swift code that sizes a frame at run time calls it
// with live values in x0-x8 and goes on with them. The host's x86_64 function of that name takes its size in rax and leaves rax (8, from the call trampoline)
// in x0, which turned a pointer the caller still needed into 8 (a null-ish load in the Swift Decodable init(from:) of a node addon). The guest stacks are
// fully committed, so there is nothing to probe.
H(h_chkstk_darwin) { (void)c; }
// The CPU feature flags an arm64 program asks for (Qt refuses to start without neon and crc32, Rust and JavaScript engines look for crypto and atomics): the host is an
// x86_64 Mac, so it knows none of these names. The interpreter implements these features, so they are reported; every other name goes to the host.
H(h_sysctlbyname) {
    static const char *yes[] = {"hw.optional.neon", "hw.optional.neon_hpfp", "hw.optional.neon_fp16", "hw.optional.AdvSIMD", "hw.optional.AdvSIMD_HPFPCvt", "hw.optional.armv8_crc32",
        "hw.optional.armv8_1_atomics", "hw.optional.arm.AdvSIMD", "hw.optional.arm.AdvSIMD_HPFPCvt", "hw.optional.arm.FEAT_AES", "hw.optional.arm.FEAT_SHA1", "hw.optional.arm.FEAT_SHA256",
        "hw.optional.arm.FEAT_CRC32", "hw.optional.arm.FEAT_LSE", "hw.optional.arm.FEAT_FP16", NULL};
    const char *name = S(0);
    for (const char **y = yes; name && *y; y++)
        if (!strcmp(name, *y)) {
            size_t *lenp = (size_t *)c->x[3 - 1];   // oldlenp
            if (c->x[1] && lenp && *lenp >= 4) *(int *)c->x[1] = 1;
            if (lenp) *lenp = 4;
            RET(0);
            return;
        }
    if (name && (!strcmp(name, "hw.pagesize") || !strcmp(name, "vm.pagesize") || !strcmp(name, "hw.pagesize32")) && !getenv("REBAR_NO_ARCH_SPOOF")) {   // Apple Silicon has 16 KiB pages (fastfetch and htop shift page counts by it)
        size_t *lenp = (size_t *)c->x[2]; size_t want = lenp ? *lenp : 0;
        if (c->x[1] && lenp) { if (want >= 8) *(int64_t *)c->x[1] = GUEST_PAGE; else if (want >= 4) *(int32_t *)c->x[1] = GUEST_PAGE; }
        if (lenp && *lenp != 4 && *lenp < 8) *lenp = 4; else if (lenp && *lenp > 8) *lenp = 8;
        RET(0); return;
    }
    if (name && !strcmp(name, "hw.machine") && !getenv("REBAR_NO_ARCH_SPOOF")) {   // an arm64 program is told it runs on arm64 (pip picks wheels by it; Python's platform.machine() asks uname)
        size_t *lenp = (size_t *)c->x[2]; if (c->x[1] && lenp && *lenp >= 6) memcpy((void *)c->x[1], "arm64", 6); if (lenp) *lenp = 6; RET(0); return;
    }
    host_call(c, HOSTFN("sysctlbyname"), false);
}
// objc_retain_x0 .. objc_retain_x28 / objc_release_x0 .. objc_release_x28: libobjc's register variants (code built for iOS 16 / macOS 13 and later calls them to save the `mov x0, xN`);
// the object is in xN, otherwise they act like objc_retain / objc_release (retain returns the object in x0)
#define XSTUB(N) H(h_objc_retain_x##N) { c->x[0] = c->x[N]; host_call(c, HOSTFN("objc_retain"), false); } H(h_objc_release_x##N) { c->x[0] = c->x[N]; host_call(c, HOSTFN("objc_release"), false); }
XSTUB(0) XSTUB(1) XSTUB(2) XSTUB(3) XSTUB(4) XSTUB(5) XSTUB(6) XSTUB(7) XSTUB(8) XSTUB(9) XSTUB(10) XSTUB(11) XSTUB(12) XSTUB(13) XSTUB(14) XSTUB(15) XSTUB(16) XSTUB(17) XSTUB(18) XSTUB(19)
XSTUB(20) XSTUB(21) XSTUB(22) XSTUB(23) XSTUB(24) XSTUB(25) XSTUB(26) XSTUB(27) XSTUB(28)
#define XREF(N) h_objc_retain_x##N, h_objc_release_x##N,
static StubHandler const k_objc_x[] = { XREF(0) XREF(1) XREF(2) XREF(3) XREF(4) XREF(5) XREF(6) XREF(7) XREF(8) XREF(9) XREF(10) XREF(11) XREF(12) XREF(13) XREF(14) XREF(15) XREF(16) XREF(17) XREF(18) XREF(19)
    XREF(20) XREF(21) XREF(22) XREF(23) XREF(24) XREF(25) XREF(26) XREF(27) XREF(28) };
static StubHandler objc_x_handler(const char *name) {
    int rel = !strncmp(name, "_objc_release_x", 15); if (!rel && strncmp(name, "_objc_retain_x", 14)) return NULL;
    const char *d = name + (rel ? 15 : 14); char *end; long n = strtol(d, &end, 10);
    return (*d && !*end && n >= 0 && n <= 28) ? k_objc_x[n * 2 + rel] : NULL;
}
// The host counts pages in 4 KiB units; an arm64 program expects the 16 KiB pages of Apple Silicon (hw.pagesize above), so the page counts of the VM statistics are divided by 4
// (otherwise "free + cached pages << 14" is four times the memory and a program computing used = total - that underflows).
H(h_host_page_size) { if (c->x[1]) *(uint64_t *)c->x[1] = GUEST_PAGE; RET(0); }
static void scale_vm_stats(CPU *c, int flavor, void *info) {
    if ((int)c->x[0] != 0 || !info) return;
    if (flavor == 4) { vm_statistics64_data_t *v = info; v->free_count /= 4; v->active_count /= 4; v->inactive_count /= 4; v->wire_count /= 4; v->purgeable_count /= 4; v->speculative_count /= 4;
        v->compressor_page_count /= 4; v->throttled_count /= 4; v->external_page_count /= 4; v->internal_page_count /= 4; }
    else if (flavor == 2) { vm_statistics_data_t *v = info; v->free_count /= 4; v->active_count /= 4; v->inactive_count /= 4; v->wire_count /= 4; v->purgeable_count /= 4; v->speculative_count /= 4; }
}
H(h_host_statistics64) { int fl = (int)c->x[1]; void *info = (void *)c->x[2]; host_call(c, HOSTFN("host_statistics64"), false); if (!getenv("REBAR_NO_ARCH_SPOOF")) scale_vm_stats(c, fl, info); }
H(h_host_statistics)   { int fl = (int)c->x[1]; void *info = (void *)c->x[2]; host_call(c, HOSTFN("host_statistics"), false);   if (!getenv("REBAR_NO_ARCH_SPOOF")) scale_vm_stats(c, fl, info); }
H(h_uname) {   // struct utsname: five fields of 256 bytes, machine is the fifth
    uint64_t buf = c->x[0];
    host_call(c, HOSTFN("uname"), false);
    if ((int)c->x[0] == 0 && buf && !getenv("REBAR_NO_ARCH_SPOOF")) memcpy((char *)buf + 4 * 256, "arm64", 6);
}
H(h_nsgetargv)    { c->x[0] = (uint64_t)&g_argv; }
H(h_nsgetargc)    { c->x[0] = (uint64_t)&g_argc; }
H(h_nsgetprogname){ c->x[0] = (uint64_t)&g_progname; }
H(h_getprogname)  { c->x[0] = (uint64_t)g_progname; }
H(h_nsgetexepath) {
    uint32_t *sz = P(1);
    uint32_t need = (uint32_t)strlen(g_exe_path) + 1;
    if (*sz < need) { *sz = need; RET(-1); return; }
    memcpy(P(0), g_exe_path, need);
    RET(0);
}

// Thread-local variables: every host thread gets its own block per image, initialised from that image's template.
// A descriptor is { thunk, key, offset-in-block }. The thunk is a few arm64 instructions in guest memory (tlv_thunk): when the descriptor's key (image index + 1) is set
// and this thread already has the image's block it returns block + offset without leaving the translated code; otherwise (first access of the descriptor, or of the thread)
// it falls through to this handler, which makes the block, fills in the key and answers.
H(h_DNSServiceProcessResult) { t_cb_stackargs++; host_call(c, HOSTFN("DNSServiceProcessResult"), false); t_cb_stackargs--; }

H(h_pthread_setspecific) {
    uint64_t key = c->x[0], val = c->x[1];
    host_call(c, HOSTFN("pthread_setspecific"), false);
    if (c->x[0] == 0 && key < TLV_BASE) t_tlv_tab[key] = val;
}
H(h_tlv_get_addr) {   // same thread-local block table as __tlv_bootstrap (guest code compiled with _tlv_get_addr calls)
    uint64_t *desc = P(0);
    GImage *im = desc[1] > TLV_BASE && desc[1] - TLV_BASE <= (uint64_t)g_nimages ? g_images[desc[1] - TLV_BASE - 1] : image_by_addr((uint64_t)desc);
    if (!im) { host_call(c, HOSTFN("_tlv_get_addr"), false); return; }
    int slot = TLV_BASE + im->index + 1;
    if (!t_tlv_tab[slot]) {
        uint8_t *blk = calloc(1, im->tls_size ? im->tls_size : 1);
        memcpy(blk, (void *)im->tls_start, im->tls_data_size);
        t_tlv_tab[slot] = (uint64_t)blk;
    }
    if (!desc[1] || desc[1] <= TLV_BASE) desc[1] = (uint64_t)slot;
    c->x[0] = t_tlv_tab[slot] + desc[2];
}
H(h_tlv_bootstrap) {
    uint64_t *desc = P(0);
    GImage *im = desc[1] > TLV_BASE && desc[1] - TLV_BASE <= (uint64_t)g_nimages ? g_images[desc[1] - TLV_BASE - 1] : image_by_addr((uint64_t)desc);
    if (!im) die(c, "thread-local descriptor outside the guest images", 0);
    int slot = TLV_BASE + im->index + 1;
    if (!t_tlv_tab[slot]) {
        uint8_t *blk = calloc(1, im->tls_size ? im->tls_size : 1);
        memcpy(blk, (void *)im->tls_start, im->tls_data_size);
        t_tlv_tab[slot] = (uint64_t)blk;
    }
    if (!desc[1] || desc[1] <= TLV_BASE) desc[1] = (uint64_t)slot;
    c->x[0] = t_tlv_tab[slot] + desc[2];
}
static uint64_t g_tlv_thunk;
static void own_add(uint64_t lo, uint64_t len);
static uint64_t stub_for(const char *name, const char *lib, bool weak);
static uint64_t tlv_thunk(void) {
    if (g_tlv_thunk) return g_tlv_thunk;
    uint64_t base = (g_next_free + 0x3fff) & ~0x3fffull;
    g_next_free = base + 0x8000;
    if (mmap((void *)base, 0x4000, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0) == MAP_FAILED) { perror("rebar: thread-local thunk"); exit(1); }
    static const uint32_t code[10] = {
        0xf9400410,   // ldr x16, [x0, #8]            key
        0xd53bd071,   // mrs x17, tpidrro_el0         this thread's table
        0xf8707a31,   // ldr x17, [x17, x16, lsl #3]  the image's block
        0xb4000091,   // cbz x17, slow
        0xf9400810,   // ldr x16, [x0, #16]           offset
        0x8b100220,   // add x0, x17, x16
        0xd65f03c0,   // ret
        0x10000070,   // slow: adr x16, literal
        0xf9400210,   // ldr x16, [x16]
        0xd61f0200,   // br x16                        the import stub (x0 and lr are as they were)
    };
    memcpy((void *)base, code, sizeof code);
    uint64_t slow = stub_for("__tlv_bootstrap", NULL, false);
    memcpy((void *)(base + 40), &slow, 8);
    own_add(base, 0x4000);
    return g_tlv_thunk = base;
}

#include "objc.h"

// ---- hot guest code pointers called from host code (exec faults)
// Host code (the host Swift runtime, SwiftUI, generic stdlib functions) calls guest function pointers that it read
// from guest data (value witness tables, protocol witness tables, closure literals in __DATA/__const). Each call is
// an instruction-fetch fault (a kernel signal). The first time host code jumps to a guest address F we remember F;
// at the next safe point (bridge entry, outside the signal handler) every qword in guest data that holds F is
// replaced by an x86 thunk (imp_wrap) that enters the guest without a signal. A guest indirect call through such a
// table entry reaches the thunk as a host address and stub_call_inner redirects it back to F without the bridge.
#define FPT_RING 4096
typedef struct { uint64_t val; uint32_t seq; const char *stub; uint64_t ra; } FptSlot;
static FptSlot g_fpt_ring[FPT_RING];
static uint64_t g_fpt_wr, g_fpt_rd;
static int g_fpt_draining;
typedef struct { uint64_t val; int32_t head; } FptKey;
typedef struct { uint64_t loc; int32_t next; } FptLoc;
static FptKey *g_fpt_keys; static FptLoc *g_fpt_locs; static uint32_t g_fpt_nloc, g_fpt_cap, g_fpt_ntab, g_fpt_nkeys;
static bool fpt_in_exec(uint64_t v) { for (int i = 0; i < g_fpt_nx; i++) if (v >= g_fpt_xlo[i] && v < g_fpt_xhi[i]) return true; return false; }
static void fpt_key_insert(FptKey *tab, uint32_t mask, uint64_t val, int32_t locidx) {
    uint32_t h = (uint32_t)((val >> 2) * 2654435761u) & mask;
    for (;;) { if (tab[h].head == -2) { tab[h].val = val; tab[h].head = locidx; return; } if (tab[h].val == val) { g_fpt_locs[locidx].next = tab[h].head; tab[h].head = locidx; return; } h = (h + 1) & mask; }
}
static void fpt_add_loc(uint64_t loc, uint64_t val, bool count_only) {
    if (count_only) { g_fpt_nloc++; return; }
    if (g_fpt_nkeys * 2 >= g_fpt_ntab) {
        uint32_t nn = g_fpt_ntab ? g_fpt_ntab * 2 : (1u << 16);
        FptKey *nk = (FptKey *)malloc((size_t)nn * sizeof *nk);
        if (!nk) return;
        for (uint32_t i = 0; i < nn; i++) { nk[i].head = -2; nk[i].val = 0; }
        FptKey *ok = g_fpt_keys; uint32_t on = g_fpt_ntab;
        g_fpt_keys = nk; g_fpt_ntab = nn;
        if (ok) { for (uint32_t i = 0; i < on; i++) if (ok[i].head != -2) { int32_t l = ok[i].head; while (l >= 0) { int32_t nx = g_fpt_locs[l].next; fpt_key_insert(nk, nn - 1, ok[i].val, l); l = nx; } } free(ok); }
    }
    if (g_fpt_nloc == g_fpt_cap) { uint32_t nc = g_fpt_cap ? g_fpt_cap * 2 : (1u << 16); FptLoc *nl = (FptLoc *)realloc(g_fpt_locs, (size_t)nc * sizeof *nl); if (!nl) return; g_fpt_locs = nl; g_fpt_cap = nc; }
    uint32_t idx = g_fpt_nloc++;
    g_fpt_locs[idx].loc = loc; g_fpt_locs[idx].next = -1;
    // insert/append into key table
    uint32_t m = g_fpt_ntab - 1; uint32_t h = (uint32_t)((val >> 2) * 2654435761u) & m;
    for (;;) {
        if (g_fpt_keys[h].head == -2) { g_fpt_keys[h].val = val; g_fpt_keys[h].head = idx; g_fpt_nkeys++; return; }
        if (g_fpt_keys[h].val == val) { g_fpt_locs[idx].next = g_fpt_keys[h].head; g_fpt_keys[h].head = (int32_t)idx; return; }
        h = (h + 1) & m;
    }
}
static void fpt_scan_range(uint64_t lo, uint64_t hi, bool count_only) {
    lo = (lo + 7) & ~7ull; hi &= ~7ull;
    for (uint64_t a = lo; a + 8 <= hi; a += 8) { uint64_t v = *(const uint64_t *)a; if (fpt_in_exec(v)) fpt_add_loc(a, v, count_only); }
}
static void fpt_collect_ranges(void) {
    g_fpt_nx = 0; g_fpt_min = ~0ull; g_fpt_max = 0;
    for (int k = 0; k < g_nimages; k++) {
        GImage *img = g_images[k]; if (!img || !img->mh) continue;
        int segi = 0; const struct load_command *lc = (const void *)(img->mh + 1);
        for (uint32_t c = 0; c < img->mh->ncmds; c++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
            if (lc->cmd != LC_SEGMENT_64) continue;
            const struct segment_command_64 *sg = (const void *)lc;
            if (segi < img->nseg && (sg->initprot & VM_PROT_EXECUTE) && sg->vmsize) {
                const struct section_64 *sec = (const void *)(sg + 1);
                for (uint32_t j = 0; j < sg->nsects && g_fpt_nx < 32; j++, sec++)
                    if (sec->size && ((sec->flags & 0x80000000u) || (sec->flags & 0x400u))) { uint64_t a_ = sec->addr + img->slide; g_fpt_xlo[g_fpt_nx] = a_; g_fpt_xhi[g_fpt_nx] = a_ + sec->size; if (a_ < g_fpt_min) g_fpt_min = a_; if (a_ + sec->size > g_fpt_max) g_fpt_max = a_ + sec->size; g_fpt_nx++; }
                if (sg->nsects == 0 && g_fpt_nx < 32) { uint64_t a_ = img->segaddr[segi]; g_fpt_xlo[g_fpt_nx] = a_; g_fpt_xhi[g_fpt_nx] = a_ + sg->vmsize; if (a_ < g_fpt_min) g_fpt_min = a_; if (a_ + sg->vmsize > g_fpt_max) g_fpt_max = a_ + sg->vmsize; g_fpt_nx++; }
            }
            segi++;
        }
    }
    if (g_fpt_nx == 0) g_fpt_min = 1, g_fpt_max = 0;
}
static void fpt_build_index(void) {
    static int done; if (done) return; done = 1;
    fpt_collect_ranges();
    if (rebar_env_on("REBAR_NO_FPT")) return;
    // count first, then build exact-size structures
    for (int pass = 0; pass < 2; pass++) {
        bool co = pass == 0;
        if (!co) { g_fpt_ntab = 1; while (g_fpt_ntab < g_fpt_nloc * 2 + 16) g_fpt_ntab <<= 1; if (g_fpt_ntab < 1024) g_fpt_ntab = 1024; g_fpt_cap = g_fpt_nloc + 16; g_fpt_nloc = 0; g_fpt_nkeys = 0;
                   g_fpt_keys = (FptKey *)malloc((size_t)g_fpt_ntab * sizeof *g_fpt_keys); g_fpt_locs = (FptLoc *)malloc((size_t)g_fpt_cap * sizeof *g_fpt_locs);
                   if (!g_fpt_keys || !g_fpt_locs) { g_fpt_nloc = 0; return; } for (uint32_t i = 0; i < g_fpt_ntab; i++) { g_fpt_keys[i].head = -2; g_fpt_keys[i].val = 0; } }
        for (int k = 0; k < g_nimages; k++) {
            GImage *img = g_images[k]; if (!img || !img->mh) continue;
            int segi = 0; const struct load_command *lc = (const void *)(img->mh + 1);
            for (uint32_t c = 0; c < img->mh->ncmds; c++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
                if (lc->cmd != LC_SEGMENT_64) continue;
                const struct segment_command_64 *sg = (const void *)lc;
                bool data = segi < img->nseg && (!strcmp(sg->segname, "__DATA_CONST") || !strcmp(sg->segname, "__DATA"));
                if (data && sg->vmsize) fpt_scan_range(img->segaddr[segi], img->segaddr[segi] + sg->vmsize, co);
                else {   // __const sections of executable segments (absolute closure / witness pointers live there too)
                    const struct section_64 *sec = (const void *)(sg + 1);
                    for (uint32_t j = 0; j < sg->nsects; j++, sec++) if (!strcmp(sec->sectname, "__const") && sec->size >= 8) fpt_scan_range(sec->addr + img->slide, sec->addr + img->slide + sec->size, co);
                }
                segi++;
            }
        }
    }
    g_fpt_active = 1;
    static int tr = -1; if (tr < 0) tr = rebar_env_on("REBAR_TRACE_FPT");
    if (tr) fprintf(stderr, "[fpt] index: %u locations, %u distinct values, %u keys\n", g_fpt_nloc, g_fpt_nkeys, g_fpt_ntab);
}
static void fpt_prescan(void) {
    static int done; if (done) return; done = 1;
    if (!rebar_env_on("REBAR_FPT_PRE")) return;
    int nruns = 0, nwrapped = 0;
    for (int k = 0; k < g_nimages; k++) {
        GImage *img = g_images[k]; if (!img || !img->mh) continue;
        int segi = 0; const struct load_command *lc = (const void *)(img->mh + 1);
        for (uint32_t c = 0; c < img->mh->ncmds; c++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
            if (lc->cmd != LC_SEGMENT_64) continue;
            const struct segment_command_64 *sg = (const void *)lc;
            if (segi < img->nseg && (!strcmp(sg->segname, "__DATA_CONST") || !strcmp(sg->segname, "__DATA")) && sg->vmsize) {
                uint64_t lo = img->segaddr[segi], hi = lo + sg->vmsize; lo = (lo + 7) & ~7ull; hi &= ~7ull;
                for (uint64_t a = lo; a < hi; ) {
                    uint64_t v = *(const uint64_t *)a;
                    if (!(v >= g_fpt_min && v < g_fpt_max && fpt_in_exec(v))) { a += 8; continue; }
                    uint64_t r0 = a;
                    while (a < hi) { uint64_t w = *(const uint64_t *)a; if (!(w >= g_fpt_min && w < g_fpt_max && fpt_in_exec(w))) break; a += 8; }
                    size_t n = (size_t)((a - r0) / 8);
                    if (n < 3) continue;
                    uint64_t *q = (uint64_t *)r0;
                    int skip = -1;
                    if (n >= 8) {   // value witness table shape: 8 funcs + size, stride, flags, ...
                        uint64_t sz = q[8], st = q[9], fl = q[10];
                        uint64_t al = (fl & 0xff) + 1;
                        if (sz <= (1u << 20) && st <= (1u << 20) && !(al & (al - 1)) && st == ((sz + al - 1) & ~(al - 1))) { skip = 3; n = 8; }   // q[3] (initializeWithTake) is left raw (see VWT mask note)
                    }
                    for (size_t i = 0; i < n; i++) {
                        if ((int)i == skip) continue;
                        uint64_t orig = q[i], th = imp_wrap(orig);
                        if (th != orig) { q[i] = th; nwrapped++; }
                    }
                    nruns++;
                    a += 0x18 & 0;   // (extra inhabitant funcs after the 0x58-byte VWT header are a separate run)
                }
            }
            segi++;
        }
    }
    static int tr = -1; if (tr < 0) tr = rebar_env_on("REBAR_TRACE_FPT");
    if (tr) fprintf(stderr, "[fpt-pre] wrapped %d entries in %d runs\n", nwrapped, nruns);
}
int g_fpt_hist_on;
typedef struct { uint64_t ra; uint64_t tgt; const char *stub; uint64_t n; } FptHist;
static FptHist g_fpt_hist[4096];
static void fpt_hist_add(uint64_t ra, const char *stub, uint64_t tgt) {
    unsigned h = (unsigned)((((ra >> 4) * 2654435761ull) ^ ((uintptr_t)stub * 0x9e3779b97f4a7c15ull) ^ ((tgt >> 2) * 0xbf58476d1ce4e5b9ull)) >> 20) & 4095;
    for (int k = 0; k < 32; k++) { FptHist *e = &g_fpt_hist[(h + k) & 4095]; if (e->ra == ra && e->stub == stub && e->tgt == tgt) { e->n++; return; } if (!e->ra) { e->ra = ra; e->tgt = tgt; e->stub = stub; e->n = 1; return; } }
}
void fpt_hist_dump(void) {
    if (!g_fpt_hist_on) return;
    for (int r = 0; r < 25; r++) { int b = -1; uint64_t bn = 0; for (int i = 0; i < 4096; i++) if (g_fpt_hist[i].n > bn) { bn = g_fpt_hist[i].n; b = i; } if (b < 0) break; uint64_t ra = g_fpt_hist[b].ra; const char *stub = g_fpt_hist[b].stub;
      if (ra - (uint64_t)(uintptr_t)rebar_host_call < 0x100 && stub) fprintf(stderr, "[faulthist] %llu tailcall-stub %s tgt=%llx ra=%llx\n", (unsigned long long)bn, stub, (unsigned long long)g_fpt_hist[b].tgt, (unsigned long long)ra);
      else { Dl_info di; const char *sn = dladdr((void *)ra, &di) && di.dli_sname ? di.dli_sname : "?"; fprintf(stderr, "[faulthist] %llu %s+0x%llx (%s) tgt=%llx\n", (unsigned long long)bn, sn, di.dli_saddr ? (unsigned long long)(ra - (uint64_t)di.dli_saddr) : 0ull, di.dli_fname ? strrchr(di.dli_fname, '/') + 1 : "?", (unsigned long long)g_fpt_hist[b].tgt); }
      g_fpt_hist[b].n = 0; }
    memset(g_fpt_hist, 0, sizeof g_fpt_hist);
}
static void fpt_on_fault(uint64_t target, uint64_t ra) {
    if (!g_fpt_active) return;
    uint64_t idx = __atomic_load_n(&g_fpt_wr, __ATOMIC_RELAXED);
    if (idx - __atomic_load_n(&g_fpt_rd, __ATOMIC_ACQUIRE) >= FPT_RING) return;
    idx = __atomic_fetch_add(&g_fpt_wr, 1, __ATOMIC_ACQ_REL);
    if (idx - __atomic_load_n(&g_fpt_rd, __ATOMIC_ACQUIRE) >= FPT_RING) return;
    FptSlot *sl = &g_fpt_ring[idx & (FPT_RING - 1)];
    __atomic_store_n(&sl->seq, (uint32_t)(idx * 2 + 1), __ATOMIC_RELAXED);
    sl->val = target;
    sl->stub = t_last_stub ? t_last_stub->name : NULL;
    sl->ra = ra;
    __atomic_store_n(&sl->seq, (uint32_t)(idx * 2 + 2), __ATOMIC_RELEASE);
}
static void fpt_patch_value(uint64_t val) {
    if (!g_fpt_keys) return;
    uint32_t m = g_fpt_ntab - 1, h = (uint32_t)((val >> 2) * 2654435761u) & m;
    for (uint32_t k = 0; k <= m; k++) {
        FptKey *e = &g_fpt_keys[(h + k) & m];
        if (e->head == -2) return;
        if (e->val != val) continue;
        if (e->head < 0) return;   // already patched
        uint64_t th = imp_wrap(val);
        if (th == val) return;
        int np_ = 0; uint64_t loc0_ = 0, loc1_ = 0;
        for (int32_t l = e->head; l >= 0; l = g_fpt_locs[l].next) { uint64_t loc = g_fpt_locs[l].loc; if (*(uint64_t *)loc == val) { if (!np_) loc0_ = loc; else if (np_ == 1) loc1_ = loc; *(uint64_t *)loc = th; np_++; } }
        e->head = -1;
        { static int trp = -1; if (trp < 0) trp = rebar_env_on("REBAR_TRACE_FPT"); if (trp) { fprintf(stderr, "[fpt] patch %llx (%d locs) loc0=%llx", (unsigned long long)val, np_, (unsigned long long)loc0_); if (loc0_) { uint64_t *q_ = (uint64_t *)loc0_; for (int k_ = -3; k_ <= 4; k_++) fprintf(stderr, " %llx", (unsigned long long)q_[k_]); } fprintf(stderr, "\n"); } }
        return;
    }
}
static void fpt_drain(void) {
    if (__atomic_load_n(&g_fpt_wr, __ATOMIC_ACQUIRE) == __atomic_load_n(&g_fpt_rd, __ATOMIC_RELAXED)) return;
    if (__atomic_exchange_n(&g_fpt_draining, 1, __ATOMIC_ACQ_REL)) return;
    for (;;) {
        uint64_t idx = __atomic_load_n(&g_fpt_rd, __ATOMIC_RELAXED);
        if (idx == __atomic_load_n(&g_fpt_wr, __ATOMIC_ACQUIRE)) break;
        FptSlot *sl = &g_fpt_ring[idx & (FPT_RING - 1)];
        if (__atomic_load_n(&sl->seq, __ATOMIC_ACQUIRE) != (uint32_t)(idx * 2 + 2)) { __atomic_store_n(&g_fpt_rd, __atomic_load_n(&g_fpt_wr, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE); break; }
        uint64_t val = sl->val; uint64_t ra_ = sl->ra; const char *stub_ = sl->stub;
        __atomic_store_n(&g_fpt_rd, idx + 1, __ATOMIC_RELEASE);
        if (g_fpt_hist_on) fpt_hist_add(ra_, stub_, val);
        if (g_fpt_active) { fpt_patch_value(val); hvwt_note(val); }
    }
    __atomic_store_n(&g_fpt_draining, 0, __ATOMIC_RELEASE);
}

// ---- host-heap guest function pointers
// Host code (SwiftUI / AttributeGraph / the Swift runtime) keeps guest function pointers in host-heap structures:
// closure values, witness tables and copies of value witness tables. Calls through those are instruction-fetch
// faults (signals). A background thread scans malloc zones for qwords equal to guest functions that keep faulting
// and replaces them with x86 thunks, and also wraps VWT-shaped tables it finds (8 guest-code pointers + valid
// size/stride/flags). Engine-owned allocations that contain guest pcs (fpt tables, g_hot) are skipped.
static volatile int g_hvwt_req, g_hvwt_started;
#define HVWT_CNT_N 8192
static struct { uint64_t val; uint32_t n; } g_hvwt_cnt[HVWT_CNT_N];
#define HVWT_HOT_N 128
static uint64_t g_hvwt_hot[HVWT_HOT_N];
int g_hvwt_enabled;   // REBAR_HVWT=1: experimental host-heap pointer patching (off: it can break host data that merely looks like a function pointer)
static void *hvwt_thread(void *a);
static void hvwt_start(void) {
    if (!g_hvwt_enabled) return;
    if (__atomic_exchange_n(&g_hvwt_started, 1, __ATOMIC_ACQ_REL)) { g_hvwt_req = 1; return; }
    g_hvwt_req = 1;
    pthread_t th; if (pthread_create(&th, NULL, hvwt_thread, NULL) == 0) pthread_detach(th); else { g_hvwt_started = 0; g_hvwt_req = 0; }
}
static void hvwt_note(uint64_t val) {
    if (!g_hvwt_enabled) return;
    unsigned h = (unsigned)((val >> 2) * 2654435761u >> 19) & (HVWT_CNT_N - 1);
    for (int k = 0; k < 16; k++) {
        unsigned j = (h + k) & (HVWT_CNT_N - 1);
        uint64_t cur = __atomic_load_n(&g_hvwt_cnt[j].val, __ATOMIC_RELAXED);
        if (cur == val) { static int minc = -1; if (minc < 0) { const char *e_ = getenv("REBAR_HVWT_MIN"); minc = e_ ? atoi(e_) : 512; } uint32_t n_ = __atomic_add_fetch(&g_hvwt_cnt[j].n, 1, __ATOMIC_RELAXED); if (n_ == (uint32_t)minc) hvwt_start(); return; }
        if (!cur) { uint64_t z = 0; if (__atomic_compare_exchange_n(&g_hvwt_cnt[j].val, &z, val, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED) || z == val) { __atomic_add_fetch(&g_hvwt_cnt[j].n, 1, __ATOMIC_RELAXED); return; } }
    }
}
static int hvwt_skipped(uint64_t a) {
    if (g_fpt_keys && a >= (uint64_t)(uintptr_t)g_fpt_keys && a < (uint64_t)(uintptr_t)g_fpt_keys + (uint64_t)g_fpt_ntab * sizeof(FptKey)) return 1;
    if (g_fpt_locs && a >= (uint64_t)(uintptr_t)g_fpt_locs && a < (uint64_t)(uintptr_t)g_fpt_locs + (uint64_t)g_fpt_cap * sizeof(FptLoc)) return 1;
    if (g_hot && a >= (uint64_t)(uintptr_t)g_hot && a < (uint64_t)(uintptr_t)g_hot + ((uint64_t)1 << HOT_BITS) * sizeof *g_hot) return 1;
    if (a >= 0x4000000000ull && a < 0x4c00000000ull) return 1;
    if (a >= (uint64_t)(uintptr_t)&g_hvwt_cnt[0] && a < (uint64_t)(uintptr_t)&g_hvwt_cnt[0] + sizeof g_hvwt_cnt) return 1;
    return 0;
}
static int hvwt_patch_table(uint64_t addr, uint64_t *q) {
    uint64_t sz = q[8], st = q[9], fl = q[10];
    if (sz > (1u << 20) || st > (1u << 20)) return 0;
    uint64_t al = (fl & 0xff) + 1;
    if (al & (al - 1)) return 0;
    if (st != ((sz + al - 1) & ~(al - 1))) return 0;
    int nw = 0;
    for (int i = 0; i < 8; i++) {
        if (i == 3) continue;
        uint64_t th = imp_wrap(q[i]);
        if (th && th != q[i] && !hvwt_skipped(addr + (uint64_t)i * 8)) { if (mach_vm_write(mach_task_self(), (mach_vm_address_t)(addr + (uint64_t)i * 8), (pointer_t)&th, 8) == KERN_SUCCESS) nw++; }
    }
    for (int i = 11; i < 15; i++) { if (!fpt_in_exec(q[i])) break; uint64_t th = imp_wrap(q[i]); if (th && th != q[i] && !hvwt_skipped(addr + (uint64_t)i * 8) && mach_vm_write(mach_task_self(), (mach_vm_address_t)(addr + (uint64_t)i * 8), (pointer_t)&th, 8) == KERN_SUCCESS) nw++; }
    return nw;
}
static void hvwt_scan(void) {
    static uint8_t *buf; if (!buf) buf = (uint8_t *)malloc((4u << 20) + 4096); if (!buf) return;
    struct timespec ts0_, ts1_; clock_gettime(CLOCK_MONOTONIC, &ts0_);
    { static int findinit; static uint64_t findval; static int findn; if (!findinit) { findinit = 1; const char *fv_ = getenv("REBAR_HVWT_FIND"); findval = fv_ ? strtoull(fv_, NULL, 16) : 0; }
      if (findval) {
        mach_vm_address_t fa = 0x10000;
        for (;;) {
            mach_vm_size_t fs = 0; vm_region_extended_info_data_t xi; mach_msg_type_number_t cnt = VM_REGION_EXTENDED_INFO_COUNT; mach_port_t obj = 0;
            if (mach_vm_region(mach_task_self(), &fa, &fs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&xi, &cnt, &obj) != KERN_SUCCESS) break;
            mach_vm_address_t lo = fa, hi = fa + fs; fa = hi;
            if (!(xi.protection & VM_PROT_READ) || !(xi.protection & VM_PROT_WRITE) || fs < 0x80 || xi.pages_resident == 0) continue;
            unsigned tag = xi.user_tag & 0xff;
            if (!(tag == 1 || tag == 2 || tag == 3 || tag == 4 || tag == 6 || tag == 7 || tag == 8 || tag == 9 || tag == 11 || tag == 12)) continue;
            for (uint64_t a = (lo + 7) & ~7ull; a + 0x40 <= hi && findn < 30; ) {
                size_t len = (size_t)((hi - a) < (4u << 20) ? (hi - a) : (4u << 20));
                vm_size_t got = 0; if (vm_read_overwrite(mach_task_self(), a, len, (vm_address_t)buf, &got) != KERN_SUCCESS || got < 0x40) { a += 0x1000; continue; }
                for (size_t o = 8; o + 8 < got && findn < 30; o += 8) if (*(uint64_t *)(buf + o) == findval) { fprintf(stderr, "[hvfind] loc=%llx", (unsigned long long)(a + o)); for (int k = -3; k <= 3; k++) fprintf(stderr, " %llx", (unsigned long long)*(uint64_t *)(buf + o + k * 8)); fprintf(stderr, "\n"); findn++; }
                a += got & ~7ull; if (got < (4u << 20)) break;
            }
        }
        return;
      }
    }
    // snapshot hot fault targets (count >= 24) and reset their counts
    int nhot = 0; int minc_ = 512; { const char *e_ = getenv("REBAR_HVWT_MIN"); if (e_) minc_ = atoi(e_); }
    for (int i = 0; i < HVWT_CNT_N && nhot < HVWT_HOT_N; i++) {
        uint64_t v = __atomic_load_n(&g_hvwt_cnt[i].val, __ATOMIC_RELAXED);
        if (v && __atomic_load_n(&g_hvwt_cnt[i].n, __ATOMIC_RELAXED) >= (uint32_t)minc_) { g_hvwt_hot[nhot++] = v; __atomic_store_n(&g_hvwt_cnt[i].n, 0, __ATOMIC_RELAXED); }
    }
    uint64_t hot_th[HVWT_HOT_N]; uint32_t hot_hi[256]; memset(hot_hi, 0xff, sizeof hot_hi);
    for (int i = 0; i < nhot; i++) { uint64_t th = imp_wrap(g_hvwt_hot[i]); if (!th || th == g_hvwt_hot[i]) continue; hot_th[i] = th; unsigned h = (unsigned)((g_hvwt_hot[i] >> 2) * 2654435761u >> 24) & 255; for (int k = 0; k < 16; k++) { if (hot_hi[(h + k) & 255] == 0xffffffffu) { hot_hi[(h + k) & 255] = (uint32_t)i; break; } } }
    uint64_t total_tables = 0, total_words = 0, total_hot = 0, bytes_scanned = 0;
    static int vwt_on = -1; if (vwt_on < 0) vwt_on = rebar_env_on("REBAR_HVWT_VWT");
    mach_vm_address_t addr = 0x10000;
    for (;;) {
        mach_vm_size_t size = 0; vm_region_extended_info_data_t xi; mach_msg_type_number_t cnt = VM_REGION_EXTENDED_INFO_COUNT; mach_port_t obj = 0;
        kern_return_t kr = mach_vm_region(mach_task_self(), &addr, &size, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&xi, &cnt, &obj);
        if (kr != KERN_SUCCESS) break;
        mach_vm_address_t rlo = addr, rhi = addr + size; addr = rhi;
        if (!(xi.protection & VM_PROT_READ) || !(xi.protection & VM_PROT_WRITE) || size < 0x80 || xi.pages_resident == 0) continue;
        unsigned tag = xi.user_tag & 0xff;
        if (!(tag == 1 || tag == 2 || tag == 3 || tag == 4 || tag == 6 || tag == 7 || tag == 8 || tag == 9 || tag == 11 || tag == 12)) continue;   // malloc zones only
        if (rlo < 0x200000) continue;   // rebar's own image / static data
        for (uint64_t a = (rlo + 7) & ~7ull; a + 8 <= rhi; ) {
            size_t clen = (size_t)((rhi - a) < (4u << 20) ? (rhi - a) : (4u << 20));
            unsigned char vec[1024];
            int mcok = mincore((void *)(uintptr_t)a, clen, (char *)vec) == 0;
            size_t pg = 0, npg = (clen + 4095) >> 12;
            if (npg > 1024) npg = 1024;
            while (pg < npg) {
                if (mcok) { while (pg < npg && !(vec[pg] & 1)) pg++; }
                size_t st = pg;
                if (mcok) { while (pg < npg && (vec[pg] & 1)) pg++; } else pg = npg;
                if (pg <= st) continue;
                uint64_t ra = a + (uint64_t)st * 4096; size_t rl = (pg - st) * 4096; if (ra + rl > a + clen) rl = (size_t)(a + clen - ra);
                vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), ra, rl, (vm_address_t)buf, &got) != KERN_SUCCESS || got < 8) continue;
                bytes_scanned += got; size_t lim = (size_t)got;
                for (size_t o = 0; o + 8 <= lim; o += 8) {
                    uint64_t v = *(const uint64_t *)(buf + o);
                    if (v < g_fpt_min || v >= g_fpt_max) continue;
                    if (nhot) { unsigned h = (unsigned)((v >> 2) * 2654435761u >> 24) & 255; for (int k = 0; k < 4; k++) { uint32_t hi_ = hot_hi[(h + k) & 255]; if (hi_ == 0xffffffffu) break; if (g_hvwt_hot[hi_] == v) { uint64_t la = ra + o; if (!hvwt_skipped(la)) { uint64_t th = hot_th[hi_]; if (mach_vm_write(mach_task_self(), (mach_vm_address_t)la, (pointer_t)&th, 8) == KERN_SUCCESS) { total_hot++; *(uint64_t *)(buf + o) = th; } } break; } } }
                    if (vwt_on && o + 0x78 <= lim && fpt_in_exec(v)) {
                        uint64_t q[16]; memcpy(q, buf + o, 0x78);
                        int ok = 1; for (int i = 1; i < 8; i++) if (!(q[i] >= g_fpt_min && q[i] < g_fpt_max && fpt_in_exec(q[i]))) { ok = 0; break; }
                        if (ok) { int nw = hvwt_patch_table(ra + o, q); if (nw) { total_tables++; total_words += (uint64_t)nw; } }
                    }
                }
            }
            a += clen & ~7ull; if (clen < (4u << 20)) break;
        }
    }
    { clock_gettime(CLOCK_MONOTONIC, &ts1_); static int tr = -1; if (tr < 0) tr = rebar_env_on("REBAR_TRACE_HVWT"); if (tr) fprintf(stderr, "[hvwt] hot=%d patched_hot=%llu tables=%llu entries=%llu scanned=%.1fMB %.0fms\n", nhot, (unsigned long long)total_hot, (unsigned long long)total_tables, (unsigned long long)total_words, (double)bytes_scanned / 1048576.0, (double)(ts1_.tv_sec - ts0_.tv_sec) * 1e3 + (double)(ts1_.tv_nsec - ts0_.tv_nsec) / 1e6); }
}
static void *hvwt_thread(void *a) {
    (void)a;
    for (;;) {
        while (!g_hvwt_req) usleep(30000);
        __atomic_store_n(&g_hvwt_req, 0, __ATOMIC_RELAXED);
        usleep(80000);
        hvwt_scan();
        usleep(250000);
    }
    return NULL;
}
H(h_Unwind_Resume);
H(h_Unwind_GetCFA); H(h_Unwind_SetGR); H(h_Unwind_SetIP); H(h_Unwind_GetIP); H(h_Unwind_GetGR); H(h_Unwind_GetIPInfo); H(h_Unwind_GetLanguageSpecificData); H(h_Unwind_GetRegionStart); H(h_Unwind_GetDataRelBase); H(h_Unwind_GetTextRelBase);
H(h_objc_getProtocol); H(h_NSProtocolFromString); H(h_objc_alloc_init); H(h_objc_alloc); H(h_objc_opt_new); H(h_objc_allocWithZone);
H(h_vfork); H(h_objc_claimAutoreleasedReturnValue); H(h_objc_autoreleaseReturnValue); H(h_objc_retainAutoreleasedReturnValue); H(h_objc_unsafeClaimAutoreleasedReturnValue); H(h_uname); H(h_thread_get_state); H(h_thread_set_state); H(h_thread_resume); H(h_posix_spawnattr_setbinpref_np); H(h_SSLSetIOFuncs); H(h_SecItemAdd); H(h_SecItemCopyMatching); H(h_SecItemUpdate); H(h_SecItemDelete); H(h_CGGetActiveDisplayList); H(h_CVDisplayLinkCreateWithActiveCGDisplays); H(h_CGDisplayIsActive); H(h_unw_getcontext); H(h_unw_init_local); H(h_unw_step); H(h_unw_get_reg); H(h_unw_set_reg); H(h_unw_get_fpreg); H(h_unw_set_fpreg); H(h_unw_is_signal_frame);
H(h_abort_report); H(h_JRSFontGetBoundingBoxesForGlyphsAndStyle);
H(h_CFBundleGetFunctionPointerForName); H(h_CFBundleGetDataPointerForName);
H(h_dlopen); H(h_dlsym); H(h_dlclose); H(h_dladdr); H(h_dlerror);
H(h_dyld_image_count); H(h_dyld_get_image_name); H(h_dyld_get_image_header);
H(h_dyld_get_image_vmaddr_slide); H(h_dyld_register_func_for_add_image);
typedef struct { const char *name; StubHandler h; } Special;
H(h_path_begin_end); H(h_path_iter_step);
H(h_ffi_call); H(h_ffi_prep_cif_var); H(h_ffi_prep_cif);
// JavaRuntimeSupport (JBR's AWT font code): JRSFontGetBoundingBoxesForGlyphsAndStyle(font, matrix, style, glyphs, count, rects) of this macOS dereferences its style argument (the rendering style
// the arm64 JBR passes is the value 3: SIGSEGV at address 3 inside the host function). The boxes are asked of CoreText instead and moved by the matrix. REBAR_NO_JRS_BBOX=1 calls the host function.
H(h_JRSFontGetBoundingBoxesForGlyphsAndStyle) {
    static int off = -1; if (off < 0) off = rebar_env_on("REBAR_NO_JRS_BBOX");
    typedef struct { double a, b, c, d, tx, ty; } Aff; typedef struct { double x, y, w, h; } Rc;
    uint64_t font = c->x[0]; const Aff *m = (const Aff *)c->x[1]; const uint16_t *glyphs = (const uint16_t *)c->x[3]; size_t n = c->x[4]; Rc *rects = (Rc *)c->x[5];
    Rc (*bb)(uint64_t, int, const uint16_t *, Rc *, long) = dlsym(RTLD_DEFAULT, "CTFontGetBoundingRectsForGlyphs");   // (it returns the union rectangle: a CGRect is returned in memory, through a hidden first argument: declared as void it wrote that rectangle over the font object)
    if (off || !bb || !rects || !glyphs) { host_call(c, HOSTFN("JRSFontGetBoundingBoxesForGlyphsAndStyle"), false); return; }
    (void)bb(font, 0, glyphs, rects, (long)n);
    if (m) for (size_t i = 0; i < n; i++) {   // (the four corners of the box, moved by the matrix: their bounds)
        double xs[4] = {rects[i].x, rects[i].x + rects[i].w, rects[i].x, rects[i].x + rects[i].w}, ys[4] = {rects[i].y, rects[i].y, rects[i].y + rects[i].h, rects[i].y + rects[i].h};
        double lo_x = 1e300, hi_x = -1e300, lo_y = 1e300, hi_y = -1e300;
        for (int k = 0; k < 4; k++) { double X = m->a * xs[k] + m->c * ys[k] + m->tx, Y = m->b * xs[k] + m->d * ys[k] + m->ty; if (X < lo_x) lo_x = X; if (X > hi_x) hi_x = X; if (Y < lo_y) lo_y = Y; if (Y > hi_y) hi_y = Y; }
        rects[i] = (Rc){lo_x, lo_y, hi_x - lo_x, hi_y - lo_y};
    }
    c->x[0] = 1;
}
H(h_abort_report) {   // (the guest calls abort(): say where from, then let the host do it)
    fprintf(stderr, "rebar: guest called abort() (pid %d) from lr 0x%llx\n", (int)getpid(), (unsigned long long)c->x[30]);
    dump_recent_imports();
    host_call(c, HOSTFN("abort"), false);
}
// arm64<->x86_64 extra-inhabitant conversion at the AttributeGraph boundary.  Guest-built Swift
// values (arm64 numbering i) are consumed by the x86_64 host (expects i<<1); convert on every
// AGGraphGetValue so the host sees host-encoded spare-bit leaves.  Idempotent; off via
// REBAR_NO_XI_CONV=1.
static uint64_t xi_size(uint64_t md);
static void xi_conv_value_dir(uint64_t valptr, uint64_t md, bool to_host);
H(h_AGGraphGetValue) {
    uint64_t md = c->x[2];
    static void *real = 0;
    if (!real) real = dlsym(RTLD_DEFAULT, "AGGraphGetValue");
    if (real) host_call(c, real, false);
    xi_conv_value_dir(c->x[0], md, true);
}
H(h_AGGraphSetValue) {
    uint64_t b = c->x[1], md = c->x[2];
    static void *real = 0;
    if (!real) real = dlsym(RTLD_DEFAULT, "AGGraphSetValue");
    xi_conv_value_dir(b, md, true);
    if (real) host_call(c, real, false);
}
H(h_AGGraphSetOutputValue) {
    uint64_t b = c->x[1], md = c->x[2];
    static void *real = 0;
    if (!real) real = dlsym(RTLD_DEFAULT, "AGGraphSetOutputValue");
    xi_conv_value_dir(b, md, true);
    if (real) host_call(c, real, false);
}
static const Special k_special[] = {
    {"_ffi_call", h_ffi_call}, {"_ffi_prep_cif_var", h_ffi_prep_cif_var}, {"_ffi_prep_cif", h_ffi_prep_cif}, {"__ZNKSt3__14__fs10filesystem4path5beginEv", h_path_begin_end}, {"__ZNKSt3__14__fs10filesystem4path3endEv", h_path_begin_end}, {"__ZNSt3__14__fs10filesystem4path8iterator11__incrementEv", h_path_iter_step}, {"__ZNSt3__14__fs10filesystem4path8iterator11__decrementEv", h_path_iter_step},
    {"_printf", h_printf}, {"_fprintf", h_fprintf}, {"_sprintf", h_sprintf}, {"_snprintf", h_snprintf},
    {"_dprintf", h_dprintf}, {"_asprintf", h_asprintf}, {"_scanf", h_scanf}, {"_sscanf", h_sscanf}, {"_fscanf", h_fscanf},
    {"___printf_chk", h_printf_chk}, {"___fprintf_chk", h_fprintf_chk},
    {"___sprintf_chk", h_sprintf_chk}, {"___snprintf_chk", h_snprintf_chk},
    {"_vprintf", h_vprintf}, {"_vfprintf", h_vfprintf}, {"_vsprintf", h_vsprintf}, {"_vsnprintf", h_vsnprintf}, {"_swprintf", h_swprintf}, {"_vswprintf", h_vswprintf}, {"_wprintf", h_wprintf}, {"_vwprintf", h_vwprintf}, {"_fwprintf", h_fwprintf}, {"_vfwprintf", h_vfwprintf},
    {"_vdprintf", h_vdprintf}, {"_vasprintf", h_vasprintf}, {"_vsscanf", h_vsscanf}, {"_vfscanf", h_vfscanf},
    {"___vsnprintf_chk", h_vsnprintf_chk}, {"___vsprintf_chk", h_vsprintf_chk},
    {"_printf_l", h_printf_l}, {"_fprintf_l", h_fprintf_l}, {"_sprintf_l", h_sprintf_l}, {"_snprintf_l", h_snprintf_l},
    {"_dprintf_l", h_dprintf_l}, {"_asprintf_l", h_asprintf_l}, {"_scanf_l", h_scanf_l}, {"_sscanf_l", h_sscanf_l}, {"_fscanf_l", h_fscanf_l},
    {"_vprintf_l", h_vprintf_l}, {"_vfprintf_l", h_vfprintf_l}, {"_vsprintf_l", h_vsprintf_l}, {"_vsnprintf_l", h_vsnprintf_l},
    {"_vdprintf_l", h_vdprintf_l}, {"_vasprintf_l", h_vasprintf_l}, {"_vsscanf_l", h_vsscanf_l}, {"_vfscanf_l", h_vfscanf_l},
    {"_sigaction", h_sigaction}, {"_signal", h_signal}, {"_sigprocmask", h_sigprocmask}, {"_pthread_sigmask", h_pthread_sigmask}, {"_sigaltstack", h_sigaltstack},
    {"_task_set_exception_ports", h_set_exception_ports}, {"_thread_set_exception_ports", h_set_exception_ports},
    {"_host_set_exception_ports", h_set_exception_ports}, {"_task_swap_exception_ports", h_swap_exception_ports},
    {"_thread_swap_exception_ports", h_swap_exception_ports},
    {"_malloc_zone_register", h_malloc_zone_register}, {"_malloc_zone_unregister", h_malloc_zone_unregister},
    {"_malloc_get_all_zones", h_malloc_get_all_zones},
    {"_getpagesize", h_getpagesize}, {"_mincore", h_mincore}, {"_sysconf", h_sysconf}, {"_posix_spawn", h_posix_spawn}, {"_posix_spawnp", h_posix_spawnp},
    {"_execve", h_execve}, {"_execv", h_execv}, {"_execvp", h_execvp},
    {"_pthread_get_stackaddr_np", h_pthread_get_stackaddr_np}, {"_pthread_get_stacksize_np", h_pthread_get_stacksize_np}, {"_malloc_default_zone", h_malloc_default_zone},
    {"_malloc_default_purgeable_zone", h_malloc_default_purgeable_zone}, {"_malloc", h_malloc}, {"_calloc", h_calloc},
    {"_valloc", h_valloc}, {"_free", h_free}, {"_realloc", h_realloc}, {"_malloc_size", h_malloc_size}, {"_malloc_zone_malloc", h_malloc_zone_malloc},
    {"_malloc_zone_calloc", h_malloc_zone_calloc}, {"_malloc_zone_valloc", h_malloc_zone_valloc},
    {"_malloc_zone_free", h_malloc_zone_free}, {"_malloc_zone_realloc", h_malloc_zone_realloc},
    {"_mmap", h_mmap}, {"_sys_icache_invalidate", h_sys_icache_invalidate}, {"___clear_cache", h_clear_cache}, {"_thread_suspend", h_thread_suspend}, {"___chkstk_darwin", h_chkstk_darwin}, {"_sysctlbyname", h_sysctlbyname}, {"_host_page_size", h_host_page_size}, {"_host_statistics64", h_host_statistics64}, {"_host_statistics", h_host_statistics},
    {"_SSLGetEnabledCiphers", h_SSLGetEnabledCiphers}, {"_SSLGetSupportedCiphers", h_SSLGetSupportedCiphers}, {"_SSLSetEnabledCiphers", h_SSLSetEnabledCiphers}, {"_SSLGetNegotiatedCipher", h_SSLGetNegotiatedCipher}, {"_munmap", h_munmap}, {"_mprotect", h_mprotect}, {"_madvise", h_madvise},
    {"_vm_protect", h_vm_protect}, {"_mach_vm_protect", h_vm_protect}, {"_vm_allocate", h_vm_allocate},
    {"_mach_vm_allocate", h_vm_allocate}, {"_vm_deallocate", h_vm_deallocate}, {"_mach_vm_deallocate", h_vm_deallocate},
    {"_vfork", h_vfork}, {"_objc_claimAutoreleasedReturnValue", h_objc_claimAutoreleasedReturnValue}, {"_objc_autoreleaseReturnValue", h_objc_autoreleaseReturnValue}, {"_objc_retainAutoreleasedReturnValue", h_objc_retainAutoreleasedReturnValue}, {"_objc_unsafeClaimAutoreleasedReturnValue", h_objc_unsafeClaimAutoreleasedReturnValue}, {"_uname", h_uname}, {"_thread_get_state", h_thread_get_state}, {"_thread_set_state", h_thread_set_state}, {"_thread_resume", h_thread_resume}, {"_posix_spawnattr_setbinpref_np", h_posix_spawnattr_setbinpref_np}, {"_SSLSetIOFuncs", h_SSLSetIOFuncs}, {"_SecItemAdd", h_SecItemAdd}, {"_SecItemCopyMatching", h_SecItemCopyMatching}, {"_SecItemUpdate", h_SecItemUpdate}, {"_SecItemDelete", h_SecItemDelete}, {"_CGGetActiveDisplayList", h_CGGetActiveDisplayList}, {"_CVDisplayLinkCreateWithActiveCGDisplays", h_CVDisplayLinkCreateWithActiveCGDisplays}, {"_CGDisplayIsActive", h_CGDisplayIsActive}, {"_unw_getcontext", h_unw_getcontext}, {"_unw_init_local", h_unw_init_local}, {"_unw_step", h_unw_step}, {"_unw_get_reg", h_unw_get_reg}, {"_unw_set_reg", h_unw_set_reg}, {"_unw_get_fpreg", h_unw_get_fpreg}, {"_unw_set_fpreg", h_unw_set_fpreg}, {"_unw_is_signal_frame", h_unw_is_signal_frame}, {"_objc_getProtocol", h_objc_getProtocol}, {"_objc_alloc_init", h_objc_alloc_init}, {"_UIApplicationMain", h_UIApplicationMain}, {"_objc_alloc", h_objc_alloc}, {"_objc_opt_new", h_objc_opt_new}, {"_objc_allocWithZone", h_objc_allocWithZone}, {"_NSProtocolFromString", h_NSProtocolFromString}, {"_open", h_open}, {"_openat", h_openat}, {"_fcntl", h_fcntl}, {"_ioctl", h_ioctl}, {"_semctl", h_semctl}, {"_shm_open", h_shm_open}, {"_sem_open", h_sem_open}, {"_syslog", h_syslog}, {"_vsyslog", h_vsyslog}, {"_asl_log", h_asl_log}, {"_swift_allocObject", h_swift_allocObject}, {"_$ss15__VaListBuilderC7va_lists03CVaB7PointerVyF", h_VaListBuilder_va_list}, {"_syslog$DARWIN_EXTSN", h_syslog}, {"_execl", h_execl}, {"_xmlTextWriterWriteFormatString", h_xmlw_fmt_string}, {"_xmlTextWriterWriteFormatRaw", h_xmlw_fmt_raw}, {"_xmlTextWriterWriteFormatComment", h_xmlw_fmt_comment}, {"_xmlTextWriterWriteFormatCDATA", h_xmlw_fmt_cdata}, {"_xmlTextWriterWriteFormatElement", h_xmlw_fmt_element}, {"_xmlTextWriterWriteFormatAttribute", h_xmlw_fmt_attribute}, {"_xmlTextWriterWriteFormatPI", h_xmlw_fmt_pi}, {"_xmlTextWriterWriteFormatElementNS", h_xmlw_fmt_element_ns}, {"_xmlTextWriterWriteFormatAttributeNS", h_xmlw_fmt_attribute_ns}, {"_xmlTextWriterWriteFormatDTD", h_xmlw_fmt_dtd}, {"_xmlTextWriterWriteFormatDTDElement", h_xmlw_fmt_dtd_element}, {"_xmlTextWriterWriteFormatDTDAttlist", h_xmlw_fmt_dtd_attlist}, {"_xmlTextWriterWriteFormatDTDInternalEntity", h_xmlw_fmt_dtd_entity}, {"_xmlStrPrintf", h_xmlStrPrintf}, {"_curl_easy_setopt", h_curl_easy_setopt}, {"_curl_easy_getinfo", h_curl_easy_getinfo}, {"_curl_multi_setopt", h_curl_multi_setopt}, {"_curl_share_setopt", h_curl_share_setopt}, {"_sqlite3_db_config", h_sqlite3_db_config}, {"_sqlite3_config", h_sqlite3_config}, {"_execlp", h_execlp}, {"_execle", h_execle},
    {"_open$NOCANCEL", h_open}, {"_openat$NOCANCEL", h_openat}, {"_fcntl$NOCANCEL", h_fcntl},   // (the mode / argument of these variadic functions is on the stack on arm64, not in x2 / x3: Bun, Zig and Rust call the $NOCANCEL forms directly)
    {"_exit", h_exit}, {"_atexit", h_atexit}, {"___cxa_atexit", h_cxa_atexit}, {"___cxa_finalize", h_nop},
    {"__ZNSt3__112system_errorC2ENS_10error_codeERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE", h_system_error_ctor}, {"__ZNSt3__112system_errorC1ENS_10error_codeERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE", h_system_error_ctor},
    {"_qsort", h_qsort}, {"_qsort_r", h_qsort_r}, {"_bsearch", h_bsearch}, {"__ZNKSt3__14__fs10filesystem18directory_iterator13__dereferenceEv", h_dir_deref}, {"__ZNKSt3__14__fs10filesystem28recursive_directory_iterator13__dereferenceEv", h_rdir_deref}, {"_tsearch", h_tsearch}, {"_tfind", h_tfind}, {"_tdelete", h_tdelete}, {"_twalk", h_twalk}, {"_lfind", h_lfind}, {"_lsearch", h_lsearch},
    {"_setjmp", h_setjmp}, {"__setjmp", h_setjmp}, {"_sigsetjmp", h_setjmp},
    {"_longjmp", h_longjmp}, {"__longjmp", h_longjmp}, {"_siglongjmp", h_longjmp},
    {"__NSGetArgv", h_nsgetargv}, {"__NSGetArgc", h_nsgetargc}, {"__NSGetProgname", h_nsgetprogname},
    {"_getprogname", h_getprogname}, {"__NSGetExecutablePath", h_nsgetexepath},
    {"__tlv_bootstrap", h_tlv_bootstrap}, {"_pthread_setspecific", h_pthread_setspecific}, {"_swift_updateClassMetadata2", h_swift_updateClassMetadata2}, {"_swift_initClassMetadata2", h_swift_initClassMetadata2}, {"_swift_getInitializedObjCClass", h_swift_getInitializedObjCClass}, {"_DNSServiceProcessResult", h_DNSServiceProcessResult},
    {"_abort", h_abort_report}, {"_swift_dynamicCast", h_swift_dynamicCast}, {"_tlv_get_addr", h_tlv_get_addr}, {"_objc_opt_self", h_objc_opt_self}, {"_JRSFontGetBoundingBoxesForGlyphsAndStyle", h_JRSFontGetBoundingBoxesForGlyphsAndStyle},
    {"_dlopen", h_dlopen}, {"_dlerror", h_dlerror}, {"_dlsym", h_dlsym}, {"_dlclose", h_dlclose}, {"_dladdr", h_dladdr},
    {"__dyld_image_count", h_dyld_image_count}, {"__dyld_get_image_name", h_dyld_get_image_name},
    {"__dyld_get_image_header", h_dyld_get_image_header}, {"__dyld_get_image_vmaddr_slide", h_dyld_get_image_vmaddr_slide},
    {"__dyld_register_func_for_add_image", h_dyld_register_func_for_add_image}, {"__Unwind_Resume", h_Unwind_Resume}, {"__Unwind_GetIPInfo", h_Unwind_GetIPInfo}, {"__Unwind_GetLanguageSpecificData", h_Unwind_GetLanguageSpecificData}, {"__Unwind_GetRegionStart", h_Unwind_GetRegionStart}, {"__Unwind_GetDataRelBase", h_Unwind_GetDataRelBase}, {"__Unwind_GetTextRelBase", h_Unwind_GetTextRelBase}, {"__Unwind_GetCFA", h_Unwind_GetCFA}, {"__Unwind_SetGR", h_Unwind_SetGR}, {"__Unwind_SetIP", h_Unwind_SetIP}, {"__Unwind_GetIP", h_Unwind_GetIP}, {"__Unwind_GetGR", h_Unwind_GetGR},
    {"_objc_msgSend", h_objc_msgSend}, {"_objc_msgSendSuper2", h_objc_msgSendSuper2},
    {"_CFRunLoopObserverCreate", h_CFRunLoopObserverCreate}, {"_CFRunLoopTimerCreate", h_CFRunLoopTimerCreate}, {"_CFRunLoopSourceCreate", h_CFRunLoopSourceCreate}, {"_CVDisplayLinkSetOutputCallback", h_CVDisplayLinkSetOutputCallback},
    {"_method_setImplementation", h_method_setImplementation}, {"_method_getTypeEncoding", h_method_getTypeEncoding}, {"_method_copyReturnType", h_method_copyReturnType}, {"_method_getReturnType", h_method_getReturnType}, {"_method_copyArgumentType", h_method_copyArgumentType}, {"_method_getArgumentType", h_method_getArgumentType}, {"_class_replaceMethod", h_class_replaceMethod}, {"_class_addMethod", h_class_addMethod},
    {"_method_getImplementation", h_method_getImplementation}, {"_class_getMethodImplementation", h_class_getMethodImplementation},
    {"_NSLog", h_NSLog}, {"_NSLogv", h_NSLogv},
    {"_CFStringCreateWithFormat", h_CFStringCreateWithFormat},
    {"_CFStringCreateWithFormatAndArguments", h_CFStringCreateWithFormatAndArguments},
    {"_CFBundleGetFunctionPointerForName", h_CFBundleGetFunctionPointerForName}, {"_CFBundleGetDataPointerForName", h_CFBundleGetDataPointerForName},
    {"_sqlite3_mprintf", h_sqlite3_mprintf}, {"_sqlite3_snprintf", h_sqlite3_snprintf}, {"_sqlite3_str_appendf", h_sqlite3_str_appendf},
    {"_CFCalendarDecomposeAbsoluteTime", h_CFCalendarDecomposeAbsoluteTime}, {"_CFCalendarComposeAbsoluteTime", h_CFCalendarComposeAbsoluteTime}, {"_CFCalendarAddComponents", h_CFCalendarAddComponents},
    {"_swift_bridgeObjectRetain", h_swift_bridgeObjectRetain}, {"_swift_bridgeObjectRelease", h_swift_bridgeObjectRelease}, {"_swift_bridgeObjectRetain_n", h_swift_bridgeObjectRetain_n}, {"_swift_bridgeObjectRelease_n", h_swift_bridgeObjectRelease_n},
    {"_CFStringAppendFormat", h_CFStringAppendFormat}, {"_CFStringAppendFormatAndArguments", h_CFStringAppendFormatAndArguments},
    {"_AGGraphGetValue", h_AGGraphGetValue}, {"_AGGraphSetValue", h_AGGraphSetValue}, {"_AGGraphSetOutputValue", h_AGGraphSetOutputValue},
    {NULL, NULL},
};

// ------------------------------------------------------------- fault handling

// Each host thread that can fault needs an alternate signal stack: when the guest has been running a
// while the thread's own stack may sit anywhere (guest-supplied stacks, guard pages), and a signal
// that cannot push its frame is turned into SIGILL by the kernel.
static __thread bool t_altstack;
static void ensure_altstack(void) {
    if (t_altstack) return;
    t_altstack = true;
    stack_t ss = {.ss_sp = alloc_guarded(1 << 17), .ss_size = 1 << 17, .ss_flags = 0};
    sigaltstack(&ss, NULL);
    if (rebar_env_on("REBAR_IMAGES")) fprintf(stderr, "rebar: alt stack %p - %p\n", ss.ss_sp, (char *)ss.ss_sp + ss.ss_size);
}
// Every thread needs its own alternate signal stack: when the stack pointer itself has been corrupted, a signal that
// cannot push its frame is turned into SIGILL by the kernel and on_segv never runs (so the fault goes unreported).
// pthread_introspection_hook_install tells us about each new thread in that thread's own context (event 2 = start).
extern void pthread_introspection_hook_install(void (*)(int, pthread_t, size_t));
static void rebar_thread_start_hook(int ev, pthread_t t, size_t sz) { (void)t; (void)sz; if (ev == 2) { ensure_altstack(); if (rebar_env_on("REBAR_TRACE_ALTSTACK")) { char b[96]; int n = snprintf(b, sizeof b, "[thread start altstack] %p\n", (void *)pthread_self()); write(2, b, n); } } }
static void rebar_install_thread_hook(void) { static int done; if (!done) { done = 1; pthread_introspection_hook_install(rebar_thread_start_hook); } }

#define r_rax(u) ((u)->uc_mcontext->__ss.__rax)
#define r_rbx(u) ((u)->uc_mcontext->__ss.__rbx)
#define r_rcx(u) ((u)->uc_mcontext->__ss.__rcx)
#define r_rdx(u) ((u)->uc_mcontext->__ss.__rdx)
#define r_rsi(u) ((u)->uc_mcontext->__ss.__rsi)
#define r_rdi(u) ((u)->uc_mcontext->__ss.__rdi)
#define r_r8(u) ((u)->uc_mcontext->__ss.__r8)
#define r_r9(u) ((u)->uc_mcontext->__ss.__r9)
#define r_r10(u) ((u)->uc_mcontext->__ss.__r10)
#define r_r11(u) ((u)->uc_mcontext->__ss.__r11)
#define r_r12(u) ((u)->uc_mcontext->__ss.__r12)
#define r_r13(u) ((u)->uc_mcontext->__ss.__r13)
#define r_r14(u) ((u)->uc_mcontext->__ss.__r14)
#define r_r15(u) ((u)->uc_mcontext->__ss.__r15)
// REBAR_ENTRYSTATS=<file>: how often host code jumps to a guest function (each costs a signal), by target; <file>.<pid> is rewritten every two seconds
static struct { uint64_t key, n, caller, arg0; } g_ent[8192];
static bool g_entry_stats;
static void ent_count(uint64_t rip, uint64_t caller, uint64_t arg0) {
    unsigned h = (unsigned)((rip * 0x9e3779b97f4a7c15ull) >> 51);
    for (int k = 0; k < 64; k++) {
        unsigned j = (h + k) & 8191; uint64_t cur = __atomic_load_n(&g_ent[j].key, __ATOMIC_RELAXED);
        if (!cur) { uint64_t z = 0; if (!__atomic_compare_exchange_n(&g_ent[j].key, &z, rip, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) cur = z; else cur = rip; }
        if (cur == rip) { __atomic_fetch_add(&g_ent[j].n, 1, __ATOMIC_RELAXED); g_ent[j].caller = caller; g_ent[j].arg0 = arg0; return; }
    }
}
#include <malloc/malloc.h>
// Whether an objc_retain/objc_release argument must be skipped: the host cannot dereference guest-range pointers
// (below 1 TB: guest images/heap 0x100000000..0x300000000, guest stack, and fake pointers some Swift/URL stubs
// return) nor addresses that are not live malloc blocks (shared-cache constants, metadata pointers).  Real macOS
// ObjC objects live in the malloc zones and go to the host normally.
static inline bool rebar_objc_rc_skip(uint64_t p) {
    if (p < 0x10000000000ull) return true;
    if (malloc_zone_from_ptr((void *)p) != NULL) return false;
    // Valid ObjC objects constructed inside a larger allocation (J2ObjC's cached JavaLangInteger/JavaLangLong/... slab: objc_constructInstance into a
    // calloc'd block of 256 objects) are interior pointers, so malloc_zone_from_ptr says NULL.  They are real objects with an isa in a guest image:
    // skipping their retain over-releases them when the autorelease pool later releases them (NSNumber's dealloc then frees an interior pointer).
    { static int noint = -1; if (noint < 0) noint = rebar_env_on("REBAR_NO_INTERIOR_OBJC"); if (noint) return true; }
    { uint64_t isa = 0; mach_vm_size_t got = 0;
      if (p > 0x10000 && !(p & 1) && mach_vm_read_overwrite(mach_task_self(), p, 8, (mach_vm_address_t)&isa, &got) == KERN_SUCCESS && got == 8) {
          isa &= 0x7ffffffffff8ull;
          if (isa > 0x10000 && image_by_addr(isa)) {
              uint64_t meta = 0;
              if (mach_vm_read_overwrite(mach_task_self(), isa, 8, (mach_vm_address_t)&meta, &got) == KERN_SUCCESS && got == 8) {
                  meta &= 0x7ffffffffff8ull;
                  if (meta > 0x10000 && (image_by_addr(meta) || dladdr((void *)meta, &(Dl_info){0}) != 0)) return false;
              }
          }
      } }
    return true;
}
// A guest Swift class object (allocated on the host heap, isa in a guest image) whose class metadata carries the
// host-compatible Swift refcounting bits: the host's swift_unknownObjectRetain/Release take the native Swift path
// on it (inline refcount), so the call must NOT be skipped (skipping loses a retain and the object is freed early).
static inline bool rebar_guest_swift_refcounted(uint64_t obj) {
    if (obj < 0x10000 || (obj & 1)) return false;
    uint64_t isa = 0; mach_vm_size_t got = 0;
    if (mach_vm_read_overwrite(mach_task_self(), obj, 8, (mach_vm_address_t)&isa, &got) != KERN_SUCCESS || got != 8) return false;
    isa &= 0x7ffffffffff8ull;
    if (isa < 0x10000) return false;
    uint64_t w[6] = {0};
    if (mach_vm_read_overwrite(mach_task_self(), isa, sizeof w, (mach_vm_address_t)w, &got) != KERN_SUCCESS || got != sizeof w) return false;
    return (w[4] & 2) && (w[5] & 2);   // same test the host's swift_unknownObjectRetain makes for its native Swift path
}
static void *entstats_thread(void *arg) {
    for (;;) {
        sleep(2);
        char name[PATH_MAX]; snprintf(name, sizeof name, "%s.%d", (const char *)arg, (int)getpid());
        FILE *f = fopen(name, "w"); if (!f) continue;
        { malloc_zone_t *z = malloc_default_zone(); uint64_t *zz = (uint64_t *)z;
          fprintf(f, "defzone-clone %p purge-clone %p real-default %p slots:", (void *)g_def_zone.clone, (void *)g_purge_zone.clone, (void *)z);
          for (int q = 2; q < 12; q++) fprintf(f, " %llx", (unsigned long long)zz[q]);
          fprintf(f, "\n"); }
        for (int k = 0; k < 8192; k++) if (g_ent[k].key) {
            GImage *im = image_by_addr(g_ent[k].key);
            Dl_info di; const char *cn = dladdr((void *)g_ent[k].caller, &di) && di.dli_sname ? di.dli_sname : "?";
            fprintf(f, "%llx %llu arg0=%llx %s+0x%llx <- %s (%s)\n", (unsigned long long)g_ent[k].key, (unsigned long long)g_ent[k].n, (unsigned long long)g_ent[k].arg0, im && im->path ? im->path : "?", (unsigned long long)(im ? g_ent[k].key - im->base : 0), cn, dladdr((void *)g_ent[k].caller, &di) && di.dli_fname ? di.dli_fname : "?");
        }
        fclose(f);
    }
    return NULL;
}
// Runs the guest's handler for a synchronous fault of interpreted code (a memory access that faulted, an instruction that traps: HotSpot's implicit null checks, safepoint polls and
// deoptimization instruction, V8's and wasmtime's traps) with a siginfo and a ucontext in the arm64 layout, takes the registers and the pc back from the ucontext and continues
// the interpreter from there. Does not return. The caller has checked that there is a handler (g_guest_fault_handler) and that t_fault_jb is set.
// ---- Mach thread state of the guest threads that are waiting for an exception reply
static struct { uint32_t port; CPU *cpu; uint64_t far; } g_mach_faulting[32];
static pthread_mutex_t g_mach_fmu = PTHREAD_MUTEX_INITIALIZER;
static CPU *mach_faulting_cpu(uint32_t port, uint64_t *far) {
    CPU *r = NULL; pthread_mutex_lock(&g_mach_fmu);
    for (int k = 0; k < 32; k++) if (g_mach_faulting[k].port == port && g_mach_faulting[k].cpu) { r = g_mach_faulting[k].cpu; if (far) *far = g_mach_faulting[k].far; }
    pthread_mutex_unlock(&g_mach_fmu); return r;
}
enum { MFL_ARM_THREAD_STATE64 = 6, MFL_ARM_EXCEPTION_STATE64 = 7, MFL_ARM_NEON_STATE64 = 17 };
H(h_thread_get_state) {   // (thread, flavor, state*, count*)
    uint64_t far = 0; uint32_t port = (uint32_t)c->x[0]; CPU *t = mach_faulting_cpu(port, &far);
    if (!t && (c->x[1] == MFL_ARM_THREAD_STATE64 || c->x[1] == MFL_ARM_NEON_STATE64) && !getenv("REBAR_NO_THREAD_STATE")) {
        // Another guest thread that the guest has suspended: its registers are in its CPU structure, but translated code keeps some of them (and the stack pointer) in host registers until the
        // block ends, so a thread that was stopped inside translated code is let go on for a moment and stopped again until it is in the interpreter or in a call to the host.
        for (int k = 0; k < g_nthr_cpu && k < 1024 && !t; k++) if (__atomic_load_n(&g_thr_cpu[k].port, __ATOMIC_ACQUIRE) == port) t = g_thr_cpu[k].cpu;
        if (t) {
            for (int tries = 0; tries < 20000; tries++) {
                _STRUCT_X86_THREAD_STATE64 hs; mach_msg_type_number_t n = x86_THREAD_STATE64_COUNT;
                if (thread_get_state((thread_act_t)port, x86_THREAD_STATE64, (thread_state_t)&hs, &n) != KERN_SUCCESS) break;
                if (!g_jit_on || !jit_block_of(hs.__rip)) break;
                thread_resume((thread_act_t)port); usleep(20);
                pthread_mutex_lock(&g_jit_mu); thread_suspend((thread_act_t)port); pthread_mutex_unlock(&g_jit_mu);
            }
        }
    }
    if (!t) { host_call(c, HOSTFN("thread_get_state"), false); return; }
    int fl = (int)c->x[1]; uint64_t *st = (uint64_t *)c->x[2]; uint32_t *cnt = (uint32_t *)c->x[3];
    if (fl == MFL_ARM_THREAD_STATE64) {
        for (int k = 0; k < 29; k++) st[k] = t->x[k];
        st[29] = t->x[29]; st[30] = t->x[30]; st[31] = t->sp; st[32] = t->pc;
        ((uint32_t *)st)[66] = (t->n ? 1u << 31 : 0) | (t->z ? 1u << 30 : 0) | (t->c ? 1u << 29 : 0) | (t->v ? 1u << 28 : 0); ((uint32_t *)st)[67] = 0;
        *cnt = 68; c->x[0] = 0;
    } else if (fl == MFL_ARM_EXCEPTION_STATE64) { st[0] = far; ((uint32_t *)st)[2] = 0x92000045; ((uint32_t *)st)[3] = 0; *cnt = 4; c->x[0] = 0; }
    else if (fl == MFL_ARM_NEON_STATE64) { for (int k = 0; k < 32; k++) { st[2 * k] = t->vr[k].d[0]; st[2 * k + 1] = t->vr[k].d[1]; } ((uint32_t *)st)[64] = t->fpsr; ((uint32_t *)st)[65] = t->fpcr; *cnt = 68; c->x[0] = 0; }
    else if (fl == 15) { memset(st, 0, 520); *cnt = 130; c->x[0] = 0; }   // ARM_DEBUG_STATE64: no breakpoints, no watchpoints
    else c->x[0] = 4;   // KERN_INVALID_ARGUMENT
}
H(h_thread_set_state) {   // (thread, flavor, state*, count)
    CPU *t = mach_faulting_cpu((uint32_t)c->x[0], NULL);
    if (!t) { host_call(c, HOSTFN("thread_set_state"), false); return; }
    int fl = (int)c->x[1]; const uint64_t *st = (const uint64_t *)c->x[2];
    if (fl == MFL_ARM_THREAD_STATE64) {
        for (int k = 0; k < 31; k++) t->x[k] = st[k];
        t->sp = st[31]; t->pc = st[32]; uint32_t f = ((const uint32_t *)st)[66]; t->n = f >> 31 & 1; t->z = f >> 30 & 1; t->c = f >> 29 & 1; t->v = f >> 28 & 1;
    } else if (fl == MFL_ARM_NEON_STATE64) { for (int k = 0; k < 32; k++) { t->vr[k].d[0] = st[2 * k]; t->vr[k].d[1] = st[2 * k + 1]; } t->fpsr = ((const uint32_t *)st)[64]; t->fpcr = ((const uint32_t *)st)[65]; }
    c->x[0] = 0;
}
H(h_thread_resume)  { if (mach_faulting_cpu((uint32_t)c->x[0], NULL)) { c->x[0] = 0; return; } host_call(c, HOSTFN("thread_resume"), false); }

// A signal handler that leaves by longjmp never runs the kernel's sigreturn, and sigreturn is where the kernel clears
// SS_ONSTACK in the thread's sigaltstack flags. Left set, every later signal is delivered on the current stack (never on
// the alternate stack); and when a fault's stack pointer is itself bad, the kernel cannot push the signal frame and
// kills the process with SIGILL without on_segv ever running. sigreturn's special infostyle UC_RESET_ALT_STACK clears
// the flag and returns without restoring any context (xnu bsd/dev/i386/unix_signal.c).
static inline void rebar_clear_ss_onstack(void) {
    // (the libc wrapper, not a raw syscall instruction: macOS's syscall class mask turns the raw one into SIGSYS)
    extern int syscall(int, ...);
    (void)syscall(184, 0, 0x80000000, 0);   // SYS_sigreturn(0, UC_RESET_ALT_STACK, 0)
}
static bool patch_code_16(void *addr, const uint8_t *bytes, size_t n);
// Debug probes: REBAR_PROBE_ADDR=<hex>,... puts an int3 in place of the first byte of each host instruction.
// The SIGTRAP handler prints the registers, restores the original byte, single-steps the instruction (TF) and re-arms the int3.
#define REBAR_MAX_PROBES 40
static uint64_t g_probe_addr[REBAR_MAX_PROBES];
static uint8_t g_probe_orig[REBAR_MAX_PROBES];
static int g_nprobes;
static __thread int t_probe_step = -1;
static void rebar_probes_init(void) {
    const char *e = getenv("REBAR_PROBE_ADDR"); if (!e) return;
    char *spec = strdup(e);
    for (char *tok = strtok(spec, ","); tok && g_nprobes < REBAR_MAX_PROBES; tok = strtok(NULL, ",")) {
        uint64_t a = strtoull(tok, NULL, 16); if (a < 0x10000) continue;
        uint8_t orig = *(volatile uint8_t *)(uintptr_t)a;
        if (patch_code_16((void *)(uintptr_t)a, (const uint8_t *)"\xcc", 1)) { g_probe_addr[g_nprobes] = a; g_probe_orig[g_nprobes] = orig; g_nprobes++; }
    }
    free(spec);
    if (g_nprobes) fprintf(stderr, "[rebar probes: %d installed]\n", g_nprobes);
}
static int on_segv_probe(ucontext_t *uc) {
    if (g_nprobes == 0) return 0;
    _STRUCT_X86_THREAD_STATE64 *ss = &uc->uc_mcontext->__ss;
    if (t_probe_step >= 0) {
        int k = t_probe_step; t_probe_step = -1;
        patch_code_16((void *)(uintptr_t)g_probe_addr[k], (const uint8_t *)"\xcc", 1);
        ss->__rflags &= ~0x100ull;
        return 1;
    }
    for (int k = 0; k < g_nprobes; k++) if (ss->__rip == g_probe_addr[k] + 1) {
        fprintf(stderr, "[probe %llx] r13=%llx r12=%llx r15=%llx r14=%llx rbx=%llx rdi=%llx rsi=%llx rdx=%llx rcx=%llx rax=%llx rsp=%llx rbp=%llx\n",
            (unsigned long long)g_probe_addr[k], (unsigned long long)ss->__r13, (unsigned long long)ss->__r12, (unsigned long long)ss->__r15, (unsigned long long)ss->__r14,
            (unsigned long long)ss->__rbx, (unsigned long long)ss->__rdi, (unsigned long long)ss->__rsi, (unsigned long long)ss->__rdx, (unsigned long long)ss->__rcx,
            (unsigned long long)ss->__rax, (unsigned long long)ss->__rsp, (unsigned long long)ss->__rbp);
        if (rebar_env_on("REBAR_PROBE_MEM")) {
            const uint64_t ps[4] = {ss->__rdi, ss->__rsi, ss->__r12, ss->__rdx}; static const char *pn[4] = {"rdi", "rsi", "r12", "rdx"};
            for (int q = 0; q < 4; q++) if (ps[q] > 0x10000 && ps[q] < 0x800000000000ull) {
                uint64_t w[6] = {0}; mach_vm_size_t got = 0;
                if (mach_vm_read_overwrite(mach_task_self(), ps[q] & ~7ull, sizeof w, (mach_vm_address_t)w, &got) == KERN_SUCCESS)
                    fprintf(stderr, "    [mem %s=%llx: %llx %llx %llx %llx %llx %llx]\n", pn[q], (unsigned long long)ps[q], (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2], (unsigned long long)w[3], (unsigned long long)w[4], (unsigned long long)w[5]);
            }
        }
        patch_code_16((void *)(uintptr_t)g_probe_addr[k], &g_probe_orig[k], 1);
        ss->__rip = g_probe_addr[k];
        ss->__rflags |= 0x100ull;   // trap after this instruction; on_segv_probe re-arms the int3 then
        t_probe_step = k;
        return 1;
    }
    return 0;
}
// Sends the exception request and waits for the reply; on success the guest CPU has been changed by the handler and the interpreter goes on from it (does not return).
static void deliver_mach_exception(CPU *c, int sig, uint64_t addr) {
    struct { mach_msg_header_t h; mach_msg_body_t body; mach_msg_port_descriptor_t thread, task; NDR_record_t ndr; int32_t exception; uint32_t codeCnt; int64_t code[2]; } req;
    struct { mach_msg_header_t h; NDR_record_t ndr; int32_t ret; char pad[64]; } rep;
    mach_port_t reply = MACH_PORT_NULL, me = mach_thread_self();
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply) != KERN_SUCCESS) return;
    memset(&req, 0, sizeof req);
    req.h.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
    req.h.msgh_size = sizeof req; req.h.msgh_remote_port = g_mach_exc_port; req.h.msgh_local_port = reply; req.h.msgh_id = 2405;   // mach_exception_raise
    req.body.msgh_descriptor_count = 2;
    req.thread.name = me; req.thread.disposition = MACH_MSG_TYPE_COPY_SEND; req.thread.type = MACH_MSG_PORT_DESCRIPTOR;
    req.task.name = mach_task_self(); req.task.disposition = MACH_MSG_TYPE_COPY_SEND; req.task.type = MACH_MSG_PORT_DESCRIPTOR;
    req.ndr = NDR_record; req.exception = 1; req.codeCnt = 2; req.code[0] = 1; req.code[1] = (int64_t)addr;   // EXC_BAD_ACCESS, KERN_INVALID_ADDRESS, the address
    if (rebar_env_on("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[mach exception: EXC_BAD_ACCESS at %llx, pc %llx, to port %u]\n", (unsigned long long)addr, (unsigned long long)c->pc, g_mach_exc_port);
    { static int nbt; if (getenv("REBAR_TRACE_SIGNALS") && getenv("REBAR_TRACE_MACHEXC_BT") && nbt++ < 8) { fprintf(stderr, "  x0-x30:"); for (int k = 0; k < 31; k++) fprintf(stderr, " %llx", (unsigned long long)c->x[k]); fprintf(stderr, " sp %llx\n", (unsigned long long)c->sp); dump_backtrace(c); } }
    int slot = -1; pthread_mutex_lock(&g_mach_fmu);
    for (int k = 0; k < 32; k++) if (!g_mach_faulting[k].cpu) { slot = k; g_mach_faulting[k].port = me; g_mach_faulting[k].cpu = c; g_mach_faulting[k].far = addr; break; }
    pthread_mutex_unlock(&g_mach_fmu);
    bool had = gil_release();
    // (the timeouts only count with their option flags: without them a handler thread that never answers, Crashlytics' after it wrote its report, left the faulting thread and with it the whole game hanging for good instead of ending with rebar's fault report)
    kern_return_t kr = mach_msg(&req.h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof req, 0, MACH_PORT_NULL, 2000, MACH_PORT_NULL);
    if (kr == KERN_SUCCESS) kr = mach_msg(&rep.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof rep, reply, 20000, MACH_PORT_NULL);
    if (had) gil_acquire();
    if (slot >= 0) { pthread_mutex_lock(&g_mach_fmu); g_mach_faulting[slot].cpu = NULL; pthread_mutex_unlock(&g_mach_fmu); }
    mach_port_mod_refs(mach_task_self(), reply, MACH_PORT_RIGHT_RECEIVE, -1); mach_port_deallocate(mach_task_self(), me);
    if (kr != KERN_SUCCESS || rep.ret != 0) { if (rebar_env_on("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[mach exception: no usable reply (kr %d, ret %d)]\n", (int)kr, (int)rep.ret); return; }
    if (rebar_env_on("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[mach exception: handled, continuing at pc %llx sp %llx]\n", (unsigned long long)c->pc, (unsigned long long)c->sp);
    rebar_clear_ss_onstack();
    _longjmp(*t_fault_jb, 1);
}
__thread int t_in_deliver;
static void deliver_guest_signal(CPU *c, int sig, int code, uint64_t addr) {
    t_in_deliver = 1;
    int hk = sig == SIGSEGV ? 0 : sig == SIGBUS ? 1 : 2;
    if (rebar_env_on("REBAR_TRACE_SIGNALS")) { fprintf(stderr, "[signal %d at guest pc %llx, address %llx, handler %llx]\n", sig, (unsigned long long)c->pc, (unsigned long long)addr, (unsigned long long)g_guest_fault_handler[hk]); dump_backtrace(c);
        if (c->pc > 0x10000) { fprintf(stderr, "  words at pc-16..pc+8:"); for (int k = -4; k <= 2; k++) fprintf(stderr, " %08x", *(uint32_t *)(c->pc + 4 * k)); fprintf(stderr, "\n  x0-x30:"); for (int k = 0; k < 31; k++) fprintf(stderr, " x%d=%llx", k, (unsigned long long)c->x[k]); fprintf(stderr, " sp=%llx\n", (unsigned long long)c->sp); } }
    static __thread uint8_t sinfo[128], uctx[64], mctx[1024];
    memset(sinfo, 0, sizeof sinfo); memset(uctx, 0, sizeof uctx); memset(mctx, 0, sizeof mctx);
    *(int *)(sinfo) = sig; *(int *)(sinfo + 8) = code; *(uint64_t *)(sinfo + 24) = addr;
    *(uint64_t *)(uctx + 48) = (uint64_t)mctx; *(uint64_t *)(uctx + 40) = 816;
    *(uint64_t *)(mctx) = addr; *(uint32_t *)(mctx + 8) = hk == 2 ? 0x02000000 : 0x92000045;
    uint64_t *ss = (uint64_t *)(mctx + 16);
    for (int k = 0; k < 29; k++) ss[k] = c->x[k];
    ss[29] = c->x[29]; ss[30] = c->x[30]; ss[31] = c->sp; ss[32] = c->pc;
    *(uint32_t *)(mctx + 16 + 33 * 8) = (c->n ? 1u << 31 : 0) | (c->z ? 1u << 30 : 0) | (c->c ? 1u << 29 : 0) | (c->v ? 1u << 28 : 0);
    CPU before = *c;
    // a handler registered with SA_ONSTACK runs on the thread's alternate signal stack, as the kernel would run it (Go's sigtrampgo checks that sp is on the signal stack and gives up otherwise)
    if ((g_guest_fault_flags[hk] & SA_ONSTACK) && t_gss_on && !(c->sp > t_gss_sp && c->sp <= t_gss_sp + t_gss_size)) c->sp = (t_gss_sp + t_gss_size - 512) & ~0xfull;
    else c->sp = (c->sp - 512) & ~0xfull;
    call_guest(c, g_guest_fault_handler[hk], (uint64_t)sig, (uint64_t)sinfo, (uint64_t)uctx, 0);
    *c = before;
    for (int k = 0; k < 29; k++) c->x[k] = ss[k];
    c->x[29] = ss[29]; c->x[30] = ss[30]; c->sp = ss[31]; c->pc = ss[32];
    if (rebar_env_on("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[signal %d: guest handler returned, continuing at pc %llx sp %llx x0 %llx x30 %llx]\n", sig, (unsigned long long)c->pc, (unsigned long long)c->sp, (unsigned long long)c->x[0], (unsigned long long)c->x[30]);
    uint32_t nz = *(uint32_t *)(mctx + 16 + 33 * 8);
    c->n = nz >> 31 & 1; c->z = nz >> 30 & 1; c->c = nz >> 29 & 1; c->v = nz >> 28 & 1;
    rebar_clear_ss_onstack();
    _longjmp(*t_fault_jb, 1);
}
// Swift Concurrency's job runner closes its autorelease pool with a token that, under rebar, is sometimes not in the thread's chain of pool pages (cause not found: see the notes on
// Gemini); libobjc then walks off the end of the chain (AutoreleasePoolPage::releaseUntil) and faults at address 0. Instead of dying, the fault is answered by unwinding the host stack
// out of objc_autoreleasePoolPop and continuing in its caller as if the pop had returned: the pool's objects leak. Experimental and OFF by default: REBAR_POOL_GUARD=1 turns it on (the resumed job runner then returns to a bad address; the frame layout at the resume point is not understood).
#include <libunwind.h>
// The same mismatch in an existential's copy: the host's copy witness of an existential container (Any, AnyHashable) copies the metadata and witness table words and then calls the dynamic type's
// initializeBufferWithCopyOfBuffer through that metadata: `mov rax, [rdx-8]; call [rax]` with rdx = the guest's extra inhabitant (1). Such a container is empty: the call is skipped and the first three words (the
// buffer) are copied by hand (rbx = destination, rsi = source in this function; checked against the words it has just copied). The destroy witness reads the same way and calls [rax+8].
static bool skip_vwt_call_on_xi(ucontext_t *uc) {
    _STRUCT_X86_THREAD_STATE64 *ss = &uc->uc_mcontext->__ss; const uint8_t *ip = (const uint8_t *)ss->__rip;
    if (!ip || (ss->__rip & 0xfff) > 0xff0) return false;
    // mov rax, [rdx-8] = 48 8b 42 f8 (also rcx / rbx / rsi / rdi / r8.. forms differ in the modrm byte: only the rax <- [reg-8] shapes with disp8 -8 are accepted)
    if (!(ip[0] == 0x48 || ip[0] == 0x49) || ip[1] != 0x8b || (ip[2] & 0xc0) != 0x40 || (ip[2] & 0x38) != 0 || ip[3] != 0xf8) return false;
    int len = 4, callkind;
    if (ip[len] == 0xff && ip[len + 1] == 0x10) { len += 2; callkind = 0; }          // call [rax]
    else if (ip[len] == 0xff && ip[len + 1] == 0x50) { callkind = ip[len + 2]; len += 3; }   // call [rax+disp8]
    else return false;
    if (callkind == 0) {   // the buffer copy: finish what the witness began
        uint64_t dst = ss->__rbx, src = ss->__rsi;
        if (dst > 0x10000 && src > 0x10000 && !memcmp((void *)(dst + 0x18), (void *)(src + 0x18), 16)) memcpy((void *)dst, (void *)src, 0x18); else return false;
    }
    ss->__rip += len; ss->__rax = 0;
    static int n; if (n++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[a call through a guest extra inhabitant skipped (call kind %d)]\n", callkind);
    return true;
}
// An extra inhabitant of a pointer (the "none" of an Optional<Optional<AnyHashable>>, say) is written by arm64 code as index, by the host's x86_64 runtime as index << 1 (bit 0 is reserved for Objective-C
// tagged pointers). A host value witness that destroys such a value reads the guest's 1 as a live metadata pointer and faults at 1 - 8 = 0xfffffffffffffff9 (Xcode's SwiftUI canvas, IDECanvasUI,
// destroying a (AnyHashable?, AnyHashable) tuple; Logic Pro's Jet). Destroying an extra inhabitant is nothing to do, so the fault is answered by unwinding out of the destroy witness (a host function
// whose name ends in "wxx") and continuing in its caller as if it had returned. REBAR_NO_XI_GUARD=1 turns it off. Copies and assignments of such values still fault.
static bool unwind_out_of_xi_destroy(ucontext_t *uc) {
    unw_context_t ctx; unw_cursor_t cur; memset(&ctx, 0, sizeof ctx); memcpy(&ctx, &uc->uc_mcontext->__ss, sizeof(uc->uc_mcontext->__ss));
    if (unw_init_local(&cur, &ctx) != 0) return false;
    bool found = false;
    for (int guard = 0; guard < 8; guard++) {
        char nm[256] = ""; unw_word_t off;
        if (unw_get_proc_name(&cur, nm, sizeof nm, &off) == 0) { size_t n = strlen(nm); if (n > 3 && !strcmp(nm + n - 3, "wxx")) { found = true; break; } }
        if (unw_step(&cur) <= 0) return false;
    }
    if (!found || unw_step(&cur) <= 0) return false;   // (the frame of the destroy witness, then its caller)
    unw_word_t ip, sp, bp, bx, r12, r13, r14, r15;
    unw_get_reg(&cur, UNW_REG_IP, &ip); unw_get_reg(&cur, UNW_REG_SP, &sp); unw_get_reg(&cur, UNW_X86_64_RBP, &bp); unw_get_reg(&cur, UNW_X86_64_RBX, &bx);
    unw_get_reg(&cur, UNW_X86_64_R12, &r12); unw_get_reg(&cur, UNW_X86_64_R13, &r13); unw_get_reg(&cur, UNW_X86_64_R14, &r14); unw_get_reg(&cur, UNW_X86_64_R15, &r15);
    _STRUCT_X86_THREAD_STATE64 *ss = &uc->uc_mcontext->__ss;
    ss->__rip = ip; ss->__rsp = sp; ss->__rbp = bp; ss->__rbx = bx; ss->__r12 = r12; ss->__r13 = r13; ss->__r14 = r14; ss->__r15 = r15; ss->__rax = 0;
    static int n; if (n++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[destroy of a guest extra inhabitant skipped, continuing at %llx]\n", (unsigned long long)ip);
    return true;
}
static bool unwind_out_of_pool_pop(ucontext_t *uc) {
    Dl_info di; if (!dladdr((void *)uc->uc_mcontext->__ss.__rip, &di) || !di.dli_fname || !strstr(di.dli_fname, "libobjc")) return false;   // (a fault inside libobjc; the stack must show a pool pop)
    unw_context_t ctx; unw_cursor_t cur; memset(&ctx, 0, sizeof ctx); memcpy(&ctx, &uc->uc_mcontext->__ss, sizeof(uc->uc_mcontext->__ss));   // (x86_64 libunwind's context starts with the same register block as the signal's thread state: the unwind begins at the faulting frame, with its registers)
    if (unw_init_local(&cur, &ctx) != 0) return false;
    bool seen_pop = false;
    for (int guard = 0; guard < 40 && unw_step(&cur) > 0; guard++) {
        char nm[256] = ""; unw_word_t off;
        bool named = unw_get_proc_name(&cur, nm, sizeof nm, &off) == 0;
        if (named && strstr(nm, "autoreleasePoolPop")) { seen_pop = true; continue; }
        if (!seen_pop) continue;
        unw_word_t ip, sp, bp, bx, r12, r13, r14, r15;
        unw_get_reg(&cur, UNW_REG_IP, &ip); unw_get_reg(&cur, UNW_REG_SP, &sp); unw_get_reg(&cur, UNW_X86_64_RBP, &bp); unw_get_reg(&cur, UNW_X86_64_RBX, &bx);
        unw_get_reg(&cur, UNW_X86_64_R12, &r12); unw_get_reg(&cur, UNW_X86_64_R13, &r13); unw_get_reg(&cur, UNW_X86_64_R14, &r14); unw_get_reg(&cur, UNW_X86_64_R15, &r15);
        if (rebar_env_on("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[unwind target %s: ip %llx sp %llx bp %llx bx %llx r12 %llx r13 %llx r14 %llx r15 %llx; fault sp %llx bp %llx]\n", nm, (unsigned long long)ip, (unsigned long long)sp, (unsigned long long)bp, (unsigned long long)bx, (unsigned long long)r12, (unsigned long long)r13, (unsigned long long)r14, (unsigned long long)r15, (unsigned long long)uc->uc_mcontext->__ss.__rsp, (unsigned long long)uc->uc_mcontext->__ss.__rbp);
        if (rebar_env_on("REBAR_TRACE_SIGNALS")) { fprintf(stderr, "[stack at target sp:"); for (int q = -2; q < 14; q++) fprintf(stderr, " %llx", (unsigned long long)((uint64_t *)sp)[q]); fprintf(stderr, "]\n"); }
        _STRUCT_X86_THREAD_STATE64 *ss = &uc->uc_mcontext->__ss;
        ss->__rip = ip; ss->__rsp = sp; ss->__rbp = bp; ss->__rbx = bx; ss->__r12 = r12; ss->__r13 = r13; ss->__r14 = r14; ss->__r15 = r15; ss->__rax = 0;
        static int n; if (n++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[autorelease pool pop with a token outside the thread's pools: skipped, continuing in %s]\n", named ? nm : "?");
        return true;
    }
    return false;
}
static void dump_metadata_chain(uint64_t em, int depth) {   // debugging aid: metadata words and every value witness with its symbol, then what an Optional wraps
    for (int d = 0; d < 4 && em > 0x10000; d++) {
        uint64_t mw[6] = {0}, vt = 0, vw[20] = {0}; mach_vm_size_t g = 0;
        if (mach_vm_read_overwrite(mach_task_self(), em, 48, (mach_vm_address_t)mw, &g) != KERN_SUCCESS) return;
        mach_vm_read_overwrite(mach_task_self(), em - 8, 8, (mach_vm_address_t)&vt, &g); mach_vm_read_overwrite(mach_task_self(), vt, 160, (mach_vm_address_t)vw, &g);
        { typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn)(const void *, bool); if (!gtn) gtn = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn) { TNP t = gtn((const void *)em, true); fprintf(stderr, "    [type] %.*s\n", (int)(t.n > 300 ? 300 : t.n), t.p ? t.p : ""); } }
        fprintf(stderr, "    [chain %d.%d] metadata %llx kind %llx size %llu flags %llx xi %llu\n", depth, d, (unsigned long long)em, (unsigned long long)mw[0], (unsigned long long)vw[8], (unsigned long long)(vw[10] & 0xffffffff), (unsigned long long)(vw[10] >> 32));
        for (int k = 0; k < 20; k++) { if (k >= 8 && k <= 10) continue; Dl_info dv; const char *sn = (vw[k] > 0x10000 && dladdr((void *)vw[k], &dv) && dv.dli_sname) ? dv.dli_sname : "?"; fprintf(stderr, "       vw[%d] = %llx %.90s\n", k, (unsigned long long)vw[k], sn); }
        if (mw[0] == 0x202 || mw[0] == 0x201 || mw[0] == 0x200) em = mw[2]; else break;
    }
}
// A guest memory fault inside translated code that keeps registers in host registers: the block was translated with a record of each of its memory accesses (JSite: guest pc and what
// the register cache held), so the CPU structure can be made exact from the interrupted host registers and the fault given to the guest's handler like one of the interpreter's.
// (The N Z C V flags are not rebuilt: a handler that resumes the very instruction may see old ones; one that unwinds, as Go's panic from a nil dereference does, does not care.)
static uint64_t host_reg_of(const _STRUCT_X86_THREAD_STATE64 *r, int n) {
    uint64_t v;
    switch (n) { case 0: v = r->__rax; break; case 1: v = r->__rcx; break; case 2: v = r->__rdx; break; case 3: v = r->__rbx; break; case 5: v = r->__rbp; break; case 6: v = r->__rsi; break; case 7: v = r->__rdi; break;
                 case 8: v = r->__r8; break; case 9: v = r->__r9; break; case 10: v = r->__r10; break; case 11: v = r->__r11; break; case 12: v = r->__r12; break; case 13: v = r->__r13; break; case 14: v = r->__r14; break; default: return 0; }
    // TBI: arm64 ignores the top byte of a pointer, x86_64 does not - mask it off so tagged guest pointers don't fault on the host.
    return v & 0x00ffffffffffffffull;
}
static bool jit_recover_state(ucontext_t *uc, const JReg *jb, uint64_t *ea) {
    if (!t_cpu || !jb->sites || getenv("REBAR_NO_JIT_RECOVER")) return false;
    uint64_t rip = uc->uc_mcontext->__ss.__rip;
    const JSite *hit = NULL;
    for (uint32_t k = 0; k < jb->nsites; k++) { uint64_t d = (uint64_t)jb->sites[k].at - rip; if ((int64_t)d >= 0 && d <= 8 && (!hit || jb->sites[k].at < hit->at)) hit = &jb->sites[k]; }   // (the instruction starts a few bytes before its ModRM byte)
    if (!hit) return false;
    const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss;
    static const uint8_t host[8] = {RBX, RBP, R12, R13, R14, R10, R11, RDI};
    for (int k = 0; k < 8; k++) {
        if (!hit->reg_of[k]) continue;
        bool pinned = k < g_npin;
        if (!pinned && !(hit->dirty & (1u << k))) continue;
        int g = hit->reg_of[k] - 1; uint64_t v = host_reg_of(r, host[k]);
        if (g == 31) t_cpu->sp = v; else if (g < 31) t_cpu->x[g] = v;
    }
    t_cpu->pc = hit->pc;
    { uint64_t a = host_reg_of(r, hit->base) + (uint64_t)(int64_t)hit->disp; if (hit->idx >= 0) a += host_reg_of(r, hit->idx) << hit->scale; *ea = a; }   // (the address the access used: a general protection fault, as for a non-canonical address, reports none)
    return true;
}
// ---- whole-function compiler: function symbols from the Mach-O symbol tables, and fault recovery for its code
static int jitfn_images_count(void) { return g_nimages; }
static void jitfn_sym_push(uint64_t a) {
    if ((size_t)g_fn_nsyms == (size_t)g_fn_capsyms) {
        size_t nc = g_fn_capsyms ? (size_t)g_fn_capsyms * 2 : 8192;
        g_fn_syms = jgrow(g_fn_syms, (size_t)g_fn_capsyms * sizeof *g_fn_syms, nc * sizeof *g_fn_syms);
        g_fn_capsyms = (int)nc;
    }
    g_fn_syms[g_fn_nsyms++] = a;
}
static void jitfn_scan_symbols(void) {
    g_fn_nsyms = 0;
    for (int i = 0; i < g_nimages; i++) {
        GImage *img = g_images[i];
        if (!img->mh || !img->slice || !img->nsyms || !img->symoff) continue;
        uint64_t text_vm = 0, text_size = 0; int nsect = 0, text_sect = 0;
        const struct load_command *lc = (const void *)(img->mh + 1);
        for (uint32_t k = 0; k < img->mh->ncmds; k++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
            if (lc->cmd != LC_SEGMENT_64) continue;
            const struct segment_command_64 *sg = (const void *)lc;
            if (!strcmp(sg->segname, "__TEXT")) { text_vm = sg->vmaddr; text_size = sg->vmsize; }
            const struct section_64 *sec = (const void *)(sg + 1);
            for (uint32_t j = 0; j < sg->nsects; j++, sec++) {
                nsect++;
                if (!strcmp(sg->segname, "__TEXT") && !strcmp(sec->sectname, "__text")) text_sect = nsect;
            }
        }
        if (!text_sect || !text_size) continue;
        const struct nlist_64 *nl = (const struct nlist_64 *)(img->slice + img->symoff);
        for (uint32_t k = 0; k < img->nsyms; k++) {
            if (nl[k].n_type & N_STAB) continue;
            if ((nl[k].n_type & N_TYPE) != N_SECT || nl[k].n_sect != text_sect) continue;
            if (nl[k].n_value < text_vm || nl[k].n_value >= text_vm + text_size) continue;
            jitfn_sym_push(img->base + (nl[k].n_value - text_vm));
        }
    }
}
static bool jitfn_recover_state(ucontext_t *uc, const FnRegion *fr, uint64_t *ea) {
    if (!t_cpu || !fr->sites || getenv("REBAR_NO_JIT_RECOVER")) return false;
    uint64_t rip = uc->uc_mcontext->__ss.__rip;
    const FnSite *hit = NULL;
    for (int k = 0; k < fr->nsites; k++) { uint64_t d = (uint64_t)fr->sites[k].at - rip; if ((int64_t)d >= 0 && d <= 8 && (!hit || fr->sites[k].at < hit->at)) hit = &fr->sites[k]; }
    if (!hit) return false;
    const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss;
    for (int g = 0; g < 31; g++) if (fr->gmap[g] >= 0) t_cpu->x[g] = host_reg_of(r, fr->gmap[g]);
    const _STRUCT_X86_FLOAT_STATE64 *fs = &uc->uc_mcontext->__fs;
    for (int v = 0; v < 32; v++) if (fr->vmap[v] >= 0) memcpy(&t_cpu->vr[v], (const uint8_t *)&fs->__fpu_xmm0 + (size_t)fr->vmap[v] * 16, 16);
    t_cpu->pc = hit->pc;
    { uint64_t a = host_reg_of(r, hit->base) + (uint64_t)(int64_t)hit->disp; if (hit->idx >= 0) a += host_reg_of(r, hit->idx) << hit->scale; *ea = a; }
    return true;
}
// The same mismatch in guest code (Device Hub's DeviceKit: an outlined copy of a struct with an Optional<existential> field): a field written by the host's runtime as the extra inhabitant
// 2 (= index 1 << 1) is read by arm64 code that expects 0 for "no existential": `cbz x24, empty; ...; mov x8, x24; ldr x16, [x8, #-8]!` loads the value witness table through 2 - 8 and faults at
// 0xfffffffffffffffa. Such a value is empty: the guest continues where the cbz would have gone had the word been zero. Found by decoding the faulting `ldr x16, [xN, #-8]!`, the `mov xN, xM` before
// it and the `cbz xM` before that (all within a few instructions); xM must hold a small number (1..0x1000, a host-encoded extra inhabitant). REBAR_NO_XI_GUARD=1 turns it off.
static bool guest_xi_cbz_recover(CPU *c, uint64_t ea) {
    if (!c || (ea >= 0x1000ull && ea < 0xffffffffffffff00ull)) return false;
    const uint32_t *pc = (const uint32_t *)c->pc; uint32_t i = pc[0];
    bool is_pre = (i & 0xffe00c1f) == 0xf8400c10 && ((i >> 12) & 0x1ff) == 0x1f8;   // ldr x16, [xN, #-8]!
    bool is_ldur = (i & 0xffe00c00) == 0xf8400000 && ((i >> 12) & 0x1ff) == 0x1f8;  // ldur xR, [xN, #-8]
    if (!is_pre && !is_ldur) return false;
    int n = (i >> 5) & 31, m = n, mov_at = 0;
    if (is_ldur && (pc[-1] & 0xffc003e0) == 0xf9400000 && ((pc[-1] >> 10) & 0xfff) == 3 && (int)(pc[-1] & 31) == n) {
        // frameless destroy of an existential without PAC: `ldr xN, [x0, #0x18]; ldur xR, [xN, #-8]`
        uint32_t pv = pc[-2];
        if ((pv == 0xd65f0fff || pv == 0xd65f03c0 || (pv & 0xfc000000) == 0x14000000) && c->x[n] != 0 && c->x[n] <= 0x1000) {
            static int cnt; if (cnt++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[destroy of an existential holding the extra inhabitant %llx skipped]\n", (unsigned long long)c->x[n]);
            c->pc = c->x[30]; return true;
        }
    }
    if (is_ldur && (pc[1] & 0xffc00000) == 0x39400000 && ((pc[1] >> 10) & 0xfff) == 0x52
        && (pc[2] & 0xfff80000) == 0x37080000 && c->x[n] != 0 && c->x[n] <= 0x1000) {
        // assignWithCopy of two empty existentials holding the same host extra inhabitant (e.g. 2):
        // jump to the function epilogue (`ldp x29, x30, [sp, #imm] ... ret`) and return.
        for (int k = 4; k <= 48; k++) {
            if (pc[k] == 0xd65f03c0) {
                for (int j = k - 1; j >= k - 8 && j > 0; j--) {
                    if ((pc[j] & 0xffc07fff) == 0xa9407bfd) {
                        static int cnt; if (cnt++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[assign of an existential holding the extra inhabitant %llx skipped, epilogue %llx]\n", (unsigned long long)c->x[n], (unsigned long long)(pc + j));
                        c->pc = (uint64_t)(pc + j); return true;
                    }
                }
                break;
            }
        }
    }
    uint64_t xv = (c->x[n] != 0 && c->x[n] <= 0x1000) ? c->x[n] : (ea + 8);
    if (is_ldur && xv != 0 && xv <= 0x1000) {
        // assignWithCopy of mismatched existentials where one holds a host extra inhabitant (e.g. 2):
        // pair of `ldur xA, [xB, #-8]; ldur xC, [xD, #-8]` followed by `ldr wE, [xC, #0x50]`.
        bool pair_next = (pc[1] & 0xffe00c00) == 0xf8400000 && ((pc[1] >> 12) & 0x1ff) == 0x1f8;
        bool pair_prev = (pc[-1] & 0xffe00c00) == 0xf8400000 && ((pc[-1] >> 12) & 0x1ff) == 0x1f8;
        if (pair_next || pair_prev) {
            for (int k = 4; k <= 64; k++) {
                if (pc[k] == 0xd65f03c0) {
                    for (int j = k - 1; j >= k - 8 && j > 0; j--) {
                        if ((pc[j] & 0xffc07fff) == 0xa9407bfd) {
                            static int cnt; if (cnt++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[assign-pair of an existential holding the extra inhabitant %llx skipped, epilogue %llx]\n", (unsigned long long)xv, (unsigned long long)(pc + j));
                            c->pc = (uint64_t)(pc + j); return true;
                        }
                    }
                    break;
                }
            }
        }
    }
    if (is_ldur && (pc[-1] == 0xd65f03c0 || pc[-1] == 0xd65f0fff)
        && (pc[1] & 0xffc00000) == 0xb9400000 && ((pc[1] >> 10) & 0xfff) == 0x14
        && (pc[2] & 0xfff80000) == 0x36880000 && c->x[n] != 0 && c->x[n] <= 0x1000) {
        // frameless __swift_project_boxed_opaque_existential_1: empty existential.
        // If caller checked `cbz xM, empty` right before `bl`, jump straight to `empty`.
        const uint32_t *lr = (const uint32_t *)c->x[30];
        if (lr > (const uint32_t *)0x100000000ULL) {
            for (int k = 2; k <= 8; k++) {
                uint32_t j = lr[-k];
                if ((j & 0xff000000) == 0xb4000000) {
                    int mr = j & 31;
                    if (c->x[mr] == c->x[n]) {
                        int64_t off = (int64_t)(int32_t)((j >> 5) & 0x7ffff); if (off & 0x40000) off -= 0x80000;
                        c->pc = (uint64_t)(lr - k) + off * 4;
                        static int cnt; if (cnt++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[project of an existential holding the extra inhabitant %llx taken as empty, continuing at %llx]\n", (unsigned long long)c->x[n], (unsigned long long)c->pc);
                        return true;
                    }
                }
                if ((j & 0xfc000000) == 0x14000000 || (j & 0xfffffc1f) == 0xd65f0000) break;
            }
        }
        static int cnt; if (cnt++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[project of an existential holding the extra inhabitant %llx skipped]\n", (unsigned long long)c->x[n]);
        c->pc = c->x[30]; return true;
    }
    if (n == 17 && (pc[-1] & 0xffe0ffff) == 0xaa0003f1 && (pc[-2] & 0xffc003e0) == 0xf9400000 && ((pc[-2] >> 10) & 0xfff) == 3 && (int)(pc[-2] & 31) == (int)((pc[-1] >> 16) & 31)) {
        // a frameless destroy of an existential (outlined `ldr x1, [x0, #0x18]; mov x17, x1; ldr x16, [x17, #-8]!` that begins the function: the instruction before it ends the previous function):
        // an empty existential has nothing to destroy: return to the caller
        uint32_t pv = pc[-3];
        if ((pv == 0xd65f0fff || pv == 0xd65f03c0 || (pv & 0xfc000000) == 0x14000000) && c->x[(pc[-1] >> 16) & 31] != 0 && c->x[(pc[-1] >> 16) & 31] <= 0x1000) {
            static int cnt; if (cnt++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[destroy of an existential holding the extra inhabitant %llx skipped]\n", (unsigned long long)c->x[(pc[-1] >> 16) & 31]);
            c->pc = c->x[30]; return true;
        }
    }
    for (int k = 1; k <= 4; k++) { uint32_t j = pc[-k]; if ((j & 0xffe0ffe0) == 0xaa0003e0 && (int)(j & 31) == n) { m = (j >> 16) & 31; mov_at = k; break; } }
    if (m == 31) return false;
    for (int k = mov_at + 1; k <= mov_at + 10; k++) {
        uint32_t j = pc[-k];
        if ((j & 0xff000000) == 0xb4000000 && (int)(j & 31) == m) {   // cbz xM, target
            uint64_t v = c->x[m]; if (v == 0 || v > 0x1000) return false;
            int64_t off = (int64_t)(int32_t)((j >> 5) & 0x7ffff); if (off & 0x40000) off -= 0x80000;
            c->pc = (uint64_t)(pc - k) + off * 4;
            static int cnt; if (cnt++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[an existential holding the extra inhabitant %llx taken as empty, continuing at %llx]\n", (unsigned long long)v, (unsigned long long)c->pc);
            return true;
        }
        if ((j & 0xff000000) == 0xb5000000 || (j & 0xfc000000) == 0x14000000 || (j & 0xfffffc1f) == 0xd65f0000) return false;   // a cbnz, a branch or a return: not the straight-line shape
    }
    return false;
}
static void dump_abort_stack(uint64_t sp) {
    uint64_t base = sp & ~0xfffull; unsigned char buf[0x1000]; int printed = 0;
    fprintf(stderr, "[abortstack sp=%llx]\n", (unsigned long long)sp);
    for (int page = 0; page < 8; page++) {
        uint64_t a = base + (uint64_t)page * 0x1000; mach_vm_size_t got = 0;
        if (mach_vm_read_overwrite(mach_task_self(), a, 0x1000, (mach_vm_address_t)buf, &got) != KERN_SUCCESS || got < 0x1000) { fprintf(stderr, "[abortstack page %d unreadable]\n", page); break; }
        for (int i = 0; i < 0x1000; ) { if (buf[i] >= 32 && buf[i] < 127) { int j = i; while (j < 0x1000 && buf[j] >= 32 && buf[j] < 127) j++; if (j - i >= 16 && printed < 100) { char s[200]; int l = j - i; if (l > 180) l = 180; memcpy(s, buf + i, l); s[l] = 0; fprintf(stderr, "[abortstk %llx] %.180s\n", (unsigned long long)a + i, s); printed++; } i = j; } else i++; }
        for (int q = 0; q + 8 <= 0x1000; q += 8) {
            uint64_t p; memcpy(&p, buf + q, 8); if (p < 0x10000 || p > 0x7fffffffffffULL) continue;
            unsigned char t[256]; mach_vm_size_t tg = 0;
            if (mach_vm_read_overwrite(mach_task_self(), p, sizeof t - 1, (mach_vm_address_t)t, &tg) == KERN_SUCCESS && tg > 20) {
                t[tg < 255 ? tg : 255] = 0; int ok = 1, letters = 0;
                for (int k = 0; k < 60 && t[k]; k++) { if (t[k] < 32 || t[k] >= 127) { ok = 0; break; } if ((t[k] | 32) >= 'a' && (t[k] | 32) <= 'z') letters++; }
                if (ok && letters >= 8 && printed < 120) { fprintf(stderr, "[abortptr @%llx from %llx] %.180s\n", (unsigned long long)p, (unsigned long long)(a + q), (const char *)t); printed++;
                    const char *ob = strstr((const char *)t, "object 0x"); if (ob && strstr((const char *)t, "freed")) { uint64_t op = strtoull(ob + 9, NULL, 16); uint64_t ow[8] = {0}; mach_vm_size_t og = 0; if (mach_vm_read_overwrite(mach_task_self(), op, sizeof ow, (mach_vm_address_t)ow, &og) == KERN_SUCCESS) { fprintf(stderr, "  BADOBJ %llx words:", (unsigned long long)op); for (int k = 0; k < 8; k++) fprintf(stderr, " %llx", (unsigned long long)ow[k]); Dl_info odi; if (ow[0] > 0x10000 && dladdr((void *)(ow[0] & 0x7ffffffffff8ULL), &odi) && odi.dli_sname) fprintf(stderr, " isa_sym=%s", odi.dli_sname); fprintf(stderr, "\n"); } } }
            }
        }
    }
}
static uint64_t kp_rd8(uint64_t a) { uint64_t v = 0; mach_vm_size_t g = 0; if (a > 0x1000 && mach_vm_read_overwrite(mach_task_self(), a, 8, (mach_vm_address_t)&v, &g) == KERN_SUCCESS && g == 8) return v; return 0; }
static uint64_t g_sg_fast, g_sg_slow, g_sg_xi, g_sg_vwt, g_sg_xeq, g_sg_xrel, g_sg_hcjb, g_sg_tbi, g_sg_mach, g_sg_gsig, g_sg_fastblk;
static void segv_stats_print(void) {
    fprintf(stderr, "[segvstats] fast=%llu (blk %llu) slow=%llu xi=%llu vwt=%llu xeq=%llu xrel=%llu hcjb=%llu tbi=%llu mach=%llu gsig=%llu\n",
        (unsigned long long)g_sg_fast, (unsigned long long)g_sg_fastblk, (unsigned long long)g_sg_slow, (unsigned long long)g_sg_xi, (unsigned long long)g_sg_vwt,
        (unsigned long long)g_sg_xeq, (unsigned long long)g_sg_xrel, (unsigned long long)g_sg_hcjb, (unsigned long long)g_sg_tbi, (unsigned long long)g_sg_mach, (unsigned long long)g_sg_gsig);
}
static void ftrace_dump(ucontext_t *uc, uint64_t rip) {
    static const char *fs_ = (const char *)1; static uint64_t ft_ = 0; static int shown_;
    if (fs_ == (const char *)1) { fs_ = getenv("REBAR_TRACE_FAULTSYM"); const char *ft = getenv("REBAR_TRACE_FAULTTGT"); ft_ = ft ? strtoull(ft, NULL, 16) : 0; if (fs_ && !*fs_) fs_ = NULL; }
    if ((!fs_ && !ft_) || shown_ >= 6) return;
    const _STRUCT_X86_THREAD_STATE64 *r_ = &uc->uc_mcontext->__ss; uint64_t ra_ = *(const uint64_t *)r_->__rsp;
    int hit = ft_ ? (rip == ft_) : 0; Dl_info di_; const char *sn_ = "?"; memset(&di_, 0, sizeof di_);
    if (!hit) { if (dladdr((void *)ra_, &di_) && di_.dli_sname) { sn_ = di_.dli_sname; if (fs_ && strstr(sn_, fs_)) hit = 1; } }
    if (!hit) return; shown_++;
    fprintf(stderr, "[ftrace #%d] tgt=%llx ra=%llx %s+0x%llx thr=%llx\n  rax=%llx rbx=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx rbp=%llx rsp=%llx r8=%llx r9=%llx r10=%llx r11=%llx r12=%llx r13=%llx r14=%llx r15=%llx\n  stk:",
            shown_, (unsigned long long)rip, (unsigned long long)ra_, sn_, di_.dli_saddr ? (unsigned long long)(ra_ - (uint64_t)di_.dli_saddr) : 0ull, (unsigned long long)((uintptr_t)pthread_self() & 0xffff),
            (unsigned long long)r_->__rax, (unsigned long long)r_->__rbx, (unsigned long long)r_->__rcx, (unsigned long long)r_->__rdx, (unsigned long long)r_->__rsi, (unsigned long long)r_->__rdi, (unsigned long long)r_->__rbp, (unsigned long long)r_->__rsp,
            (unsigned long long)r_->__r8, (unsigned long long)r_->__r9, (unsigned long long)r_->__r10, (unsigned long long)r_->__r11, (unsigned long long)r_->__r12, (unsigned long long)r_->__r13, (unsigned long long)r_->__r14, (unsigned long long)r_->__r15);
    for (int k_ = 0; k_ < 8; k_++) fprintf(stderr, " %llx", (unsigned long long)((uint64_t *)r_->__rsp)[k_]);
    fprintf(stderr, "\n");
    for (int k_ = 1; k_ < 8; k_++) { uint64_t w_ = ((uint64_t *)r_->__rsp)[k_]; if (w_ >= 0x7ff000000000ull && w_ < 0x800000000000ull) { Dl_info d_; if (dladdr((void *)w_, &d_) && d_.dli_sname) fprintf(stderr, "  stk%d %llx %s+0x%llx (%s)\n", k_, (unsigned long long)w_, d_.dli_sname, d_.dli_saddr ? (unsigned long long)(w_ - (uint64_t)d_.dli_saddr) : 0ull, d_.dli_fname ? strrchr(d_.dli_fname, '/') + 1 : "?"); } }
    uint64_t ptrs_[2] = {r_->__r13, r_->__rsi};
    for (int q_ = 0; q_ < 2; q_++) { uint64_t p_ = ptrs_[q_]; if (p_ < 0x10000) continue; fprintf(stderr, q_ ? "  rsimem:" : "  r13mem:"); for (int k_ = 0; k_ < 12; k_++) { uint64_t v_ = 0; mach_vm_size_t gg_ = 0; if (mach_vm_read_overwrite(mach_task_self(), p_ + (uint64_t)k_ * 8, 8, (mach_vm_address_t)&v_, &gg_) == KERN_SUCCESS) fprintf(stderr, " %llx", (unsigned long long)v_); else fprintf(stderr, " ?"); } fprintf(stderr, "\n"); }
}
static bool rip_exec_fault(ucontext_t *uc, uint64_t rip) {
    if (rip - g_stub_base < g_stub_size) {  // host code jumped to an imported symbol's stub
        int idx = (int)((rip - g_stub_base) / 16);
        if (idx >= 2 && idx < g_nstubs && g_stubs[idx].host && !g_stubs[idx].handler) {
            uc->uc_mcontext->__ss.__rip = (uint64_t)g_stubs[idx].host;  // arguments are already x86
            return true;
        }
        uc->uc_mcontext->__ss.__r11 = rip;
        uc->uc_mcontext->__ss.__rip = (uint64_t)rebar_guest_entry;
        return true;
    }
        if (rip - g_guest_lo < g_guest_size || guest_owned_code(rip)) {  // host code jumped to a guest function
        { static int eb = -1; static uint64_t eba; if (eb < 0) { const char *w = getenv("REBAR_EXEC_BT"); eb = w ? 1 : 0; eba = w ? strtoull(w, NULL, 16) : 0; }
          if (eb && (eba == 0 || rip == eba)) { uint64_t c_ = uc->uc_mcontext->__ss.__rdi, w_[4] = {0}; if (c_ > 0x10000 && !(c_ & 7)) { mach_vm_size_t g_ = 0; mach_vm_read_overwrite(mach_task_self(), c_, sizeof w_, (mach_vm_address_t)w_, &g_); } bool isblk = (w_[2] == rip && (w_[1] & 0x40000000ull));
            static uint64_t n; if (!isblk && (n++ % 250000ull) == 0) { uint64_t ra = *(uint64_t *)uc->uc_mcontext->__ss.__rsp; Dl_info di; dladdr((void *)ra, &di); fprintf(stderr, "[execbt] rip=%llx ra=%llx %s+0x%llx (%s) rdi=%llx rsi=%llx w=%llx %llx %llx %llx\n", (unsigned long long)rip, (unsigned long long)ra, di.dli_sname ? di.dli_sname : "?", di.dli_saddr ? (unsigned long long)((char *)ra - (char *)di.dli_saddr) : 0ull, di.dli_fname ? strrchr(di.dli_fname, '/') + 1 : "?", (unsigned long long)c_, (unsigned long long)uc->uc_mcontext->__ss.__rsi, (unsigned long long)w_[0], (unsigned long long)w_[1], (unsigned long long)w_[2], (unsigned long long)w_[3]); } } }
        if (t_async_jb && *(uint64_t *)uc->uc_mcontext->__ss.__rsp == (uint64_t)rebar_hc_after_call_addr()) {   // a tail jump out of the async host function the stub called
            { const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss; t_tail_regs[0] = r->__rdi; t_tail_regs[1] = r->__rsi; t_tail_regs[2] = r->__rdx; t_tail_regs[3] = r->__rcx; t_tail_regs[4] = r->__r8; t_tail_regs[5] = r->__r9; t_tail_regs[6] = r->__r12; t_tail_regs[7] = r->__r13; }
            if (__builtin_expect(g_task_watch, 0) && (uc->uc_mcontext->__ss.__r14 == g_watch_async || uc->uc_mcontext->__ss.__rdi == g_watch_ctx)) { int ns_ = __atomic_add_fetch(&g_tg_sig, 1, __ATOMIC_RELAXED); if (ns_ <= 600) { char tb_[300]; int tbn_ = snprintf(tb_, sizeof tb_, "[asynctail #%d thr=%llx] rip=%llx rdi=%llx rsi=%llx rdx=%llx r12=%llx r13=%llx r14=%llx\n", ns_, (unsigned long long)((uintptr_t)pthread_self() & 0xffff), (unsigned long long)rip, (unsigned long long)uc->uc_mcontext->__ss.__rdi, (unsigned long long)uc->uc_mcontext->__ss.__rsi, (unsigned long long)uc->uc_mcontext->__ss.__rdx, (unsigned long long)uc->uc_mcontext->__ss.__r12, (unsigned long long)uc->uc_mcontext->__ss.__r13, (unsigned long long)uc->uc_mcontext->__ss.__r14); write(2, tb_, (size_t)tbn_); } }
            uc->uc_mcontext->__ss.__rdi = rip; uc->uc_mcontext->__ss.__rsi = uc->uc_mcontext->__ss.__r14;
            uc->uc_mcontext->__ss.__rip = (uint64_t)rebar_tail_to_guest;
            return true;
        }
        { uint64_t ra = *(uint64_t *)uc->uc_mcontext->__ss.__rsp; if (g_sigtramp_ra && ra - (g_sigtramp_ra - 0x80) < 0x100) t_sig_entry = (int)uc->uc_mcontext->__ss.__rdi; }   // called by the host's signal trampoline: a signal handler
        { static int chk = -1; if (chk < 0) chk = rebar_env_on("REBAR_CHECK_ALIGN");
          if (chk && (uc->uc_mcontext->__ss.__rsp & 15) != 8) { static int n; if (n++ < 8) { uint64_t ra = *(uint64_t *)uc->uc_mcontext->__ss.__rsp; Dl_info di; const char *nm = dladdr((void *)ra, &di) && di.dli_sname ? di.dli_sname : "?";
            char b[300]; int k = snprintf(b, sizeof b, "[align] host jumped to guest %llx with rsp %llx (mod 16 = %d); return address %llx in %s\n", (unsigned long long)rip, (unsigned long long)uc->uc_mcontext->__ss.__rsp, (int)(uc->uc_mcontext->__ss.__rsp & 15), (unsigned long long)ra, nm); write(2, b, k); } } }
        { uint64_t ra0 = *(uint64_t *)uc->uc_mcontext->__ss.__rsp; uc->uc_mcontext->__ss.__r10 = 0;
          // only a host caller inside libswift_Concurrency matters here: its address range is found once (again when more images were loaded and it was not there yet), and the four bytes
          // at the return address are then read directly (a mach_vm_read_overwrite per fault cost more than the rest of the handler: 500000 faults opening a project)
          static int noasync = -1; if (noasync < 0) noasync = rebar_env_on("REBAR_NO_ASYNC_RET");
          static uint64_t conc_lo, conc_hi; static uint32_t conc_n;
          if (!noasync) {
              uint32_t nimg = _dyld_image_count();
              if (!conc_hi && nimg != conc_n) { conc_n = nimg; for (uint32_t k = 0; k < nimg; k++) { const char *pn = _dyld_get_image_name(k); if (pn && strstr(pn, "libswift_Concurrency")) { const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(k); unsigned long sz = 0; if (mh && getsegmentdata(mh, "__TEXT", &sz)) { conc_lo = (uint64_t)mh; conc_hi = conc_lo + sz; } break; } } }
              if (ra0 - conc_lo < conc_hi - conc_lo && *(uint32_t *)ra0 == 0x08ec8348u) { uc->uc_mcontext->__ss.__r10 = 0x5ca1ab1e5ca1ab1eull; if (rebar_env_on("REBAR_TRACE_ASYNC")) { Dl_info di; const char *nm = dladdr((void *)ra0, &di) && di.dli_sname ? di.dli_sname : "?"; char b[240]; int k = snprintf(b, sizeof b, "[async return] guest %llx called from %llx in %s\n", (unsigned long long)rip, (unsigned long long)ra0, nm); write(2, b, k); } }   // 48 83 ec 08 = subq $8,%rsp
          } }
        if (__builtin_expect(g_task_watch, 0) && (uc->uc_mcontext->__ss.__r14 == g_watch_async || uc->uc_mcontext->__ss.__rdi == g_watch_ctx)) { int ns_ = __atomic_add_fetch(&g_tg_sig, 1, __ATOMIC_RELAXED); if (ns_ <= 600) { char tb_[300]; int tbn_ = snprintf(tb_, sizeof tb_, "[sigjmp #%d thr=%llx] rip=%llx ra=%llx rdi=%llx rsi=%llx r14=%llx r12=%llx r10=%llx rsp=%llx\n", ns_, (unsigned long long)((uintptr_t)pthread_self() & 0xffff), (unsigned long long)rip, (unsigned long long)(*(uint64_t *)uc->uc_mcontext->__ss.__rsp), (unsigned long long)uc->uc_mcontext->__ss.__rdi, (unsigned long long)uc->uc_mcontext->__ss.__rsi, (unsigned long long)uc->uc_mcontext->__ss.__r14, (unsigned long long)uc->uc_mcontext->__ss.__r12, (unsigned long long)uc->uc_mcontext->__ss.__r10, (unsigned long long)uc->uc_mcontext->__ss.__rsp); write(2, tb_, (size_t)tbn_); } }
        { static uint64_t g_block_ra;   // libdispatch calls block->invoke: thunk the block's invoke pointer so later calls skip the signal
          uint64_t ra_ = *(uint64_t *)uc->uc_mcontext->__ss.__rsp;
          if (g_block_ra ? ra_ == g_block_ra : uc->uc_mcontext->__ss.__rsi == rip) {
              uint64_t ctxt = uc->uc_mcontext->__ss.__rdi;
              if (ctxt > 0x10000 && !(ctxt & 7)) {
                  uint64_t w_[2]; mach_vm_size_t g_ = 0;
                  if (mach_vm_read_overwrite(mach_task_self(), ctxt + 8, 16, (mach_vm_address_t)w_, &g_) == KERN_SUCCESS && g_ == 16 &&
                      w_[1] == rip && (w_[0] & 0x40000000ull)) {
                      uint64_t th_ = imp_wrap(rip);
                      if (th_ && th_ != rip && mach_vm_write(mach_task_self(), ctxt + 16, (pointer_t)&th_, 8) == KERN_SUCCESS) { if (!g_block_ra) g_block_ra = ra_; g_sg_fastblk++; uc->uc_mcontext->__ss.__rip = th_; return true; }
                  }
              }
          } }
        if (__builtin_expect(g_dbg_any, 0)) ftrace_dump(uc, rip);
        uc->uc_mcontext->__ss.__r11 = rip;
        uc->uc_mcontext->__ss.__rip = (uint64_t)rebar_guest_entry;
        fpt_on_fault(rip, *(const uint64_t *)uc->uc_mcontext->__ss.__rsp);
        if (g_entry_stats) {
            ent_count(rip, *(uint64_t *)uc->uc_mcontext->__ss.__rsp, uc->uc_mcontext->__ss.__rdi);
            static uint64_t want; static int shown; if (!want) { const char *w = getenv("REBAR_ENTRYSTATS_BT"); want = w ? strtoull(w, NULL, 16) : 1; }
            if (rip == want && shown < 6) {   // a few host stacks into that guest function (frame pointers)
                shown++;
                char buf[2000]; int n = snprintf(buf, sizeof buf, "ENTRY %llx rdi=%llx rsi=%llx sel=%s:", (unsigned long long)rip, (unsigned long long)uc->uc_mcontext->__ss.__rdi, (unsigned long long)uc->uc_mcontext->__ss.__rsi, sel_getName((SEL)uc->uc_mcontext->__ss.__rsi));
                uint64_t *fp = (uint64_t *)uc->uc_mcontext->__ss.__rbp; uint64_t ra = *(uint64_t *)uc->uc_mcontext->__ss.__rsp;
                for (int k = 0; k < 10 && n < 1800; k++) {
                    Dl_info di; const char *nm = dladdr((void *)ra, &di) && di.dli_sname ? di.dli_sname : "?";
                    n += snprintf(buf + n, sizeof buf - n, " <- %s", nm);
                    if (!fp || (uint64_t)fp < 0x10000) break;
                    ra = fp[1]; fp = (uint64_t *)fp[0];
                }
                buf[n++] = 10; write(2, buf, n);
            }
        }
        return true;
    }
    return false;
}
static void on_segv(int sig, siginfo_t *si, void *ctx) {
    if (t_diag_guard) { write(2, "[diag fault]\n", 13); _exit(99); }
    ucontext_t *uc = ctx;
    if (sig == SIGTRAP && on_segv_probe(uc)) return;
    { uint64_t rt_ = (uint64_t)uc->uc_mcontext->__ss.__rip;
      if ((sig == SIGSEGV || sig == SIGBUS) && (uint64_t)si->si_addr == rt_ && !t_hcjb && (rt_ - g_guest_lo < g_guest_size || rt_ - g_stub_base < g_stub_size)) {
          if (!t_altstack) ensure_altstack();
          if (rip_exec_fault(uc, rt_)) { g_sg_fast++; return; }
      } }
    g_sg_slow++;
    { static int dsa = -1; if (dsa < 0) dsa = rebar_env_on("REBAR_DUMP_ABORT_STK"); if (dsa && (sig == SIGABRT || sig == SIGILL)) dump_abort_stack(uc->uc_mcontext->__ss.__rsp); }
    { static int dbg2 = -1; if (dbg2 < 0) dbg2 = rebar_env_on("REBAR_TRACE_ONSEGV"); if (dbg2) { char bb[150]; int nn = snprintf(bb, sizeof bb, "[on_segv sig=%d rip=%llx si_addr=%p thr=%p onstk=%d]\n", sig, (unsigned long long)uc->uc_mcontext->__ss.__rip, si->si_addr, (void *)pthread_self(), uc->uc_onstack); write(2, bb, nn); } }
    {   // A guarded host call (h_swift_dynamicCast) may fault because host runtime code called a guest function (e.g. a value-witness callback when unboxing AnyHashable):
        // that is a host->guest call, not a failure: let the exec-fault redirect below enter the guest function and return to the host caller.
        uint64_t rip0 = (uint64_t)uc->uc_mcontext->__ss.__rip;
        bool jump_to_guest = t_dc_cb && (uint64_t)si->si_addr == rip0 && (rip0 - g_guest_lo < g_guest_size || guest_owned_code(rip0) || rip0 - g_stub_base < g_stub_size);
        { static int tj = -1; if (tj < 0) tj = rebar_env_on("REBAR_TRACE_JUMP"); if (tj && t_hcjb) fprintf(stderr, "[seg] tid=%p sig=%d cb=%d rip=%llx addr=%p ing=%d owned=%d stub=%d -> jump=%d\n", (void *)pthread_self(), sig, (int)t_dc_cb, (unsigned long long)rip0, si->si_addr, (int)(rip0 - g_guest_lo < g_guest_size), (int)guest_owned_code(rip0), (int)(rip0 - g_stub_base < g_stub_size), (int)jump_to_guest); }
        if (t_hcjb && (sig == SIGSEGV || sig == SIGBUS) && !jump_to_guest) { if (rebar_env_on("REBAR_TRACE_ONSEGV")) write(2, "[on_segv: t_hcjb recovery]\n", 27); { static int th = -1; if (th < 0) th = rebar_env_on("REBAR_TRACE_HCJB"); if (th) { const _STRUCT_X86_THREAD_STATE64 *r_ = &uc->uc_mcontext->__ss; uint64_t ra_=0; mach_vm_size_t gg=0; mach_vm_read_overwrite(mach_task_self(), r_->__rsp, 8, (mach_vm_address_t)&ra_, &gg); fprintf(stderr, "[hcjb] rip=%llx addr=%p rsp=%llx ra=%llx rdi=%llx rsi=%llx rdx=%llx rcx=%llx r8=%llx r9=%llx rax=%llx rbx=%llx r12=%llx r13=%llx r14=%llx r15=%llx\n", (unsigned long long)r_->__rip, si->si_addr, (unsigned long long)r_->__rsp, (unsigned long long)ra_, (unsigned long long)r_->__rdi, (unsigned long long)r_->__rsi, (unsigned long long)r_->__rdx, (unsigned long long)r_->__rcx, (unsigned long long)r_->__r8, (unsigned long long)r_->__r9, (unsigned long long)r_->__rax, (unsigned long long)r_->__rbx, (unsigned long long)r_->__r12, (unsigned long long)r_->__r13, (unsigned long long)r_->__r14, (unsigned long long)r_->__r15); } } { g_sg_hcjb++; jmp_buf *jb = t_hcjb; t_hcjb = NULL; rebar_clear_ss_onstack(); _longjmp(*jb, 1); } } }   // a guarded host call faulted: recover (h_swift_dynamicCast)
    { static int xg = -1; if (xg < 0) xg = !rebar_env_on("REBAR_NO_XI_GUARD"); if (xg && sig == SIGSEGV && (uint64_t)si->si_addr >= 0xffffffffffffff00ull && (skip_vwt_call_on_xi(uc) || unwind_out_of_xi_destroy(uc))) { g_sg_vwt++; return; } }
    {   // a host Swift witness dereferencing an arm64-encoded extra inhabitant (thread-local index i: arm64 1, x86_64 2): both operands are the same
        // extra inhabitant, so an equality comparison is true (SwiftUI layout comparing the dead payload of two nil Optionals; Text's Array field is 1).
        static int xeq = -1; if (xeq < 0) xeq = !rebar_env_on("REBAR_NO_XI_EQ_GUARD");
        _STRUCT_X86_THREAD_STATE64 *r_ = &uc->uc_mcontext->__ss;
        if (xeq && (sig == SIGSEGV || sig == SIGBUS) && (uint64_t)si->si_addr > 0 && (uint64_t)si->si_addr < 0x1000 && r_->__rdi > 0 && r_->__rdi <= 0x1000 && r_->__rdi == r_->__rsi && (r_->__rip >> 40) == 0x7f) {
            unw_context_t ctx_; unw_cursor_t cur_; memset(&ctx_, 0, sizeof ctx_); memcpy(&ctx_, &uc->uc_mcontext->__ss, sizeof(uc->uc_mcontext->__ss));
            if (unw_init_local(&cur_, &ctx_) == 0 && unw_step(&cur_) > 0) {
                unw_word_t ip_, sp_, bp_, bx_, r12_, r13_, r14_, r15_;
                unw_get_reg(&cur_, UNW_REG_IP, &ip_); unw_get_reg(&cur_, UNW_REG_SP, &sp_); unw_get_reg(&cur_, UNW_X86_64_RBP, &bp_); unw_get_reg(&cur_, UNW_X86_64_RBX, &bx_);
                unw_get_reg(&cur_, UNW_X86_64_R12, &r12_); unw_get_reg(&cur_, UNW_X86_64_R13, &r13_); unw_get_reg(&cur_, UNW_X86_64_R14, &r14_); unw_get_reg(&cur_, UNW_X86_64_R15, &r15_);
                r_->__rip = ip_; r_->__rsp = sp_; r_->__rbp = bp_; r_->__rbx = bx_; r_->__r12 = r12_; r_->__r13 = r13_; r_->__r14 = r14_; r_->__r15 = r15_; r_->__rax = 1; g_sg_xeq++;
                static int n_; if (n_++ < 3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[host Swift witness compared extra inhabitant %llx == %llx as equal, continuing at %llx]\n", (unsigned long long)r_->__rdi, (unsigned long long)r_->__rsi, (unsigned long long)ip_);
                return;
            }
        }
    }
    {   // host swift_release/retain dereferencing an arm64 extra inhabitant (rdi=1 etc.): the value is not a
        // real object, so the release/retain is a no-op.  Unwind one frame back to the caller (rax=0 for release;
        // a retain of an extra inhabitant is meaningless and the caller must not deref the result).
        static int xrel = -1; if (xrel < 0) xrel = !rebar_env_on("REBAR_NO_XI_REL_GUARD");
        _STRUCT_X86_THREAD_STATE64 *r__ = &uc->uc_mcontext->__ss;
        { static void *sret_a, *srel_a; if (!sret_a) { sret_a = dlsym(RTLD_DEFAULT, "swift_retain"); srel_a = dlsym(RTLD_DEFAULT, "swift_release"); }
          uint64_t rip__ = r__->__rip;
          int in_rc = (sret_a && rip__ >= (uint64_t)sret_a && rip__ < (uint64_t)sret_a + 0x80) ||
                      (srel_a && rip__ >= (uint64_t)srel_a && rip__ < (uint64_t)srel_a + 0x80);
          int small_xi = (uint64_t)si->si_addr > 0 && (uint64_t)si->si_addr < 0x1000 && r__->__rdi > 0 && r__->__rdi <= 0x1000 && ((uint64_t)si->si_addr - r__->__rdi) <= 0x10;
          int big_xi = in_rc && r__->__rdi >= 0x0000800000000000ull && ((uint64_t)si->si_addr == 0 || (uint64_t)si->si_addr == r__->__rdi + 8);
          if (xrel && (sig == SIGSEGV || sig == SIGBUS) && (rip__ >> 40) == 0x7f && (small_xi || big_xi)) {
                unw_context_t ctx_; unw_cursor_t cur_; memset(&ctx_,0,sizeof ctx_); memcpy(&ctx_,&uc->uc_mcontext->__ss,sizeof(uc->uc_mcontext->__ss));
                if (unw_init_local(&cur_,&ctx_)==0 && unw_step(&cur_)>0) {
                    unw_word_t ip_,sp_,bp_,bx_,r12_,r13_,r14_,r15_;
                    unw_get_reg(&cur_,UNW_REG_IP,&ip_); unw_get_reg(&cur_,UNW_REG_SP,&sp_); unw_get_reg(&cur_,UNW_X86_64_RBP,&bp_); unw_get_reg(&cur_,UNW_X86_64_RBX,&bx_);
                    unw_get_reg(&cur_,UNW_X86_64_R12,&r12_); unw_get_reg(&cur_,UNW_X86_64_R13,&r13_); unw_get_reg(&cur_,UNW_X86_64_R14,&r14_); unw_get_reg(&cur_,UNW_X86_64_R15,&r15_);
                    r__->__rip=ip_; r__->__rsp=sp_; r__->__rbp=bp_; r__->__rbx=bx_; r__->__r12=r12_; r__->__r13=r13_; r__->__r14=r14_; r__->__r15=r15_; r__->__rax=0; g_sg_xrel++;
                    static int nr_; if (nr_++<3 && getenv("REBAR_TRACE_SIGNALS")) fprintf(stderr,"[host Swift release/retain of non-object %llx skipped]\n",(unsigned long long)r__->__rdi);
                    return;
                }
            }
          }
        }
    { static int pg = -1; if (pg < 0) pg = rebar_env_on("REBAR_POOL_GUARD"); if (pg && sig == SIGSEGV && (uint64_t)si->si_addr == 0 && unwind_out_of_pool_pop(uc)) return; }   // (getenv is a linear scan of the environment under a lock: not on every fault)
    if ((sig == SIGSEGV || sig == SIGBUS) && rebar_env_on("REBAR_EARLY_MEM") && (uint64_t)si->si_addr < 0x1000) {
        const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss;
        uint64_t a = r->__rdi; mach_vm_size_t got = 0; uint64_t w[8] = {0};
        char eb[400]; int en = snprintf(eb, sizeof eb, "[early] rip=%llx addr=%p rdi=%llx rsi=%llx rax=%llx rdx=%llx\n", (unsigned long long)r->__rip, si->si_addr, (unsigned long long)r->__rdi, (unsigned long long)r->__rsi, (unsigned long long)r->__rax, (unsigned long long)r->__rdx);
        write(2, eb, en);
        if (a > 0x10000 && mach_vm_read_overwrite(mach_task_self(), a, sizeof w, (mach_vm_address_t)w, &got) == KERN_SUCCESS) {
            en = snprintf(eb, sizeof eb, "[early rdi]"); for (int k = 0; k < 8; k++) en += snprintf(eb + en, sizeof eb - en, " %llx", (unsigned long long)w[k]); en += snprintf(eb + en, sizeof eb - en, "\n"); write(2, eb, en);
            uint64_t isa = w[0] & 0x7ffffffffff8ull; uint64_t iw[8] = {0}; got = 0;
            if (mach_vm_read_overwrite(mach_task_self(), isa, sizeof iw, (mach_vm_address_t)iw, &got) == KERN_SUCCESS) {
                en = snprintf(eb, sizeof eb, "[early isa %llx]", (unsigned long long)isa); for (int k = 0; k < 8; k++) en += snprintf(eb + en, sizeof eb - en, " %llx", (unsigned long long)iw[k]); en += snprintf(eb + en, sizeof eb - en, "\n"); write(2, eb, en);
            }
        }
    }
    if (sig == SIGILL || sig == SIGTRAP || sig == SIGFPE) {  // never an instruction-fetch bridge: report without touching any state
        { const JReg *jb = g_jit_on ? jit_block_of(uc->uc_mcontext->__ss.__rip) : NULL; if (jb) { char bb[160]; int nn = snprintf(bb, sizeof bb, "rebar: trap in translated code of the block at guest pc 0x%llx (%u instructions)\n", (unsigned long long)jb->pc, jb->n); write(2, bb, nn); } }
        char b[200];
        int n = snprintf(b, sizeof b, "rebar: signal %d code=%d at host pc %llx (si_addr %p), rsp %llx\n", sig, si->si_code,
                         (unsigned long long)uc->uc_mcontext->__ss.__rip, si->si_addr, (unsigned long long)uc->uc_mcontext->__ss.__rsp);
        write(2, b, n);
        if (rebar_env_on("REBAR_FRAMES")) {   // (a trap in host code, e.g. libsystem aborting on a recursive lock: the frame pointer chain, as raw addresses)
            uint64_t fp = uc->uc_mcontext->__ss.__rbp; char fb[64];
            for (int k = 0; k < 40 && fp > 0x1000 && !(fp & 7); k++) { uint64_t *f = (uint64_t *)fp; int m = snprintf(fb, sizeof fb, "  frame %d %llx\n", k, (unsigned long long)f[1]); write(2, fb, m); if (f[0] <= fp) break; fp = f[0]; }
        }
        if ((uint64_t)si->si_addr != uc->uc_mcontext->__ss.__rip) _exit(140 + sig);
    }
    if (!t_altstack) ensure_altstack();
    uint64_t rip = uc->uc_mcontext->__ss.__rip;
    static int dbg = -1;
    if (dbg < 0) dbg = rebar_env_on("REBAR_DEBUG_SIG");
    if (dbg) { sigset_t cur; pthread_sigmask(SIG_BLOCK, NULL, &cur); char b[200]; int n = snprintf(b, sizeof b, "[sig %d code=%d si_addr=%p rip=%llx rsp=%llx mask=%x thr=%p]\n", sig, si->si_code, si->si_addr, (unsigned long long)rip, (unsigned long long)uc->uc_mcontext->__ss.__rsp, (unsigned)cur, (void *)pthread_self()); write(2, b, n); }
    if ((uint64_t)si->si_addr == rip && rip_exec_fault(uc, rip)) return;
    bool jit_exact = false; uint64_t jit_ea = 0;   // a fault in a block that is not precise: rebuild the guest state from the access record, if there is one
    const FnRegion *fnreg = NULL;
    if (g_jit_on && t_cpu && t_fault_jb && (sig == SIGSEGV || sig == SIGBUS) && (uint64_t)si->si_addr != rip) {
        const JReg *jb0 = jit_block_of(rip);
        if (jb0 && !jb0->precise) jit_exact = jit_recover_state(uc, jb0, &jit_ea);
        if (!jb0) { fnreg = jitfn_region_of(rip); if (fnreg) jit_exact = jitfn_recover_state(uc, fnreg, &jit_ea); }
    }
    bool fn_unrecovered = fnreg && !jit_exact;
    { static int xg2 = -1; if (xg2 < 0) xg2 = !rebar_env_on("REBAR_NO_XI_GUARD");
      if (xg2 && t_cpu && t_fault_jb && sig == SIGSEGV && (uint64_t)si->si_addr != rip - 0 && guest_xi_cbz_recover(t_cpu, (jit_exact && !si->si_addr) ? jit_ea : (uint64_t)si->si_addr)) { g_sg_xi++; rebar_clear_ss_onstack(); _longjmp(*t_fault_jb, 1); } }
    if (jit_exact && t_cpu && t_fault_jb && (sig == SIGSEGV || sig == SIGBUS) && (jit_ea >> 56) && !(jit_ea >> 63 && (jit_ea >> 56) == 0xff) && !rebar_env_on("REBAR_NO_TBI")) {   // a tag in the top byte of the address (arm64 ignores it): the interpreter makes this access, masked
        static uint64_t n; if (rebar_env_on("REBAR_TRACE_TBI") && __atomic_fetch_add(&n, 1, __ATOMIC_RELAXED) < 50) { char bb[120]; int nn = snprintf(bb, sizeof bb, "[tbi] guest pc %llx address %llx\n", (unsigned long long)t_cpu->pc, (unsigned long long)jit_ea); write(2, bb, nn); }
        t_tbi_step = 1;
        rebar_clear_ss_onstack();
        _longjmp(*t_fault_jb, 1);
    }
    if (g_mach_exc_port && t_cpu && t_fault_jb && (uint64_t)si->si_addr != rip && (sig == SIGSEGV || sig == SIGBUS) && (jit_exact || !(g_jit_on && jit_block_of(rip) && !jit_block_of(rip)->precise)) && !fn_unrecovered && t_cpu->pc - g_stub_base >= g_stub_size)
        { g_sg_mach++; deliver_mach_exception(t_cpu, sig, (uint64_t)si->si_addr); }   // (returns only when nothing could be delivered)
    if (t_cpu && t_fault_jb && (uint64_t)si->si_addr != rip && (sig == SIGSEGV || sig == SIGBUS) && g_guest_fault_handler[sig == SIGSEGV ? 0 : 1] && (jit_exact || !(g_jit_on && jit_block_of(rip) && !jit_block_of(rip)->precise)) && !fn_unrecovered && t_cpu->pc - g_stub_base >= g_stub_size)   // (not in a stub's host handler: a fault there is rebar's own and must not run guest code with its locks held)
        { g_sg_gsig++; deliver_guest_signal(t_cpu, sig, jit_exact && !si->si_addr ? 1 : si->si_code, jit_exact && !si->si_addr ? jit_ea : (uint64_t)si->si_addr); }   // (does not return: it continues at the pc the guest's handler chose)
    { const char *lf = getenv("REBAR_FAULT_LOG"); if (lf) { int fd = open(lf, O_WRONLY | O_APPEND | O_CREAT, 0644); if (fd >= 0) { char tag[64]; int n = snprintf(tag, sizeof tag, "=== pid %d\n", getpid()); write(fd, tag, n); dup2(fd, 2); } } }  // REBAR_FAULT_LOG=<file>: fault reports of helper processes whose stderr is lost
    { const JReg *jb = g_jit_on ? jit_block_of(rip) : NULL;
      if (jb) {
          fprintf(stderr, "rebar: the fault is in translated code of the block at guest pc 0x%llx (%u instructions), %u bytes into it\n", (unsigned long long)jb->pc, jb->n, (unsigned)(rip - (uint64_t)jb->code));
          { fprintf(stderr, "  guest instructions of the block:"); for (uint32_t k = 0; k < jb->n && k < 40; k++) fprintf(stderr, " %08x", ((uint32_t *)jb->pc)[k]); fprintf(stderr, "\n"); }
          if (t_cpu) { fprintf(stderr, "  guest registers:"); for (int k = 0; k < 31; k++) fprintf(stderr, " x%d=%llx", k, (unsigned long long)t_cpu->x[k]); fprintf(stderr, " sp=%llx\n", (unsigned long long)t_cpu->sp); }
          fprintf(stderr, "  host code at the fault:"); for (int k = -16; k < 16; k++) fprintf(stderr, " %02x", ((uint8_t *)rip)[k]); fprintf(stderr, "\n  block code:"); for (uint32_t k = 0; k < jb->len && k < 400; k++) fprintf(stderr, "%s%02x", k % 32 ? " " : "\n   ", jb->code[k]); fprintf(stderr, "\n");
          fprintf(stderr, "  host registers: rax=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx r8=%llx r9=%llx r15=%llx rsp=%llx\n", (unsigned long long)uc->uc_mcontext->__ss.__rax, (unsigned long long)uc->uc_mcontext->__ss.__rcx, (unsigned long long)uc->uc_mcontext->__ss.__rdx, (unsigned long long)uc->uc_mcontext->__ss.__rsi, (unsigned long long)uc->uc_mcontext->__ss.__rdi, (unsigned long long)uc->uc_mcontext->__ss.__r8, (unsigned long long)uc->uc_mcontext->__ss.__r9, (unsigned long long)uc->uc_mcontext->__ss.__r15, (unsigned long long)uc->uc_mcontext->__ss.__rsp);
      } }
    if (rebar_env_on("REBAR_FAULT_FRAMES")) {   // the host frames above the fault by rbp chain (a fault inside a host library: who called it)
        uint64_t bp = uc->uc_mcontext->__ss.__rbp; fprintf(stderr, "rebar: host frames at the fault (rbp chain):\n");
        for (int k = 0; k < 24 && bp > 0x1000 && !(bp & 7); k++) {
            uint64_t fr[2]; mach_vm_size_t got = 0;
            if (mach_vm_read_overwrite(mach_task_self(), bp, 16, (mach_vm_address_t)fr, &got) != 0 || got != 16) break;
            Dl_info di; bool ok = dladdr((void *)fr[1], &di) && di.dli_sname;
            fprintf(stderr, "    ret 0x%llx %s+%ld (%s) bp=0x%llx\n", (unsigned long long)fr[1], ok ? di.dli_sname : "?", ok ? (long)(fr[1] - (uint64_t)di.dli_saddr) : 0L, di.dli_fname ? strrchr(di.dli_fname, '/') + 1 : "?", (unsigned long long)bp);
            if (fr[0] <= bp) break; bp = fr[0];
        }
    }
    if (rebar_env_on("REBAR_DUMP_KP")) {
        t_diag_guard = 1;
        { typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn3)(const void *, bool); if (!gtn3) gtn3 = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName");
          int nn_ = g_agget_n; int f_ = nn_ > 14 ? nn_ - 14 : 0;
          for (int k_ = f_; k_ < nn_; k_++) { XiGetLog *e_ = &g_agget_log[k_ & 63]; char tn_[120] = "?"; if (gtn3) { TNP t = gtn3((const void *)e_->md, true); size_t l = t.n < 100 ? t.n : 100; if (t.p) { memcpy(tn_, t.p, l); tn_[l] = 0; } }
            fprintf(stderr, "  [agget type] attr=%llx md=%llx r=%llx type=%s\n", (unsigned long long)e_->attr, (unsigned long long)e_->md, (unsigned long long)e_->r, tn_);
            if (strstr(tn_, "UpdateAvailablePill")) { uint64_t mw_[8] = {0}; for (int q_ = 0; q_ < 8; q_++) mw_[q_] = kp_rd8(e_->md + q_*8); fprintf(stderr, "    [viewmd words:"); for (int q_=0;q_<8;q_++) fprintf(stderr, " %llx", (unsigned long long)mw_[q_]); uint64_t vw_ = kp_rd8(e_->md - 8); fprintf(stderr, "] vwt=%llx:", (unsigned long long)vw_); for (int q_=0;q_<13;q_++) fprintf(stderr, " %llx", (unsigned long long)kp_rd8(vw_+q_*8)); fprintf(stderr, "\n"); } } }
        _STRUCT_X86_THREAD_STATE64 *rk_ = &uc->uc_mcontext->__ss;
        { unw_context_t c2_; unw_cursor_t q2_; memset(&c2_, 0, sizeof c2_); memcpy(&c2_, rk_, sizeof *rk_);
          if (unw_init_local(&q2_, &c2_) == 0) {
              for (int f = 0; f < 16; f++) {
                  if (unw_step(&q2_) <= 0) break;
                  unw_word_t ip2 = 0, r13v = 0, r14v = 0, r15v = 0, rbxv = 0, rdiv = 0, rsiv = 0, rbpv = 0, rspv = 0, raxv = 0;
                  unw_get_reg(&q2_, UNW_REG_IP, &ip2); unw_get_reg(&q2_, UNW_X86_64_R13, &r13v); unw_get_reg(&q2_, UNW_X86_64_R14, &r14v);
                  unw_get_reg(&q2_, UNW_X86_64_R15, &r15v); unw_get_reg(&q2_, UNW_X86_64_RBX, &rbxv); unw_get_reg(&q2_, UNW_X86_64_RDI, &rdiv); unw_get_reg(&q2_, UNW_X86_64_RSI, &rsiv);
                  unw_get_reg(&q2_, UNW_X86_64_RBP, &rbpv); unw_get_reg(&q2_, UNW_X86_64_RSP, &rspv); unw_get_reg(&q2_, UNW_X86_64_RAX, &raxv);
                  fprintf(stderr, "  [kp frame %d] ip=%llx r13=%llx r14=%llx r15=%llx rbx=%llx rdi=%llx rsi=%llx rbp=%llx rsp=%llx rax=%llx\n", f, (unsigned long long)ip2, (unsigned long long)r13v, (unsigned long long)r14v, (unsigned long long)r15v, (unsigned long long)rbxv, (unsigned long long)rdiv, (unsigned long long)rsiv, (unsigned long long)rbpv, (unsigned long long)rspv, (unsigned long long)raxv);
                  if (((ip2 >= 0x7ffb1e96dac0ull && ip2 < 0x7ffb1e96ddd0ull) || (ip2 >= 0x7ffb1e96cfc0ull && ip2 < 0x7ffb1e96d060ull)) && rbpv > 0x700000000000ull && rbpv < 0x800000000000ull) {
                      uint64_t gw_[48] = {0}; mach_vm_size_t gg_ = 0;
                      if (mach_vm_read_overwrite(mach_task_self(), rbpv - 0x100, sizeof gw_, (mach_vm_address_t)gw_, &gg_) == KERN_SUCCESS) { fprintf(stderr, "  [kp G/Upd frame%d ip=%llx rbp-0x100:", f, (unsigned long long)ip2); for (int q = 0; q < 48; q++) fprintf(stderr, " %llx", (unsigned long long)gw_[q]); fprintf(stderr, "]\n"); }
                      if (ip2 >= 0x7ffb1e96cfc0ull && ip2 < 0x7ffb1e96d060ull && rbxv > 0x10000) {
                          uint64_t fr_[16] = {0}; mach_vm_size_t fg_ = 0;
                          if (mach_vm_read_overwrite(mach_task_self(), rbxv & ~7ull, 128, (mach_vm_address_t)fr_, &fg_) == KERN_SUCCESS) { fprintf(stderr, "  [kp update fieldrec @%llx:", (unsigned long long)rbxv); for (int q = 0; q < 16; q++) fprintf(stderr, " %llx", (unsigned long long)fr_[q]); fprintf(stderr, "]\n"); }
                          uint64_t cont_ = gw_[24];
                          if (cont_ > 0x10000) { uint64_t cw_[32] = {0}; if (mach_vm_read_overwrite(mach_task_self(), cont_, 256, (mach_vm_address_t)cw_, &fg_) == KERN_SUCCESS) { fprintf(stderr, "  [kp update container @%llx:", (unsigned long long)cont_); for (int q = 0; q < 32; q++) fprintf(stderr, " %llx", (unsigned long long)cw_[q]); fprintf(stderr, "]\n"); } }
                      }
                  }
                  if (ip2 >= 0x7ffb1ea14a50ull && ip2 < 0x7ffb1ea151c0ull && rbpv > 0x700000000000ull) {
                      uint64_t l98_ = 0, l120_ = 0; mach_vm_size_t lg_ = 0;
                      if (mach_vm_read_overwrite(mach_task_self(), rbpv - 0x98, 8, (mach_vm_address_t)&l98_, &lg_) == KERN_SUCCESS && mach_vm_read_overwrite(mach_task_self(), rbpv - 0x120, 8, (mach_vm_address_t)&l120_, &lg_) == KERN_SUCCESS && l98_ > 0x10000 && l120_ > 0x10000) {
                          uint32_t off34_ = 0; uint64_t c0_ = 0;
                          mach_vm_read_overwrite(mach_task_self(), l120_ + 0x34, 4, (mach_vm_address_t)&off34_, &lg_);
                          mach_vm_read_overwrite(mach_task_self(), l98_, 8, (mach_vm_address_t)&c0_, &lg_);
                          uint64_t aa2_ = 0; mach_vm_read_overwrite(mach_task_self(), l98_ + (off34_ & 0xffff), 8, (mach_vm_address_t)&aa2_, &lg_);
                          fprintf(stderr, "  [kp f13 ctx: r13slot=%llx ctx=%llx off34=%x attr=%x c0=%llx]\n", (unsigned long long)l98_, (unsigned long long)l120_, off34_, (unsigned)(aa2_ & 0xffffffff), (unsigned long long)c0_);
                      }
                  }
                  if (ip2 >= 0x7ffb1ea14a50ull && ip2 < 0x7ffb1ea151c0ull) {
                      uint64_t a_[8] = {0}, b_[8] = {0}; mach_vm_size_t ag2_ = 0;
                      if (r13v > 0x10000 && mach_vm_read_overwrite(mach_task_self(), r13v, 64, (mach_vm_address_t)a_, &ag2_) == KERN_SUCCESS) { fprintf(stderr, "  [kp f13 r13 @%llx:", (unsigned long long)r13v); for (int q = 0; q < 8; q++) fprintf(stderr, " %llx", (unsigned long long)a_[q]); fprintf(stderr, "]\n"); }
                      if (r14v > 0x10000 && mach_vm_read_overwrite(mach_task_self(), r14v, 64, (mach_vm_address_t)b_, &ag2_) == KERN_SUCCESS) { fprintf(stderr, "  [kp f13 r14 @%llx:", (unsigned long long)r14v); for (int q = 0; q < 8; q++) fprintf(stderr, " %llx", (unsigned long long)b_[q]); int off_ = (int)((b_[6] >> 32) & 0xffffffff); fprintf(stderr, " off34=%d", off_); if (r13v > 0x10000 && off_ >= 0 && off_ < 0x10000) { uint64_t aa_ = 0; if (mach_vm_read_overwrite(mach_task_self(), r13v + off_, 8, (mach_vm_address_t)&aa_, &ag2_) == KERN_SUCCESS) fprintf(stderr, " attr=%x", (unsigned)(aa_ & 0xffffffff)); } fprintf(stderr, "]\n"); }
                  }
                  if (ip2 >= 0x7ffb1ecae420ull && ip2 < 0x7ffb1ecaee30ull && rbpv > 0x700000000000ull && rbpv < 0x800000000000ull) {
                      uint64_t fw[64] = {0}; mach_vm_size_t fg = 0;
                      if (mach_vm_read_overwrite(mach_task_self(), rbpv - 0x1a0, sizeof fw, (mach_vm_address_t)fw, &fg) == KERN_SUCCESS) {
                          fprintf(stderr, "  [kp frame%d rbp-0x1a0:", f); for (int q = 0; q < 64; q++) fprintf(stderr, " %llx", (unsigned long long)fw[q]); fprintf(stderr, "]\n");
                          uint64_t vwt_ = fw[(0x1a0-0x160)/8], tmd_ = fw[(0x1a0-0xc8)/8], key_ = fw[(0x1a0-0xa0)/8];
                          fprintf(stderr, "  [kp frame%d locals: vwt@-0x160=%llx tmd@-0xc8=%llx key@-0xa0=%llx]\n", f, (unsigned long long)vwt_, (unsigned long long)tmd_, (unsigned long long)key_);
                          if (tmd_ > 0x10000) { typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn4)(const void *, bool); if (!gtn4) gtn4 = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); TNP t = gtn4 ? gtn4((const void *)tmd_, false) : (TNP){"?", 1}; fprintf(stderr, "  [kp frame%d tmd type: %.*s]\n", f, (int)(t.n < 160 ? t.n : 160), t.p ? t.p : "?"); }
                          { uint64_t argp_ = fw[(0x1a0-0x180)/8]; if (argp_ > 0x10000) { uint64_t aw_[16] = {0}; mach_vm_size_t ag_ = 0; if (mach_vm_read_overwrite(mach_task_self(), argp_ - 0x20, 128, (mach_vm_address_t)aw_, &ag_) == KERN_SUCCESS) { fprintf(stderr, "  [kp frame%d arg-0x20 @%llx:", f, (unsigned long long)(argp_-0x20)); for (int q = 0; q < 16; q++) fprintf(stderr, " %llx", (unsigned long long)aw_[q]); fprintf(stderr, "]\n"); } } }
                          { uint64_t cm_ = fw[(0x1a0-0xe0)/8]; if (cm_ > 0x10000) { uint64_t cw_ = 0; mach_vm_size_t cg_ = 0; if (mach_vm_read_overwrite(mach_task_self(), cm_, 8, (mach_vm_address_t)&cw_, &cg_) == KERN_SUCCESS) { fprintf(stderr, "  [kp frame%d contentmd @%llx w0=%llx]", f, (unsigned long long)cm_, (unsigned long long)cw_); if (cw_ >= 0x100 && cw_ < 0x10000) { uint64_t mw_[24] = {0}; if (mach_vm_read_overwrite(mach_task_self(), cm_, 192, (mach_vm_address_t)mw_, &cg_) == KERN_SUCCESS) { fprintf(stderr, " words:"); for (int q = 0; q < 12; q++) fprintf(stderr, " %llx", (unsigned long long)mw_[q]); } } fprintf(stderr, "]\n"); } } }
                          if (vwt_ > 0x10000) { uint64_t vw[16] = {0}; mach_vm_size_t vg = 0; if (mach_vm_read_overwrite(mach_task_self(), vwt_, sizeof vw, (mach_vm_address_t)vw, &vg) == KERN_SUCCESS) { fprintf(stderr, "  [kp frame%d VWT @%llx:", f, (unsigned long long)vwt_); for (int q = 0; q < 14; q++) { Dl_info dv_; const char *sn_ = (vw[q] > 0x10000 && dladdr((void *)vw[q], &dv_) && dv_.dli_sname) ? dv_.dli_sname : "?"; fprintf(stderr, " %llx(%s)", (unsigned long long)vw[q], sn_); } fprintf(stderr, "]\n"); } }
                      }
                  }
                  if (f >= 2 && f <= 5 && r13v > 0x10000) {
                      uint64_t cw2[32] = {0}; mach_vm_size_t cg3 = 0;
                      if (mach_vm_read_overwrite(mach_task_self(), r13v & ~7ull, sizeof cw2, (mach_vm_address_t)cw2, &cg3) == KERN_SUCCESS) {
                          fprintf(stderr, "  [kp frame%d ctx @%llx:", f, (unsigned long long)r13v);
                          for (int q = 0; q < 32; q++) fprintf(stderr, " %llx", (unsigned long long)cw2[q]); fprintf(stderr, "]\n");
                      }
                  }
                  if (r13v > 0x10000 && f == 1) {
                      uint64_t cw[12] = {0}; mach_vm_size_t cg2 = 0;
                      if (mach_vm_read_overwrite(mach_task_self(), r13v, 96, (mach_vm_address_t)cw, &cg2) == KERN_SUCCESS) {
                          fprintf(stderr, "  [kp r13 obj @%llx:", (unsigned long long)r13v); for (int q = 0; q < 12; q++) fprintf(stderr, " %llx", (unsigned long long)cw[q]); fprintf(stderr, "]\n");
                          if (cw[0] > 0x10000) { Dl_info di_; if (dladdr((void *)cw[0], &di_)) fprintf(stderr, "  [kp r13 isa sym: %s+%ld (%s)]\n", di_.dli_sname ? di_.dli_sname : "?", di_.dli_sname ? (long)(cw[0] - (uint64_t)di_.dli_saddr) : 0L, di_.dli_fname ? di_.dli_fname : "?"); }
                      }
                  }
              }
          }
        }
        unw_context_t cx_; unw_cursor_t cr_; memset(&cx_, 0, sizeof cx_); memcpy(&cx_, rk_, sizeof *rk_);
        if (unw_init_local(&cr_, &cx_) == 0 && unw_step(&cr_) > 0) {
            unw_word_t ip_, sp_; unw_get_reg(&cr_, UNW_REG_IP, &ip_); unw_get_reg(&cr_, UNW_REG_SP, &sp_);
            fprintf(stderr, "  [kp caller ip=%llx sp=%llx]\n  [caller code -32..+48:", (unsigned long long)ip_, (unsigned long long)sp_);
            for (int k = -32; k < 48; k++) fprintf(stderr, " %02x", ((const uint8_t *)ip_)[k]);
            fprintf(stderr, "]\n");
            uint64_t st[64] = {0}; mach_vm_size_t sg = 0;
            if (mach_vm_read_overwrite(mach_task_self(), sp_, sizeof st, (mach_vm_address_t)st, &sg) == KERN_SUCCESS) {
                fprintf(stderr, "  [kp stack words:"); for (int k = 0; k < 64; k++) fprintf(stderr, " %llx", (unsigned long long)st[k]); fprintf(stderr, "]\n");
                for (int k = 3; k < 4; k++) if (st[k] >= 0x7ff000000000ull && st[k] < 0x800000000000ull) {
                    const uint8_t *cp = (const uint8_t *)(uintptr_t)st[k];
                    uint8_t cb[320]; mach_vm_size_t cg = 0;
                    if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)(cp - 200), sizeof cb, (mach_vm_address_t)cb, &cg) == KERN_SUCCESS) {
                        fprintf(stderr, "  [code around stack[%d]=%llx:", k, (unsigned long long)st[k]); for (int q = 0; q < 320; q++) fprintf(stderr, " %02x", cb[q]); fprintf(stderr, "]\n");
                    }
                }
                { uint64_t rw[16] = {0}; mach_vm_size_t rg = 0; uint64_t a = rk_->__rdi;
                  if (mach_vm_read_overwrite(mach_task_self(), a, 128, (mach_vm_address_t)rw, &rg) == KERN_SUCCESS) {
                      fprintf(stderr, "  [kp root @%llx:", (unsigned long long)a); for (int q = 0; q < 16; q++) fprintf(stderr, " %llx", (unsigned long long)rw[q]); fprintf(stderr, "]\n");
                      for (int q = 0; q < 2; q++) { uint64_t ov = rw[q]; if (ov < 0x1000 || ov > 0x7fffffffffffULL) continue;
                          uint64_t isa = 0; mach_vm_size_t ig = 0;
                          if (mach_vm_read_overwrite(mach_task_self(), ov, 8, (mach_vm_address_t)&isa, &ig) == KERN_SUCCESS && isa > 0x10000) {
                              uint64_t isa2 = isa & 0x7ffffffffff8ULL; Class c = (Class)isa2;
                              fprintf(stderr, "  [kp root word%d=@%llx isa=%llx class=%s]\n", q, (unsigned long long)ov, (unsigned long long)isa2, class_getName(c)); } } } }
                { uint64_t rw[8] = {0}; mach_vm_size_t rg = 0; uint64_t a = rk_->__rax;
                  if (mach_vm_read_overwrite(mach_task_self(), a, 64, (mach_vm_address_t)rw, &rg) == KERN_SUCCESS) {
                      fprintf(stderr, "  [kp result @%llx:", (unsigned long long)a); for (int q = 0; q < 8; q++) fprintf(stderr, " %llx", (unsigned long long)rw[q]); fprintf(stderr, "]\n"); } }
            }
        }
    }
    if (rebar_env_on("REBAR_DUMP_XI")) {
        int nn = g_xic_n; int first = nn > 64 ? nn - 64 : 0;
        fprintf(stderr, "  [xi recent conversions %d..%d of %d]\n", first, nn, nn);
        for (int k = first; k < nn; k++) { XiConvLog *e = &g_xic_log[k & 63];
            typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn_)(const void *, bool);
            if (!gtn_) gtn_ = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName");
            char tn[140] = "?"; if (gtn_) { TNP t = gtn_((const void *)e->md, true); size_t l = t.n < 120 ? t.n : 120; if (t.p) { memcpy(tn, t.p, l); tn[l] = 0; } }
            fprintf(stderr, "    conv %llx -> %llx at %llx md=%llx type=%s\n", (unsigned long long)e->old, (unsigned long long)e->nx, (unsigned long long)e->addr, (unsigned long long)e->md, tn); }
        nn = g_agget_n; first = nn > 64 ? nn - 64 : 0;
        fprintf(stderr, "  [xi recent agget %d..%d of %d]\n", first, nn, nn);
        for (int k = first; k < nn; k++) { XiGetLog *e = &g_agget_log[k & 63]; typedef struct { const char *p; uintptr_t n; } TNP2; static TNP2 (*gtn2_)(const void *, bool); if (!gtn2_) gtn2_ = (TNP2 (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); char tn2[160] = "?"; if (gtn2_ && e->md > 0x10000) { TNP2 t2 = gtn2_((const void *)e->md, true); if (t2.p) { size_t l2 = t2.n < 140 ? t2.n : 140; memcpy(tn2, t2.p, l2); tn2[l2] = 0; } } fprintf(stderr, "    ag%s attr=%llx md=%llx -> %llx type=%s\n", e->op==0?"get":(e->op==1?"set":"setout"), (unsigned long long)e->attr, (unsigned long long)e->md, (unsigned long long)e->r, tn2);
            if (k >= nn - 4 && e->r > 0x10000) { uint64_t w_[8] = {0}; mach_vm_size_t g_ = 0;
                if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)e->r, sizeof w_, (mach_vm_address_t)w_, &g_) == KERN_SUCCESS)
                    fprintf(stderr, "      words: %llx %llx %llx %llx %llx %llx %llx %llx\n", (unsigned long long)w_[0], (unsigned long long)w_[1], (unsigned long long)w_[2], (unsigned long long)w_[3], (unsigned long long)w_[4], (unsigned long long)w_[5], (unsigned long long)w_[6], (unsigned long long)w_[7]);
            } }
        { int ns = g_agset_n; int fs = ns > 48 ? ns - 48 : 0;
          fprintf(stderr, "  [xi recent agset %d..%d of %d]\n", fs, ns, ns);
          for (int k = fs; k < ns; k++) { XiSetLog *e = &g_agset_log[k & 127]; typedef struct { const char *p; uintptr_t n; } TNP3; static TNP3 (*gtn3_)(const void *, bool); if (!gtn3_) gtn3_ = (TNP3 (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); char tn3[160] = "?"; if (gtn3_ && e->md > 0x10000) { TNP3 t3 = gtn3_((const void *)e->md, true); if (t3.p) { size_t l3 = t3.n < 140 ? t3.n : 140; memcpy(tn3, t3.p, l3); tn3[l3] = 0; } }
            fprintf(stderr, "    agset attr=%llx md=%llx val=%llx w0=%llx w1=%llx type=%s\n", (unsigned long long)e->attr, (unsigned long long)e->md, (unsigned long long)e->val, (unsigned long long)e->w0, (unsigned long long)e->w1, tn3); } }
    }
    fprintf(stderr, "rebar: fault (pid %d, signal %d) addr %p, host pc %p, last guest pc 0x%llx, last import %s called from 0x%llx\n",
            (int)getpid(), sig, si->si_addr, (void *)rip, (unsigned long long)(t_cpu ? t_cpu->pc : 0), t_last_stub ? t_last_stub->name : "-", (unsigned long long)t_last_lr);
    if (getenv("REBAR_DUMP_CODE_AT")) { uint64_t a = strtoull(getenv("REBAR_DUMP_CODE_AT"), NULL, 16); const uint8_t *q = (const uint8_t *)(a - 0x100); fprintf(stderr, "  [code from %p:", (void *)q); for (int k = 0; k < 0x180; k++) fprintf(stderr, " %02x", q[k]); fprintf(stderr, "]\n"); }
    if (rebar_env_on("REBAR_DUMP_CODE")) { const uint8_t *pc = (const uint8_t *)uc->uc_mcontext->__ss.__rip; fprintf(stderr, "  [code at host pc %p, 48 bytes before and 16 after:", (void *)pc); for (int k = -48; k < 16; k++) fprintf(stderr, " %02x", pc[k]); fprintf(stderr, "]\n"); }
    if (getenv("REBAR_DUMP_ADDR")) { for (char *spec = strdup(getenv("REBAR_DUMP_ADDR")), *tok = strtok(spec, ","); tok; tok = strtok(NULL, ",")) { uint64_t a = strtoull(tok, NULL, 16); uint64_t w[16] = {0}; mach_vm_size_t got = 0; bool ok = mach_vm_read_overwrite(mach_task_self(), a, 128, (mach_vm_address_t)w, &got) == KERN_SUCCESS; fprintf(stderr, "  [memory at %llx%s]", (unsigned long long)a, ok ? "" : " (not readable)"); if (ok) for (int k = 0; k < 16; k++) fprintf(stderr, " %llx", (unsigned long long)w[k]); fprintf(stderr, "\n"); } }
    if (rebar_env_on("REBAR_DUMP_HOTPAGE")) fprintf(stderr, "  [hotPage TLS slot 43 of this thread = %p]\n", pthread_getspecific(43));
    if (rebar_env_on("REBAR_DUMP_OBJ")) {   // REBAR_DUMP_OBJ=rbx|...: the 8 words at the address a register holds, and the class name its isa gives (debugging aid)
        const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss; const char *n = getenv("REBAR_DUMP_OBJ");
        uint64_t a = (n[0] == 'x' && t_cpu) ? t_cpu->x[atoi(n + 1)] : !strcmp(n, "rbx") ? r->__rbx : !strcmp(n, "r12") ? r->__r12 : !strcmp(n, "r13") ? r->__r13 : !strcmp(n, "r14") ? r->__r14 : !strcmp(n, "r15") ? r->__r15 : !strcmp(n, "rdi") ? r->__rdi : !strcmp(n, "rax") ? r->__rax : !strcmp(n, "rcx") ? r->__rcx : r->__rsi;
        uint64_t w[48] = {0}; mach_vm_size_t got = 0; bool ok = mach_vm_read_overwrite(mach_task_self(), a, 384, (mach_vm_address_t)w, &got) == KERN_SUCCESS;
        fprintf(stderr, "  [object at %s = %llx%s]", n, (unsigned long long)a, ok ? "" : " (not readable)"); if (ok) { for (int k = 0; k < (n[0] == 'x' ? 48 : 8); k++) fprintf(stderr, " %llx", (unsigned long long)w[k]);
            Class cl = (Class)(w[0] & 0x7ffffffffff8ull); char tmp[8]; if (getenv("REBAR_DUMP_CLASSNAME") && mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)cl, 8, (mach_vm_address_t)tmp, &got) == KERN_SUCCESS) fprintf(stderr, "  class %s", class_getName(cl)); } fprintf(stderr, "\n");
        if (ok && getenv("REBAR_DUMP_CLASSNAME")) { Class cl0 = (Class)(w[0] & 0x7ffffffffff8ull); uint64_t cw[26] = {0}; mach_vm_size_t g3 = 0; if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)cl0, 208, (mach_vm_address_t)cw, &g3) == KERN_SUCCESS) { fprintf(stderr, "    class metadata %p words:", (void *)cl0); for (int k = 0; k < 26; k++) fprintf(stderr, " %llx", (unsigned long long)cw[k]); fprintf(stderr, "\n");
            if (rebar_env_on("REBAR_DUMP_ELEMENT")) { uint64_t em = cw[18];   // the generic argument of _ContiguousArrayStorage<T>: T's metadata, its value witness table and (for an Optional or a tuple) what it wraps
                for (int depth = 0; depth < 3 && em > 0x10000; depth++) { uint64_t mw[14] = {0}, vt = 0, vw[16] = {0}; mach_vm_size_t g4 = 0;
                    if (mach_vm_read_overwrite(mach_task_self(), em, 112, (mach_vm_address_t)mw, &g4) != KERN_SUCCESS) break;
                    mach_vm_read_overwrite(mach_task_self(), em - 8, 8, (mach_vm_address_t)&vt, &g4); mach_vm_read_overwrite(mach_task_self(), vt, 128, (mach_vm_address_t)vw, &g4);
                    fprintf(stderr, "    T%d metadata %llx words:", depth, (unsigned long long)em); for (int k = 0; k < 14; k++) fprintf(stderr, " %llx", (unsigned long long)mw[k]); fprintf(stderr, "\n      vwt %llx: size %llu stride %llu flags %llx xi %llu (", (unsigned long long)vt, (unsigned long long)vw[8], (unsigned long long)vw[9], (unsigned long long)(vw[10] & 0xffffffff), (unsigned long long)(vw[10] >> 32));
                    for (int k = 0; k < 8; k++) { Dl_info dv; const char *sn = (vw[k] > 0x10000 && dladdr((void *)vw[k], &dv) && dv.dli_sname) ? dv.dli_sname : "?"; fprintf(stderr, "%.40s%s", sn, k < 7 ? " | " : ""); } fprintf(stderr, ")\n");
                    if (mw[0] == 0x301) { for (int e = 0; e < (int)mw[1] && e < 4; e++) { uint64_t et = mw[3 + 2 * e], eo = mw[4 + 2 * e], ev = 0, evw[12] = {0}, ek = 0;
                            mach_vm_read_overwrite(mach_task_self(), et, 8, (mach_vm_address_t)&ek, &g4); mach_vm_read_overwrite(mach_task_self(), et - 8, 8, (mach_vm_address_t)&ev, &g4); mach_vm_read_overwrite(mach_task_self(), ev, 96, (mach_vm_address_t)evw, &g4);
                            fprintf(stderr, "      element %d: type %llx kind %llx offset %llu size %llu stride %llu flags %llx xi %llu\n", e, (unsigned long long)et, (unsigned long long)ek, (unsigned long long)eo, (unsigned long long)evw[8], (unsigned long long)evw[9], (unsigned long long)(evw[10] & 0xffffffff), (unsigned long long)(evw[10] >> 32)); } }
                    { uint64_t buf[3] = {0, 0, 1}; typedef int (*gets_t)(void *, unsigned, const void *); gets_t g = (gets_t)vw[6]; if (vw[6] > 0x10000) fprintf(stderr, "      getEnumTagSinglePayload((0,0,1), 1, T%d) -> %d\n", depth, g(buf, 1, (const void *)(uintptr_t)em)); }
                    if (mw[0] == 0x301) { for (int e = 0; e < (int)mw[1] && e < 4; e++) { uint64_t et = mw[3 + 2 * e], ev2 = 0, evw2[12] = {0}; mach_vm_read_overwrite(mach_task_self(), et - 8, 8, (mach_vm_address_t)&ev2, &g4); mach_vm_read_overwrite(mach_task_self(), ev2, 96, (mach_vm_address_t)evw2, &g4);
                            if (e == 1) dump_metadata_chain(et, e);
                            uint64_t b2[3] = {0, 0, 1}; typedef int (*gets_t)(void *, unsigned, const void *); if (evw2[6] > 0x10000) { Dl_info d2; const char *n2 = dladdr((void *)evw2[6], &d2) && d2.dli_sname ? d2.dli_sname : "?"; fprintf(stderr, "      element %d getEnumTagSinglePayload at offset %llu of (0,0,1) -> %d  (%.60s)\n", e, (unsigned long long)mw[4 + 2 * e], ((gets_t)evw2[6])((char *)b2 + mw[4 + 2 * e], 1, (const void *)(uintptr_t)et), n2); } } }
                    em = (mw[0] == 0x301) ? 0 : mw[2]; } }
        } }
        if (ok) { uint64_t vw = 0; mach_vm_size_t g2 = 0; if (mach_vm_read_overwrite(mach_task_self(), a - 8, 8, (mach_vm_address_t)&vw, &g2) == KERN_SUCCESS && vw > 0x10000) { uint64_t t[14] = {0}; if (mach_vm_read_overwrite(mach_task_self(), vw, 112, (mach_vm_address_t)t, &g2) == KERN_SUCCESS) { fprintf(stderr, "    value witness table %llx:", (unsigned long long)vw); for (int k = 0; k < 14; k++) { Dl_info dv; const char *sn = (t[k] > 0x10000 && dladdr((void *)t[k], &dv) && dv.dli_sname) ? dv.dli_sname : ""; fprintf(stderr, " %llx%s%s", (unsigned long long)t[k], *sn ? "=" : "", sn); } fprintf(stderr, "\n"); } } }
        if (ok) for (int k = 1; k < 4; k++) { uint64_t o2 = w[k]; uint64_t v2[2] = {0}; if (o2 < 0x10000) continue; if (mach_vm_read_overwrite(mach_task_self(), o2, 16, (mach_vm_address_t)v2, &got) != KERN_SUCCESS) { fprintf(stderr, "    w[%d]=%llx not readable\n", k, (unsigned long long)o2); continue; }
            Class c2 = (Class)(v2[0] & 0x7ffffffffff8ull); char t2[8]; const char *n2 = mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)c2, 8, (mach_vm_address_t)t2, &got) == KERN_SUCCESS ? class_getName(c2) : "?";
            fprintf(stderr, "    w[%d]=%llx isa %llx -> class %s  words %llx %llx%s\n", k, (unsigned long long)o2, (unsigned long long)v2[0], n2 ? n2 : "?", (unsigned long long)v2[0], (unsigned long long)v2[1], malloc_zone_from_ptr((void *)o2) ? "" : "  [not a live malloc block]"); }
    }
    if (rebar_env_on("REBAR_DUMP_FAULT_REG")) {   // REBAR_DUMP_FAULT_REG=rbx|r12|...: 80 words around the address that register holds (debugging aid)
        const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss; const char *n = getenv("REBAR_DUMP_FAULT_REG"); uint64_t a = !strcmp(n, "rbx") ? r->__rbx : !strcmp(n, "r12") ? r->__r12 : !strcmp(n, "r13") ? r->__r13 : !strcmp(n, "r14") ? r->__r14 : !strcmp(n, "r15") ? r->__r15 : !strcmp(n, "rdi") ? r->__rdi : r->__rsi;
        uint64_t base = a & ~0xfffull; fprintf(stderr, "  [dump of the page of %s = %llx]\n", n, (unsigned long long)a);
        for (int k = 0; k < 14; k++) fprintf(stderr, "    +%03x: %016llx\n", k * 8, (unsigned long long)((uint64_t *)base)[k]);
        if (rebar_env_on("REBAR_DUMP_POOL")) {   // the slots of an autorelease pool page and of its child pages: object, its isa, its class's name when readable
          uint64_t pg = base; for (int pgn = 0; pgn < 12 && pg; pgn++) {
            fprintf(stderr, "  [page %llx: next %llx thread %llx parent %llx child %llx]\n", (unsigned long long)pg, (unsigned long long)((uint64_t *)pg)[2], (unsigned long long)((uint64_t *)pg)[3], (unsigned long long)((uint64_t *)pg)[4], (unsigned long long)((uint64_t *)pg)[5]);
            for (int k = 7; k < 512; k++) {
                uint64_t o = ((uint64_t *)pg)[k]; if (!o) continue; if (pgn == 0 && k < 480) continue;
                uint64_t isa = 0, nm = 0; mach_vm_size_t got = 0;
                if (o < 0x10000 || o == 0xa3a3a3a3a3a3a3a3ull || mach_vm_read_overwrite(mach_task_self(), o, 8, (mach_vm_address_t)&isa, &got) != KERN_SUCCESS) { fprintf(stderr, "    slot %3d: %016llx (not readable)\n", k, (unsigned long long)o); continue; }
                const char *cn = "?"; Class cl = (Class)(isa & 0x7ffffffffff8ull); char tmp[8];
                if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)cl, 8, (mach_vm_address_t)tmp, &got) == KERN_SUCCESS) cn = class_getName(cl);
                (void)nm; fprintf(stderr, "    slot %3d: obj %llx isa %llx class %s%s\n", k, (unsigned long long)o, (unsigned long long)isa, cn ? cn : "?", (malloc_zone_from_ptr((void *)(o & 0xffffffffffffull)) == NULL) ? "  [NOT A LIVE MALLOC BLOCK]" : "");
            }
            pg = ((uint64_t *)pg)[5]; }
        }
    }
    { const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss; fprintf(stderr, "  host registers: rax=%llx rbx=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx r8=%llx r9=%llx r10=%llx r11=%llx r12=%llx r13=%llx r14=%llx r15=%llx rsp=%llx rbp=%llx\n",
        (unsigned long long)r->__rax, (unsigned long long)r->__rbx, (unsigned long long)r->__rcx, (unsigned long long)r->__rdx, (unsigned long long)r->__rsi, (unsigned long long)r->__rdi, (unsigned long long)r->__r8, (unsigned long long)r->__r9,
        (unsigned long long)r->__r10, (unsigned long long)r->__r11, (unsigned long long)r->__r12, (unsigned long long)r->__r13, (unsigned long long)r->__r14, (unsigned long long)r->__r15, (unsigned long long)r->__rsp, (unsigned long long)r->__rbp); }   // (the interpreter keeps the guest pc in one of them)
    if (rebar_env_on("REBAR_DUMP_HR")) { const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss;
        struct { const char *n; uint64_t v; } rr[] = {{"rax",r->__rax},{"rbx",r->__rbx},{"rcx",r->__rcx},{"rdx",r->__rdx},{"rsi",r->__rsi},{"rdi",r->__rdi},{"r8",r->__r8},{"r9",r->__r9},{"r10",r->__r10},{"r11",r->__r11},{"r12",r->__r12},{"r13",r->__r13},{"r14",r->__r14},{"r15",r->__r15},{"rbp",r->__rbp},{"rsp",r->__rsp}};
        for (int q = 0; q < 16; q++) { uint64_t a = rr[q].v; if (a < 0x10000) continue; uint64_t w[24] = {0}; mach_vm_size_t g = 0;
            if (mach_vm_read_overwrite(mach_task_self(), a & ~7ull, sizeof w, (mach_vm_address_t)w, &g) == KERN_SUCCESS) {
                fprintf(stderr, "  [hr %s @%llx words:", rr[q].n, (unsigned long long)(a & ~7ull)); for (int k = 0; k < 24; k++) fprintf(stderr, " %llx", (unsigned long long)w[k]); fprintf(stderr, "]\n");
                if (q == 11) { for (int k = 9; k < 17; k++) { uint64_t ov = w[k] & 0x7fffffffffff0000ull; (void)ov; uint64_t op = w[k]; if (op > 0x10000 && op < 0x7fffffffffffull && (op & 7) == 0) { uint64_t ow[8] = {0}; mach_vm_size_t g3 = 0; if (mach_vm_read_overwrite(mach_task_self(), op, sizeof ow, (mach_vm_address_t)ow, &g3) == KERN_SUCCESS) { fprintf(stderr, "  [hr r13.w[%d] @%llx words:", k, (unsigned long long)op); for (int j = 0; j < 8; j++) fprintf(stderr, " %llx", (unsigned long long)ow[j]); fprintf(stderr, "]\n"); } } } uint64_t md = w[0] & 0x7ffffffffff8ull; uint64_t mw[24] = {0}; mach_vm_size_t g2 = 0; if (md > 0x10000 && mach_vm_read_overwrite(mach_task_self(), md, sizeof mw, (mach_vm_address_t)mw, &g2) == KERN_SUCCESS) { fprintf(stderr, "  [hr r13->isa %llx words:", (unsigned long long)md); for (int k = 0; k < 24; k++) fprintf(stderr, " %llx", (unsigned long long)mw[k]); fprintf(stderr, "]\n"); typedef struct { const char *p; uintptr_t n; } TN; static TN (*gtn)(const void *, bool); if (!gtn) gtn = (TN (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn) { TN t = gtn((const void *)md, true); if (t.p) fprintf(stderr, "  [hr r13->isa type name: %.*s]\n", (int)(t.n < 200 ? t.n : 200), t.p); } } }
            } } }
    if (rebar_env_on("REBAR_DUMP_SRC")) { const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss; uint64_t src = r->__rsi; uint64_t w[8] = {0}; mach_vm_size_t got = 0;
        if (src > 0x10000 && mach_vm_read_overwrite(mach_task_self(), src, sizeof w, (mach_vm_address_t)w, &got) == KERN_SUCCESS) {
            fprintf(stderr, "  [src rsi=%llx words:", (unsigned long long)src); for (int k = 0; k < 8; k++) fprintf(stderr, " %llx", (unsigned long long)w[k]); fprintf(stderr, "]\n");
            for (int j = 0; j < 2; j++) { uint64_t a = w[j]; uint64_t v[24] = {0}; mach_vm_size_t g2 = 0;
                if (j == 1 && a > 0x200) { uint64_t pv[24] = {0}; mach_vm_size_t gp = 0; if (mach_vm_read_overwrite(mach_task_self(), (a & ~7ull) - 0xc0, sizeof pv, (mach_vm_address_t)pv, &gp) == KERN_SUCCESS) { fprintf(stderr, "    src[1]-0xc0 @%llx words:", (unsigned long long)((a & ~7ull) - 0xc0)); for (int k = 0; k < 24; k++) fprintf(stderr, " %llx", (unsigned long long)pv[k]); fprintf(stderr, "\n"); } }
                if (a > 0x10000 && mach_vm_read_overwrite(mach_task_self(), a & ~7ull, sizeof v, (mach_vm_address_t)v, &g2) == KERN_SUCCESS) {
                    fprintf(stderr, "    src[%d] @%llx words:", j, (unsigned long long)a); for (int k = 0; k < 24; k++) fprintf(stderr, " %llx", (unsigned long long)v[k]); fprintf(stderr, "\n");
                    for (int k = 0; k < 6; k++) { Dl_info di; if (v[k] > 0x10000 && dladdr((void *)v[k], &di) && di.dli_sname) fprintf(stderr, "      [%d]=%llx %s+%ld\n", k, (unsigned long long)v[k], di.dli_sname, (long)(v[k] - (uint64_t)di.dli_saddr)); }
                }
            }
        } }
    if (rebar_env_on("REBAR_DUMP_STACK")) { const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss; uint64_t w[32] = {0}; mach_vm_size_t got = 0;
        if (mach_vm_read_overwrite(mach_task_self(), r->__rsp, sizeof w, (mach_vm_address_t)w, &got) == KERN_SUCCESS) { fprintf(stderr, "  [stack at rsp=%llx:", (unsigned long long)r->__rsp); for (int k = 0; k < 32; k++) fprintf(stderr, " %llx", (unsigned long long)w[k]); fprintf(stderr, "]\n"); } }
    if (rebar_env_on("REBAR_DUMP_CTX")) {   // debug: words around the pointers in the faulting registers
        const _STRUCT_X86_THREAD_STATE64 *r = &uc->uc_mcontext->__ss;
        struct { const char *n; uint64_t a; } rr[] = {{"rbx", r->__rbx}, {"rdi", r->__rdi}, {"r12", r->__r12}, {"r15", r->__r15}, {"rcx", r->__rcx}, {"rdx", r->__rdx}, {"rsi", r->__rsi}, {"rax", r->__rax}};
        for (int q = 0; q < 8; q++) {
            uint64_t a = rr[q].a;
            if (a < 0x10000) { fprintf(stderr, "  [ctx %s=%llx: not a pointer]\n", rr[q].n, (unsigned long long)a); continue; }
            uint64_t base = (a & ~0x3full) - 0x40;
            uint64_t w[32] = {0}; mach_vm_size_t got = 0;
            if (mach_vm_read_overwrite(mach_task_self(), base, sizeof w, (mach_vm_address_t)w, &got) != KERN_SUCCESS) { fprintf(stderr, "  [ctx %s=%llx: unreadable]\n", rr[q].n, (unsigned long long)a); continue; }
            fprintf(stderr, "  [ctx %s=%llx, words from %llx:", rr[q].n, (unsigned long long)a, (unsigned long long)base);
            for (int k = 0; k < 32; k++) fprintf(stderr, "%s%llx%s", k ? " " : "", (unsigned long long)w[k], base + k * 8 == (a & ~7ull) ? "*" : "");
            fprintf(stderr, "]\n");
        }
        // the saved callee-saved registers of the faulting frame (each caller value), and what each pointer holds
        uint64_t bp = r->__rbp;
        for (int q = 0; q < 7; q++) {
            uint64_t slot = bp - 8 * (q + 1), a = 0; mach_vm_size_t got = 0;
            if (q == 6) slot = bp;
            uint64_t tmp = 0;
            if (mach_vm_read_overwrite(mach_task_self(), slot, 8, (mach_vm_address_t)&tmp, &got) != KERN_SUCCESS) continue;
            a = tmp;
            fprintf(stderr, "  [frame slot rbp-%#x = %llx", 8 * (q + 1), (unsigned long long)a);
            if (a >= 0x10000 && a < 0x7ff000000000ull) {
                uint64_t w[20] = {0};
                if (mach_vm_read_overwrite(mach_task_self(), a & ~7ull, sizeof w, (mach_vm_address_t)w, &got) == KERN_SUCCESS) { fprintf(stderr, " words:"); for (int k = 0; k < 20; k++) fprintf(stderr, " %llx", (unsigned long long)w[k]); }
                else fprintf(stderr, " unreadable");
            }
            fprintf(stderr, "]\n");
        }
        // heap pointers held in the caller's data (frame slot rbp-8 is the caller's saved r15)
        { uint64_t p = 0, got = 0; if (mach_vm_read_overwrite(mach_task_self(), bp - 8, 8, (mach_vm_address_t)&p, &got) == KERN_SUCCESS && p > 0x10000) {
            uint64_t w[24] = {0}; if (mach_vm_read_overwrite(mach_task_self(), p, sizeof w, (mach_vm_address_t)w, &got) == KERN_SUCCESS) {
                fprintf(stderr, "  [caller r15=%llx words:", (unsigned long long)p); for (int k = 0; k < 24; k++) fprintf(stderr, " %llx", (unsigned long long)w[k]); fprintf(stderr, "]\n");
                uint64_t u = w[2]; // [p+0x10]
                if (u >= 0x10000) { uint64_t v[24] = {0}; if (mach_vm_read_overwrite(mach_task_self(), u, sizeof v, (mach_vm_address_t)v, &got) == KERN_SUCCESS) { fprintf(stderr, "  [[r15+0x10]=%llx words:", (unsigned long long)u); for (int k = 0; k < 24; k++) fprintf(stderr, " %llx", (unsigned long long)v[k]); fprintf(stderr, "]\n"); } }
            } } }
        // the caller's frame (rbp = [bp]) and what it passed as the third argument (caller r15 = [caller rbp - 0x48])
        { uint64_t cbp = 0, got = 0; if (mach_vm_read_overwrite(mach_task_self(), bp, 8, (mach_vm_address_t)&cbp, &got) == KERN_SUCCESS && cbp > 0x10000 && cbp - bp < 0x100000) {
            uint64_t cw[40] = {0}; if (mach_vm_read_overwrite(mach_task_self(), cbp - 0xc0, sizeof cw, (mach_vm_address_t)cw, &got) == KERN_SUCCESS) {
                fprintf(stderr, "  [caller rbp=%llx, frame words from rbp-0xc0:", (unsigned long long)cbp);
                for (int k = 0; k < 40; k++) fprintf(stderr, " %llx", (unsigned long long)cw[k]);
                uint64_t oldr15 = cw[15];   // caller [rbp - 0x48]
                fprintf(stderr, "]\n  [caller r15(old)=%llx", (unsigned long long)oldr15);
                if (oldr15 > 0x10000) { uint64_t v[24] = {0}; if (mach_vm_read_overwrite(mach_task_self(), oldr15 & ~7ull, sizeof v, (mach_vm_address_t)v, &got) == KERN_SUCCESS) { fprintf(stderr, " words:"); for (int k = 0; k < 24; k++) fprintf(stderr, " %llx", (unsigned long long)v[k]); } else fprintf(stderr, " unreadable"); }
                fprintf(stderr, "]\n");
            } } }
    }
    if (getenv("REBAR_DUMP_R10CLASS") && r_r10(uc) > 0x10000) { char tmp[8]; mach_vm_size_t got = 0; Class cl = (Class)(r_r10(uc) & 0x7ffffffffff8ull);   // (in objc_msgSend r10 holds the receiver's class: say which one)
        if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)cl, 8, (mach_vm_address_t)tmp, &got) == KERN_SUCCESS) fprintf(stderr, "  r10 as class: %s   rsi as selector: %s\n", class_getName(cl), (r_rsi(uc) > 0x10000 && mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)r_rsi(uc), 1, (mach_vm_address_t)tmp, &got) == KERN_SUCCESS) ? (const char *)r_rsi(uc) : "?"); }
    { const uint64_t hv[] = {r_rax(uc), r_rbx(uc), r_rcx(uc), r_rdx(uc), r_rsi(uc), r_rdi(uc), r_r8(uc), r_r9(uc), r_r10(uc), r_r11(uc), r_r12(uc), r_r13(uc), r_r14(uc), r_r15(uc)};
      static const char *hn[] = {"rax","rbx","rcx","rdx","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15"};
      for (int k = 0; k < 14; k++) { GImage *gi = image_by_addr(hv[k]); if (gi && gi->path) fprintf(stderr, "  %s = %llx is in %s +0x%llx\n", hn[k], (unsigned long long)hv[k], gi->path, (unsigned long long)(hv[k] - gi->base)); } }
    if (t_cpu && getenv("REBAR_DUMP_REGS_MEM")) for (int k = 0; k < 3; k++) { uint64_t base = (k == 0 ? t_cpu->x[1] : k == 1 ? t_cpu->x[20] : t_cpu->x[0]); if (base > 0x10000 && base < 0x7fffffffffffull) { fprintf(stderr, "  mem at x%d=%llx:", k == 0 ? 1 : k == 1 ? 20 : 0, (unsigned long long)base); mach_vm_size_t got = 0; uint64_t w[24]; if (mach_vm_read_overwrite(mach_task_self(), base, sizeof w, (mach_vm_address_t)w, &got) == KERN_SUCCESS) for (int j = 0; j < 24; j++) fprintf(stderr, " %llx", (unsigned long long)w[j]); fprintf(stderr, "\n"); } }
    if (rebar_env_on("REBAR_DUMP_FAULT_MEM")) { uint64_t fa = uc->uc_mcontext->__ss.__rdi; mach_vm_size_t got = 0; uint64_t w[16] = {0}; if (mach_vm_read_overwrite(mach_task_self(), fa, sizeof w, (mach_vm_address_t)w, &got) == KERN_SUCCESS) { fprintf(stderr, "  host rdi mem @%llx:", (unsigned long long)fa); for (int k = 0; k < 16; k++) fprintf(stderr, " %llx", (unsigned long long)w[k]); fprintf(stderr, "\n"); uint64_t isa = w[0] & 0x7ffffffffff8ull; got = 0; uint64_t mw[16] = {0}; if (mach_vm_read_overwrite(mach_task_self(), isa, sizeof mw, (mach_vm_address_t)mw, &got) == KERN_SUCCESS) { fprintf(stderr, "  isa %llx words:", (unsigned long long)isa); for (int k = 0; k < 16; k++) fprintf(stderr, " %llx", (unsigned long long)mw[k]); fprintf(stderr, "\n"); } } }
    if (t_cpu) { fprintf(stderr, "  guest registers (pc %llx):", (unsigned long long)t_cpu->pc); for (int k = 0; k < 31; k++) fprintf(stderr, " x%d=%llx", k, (unsigned long long)t_cpu->x[k]); fprintf(stderr, " sp=%llx\n", (unsigned long long)t_cpu->sp); }
    if (t_ring_n) { const RingEnt *e = &t_ring[(t_ring_n - 1) & 127]; fprintf(stderr, "  last import: %s(0x%llx, 0x%llx, 0x%llx)\n", e->name, (unsigned long long)e->x0, (unsigned long long)e->x1, (unsigned long long)e->x2); if (getenv("REBAR_DUMP_META_X0") && e->x0 > 0x10000) { if (getenv("REBAR_DUMP_META_RAW")) { uint64_t *mw = (uint64_t *)e->x0; fprintf(stderr, "  metadata words: %llx %llx %llx %llx %llx %llx\n", (unsigned long long)mw[0], (unsigned long long)mw[1], (unsigned long long)mw[2], (unsigned long long)mw[3], (unsigned long long)mw[4], (unsigned long long)mw[5]); if (mw[1] > 0x10000) { uint64_t *d = (uint64_t *)mw[1]; fprintf(stderr, "  descriptor words: %llx %llx %llx %llx\n", (unsigned long long)d[0], (unsigned long long)d[1], (unsigned long long)d[2], (unsigned long long)d[3]); } } else dump_metadata_chain(e->x0, 0); if (t_cpu) { fprintf(stderr, "  guest frame words below x29 (%llx):", (unsigned long long)t_cpu->x[29]); for (int q = 20; q >= 6; q--) fprintf(stderr, " [-%x]%llx", q * 8, (unsigned long long)((uint64_t *)t_cpu->x[29])[-q]); fprintf(stderr, "\n"); } } }   // (REBAR_DUMP_META_X0=1: the first argument of the last import as type metadata)
    if (rebar_env_on("REBAR_BT_FAULT")) { void *bt_[32]; int n_ = backtrace(bt_, 32); fprintf(stderr, "  backtrace:\n"); backtrace_symbols_fd(bt_, n_, 2); }
    { int dn_ = t_dc_n < 12 ? t_dc_n : 12; if (dn_) { typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); fprintf(stderr, "  recent dynamicCasts on this thread:\n"); for (int q_ = dn_ - 1; q_ >= 0; q_--) { int k_ = (t_dc_n - 1 - q_) & 31; TNP a_ = (gtn_ && t_dc_ring[k_].src > 0x10000) ? gtn_((const void *)t_dc_ring[k_].src, true) : (TNP){"?", 1}, b_ = (gtn_ && t_dc_ring[k_].tgt > 0x10000) ? gtn_((const void *)t_dc_ring[k_].tgt, true) : (TNP){"?", 1}; fprintf(stderr, "    dc lr=%llx %.80s -> %.80s ok=%llu\n", (unsigned long long)t_dc_ring[k_].lr, a_.p ? a_.p : "?", b_.p ? b_.p : "?", (unsigned long long)t_dc_ring[k_].ok); } } }
    { int n_ = t_ent_n < 256 ? t_ent_n : 256; if (n_) { fprintf(stderr, "  recent host->guest entries on this thread:\n"); for (int q_ = n_ - 1; q_ >= 0; q_--) { int k_ = (t_ent_n - 1 - q_) & 255; if (t_ent_n - 1 - q_ < 0 || k_ < 0) continue; fprintf(stderr, "    ent tgt=%llx self=%llx sel=%llx a2=%llx a3=%llx ra=%llx r13=%llx r14=%llx r12=%llx\n", (unsigned long long)t_ent_ring[k_].tgt, (unsigned long long)t_ent_ring[k_].self, (unsigned long long)t_ent_ring[k_].sel, (unsigned long long)t_ent_ring[k_].a2, (unsigned long long)t_ent_ring[k_].a3, (unsigned long long)t_ent_ring[k_].ra, (unsigned long long)t_ent_ring[k_].r13, (unsigned long long)t_ent_ring[k_].r14, (unsigned long long)t_ent_ring[k_].r12); } } }
    if (t_cpu) {   // where the guest was: image and offset of the pc and the return address, and the frame-pointer chain
        fprintf(stderr, "  guest frames at the fault:\n"); dump_frames(t_cpu->pc, t_cpu->x[30], t_cpu->x[29]);
        for (Act *a = t_act; a && a->saved; a = a->prev) { fprintf(stderr, "  -- entered from the host --\n"); dump_frames(a->saved->pc, a->saved->x[30], a->saved->x[29]); }
    }
    dump_recent_imports();
    {   // what the kernel says about the page that was touched
        mach_vm_address_t ra = (mach_vm_address_t)si->si_addr;
        mach_vm_size_t rs = 0;
        vm_region_basic_info_data_64_t bi;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t on = 0;
        if (mach_vm_region(mach_task_self(), &ra, &rs, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&bi, &cnt, &on) == KERN_SUCCESS)
            fprintf(stderr, "  page: %s region 0x%llx-0x%llx prot %d/%d%s%s\n", (uint64_t)si->si_addr >= ra ? "in" : "below",
                    (unsigned long long)ra, (unsigned long long)(ra + rs), bi.protection, bi.max_protection, bi.shared ? " shared" : "", bi.reserved ? " reserved" : "");
        else fprintf(stderr, "  page: not mapped\n");
    }
    {   // host frames of the faulting thread, from the interrupted context's frame pointer chain
        uint64_t fp = uc->uc_mcontext->__ss.__rbp;
        static int maxf; if (!maxf) maxf = getenv("REBAR_FRAMES") ? atoi(getenv("REBAR_FRAMES")) : 24;
        for (int k = 0; k < maxf && fp && !(fp & 7); k++) {
            uint64_t *f = (uint64_t *)fp;
            Dl_info di;
            if (!f[1]) break;
            if (dladdr((void *)f[1], &di) && di.dli_sname)
                fprintf(stderr, "  host #%d %p %s+%ld (%s)\n", k, (void *)f[1], di.dli_sname, (long)((char *)f[1] - (char *)di.dli_saddr),
                        di.dli_fname ? strrchr(di.dli_fname, '/') ? strrchr(di.dli_fname, '/') + 1 : di.dli_fname : "?");
            else fprintf(stderr, "  host #%d %p\n", k, (void *)f[1]);
            if (f[0] <= fp) break;
            fp = f[0];
        }
    }
    if (rebar_env_on("REBAR_DUMP_HOSTFRAMES")) {
        uint64_t fp2 = uc->uc_mcontext->__ss.__rbp;
        for (int k = 0; k < 12 && fp2 && !(fp2 & 7); k++) {
            uint64_t *f2 = (uint64_t *)fp2;
            if (!f2[1]) break;
            fprintf(stderr, "  hf #%d rbp=%llx ret=%llx prev=%llx words:", k, (unsigned long long)fp2, (unsigned long long)f2[1], (unsigned long long)f2[0]);
            for (int j = -16; j <= 12; j++) fprintf(stderr, " %llx", (unsigned long long)f2[j]);
            fprintf(stderr, "\n");
            if (f2[1] >= 0x7ff9245508a3ull && f2[1] <= 0x7ff924550960ull) {
                uint64_t A_ = f2[-7], B_ = f2[-8], md_ = f2[-12];
                fprintf(stderr, "  cmpframe rbp=%llx A=%llx B=%llx md=%llx\n", (unsigned long long)fp2, (unsigned long long)A_, (unsigned long long)B_, (unsigned long long)md_);
                uint64_t w_[24] = {0}; mach_vm_size_t g_ = 0;
                if (A_ > 0x10000 && mach_vm_read_overwrite(mach_task_self(), (A_ - 0x20) & ~7ull, sizeof w_, (mach_vm_address_t)w_, &g_) == KERN_SUCCESS) { fprintf(stderr, "  A-0x20 words:"); for (int j_ = 0; j_ < 20; j_++) fprintf(stderr, " %llx", (unsigned long long)w_[j_]); fprintf(stderr, "\n"); }
                memset(w_, 0, sizeof w_);
                if (B_ > 0x10000 && mach_vm_read_overwrite(mach_task_self(), (B_ - 0x20) & ~7ull, sizeof w_, (mach_vm_address_t)w_, &g_) == KERN_SUCCESS) { fprintf(stderr, "  B-0x20 words:"); for (int j_ = 0; j_ < 20; j_++) fprintf(stderr, " %llx", (unsigned long long)w_[j_]); fprintf(stderr, "\n"); }
                typedef struct { const char *p; uintptr_t n; } TNP;
                static TNP (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName");
                if (gtn_ && md_ > 0x10000) { TNP nm_ = gtn_((const void *)md_, true); fprintf(stderr, "  cmp type: %.*s\n", (int)(nm_.n < 120 ? nm_.n : 120), nm_.p ? nm_.p : "?"); }
            }
            if (f2[1] == 0x7ff92455015aull) {
                uint64_t rec_ = f2[-1], wt_ = f2[-2];
                fprintf(stderr, "  agdisp rbp=%llx recipe=%llx wt=%llx\n", (unsigned long long)fp2, (unsigned long long)rec_, (unsigned long long)wt_);
                unsigned char rb_[96] = {0}; mach_vm_size_t g_ = 0;
                if (rec_ > 0x10000 && mach_vm_read_overwrite(mach_task_self(), rec_ & ~7ull, sizeof rb_, (mach_vm_address_t)rb_, &g_) == KERN_SUCCESS) { fprintf(stderr, "  recipe bytes @%llx:", (unsigned long long)(rec_ & ~7ull)); for (int j_ = 0; j_ < 48; j_++) fprintf(stderr, " %02x", rb_[j_]); fprintf(stderr, "\n"); }
                uint64_t ww_[8] = {0};
                if (wt_ > 0x10000 && mach_vm_read_overwrite(mach_task_self(), wt_, sizeof ww_, (mach_vm_address_t)ww_, &g_) == KERN_SUCCESS) { fprintf(stderr, "  wt words:"); for (int j_ = 0; j_ < 8; j_++) fprintf(stderr, " %llx", (unsigned long long)ww_[j_]); fprintf(stderr, "\n"); }
                Dl_info di_; if (ww_[1] > 0x10000 && dladdr((void *)ww_[1], &di_) && di_.dli_sname) fprintf(stderr, "  wt[1]=%llx sym %s\n", (unsigned long long)ww_[1], di_.dli_sname);
            }
            if (f2[0] <= fp2) break;
            fp2 = f2[0];
        }
    }
    if (rebar_env_on("REBAR_FAULT_STOP")) kill(getpid(), SIGSTOP);
    _exit(sig == SIGABRT ? 134 : 139);
}

// ---------------------------------------------------------------------- stubs

// ------------------------------------------------- libc++ std::string across the ABI boundary
//
// arm64 libc++ uses the "alternate" std::string layout, the x86_64 libc++ the host runs does not:
//   arm64   long {pointer, size, allocation | 1<<63}   short {chars (up to 22 + NUL) from byte 0, size in byte 23}
//   x86_64  long {allocation | 1, size, pointer}       short {size << 1, chars from byte 1}
// The guest keeps its strings in the arm64 layout (its inline code reads them), so a call into the host's libc++
// that takes or returns one gets host-layout copies of the strings on the C stack, and whatever the callee left
// in them is converted back afterwards. Which arguments are strings comes from the demangled import name
// (str_spec_for, once per import). std::filesystem::path is a std::string as far as layout goes.
static const char k_strT[] = "std::__1::basic_string<char, std::__1::char_traits<char>, std::__1::allocator<char>>";
static const char k_wstrT[] = "std::__1::basic_string<wchar_t, std::__1::char_traits<wchar_t>, std::__1::allocator<wchar_t>>";
static const char k_pathT[] = "std::__1::__fs::filesystem::path";
static char *(*p_demangle)(const char *, char *, size_t *, int *);

static void str_to_host(uint8_t *d, const uint8_t *g) {
    if (g[23] & 0x80) {
        uint64_t w[3];
        memcpy(w, g, 24);
        uint64_t o[3] = {(w[2] & ~(1ull << 63)) | 1, w[1], w[0]};
        memcpy(d, o, 24);
    } else {
        unsigned n = g[23] & 0x7f;
        if (n > 22) n = 22;
        memset(d, 0, 24);
        d[0] = (uint8_t)(n << 1);
        memcpy(d + 1, g, n);
    }
}

static void str_to_guest(uint8_t *g, const uint8_t *d) {
    if (d[0] & 1) {
        uint64_t w[3];
        memcpy(w, d, 24);
        uint64_t o[3] = {w[2], w[1], (w[0] & ~1ull) | (1ull << 63)};
        memcpy(g, o, 24);
    } else {
        unsigned n = d[0] >> 1;
        if (n > 22) n = 22;
        uint8_t o[24] = {0};
        memcpy(o, d + 1, n);
        o[23] = (uint8_t)n;
        memcpy(g, o, 24);
    }
}

// std::system_error(error_code, const std::string &what): the host's constructor builds the message by calling ec.category().message(value), a virtual of a category the guest defined
// (AppleMediaServicesKit has its own); that virtual returns a std::string through a hidden pointer (x86: rdi, arm64: x8), so the host call arrived in the guest with x0 = 0 and faulted.
// The exception is built with the host's system_category (the same value, so what() has a sensible text) and the guest's category pointer is stored afterwards.
static void h_system_error_ctor(CPU *c) {
    uint8_t *self = P(0); uint8_t tmp[24];
    str_to_host(tmp, (const uint8_t *)c->x[3]);
    void (*ctor)(void *, long, const void *, const void *) = HOSTFN("_ZNSt3__112system_errorC2ENS_10error_codeERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE");
    const void *(*sysc)(void) = HOSTFN("_ZNSt3__115system_categoryEv");
    ctor(self, (long)(int)c->x[1], sysc(), tmp);
    *(uint64_t *)(self + 24) = c->x[2];
    c->x[0] = c->x[0];
}

// std::filesystem::path::begin() / end() / iterator::__increment() / __decrement(). A path::iterator is 56 bytes: the current element as a path (a std::string, in the host's layout
// when the host made it), the path it walks (pointer), a string_view of the element inside that path's characters, and a state byte. The host functions parse the path they are
// given, so they get a host-layout copy of it; the iterator that comes back is converted to the guest's layout and made to point at the guest's path and characters again.
static void path_it_to_guest(uint8_t *it, const uint8_t *host_path, uint8_t *guest_path) {
    uint8_t tmp[24]; str_to_guest(tmp, it); memcpy(it, tmp, 24);
    *(uint64_t *)(it + 24) = (uint64_t)guest_path;
    uint64_t e = *(uint64_t *)(it + 32), h = (uint64_t)host_path;
    if (!(host_path[0] & 1) && e >= h && e <= h + 24) *(uint64_t *)(it + 32) = (uint64_t)guest_path + (e - h) - 1;   // a short string's characters: at 1 in the host layout, at 0 in the guest's
}
static void path_it_to_host(uint8_t *hit, const uint8_t *git, uint8_t *host_path, const uint8_t *guest_path) {
    memcpy(hit, git, 56);
    uint8_t tmp[24]; str_to_host(tmp, git); memcpy(hit, tmp, 24);
    str_to_host(host_path, guest_path);
    *(uint64_t *)(hit + 24) = (uint64_t)host_path;
    uint64_t e = *(uint64_t *)(git + 32), g = (uint64_t)guest_path;
    if (!(guest_path[23] & 0x80) && e >= g && e <= g + 24) *(uint64_t *)(hit + 32) = (uint64_t)host_path + (e - g) + 1;
}
H(h_path_begin_end) {   // x0 = the path, x8 = where the iterator goes
    Stub *s = t_last_stub; void *hostfn = s->host ? s->host : dlsym(RTLD_DEFAULT, s->name + 1); uint8_t *gp = (uint8_t *)c->x[0], *git = (uint8_t *)c->x[8];
    uint8_t hp[24], hit[56]; memset(hit, 0, sizeof hit);
    str_to_host(hp, gp);
    c->x[0] = (uint64_t)hp; c->x[8] = (uint64_t)hit;
    t_stk = NULL; host_call(c, hostfn, true);
    path_it_to_guest(hit, hp, gp); memcpy(git, hit, 56);
    c->x[0] = (uint64_t)git;
}
H(h_path_iter_step) {   // x0 = the iterator; both return a reference to it
    Stub *s = t_last_stub; void *hostfn = s->host ? s->host : dlsym(RTLD_DEFAULT, s->name + 1); uint8_t *git = (uint8_t *)c->x[0], *gp = *(uint8_t **)(git + 24);
    uint8_t hp[24], hit[56];
    path_it_to_host(hit, git, hp, gp);
    c->x[0] = (uint64_t)hit;
    t_stk = NULL; host_call(c, hostfn, false);
    path_it_to_guest(hit, hp, gp); memcpy(git, hit, 56);
    c->x[0] = (uint64_t)git;
}

// ---- libffi: ffi_call into a guest function. The host's libffi is the x86_64 one, which would call with the System V convention; an arm64 (Apple) function wants other registers,
// other struct rules and a different stack layout, so for a guest target the call is made here from the cif's types. (Calls to host code still go through the host's ffi_call.)
typedef struct FfiType { uint64_t size; uint16_t align, type; struct FfiType **elements; } FfiType;
typedef struct { int abi; unsigned nargs; FfiType **arg_types; FfiType *rtype; } FfiCif;
static struct { const void *cif; unsigned nfixed; } g_ffi_var[128]; static unsigned g_ffi_var_n;   // cifs made by ffi_prep_cif_var: the arguments from nfixed on are variadic (8-byte stack slots on Apple's arm64)
static void ffi_var_forget(const void *cif) { for (unsigned k = 0; k < 128 && k < g_ffi_var_n; k++) if (g_ffi_var[k].cif == cif) g_ffi_var[k].cif = NULL; }   // (a cif is usually a stack variable: its address is reused)
H(h_ffi_prep_cif_var) {   // (cif, abi, nfixedargs, ntotalargs, rtype, atypes)
    ffi_var_forget((const void *)c->x[0]);
    g_ffi_var[g_ffi_var_n++ % 128].cif = (const void *)c->x[0]; g_ffi_var[(g_ffi_var_n - 1) % 128].nfixed = (unsigned)c->x[2];
    if ((uint32_t)c->x[1] == 1) c->x[1] = 2;
    host_call(c, HOSTFN("ffi_prep_cif_var"), false);
}
H(h_ffi_prep_cif) { ffi_var_forget((const void *)c->x[0]); if ((uint32_t)c->x[1] == 1) c->x[1] = 2; host_call(c, HOSTFN("ffi_prep_cif"), false); }
static int ffi_flat_fp(const FfiType *t, int *kind) {   // the number of float / double members of a type that is a homogeneous floating-point aggregate, else -1
    if (t->type == 2 || t->type == 3) { if (*kind && *kind != t->type) return -1; *kind = t->type; return 1; }
    if (t->type != 13) return -1;
    int n = 0;
    for (FfiType **e = t->elements; e && *e; e++) { int k = ffi_flat_fp(*e, kind); if (k < 0) return -1; n += k; }
    return n;
}
static uint64_t ffi_int_value(const FfiType *t, const void *p) {   // an integer-class argument as the callee expects it: extended to 64 bits
    switch (t->type) {
        case 5: return *(const uint8_t *)p; case 6: return (uint64_t)(int64_t)*(const int8_t *)p;
        case 7: return *(const uint16_t *)p; case 8: return (uint64_t)(int64_t)*(const int16_t *)p;
        case 9: return *(const uint32_t *)p; case 1: case 10: return (uint64_t)(int64_t)*(const int32_t *)p;
        default: return *(const uint64_t *)p;
    }
}
H(h_ffi_call) {   // (cif, fn, rvalue, avalue)
    const FfiCif *cif = (const FfiCif *)c->x[0]; uint64_t fn = c->x[1]; void *rvalue = (void *)c->x[2]; void **av = (void **)c->x[3];
    if (!(in_guest(fn) || guest_owned_code(fn) || fn - g_stub_base < g_stub_size)) { host_call(c, HOSTFN("ffi_call"), false); return; }
    unsigned nfixed = cif->nargs;
    for (int k = g_ffi_var_n > 128 ? 127 : (int)g_ffi_var_n - 1; k >= 0; k--) if (g_ffi_var[k].cif == cif) { nfixed = g_ffi_var[k].nfixed; break; }
    if (rebar_env_on("REBAR_DEBUG_FFI")) { fprintf(stderr, "[ffi_call] fn %llx nargs %u nfixed %u rtype %d size %llu:", (unsigned long long)fn, cif->nargs, nfixed, cif->rtype->type, (unsigned long long)cif->rtype->size); for (unsigned i = 0; i < cif->nargs; i++) fprintf(stderr, " (t%d s%llu v%llx)", cif->arg_types[i]->type, (unsigned long long)cif->arg_types[i]->size, (unsigned long long)*(uint64_t *)av[i]); fprintf(stderr, "\n"); }
    uint64_t xr[8] = {0}; int ngrn = 0, nsrn = 0; VReg vr[8]; memset(vr, 0, sizeof vr);
    uint8_t stk[1024]; size_t so = 0; static __thread uint8_t big[16][256]; int nbig = 0;
    #define STK_PUT(al, sz, src) do { size_t a_ = (al); so = (so + a_ - 1) & ~(a_ - 1); if (so + (sz) <= sizeof stk) memcpy(stk + so, (src), (sz)); so += (sz); } while (0)
    for (unsigned i = 0; i < cif->nargs; i++) {
        const FfiType *t = cif->arg_types[i]; const void *a = av[i]; bool var = i >= nfixed;
        if (t->type == 13) {
            int kind = 0, nfp = ffi_flat_fp(t, &kind);
            if (!var && nfp >= 1 && nfp <= 4) {
                size_t msz = kind == 2 ? 4 : 8;
                if (nsrn + nfp <= 8) { for (int m = 0; m < nfp; m++) memcpy(&vr[nsrn++], (const uint8_t *)a + m * msz, msz); }
                else { nsrn = 8; STK_PUT(8, ((t->size + 7) & ~7ull), a); }
            } else if (t->size > 16) {
                const void *ptr = a; if (t->size <= 256 && nbig < 16) { memcpy(big[nbig], a, t->size); ptr = big[nbig++]; }
                uint64_t v = (uint64_t)ptr; if (!var && ngrn < 8) xr[ngrn++] = v; else STK_PUT(8, 8, &v);
            } else {
                int words = (int)((t->size + 7) / 8); uint64_t w[2] = {0, 0}; memcpy(w, a, t->size);
                if (!var && ngrn + words <= 8) { xr[ngrn++] = w[0]; if (words == 2) xr[ngrn++] = w[1]; }
                else { if (!var) ngrn = 8; STK_PUT(8, (size_t)words * 8, w); }
            }
        } else if (t->type == 2 || t->type == 3) {
            if (!var && nsrn < 8) memcpy(&vr[nsrn++], a, t->type == 2 ? 4 : 8);
            else if (var) { uint64_t w = 0; memcpy(&w, a, t->type == 2 ? 4 : 8); STK_PUT(8, 8, &w); }
            else STK_PUT(t->type == 2 ? 4 : 8, t->type == 2 ? 4 : 8, a);
        } else {
            uint64_t v = ffi_int_value(t, a); size_t sz = t->size > 8 ? 8 : t->size;
            if (!var && ngrn < 8) xr[ngrn++] = v; else if (var) STK_PUT(8, 8, &v); else STK_PUT(sz ? sz : 8, sz ? sz : 8, &v);
        }
    }
    const FfiType *rt = cif->rtype; int rkind = 0, rfp = rt->type == 13 ? ffi_flat_fp(rt, &rkind) : -1; bool rmem = rt->type == 13 && rfp < 1 && rt->size > 16;
    if (rt->type == 13 && rfp > 4) rmem = true;
    CPU saved = *c;
    for (int k = 0; k < 8; k++) { c->x[k] = xr[k]; c->vr[k] = vr[k]; }
    if (rmem) c->x[8] = (uint64_t)rvalue;
    c->sp = (saved.sp - 512 - ((so + 15) & ~15ull)) & ~0xfull; memcpy((void *)c->sp, stk, so < sizeof stk ? so : sizeof stk);
    c->x[30] = stub_addr(STUB_RET); c->pc = fn;
    bool held = gil_release();
    run_until(c, stub_addr(STUB_RET));
    if (held) gil_acquire(); else if (t_have_gil) gil_release();
    uint64_t r0 = c->x[0], r1 = c->x[1]; VReg rv[4]; for (int k = 0; k < 4; k++) rv[k] = c->vr[k];
    *c = saved;
    switch (rt->type) {
        case 0: break;
        case 2: memcpy(rvalue, &rv[0], 4); break;
        case 3: memcpy(rvalue, &rv[0], 8); break;
        case 13:
            if (rfp >= 1 && rfp <= 4) { size_t msz = rkind == 2 ? 4 : 8; for (int m = 0; m < rfp; m++) memcpy((uint8_t *)rvalue + m * msz, &rv[m], msz); }
            else if (!rmem) { uint64_t w[2] = {r0, r1}; memcpy(rvalue, w, rt->size); }
            break;
        case 5: *(uint64_t *)rvalue = (uint8_t)r0; break;
        case 6: *(int64_t *)rvalue = (int8_t)r0; break;
        case 7: *(uint64_t *)rvalue = (uint16_t)r0; break;
        case 8: *(int64_t *)rvalue = (int16_t)r0; break;
        case 9: *(uint64_t *)rvalue = (uint32_t)r0; break;
        case 1: case 10: *(int64_t *)rvalue = (int32_t)r0; break;
        default: *(uint64_t *)rvalue = r0; break;
    }
    #undef STK_PUT
}

// std::wstring: the long form is the same as std::string's; the short form holds up to 4 wchar_t (arm64: characters from byte 0 and the size in byte 23, x86_64: the size << 1 in
// the first 4 bytes and the characters from byte 4).
static void wstr_to_host(uint8_t *d, const uint8_t *g) {
    if (g[23] & 0x80) { str_to_host(d, g); return; }
    unsigned n = g[23] & 0x7f;
    if (n > 4) n = 4;
    memset(d, 0, 24);
    d[0] = (uint8_t)(n << 1);
    memcpy(d + 4, g, n * 4);
}
static void wstr_to_guest(uint8_t *g, const uint8_t *d) {
    if (d[0] & 1) { str_to_guest(g, d); return; }
    unsigned n = d[0] >> 1;
    if (n > 4) n = 4;
    uint8_t o[24] = {0};
    memcpy(o, d + 4, n * 4);
    o[23] = (uint8_t)n;
    memcpy(g, o, 24);
}

static size_t str_type_len(const char *p, bool *wide) {  // length of a "std::string" / "std::wstring" / "std::filesystem::path" type name at p, else 0
    if (wide) *wide = false;
    if (!strncmp(p, k_strT, sizeof k_strT - 1)) return sizeof k_strT - 1;
    if (!strncmp(p, k_wstrT, sizeof k_wstrT - 1)) { if (wide) *wide = true; return sizeof k_wstrT - 1; }
    if (!strncmp(p, k_pathT, sizeof k_pathT - 1)) return sizeof k_pathT - 1;
    return 0;
}

// Itanium mangling gives the return type of function templates only; for the rest, the ones that return a string.
static bool returns_string_by_value(const char *n) {
    if (strstr(n, "9to_stringE") || strstr(n, "6locale4nameEv") || strstr(n, "10error_code7messageEv")) return true;
    if (strstr(n, "12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6substrE")) return true;
    if ((strstr(n, "stringbufI") || strstr(n, "stringstreamI")) && strstr(n, "3strEv")) return true;
    if (strstr(n, "10filesystem")) {
        // (path's own __filename/__stem/... return a string_view in rax:rdx / x0:x1, which needs no conversion)
        static const char *fns[] = {"__absolute", "__canonical", "__read_symlink", "__temp_directory_path", "__weakly_canonical",
                                    "lexically_normal", "lexically_relative", NULL};
        for (const char **f = fns; *f; f++) if (strstr(n, *f)) return true;
        if (strstr(n, "14__current_pathEPNS_10error_codeE")) return true;   // current_path() (the setter, __current_path(const path&, error_code&), returns nothing)
    }
    return false;
}

static char *g_spec_note;  // --string-specs: what str_spec_for decided about the qualifier
static StrSpec *str_spec_for(const char *name) {
    if (strncmp(name, "__Z", 3)) return NULL;
    if (!strstr(name, "12basic_string") && !strstr(name, "10filesystem") && !strstr(name, "stringbuf") && !strstr(name, "stringstream") &&
        !strstr(name, "9to_stringE") && !strstr(name, "10to_wstringE") && !strstr(name, "6locale4nameEv") && !strstr(name, "10error_code7messageEv")) return NULL;
    if (!p_demangle) {
        p_demangle = HOSTFN("__cxa_demangle");
        if (!p_demangle) { void *h = dlopen("/usr/lib/libc++abi.dylib", RTLD_NOW); if (h) p_demangle = dlsym(h, "__cxa_demangle"); }
        if (!p_demangle) return NULL;
    }
    int st = 0;
    char *d = p_demangle(name + 1, NULL, NULL, &st);
    if (!d || st) { free(d); return NULL; }
    for (char *q = d; *q; q++) if (q[0] == '>' && q[1] == ' ' && q[2] == '>') memmove(q + 1, q + 2, strlen(q + 2) + 1);
    StrSpec sp = {0};
    char *rp = strrchr(d, ')'), *lp = rp;
    if (!rp) { free(d); return NULL; }
    for (int depth = 0; lp >= d; lp--) {
        if (*lp == ')') depth++;
        else if (*lp == '(' && --depth == 0) break;
    }
    if (lp < d) { free(d); return NULL; }
    bool const_fn = strstr(rp, "const") != NULL;
    *rp = 0;
    *lp = 0;
    int argi = 0;
    // d is "[return type ]qualified::name[<targs>]": fn is the qualified name, sep its last "::"
    char *fn = d, *sep = NULL;
    {
        int dp = 0;
        for (char *q = d; *q; q++) {
            if (dp == 0 && !strncmp(q, "operator", 8)) { q += 8; while (*q && strchr("<>=!+-*/%&|^~", *q)) q++; q--; continue; }
            if (*q == '<' || *q == '(') dp++;
            else if (*q == '>' || *q == ')') dp--;
            else if (dp == 0 && !strncmp(q, "std::", 5) && (q == d || q[-1] == ' ')) { fn = q; sep = NULL; }
            else if (dp == 0 && q[0] == ':' && q[1] == ':') { sep = q; q++; }
        }
    }
    bool wide0 = false;
    size_t tl = str_type_len(fn, &wide0);
    if (tl && fn[tl] == ':' && fn + tl == sep) {  // a member of std::string / std::wstring / path: this is a string
        const char *cls = (tl == sizeof k_strT - 1 || tl == sizeof k_wstrT - 1) ? "basic_string" : "path", *m = fn + tl + 2;
        bool dtor = m[0] == '~', ctor = !strcmp(m, cls);
        sp.mask |= 1; if (wide0) sp.wide |= 1;
        if (ctor || !strncmp(m, "__init", 6)) sp.uninit |= 1;
        if (!const_fn && !dtor) sp.wb |= 1;
        sp.dtor = dtor;
        argi = 1;
    } else if (sep) {  // a member of some other class takes this in x0, unless it is a namespace or a static function
        size_t ql = (size_t)(sep - fn);
        static const char *spaces[] = {"std", "std::__1", "std::__1::__fs", "std::__1::__fs::filesystem", "std::__1::chrono", NULL};
        bool ns = false;
        for (const char **n = spaces; *n; n++) if (strlen(*n) == ql && !strncmp(fn, *n, ql)) ns = true;
        if (!ns && !strstr(fn, "locale::global") && !strstr(fn, "sync_with_stdio")) argi = 1;
        if (g_spec_note) snprintf(g_spec_note, 400, "%s qualifier: %.*s", argi ? "this" : "no this,", (int)ql, fn);
    }
    {   // a member of std::stringbuf (other than a constructor/destructor) works on the string inside the object
        static const char sbT[] = "std::__1::basic_stringbuf<char, std::__1::char_traits<char>, std::__1::allocator<char>>::";
        if (sep && !strncmp(fn, sbT, sizeof sbT - 1) && fn + sizeof sbT - 3 == sep && strcmp(sep + 2, "basic_stringbuf") && sep[2] != '~')
            sp.sb = true;
    }
    bool retw = false;
    size_t rl = str_type_len(d, &retw);
    if (rl && d[rl] == ' ' && !strncmp(d + rl + 1, "std::", 5)) { sp.sret = true; sp.sretw = retw; }  // a function template returning a string
    bool bad = false;
    char *tok = lp + 1;
    int depth = 0;
    for (char *q = tok;; q++) {
        if (*q == '<' || *q == '(' || *q == '[') depth++;
        else if (*q == '>' || *q == ')' || *q == ']') depth--;
        if (!(depth == 0 && *q == ',') && *q) continue;
        bool last = !*q;
        *q = 0;
        while (*tok == ' ') tok++;
        bool argw = false;
        size_t pl = str_type_len(tok, &argw);
        const char *suf = tok + pl;
        while (*suf == ' ') suf++;
        if (!*tok || !strcmp(tok, "void")) {}
        else if (pl && (!*suf || *suf == '&' || *suf == '*' || !strncmp(suf, "const&", 6) || !strncmp(suf, "const*", 6))) {
            bool cref = !strncmp(suf, "const&", 6) || !strncmp(suf, "const*", 6);
            if (argi < 8) { sp.mask |= 1 << argi; if (argw) sp.wide |= 1 << argi; if (!cref) sp.wb |= 1 << argi; }
            argi++;
        } else if (strstr(tok, "__wrap_iter<char") && !strchr(tok, 0x26)) { if (!sp.iter && argi < 8) sp.iter = (uint8_t)(argi + 1); argi++;   // an iterator into the string: a pointer into its characters
        } else if (!strcmp(tok, "float") || !strcmp(tok, "double")) {  // a vector register, not an integer one
        } else if (!strcmp(tok, "long double") || !strcmp(tok, "...")) { bad = true; break;
        } else if (!strpbrk(tok, "&*") && (!strncmp(tok, "std::__1::basic_string_view<", 28) || !strcmp(tok, "std::__1::error_code") ||
                                           !strcmp(tok, "std::__1::error_condition"))) argi += 2;  // two-register structs
        else argi++;
        if (last) break;
        tok = q + 1;
    }
    free(d);
    if (!sp.sret) sp.sret = returns_string_by_value(name);
    if (strstr(name, "10to_wstringE")) { sp.sret = true; sp.sretw = true; }   // std::to_wstring returns a std::wstring
    if (bad || (!sp.mask && !sp.sret && !sp.sb)) return NULL;
    StrSpec *r = malloc(sizeof *r);
    *r = sp;
    return r;
}

// ---- std::stringbuf
// A stringbuf holds a std::string that the guest's inline code (constructor, destructor) and the host's code
// (overflow, underflow, str(), ... most of them reached through the vtable by the host's own ostream/istream code)
// both work on. Pointer arguments cannot be converted for the latter, so the vtable that guest-built stringbufs
// get is a proxy: its stringbuf entries are stubs that convert the object to the host layout (the string, and the
// get/put pointers that point into its inline buffer), run the real function and convert it back.
// Everything else sees the object in the guest layout.
#define SB_STR 64  // offset of the std::string in a basic_stringbuf<char> (after the 64 bytes of basic_streambuf)
static const int k_sb_ptrs[] = {16, 24, 32, 40, 48, 56, 88};  // eback gptr egptr pbase pptr epptr __hm_
static uint64_t *g_sb_vt;
static __thread uint8_t *t_sb_host[4];  // stringbufs of this thread that are in the host layout right now
static __thread int t_sb_n;
static int stub_new(const char *name, const char *lib, void *host, StubHandler h);

static bool sb_is_proxy(const uint8_t *sb) { return g_sb_vt && *(const uint64_t *)sb == (uint64_t)(g_sb_vt + 2); }
static bool sb_in_host_layout(const uint8_t *sb) {
    for (int k = 0; k < t_sb_n; k++) if (t_sb_host[k] == sb) return true;
    return false;
}
static void sb_shift(uint8_t *sb, uint64_t lo, uint64_t hi, int delta) {
    for (int k = 0; k < 7; k++) {
        uint64_t *p = (uint64_t *)(sb + k_sb_ptrs[k]);
        if (*p >= lo && *p <= hi) *p += delta;
    }
}
static void sb_to_host(uint8_t *sb) {
    uint8_t *s = sb + SB_STR, tmp[24];
    bool is_short = !(s[23] & 0x80);
    str_to_host(tmp, s);
    memcpy(s, tmp, 24);
    if (is_short) sb_shift(sb, (uint64_t)s, (uint64_t)s + 23, +1);
}
static void sb_to_guest(uint8_t *sb) {
    uint8_t *s = sb + SB_STR, tmp[24];
    bool is_short = !(s[0] & 1);
    str_to_guest(tmp, s);
    memcpy(s, tmp, 24);
    if (is_short) sb_shift(sb, (uint64_t)s + 1, (uint64_t)s + 24, -1);
}
static bool sb_enter(uint8_t *sb) {  // true if the caller must convert back
    if (!sb_is_proxy(sb) || sb_in_host_layout(sb)) return false;
    sb_to_host(sb);
    if (t_sb_n < 4) t_sb_host[t_sb_n++] = sb;
    return true;
}
static void sb_leave(uint8_t *sb) {
    if (t_sb_n) t_sb_n--;
    sb_to_guest(sb);
}
static void h_sb_vcall(CPU *c) {
    Stub *s = t_last_stub;
    uint8_t *sb = (uint8_t *)c->x[0];
    bool conv = sb_enter(sb);
    t_stk = NULL;
    host_call(c, s->host, false);
    if (conv) sb_leave(sb);
}
static void h_sb_vdtor(CPU *c) {  // destructors: the object is gone afterwards
    Stub *s = t_last_stub;
    sb_enter((uint8_t *)c->x[0]);
    t_stk = NULL;
    host_call(c, s->host, false);
    if (t_sb_n) t_sb_n--;
}
static uint64_t sb_proxy_vtable(void) {
    if (g_sb_vt) return (uint64_t)g_sb_vt;
    uint64_t *real = HOSTFN("_ZTVNSt3__115basic_stringbufIcNS_11char_traitsIcEENS_9allocatorIcEEEE");
    if (!real) return 0;
    uint64_t *vt = calloc(16, 8);
    memcpy(vt, real, 16 * 8);
    for (int k = 2; k < 16; k++) {  // the entries that are stringbuf's own and so read its string
        Dl_info di;
        if (!dladdr((void *)real[k], &di) || !di.dli_sname || !strstr(di.dli_sname, "basic_stringbuf")) continue;
        char nm[64];
        snprintf(nm, sizeof nm, "<stringbuf vtable %d>", k - 2);
        vt[k] = stub_addr(stub_new(nm, NULL, (void *)real[k], k < 4 ? h_sb_vdtor : h_sb_vcall));
    }
    g_sb_vt = vt;
    return (uint64_t)vt;
}

// A guest whose own operator new / delete replace the system's (Firefox's mozjemalloc in libmozglue) cannot hand its string buffers to the host's libc++: the host would free them with the system
// free, and the buffers the host allocates would later be freed by the guest's free. In that case a long string is given to the host in a copy made with the host's malloc,
// and what comes back is copied into a buffer from the guest's malloc (the old guest buffer is kept when it is big enough, or freed with the guest's free).
static uint64_t find_guest_symbol(const char *name);
static uint64_t g_gmalloc, g_gfree; static int g_galloc = -1;
static bool guest_custom_alloc(void) {
    if (g_galloc < 0) { g_gmalloc = find_guest_symbol("__Znwm"); g_gfree = find_guest_symbol("__ZdlPv"); g_galloc = g_gmalloc && g_gfree; }   // (libc++ allocates its string buffers with operator new / delete)
    return g_galloc == 1;
}
typedef struct { void *hbuf; uint64_t gptr, gcap; } StrCopy;
static void str_to_host_copy(uint8_t *d, const uint8_t *g, bool wide, StrCopy *sc) {
    if (!(g[23] & 0x80)) { if (wide) wstr_to_host(d, g); else str_to_host(d, g); return; }
    uint64_t gp = *(const uint64_t *)g, sz = *(const uint64_t *)(g + 8), cap = *(const uint64_t *)(g + 16) & ~(1ull << 63);
    unsigned es = wide ? 4 : 1;
    if (cap < sz + 1) cap = sz + 1;
    void *hb = malloc(cap * es);
    memcpy(hb, (const void *)gp, (sz + 1) * es);
    sc->hbuf = hb; sc->gptr = gp; sc->gcap = cap;
    uint64_t o[3] = {cap | 1, sz, (uint64_t)hb};
    memcpy(d, o, 24);
}
// the host's string d (host layout) back into the guest string g; returns through *hdata / *gdata where the characters were and are now (for a pointer the call returned into them)
static void str_from_host_copy(uint8_t *g, const uint8_t *d, bool wide, StrCopy *sc, uint64_t *hdata, uint64_t *gdata) {
    *hdata = *gdata = 0;
    if (!(d[0] & 1)) {   // short now: the guest's long buffer, if there was one, is not needed any more
        if (sc->gptr) { call_guest(cur_cpu(), g_gfree, sc->gptr, 0, 0, 0); }
        if (sc->hbuf) free(sc->hbuf);
        if (wide) wstr_to_guest(g, d); else str_to_guest(g, d);
        return;
    }
    uint64_t cap = *(const uint64_t *)d & ~1ull, sz = *(const uint64_t *)(d + 8), hp = *(const uint64_t *)(d + 16);
    unsigned es = wide ? 4 : 1;
    uint64_t gp;
    if (sc->gptr && hp == (uint64_t)sc->hbuf && cap <= sc->gcap) { gp = sc->gptr; cap = sc->gcap; }   // untouched capacity: back into the guest's own buffer
    else { gp = call_guest(cur_cpu(), g_gmalloc, cap * es, 0, 0, 0); if (sc->gptr) call_guest(cur_cpu(), g_gfree, sc->gptr, 0, 0, 0); }
    memcpy((void *)gp, (const void *)hp, (sz + 1) * es);
    uint64_t o[3] = {gp, sz, cap | (1ull << 63)};
    memcpy(g, o, 24);
    *hdata = hp; *gdata = gp;
    free((void *)hp);   // (a host buffer the host call allocated, or the copy given to it; if the host reallocated, it already freed ours)
    sc->hbuf = NULL;
}

static void string_call(CPU *c, Stub *s) {
    const StrSpec *sp = s->str;
    uint64_t gx[9];
    memcpy(gx, c->x, sizeof gx);
    uint8_t tmp[8][24], rtmp[24] = {0};
    int own[8] = {0};
    bool cust = guest_custom_alloc() && !sp->sb;
    StrCopy sc[8]; memset(sc, 0, sizeof sc); uint64_t hd[8] = {0}, gd[8] = {0};
    uint8_t wb = sp->wb;
    for (int k = 0; k < 8; k++) {
        if (!(sp->mask >> k & 1)) continue;
        own[k] = k;
        for (int j = 0; j < k; j++)  // one guest object, one copy (s.append(s))
            if ((sp->mask >> j & 1) && own[j] == j && gx[j] == gx[k]) { own[k] = j; if (sp->wb >> k & 1) wb |= 1 << j; break; }
        if (own[k] == k) {
            if (sp->uninit >> k & 1) memset(tmp[k], 0, 24);
            else if (cust) str_to_host_copy(tmp[k], (const uint8_t *)gx[k], sp->wide >> k & 1, &sc[k]);
            else if (sp->wide >> k & 1) wstr_to_host(tmp[k], (const uint8_t *)gx[k]);
            else str_to_host(tmp[k], (const uint8_t *)gx[k]);
        }
        c->x[k] = (uint64_t)tmp[own[k]];
    }
    uint64_t iter_off = 0; int ik = sp->iter ? sp->iter - 1 : -1;
    if (ik >= 0 && (sp->mask & 1)) {   // the iterator points into the guest's characters: make it point into the host copy at the same offset
        const uint8_t *g = (const uint8_t *)gx[0]; uint64_t gdata = (g[23] & 0x80) ? *(const uint64_t *)g : (uint64_t)g, hdata = (tmp[0][0] & 1) ? *(const uint64_t *)(tmp[0] + 16) : (uint64_t)tmp[0] + 1;
        iter_off = gx[ik] - gdata; c->x[ik] = hdata + iter_off;
    }
    bool sbc = sp->sb && sb_enter((uint8_t *)gx[0]);
    if (sp->sret) c->x[8] = (uint64_t)rtmp;
    t_stk = s->stk;
    if (rebar_env_on("REBAR_DEBUG_STR")) fprintf(stderr, "[string_call %s] x0=%llx x1=%llx x2=%llx x8=%llx s->sret=%d sp->sret=%d stk=%p\n", s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[8], s->sret, sp->sret, (void *)s->stk);
    host_call(c, s->host, s->sret || sp->sret);
    t_stk = NULL;
    if (sbc) sb_leave((uint8_t *)gx[0]);
    if (t_landed) { for (int k = 0; k < 8; k++) if (sc[k].hbuf && (*(uint64_t *)(tmp[k] + 16) == (uint64_t)sc[k].hbuf)) free(sc[k].hbuf); return; }  // an exception went to a guest handler: the guest's strings stay as they were
    uint64_t r = c->x[0];
    if (cust && sp->dtor && sc[0].hbuf) { if (sc[0].gptr) call_guest(c, g_gfree, sc[0].gptr, 0, 0, 0); sc[0].hbuf = NULL; }   // a destructor: the host freed its copy, the guest's own buffer is the guest allocator's to free
    for (int k = 0; k < 8; k++) {
        if (!(sp->mask >> k & 1) || own[k] != k) continue;
        bool wide = sp->wide >> k & 1;
        if (cust && (wb >> k & 1)) str_from_host_copy((uint8_t *)gx[k], tmp[k], wide, &sc[k], &hd[k], &gd[k]);
        else if (cust && sc[k].hbuf) { if ((tmp[k][0] & 1) && *(uint64_t *)(tmp[k] + 16) == (uint64_t)sc[k].hbuf) free(sc[k].hbuf); sc[k].hbuf = NULL; }   // (not written back: the copy is just dropped)
        else if (wb >> k & 1) { if (wide) wstr_to_guest((uint8_t *)gx[k], tmp[k]); else str_to_guest((uint8_t *)gx[k], tmp[k]); }
        if (cust && hd[k] && r >= hd[k] && r <= hd[k] + (*(uint64_t *)((uint8_t *)gx[k] + 8) + 1) * (wide ? 4 : 1)) { r = gd[k] + (r - hd[k]); continue; }   // a pointer into the characters
        uint64_t t = (uint64_t)tmp[k];
        if (ik >= 0 && k == 0) {   // insert / erase return an iterator into the string: the same offset in the guest's characters (after the write-back, which may have moved them)
            const uint8_t *g = (const uint8_t *)gx[0]; uint64_t gdata = (g[23] & 0x80) ? *(const uint64_t *)g : (uint64_t)g, hdata = (tmp[0][0] & 1) ? *(const uint64_t *)(tmp[0] + 16) : (uint64_t)tmp[0] + 1;
            if (r >= hdata && r <= hdata + 4096) { r = gdata + (r - hdata); continue; }
        }
        if (r == t) r = gx[k];  // append/assign/... return *this
        else if (r > t && r < t + 24 && !(tmp[k][0] & 1)) r = gx[k] + (r - t - (wide ? 4 : 1));  // pointer into the inline characters
    }
    if (sp->sret) {
        if (cust) { StrCopy none = {0}; uint64_t h1, g1; str_from_host_copy((uint8_t *)gx[8], rtmp, sp->sretw, &none, &h1, &g1); }
        else if (sp->sretw) wstr_to_guest((uint8_t *)gx[8], rtmp); else str_to_guest((uint8_t *)gx[8], rtmp);
        r = gx[8];
    }
    for (int k = 2; k < 9; k++) c->x[k] = gx[k];  // (x1 may be the second half of a result, as in a string_view)
    c->x[0] = r;
}

// A guest with its own malloc and free (Firefox) frees what it gets from these host functions with its own free: copy the result into memory from the guest's allocator (operator new /
// delete are what libc++ and the guest agree on, but `free` of strdup's result is the guest's: use the guest's malloc for these, which the guest's free matches).
static void heapret_fix(CPU *c, Stub *s, uint64_t out_ptr, uint64_t arg1) {
    static uint64_t gm, gf; if (!gm) { gm = find_guest_symbol("_malloc"); gf = find_guest_symbol("_free"); }
    if (!gm || !gf) return;
    uint64_t p = s->heapret == 2 ? (uint64_t)((int)c->x[0] >= 0 ? *(uint64_t *)out_ptr : 0) : c->x[0];
    if (s->heapret == 1 && !strcmp(s->name, "_getcwd") && out_ptr) return;
    if (s->heapret == 1 && !strncmp(s->name, "_realpath", 9) && arg1) return;   // (realpath into the caller's own buffer returns that buffer)   // (getcwd into the caller's own buffer returns that buffer)
    if (!p || p < 0x10000) return;
    size_t len = strlen((const char *)p);
    uint64_t g = call_guest(c, gm, len + 1, 0, 0, 0);
    if (!g) return;
    memcpy((void *)g, (const void *)p, len + 1);
    free((void *)p);
    if (s->heapret == 2) *(uint64_t *)out_ptr = g; else c->x[0] = g;
}
static inline void apply_landing(CPU *c) {
    if (t_landed) { t_landed = false; c->x[0] = t_pend_x0; c->x[1] = t_pend_x1; }
}

static void stub_call_inner(CPU *c);
static void ensure_host_protocols(const char *m, size_t len);
static void ti_canonicalize_tree(uint64_t ti, int depth);
static bool trace_stub_wanted(const char *name);
// Handlers share the bridge's data and run one at a time; imports that only forward to a host function do not take the lock.
// REBAR_STUBPROF=<file>: calls and time (TSC ticks, GIL waits included) per import, written to <file>.<pid> every 2 s
static const char *g_stubprof;
static const char *g_sp_caller;   // REBAR_STUBPROF_CALLER=<import name>: who calls it (guest return address) and from which thread, written to <file>.<pid>.callers
static struct { uint64_t key, calls, ticks; } g_sp_c[4096];
static void sp_caller_note(uint64_t lr, uint64_t ticks, int idx) {
    uint64_t key = lr | ((uint64_t)idx << 48) | (pthread_main_np() ? 1ull << 63 : 0);
    unsigned h = (unsigned)((key * 0x9E3779B97F4A7C15ull) >> 52);
    for (int k = 0; k < 64; k++) {
        unsigned i = (h + k) & 4095; uint64_t cur = __atomic_load_n(&g_sp_c[i].key, __ATOMIC_RELAXED);
        if (cur == 0) { uint64_t z = 0; if (!__atomic_compare_exchange_n(&g_sp_c[i].key, &z, key, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) { k--; continue; } cur = key; }
        if (cur == key) { __atomic_fetch_add(&g_sp_c[i].calls, 1, __ATOMIC_RELAXED); __atomic_fetch_add(&g_sp_c[i].ticks, ticks, __ATOMIC_RELAXED); return; }
    }
}
static struct { uint64_t calls, ticks, gilwait; } g_sp[MAX_STUBS];
static void *stubprof_thread(void *arg) {
    (void)arg;
    for (;;) {
        sleep(2);
        char name[PATH_MAX], tmp[PATH_MAX]; snprintf(name, sizeof name, "%s.%d", g_stubprof, (int)getpid()); snprintf(tmp, sizeof tmp, "%s.tmp", name);
        FILE *f = fopen(tmp, "w"); if (!f) continue;
        for (int k = 0; k < g_nstubs; k++) if (g_sp[k].calls) fprintf(f, "%s %llu %llu %llu\n", g_stubs[k].name, (unsigned long long)g_sp[k].calls, (unsigned long long)g_sp[k].ticks, (unsigned long long)g_sp[k].gilwait);
        fclose(f); rename(tmp, name);
        if (g_sp_caller) {
            char cn[PATH_MAX], ct[PATH_MAX]; snprintf(cn, sizeof cn, "%s.callers", name); snprintf(ct, sizeof ct, "%s.tmp", cn);
            FILE *cf = fopen(ct, "w");
            if (cf) { for (int k = 0; k < 4096; k++) if (g_sp_c[k].key) fprintf(cf, "%llx %d %llu %llu %s\n", (unsigned long long)(g_sp_c[k].key & 0xffffffffffffull), (int)(g_sp_c[k].key >> 63), (unsigned long long)g_sp_c[k].calls, (unsigned long long)g_sp_c[k].ticks, g_stubs[(g_sp_c[k].key >> 48) & 0x7fff].name); fclose(cf); rename(ct, cn); }
        }
    }
    return NULL;
}
static void stubprof_start(const char *file) { g_stubprof = file; pthread_t th; pthread_create(&th, NULL, stubprof_thread, NULL); pthread_detach(th); }
static struct timespec g_slow_t0;
// An arm64 guest passes Optional<SwiftUI.Transaction>.none as 1: Transaction is a frozen struct in the SDK, so the compiler lays Optional out itself, and on arm64 the first extra inhabitant
// of a struct around a class reference is 1, while the x86_64 SwiftUI (compiled with x86_64's pointer layout) wants 2 (Query(sort:) stored the 1 as a pointer and crashed on the first copy).
// For a Swift import whose demangled signature takes a `Transaction?` the argument register with 1 in it is turned into 2.
static bool param_is_optional_transaction(const char *seg, const char *end) {   // "label: Swift.Optional<SwiftUI.Transaction>" or "label: SwiftUI.Transaction?"
    size_t n = (size_t)(end - seg);
    if (n >= 20 && !strncmp(end - 20, "SwiftUI.Transaction?", 20)) return true;
    for (const char *q = seg; q + 29 <= end; q++) if (!strncmp(q, "Optional<SwiftUI.Transaction>", 29)) return true;
    return false;
}
static uint8_t transaction_arg_mask(const char *mangled) {
    if (!strstr(mangled, "11TransactionVSg")) return 0;
    static char *(*demangle)(const char *, size_t, char *, size_t *, uint32_t);
    if (!demangle) demangle = (char *(*)(const char *, size_t, char *, size_t *, uint32_t))dlsym(RTLD_DEFAULT, "swift_demangle");
    if (!demangle) { void *h = dlopen("/usr/lib/swift/libswiftCore.dylib", RTLD_NOW | RTLD_GLOBAL); if (h) demangle = (char *(*)(const char *, size_t, char *, size_t *, uint32_t))dlsym(h, "swift_demangle"); }
    if (!demangle) return 0;
    const char *m = mangled[0] == '_' ? mangled + 1 : mangled;
    char *d = demangle(m, strlen(m), NULL, NULL, 0);
    if (!d) return 0;
    uint8_t mask = 0; int depth = 0, idx = 0; const char *p = d, *start = NULL;
    for (; *p; p++) {   // the first '(' outside angle brackets opens the parameter list
        if (*p == '<') depth++; else if (*p == '>') depth--; else if (*p == '(' && depth == 0) { start = p + 1; break; }
    }
    if (start) {
        depth = 0; const char *seg = start;
        for (p = start; *p; p++) {
            char ch = *p;
            if (ch == '<' || ch == '(' || ch == '[') depth++;
            else if ((ch == '>' || ch == ']') && depth > 0) depth--;
            else if (ch == ')' && depth == 0) { if (idx < 8 && param_is_optional_transaction(seg, p)) mask |= 1u << idx; break; }
            else if (ch == ')') depth--;
            else if (ch == ',' && depth == 0) { if (idx < 8 && param_is_optional_transaction(seg, p)) mask |= 1u << idx; idx++; seg = p + 1; }
        }
    }
    free(d);
    return mask;
}
static int g_slow_ms;   // REBAR_SLOW_STUB=<ms>: log every import call that takes longer (name, arguments, caller, thread, when)
static void slow_stub_log(CPU *c, uint64_t off, uint64_t lr0, double ms) {
    if (off >= g_stub_size || off / 16 >= (uint64_t)g_nstubs) return;
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    if (!strcmp(g_stubs[off / 16].name, "_objc_msgSend") && c->x[0] > 0x10000 && c->x[1] > 0x10000) {   // which message to which class
        fprintf(stderr, "[slow %.0f ms at %.1fs] [%s %s] from guest 0x%llx thread %p\n", ms, (double)(ts.tv_sec - g_slow_t0.tv_sec) + (double)(ts.tv_nsec - g_slow_t0.tv_nsec) / 1e9,
                class_getName(object_getClass((id)c->x[0])), sel_getName((SEL)c->x[1]), (unsigned long long)lr0, (void *)pthread_self());
        return;
    }
    fprintf(stderr, "[slow %.0f ms at %.1fs] %s(0x%llx, 0x%llx, 0x%llx) from guest 0x%llx thread %p\n", ms, (double)(ts.tv_sec - g_slow_t0.tv_sec) + (double)(ts.tv_nsec - g_slow_t0.tv_nsec) / 1e9, g_stubs[off / 16].name,
            (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)lr0, (void *)pthread_self());
}
static void h_objc_msgSend(CPU *c);
static bool msgsend_fast(CPU *c);
static bool special_fast_id(uint8_t sp) {
    static int on = -1;
    if (on < 0) on = !rebar_env_on("REBAR_NO_RC_FAST");
    return on && ((sp >= 1 && sp <= 6) || (sp >= 15 && sp <= 28));
}
static bool rc_fast_handle(CPU *c, uint8_t sp) {
    if (sp >= 3 && sp <= 6) {
        uint64_t o_ = c->x[0], n_ = c->x[1];
        if (rebar_env_on("REBAR_OLD_UNKNOWN") && (rebar_objc_rc_skip(o_) || !rebar_guest_swift_refcounted(o_))) return true;
        static void *p_[4]; int k_ = (int)sp - 3;
        if (!p_[k_]) { static const char *nm_[] = {"swift_unknownObjectRetain", "swift_unknownObjectRelease", "swift_unknownObjectRetain_n", "swift_unknownObjectRelease_n"}; p_[k_] = dlsym(RTLD_DEFAULT, nm_[k_]); }
        void *f_ = p_[k_];
        if (f_) {
            if (sp == 3) c->x[0] = (uint64_t)((void *(*)(void *))f_)((void *)o_);
            else if (sp == 4) ((void (*)(void *))f_)((void *)o_);
            else if (sp == 5) c->x[0] = (uint64_t)((void *(*)(void *, uintptr_t))f_)((void *)o_, (uintptr_t)n_);
            else ((void (*)(void *, uintptr_t))f_)((void *)o_, (uintptr_t)n_);
        }
        return true;
    }
    if (sp == 21 || sp == 22 || sp == 23 || sp == 24) {
        uint64_t o_ = c->x[0];
        if (sp == 24) return true;
        if (o_) {
            static void *p_aa_, *p_rt_;
            if (sp == 21) { if (!p_aa_) p_aa_ = dlsym(RTLD_DEFAULT, "objc_autorelease"); if (p_aa_) ((void (*)(id))p_aa_)((id)o_); }
            else { if (!p_rt_) p_rt_ = dlsym(RTLD_DEFAULT, "objc_retain"); if (p_rt_) c->x[0] = (uint64_t)((id (*)(id))p_rt_)((id)o_); }
        }
        return true;
    }
    if (sp >= 25 && sp <= 28) {
        static void *p_[4]; int k_ = (int)sp - 25;
        if (!p_[k_]) { static const char *nm_[] = {"swift_beginAccess", "swift_endAccess", "swift_getEnumCaseMultiPayload", "swift_storeEnumTagMultiPayload"}; p_[k_] = dlsym(RTLD_DEFAULT, nm_[k_]); }
        void *f_ = p_[k_];
        if (f_) {
            if (sp == 25) c->x[0] = ((uint64_t (*)(uint64_t, uint64_t, uint64_t))f_)(c->x[0], c->x[1], c->x[2]);
            else if (sp == 26) c->x[0] = ((uint64_t (*)(uint64_t))f_)(c->x[0]);
            else if (sp == 27) c->x[0] = ((uint64_t (*)(uint64_t, uint64_t))f_)(c->x[0], c->x[1]);
            else c->x[0] = ((uint64_t (*)(uint64_t, uint64_t, uint64_t))f_)(c->x[0], c->x[1], c->x[2]);
        }
        return true;
    }
    if (sp == 1 || sp == 2) {
        uint64_t o_ = (uint64_t)c->x[0];
        if (!rebar_objc_rc_skip(o_)) {
            static void *p_rel_, *p_ret_;
            if (sp == 1) { if (!p_rel_) p_rel_ = dlsym(RTLD_DEFAULT, "objc_release"); if (p_rel_) ((void (*)(id))p_rel_)((id)o_); }
            else { if (!p_ret_) p_ret_ = dlsym(RTLD_DEFAULT, "objc_retain"); if (p_ret_) c->x[0] = (uint64_t)((id (*)(id))p_ret_)((id)o_); }
        }
        return true;
    }
    if (sp >= 15 && sp <= 20) {
        uint64_t o_ = c->x[0], n_ = c->x[1];
        static void *p_[6]; int k_ = (int)sp - 15;
        if (!p_[k_]) { static const char *nm_[] = {"swift_retain", "swift_release", "swift_bridgeObjectRetain", "swift_bridgeObjectRelease", "swift_retain_n", "swift_release_n"}; p_[k_] = dlsym(RTLD_DEFAULT, nm_[k_]); }
        void *f_ = p_[k_];
        if (f_) {
            if (sp == 15 || sp == 17) { if (!(sp == 17 && bridge_obj_bogus(o_))) c->x[0] = (uint64_t)((void *(*)(void *))f_)((void *)o_); }
            else if (sp == 16 || sp == 18) { if (!bridge_obj_bogus(o_)) ((void (*)(void *))f_)((void *)o_); }
            else if (sp == 19) { if (!bridge_obj_bogus(o_)) c->x[0] = (uint64_t)((void *(*)(void *, uintptr_t))f_)((void *)o_, (uintptr_t)n_); }
            else if (sp == 20) { if (!bridge_obj_bogus(o_)) ((void (*)(void *, uintptr_t))f_)((void *)o_, (uintptr_t)n_); }
        }
        return true;
    }
    return false;
}
static void stub_call_plain(CPU *c) {
    uint64_t off = c->pc - g_stub_base;
    if (__builtin_expect(off < g_stub_size && off / 16 >= 2 && off / 16 < (uint64_t)g_nstubs && g_stubs[off / 16].handler == h_chkstk_darwin && !g_stubprof && g_slow_ms <= 0, 1)) { c->pc = c->x[30]; return; }   // (the stack probe does nothing: embree's traversal calls it for a 9.7 KB frame millions of times a second)
    if (__builtin_expect(g_slow_ms > 0, 0) && !g_stubprof) {
        struct timespec a, b; uint64_t lr0 = c->x[30], x0 = c->x[0], x1 = c->x[1], x2 = c->x[2];
        bool lock0 = off < g_stub_size && off / 16 >= 2 && off / 16 < (uint64_t)g_nstubs && g_stubs[off / 16].handler && g_stubs[off / 16].handler != h_chkstk_darwin, had0 = t_have_gil;
        clock_gettime(CLOCK_MONOTONIC, &a);
        bool fast0 = off < g_stub_size && off / 16 < (uint64_t)g_nstubs && g_stubs[off / 16].handler == h_objc_msgSend && msgsend_fast(c);   // (timed like the rest: the slow ones are the interesting ones)
        if (fast0) apply_landing(c);
        else {
        if (lock0 && !had0) gil_acquire();
        stub_call_inner(c);
        }
        if (!had0 && t_have_gil) gil_release();
        clock_gettime(CLOCK_MONOTONIC, &b);
        double ms = (double)(b.tv_sec - a.tv_sec) * 1e3 + (double)(b.tv_nsec - a.tv_nsec) / 1e6;
        if (ms >= g_slow_ms) { uint64_t sv[3] = {c->x[0], c->x[1], c->x[2]}; c->x[0] = x0; c->x[1] = x1; c->x[2] = x2; slow_stub_log(c, off, lr0, ms); c->x[0] = sv[0]; c->x[1] = sv[1]; c->x[2] = sv[2]; }
        return;
    }
    if (off < g_stub_size && off / 16 < (uint64_t)g_nstubs && g_stubs[off / 16].handler == h_objc_msgSend && !g_stubprof) {   // objc_msgSend: repeats of a plain send need no bridge lock (msgsend_fast in objc.h)
        bool had_f = t_have_gil;
        t_last_stub = &g_stubs[off / 16]; t_last_lr = c->x[30];
        if (msgsend_fast(c)) {
            apply_landing(c);
            if (!had_f && t_have_gil) gil_release();
            urg_deliver_pending(c);
            return;
        }
    }
    if (off < g_stub_size && off / 16 >= 2 && off / 16 < (uint64_t)g_nstubs) {
        uint8_t sp0_ = g_stubs[off / 16].special;
        if (special_fast_id(sp0_)) { t_last_stub = &g_stubs[off / 16]; t_last_lr = c->x[30]; c->pc = c->x[30]; rc_fast_handle(c, sp0_); urg_deliver_pending(c); return; }
    }
    bool lock = off < g_stub_size && off / 16 >= 2 && off / 16 < (uint64_t)g_nstubs && g_stubs[off / 16].handler && g_stubs[off / 16].handler != h_chkstk_darwin;   // (the stack probe does nothing: taking the bridge lock for it made 1.4 million calls queue up in Blender's renderer threads)
    bool had = t_have_gil;
    if (__builtin_expect(g_stubprof != NULL, 0)) {
        uint64_t t0 = __builtin_ia32_rdtsc(), lr0 = c->x[30];
        if (lock && !had) gil_acquire();
        uint64_t t1 = __builtin_ia32_rdtsc();
        stub_call_inner(c);
        uint64_t t2 = __builtin_ia32_rdtsc();
        if (!had && t_have_gil) gil_release();
        if (g_sp_caller && off < g_stub_size && off / 16 < (uint64_t)g_nstubs) { char nm[80]; snprintf(nm, sizeof nm, ",%s,", g_stubs[off / 16].name); char lst[400]; snprintf(lst, sizeof lst, ",%s,", g_sp_caller); if (strstr(lst, nm)) sp_caller_note(lr0, t2 - t0, (int)(off / 16)); }
        if (off < g_stub_size && off / 16 < (uint64_t)g_nstubs) { int k = (int)(off / 16); __atomic_fetch_add(&g_sp[k].calls, 1, __ATOMIC_RELAXED); __atomic_fetch_add(&g_sp[k].ticks, t2 - t0, __ATOMIC_RELAXED); __atomic_fetch_add(&g_sp[k].gilwait, t1 - t0, __ATOMIC_RELAXED); }
        return;
    }
    if (lock && !had) gil_acquire();
    stub_call_inner(c);
    if (!had && t_have_gil) gil_release();  // (also when an exception that arrived from the host took the lock meanwhile)
    urg_deliver_pending(c);
}
#include "frameprof.h"
static void stub_call(CPU *c) { if (__builtin_expect(!g_fp, 1)) { stub_call_plain(c); return; } fp_stub_call(c); }
// The host's seekoff / seekpos of a stream buffer (reached through the vtable of a buffer the host created, such as an ofstream's filebuf: tellp() ends there) return a 136-byte
// std::fpos by value and seekpos takes one; the type encodings let forward_enc do the sret and by-value conversions.
static const char *host_fn_enc(const char *sym) {
    static const struct { const char *name, *enc; } t[] = {
        {"_ZNSt3__113basic_filebufIcNS_11char_traitsIcEEE7seekoffExNS_8ios_base7seekdirEj", "{fpos=q[16q]}^vqiI"},
        {"_ZNSt3__113basic_filebufIcNS_11char_traitsIcEEE7seekposENS_4fposI11__mbstate_tEEj", "{fpos=q[16q]}^v{fpos=q[16q]}I"},
        {"_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE7seekoffExNS_8ios_base7seekdirEj", "{fpos=q[16q]}^vqiI"},
        {"_ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE7seekposENS_4fposI11__mbstate_tEEj", "{fpos=q[16q]}^v{fpos=q[16q]}I"},
        {"_ZNSt3__115basic_stringbufIcNS_11char_traitsIcEENS_9allocatorIcEEE7seekoffExNS_8ios_base7seekdirEj", "{fpos=q[16q]}^vqiI"},
        {"_ZNSt3__115basic_stringbufIcNS_11char_traitsIcEENS_9allocatorIcEEE7seekposENS_4fposI11__mbstate_tEEj", "{fpos=q[16q]}^v{fpos=q[16q]}I"},
    };
    if (!sym) return NULL;
    for (size_t k = 0; k < sizeof t / sizeof t[0]; k++) if (!strcmp(sym, t[k].name)) return t[k].enc;
    return NULL;
}
static void str_to_guest(uint8_t *g, const uint8_t *d);
static bool host_fn_returns_string(const char *sym) {   // (char only: the wide strings have their own layout conversion)
    if (strncmp(sym, "_ZNKSt3__1", 10)) return false;
    if (strstr(sym, "numpunct") && strstr(sym, "IcE")) return strstr(sym, "11do_grouping") || strstr(sym, "11do_truename") || strstr(sym, "12do_falsename") || strstr(sym, "8groupingEv") || strstr(sym, "8truenameEv") || strstr(sym, "9falsenameEv");
    if (strstr(sym, "moneypunct") && strstr(sym, "IcL")) return strstr(sym, "11do_grouping") || strstr(sym, "14do_curr_symbol") || strstr(sym, "16do_positive_sign") || strstr(sym, "16do_negative_sign");
    return false;
}
// REBAR_PATHMAP=<from>=<to>[:<from>=<to>...]: file names the guest passes to the system calls and library functions below that start with <from> are looked up under <to> (a program built
// for /opt/homebrew running from another prefix, an iOS app's container). The first argument that is a path of a call is rewritten in place of its register, for the call only.
static struct { const char *from, *to; size_t fl, tl; } g_pathmap[8]; static int g_npathmap;
static void pathmap_init(void) {
    static bool done; if (done) return; done = true;
    const char *e = getenv("REBAR_PATHMAP"); if (!e) return;
    char *copy = strdup(e); for (char *tok = strtok(copy, ":"); tok && g_npathmap < 8; tok = strtok(NULL, ":")) {
        char *eq = strchr(tok, '='); if (!eq) continue; *eq = 0; g_pathmap[g_npathmap].from = tok; g_pathmap[g_npathmap].to = eq + 1; g_pathmap[g_npathmap].fl = strlen(tok); g_pathmap[g_npathmap].tl = strlen(eq + 1); g_npathmap++; }
}
static const char *pathmap_apply(const char *p) {
    static __thread char ring[8][PATH_MAX]; static __thread int slot;
    for (int k = 0; k < g_npathmap; k++)
        if (!strncmp(p, g_pathmap[k].from, g_pathmap[k].fl) && (p[g_pathmap[k].fl] == '/' || !p[g_pathmap[k].fl])) {
            char *o = ring[slot++ & 7]; snprintf(o, PATH_MAX, "%s%s", g_pathmap[k].to, p + g_pathmap[k].fl); return o; }
    return p;
}
static uint8_t pathmask_for(const char *name) {   // bit k: argument k is a path
    static const struct { const char *n; uint8_t m; } t[] = {
        {"_open", 1}, {"_openat", 2}, {"_stat", 1}, {"_lstat", 1}, {"_fstatat", 2}, {"_access", 1}, {"_faccessat", 2}, {"_opendir", 1}, {"_fopen", 1}, {"_freopen", 1}, {"_readlink", 1}, {"_readlinkat", 2},
        {"_realpath", 1}, {"_execve", 1}, {"_execv", 1}, {"_execvp", 1}, {"_posix_spawn", 2}, {"_posix_spawnp", 2}, {"_chdir", 1}, {"_mkdir", 1}, {"_mkdirat", 2}, {"_rmdir", 1}, {"_unlink", 1},
        {"_unlinkat", 2}, {"_rename", 3}, {"_chmod", 1}, {"_chown", 1}, {"_lchown", 1}, {"_utimes", 1}, {"_symlink", 2}, {"_link", 3}, {"_truncate", 1}, {"_statfs", 1}, {"_pathconf", 1}, {"_scandir", 1},
        {"_getattrlist", 1}, {"_setxattr", 1}, {"_getxattr", 1}, {"_listxattr", 1}, {"_removexattr", 1}, {"_mkfifo", 1}, {"_mknod", 1}, {"_creat", 1}, {"_dlopen", 1}, {"_glob", 1}, {"_utime", 1}, {"_lutimes", 1},
        {"_chroot", 1}, {"_ftw", 1}, {"_nftw", 1}, {"_fts_open", 1}, {"_copyfile", 3}, {"_clonefile", 3}, {"_renamex_np", 3}, {"_exchangedata", 3}, {"_mount", 2}, {"_unmount", 1}, {"_utimensat", 2}, {"_fchmodat", 2},
    };
    char base[64]; size_t n = 0; while (name[n] && name[n] != '$' && n < 63) { base[n] = name[n]; n++; } base[n] = 0;
    for (size_t k = 0; k < sizeof t / sizeof t[0]; k++) if (!strcmp(base, t[k].n)) return t[k].m;
    return 0;
}
// A Swift String that a host Swift function returns (Foundation's URL.path ...). The host here is macOS 15, whose Foundation hands out a lazily bridged NSString (a "foreign" String: the count in
// its word is the UTF-16 length, the object word 0x5...); the code of an Xcode built for macOS 26 was compiled against a Foundation that returns native Strings, and counts its bytes inline
// (SymbolCacheIndexing compared a 122-byte path with a 119-unit one and trapped: Xcode died while indexing a project). Such a result is turned into a native String
// (String(cString:)); the NSString it held is released. REBAR_NO_NATIVE_STRINGS=1 turns it off.
static void swift_string_to_native(CPU *c) {
    static int off = -1; if (off < 0) off = rebar_env_on("REBAR_NO_NATIVE_STRINGS");
    if (off || (c->x[1] >> 60) != 0x5 || (c->x[0] >> 48) > 0x7fff) return;
    static uint64_t (*cfstr_len)(const void *); static bool (*cfstr_get)(const void *, char *, long, uint32_t); typedef struct { uint64_t a, b; } SwStr2; static SwStr2 (*mk)(const char *); static void (*rel)(uint64_t);
    if (!mk) {
        cfstr_len = dlsym(RTLD_DEFAULT, "CFStringGetLength"); cfstr_get = dlsym(RTLD_DEFAULT, "CFStringGetCString");
        mk = dlsym(RTLD_DEFAULT, "$sSS7cStringSSSPys4Int8VG_tcfC"); rel = dlsym(RTLD_DEFAULT, "swift_bridgeObjectRelease");
        if (!mk) mk = (void *)1;
    }
    if (mk == (void *)1 || !cfstr_len || !cfstr_get || !rel) return;
    const void *ns = (const void *)(c->x[1] & 0x00ffffffffffffffull);
    long n = (long)cfstr_len(ns) * 3 + 4;
    char *buf = malloc((size_t)n);
    if (!buf) return;
    if (cfstr_get(ns, buf, n, 0x08000100)) {
        uint64_t old = c->x[1];
        SwStr2 r = mk(buf);
        c->x[0] = r.a; c->x[1] = r.b;
        rel(old);
    }
    free(buf);
}
// SwiftUI's State / Binding hand a generic Value across the boundary by pointer. When Value holds an Optional<any P> (or Optional<Optional<any P>>, a struct wrapping one) the "none" of an outer enum or
// optional is an extra inhabitant of the existential's metadata word (offset 0x18): arm64 code writes and reads index i as i, the host's runtime as 2 * (i + 1) (measured: Optional<any P>.none is 0 for arm64 code and 2 for the host's State). A value the host getter wrote for the guest is converted down, a value the guest passes to the host setter up. Only a small non-zero metadata word is touched (a real metadata is a pointer).
// REBAR_NO_XI_STATE=1 turns it off; REBAR_TRACE_XIST=1 logs each conversion.
static bool xi_has_opt_existential(uint64_t md) {
    for (int d = 0; d < 3 && md > 0x10000 && md < 0x7fffffffffffull; d++) {
        uint64_t k = *(uint64_t *)md;
        if (k == 0x303) { uint64_t vt = *(uint64_t *)(md - 8); return vt > 0x10000 && ((uint64_t *)vt)[8] == 40; }   // an opaque existential with one witness table: 5 words
        if (k == 0x202) md = ((uint64_t *)md)[2];                  // Optional<Wrapped>
        else if (k == 0x200 && d == 0) md = ((uint64_t *)md)[2];   // a struct generic over it (first generic argument)
        else return false;
    }
    return false;
}
static void xi_state_convert(uint64_t buf, uint64_t md, bool to_host, const char *name) {
    if (buf < 0x10000 || md < 0x10000 || md >= 0x7fffffffffffull || !xi_has_opt_existential(md)) return;
    uint64_t *w = (uint64_t *)(buf + 0x18), v = *w;
    if (to_host ? (v >= 1 && v <= 0x7ff) : (v >= 2 && v <= 0xffe && !(v & 1))) {
        *w = to_host ? (v + 1) << 1 : (v >> 1) - 1;   // (the host's index i is the word 2 * (i + 1), arm64's is i)
        static int n; if (getenv("REBAR_TRACE_XIST") && n++ < 20) fprintf(stderr, "[xi-state] %s %s: %llx -> %llx\n", name, to_host ? "to host" : "to guest", (unsigned long long)v, (unsigned long long)*w);
    }
}
// ---- arm64<->x86_64 Swift extra-inhabitant value converter
//
// arm64 encodes an enum's spare-bit extra-inhabitant index as i; x86_64 reserves bit0 for ObjC
// tagged pointers and encodes it as i<<1.  A value built by the arm64 guest (e.g. a nil nested
// Optional whose spare-bit leaf word is 1) is misread by the x86_64 host as .some (2), which
// SwiftUI/AttributeGraph then dereferences and crashes on relaunch.  Walk a host-stored Swift
// value using a layout plan built once per type metadata and translate every pointer spare-bit
// leaf word from arm64 numbering to x86_64 numbering at the AGGraph boundary.  Idempotent: only
// odd small words are rewritten, so already host-encoded (even) values are left alone.  Types
// whose value-witness table is guest-compiled (arm64 code) are left untouched: the guest reads
// its own arm64 numbering.  Gated by REBAR_NO_XI_CONV (set to disable).
static uint64_t xi_rd8(uint64_t a) {
    if (a < 0x1000 || a > 0x7fffffffffffULL) return 0;
    return *(const volatile uint64_t *)(uintptr_t)a;
}
static uint64_t xi_rd8_safe(uint64_t a) {
    if (a < 0x1000 || a > 0x7fffffffffffULL) return 0;
    static __thread uint64_t sp_[512];
    uint64_t pg_ = a & ~0xfffULL; unsigned h_ = (unsigned)((pg_ >> 12) * 2654435761u) & 511;
    if (sp_[h_] == pg_) return *(volatile uint64_t *)(uintptr_t)a;
    uint64_t v = 0; mach_vm_size_t g = 0;
    if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)a, 8, (mach_vm_address_t)&v, &g) != KERN_SUCCESS || g != 8) return 0;
    sp_[h_] = pg_;
    return v;
}
static int xi_wr8(uint64_t a, uint64_t v) {
    if (a < 0x1000 || a > 0x7fffffffffffULL) return 0;
    // AGGraph conversion writes once per leaf, thousands of times per UI frame: mach_vm_write
    // is a Mach syscall, so remember pages it succeeded on and store directly next time.
    static __thread uint64_t xi_wp[1024];
    uint64_t pg = a & ~0xfffULL;
    unsigned h = (unsigned)((pg >> 12) * 2654435761u) & 1023;
    if (xi_wp[h] == pg) { *(volatile uint64_t *)(uintptr_t)a = v; return 1; }
    if (mach_vm_write(mach_task_self(), (mach_vm_address_t)a, (pointer_t)&v, 8) != KERN_SUCCESS) return 0;
    xi_wp[h] = pg;
    return 1;
}
static uint64_t xi_vwt(uint64_t md) { return xi_rd8(md - 8); }
static uint64_t xi_kind(uint64_t md) {
    uint64_t k = xi_rd8(md);
    if (k == 0) return 0;
    if (k > 0x7ff) k = 0;
    return k;
}
static uint64_t xi_field(uint64_t vwt, int off) { return xi_rd8(vwt + (uint64_t)off); }
static uint64_t xi_size(uint64_t md) { uint64_t v = xi_vwt(md); return v ? xi_field(v, 0x40) : 0; }
static uint64_t xi_extra(uint64_t md) { uint64_t v = xi_vwt(md); return v ? (xi_field(v, 0x54) & 0xffffffffULL) : 0; }
static uint64_t xi_flags(uint64_t md) { uint64_t v = xi_vwt(md); return v ? (xi_field(v, 0x50) & 0xffffffffULL) : 0; }
static size_t xi_manglen(const uint8_t *q) {
    const uint8_t *s = q;
    while (*q) { uint8_t c = *q; if (c >= 0x01 && c <= 0x17) q += 4; else if (c >= 0x18 && c <= 0x1f) q += 8; q++; }
    return (size_t)(q - s);
}
static void *g_xi_tbm = NULL;
static uint64_t xi_resolve_type(const char *name, size_t len, uint64_t context, uint64_t genericArgs) {
    if (!g_xi_tbm) { g_xi_tbm = dlsym(RTLD_DEFAULT, "swift_getTypeByMangledNameInContext"); if (!g_xi_tbm) g_xi_tbm = dlsym(RTLD_DEFAULT, "swift_getTypeByMangledNameInContext2"); }
    if (!g_xi_tbm) return 0;
    typedef uint64_t (*TBM)(const char *, size_t, uint64_t, uint64_t);
    return ((TBM)g_xi_tbm)(name, len, context, genericArgs);
}
static uint64_t xi_field_md(uint64_t rec, uint64_t context, uint64_t genericArgs) {
    uint64_t rel = xi_rd8(rec + 4) & 0xffffffffULL;
    if (!rel) return 0;
    const uint8_t *mp = (const uint8_t *)(uintptr_t)(rec + 4 + (int32_t)rel);
    size_t len = xi_manglen(mp);
    if (len == 0 || len > 256) return 0;
    // Must pass the original pointer: symbolic references inside a mangled name are relative
    // to the address of the 4-byte offset inside the name in its original location.
    return xi_resolve_type((const char *)mp, len, context, genericArgs);
}
// A plan is the translation of one type's layout into the leaves that carry spare-bit extra
// inhabitants.  Building it resolves field types once; applying it is just pointer arithmetic
// and direct loads/stores (the hot path: AGGraphGetValue/SetValue are called thousands of
// times a second, so nothing here may do a syscall per field or re-resolve metadata).
typedef struct XPlan XPlan;
typedef struct { uint32_t off; XPlan *p; } XPChild;
typedef struct { uint8_t indirect; XPlan *p; } XPCase;
struct XPlan {
    uint8_t kind;       // 0 none, 1 leaf, 2 group, 3 Optional with trailing tag, 4 enum, 5 opaque existential metadata word
    uint32_t aux;       // 3: offset of the Optional tag byte, 5: offset of the metadata word
    uint64_t md;        // 4: enum metadata (tag function argument)
    uint64_t tagfn;     // 4: getEnumTag function pointer
    uint64_t flags;     // 4: enum flags
    uint32_t n;         // 2: children, 4: cases
    XPChild *child;
    XPCase *cases;
    XPlan *sub;         // 3: wrapped plan
};
static const XPlan g_xi_plan_none = {0};
static const XPlan g_xi_plan_leaf = {1};
static const XPlan g_xi_plan_exist = {5, 0x18};
static void xi_leaf_fast(uint64_t addr) {
    uint64_t w = xi_rd8(addr);
    if (w == 0 || w >= 0x10000 || !(w & 1)) return;
    { static int tr = -1; if (tr < 0) tr = rebar_env_on("REBAR_TRACE_XI_CONV"); if (tr) { static int n; if (n++ < 80) fprintf(stderr, "[xileaf] %llx: %llx -> %llx\n", (unsigned long long)addr, (unsigned long long)w, (unsigned long long)(w << 1)); } }
    xi_wr8(addr, w << 1);
}
static void xi_plan_run_dir(uint8_t *ptr, const XPlan *p, bool to_host) {
    switch (p->kind) {
        case 1: {
            uint64_t w = xi_rd8((uint64_t)(uintptr_t)ptr);
            if (to_host) { if (w && w < 0x10000 && (w & 1)) { static int trc_ = -1; if (trc_ < 0) trc_ = rebar_env_on("REBAR_TRACE_XI_CONV") != NULL; if (trc_ && w < 0x1000) { static int n_; if (n_++ < 600) fprintf(stderr, "[xiconv leaf] ptr=%llx %llx -> %llx\n", (unsigned long long)(uintptr_t)ptr, (unsigned long long)w, (unsigned long long)(w << 1)); } xi_wr8((uint64_t)(uintptr_t)ptr, w << 1); } }
            else if (w >= 2 && w <= 0xffe && !(w & 1)) xi_wr8((uint64_t)(uintptr_t)ptr, w >> 1);
        } break;
        case 5: {
            uint64_t a = (uint64_t)(uintptr_t)ptr + p->aux, w = xi_rd8(a);
            if (to_host) { if (w <= 0x7ff) xi_wr8(a, (w + 1) << 1); }
            else if (w >= 2 && w <= 0xffe && !(w & 1)) xi_wr8(a, (w >> 1) - 1);
        } break;
        case 2: for (uint32_t i = 0; i < p->n; i++) xi_plan_run_dir(ptr + p->child[i].off, p->child[i].p, to_host); break;
        case 3: if (ptr[p->aux] == 0) xi_plan_run_dir(ptr, p->sub, to_host); break;
        case 4: {
            uint64_t tag = 0;
            if (p->tagfn && (p->flags & 0x200000)) tag = ((uint64_t (*)(uint8_t *, uint64_t))(uintptr_t)p->tagfn)(ptr, p->md);
            if (tag >= p->n) break;
            const XPCase *cs = &p->cases[tag];
            if (cs->indirect) {
                uint64_t box = xi_rd8_safe((uint64_t)(uintptr_t)ptr);
                if (box > 0x1000) xi_plan_run_dir((uint8_t *)(uintptr_t)(box + 16), cs->p, to_host);
            } else xi_plan_run_dir(ptr, cs->p, to_host);
        } break;
        default: break;
    }
}
static void xi_plan_run(uint8_t *ptr, const XPlan *p) { xi_plan_run_dir(ptr, p, true); }
// Does the host runtime treat this type's spare-bit extra inhabitants in the arm64 numbering
// (index i -> value i) rather than the native x86 numbering (i << 1)?  The retainable-box VWT
// readers in libswiftCore are patched to arm64 numbering, so any type whose extra inhabitants
// come through that path is already decoded correctly by the host without an AG conversion.
// Probe the type's getEnumTagSinglePayload witness: with an odd pattern (1) it returns a tag
// only under arm64 numbering; native x86 treats odd small values as tagged pointers (tag 0).
static int xi_host_extra_arm64(uint64_t md) {
    if (!md || md < 0x10000) return 0;
    if (xi_extra(md) == 0) return 0;
    uint64_t vwt = xi_vwt(md);
    if (!vwt || vwt < 0x10000) return 0;
    uint64_t fn = xi_field(vwt, 0x30);
    if (!fn || fn < 0x10000) return 0;
    uint64_t sz = xi_size(md); if (sz < 8 || sz > (1u << 20)) return 0;
    typedef unsigned (*GT)(uint8_t *, unsigned, uint64_t);
    GT g = (GT)(uintptr_t)fn;
    uint8_t sbuf[64], *buf = sbuf; if (sz > sizeof sbuf) { buf = (uint8_t *)malloc((size_t)sz); if (!buf) return 0; }
    memset(buf, 0, (size_t)sz);
    static __thread int in_probe; if (in_probe) return 0; in_probe = 1;
    char dbgptn_[160] = "?";
    static int dbgpr_ = -1; if (dbgpr_ < 0) dbgpr_ = getenv("REBAR_TRACE_XI_PROBE_ALL") != NULL;
    if (dbgpr_) { static int dpn_; if (dpn_++ < 80) { typedef struct { const char *p; uintptr_t n; } TNPX; static TNPX (*gtnx_)(const void *, bool); if (!gtnx_) gtnx_ = (TNPX (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtnx_) { TNPX tx_ = gtnx_((const void *)md, true); if (tx_.p) { size_t lx_ = tx_.n < 150 ? tx_.n : 150; memcpy(dbgptn_, tx_.p, lx_); dbgptn_[lx_] = 0; } } fprintf(stderr, "[xiprobe-enter] md=%llx sz=%llu extra=%x type=%.150s\n", (unsigned long long)md, (unsigned long long)xi_size(md), (unsigned)xi_extra(md), dbgptn_); } }
    int res = 0;
    for (uint64_t off = 0; off + 8 <= sz && !res; off += 8) {
        volatile uint64_t *q = (volatile uint64_t *)(buf + off);
        unsigned t0 = g(buf, 1, md);
        if (t0 != 0) continue;
        *q = 1; unsigned t1 = g(buf, 1, md);
        *q = 2; unsigned t2 = g(buf, 1, md);
        *q = 0;
        if (t1 == 1) {
            res = 1;
            static int pr_ = -1; if (pr_ < 0) pr_ = rebar_env_on("REBAR_TRACE_XI_PROBE") != NULL;
            if (pr_) { static int pn_; if (pn_++ < 120) { char ptn_[160]="?"; typedef struct { const char *p; uintptr_t n; } TNPX; static TNPX (*gtnx_)(const void *, bool); if (!gtnx_) gtnx_ = (TNPX (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtnx_) { TNPX tx_ = gtnx_((const void *)md, true); if (tx_.p) { size_t lx_ = tx_.n < 150 ? tx_.n : 150; memcpy(ptn_, tx_.p, lx_); ptn_[lx_] = 0; } } fprintf(stderr, "[xiprobe-arm64] md=%llx off=%llu off=%llu t1=%u t2=%u type=%.150s\n", (unsigned long long)md, (unsigned long long)off, (unsigned long long)off, t1, t2, ptn_); } }
        }
    }
    if (dbgpr_) { static int dpn2_; if (dpn2_++ < 80) fprintf(stderr, "[xiprobe-result] res=%d type=%.150s\n", res, dbgptn_); }
    in_probe = 0;
    if (buf != sbuf) free(buf);
    return res;
}static XPlan *xi_plan_get(uint64_t md, int depth);
static XPlan *xi_plan_build(uint64_t md, int depth) {
    if (!md || md < 0x1000 || depth > 48) return (XPlan *)&g_xi_plan_none;
    uint64_t vw = xi_vwt(md);
    static int skipg = -1; if (skipg < 0) skipg = !rebar_env_on("REBAR_XI_NO_SKIP_GUESTVWT");
    if (skipg && vw > 0x10000) {
        uint64_t f0 = xi_rd8(vw), f1 = xi_rd8(vw + 8), f2 = xi_rd8(vw + 0x10), f3 = xi_rd8(vw + 0x18);
        if ((f0 >= 0x100000000ULL && f0 < 0x200000000ULL) || (f1 >= 0x100000000ULL && f1 < 0x200000000ULL) ||
            (f2 >= 0x100000000ULL && f2 < 0x200000000ULL) || (f3 >= 0x100000000ULL && f3 < 0x200000000ULL))
            return (XPlan *)&g_xi_plan_none;
    }
    uint64_t k = xi_kind(md);
    if (k == 0 || k == 0x203 || k == 0x204 || k == 0x305) return (XPlan *)&g_xi_plan_leaf;
    if (k == 0x100 || k == 0x300)
        return (xi_size(md) == 8 && xi_extra(md) > 0) ? (XPlan *)&g_xi_plan_leaf : (XPlan *)&g_xi_plan_none;
    if (k == 0x200) {
        uint64_t desc = xi_rd8(md + 8);
        if (!desc || desc < 0x1000) return (XPlan *)&g_xi_plan_none;
        uint64_t fd = desc + 16 + (int32_t)xi_rd8(desc + 16);
        if (!fd) return (XPlan *)&g_xi_plan_none;
        uint64_t fds = xi_rd8(fd + 10) & 0xffffULL, nf = xi_rd8(fd + 12) & 0xffffffffULL;
        if (fds < 8 || fds > 64 || nf > 1024) return (XPlan *)&g_xi_plan_none;
        if (!nf) return (XPlan *)&g_xi_plan_none;
        uint64_t fov = xi_rd8(desc + 24) & 0xffffffffULL;
        uint64_t fovbase = md + fov * 8;
        XPChild *ch = (XPChild *)calloc((size_t)nf, sizeof *ch);
        if (!ch) return (XPlan *)&g_xi_plan_none;
        uint32_t nc = 0;
        for (uint64_t i = 0; i < nf; i++) {
            uint64_t rec = fd + 16 + i * fds;
            uint64_t off = xi_rd8(fovbase + i * 4) & 0xffffffffULL;
            uint64_t fmd = xi_field_md(rec, desc, md + 0x10);
            { static int pdbg_ = -1; if (pdbg_ < 0) pdbg_ = rebar_env_on("REBAR_TRACE_XI_PLAN") != NULL; if (pdbg_ && (xi_size(md) <= 8 || (xi_size(md) == 156 && nf <= 4))) { char tn_[150]="?"; typedef struct { const char *p; uintptr_t n; } TNP_; static TNP_ (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP_ (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); char mtn_[150]="?"; if (gtn_) { TNP_ t_ = gtn_((const void *)md, true); if (t_.p) { size_t l_ = t_.n < 140 ? t_.n : 140; memcpy(tn_, t_.p, l_); tn_[l_] = 0; } TNP_ f_ = fmd ? gtn_((const void *)fmd, true) : (TNP_){0,0}; if (f_.p) { size_t l_ = f_.n < 140 ? f_.n : 140; memcpy(mtn_, f_.p, l_); mtn_[l_] = 0; } } fprintf(stderr, "[xiplan] md=%llx type=%s field%llu off=%llu fmd=%llx ftype=%s\n", (unsigned long long)md, tn_, (unsigned long long)i, (unsigned long long)off, (unsigned long long)fmd, mtn_); } }
            if (!fmd || off > 0x100000) continue;
            XPlan *cp = xi_plan_get(fmd, depth + 1);
            if (cp && cp->kind) { ch[nc].off = (uint32_t)off; ch[nc].p = cp; nc++; }
        }
        if (!nc) { free(ch); return (XPlan *)&g_xi_plan_none; }
        XPlan *p = (XPlan *)calloc(1, sizeof *p);
        if (!p) { free(ch); return (XPlan *)&g_xi_plan_none; }
        p->kind = 2; p->n = nc; p->child = ch;
        return p;
    }
    if (k == 0x301) {
        uint64_t ne = xi_rd8(md + 8);
        if (!ne || ne > 1024) return (XPlan *)&g_xi_plan_none;
        XPChild *ch = (XPChild *)calloc((size_t)ne, sizeof *ch);
        if (!ch) return (XPlan *)&g_xi_plan_none;
        uint32_t nc = 0;
        for (uint64_t i = 0; i < ne; i++) {
            uint64_t el = md + 24 + i * 16;
            uint64_t fmd = xi_rd8(el), off = xi_rd8(el + 8);
            { static int pdbg_ = -1; if (pdbg_ < 0) pdbg_ = rebar_env_on("REBAR_TRACE_XI_PLAN") != NULL; if (pdbg_ && ne >= 2 && xi_size(md) >= 100 && xi_size(md) < 1000) { char etn_[150]="?"; char ttn_[150]="?"; typedef struct { const char *p; uintptr_t n; } TNP_; static TNP_ (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP_ (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn_) { TNP_ t_ = gtn_((const void *)md, true); if (t_.p) { size_t l_ = t_.n < 140 ? t_.n : 140; memcpy(ttn_, t_.p, l_); ttn_[l_] = 0; } TNP_ f_ = fmd ? gtn_((const void *)fmd, true) : (TNP_){0,0}; if (f_.p) { size_t l_ = f_.n < 140 ? f_.n : 140; memcpy(etn_, f_.p, l_); etn_[l_] = 0; } } if (strstr(ttn_, "ToolbarContent")) fprintf(stderr, "[xiplan-tuple] md=%llx type=%.80s el%llu off=%llu fmd=%llx ftype=%.100s\n", (unsigned long long)md, ttn_, (unsigned long long)i, (unsigned long long)off, (unsigned long long)fmd, etn_); } }
            if (!fmd || off > 0x100000) continue;
            XPlan *cp = xi_plan_get(fmd, depth + 1);
            if (cp && cp->kind) { ch[nc].off = (uint32_t)off; ch[nc].p = cp; nc++; }
        }
        if (!nc) { free(ch); return (XPlan *)&g_xi_plan_none; }
        XPlan *p = (XPlan *)calloc(1, sizeof *p);
        if (!p) { free(ch); return (XPlan *)&g_xi_plan_none; }
        p->kind = 2; p->n = nc; p->child = ch;
        return p;
    }
    if (k == 0x202) {
        uint64_t wrapped = xi_rd8(md + 0x10);
        if (!wrapped || wrapped < 0x1000) return (XPlan *)&g_xi_plan_none;
        { static int nopr_ = -1; if (nopr_ < 0) nopr_ = getenv("REBAR_NO_XI_PROBE") != NULL; if (!nopr_ && xi_host_extra_arm64(wrapped)) return (XPlan *)&g_xi_plan_none; }
        { static int od_ = -1; if (od_ < 0) od_ = rebar_env_on("REBAR_TRACE_XI_PLAN") != NULL; if (od_) { char wtn_[150]="?"; typedef struct { const char *p; uintptr_t n; } TNP_; static TNP_ (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP_ (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn_) { TNP_ t_ = gtn_((const void *)wrapped, true); if (t_.p) { size_t l_ = t_.n < 140 ? t_.n : 140; memcpy(wtn_, t_.p, l_); wtn_[l_] = 0; } } if (!strcmp(wtn_, "SwiftUI.LimitedAvailabilityToolbarContent") || strstr(wtn_, "TupleToolbarContent<(Swift.Optional<SwiftUI.LimitedAvailabilityToolbarContent>") != NULL) { uint64_t vw_ = xi_vwt(wrapped); uint64_t tf_ = xi_field(vw_, 0x30); fprintf(stderr, "[xiopt] md=%llx wrapped=%llx wtype=%s optsz=%llu opextra=%x wrappedsz=%llu wrappedextra=%x wgettag=%llx", (unsigned long long)md, (unsigned long long)wrapped, wtn_, (unsigned long long)xi_size(md), (unsigned)xi_extra(md), (unsigned long long)xi_size(wrapped), (unsigned)xi_extra(wrapped), (unsigned long long)tf_); if (tf_) { uint64_t (*gt_)(uint8_t *, uint32_t, uint64_t) = (uint64_t (*)(uint8_t *, uint32_t, uint64_t))(uintptr_t)tf_; for (int vi_ = 0; vi_ < 9; vi_++) { uint64_t av_[8] = {0}; av_[0] = (uint64_t)(vi_ == 8 ? 0x7ff700001000ULL : (uint64_t)(vi_ == 7 ? 4 : vi_)); unsigned tg_ = (unsigned)gt_((uint8_t *)av_, 1, wrapped); fprintf(stderr, " v%d->t=%u", vi_, tg_); } } fprintf(stderr, "\n"); } } }
        XPlan *sub = xi_plan_get(wrapped, depth + 1);
        if (!sub || !sub->kind) return (XPlan *)&g_xi_plan_none;
        if (xi_extra(wrapped) > 0) return sub;
        uint64_t wsz = xi_size(wrapped);
        if (wsz == 0 || wsz > 0x100000) return (XPlan *)&g_xi_plan_none;
        XPlan *p = (XPlan *)calloc(1, sizeof *p);
        if (!p) return (XPlan *)&g_xi_plan_none;
        p->kind = 3; p->aux = (uint32_t)wsz; p->sub = sub;
        return p;
    }
    if (k == 0x201) {
        uint64_t flags = xi_flags(md);
        uint64_t tagfn = vw ? xi_field(vw, 0x58) : 0;
        uint64_t desc = xi_rd8(md + 8);
        if (!desc || desc < 0x1000) return (XPlan *)&g_xi_plan_none;
        uint64_t fd = desc + 16 + (int32_t)xi_rd8(desc + 16);
        if (!fd) return (XPlan *)&g_xi_plan_none;
        uint64_t fds = xi_rd8(fd + 10) & 0xffffULL, nf = xi_rd8(fd + 12) & 0xffffffffULL;
        if (fds < 8 || fds > 64 || nf > 1024 || nf == 0) return (XPlan *)&g_xi_plan_none;
        XPCase *cs = (XPCase *)calloc((size_t)nf, sizeof *cs);
        if (!cs) return (XPlan *)&g_xi_plan_none;
        int any = 0;
        for (uint64_t i = 0; i < nf; i++) {
            uint64_t rec = fd + 16 + i * fds;
            uint64_t fmd = xi_field_md(rec, desc, md + 0x10);
            XPlan *cp = fmd ? xi_plan_get(fmd, depth + 1) : NULL;
            cs[i].p = cp ? cp : (XPlan *)&g_xi_plan_none;
            cs[i].indirect = (uint8_t)(xi_rd8(rec) & 1);
            if (cs[i].p->kind) any = 1;
        }
        if (!any) { free(cs); return (XPlan *)&g_xi_plan_none; }
        XPlan *p = (XPlan *)calloc(1, sizeof *p);
        if (!p) { free(cs); return (XPlan *)&g_xi_plan_none; }
        p->kind = 4; p->md = md; p->tagfn = tagfn; p->flags = flags; p->n = (uint32_t)nf; p->cases = cs;
        return p;
    }
    return (XPlan *)&g_xi_plan_none;
}
#define XIP_CACHE 2048
static __thread struct { uint64_t md; int depth; XPlan *plan; } t_xi_plan_cache[XIP_CACHE];
static XPlan *xi_plan_get(uint64_t md, int depth) {
    if (md < 0x1000) return (XPlan *)&g_xi_plan_none;
    unsigned h = (unsigned)((md >> 4) * 2654435761u) & (XIP_CACHE - 1);
    // A plan built at a greater depth budget is at least as complete as one built deeper in
    // the tree (xi_plan_build stops at depth 48); reuse only such plans and rebuild when a
    // shallower position needs a fuller plan.
    if (t_xi_plan_cache[h].md == md && t_xi_plan_cache[h].depth <= depth) return t_xi_plan_cache[h].plan;
    XPlan *p = xi_plan_build(md, depth);
    if (t_xi_plan_cache[h].md != md || depth < t_xi_plan_cache[h].depth) {
        t_xi_plan_cache[h].md = md; t_xi_plan_cache[h].depth = depth; t_xi_plan_cache[h].plan = p;
    }
    return p;
}
// ---- temporary A/B reference: the previous recursive converter (safe reads), for diffing
typedef struct { uint64_t ptr, md; } XIOldVis;
static __thread XIOldVis *g_o_vis; static __thread int g_o_n, g_o_cap;
static uint64_t xi_o_rd8(uint64_t a) { if (a < 0x1000 || a > 0x7fffffffffffULL) return 0; uint64_t v = 0; mach_vm_size_t g = 0; if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)a, 8, (mach_vm_address_t)&v, &g) != KERN_SUCCESS || g != 8) return 0; return v; }
static int xi_o_vis(uint64_t ptr, uint64_t md) {
    if (!g_o_vis) { g_o_cap = 1024; g_o_vis = calloc(g_o_cap, sizeof(XIOldVis)); }
    for (int i = 0; i < g_o_n; i++) if (g_o_vis[i].ptr == ptr && g_o_vis[i].md == md) return 1;
    if (g_o_n == g_o_cap) { g_o_cap *= 2; g_o_vis = realloc(g_o_vis, g_o_cap * sizeof(XIOldVis)); }
    g_o_vis[g_o_n].ptr = ptr; g_o_vis[g_o_n].md = md; g_o_n++; return 0;
}
static void xi_o_conv(uint8_t *ptr, uint64_t md, int depth);
static void xi_o_struct(uint8_t *ptr, uint64_t md, int depth) {
    uint64_t desc = xi_o_rd8(md + 8); if (!desc || desc < 0x1000) return;
    uint64_t fd = desc + 16 + (int32_t)xi_o_rd8(desc + 16); if (!fd) return;
    uint64_t fds = xi_o_rd8(fd + 10) & 0xffffULL, nf = xi_o_rd8(fd + 12) & 0xffffffffULL;
    if (fds < 8 || fds > 64 || nf > 1024) return;
    uint64_t fov = xi_o_rd8(desc + 24) & 0xffffffffULL, fovbase = md + fov * 8;
    for (uint64_t i = 0; i < nf; i++) {
        uint64_t rec = fd + 16 + i * fds; uint64_t off = xi_o_rd8(fovbase + i * 4) & 0xffffffffULL;
        uint64_t fmd = xi_field_md(rec, desc, md + 0x10);
        if (!fmd || off > 0x100000) continue;
        xi_o_conv(ptr + off, fmd, depth + 1);
    }
}
static void xi_o_tuple(uint8_t *ptr, uint64_t md, int depth) {
    uint64_t ne = xi_o_rd8(md + 8); if (!ne || ne > 1024) return;
    for (uint64_t i = 0; i < ne; i++) { uint64_t el = md + 24 + i * 16; uint64_t fmd = xi_o_rd8(el), off = xi_o_rd8(el + 8); if (!fmd || off > 0x100000) continue; xi_o_conv(ptr + off, fmd, depth + 1); }
}
static void xi_o_opt(uint8_t *ptr, uint64_t md, int depth) {
    uint64_t wrapped = xi_o_rd8(md + 0x10); if (!wrapped || wrapped < 0x1000) return;
    if (xi_extra(wrapped) > 0) { xi_o_conv(ptr, wrapped, depth + 1); return; }
    uint64_t wsz = xi_size(wrapped); if (wsz == 0 || wsz > 0x100000) return;
    uint8_t tag = ptr[wsz];
    if (tag == 0) xi_o_conv(ptr, wrapped, depth + 1);
}
static void xi_o_enum(uint8_t *ptr, uint64_t md, int depth) {
    uint64_t flags = xi_flags(md), vwt = xi_vwt(md), tagfn = vwt ? xi_field(vwt, 0x58) : 0, tag = 0;
    if (tagfn && (flags & 0x200000)) { typedef uint64_t (*TGF)(uint8_t *, uint64_t); tag = ((TGF)(uintptr_t)tagfn)(ptr, md); }
    uint64_t desc = xi_o_rd8(md + 8); if (!desc || desc < 0x1000) return;
    uint64_t fd = desc + 16 + (int32_t)xi_o_rd8(desc + 16); if (!fd) return;
    uint64_t fds = xi_o_rd8(fd + 10) & 0xffffULL, nf = xi_o_rd8(fd + 12) & 0xffffffffULL;
    if (fds < 8 || fds > 64 || nf > 1024 || tag >= nf) return;
    uint64_t rec = fd + 16 + tag * fds; uint64_t fmd = xi_field_md(rec, desc, md + 0x10);
    if (!fmd) return;
    if (xi_o_rd8(rec) & 1) { uint64_t box = xi_o_rd8((uint64_t)ptr); if (!box || box < 0x1000) return; xi_o_conv((uint8_t *)(box + 16), fmd, depth + 1); }
    else xi_o_conv(ptr, fmd, depth + 1);
}
static void xi_o_conv(uint8_t *ptr, uint64_t md, int depth) {
    if (!ptr || !md || md < 0x1000 || depth > 48) return;
    if (xi_o_vis((uint64_t)ptr, md)) return;
    { uint64_t vw_ = xi_vwt(md); if (vw_ > 0x10000) { uint64_t f0_ = xi_o_rd8(vw_), f1_ = xi_o_rd8(vw_ + 8), f2_ = xi_o_rd8(vw_ + 0x10), f3_ = xi_o_rd8(vw_ + 0x18); if ((f0_ >= 0x100000000ULL && f0_ < 0x200000000ULL) || (f1_ >= 0x100000000ULL && f1_ < 0x200000000ULL) || (f2_ >= 0x100000000ULL && f2_ < 0x200000000ULL) || (f3_ >= 0x100000000ULL && f3_ < 0x200000000ULL)) return; } }
    uint64_t k = xi_kind(md);
    switch (k) {
        case 0: case 0x203: case 0x204: case 0x305: { uint64_t w = xi_o_rd8((uint64_t)ptr); if (w && w < 0x10000 && (w & 1)) { uint64_t nw = w << 1; mach_vm_write(mach_task_self(), (mach_vm_address_t)(uintptr_t)ptr, (pointer_t)&nw, 8); } break; }
        case 0x100: case 0x300: if (xi_size(md) == 8 && xi_extra(md) > 0) { uint64_t w = xi_o_rd8((uint64_t)ptr); if (w && w < 0x10000 && (w & 1)) { uint64_t nw = w << 1; mach_vm_write(mach_task_self(), (mach_vm_address_t)(uintptr_t)ptr, (pointer_t)&nw, 8); } } break;
        case 0x200: xi_o_struct(ptr, md, depth); break;
        case 0x201: xi_o_enum(ptr, md, depth); break;
        case 0x202: xi_o_opt(ptr, md, depth); break;
        case 0x301: xi_o_tuple(ptr, md, depth); break;
        default: break;
    }
}
static void xi_o_value(uint64_t valptr, uint64_t md) { if (!valptr || valptr < 0x10000 || !md || md < 0x10000) return; g_o_n = 0; xi_o_conv((uint8_t *)(uintptr_t)valptr, md, 0); }
static int g_xi_ab_check = -1;
static void xi_ab_check(uint64_t valptr, uint64_t md) {
    if (g_xi_ab_check < 0) g_xi_ab_check = rebar_env_on("REBAR_XI_AB_CHECK");
    if (!g_xi_ab_check || valptr < 0x10000 || md < 0x10000) return;
    uint64_t sz = xi_size(md); if (!sz || sz > 0x8000) return;
    uint8_t *a = malloc(sz), *b = malloc(sz); if (!a || !b) { free(a); free(b); return; }
    memcpy(a, (void *)(uintptr_t)valptr, sz); memcpy(b, (void *)(uintptr_t)valptr, sz);
    XPlan *p = xi_plan_get(md, 0); if (p && p->kind) xi_plan_run(a, p);
    xi_o_value((uint64_t)(uintptr_t)b, md);
    if (memcmp(a, b, sz)) {
        static int nd; if (nd++ < 8) {
            char tn[160] = "?"; typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn)(const void *, bool); if (!gtn) gtn = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn) { TNP t = gtn((const void *)md, true); size_t l = t.n < 140 ? t.n : 140; if (t.p) { memcpy(tn, t.p, l); tn[l] = 0; } }
            fprintf(stderr, "[abdiff] md=%llx kind=%llx size=%llx plan=%d type=%.140s diffs:", (unsigned long long)md, (unsigned long long)xi_kind(md), (unsigned long long)sz, p ? p->kind : -1, tn);
            int cnt = 0; for (uint64_t i = 0; i < sz && cnt < 16; i++) if (a[i] != b[i]) { fprintf(stderr, " +%llx:%02x/%02x", (unsigned long long)i, a[i], b[i]); cnt++; }
            fprintf(stderr, "\n");
        }
    }
    free(a); free(b);
}
static void xi_conv_value_dir(uint64_t valptr, uint64_t md, bool to_host) {
    static int on = -1; if (on < 0) on = !rebar_env_on("REBAR_NO_XI_CONV");
    static int tr = -1; if (tr < 0) tr = rebar_env_on("REBAR_TRACE_XI_CONV");
    if (!on || !valptr || valptr < 0x10000 || !md || md < 0x10000) return;
    static __thread uint64_t t_last_md; static __thread XPlan *t_last_p;
    XPlan *p = (md == t_last_md) ? t_last_p : xi_plan_get(md, 0);
    t_last_md = md; t_last_p = p;
    { static int sk_ = -1; if (sk_ < 0) sk_ = rebar_env_on("REBAR_XI_SKIP_TOOLBAR") != NULL; if (sk_ && md > 0x10000) { char stn_[190]=""; typedef struct { const char *p; uintptr_t n; } TNP_S; static TNP_S (*gtn_s_)(const void *, bool); if (!gtn_s_) gtn_s_ = (TNP_S (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn_s_) { TNP_S t_s_ = gtn_s_((const void *)md, true); if (t_s_.p) { size_t l_s_ = t_s_.n < 189 ? t_s_.n : 189; memcpy(stn_, t_s_.p, l_s_); stn_[l_s_] = 0; } } if (strstr(stn_, "LimitedAvailabilityToolbarContent")) return; } }
    if (tr) { static int n; if (n++ < 80) { char tn[140] = "?"; typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn)(const void *, bool); if (!gtn) gtn = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn) { TNP t = gtn((const void *)md, true); size_t l = t.n < 120 ? t.n : 120; if (t.p) { memcpy(tn, t.p, l); tn[l] = 0; } } fprintf(stderr, "[xival] md=%llx kind=%llx plan=%d dir=%d val=%llx type=%.120s\n", (unsigned long long)md, (unsigned long long)xi_kind(md), p ? p->kind : -1, to_host, (unsigned long long)valptr, tn); } }
    if (p && p->kind) {
        uint64_t b0_ = 0; int watch_ = 0;
        if (tr && md > 0x10000) { char tn_[200]=""; typedef struct { const char *p; uintptr_t n; } TNP_; static TNP_ (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP_ (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn_) { TNP_ t_ = gtn_((const void *)md, true); if (t_.p) { size_t l_ = t_.n < 190 ? t_.n : 190; memcpy(tn_, t_.p, l_); tn_[l_] = 0; } } if (strstr(tn_, "Optional<SwiftUI.TupleToolbarContent<(Swift.Optional<SwiftUI.LimitedAvailabilityToolbarContent") || strstr(tn_, "TupleToolbarContent<(Swift.Optional<SwiftUI.LimitedAvailabilityToolbarContent")) { watch_ = 1; b0_ = xi_rd8(valptr); } }
        xi_plan_run_dir((uint8_t *)(uintptr_t)valptr, p, to_host);
        if (watch_) { static int n_; if (n_++ < 200) fprintf(stderr, "[xival-tuple] md=%llx valptr=%llx b0=%llx -> %llx to_host=%d\n", (unsigned long long)md, (unsigned long long)valptr, (unsigned long long)b0_, (unsigned long long)xi_rd8(valptr), (int)to_host); }
    }
}
static void xi_conv_value(uint64_t valptr, uint64_t md) { xi_conv_value_dir(valptr, md, true); }
// ---- host AGGraph extra-inhabitant interposition (runtime prologue patch)
// Host SwiftUICore calls AGGraphGetValue/SetValue directly (host->host), bypassing rebar's
// guest import stubs, so the k_special handlers above never see them.  Patch the host
// function prologues so every Swift value crossing the AttributeGraph boundary is converted
// arm64(nil=1) -> x86(host=2).  Overwrites a 13-byte prologue with a jump to a C handler;
// a trampoline runs the original bytes then continues in the target.  Off via
// REBAR_NO_XI_CONV=1.
typedef struct { uint64_t r, t; } AGGetRet;
typedef AGGetRet (*AGGetValue_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*AGSetValue_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
void *g_ag_get_real = 0;
void *g_ag_set_real = 0;
void *g_ag_setout_real = 0;
static void *g_ag_get_tramp = 0, *g_ag_set_tramp = 0, *g_ag_setout_tramp = 0;

static int xi_conv_dir_get = -1, xi_conv_dir_set = -1;
static int xi_dbg_md_match(uint64_t v) {
    static uint64_t want_; static int init_;
    if (!init_) { init_ = 1; const char *e_ = getenv("REBAR_TRACE_AGMD"); want_ = e_ ? strtoull(e_, NULL, 16) : 0; }
    return want_ && v == want_;
}
AGGetRet xi_ag_getvalue(uint64_t a, uint64_t b, uint64_t md, uint64_t d, uint64_t e) {
    AGGetValue_t real = (AGGetValue_t)g_ag_get_real;
    if (!real) return (AGGetRet){0, 0};
    { static int agh = -1; if (agh < 0) agh = g_dbg_any ? rebar_env_on("REBAR_TRACE_AG") : 0; if (agh) xi_ag_hist(b, md, 0); }
    AGGetRet rv = real(a, b, md, d, e);
    uint64_t r = rv.r, t = rv.t;
    if (__builtin_expect(g_dbg_any, 0)) { int nn_ = __atomic_add_fetch(&g_agget_n, 1, __ATOMIC_RELAXED); g_agget_log[(nn_ - 1) & 63] = (XiGetLog){a, md, r, 0};
        if (g_dbg_any) {
            int show_ = xi_dbg_md_match(md);
            if (!show_ && md > 0x10000) { char tn_[200]=""; typedef struct { const char *p; uintptr_t n; } TNP2_; static TNP2_ (*gtn2_)(const void *, bool); if (!gtn2_) gtn2_ = (TNP2_ (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn2_) { TNP2_ t2_ = gtn2_((const void *)md, true); if (t2_.p) { size_t l2_ = t2_.n < 190 ? t2_.n : 190; memcpy(tn_, t2_.p, l2_); tn_[l2_] = 0; } } show_ = strstr(tn_, "LimitedAvailabilityToolbarContent") != NULL && (strstr(tn_, "Optional") || strstr(tn_, "ConditionalContent") || strstr(tn_, "TupleToolbarContent")); }
            if (show_) { uint64_t sz_ = xi_size(md); if (sz_ > 32) sz_ = 32; fprintf(stderr, "[agmd get] attr=%llx r=%llx md=%llx ra=%p bytes=", (unsigned long long)a, (unsigned long long)r, (unsigned long long)md, __builtin_return_address(0)); for (uint64_t q_ = 0; q_ < sz_; q_++) fprintf(stderr, "%02x", (unsigned)((const uint8_t *)(uintptr_t)r)[q_]); fprintf(stderr, "\n"); } } }
    if (xi_conv_dir_get < 0) xi_conv_dir_get = !rebar_env_on("REBAR_XI_CONV_NOGET");
    if (xi_conv_dir_get && r > 0x10000 && md > 0x10000) {
        static int hostmd = -1; if (hostmd < 0) hostmd = rebar_env_on("REBAR_XI_HOSTMD") != NULL;
        if (!hostmd || md < 0x7ff000000000ULL || !image_by_addr(md)) { xi_ab_check(r, md); xi_conv_value(r, md); }
    }
    if (__builtin_expect(g_dbg_any, 0) && r > 0x10000 && md > 0x10000) {
        char tn_[200]=""; typedef struct { const char *p; uintptr_t n; } TNP2_; static TNP2_ (*gtn2_)(const void *, bool); if (!gtn2_) gtn2_ = (TNP2_ (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn2_) { TNP2_ t2_ = gtn2_((const void *)md, true); if (t2_.p) { size_t l2_ = t2_.n < 190 ? t2_.n : 190; memcpy(tn_, t2_.p, l2_); tn_[l2_] = 0; } }
        if (strstr(tn_, "LimitedAvailabilityToolbarContent") != NULL && (strstr(tn_, "Optional") || strstr(tn_, "ConditionalContent") || strstr(tn_, "TupleToolbarContent"))) { uint64_t sz_ = xi_size(md); if (sz_ > 32) sz_ = 32; fprintf(stderr, "[agmd getpost] attr=%llx r=%llx md=%llx bytes=", (unsigned long long)a, (unsigned long long)r, (unsigned long long)md); for (uint64_t q_ = 0; q_ < sz_; q_++) fprintf(stderr, "%02x", (unsigned)((const uint8_t *)(uintptr_t)r)[q_]); fprintf(stderr, "\n"); }
    }
    return (AGGetRet){r, t};
}
static uint64_t xi_ag_setvalue(uint64_t a, uint64_t b, uint64_t md, uint64_t d, uint64_t e, uint64_t f) {
    AGSetValue_t real = (AGSetValue_t)g_ag_set_real;
    { static int agh = -1; if (agh < 0) agh = g_dbg_any ? rebar_env_on("REBAR_TRACE_AG") : 0; if (agh) xi_ag_hist(b, md, 1); }
    if (__builtin_expect(g_dbg_any, 0)) {
        uint64_t w0_ = b > 0x10000 ? xi_rd8_safe(b) : 0ull;
        char tn_[200] = ""; int interesting_ = 0;
        if (md > 0x10000) { typedef struct { const char *p; uintptr_t n; } TNP_; static TNP_ (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP_ (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn_) { TNP_ t_ = gtn_((const void *)md, true); if (t_.p) { size_t l_ = t_.n < 190 ? t_.n : 190; memcpy(tn_, t_.p, l_); tn_[l_] = 0; } } interesting_ = xi_dbg_md_match(md) || strstr(tn_, "LimitedAvailabilityToolbarContent") != NULL || strstr(tn_, "EmptyToolbarContent") != NULL || (strstr(tn_, "ToolbarContent") && strstr(tn_, "ConditionalContent")); }
        if (interesting_) {
            uint64_t sz_ = xi_size(md); if (sz_ > 32) sz_ = 32;
            fprintf(stderr, "[agmd set] a=%llx b=%llx md=%llx w0=%llx ra=%p sz=%llu extra=%llx kind=%llx plan=%d type=%.190s bytes=", (unsigned long long)a, (unsigned long long)b, (unsigned long long)md, (unsigned long long)w0_, __builtin_return_address(0), (unsigned long long)xi_size(md), (unsigned long long)xi_extra(md), (unsigned long long)xi_kind(md), (int)xi_plan_get(md,0)->kind, tn_);
            for (uint64_t q_ = 0; q_ < sz_; q_++) fprintf(stderr, "%02x", (unsigned)((const uint8_t *)(uintptr_t)b)[q_]);
            fprintf(stderr, "\n");
            if (!w0_) { void *bt_[32]; int n_ = backtrace(bt_, 32); fprintf(stderr, "  [agmd set bt]"); for (int q_ = 0; q_ < n_; q_++) fprintf(stderr, " %p", bt_[q_]); fprintf(stderr, "\n"); }
        }
    }
    if (xi_conv_dir_set < 0) xi_conv_dir_set = !rebar_env_on("REBAR_XI_CONV_NOSET");
    if (xi_conv_dir_set && b > 0x10000 && md > 0x10000) {
        static int hostmd = -1; if (hostmd < 0) hostmd = rebar_env_on("REBAR_XI_HOSTMD") != NULL;
        if (!hostmd || md < 0x7ff000000000ULL || !image_by_addr(md)) xi_conv_value(b, md);
    }
    if (__builtin_expect(g_dbg_any, 0) && md > 0x10000) {
        char tn_[200] = ""; typedef struct { const char *p; uintptr_t n; } TNP_; static TNP_ (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP_ (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn_) { TNP_ t_ = gtn_((const void *)md, true); if (t_.p) { size_t l_ = t_.n < 190 ? t_.n : 190; memcpy(tn_, t_.p, l_); tn_[l_] = 0; } }
        if (xi_dbg_md_match(md) || strstr(tn_, "LimitedAvailabilityToolbarContent") != NULL || strstr(tn_, "EmptyToolbarContent") != NULL || (strstr(tn_, "ToolbarContent") && strstr(tn_, "ConditionalContent"))) {
            uint64_t sz_ = xi_size(md); if (sz_ > 32) sz_ = 32;
            fprintf(stderr, "[agmd post] a=%llx md=%llx bytes=", (unsigned long long)a, (unsigned long long)md);
            for (uint64_t q_ = 0; q_ < sz_; q_++) fprintf(stderr, "%02x", (unsigned)((const uint8_t *)(uintptr_t)b)[q_]);
            fprintf(stderr, "\n");
        }
    }
    if (!real) return 0;
    return real(a, b, md, d, e, f);
}
static uint64_t xi_ag_setoutvalue(uint64_t a, uint64_t b, uint64_t md, uint64_t d, uint64_t e, uint64_t f) {
    AGSetValue_t real = (AGSetValue_t)g_ag_setout_real;
    { static int agh = -1; if (agh < 0) agh = g_dbg_any ? rebar_env_on("REBAR_TRACE_AG") : 0; if (agh) xi_ag_hist(a, md, 2); }
    if (__builtin_expect(g_dbg_any, 0) && b > 0x10000) {
        uint64_t w0_ = a > 0x10000 ? xi_rd8_safe(a) : 0ull;
        char tn_[200] = ""; typedef struct { const char *p; uintptr_t n; } TNP_; static TNP_ (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP_ (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn_) { TNP_ t_ = gtn_((const void *)b, true); if (t_.p) { size_t l_ = t_.n < 190 ? t_.n : 190; memcpy(tn_, t_.p, l_); tn_[l_] = 0; } }
        if (xi_dbg_md_match(b) || strstr(tn_, "LimitedAvailabilityToolbarContent") != NULL || strstr(tn_, "EmptyToolbarContent") != NULL || (strstr(tn_, "ToolbarContent") && strstr(tn_, "ConditionalContent"))) {
            uint64_t sz_ = xi_size(b); if (sz_ > 32) sz_ = 32;
            fprintf(stderr, "[agmd setout] a=%llx b=%llx md=%llx w_a0=%llx ra=%p sz=%llu extra=%llx kind=%llx plan=%d type=%.190s bytes=", (unsigned long long)a, (unsigned long long)b, (unsigned long long)md, (unsigned long long)w0_, __builtin_return_address(0), (unsigned long long)xi_size(b), (unsigned long long)xi_extra(b), (unsigned long long)xi_kind(b), (int)xi_plan_get(b,0)->kind, tn_);
            for (uint64_t q_ = 0; q_ < sz_; q_++) fprintf(stderr, "%02x", (unsigned)((const uint8_t *)(uintptr_t)a)[q_]);
            fprintf(stderr, "\n");
            { void *bt_[32]; int n_ = backtrace(bt_, 32); fprintf(stderr, "  [agmd setout bt]"); for (int q_ = 0; q_ < n_; q_++) fprintf(stderr, " %p", bt_[q_]); fprintf(stderr, "\n"); }
        }
    }
    if (xi_conv_dir_set < 0) xi_conv_dir_set = !rebar_env_on("REBAR_XI_CONV_NOSET");
    if (xi_conv_dir_set && a > 0x10000 && b > 0x10000) xi_conv_value(a, b);
    if (__builtin_expect(g_dbg_any, 0) && b > 0x10000) {
        char tn_[200] = ""; typedef struct { const char *p; uintptr_t n; } TNP_; static TNP_ (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP_ (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn_) { TNP_ t_ = gtn_((const void *)b, true); if (t_.p) { size_t l_ = t_.n < 190 ? t_.n : 190; memcpy(tn_, t_.p, l_); tn_[l_] = 0; } }
        if (xi_dbg_md_match(b) || strstr(tn_, "LimitedAvailabilityToolbarContent") != NULL || strstr(tn_, "EmptyToolbarContent") != NULL || (strstr(tn_, "ToolbarContent") && strstr(tn_, "ConditionalContent"))) {
            uint64_t sz_ = xi_size(b); if (sz_ > 32) sz_ = 32;
            fprintf(stderr, "[agmd setout post] a=%llx md=%llx bytes=", (unsigned long long)a, (unsigned long long)b);
            for (uint64_t q_ = 0; q_ < sz_; q_++) fprintf(stderr, "%02x", (unsigned)((const uint8_t *)(uintptr_t)a)[q_]);
            fprintf(stderr, "\n");
        }
    }
    if (!real) return 0;
    return real(a, b, md, d, e, f);
}
// DYLD interpose entries baked into rebar.  Host SwiftUICore calls AGGraphGetValue/SetValue directly
// (host->host), bypassing rebar's guest import stubs, so rebar's own __DATA,__interpose section is
// used to globally rebind those host references to the converters above.  This rewrites writable GOT
// slots, not code pages (shared-cache code cannot be mprotect'd to writable).
// AGGraphGetValue/SetValue/SetOutputValue are undefined here (resolved at runtime from the dyld
// shared cache); -undefined dynamic_lookup in build.sh allows the link.
extern uint64_t AGGraphGetValue(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern uint64_t AGGraphSetValue(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern uint64_t AGGraphSetOutputValue(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
__attribute__((used, section("__DATA,__interpose"))) static struct { const void *orig; void *repl; } xi_ip[] = {
    { (const void *)AGGraphGetValue, (void *)xi_ag_getvalue },
    { (const void *)AGGraphSetValue, (void *)xi_ag_setvalue },
    { (const void *)AGGraphSetOutputValue, (void *)xi_ag_setoutvalue },
};

// Shared-cache code pages cannot be mprotect'd writable (SIGBUS), but mach_vm_protect with
// VM_PROT_COPY makes a private copy-on-write mapping (the same technique patch_code_16 uses on
// libswiftCore).  A 14-byte `jmp [rip+0]; <abs64>` detour clobbers no registers.
static void *xi_rwx(size_t n) {
    void *p = mmap(NULL, n, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}
static bool xi_wr_target(void *p) {
    return mach_vm_protect(mach_task_self(), (mach_vm_address_t)p & ~0xfffull, 0x2000, false,
                           VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS;
}
static void xi_rx_target(void *p) {
    mach_vm_protect(mach_task_self(), (mach_vm_address_t)p & ~0xfffull, 0x2000, false,
                    VM_PROT_READ | VM_PROT_EXECUTE);
}
// Overwrite the first 14 bytes of `target` with `jmp *(%rip); <abs64>` -> wrapper; build a
// trampoline (returned) that runs the original 14 bytes then jumps back to target+14.
// Callers use the returned trampoline to reach the original function.
static void *xi_patch_prologue(void *target, void *wrapper) {
    // Overwrite the first 13 bytes (a clean instruction boundary for these prologues:
    //   55 48 89 e5 | 48 89 f1 | 89 fe | 40 f6 c6 03           (SetValue, 13 bytes)
    //   55 48 89 e5 | 41 57 41 56 41 55 41 54 53              (GetValue/SetOutputValue, 13 bytes)
    // with `movabs rax,<wrapper>; jmp rax; nop` (12 + 1).  rax is caller-saved / not an
    // argument in the SysV ABI, so clobbering it at entry is safe.  No relative branches are
    // copied into the trampoline (a copied jcc would compute its target from the trampoline
    // address and jump to garbage).
    const int L = 13;
    uint8_t *tr = (uint8_t *)xi_rwx(4096);
    if (!tr) return 0;
    uint8_t orig[32]; mach_vm_size_t g = 0;
    if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)target, 24, (mach_vm_address_t)orig, &g) != KERN_SUCCESS || g < 24) return 0;
    // Sanity: expected prologue starts with push rbp; mov rbp,rsp.
    if (!(orig[0] == 0x55 && orig[1] == 0x48 && orig[2] == 0x89 && orig[3] == 0xe5)) return 0;
    memcpy(tr, orig, L);
    // tr+L: ff 25 00 00 00 00 <target+L>
    tr[L] = 0xff; tr[L+1] = 0x25; tr[L+2] = 0; tr[L+3] = 0; tr[L+4] = 0; tr[L+5] = 0;
    *(uint64_t *)(tr + L + 6) = (uint64_t)target + L;
    if (!xi_wr_target(target)) return 0;
    uint8_t *t = (uint8_t *)target;
    t[0] = 0x48; t[1] = 0xb8; *(uint64_t *)(t + 2) = (uint64_t)wrapper; t[10] = 0xff; t[11] = 0xe0; t[12] = 0x90;
    xi_rx_target(target);
    fprintf(stderr, "[xi-ag patch] target=%p tramp=%p orig13=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
            target, tr, orig[0],orig[1],orig[2],orig[3],orig[4],orig[5],orig[6],orig[7],orig[8],orig[9],orig[10],orig[11],orig[12]);
    return tr;
}
void *g_agtag_real = 0;
typedef uint64_t (*AGTag_t)(uint64_t, uint64_t);
uint64_t xi_agtag(uint64_t md, uint64_t val) {
    AGTag_t real = (AGTag_t)g_agtag_real;
    uint64_t r = real ? real(md, val) : 0;
    static int clamp = -1; if (clamp < 0) clamp = !rebar_env_on("REBAR_NO_CLAMP_AGTAG");
    if (clamp && md > 0x10000 && r > 1 && r <= 0x1000 && xi_kind(md) == 0x202) r = 1;
    return r;
}
void *g_bowvget_real = 0, *g_bowvset_real = 0;
typedef uint64_t (*BoF_t)(uint64_t, uint64_t, uint64_t, uint64_t);
uint64_t xi_bowvget(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    static int dm = -1; if (dm < 0) dm = rebar_env_on("REBAR_BOWV_DUAL") != NULL;
    if (dm && a >= 0x1000 && !(b & 0x80000000u)) {
        uint64_t v = *(volatile uint64_t *)(uintptr_t)a;
        if ((v >> 32) == 0) return (v & 1) ? (uint32_t)(v + 1) : (uint32_t)((v >> 1) + 1);
        return 0;
    }
    BoF_t real = (BoF_t)g_bowvget_real;
    uint64_t r = real ? real(a, b, c, d) : 0;
    static int clamp = -1; if (clamp < 0) clamp = !rebar_env_on("REBAR_NO_CLAMP_BOWV");
    if (clamp && b == 1 && r > 1 && r <= 0x1000) r = 1;
    return r;
}
uint64_t xi_bowvset(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    BoF_t real = (BoF_t)g_bowvset_real;
    return real ? real(a, b, c, d) : 0;
}
static void *xi_patch_prologue14(void *target, void *wrapper) {
    uint8_t *tr = (uint8_t *)xi_rwx(4096); if (!tr) return 0;
    uint8_t orig[32]; mach_vm_size_t g = 0;
    if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)target, 24, (mach_vm_address_t)orig, &g) != KERN_SUCCESS || g < 24) return 0;
    if (!(orig[0] == 0x55 && orig[1] == 0x48 && orig[2] == 0x89 && orig[3] == 0xe5)) return 0;
    const int L = 14;
    memcpy(tr, orig, L);
    tr[L] = 0xff; tr[L+1] = 0x25; tr[L+2] = 0; tr[L+3] = 0; tr[L+4] = 0; tr[L+5] = 0;
    *(uint64_t *)(tr + L + 6) = (uint64_t)target + L;
    if (!xi_wr_target(target)) return 0;
    uint8_t *t = (uint8_t *)target;
    t[0] = 0xff; t[1] = 0x25; t[2] = 0; t[3] = 0; t[4] = 0; t[5] = 0;
    *(uint64_t *)(t + 6) = (uint64_t)wrapper;
    xi_rx_target(target);
    fprintf(stderr, "[patch14] target=%p tramp=%p orig14=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n", target, tr, orig[0],orig[1],orig[2],orig[3],orig[4],orig[5],orig[6],orig[7],orig[8],orig[9],orig[10],orig[11],orig[12],orig[13]);
    return tr;
}
static void *xi_patch_prologue15(void *target, void *wrapper) {
    uint8_t *tr = (uint8_t *)xi_rwx(4096); if (!tr) return 0;
    uint8_t orig[32]; mach_vm_size_t g = 0;
    if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)target, 24, (mach_vm_address_t)orig, &g) != KERN_SUCCESS || g < 24) return 0;
    if (!(orig[0] == 0x55 && orig[1] == 0x48 && orig[2] == 0x89 && orig[3] == 0xe5)) return 0;
    const int L = 15;
    memcpy(tr, orig, L);
    tr[L] = 0xff; tr[L+1] = 0x25; tr[L+2] = 0; tr[L+3] = 0; tr[L+4] = 0; tr[L+5] = 0;
    *(uint64_t *)(tr + L + 6) = (uint64_t)target + L;
    if (!xi_wr_target(target)) return 0;
    uint8_t *t = (uint8_t *)target;
    t[0] = 0xff; t[1] = 0x25; t[2] = 0; t[3] = 0; t[4] = 0; t[5] = 0;
    *(uint64_t *)(t + 6) = (uint64_t)wrapper; t[14] = 0x90;
    xi_rx_target(target);
    fprintf(stderr, "[patch15] target=%p tramp=%p\n", target, tr);
    return tr;
}
void *g_vwtget_real = 0;
typedef uint64_t (*VWTGet_t)(uint64_t, uint64_t, uint64_t, uint64_t);
uint64_t xi_vwtget(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    VWTGet_t real = (VWTGet_t)g_vwtget_real;
    uint64_t r = real ? real(a, b, c, d) : 0;
    static int clamp = -1; if (clamp < 0) clamp = !rebar_env_on("REBAR_NO_CLAMP_MC");
    if (clamp && b == 1 && r > 1 && r <= 0x1000) r = 1;
    return r;
}
void *g_vwtset_real = 0;
typedef uint64_t (*VWTSet_t)(uint64_t, uint64_t, uint64_t, uint64_t);
uint64_t xi_vwtset(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    VWTSet_t real = (VWTSet_t)g_vwtset_real;
    return real ? real(a, b, c, d) : 0;
}
// Host-side callers of these two runtime helpers pass the guest fallback implemented as an immediate in guest code;
// patch their prologues so the fallback argument is wrapped in a thunk there as well (host->host callers).
static void *g_getenum_real, *g_setenum_real;
typedef uint64_t (*Genum_t)(uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*Senum_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
static uint64_t xi_getenum_wrap(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    uint64_t w = d ? fpt_wrap_code_arg(d) : d; if (w != d) d = w;
    return g_getenum_real ? ((Genum_t)g_getenum_real)(a, b, c, d) : 0;
}
static uint64_t xi_setenum_wrap(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e) {
    uint64_t w = e ? fpt_wrap_code_arg(e) : e; if (w != e) e = w;
    return g_setenum_real ? ((Senum_t)g_setenum_real)(a, b, c, d, e) : 0;
}
static void *xi_patch_prologue_n(void *target, void *wrapper, int L) {
    if (L < 12 || L > 24) return 0;
    uint8_t *tr = (uint8_t *)xi_rwx(4096); if (!tr) return 0;
    uint8_t orig[32]; mach_vm_size_t g = 0;
    if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)target, 24, (mach_vm_address_t)orig, &g) != KERN_SUCCESS || g < (mach_vm_size_t)L) return 0;
    if (!(orig[0] == 0x55 && orig[1] == 0x48 && orig[2] == 0x89 && orig[3] == 0xe5)) return 0;
    memcpy(tr, orig, (size_t)L);
    tr[L] = 0xff; tr[L+1] = 0x25; tr[L+2] = 0; tr[L+3] = 0; tr[L+4] = 0; tr[L+5] = 0;
    *(uint64_t *)(tr + L + 6) = (uint64_t)target + (uint64_t)L;
    if (!xi_wr_target(target)) return 0;
    uint8_t *t = (uint8_t *)target;
    t[0] = 0x48; t[1] = 0xb8; *(uint64_t *)(t + 2) = (uint64_t)wrapper; t[10] = 0xff; t[11] = 0xe0;
    for (int i = 12; i < L; i++) t[i] = 0x90;
    xi_rx_target(target);
    return tr;
}
// swift_getWitnessTable: host-instantiated conformances (conditional conformances of guest types) put witness
// tables on the host heap whose entries point at guest functions. Wrap returned tables from an assembly entry
// wrapper that preserves every Swift result register.
void *g_wt_real_tab1;
extern uint64_t xi_wt_after(uint64_t wt);
extern void xi_wt_wrap(void);
__asm__(
    ".text\n"
    ".globl _xi_wt_wrap\n_xi_wt_wrap:\n"
    "  pushq %rbp\n  movq %rsp, %rbp\n"
    "  pushq %rbx\n  pushq %r12\n  pushq %r13\n  pushq %r14\n  pushq %r15\n"
    "  subq $232, %rsp\n"
    "  movq %rdi, 0(%rsp)\n  movq %rsi, 8(%rsp)\n  movq %rdx, 16(%rsp)\n  movq %rcx, 24(%rsp)\n"
    "  movq %r8, 32(%rsp)\n  movq %r9, 40(%rsp)\n"
    "  movq _g_wt_real_tab1(%rip), %rax\n"
    "  call *%rax\n"
    "  movq %rax, 56(%rsp)\n  movq %rdx, 64(%rsp)\n  movq %rcx, 72(%rsp)\n  movq %r8, 80(%rsp)\n  movq %r9, 88(%rsp)\n"
    "  movdqu %xmm0, 96(%rsp)\n  movdqu %xmm1, 112(%rsp)\n  movdqu %xmm2, 128(%rsp)\n  movdqu %xmm3, 144(%rsp)\n"
    "  movdqu %xmm4, 160(%rsp)\n  movdqu %xmm5, 176(%rsp)\n  movdqu %xmm6, 192(%rsp)\n  movdqu %xmm7, 208(%rsp)\n"
    "  movq %rax, %rdi\n  call _xi_wt_after\n"
    "  movq 56(%rsp), %rax\n  movq 64(%rsp), %rdx\n  movq 72(%rsp), %rcx\n  movq 80(%rsp), %r8\n  movq 88(%rsp), %r9\n"
    "  movdqu 96(%rsp), %xmm0\n  movdqu 112(%rsp), %xmm1\n  movdqu 128(%rsp), %xmm2\n  movdqu 144(%rsp), %xmm3\n"
    "  movdqu 160(%rsp), %xmm4\n  movdqu 176(%rsp), %xmm5\n  movdqu 192(%rsp), %xmm6\n  movdqu 208(%rsp), %xmm7\n"
    "  addq $232, %rsp\n  popq %r15\n  popq %r14\n  popq %r13\n  popq %r12\n  popq %rbx\n  popq %rbp\n  ret\n");
uint64_t xi_wt_after(uint64_t wt) {
    if (wt >= 0x10000 && !(wt & 7)) {
        static __thread uint64_t seen_[512]; unsigned si = (unsigned)(((wt >> 3) * 2654435761u) >> 23) & 511;
        if (seen_[si] != wt) {
            seen_[si] = wt;
            uint64_t cd = *(volatile uint64_t *)wt;   // conformance descriptor (word 0)
            if (cd < 0x10000 || (cd & 1)) return wt;
            int32_t poff = *(volatile int32_t *)cd;
            uint64_t paddr = cd + (uint64_t)(int64_t)(poff & ~1);
            if (poff & 1) { if (paddr < 0x10000) return wt; paddr = *(volatile uint64_t *)paddr; }
            if (paddr < 0x10000 || (paddr & 3)) return wt;
            uint32_t pdflags = *(volatile uint32_t *)paddr;
            if ((pdflags & 0x1f) != 3) return wt;   // ContextDescriptorKind::Protocol
            uint32_t nreq = *(volatile uint32_t *)(paddr + 16);
            static int tr_ = -1; if (tr_ < 0) tr_ = getenv("REBAR_TRACE_WT") != NULL;
            if (tr_) { static int n_; if (n_++ < 20) fprintf(stderr, "[wt] wt=%llx cd=%llx pd=%llx flags=%x nreq=%u\n", (unsigned long long)wt, (unsigned long long)cd, (unsigned long long)paddr, pdflags, nreq); }
            if (nreq == 0 || nreq > 64) return wt;
            for (uint32_t i = 1; i <= nreq; i++) {
                uint64_t v = *(volatile uint64_t *)(wt + (uint64_t)i * 8); uint64_t th = fpt_wrap_code_arg(v);
                if (th != v) mach_vm_write(mach_task_self(), (mach_vm_address_t)(wt + (uint64_t)i * 8), (pointer_t)&th, 8);
            }
        }
    }
    return wt;
}
void xi_wt_apply(void) {
    static int done; if (__atomic_exchange_n(&done, 1, __ATOMIC_ACQ_REL)) return;
    if (rebar_env_on("REBAR_NO_WTFIX")) return;
    uint8_t *p = (uint8_t *)dlsym(RTLD_DEFAULT, "swift_getWitnessTable");
    if (!p) return;
    uint8_t *impl = p;
    if (p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xe5 && p[4] == 0x5d && p[5] == 0xe9) { int32_t rel; memcpy(&rel, p + 6, 4); impl = p + 10 + rel; }
    if (!(impl[0] == 0x55 && impl[1] == 0x48 && impl[2] == 0x89 && impl[3] == 0xe5)) { fprintf(stderr, "[wtfix] unexpected prologue %02x%02x%02x%02x\n", impl[0],impl[1],impl[2],impl[3]); return; }
    void *tr = xi_patch_prologue_n(impl, (void *)xi_wt_wrap, 13);
    if (!tr) { fprintf(stderr, "[wtfix] patch failed impl=%p\n", impl); return; }
    g_wt_real_tab1 = tr;
    fprintf(stderr, "[wtfix] impl=%p tramp=%p\n", impl, tr);
}
// Host-created generic metadata (generic types over guest types) carries a copied value witness table whose entries
// are guest functions. Host and guest both obtain it through the exported runtime entry points; patch those
// implementations so every returned metadata's VWT is wrapped once.
uint64_t (*g_md_real_tab[6])(uint64_t, uint64_t, uint64_t, uint64_t);
extern uint64_t xi_md_after(uint64_t k, uint64_t md);
extern void xi_md_wrap0(void), xi_md_wrap1(void), xi_md_wrap2(void), xi_md_wrap3(void), xi_md_wrap4(void), xi_md_wrap5(void);
__asm__(
    ".text\n"
    ".globl _xi_md_wrap0\n_xi_md_wrap0: movl $0, %r10d\n  jmp _xi_md_wrap_common\n"
    ".globl _xi_md_wrap1\n_xi_md_wrap1: movl $1, %r10d\n  jmp _xi_md_wrap_common\n"
    ".globl _xi_md_wrap2\n_xi_md_wrap2: movl $2, %r10d\n  jmp _xi_md_wrap_common\n"
    ".globl _xi_md_wrap3\n_xi_md_wrap3: movl $3, %r10d\n  jmp _xi_md_wrap_common\n"
    ".globl _xi_md_wrap4\n_xi_md_wrap4: movl $4, %r10d\n  jmp _xi_md_wrap_common\n"
    ".globl _xi_md_wrap5\n_xi_md_wrap5: movl $5, %r10d\n  jmp _xi_md_wrap_common\n"
    "_xi_md_wrap_common:\n"
    "  pushq %rbp\n  movq %rsp, %rbp\n"
    "  pushq %rbx\n  pushq %r12\n  pushq %r13\n  pushq %r14\n  pushq %r15\n"
    "  subq $232, %rsp\n"
    "  movq %rdi, 0(%rsp)\n  movq %rsi, 8(%rsp)\n  movq %rdx, 16(%rsp)\n  movq %rcx, 24(%rsp)\n"
    "  movq %r8, 32(%rsp)\n  movq %r9, 40(%rsp)\n  movq %r10, 48(%rsp)\n"
    "  movl 48(%rsp), %eax\n"
    "  leaq _g_md_real_tab(%rip), %r11\n"
    "  movq (%r11,%rax,8), %rax\n"
    "  movq 0(%rsp), %rdi\n  movq 8(%rsp), %rsi\n  movq 16(%rsp), %rdx\n  movq 24(%rsp), %rcx\n  movq 32(%rsp), %r8\n  movq 40(%rsp), %r9\n"
    "  call *%rax\n"
    "  movq %rax, 56(%rsp)\n  movq %rdx, 64(%rsp)\n  movq %rcx, 72(%rsp)\n  movq %r8, 80(%rsp)\n  movq %r9, 88(%rsp)\n"
    "  movdqu %xmm0, 96(%rsp)\n  movdqu %xmm1, 112(%rsp)\n  movdqu %xmm2, 128(%rsp)\n  movdqu %xmm3, 144(%rsp)\n"
    "  movdqu %xmm4, 160(%rsp)\n  movdqu %xmm5, 176(%rsp)\n  movdqu %xmm6, 192(%rsp)\n  movdqu %xmm7, 208(%rsp)\n"
    "  movq 48(%rsp), %rdi\n  movq %rax, %rsi\n  call _xi_md_after\n"
    "  movq 56(%rsp), %rax\n  movq 64(%rsp), %rdx\n  movq 72(%rsp), %rcx\n  movq 80(%rsp), %r8\n  movq 88(%rsp), %r9\n"
    "  movdqu 96(%rsp), %xmm0\n  movdqu 112(%rsp), %xmm1\n  movdqu 128(%rsp), %xmm2\n  movdqu 144(%rsp), %xmm3\n"
    "  movdqu 160(%rsp), %xmm4\n  movdqu 176(%rsp), %xmm5\n  movdqu 192(%rsp), %xmm6\n  movdqu 208(%rsp), %xmm7\n"
    "  addq $232, %rsp\n  popq %r15\n  popq %r14\n  popq %r13\n  popq %r12\n  popq %rbx\n  popq %rbp\n  ret\n");
uint64_t xi_md_after(uint64_t k, uint64_t md) {
    static int off_ = -1; if (off_ < 0) off_ = rebar_env_on("REBAR_NO_MD_WRAP");
    if (!off_ && md >= 0x10000) fpt_wrap_metadata_vwt(md, "md");
    return md;
}
static int xi_hook_impl(const char *name, void *wrapper, int k, int L) {
    static uint8_t *hooked[8]; static int nhooked;
    uint8_t *p = (uint8_t *)dlsym(RTLD_DEFAULT, name);
    if (!p) { fprintf(stderr, "[mdfix] %s not found\n", name); return 0; }
    uint8_t *impl = p;
    if (p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xe5 && p[4] == 0x5d && p[5] == 0xe9) { int32_t rel; memcpy(&rel, p + 6, 4); impl = p + 10 + rel; }
    for (int i = 0; i < nhooked; i++) if (hooked[i] == impl) return 1;   // exported aliases share one implementation
    if (!(impl[0] == 0x55 && impl[1] == 0x48 && impl[2] == 0x89 && impl[3] == 0xe5)) { fprintf(stderr, "[mdfix] %s unexpected impl prologue %02x%02x%02x%02x\n", name, impl[0],impl[1],impl[2],impl[3]); return 0; }
    void *tr = xi_patch_prologue_n(impl, wrapper, L);
    if (!tr) { fprintf(stderr, "[mdfix] %s patch failed impl=%p L=%d\n", name, impl, L); return 0; }
    g_md_real_tab[k] = (uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t))tr;
    if (nhooked < 8) hooked[nhooked++] = impl;
    return 1;
}
void xi_md_apply(void) {
    static int done; if (__atomic_exchange_n(&done, 1, __ATOMIC_ACQ_REL)) return;
    if (rebar_env_on("REBAR_NO_MDFIX")) return;
    int n = 0;
    n += xi_hook_impl("swift_getTypeByMangledNameInContext", (void *)xi_md_wrap0, 0, 13);
    n += xi_hook_impl("swift_getTypeByMangledNameInContext2", (void *)xi_md_wrap1, 1, 13);
    n += xi_hook_impl("swift_getGenericMetadata", (void *)xi_md_wrap2, 2, 15);
    n += xi_hook_impl("swift_getOpaqueTypeMetadata", (void *)xi_md_wrap3, 3, 13);
    n += xi_hook_impl("swift_getTypeByMangledNameInContextInMetadataState", (void *)xi_md_wrap4, 4, 13);
    if (!rebar_env_on("REBAR_NO_MD_SINGLE")) n += xi_hook_impl("swift_getSingletonMetadata", (void *)xi_md_wrap5, 5, 13);
    fprintf(stderr, "[mdfix] hooked %d/6\n", n);
}
static void xi_enum_apply(void) {
    static int done; if (__atomic_exchange_n(&done, 1, __ATOMIC_ACQ_REL)) return;
    if (rebar_env_on("REBAR_NO_ENUMFIX")) return;
    void *p1 = dlsym(RTLD_DEFAULT, "swift_getEnumTagSinglePayloadGeneric");
    if (p1 && *(uint8_t *)p1 == 0x55 && *((uint8_t *)p1 + 4) == 0x89) g_getenum_real = xi_patch_prologue_n(p1, (void *)xi_getenum_wrap, 14);
    void *p2 = dlsym(RTLD_DEFAULT, "swift_storeEnumTagSinglePayloadGeneric");
    if (p2 && *(uint8_t *)p2 == 0x55 && *((uint8_t *)p2 + 4) == 0x48) g_setenum_real = xi_patch_prologue_n(p2, (void *)xi_setenum_wrap, 16);
    fprintf(stderr, "[enumfix patch] get=%p real=%p set=%p real=%p\n", p1, g_getenum_real, p2, g_setenum_real);
}
static void xi_vwt_apply(void) {
    static int done = 0; if (__atomic_exchange_n(&done, 1, __ATOMIC_ACQ_REL)) return;
    if (rebar_env_on("REBAR_NO_VWT_WRAP")) return;
    void *pd = dlsym(RTLD_DEFAULT, "$s7SwiftUI4ViewMp");
    if (!pd) pd = dlsym(RTLD_DEFAULT, "_$s7SwiftUI4ViewMp");
    if (!pd) return;
    Dl_info di; if (!dladdr(pd, &di) || !di.dli_fbase) return;
    uint64_t base = (uint64_t)di.dli_fbase;
    uint64_t tgt = base + 0x1777f0ULL;
    g_vwtget_real = xi_patch_prologue((void *)tgt, (void *)xi_vwtget);
    fprintf(stderr, "[vwtget patch] base=%llx tgt=%llx real=%p\n", (unsigned long long)base, (unsigned long long)tgt, g_vwtget_real);
    uint64_t tgt2 = base + 0x177970ULL;
    g_vwtset_real = xi_patch_prologue((void *)tgt2, (void *)xi_vwtset);
    fprintf(stderr, "[vwtset patch] tgt=%llx real=%p\n", (unsigned long long)tgt2, g_vwtset_real);
    void *sr_ = dlsym(RTLD_DEFAULT, "swift_retain"); Dl_info sdi_;
    if (sr_ && dladdr(sr_, &sdi_) && sdi_.dli_fbase) {
        uint64_t lb_ = (uint64_t)sdi_.dli_fbase;
        g_bowvget_real = xi_patch_prologue14((void *)(lb_ + 0x12cc0ULL), (void *)xi_bowvget);
        g_bowvset_real = xi_patch_prologue14((void *)(lb_ + 0x12c70ULL), (void *)xi_bowvset);
        fprintf(stderr, "[bowv patch] lb=%llx get=%p set=%p\n", (unsigned long long)lb_, g_bowvget_real, g_bowvset_real);
    }
    { void *at_ = dlsym(RTLD_DEFAULT, "AGTypeGetEnumTag"); if (at_ && !g_agtag_real) { g_agtag_real = xi_patch_prologue15(at_, (void *)xi_agtag); fprintf(stderr, "[agtag patch] at=%p real=%p\n", at_, g_agtag_real); } }
}
void xi_ag_apply(void *gv, void *sv, void *so) {
    static int applied = 0; if (applied) return;
    applied = 1;
    xi_enum_apply();
    xi_wt_apply();
    xi_md_apply();
    if (rebar_env_on("REBAR_NO_XI_CONV")) return;
    g_ag_get_tramp = xi_patch_prologue(gv, (void *)xi_ag_getvalue);
    g_ag_get_real = (void *)(g_ag_get_tramp ? g_ag_get_tramp : gv);
    g_ag_set_tramp = xi_patch_prologue(sv, (void *)xi_ag_setvalue);
    g_ag_set_real = (void *)(g_ag_set_tramp ? g_ag_set_tramp : sv);
    if (so) { g_ag_setout_tramp = xi_patch_prologue(so, (void *)xi_ag_setoutvalue); g_ag_setout_real = (void *)(g_ag_setout_tramp ? g_ag_setout_tramp : so); }
    fprintf(stderr, "[xi-ag applied] gv=%p tramp=%p sv=%p tramp=%p so=%p tramp=%p\n",
            gv, g_ag_get_tramp, sv, g_ag_set_tramp, so, g_ag_setout_tramp);
}

// Entry-point hooks that run after the guest images are loaded and indexed (before the guest's main).
void xi_late_apply(void) {
    xi_enum_apply();
    xi_wt_apply();
    xi_md_apply();
}

// Decode a Swift.String value (2 words: _countAndFlagsBits, _object) into UTF-8 bytes.
// Swift stdlib StringObject.swift layout (64-bit): small strings (b61 of word1 set) hold up to
// 15 bytes inline across the two words (count in bits 56..59 of word1); large strings keep the
// byte count in the low 48 bits of word0, and word1's top nibble is a discriminator:
// 0x8 = immortal literal / 0x0 = native tail-allocated, both with the text at (word1 & 0x0FFF..)+32.
static bool swift_str_utf8(uint64_t w0, uint64_t w1, const char **out, size_t *outlen, char *tmp) {
    bool isSmall = (w1 >> 61) & 1;
    if (isSmall) {
        size_t n = (size_t)((w1 >> 56) & 0x0F); if (n > 15) n = 15;
        memcpy(tmp, &w0, 8); memcpy(tmp + 8, &w1, 7);
        *out = tmp; *outlen = n; return true;
    }
    uint64_t count = w0 & 0xFFFFFFFFFFFFull;
    uint64_t disc = w1 >> 60;
    uint64_t addr = w1 & 0x0FFFFFFFFFFFFFFFull;
    if ((w0 >> 60) == 0) return false;   // no count-flags at all: not a Swift.String representation (e.g. an append stub left the inline bytes)
    if ((disc == 0x8 || disc == 0x0) && addr >= 0x10000) { *out = (const char *)(addr + 32); *outlen = (size_t)count; return true; }
    if (disc == 0xc && addr >= 0x1000) {   // immortal bridged String: the word is an NSString (e.g. a CFString constant)
        const char *p = (const char *)send_h((id)addr, sel_registerName("UTF8String"));
        if (p) { *out = p; *outlen = strlen(p); return true; }
    }
    return false;
}
static void keypath_wrap(uint64_t ret) {
    if (ret < 0x10000 || (ret & 7)) return;
    static int tr_ = -1; if (tr_ < 0) tr_ = rebar_env_on("REBAR_TRACE_KPTW");
    static int off_ = -1; if (off_ < 0) off_ = rebar_env_on("REBAR_NO_KPT_WRAP");
    uint64_t w[16]; memcpy(w, (const void *)ret, sizeof w);
    if (tr_) { static int n_; if (n_++ < 8) { fprintf(stderr, "[kptw] ret=%llx words:", (unsigned long long)ret); for (int i = 0; i < 16; i++) fprintf(stderr, " %llx", (unsigned long long)w[i]); fprintf(stderr, "\n"); } }
    if (off_ || in_guest(ret)) return;
    // KeyPath layout: word 0 metadata, 1..4 header/flags, 5..7 the instantiated getter/setter functions.
    for (int i = 5; i <= 7; i++) {
        uint64_t v = w[i], th = fpt_wrap_code_arg(v);
        if (th != v) { if (mach_vm_write(mach_task_self(), (mach_vm_address_t)(ret + (uint64_t)i * 8), (pointer_t)&th, 8) == KERN_SUCCESS) { if (tr_) fprintf(stderr, "[kptw]   w%d %llx -> %llx\n", i, (unsigned long long)v, (unsigned long long)th); } }
    }
}
static void stub_call_inner(CPU *c) {
    if (__builtin_expect(is_thunk(c->pc), 0)) { static int nf = -1; if (nf < 0) nf = rebar_env_on("REBAR_NO_THUNK_FAST"); if (!nf) { c->pc = *(uint64_t *)(c->pc + 2) & ~(1ull << 63); return; } }   // a guest indirect call through a wrapped function pointer (value witness / block / IMP thunk): back to the guest directly
    { static int chk = -1; if (chk < 0) chk = g_dbg_any ? rebar_env_on("REBAR_CHECK_ALIGN") : 0; if (chk && ((uintptr_t)__builtin_frame_address(0) & 15) != 0) { static int n; if (n++ < 6) fprintf(stderr, "[align] stub_call_inner frame %p misaligned (pc %llx, lr %llx)\n", __builtin_frame_address(0), (unsigned long long)c->pc, (unsigned long long)c->x[30]); } }
    if (c->pc - g_stub_base >= g_stub_size) {  // an x86 host function reached through a pointer
        if (c->pc < 0x1000) die(c, "branch to invalid address", 0);   // (libffi's closure trampolines can sit low in the address space: executable host memory is accepted below)
        void *fn = (void *)c->pc;
        // (dladdr is slow, a few microseconds: the answer for a host function is remembered, per thread)
        struct HostFnCE { uint64_t fn; uint64_t flags; const char *enc; };
        static struct HostFnCE g_hfce[1 << 16];
        bool fn_returns_string = false, fn_swift = false; const char *fn_enc = NULL;
        { uint32_t hi = (uint32_t)((c->pc * 0x9E3779B97F4A7C15ull) >> 48), hit = 0, slot = 0;
          for (uint32_t k = 0; k < 16; k++) { uint32_t j = (hi + k) & 65535; uint64_t f_ = __atomic_load_n(&g_hfce[j].fn, __ATOMIC_ACQUIRE); if (f_ == c->pc) { uint64_t fl_ = g_hfce[j].flags; fn_returns_string = (fl_ & 1) != 0; fn_swift = (fl_ & 2) != 0; fn_enc = g_hfce[j].enc; hit = 1; break; } if (!f_ && !slot) slot = j + 1; }
          if (!hit) {
            Dl_info di;
            bool host_exec = false;   // runtime-generated host code (libffi's closure trampolines, a host JIT): executable memory the guest does not own, in no image
            if (!dladdr(fn, &di)) {
                mach_vm_address_t ra = (mach_vm_address_t)fn; mach_vm_size_t rs = 0; vm_region_basic_info_data_64_t bi; mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t on = 0;
                if (mach_vm_region(mach_task_self(), &ra, &rs, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&bi, &cnt, &on) == KERN_SUCCESS && ra <= (mach_vm_address_t)fn && (bi.protection & VM_PROT_EXECUTE) && !guest_owned_code((uint64_t)fn)) { host_exec = true; memset(&di, 0, sizeof di); }
            }
            if (!host_exec && !dladdr(fn, &di)) {  // not inside any host image either: a stray pointer, report where it came from
                fprintf(stderr, "rebar: branch to 0x%llx, which is neither guest nor host code; x0=%llx x1=%llx x2=%llx x8=%llx x16=%llx x17=%llx\n",
                        (unsigned long long)c->pc, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2],
                        (unsigned long long)c->x[8], (unsigned long long)c->x[16], (unsigned long long)c->x[17]);
                c->pc = c->x[30];
                dump_backtrace(c);
                exit(127);
            }
            fn_returns_string = di.dli_sname && host_fn_returns_string(di.dli_sname);
            // a Swift closure or witness called by the guest (Combine's promise handed to Future's closure, a SwiftUI body): it takes its context in r13, a thrown error comes back in r12.
            // Its symbol is a mangled Swift name, or none at all (the dyld cache has no local symbols for the thunks)
            fn_swift = !di.dli_sname || (di.dli_saddr != (void *)fn && !rebar_env_on("REBAR_NO_LOCAL_SWIFT_CC")) || di.dli_sname[0] == '$' || (di.dli_sname[0] == '_' && di.dli_sname[1] == '$') || (di.dli_fname && strstr(di.dli_fname, "libswift")) || !strncmp(di.dli_sname, "swift_", 6) || !strncmp(di.dli_sname, "_ZN5swift", 9);   // (the runtime's completion and resume functions take the error in the swiftself register)
            fn_enc = host_fn_enc(di.dli_sname);
            if ((g_task_watch && c->x[22] == g_watch_async) || t_xi_watch == 2) fprintf(stderr, "[hostptr] fn=%p %s x30=%llx x22=%llx x0=%llx x1=%llx\n", fn, di.dli_sname ? di.dli_sname : "?", (unsigned long long)c->x[30], (unsigned long long)c->x[22], (unsigned long long)c->x[0], (unsigned long long)c->x[1]);
            if (g_trace_stubs) fprintf(stderr, "[host fn by pointer] %p %s\n", fn, di.dli_sname ? di.dli_sname : "?");
            if (slot) { uint32_t j = slot - 1; g_hfce[j].flags = (fn_returns_string ? 1ull : 0ull) | (fn_swift ? 2ull : 0ull); g_hfce[j].enc = fn_enc; __atomic_store_n(&g_hfce[j].fn, c->pc, __ATOMIC_RELEASE); }
          }
        }
        if (g_trace) fprintf(stderr, "  [host fn %p]\n", fn);
        c->pc = c->x[30];
        if (fn_enc) { forward_enc(c, fn, fn, fn_enc, "stream buffer seek"); apply_landing(c); return; }
        {   // a host virtual function that returns a std::string by value (a facet's grouping or sign strings, called through its vtable): the result is in memory at x8 here and in the
            // host's string layout there, and `this` shifts by one register
            if (fn_returns_string) {
                uint8_t rtmp[24] = {0}; uint64_t gx8 = c->x[8];
                c->x[8] = (uint64_t)rtmp;
                host_call(c, fn, true);
                str_to_guest((uint8_t *)gx8, rtmp);
                c->x[0] = gx8;
                apply_landing(c);
                return;
            }
        }
        {   // a function of the default zone, called through the clone
            ZoneClone *zc = clone_for((const uint64_t *)c->x[0]);
            if (zc && (uint64_t)fn == zc->orig[2]) fn = HOSTFN("malloc_size"), c->x[0] = c->x[1];  // (the zone's own size() does not know every pointer)
            else if (zc) c->x[0] = (uint64_t)zc->real;
        }
        { static int no_spc = -1; if (no_spc < 0) no_spc = rebar_env_on("REBAR_NO_SWIFT_PTR_CC"); t_swift = fn_swift && !no_spc; }
        static const char *trace_hf; static int trace_hf_init; if (!trace_hf_init) { trace_hf_init = 1; trace_hf = getenv("REBAR_TRACE_HOSTFN"); }   // REBAR_TRACE_HOSTFN=substring: arguments, the first 16 bytes at x0 before and after, and the result of host functions called by pointer
        Dl_info tdi; bool tr = trace_hf && dladdr(fn, &tdi) && tdi.dli_sname && strstr(tdi.dli_sname, trace_hf);
        uint64_t ta[4] = {c->x[0], c->x[1], c->x[2], c->x[3]}; uint64_t tb[2] = {0, 0}; if (tr && ta[0] > 0x10000) memcpy(tb, (void *)ta[0], 16);
        { static const char *hfa; static int hfai; if (!hfai) { hfai = 1; hfa = getenv("REBAR_TRACE_HOSTFN_ALL"); }
          if (hfa) { Dl_info d2; const char *nm = dladdr(fn, &d2) && d2.dli_sname ? d2.dli_sname : "?";
              fprintf(stderr, "[hostfn-all] fn=%p %s x0=%llx x1=%llx x2=%llx x3=%llx lr=%llx swift=%d\n", fn, nm,
                      (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3],
                      (unsigned long long)c->x[30], (int)t_swift); } }
        bool _vtr = false; uint64_t _v0 = c->x[0]; uint64_t _voff = 0; uint64_t _va1 = c->x[1], _va2 = c->x[2], _va3 = c->x[3]; static __thread uint8_t _vb[0x1c0]; bool _vdiff = false;
        { static int trvwt = -1; if (trvwt < 0) trvwt = g_dbg_any ? rebar_env_on("REBAR_TRACE_VWT") : 0; if (trvwt) { Dl_info _vdi; if (dladdr(fn, &_vdi) && _vdi.dli_fbase) { _voff = (uint64_t)fn - (uint64_t)_vdi.dli_fbase; if (_vdi.dli_fname && strstr(_vdi.dli_fname, "SwiftUICore")) { _vtr = true; if (_voff == 0x177970 && _v0 > 0x10000) { mach_vm_size_t _g = 0; if (mach_vm_read_overwrite(mach_task_self(), _v0, sizeof _vb, (mach_vm_address_t)_vb, &_g) == KERN_SUCCESS) _vdiff = true; } if (_vdiff || (_voff != 0x177970 && _voff != 0x1777f0 && _voff != 0x177620 && _voff != 0x1778e0)) { fprintf(stderr, "[vwtcall +%llx] x0=%llx x1=%llx x2=%llx x3=%llx x8=%llx x20=%llx v0:", (unsigned long long)_voff, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[8], (unsigned long long)c->x[20]); if (_v0 > 0x10000) for (int q_=0;q_<8;q_++) fprintf(stderr, " %llx", (unsigned long long)kp_rd8a(_v0+q_*8)); fprintf(stderr, "\n"); } } } } }
        host_call(c, fn, false);
        if (_vdiff) { uint8_t _va[0x1c0]; mach_vm_size_t _g = 0; if (mach_vm_read_overwrite(mach_task_self(), _v0, sizeof _va, (mach_vm_address_t)_va, &_g) == KERN_SUCCESS) { fprintf(stderr, "[vwtdiff +%llx] x0=%llx x1=%llx x2=%llx x3=%llx w0=%llx changes:", (unsigned long long)_voff, (unsigned long long)_v0, (unsigned long long)_va1, (unsigned long long)_va2, (unsigned long long)_va3, (unsigned long long)kp_rd8a(_v0)); for (int q_=0;q_<(int)sizeof _va;q_++) if (_va[q_] != _vb[q_]) fprintf(stderr, " %x:%02x>%02x", q_, _vb[q_], _va[q_]); fprintf(stderr, "\n"); } }
        if (tr) { uint64_t tc[2] = {0, 0}; if (ta[0] > 0x10000) memcpy(tc, (void *)ta[0], 16); fprintf(stderr, "[hostfn %s] x0=%llx x1=%llx x2=%llx x3=%llx swift=%d before {%llx %llx} after {%llx %llx} -> x0=%llx\n", tdi.dli_sname, (unsigned long long)ta[0], (unsigned long long)ta[1], (unsigned long long)ta[2], (unsigned long long)ta[3], (int)t_swift, (unsigned long long)tb[0], (unsigned long long)tb[1], (unsigned long long)tc[0], (unsigned long long)tc[1], (unsigned long long)c->x[0]); }
        apply_landing(c);
        return;
    }
    int idx = (int)((c->pc - g_stub_base) / 16);
    if (idx == STUB_EXIT) run_exit(c, (int)c->x[0]);
    if (idx >= g_nstubs) die(c, "jump into unallocated stub", 0);
    Stub *s = &g_stubs[idx];
    t_last_stub = s;
    { static int mt3_ = -1; if (mt3_ < 0) mt3_ = g_dbg_any ? rebar_env_on("REBAR_MARK_TRACE") : 0;
      if ((mt3_ || g_arm_file_on) && g_mark_armed && !g_mark_task && (((uintptr_t)pthread_self() == g_main_pth) || (t_mark_thread && t_mark_thread == (uintptr_t)pthread_self())) && s->name && !strcmp(s->name, "_swift_task_create")) {
        g_mark_task_ctx = c->x[4]; g_mark_fnrec = c->x[3];
        fprintf(stderr, "[tcreate in] x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx x5=%llx lr=%llx rec=[%llx %llx %llx] r8=[%llx %llx]\n", (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[4], (unsigned long long)c->x[5], (unsigned long long)c->x[30], (unsigned long long)kp_rd8a(c->x[3]), (unsigned long long)kp_rd8a(c->x[3]+8), (unsigned long long)kp_rd8a(c->x[3]+16), (unsigned long long)kp_rd8a(c->x[8]), (unsigned long long)kp_rd8a(c->x[8]+8));
        if (c->x[4]) { fprintf(stderr, "   ctx words: %llx %llx %llx %llx\n", (unsigned long long)kp_rd8a(c->x[4]), (unsigned long long)kp_rd8a(c->x[4]+8), (unsigned long long)kp_rd8a(c->x[4]+16), (unsigned long long)kp_rd8a(c->x[4]+24)); uint64_t obj_ = kp_rd8a(c->x[4]+24); if (obj_ > 0x10000) { fprintf(stderr, "   ctxobj %llx:", (unsigned long long)obj_); for (int q_ = 0; q_ < 12; q_++) fprintf(stderr, " %llx", (unsigned long long)kp_rd8a(obj_ + q_*8)); fprintf(stderr, "\n"); } }
      } }
    { static int mtimp_ = -1; if (mtimp_ < 0) mtimp_ = g_dbg_any ? rebar_env_on("REBAR_MT_IMP") : 0; if (mtimp_ && __builtin_expect(t_mt_depth > 0, 0) && s->name && !strstr(s->name, "objc_msgSend") && !strstr(s->name, "_objc_retain") && !strstr(s->name, "_objc_release") && !strstr(s->name, "swift_retain") && !strstr(s->name, "swift_release") && !strstr(s->name, "swift_bridgeObject") && !strstr(s->name, "swift_allocObject") && !strstr(s->name, "swift_deallocObject") && !strstr(s->name, "swift_getWitnessTable") && !strstr(s->name, "swift_getGenericMetadata") && !strstr(s->name, "swift_getTypeByMangledName") && !strstr(s->name, "swift_once") && !strstr(s->name, "swift_getKeyPath") && !strstr(s->name, "swift_unknownObject")) { int mi_ = __atomic_add_fetch(&g_mt_imp, 1, __ATOMIC_RELAXED); if (mi_ <= 60000) fprintf(stderr, "[mt imp #%d] %s x0=%llx x1=%llx x2=%llx x3=%llx x22=%llx lr=%llx\n", mi_, s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[22], (unsigned long long)c->x[30]); } }
    { static int mt_ = -1; if (mt_ < 0) mt_ = g_dbg_any ? rebar_env_on("REBAR_MARK_TRACE") : 0;
      if (mt_ && g_mark_armed && t_mark_thread == (uintptr_t)pthread_self() && s->name && !strstr(s->name, "objc_msgSend") && !strstr(s->name, "_objc_retain") && !strstr(s->name, "_objc_release") && !strstr(s->name, "swift_retain") && !strstr(s->name, "swift_release") && !strstr(s->name, "swift_bridgeObject") && !strstr(s->name, "swift_allocObject") && !strstr(s->name, "swift_deallocObject") && !strstr(s->name, "swift_getWitnessTable") && !strstr(s->name, "swift_getGenericMetadata") && !strstr(s->name, "swift_getTypeByMangledName") && !strstr(s->name, "swift_once") && !strstr(s->name, "swift_getKeyPath") && !strstr(s->name, "swift_unknownObject")) { int mn_ = __atomic_add_fetch(&g_mark_n, 1, __ATOMIC_RELAXED); if (mn_ <= 900) fprintf(stderr, "[mk #%d] %s x0=%llx x1=%llx x2=%llx x3=%llx lr=%llx\n", mn_, s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[30]); } }
    if (t_xi_watch == 2 && s->name && (strstr(s->name, "swift_task_switch") || strstr(s->name, "swift_continuation_await") || strstr(s->name, "swift_task_suspend"))) t_xi_watch = 0;
    { static int ttr2_ = -1; if (ttr2_ < 0) ttr2_ = g_dbg_any ? rebar_env_on("REBAR_TRACE_TASK") : 0;
      if (ttr2_ && g_task_watch && s->name) {
        bool is_throw_ = strstr(s->name, "willThrow") != NULL || strstr(s->name, "allocError") != NULL;
        bool is_task_ = (strstr(s->name, "swift_task_") || strstr(s->name, "swift_continuation") || strstr(s->name, "swift_asyncLet") || strstr(s->name, "swift_task_create") || strstr(s->name, "swift_task_enqueue")) != NULL;
        if (is_throw_) { int nt_ = __atomic_add_fetch(&g_tg_throw, 1, __ATOMIC_RELAXED); if (nt_ <= 200) fprintf(stderr, "[throw #%d thr=%llx] %s x0=%llx x1=%llx x2=%llx x3=%llx x22=%llx lr=%llx w=%llx %llx %llx %llx\n", nt_, (unsigned long long)((uintptr_t)pthread_self() & 0xffff), s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[22], (unsigned long long)c->x[30], (unsigned long long)kp_rd8a(c->x[0]), (unsigned long long)kp_rd8a(c->x[0]+8), (unsigned long long)kp_rd8a(c->x[0]+16), (unsigned long long)kp_rd8a(c->x[0]+24)); }
        else if (is_task_) { int n2_ = __atomic_add_fetch(&g_tg_htg, 1, __ATOMIC_RELAXED); if (n2_ <= 4000) fprintf(stderr, "[htg #%d thr=%llx] %s x0=%llx x1=%llx x2=%llx x3=%llx x22=%llx lr=%llx\n", n2_, (unsigned long long)((uintptr_t)pthread_self() & 0xffff), s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[22], (unsigned long long)c->x[30]); }
      } }
    if (g_xi_watch_all != 0 && s->name && (strstr(s->name, "nw_") || strstr(s->name, "SSL") || strstr(s->name, "BIO") || strstr(s->name, "socket") || strstr(s->name, "connect") || strstr(s->name, "send") || strstr(s->name, "recv") || strstr(s->name, "_read") || strstr(s->name, "_write") || strstr(s->name, "poll") || strstr(s->name, "kevent") || strstr(s->name, "CFStream") || strstr(s->name, "CFSocket") || strstr(s->name, "URLSession") || strstr(s->name, "boringssl") || strstr(s->name, "grpc"))) { int c_ = __atomic_add_fetch(&g_xi_watch_imp, 1, __ATOMIC_RELAXED); if (c_ <= 6000) fprintf(stderr, "[wn inp #%d thr=%llx] %s x0=%llx x1=%llx x2=%llx x3=%llx lr=%llx\n", c_, (unsigned long long)((uintptr_t)pthread_self() & 0xffff), s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[30]); }
    if (__builtin_expect(t_xi_watch == 2, 0)) { static int w2n_; if (w2n_ < 20000 && s->name && !strstr(s->name,"objc_msgSend") && !strstr(s->name,"_objc_retain") && !strstr(s->name,"_objc_release") && !strstr(s->name,"swift_retain") && !strstr(s->name,"swift_release") && !strstr(s->name,"swift_bridgeObject") && !strstr(s->name,"swift_unknownObject") && !strstr(s->name,"swift_alloc") && !strstr(s->name,"swift_dealloc") && !strstr(s->name,"swift_beginAccess") && !strstr(s->name,"swift_endAccess") && !strstr(s->name,"swift_getKeyPath") && !strstr(s->name,"Hasher") && !strstr(s->name,"stringCompare")) { w2n_++; fprintf(stderr, "[wctx imp #%d] %s x0=%llx x1=%llx x2=%llx x3=%llx lr=%llx thr=%llx\n", w2n_, s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[30], (unsigned long long)((uintptr_t)pthread_self() & 0xffff)); } }
    if (__builtin_expect(t_xi_watch == 1, 0)) { static __thread int wn_; if (wn_ < 2000 && (strstr(s->name, "task") || strstr(s->name, "ontinuation") || strstr(s->name, "Executor") || strstr(s->name, "semaphore") || strstr(s->name, "pthread_cond") || strstr(s->name, "sleep") || strstr(s->name, "mach_msg") || strstr(s->name, "dispatch_group") || strstr(s->name, "dispatch_sync") || strstr(s->name, "dispatch_async") || strstr(s->name, "RunLoop") || strstr(s->name, "CFRunLoop"))) { wn_++; fprintf(stderr, "[wt imp #%d] %s x0=%llx x1=%llx x2=%llx x3=%llx lr=%llx\n", wn_, s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[30]); } }
    { static int tstr = -1; if (tstr < 0) tstr = g_dbg_any ? rebar_env_on("REBAR_TRACE_STR") : 0;   // DEBUG: raw error buffers
      if (tstr && !strcmp(s->name, "_strnlen") && c->x[1] == 0x100) { char tb[300]; mach_vm_size_t g = 0; if (c->x[0] > 0x10000 && mach_vm_read_overwrite(mach_task_self(), c->x[0], sizeof tb - 1, (mach_vm_address_t)tb, &g) == KERN_SUCCESS) { tb[g < 299 ? g : 299] = 0; fprintf(stderr, "[strnlen lr=%llx] %s\n", (unsigned long long)c->x[30], tb); } }
      if (tstr && !strcmp(s->name, "_getaddrinfo")) { char tb[256]; mach_vm_size_t g = 0; if (c->x[0] > 0x10000 && mach_vm_read_overwrite(mach_task_self(), c->x[0], sizeof tb - 1, (mach_vm_address_t)tb, &g) == KERN_SUCCESS) { tb[g < 255 ? g : 255] = 0; fprintf(stderr, "[getaddrinfo lr=%llx] %s\n", (unsigned long long)c->x[30], tb); } } }
    if (__builtin_expect(g_npathmap != 0, 0) && s->pathmask) for (int k = 0; k < 4; k++) if (s->pathmask >> k & 1) { uint64_t a = c->x[k]; if (a > 0x10000) { const char *np = pathmap_apply((const char *)a); if (np != (const char *)a) c->x[k] = (uint64_t)np; } }
    uint64_t this0 = c->x[0], arg1_in = c->x[1];
    RingEnt *ring_ent = &t_ring[t_ring_n++ & 127];
    *ring_ent = (RingEnt){s->name, c->x[0], c->x[1], c->x[2], c->x[30], 0};
    t_last_lr = c->x[30];
    if (g_trace) fprintf(stderr, "  [stub] %s(0x%llx, 0x%llx, 0x%llx)\n", s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2]);
    if (g_trace && !strncmp(s->name, "_CFString", 9) && c->x[0] > 0x10000) {
        static bool (*get_cstr)(uint64_t, char *, long, uint32_t);
        if (!get_cstr) get_cstr = HOSTFN("CFStringGetCString");
        char buf[160] = "";
        if (get_cstr && get_cstr(c->x[0], buf, sizeof buf, 0x08000100)) fprintf(stderr, "  [cfstr] %s -> \"%s\"\n", s->name, buf);
    }
    { static const char *after; static int init; if (!init) { init = 1; after = getenv("REBAR_TRACE_AFTER"); } if (after && !g_trace && !strcmp(s->name, after)) g_trace = true; }
    { static const char *bt_stub = (const char *)1; if (bt_stub == (const char *)1) bt_stub = getenv("REBAR_BT_STUB");   // REBAR_BT_STUB=<name>: the guest's call stack at every call of that import
      if (bt_stub && !strcmp(s->name, bt_stub)) { fprintf(stderr, "[bt] %s(0x%llx, 0x%llx, 0x%llx)\n", s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2]); dump_backtrace(c);
        if (rebar_env_on("REBAR_DUMP_X0") && c->x[0] > 0x10000 && (in_guest(c->x[0]) || c->x[0] < 0x800000000000ull)) { int nw = atoi(getenv("REBAR_DUMP_X0")); fprintf(stderr, "  x0 words:"); for (int k = 0; k < nw; k++) fprintf(stderr, " %llx", (unsigned long long)((uint64_t *)c->x[0])[k]); fprintf(stderr, "\n");
          uint64_t isa = ((uint64_t *)c->x[0])[0]; if (in_guest(isa)) { fprintf(stderr, "  isa words:"); for (int k = 0; k < nw; k++) fprintf(stderr, " %llx", (unsigned long long)((uint64_t *)isa)[k]); fprintf(stderr, "\n"); } } } }
    if (__builtin_expect(s->throwing, 0) && c->x[1] > 0x10000) ti_canonicalize_tree(c->x[1], 0);
    static int trace_throw = -1; if (__builtin_expect(trace_throw < 0, 0)) trace_throw = g_dbg_any ? rebar_env_on("REBAR_TRACE_THROW") : 0;   // REBAR_TRACE_THROW=1: the type of every C++ exception the guest throws
    if (__builtin_expect(trace_throw, 0) && !strcmp(s->name, "___cxa_throw") && c->x[1] > 0x10000) {
        const char *nm = (const char *)(*(uint64_t *)(c->x[1] + 8) & ~(1ull << 63));
        fprintf(stderr, "[throw] %s (typeinfo %llx) from guest %llx\n", nm && (uint64_t)nm > 0x10000 ? nm : "?", (unsigned long long)c->x[1], (unsigned long long)c->x[30]);
    }
    static int trace_catch = -1; if (__builtin_expect(trace_catch < 0, 0)) trace_catch = g_dbg_any ? rebar_env_on("REBAR_TRACE_CATCH") : 0;   // (getenv takes the process-wide environment lock: not on every call)
    if (__builtin_expect(trace_catch, 0) && !strcmp(s->name, "_objc_begin_catch") && c->x[0] > 0x10000) {   // what the guest's @catch got: the exception's description
        void *(*send)(void *, void *) = HOSTFN("objc_msgSend"); void *(*selreg)(const char *) = HOSTFN("sel_registerName");
        void *d = send((void *)c->x[0], selreg("description")); const char *u = d ? (const char *)send(d, selreg("UTF8String")) : NULL;
        fprintf(stderr, "[catch] %s\n", u ? u : "?");
    }
    { static long lrlo_ = -1; if (lrlo_ < 0) { const char *e_ = getenv("REBAR_TRACE_LR"); lrlo_ = e_ ? (long)strtoull(e_, NULL, 16) : 0; } if (lrlo_ && c->x[30] >= (uint64_t)lrlo_ && c->x[30] < (uint64_t)lrlo_ + 0x2000) fprintf(stderr, "[lrfilter] %s(%llx,%llx,%llx) lr=%llx x8=%llx x20=%llx\n", s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[30], (unsigned long long)c->x[8], (unsigned long long)c->x[20]); }
    if (g_trace_stubs && trace_stub_wanted(s->name)) { char b[420], tb_[48] = ""; static int stamp = -1; if (stamp < 0) stamp = rebar_env_on("REBAR_TRACE_STAMP"); if (stamp) { struct timespec ts_; clock_gettime(CLOCK_REALTIME, &ts_); snprintf(tb_, sizeof tb_, "%c%lx %.3f ", pthread_main_np() ? 'M' : 'T', (unsigned long)pthread_self(), (double)ts_.tv_sec + ts_.tv_nsec / 1e9); } int n = snprintf(b, sizeof b, "%s[stub] %s(%llx,%llx,%llx,%llx,%llx) sp=%llx lr=%llx x8=%llx x20=%llx\n", tb_, s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[4], (unsigned long long)c->sp, (unsigned long long)c->x[30], (unsigned long long)c->x[8], (unsigned long long)c->x[20]); write(2, b, n);
        if (strstr(s->name, "EnvironmentValuesVy5Value")) { typedef struct { const char *p; uintptr_t n; } TN; static TN (*gtn)(const void *, bool); if (!gtn) gtn = (TN (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName");
            if (gtn) { int k = 1; uint64_t md = c->x[k]; char nm[300] = "?"; if (md > 0x10000) { TN t = gtn((const void *)md, true); if (t.p && t.n < 260) { memcpy(nm, t.p, t.n); nm[t.n] = 0; } } fprintf(stderr, "   arg%d metadata %llx name=%s\n", k, (unsigned long long)md, nm); }
            if (c->x[20] > 0x10000) { fprintf(stderr, "   x20 words:"); for (int k = 0; k < 4; k++) fprintf(stderr, " %llx", (unsigned long long)((uint64_t *)c->x[20])[k]); fprintf(stderr, "\n"); }
            if (c->x[0] > 0x10000) { fprintf(stderr, "   x0 words:"); for (int k = 0; k < 8; k++) fprintf(stderr, " %llx", (unsigned long long)((uint64_t *)c->x[0])[k]); fprintf(stderr, "\n"); }
        } }
    if (g_trace_stubs && trace_stub_wanted(s->name) && (!strcmp(s->name, "_dlsym") || !strcmp(s->name, "_dlopen") || !strcmp(s->name, "_sysctlbyname") || !strcmp(s->name, "_getenv"))) {   // the names these calls look for
        const char *arg = !strcmp(s->name, "_dlsym") ? (const char *)c->x[1] : (const char *)c->x[0];
        if (arg > (const char *)0x10000 && (uint64_t)arg < 0x7fffffffffffull) fprintf(stderr, "   %s(\"%.120s\")\n", s->name, arg);
    }
    if (g_trace_stubs && (!strcmp(s->name, "_vm_region_64") || !strcmp(s->name, "_mach_vm_region")) && c->x[1] > 0x10000) {
        char b[160]; int n = snprintf(b, sizeof b, "   [vm_region input address %llx]\n", (unsigned long long)*(uint64_t *)c->x[1]); write(2, b, n);
    }
    if (g_trace_paths) {
        static const char *path_fns[] = {"_access", "_stat", "_stat$INODE64", "_lstat", "_lstat$INODE64", "_open", "_openat", "_fopen",
            "_realpath", "_realpath$DARWIN_EXTSN", "_readlink", "_getenv", "_opendir", "_opendir$INODE64", "_dlopen", "_chdir", "_unlink", "_mkdir", "_rename", "_execve", "_posix_spawn", NULL};
        for (const char **f = path_fns; *f; f++)
            if (!strcmp(s->name, *f)) {
                const char *arg = !strcmp(s->name, "_posix_spawn") || !strcmp(s->name, "_openat") ? (const char *)c->x[1] : (const char *)c->x[0];
                if (arg > (const char *)0x10000 && (uint64_t)arg < 0x7fffffffffffull) fprintf(stderr, "  [path] %s(\"%.200s\")\n", s->name, arg);
                break;
            }
    }
    if (rebar_env_on("REBAR_DEBUG_ENVSUB") && strstr(s->name, "EnvironmentValuesVy5ValueQz")) {
        fprintf(stderr, "[envsub] %s x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx x8=%llx x20=%llx x30=%llx",
                s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[4], (unsigned long long)c->x[8], (unsigned long long)c->x[20], (unsigned long long)c->x[30]);
        if (c->x[20] > 0x10000 && c->x[20] < 0x7fffffffffffull) { const uint64_t *w = (const uint64_t *)c->x[20]; fprintf(stderr, " selfw=%llx,%llx,%llx,%llx", (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2], (unsigned long long)w[3]); }
        if (c->x[0] > 0x10000 && c->x[0] < 0x7fffffffffffull) { const uint64_t *w = (const uint64_t *)c->x[0]; fprintf(stderr, " x0w=%llx,%llx", (unsigned long long)w[0], (unsigned long long)w[1]);
            uint64_t v0 = w[0]; if (v0 > 0x10000 && v0 < 0x7fffffffffffull) { uint64_t ow[6] = {0}; mach_vm_size_t got = 0; if (mach_vm_read_overwrite(mach_task_self(), v0, sizeof ow, (mach_vm_address_t)ow, &got) == KERN_SUCCESS) { fprintf(stderr, " valobj@%llx=%llx,%llx,%llx,%llx", (unsigned long long)v0, (unsigned long long)ow[0], (unsigned long long)ow[1], (unsigned long long)ow[2], (unsigned long long)ow[3]); uint64_t isa = ow[0] & 0x7ffffffffff8ull; uint64_t iw[6] = {0}; got = 0; if (mach_vm_read_overwrite(mach_task_self(), isa, sizeof iw, (mach_vm_address_t)iw, &got) == KERN_SUCCESS) fprintf(stderr, " isa@%llx=%llx,%llx,%llx,%llx,%llx", (unsigned long long)isa, (unsigned long long)iw[0], (unsigned long long)iw[1], (unsigned long long)iw[2], (unsigned long long)iw[3], (unsigned long long)iw[4]); } } }
        fprintf(stderr, "\n");
    }
    { static uint64_t from; static int ini; if (!ini) { ini = 1; const char *e = getenv("REBAR_TRACE_FROM"); from = e ? strtoull(e, 0, 16) : 0; }
      if (from && c->x[30] == from) { if (c->x[30] && !strstr(s->name, "objc_msgSend")) fprintf(stderr, "[tf stub] %s lr=%llx x0=%llx x1=%llx x2=%llx\n", s->name, (unsigned long long)c->x[30], (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2]); }
      if (g_tf_events > 0) fprintf(stderr, "[tf stubgo] %s lr=%llx\n", s->name, (unsigned long long)c->x[30]); }
    uint8_t sp_ = s->special;
    if (sp_ == 13) {
        static int dbg = -1; if (dbg < 0) dbg = rebar_env_on("REBAR_DEBUG_SCMP");
        if (dbg) {
            fprintf(stderr, "[scmp] args=%llx,%llx,%llx,%llx,%llx lr=%llx x19=%llx x20=%llx x21=%llx",
                    (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[4],
                    (unsigned long long)c->x[30], (unsigned long long)c->x[19], (unsigned long long)c->x[20], (unsigned long long)c->x[21]);
            uint64_t p = c->x[19];
            if (p > 0x10000 && p < 0x7fffffffffffull) {
                fprintf(stderr, " entry@%llx:", (unsigned long long)p);
                for (int k = 0; k < 8; k++) fprintf(stderr, " %llx", (unsigned long long)((uint64_t *)p)[k]);
            }
            if (c->x[27] > 0x10000 && c->x[27] < 0x7fffffffffffull) {
                uint64_t *e = (uint64_t *)(c->x[27] - 0x20);
                fprintf(stderr, " src27=%llx base@%llx:", (unsigned long long)c->x[27], (unsigned long long)(c->x[27] - 0x20));
                for (int k = 0; k < 12; k++) fprintf(stderr, " %llx", (unsigned long long)e[k]);
            }
            fprintf(stderr, "\n");
        }
    }
    c->pc = c->x[30];  // return to the caller unless a handler redirects (longjmp)
    // Stub: _objc_release/_objc_retain on guest pointers (or stub-made fake pointers such as the guest stack address
    // the URL stubs return) are no-ops: the host cannot dereference them.  Real host ObjC objects on macOS live at
    // >= 1 TB (0x600000000000 malloc zone, 0x7f... frameworks); guest addresses and guest stack are < 1 TB.
    // (Was < 0x1000000000000 = 2^48: that also matched every real host object and zeroed objc_retain's return,
    // which broke SRLRegistry's service lookup.)
    if (__builtin_expect(g_dbg_any, 0) && rebar_env_on("REBAR_TRACE_UNKNOWN") && (!strcmp(s->name, "_swift_unknownObjectRetain") || !strcmp(s->name, "_swift_unknownObjectRelease") || !strcmp(s->name, "_swift_unknownObjectRetain_n") || !strcmp(s->name, "_swift_unknownObjectRelease_n"))) {
        static int n; if (n++ < 120) { uint64_t ob = (uint64_t)c->x[0], isa = 0, w4 = 0, w5 = 0; if (ob > 0x10000 && !(ob & 1)) { isa = (*(uint64_t *)ob) & 0x7ffffffffff8ull; if (isa > 0x10000) { mach_vm_size_t g = 0; uint64_t w[6] = {0}; if (mach_vm_read_overwrite(mach_task_self(), isa, sizeof w, (mach_vm_address_t)w, &g) == KERN_SUCCESS) { w4 = w[4]; w5 = w[5]; } } }
            bool skip = getenv("REBAR_OLD_UNKNOWN") || rebar_objc_rc_skip(ob) || !rebar_guest_swift_refcounted(ob);
            fprintf(stderr, "[unk %s] %s obj=%llx isa=%llx guestisa=%d rc=%d w4=%llx w5=%llx\n", skip ? "SKIP" : "CALL", s->name, (unsigned long long)ob, (unsigned long long)isa, (int)in_guest(isa), (int)rebar_guest_swift_refcounted(ob), (unsigned long long)w4, (unsigned long long)w5);
        } }
    if (sp_ == 1 || sp_ == 2) {
        // objc_release / objc_retain: call the host runtime directly; no host_call wrapper, no GIL (the runtime is thread-safe).
        uint64_t o_ = (uint64_t)c->x[0];
        if (!rebar_objc_rc_skip(o_)) {
            static void *p_rel_, *p_ret_;
            if (sp_ == 1) { if (!p_rel_) p_rel_ = dlsym(RTLD_DEFAULT, "objc_release"); if (p_rel_) ((void (*)(id))p_rel_)((id)o_); }
            else { if (!p_ret_) p_ret_ = dlsym(RTLD_DEFAULT, "objc_retain"); if (p_ret_) c->x[0] = (uint64_t)((id (*)(id))p_ret_)((id)o_); }
        }
    }
    else if (sp_ >= 15 && sp_ <= 20) {
        // Swift ARC operations: direct host runtime calls without the host_call trampoline/GIL.
        uint64_t o_ = c->x[0], n_ = c->x[1];
        static void *p_[6];
        int k_ = (int)sp_ - 15;
        if (!p_[k_]) { const char *nm_[] = {"swift_retain", "swift_release", "swift_bridgeObjectRetain", "swift_bridgeObjectRelease", "swift_retain_n", "swift_release_n"}; p_[k_] = dlsym(RTLD_DEFAULT, nm_[k_]); }
        void *f_ = p_[k_];
        if (f_) {
            if (sp_ == 15 || sp_ == 17) { if (!(sp_ == 17 && bridge_obj_bogus(o_))) c->x[0] = (uint64_t)((void *(*)(void *))f_)((void *)o_); }
            else if (sp_ == 16) { if (!bridge_obj_bogus(o_)) ((void (*)(void *))f_)((void *)o_); }
            else if (sp_ == 18) { if (!bridge_obj_bogus(o_)) ((void (*)(void *))f_)((void *)o_); }
            else if (sp_ == 19) { if (!bridge_obj_bogus(o_)) c->x[0] = (uint64_t)((void *(*)(void *, uintptr_t))f_)((void *)o_, (uintptr_t)n_); }
            else if (sp_ == 20) { if (!bridge_obj_bogus(o_)) ((void (*)(void *, uintptr_t))f_)((void *)o_, (uintptr_t)n_); }
        }
    }
    // Stub: Swift functions with cross-arch struct layout issues - return empty/nil
    else if (0) {}
    else if ((sp_ >= 3 && sp_ <= 6)
             && rebar_env_on("REBAR_OLD_UNKNOWN") && (rebar_objc_rc_skip((uint64_t)c->x[0]) || !rebar_guest_swift_refcounted((uint64_t)c->x[0])))
        { }
        // nil / tagged / guest object: the host swift_unknownObjectRetain would inspect the guest class metadata
              // with the x86_64 runtime's flags, take it for an Objective-C object and send it -retain (objc_msgSend with a
              // guest isa faults).  Treat it like swift_retain/release above: retain returns x0 unchanged, release is void.
    else if (sp_ == 7)
        { }   // array element destroy: host runtime faults on cross-arch element metadata; no-op (leaks ARC refs)
    else if (s->swift && sp_ == 8) {
        // Copy `count` elements (stride/size from the element metadata) into an array buffer.  The host implementation
        // calls the value witness's initializeWithCopy with the host x86_64 convention, but that witness is arm64 guest
        // code (and the element layout is the guest's), so run the copy here: bitwise-copyable elements are a memcpy and
        // others go through the guest witness one element at a time (which retains any references inside them).
        uint64_t dst = c->x[0], src = c->x[1], count = c->x[2], md = c->x[3];
        if (count && md > 0x10000 && src > 0x10000 && dst > 0x10000) {
            uint64_t vwt = ((uint64_t *)md)[-1];
            if (vwt > 0x10000) {
                uint64_t stride = *(uint64_t *)(vwt + 0x48);
                if (!(*(uint8_t *)(vwt + 0x52) & 1)) memmove((void *)dst, (void *)src, stride * count);
                else {
                    uint64_t fn = *(uint64_t *)(vwt + 0x10);
                    for (uint64_t k = 0; k < count; k++) call_guest(c, fn, dst + k * stride, src + k * stride, md, 0);
                }
            }
        }
        c->x[0] = dst;
    }
    else if (s->swift && sp_ == 9) {
        // Swift's `Optional ==` dispatch thunk (the host function loads the witness implementation from
        // [x3+8] and tail-jumps to it). That witness is guest arm64 code, so run it through the guest
        // instead of returning a bogus "not equal" (a hardcoded 0 here broke SwiftProtobuf decoding).
        uint64_t wt = c->x[3], fn = (wt > 0x10000 && wt < 0x7fffffffffffull) ? *(uint64_t *)(wt + 8) : 0;
        static int toe = -1; if (toe < 0) toe = rebar_env_on("REBAR_TRACE_OPTEQ");
        if (toe) { fprintf(stderr, "[opteq in] x0=%llx x1=%llx x2=%llx x3=%llx fn=%llx lr=%llx\n", (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)fn, (unsigned long long)c->x[30]); }
        if (fn > 0x10000 && in_guest(fn)) c->x[0] = call_guest(c, fn, c->x[0], c->x[1], c->x[2], c->x[3]) & 1;
        else if (fn > 0x10000) { t_swift = true; t_no_mask = true; host_call(c, (void *)fn, false); t_swift = false; t_no_mask = false; c->x[0] &= 1; }
        else c->x[0] = 0;
        if (toe) { fprintf(stderr, "[opteq out] -> %llu\n", (unsigned long long)c->x[0]); }
    }
    else if (__builtin_expect(g_dbg_any, 0) && rebar_env_on("REBAR_DEBUG_NOSUPPRESS") && s->swift && sp_ == 10)
        { if (c->x[8] > 0x10000) *(uint8_t *)c->x[8] = 0; c->x[0] = c->x[8]; }
    else if (s->swift && sp_ == 11)
        { fprintf(stderr, "[assertionFailure] x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx x5=%llx x6=%llx x7=%llx\n", (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[4], (unsigned long long)c->x[5], (unsigned long long)c->x[6], (unsigned long long)c->x[7]);
          for (int k = 0; k < 8; k++) { uint64_t a = c->x[k]; if (a > 0x10000 && a < 0x7fffffffffffull) { uint64_t w[8] = {0}; mach_vm_size_t g = 0; if (mach_vm_read_overwrite(mach_task_self(), a, sizeof w, (mach_vm_address_t)w, &g) == KERN_SUCCESS) { fprintf(stderr, "  x%d @%llx:", k, (unsigned long long)a); for (int j = 0; j < 8; j++) fprintf(stderr, " %llx", (unsigned long long)w[j]); fprintf(stderr, "  |"); for (int j = 0; j < 48; j++) { unsigned char ch = ((unsigned char *)w)[j]; fputc(ch >= 32 && ch < 127 ? ch : '.', stderr); } fprintf(stderr, "|\n"); } } }
          if (c->x[4] > 0x10000) { unsigned char bb[240] = {0}; mach_vm_size_t g = 0; if (mach_vm_read_overwrite(mach_task_self(), c->x[4] + 0x20, sizeof bb - 1, (mach_vm_address_t)bb, &g) == KERN_SUCCESS) fprintf(stderr, "  [x4+0x20] %.200s\n", (char *)bb); }
          if (c->x[5] > 0x10000) { unsigned char bb[400] = {0}; mach_vm_size_t g = 0; if (mach_vm_read_overwrite(mach_task_self(), c->x[5], sizeof bb - 1, (mach_vm_address_t)bb, &g) == KERN_SUCCESS) fprintf(stderr, "  [x5 str] %.300s\n", (char *)bb); }
          { uint64_t fp = c->x[29]; fprintf(stderr, "  [assertion x29 chain]"); for (int k = 0; k < 16 && fp > 0x10000 && !(fp & 7); k++) { uint64_t f0 = 0, f1 = 0; mach_vm_size_t g = 0; if (mach_vm_read_overwrite(mach_task_self(), fp, 16, (mach_vm_address_t)&f0, &g) != KERN_SUCCESS || g != 16) break; mach_vm_read_overwrite(mach_task_self(), fp + 8, 8, (mach_vm_address_t)&f1, &g); fprintf(stderr, " %llx", (unsigned long long)f1); if (f0 <= fp) break; fp = f0; } fprintf(stderr, "\n  [assertion lr=%llx pc=%llx x30=%llx]\n", (unsigned long long)c->x[30], (unsigned long long)c->pc, (unsigned long long)c->x[30]); }
          c->x[0] = 0; }   // Swift assertionFailure: no-op, let app continue past assertion
    else if (s->swift && sp_ == 12)
        { c->x[0] = c->x[20]; }   // FileManager.fileHandleForWritingToURL:error: -> dummy FileHandle
    else if (s->handler) s->handler(c);
    else if (s->host && s->enc) {
        forward_enc(c, s->host, s->host, s->enc, s->name);
    }
    else if (s->host && s->str) string_call(c, s);
    else if (s->host) {
        { static int mt2_ = -1; if (mt2_ < 0) mt2_ = rebar_env_on("REBAR_MARK_TRACE");
          if (mt2_ && !g_mark_armed && s->name && !strcmp(s->name, "__os_log_impl")) {
              uint64_t b4_ = c->x[4], ob_ = 0, isa_ = 0; mach_vm_size_t g_ = 0;
              if (b4_ > 0x10000 && mach_vm_read_overwrite(mach_task_self(), b4_ + 4, 8, (mach_vm_address_t)&ob_, &g_) == KERN_SUCCESS && g_ == 8 && ob_ > 0x10000 && !(ob_ & 1) && mach_vm_read_overwrite(mach_task_self(), ob_, 8, (mach_vm_address_t)&isa_, &g_) == KERN_SUCCESS && isa_ > 0x10000) {
                  const char *u_ = (const char *)send_h((id)ob_, sel_registerName("UTF8String"));
                  if (u_ && strstr(u_, "VELogging - Interaction")) {
                      g_mark_armed = 1; t_mark_thread = (uintptr_t)pthread_self();
                      fprintf(stderr, "[MARK] desc=%s thr=%llx\n", u_, (unsigned long long)((uintptr_t)pthread_self() & 0xffff));
                      uint64_t fp_ = c->x[29]; for (int q_ = 0; q_ < 16 && fp_ > 0x10000 && !(fp_ & 7); q_++) { uint64_t nx_ = kp_rd8a(fp_), ra_ = kp_rd8a(fp_ + 8); fprintf(stderr, "   [mark fp %d] ra=%llx\n", q_, (unsigned long long)ra_); if (nx_ <= fp_) break; fp_ = nx_; }
                      { int n_ = t_ent_n < 256 ? t_ent_n : 256; fprintf(stderr, "   [mark ring n=%d]\n", n_); for (int q_ = 0; q_ < n_; q_++) { int k_ = (t_ent_n - n_ + q_) & 255; fprintf(stderr, "     r[%d] tgt=%llx self=%llx sel=%llx a2=%llx a3=%llx x8=%llx ra=%llx\n", q_, (unsigned long long)t_ent_ring[k_].tgt, (unsigned long long)t_ent_ring[k_].self, (unsigned long long)t_ent_ring[k_].sel, (unsigned long long)t_ent_ring[k_].a2, (unsigned long long)t_ent_ring[k_].a3, (unsigned long long)t_ent_ring[k_].x8, (unsigned long long)t_ent_ring[k_].ra); } }
                  }
              }
          } }         { static int tol = -1; if (tol < 0) tol = rebar_env_on("REBAR_TRACE_OSLOG");
          if (tol && s->name && strstr(s->name, "os_log") && !strstr(s->name, "os_log_type")) {
              char fmt_[400] = ""; uint64_t fa_ = strstr(s->name, "impl") ? c->x[3] : c->x[1];
              if (fa_ > 0x10000 && fa_ < 0x7fffffffffffULL) { mach_vm_size_t g_ = 0; if (mach_vm_read_overwrite(mach_task_self(), fa_, sizeof fmt_ - 1, (mach_vm_address_t)fmt_, &g_) == KERN_SUCCESS) fmt_[g_ < sizeof fmt_ - 1 ? g_ : sizeof fmt_ - 1] = 0; }
              fprintf(stderr, "[oslog %s lr=%llx] x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx fmt=%s\n", s->name, (unsigned long long)c->x[30], (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[4], fmt_);
              if (strstr(s->name, "impl")) {
                  uint64_t b4_ = c->x[4], ob_ = 0; mach_vm_size_t g_ = 0;
                  if (b4_ > 0x10000 && mach_vm_read_overwrite(mach_task_self(), b4_ + 4, 8, (mach_vm_address_t)&ob_, &g_) == KERN_SUCCESS && g_ == 8 && ob_ > 0x10000 && !(ob_ & 1)) {
                      uint64_t isa_ = 0;
                      if (mach_vm_read_overwrite(mach_task_self(), ob_, 8, (mach_vm_address_t)&isa_, &g_) == KERN_SUCCESS && g_ == 8 && isa_ > 0x10000) {
                          const char *(*gcn_)(void *) = (const char *(*)(void *))dlsym(RTLD_DEFAULT, "object_getClassName");
                          const char *cn_ = gcn_ ? gcn_((void *)ob_) : "?";
                          fprintf(stderr, " obj=%llx isa=%llx class=%s", (unsigned long long)ob_, (unsigned long long)isa_, cn_ ? cn_ : "?");
                          id d_ = send_h((id)ob_, sel_registerName("description"));
                          if (d_) { const char *u_ = (const char *)send_h(d_, sel_registerName("UTF8String")); fprintf(stderr, " desc=%s", u_ ? u_ : "(null)");
                              if (u_ && (strstr(u_, "Initial keystroke") || strstr(u_, "VELogging - Interaction"))) g_xi_watch_all = 1;
                              if (u_ && !strncmp(u_, "buildInitialRequest", 19) && !t_xi_watch) { uint64_t fp_ = c->x[29]; fprintf(stderr, "\n   [wt] buildInitialRequest seen, fp chain:"); for (int q_ = 0; q_ < 20 && fp_ > 0x10000 && !(fp_ & 7); q_++) { uint64_t f0_ = 0, f1_ = 0; mach_vm_size_t gg_ = 0; if (mach_vm_read_overwrite(mach_task_self(), fp_, 8, (mach_vm_address_t)&f0_, &gg_) != KERN_SUCCESS || gg_ != 8) break; if (mach_vm_read_overwrite(mach_task_self(), fp_ + 8, 8, (mach_vm_address_t)&f1_, &gg_) != KERN_SUCCESS || gg_ != 8) break; fprintf(stderr, " %llx", (unsigned long long)f1_); if (f0_ <= fp_) break; fp_ = f0_; } fprintf(stderr, "\n"); }
                              static int inv_dumped; if (u_ && strstr(u_, "Invalid message ID") && !inv_dumped++) { uint64_t fp_ = c->x[29]; fprintf(stderr, "\n   guest fp chain:"); for (int q_ = 0; q_ < 20 && fp_ > 0x10000 && !(fp_ & 7); q_++) { uint64_t f0_ = 0, f1_ = 0; mach_vm_size_t gg_ = 0; if (mach_vm_read_overwrite(mach_task_self(), fp_, 8, (mach_vm_address_t)&f0_, &gg_) != KERN_SUCCESS || gg_ != 8) break; if (mach_vm_read_overwrite(mach_task_self(), fp_ + 8, 8, (mach_vm_address_t)&f1_, &gg_) != KERN_SUCCESS || gg_ != 8) break; fprintf(stderr, " %llx", (unsigned long long)f1_); if (f0_ <= fp_) break; fp_ = f0_; } } }
                      }
                  }
                  fprintf(stderr, "\n");
              }
          } }
        uint64_t addr_ptr = c->x[1], size = c->x[2];
        if (s->maps && ((uint32_t)c->x[4] & 1)) c->x[3] |= 0x3fff;  // VM_FLAGS_ANYWHERE: arm64 macOS places mappings on 16KB boundaries
        if (s->ffi_abi && (uint32_t)c->x[1] == 1) c->x[1] = 2;
        if (s->ffi_closure && c->x[0] < 128) c->x[0] = 128;
        if (s->txn_mask) for (int k = 0; k < 8; k++) if (((s->txn_mask >> k) & 1) && c->x[k] == 1) c->x[k] = 2;
        if (__builtin_expect(s->mangled_pre, 0)) { int a = s->mangled_pre - 1; if (c->x[a] > 0x10000 && c->x[a + 1] > 0 && c->x[a + 1] < 4096) ensure_host_protocols((const char *)c->x[a], c->x[a + 1]); }
        uint64_t xs_res = 0, xs_md = 0;
        if (__builtin_expect(s->xi_state, 0)) { if (s->xi_state == 1) { xs_res = c->x[8]; xs_md = c->x[0]; } else xi_state_convert(c->x[0], c->x[1], true, s->name); }
        // Cross-architecture Swift bridging: Swift structs (URL etc.) have different
        // memory layouts on arm64 vs x86_64, so host Swift calls taking/returning
        // Swift structs by value corrupt data. Leverage toll-free bridging (URL <-> NSURL).
        bool skip_host_call = false;
        if ((!strcmp(s->name, "_objc_release") || !strcmp(s->name, "_objc_retain")) && rebar_objc_rc_skip((uint64_t)c->x[0]))
            { skip_host_call = true; }   // skip release/retain for guest/fake pointers; retain returns its argument (x0 unchanged)
        if (!skip_host_call) {
            // (___udivti3 takes 128-bit integers in x0:x1 and x2:x3, not pointers: masking their top byte corrupts BoringSSL's arithmetic, e.g. certificate signature verification)
            t_stk = s->stk; t_swift = s->swift; t_no_mask = s->swift || !strncmp(s->name, "_swift_", 7) || !strcmp(s->name, "___udivti3"); t_async_call = s->async_host && !g_no_async_tail; if (s->cb9) t_cb_stackargs++;
            { static int ctr_ = -1; if (ctr_ < 0) ctr_ = rebar_env_on("REBAR_TRACE_CANCEL"); if (__builtin_expect(ctr_ && s->name && strstr(s->name, "isCancelled"), 0)) fprintf(stderr, "[cancel pre thr=%llx] %s narrow=%d x0=%llx x1=%llx x22=%llx lr=%llx\n", (unsigned long long)((uintptr_t)pthread_self() & 0xffff), s->name, (int)s->narrow, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[22], (unsigned long long)c->x[30]); }
            host_call(c, s->host, s->sret); if (s->cb9) t_cb_stackargs--;
            { static int ctr_ = -1; if (ctr_ < 0) ctr_ = rebar_env_on("REBAR_TRACE_CANCEL"); if (__builtin_expect(ctr_ && s->name && strstr(s->name, "isCancelled"), 0)) fprintf(stderr, "[cancel post thr=%llx] x0=%llx x1=%llx x22=%llx\n", (unsigned long long)((uintptr_t)pthread_self() & 0xffff), (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[22]); }
            if (__builtin_expect((g_task_watch || (g_mark_armed && ((uintptr_t)pthread_self() == g_main_pth || (t_mark_thread && t_mark_thread == (uintptr_t)pthread_self())))) && s->name && strstr(s->name, "task_create"), 0)) { static int tl_ = 0; if (g_arm_file_on && !g_task_watch && tl_ < 300) { tl_++; fprintf(stderr, "[tl #%d] lr=%llx x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx thr=%llx\n", tl_, (unsigned long long)c->x[30], (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[4], (unsigned long long)((uintptr_t)pthread_self() & 0xffff)); } else if (!g_arm_file_on) { fprintf(stderr, "[tcreate ret thr=%llx] name=%s x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx lr=%llx\n", (unsigned long long)((uintptr_t)pthread_self() & 0xffff), s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[4], (unsigned long long)c->x[30]); } if (g_mark_armed && !g_mark_task && !g_arm_file_on && (((uintptr_t)pthread_self() == g_main_pth) || (t_mark_thread && t_mark_thread == (uintptr_t)pthread_self()))) { g_mark_task = c->x[0]; fprintf(stderr, "[mtask] captured task=%llx ctx=%llx fnrec=%llx lr=%llx\n", (unsigned long long)g_mark_task, (unsigned long long)g_mark_task_ctx, (unsigned long long)g_mark_fnrec, (unsigned long long)c->x[30]); } else if (g_mark_armed && t_mt_depth > 0 && g_sub_n < 8) { int sn_ = g_sub_n; g_sub_task[sn_] = c->x[0]; g_sub_ctx[sn_] = c->x[4]; g_sub_n = sn_ + 1; fprintf(stderr, "[subtask #%d] task=%llx ctx=%llx x3=%llx lr=%llx\n", sn_, (unsigned long long)c->x[0], (unsigned long long)c->x[4], (unsigned long long)c->x[3], (unsigned long long)c->x[30]); } }
            if (__builtin_expect(t_landed && getenv("REBAR_TRACE_EH"), 0)) fprintf(stderr, "[eh host import] %s threw, lr=%llx\n", s->name, (unsigned long long)c->x[30]);
        }
        if (__builtin_expect(s->xi_state == 1, 0) && !t_landed) xi_state_convert(xs_res, xs_md, false, s->name);
        if (s->maps && (uint32_t)c->x[0] == 0 && !t_landed) { own_add(*(uint64_t *)addr_ptr, size); strip_exec_region(*(uint64_t *)addr_ptr, size); }  // vm_map & co.: the guest owns what came back
    }
    else {
        fprintf(stderr, "rebar: unresolved import %s%s%s%s\n", s->name,
                s->lib ? " (from " : "", s->lib ? s->lib : "", s->lib ? ")" : "");
        dump_backtrace(c);
        exit(127);
    }
    if (s->heapret && !t_landed && guest_custom_alloc()) heapret_fix(c, s, this0, arg1_in);
    if (s->thisret && !t_landed) c->x[0] = this0;  // a constructor or destructor: arm64 returns this
    switch (s->narrow) {  // x86_64 leaves the upper bits of rax undefined for a bool/char/short result
    case 'B': case 'C': c->x[0] = (uint8_t)c->x[0]; break;
    case 'c': c->x[0] = (uint64_t)(int64_t)(int8_t)c->x[0]; break;
    case 'S': c->x[0] = (uint16_t)c->x[0]; break;
    case 's': c->x[0] = (uint64_t)(int64_t)(int16_t)c->x[0]; break;
    }
    apply_landing(c);
    if (sp_ == 14 && !t_landed && c->x[0] > 0x10000) keypath_wrap(c->x[0]);
    if (__builtin_expect(g_dbg_any, 0) && rebar_env_on("REBAR_TRACE_KPT") && !strcmp(s->name, "_swift_getKeyPath") && !t_landed) {
        static uint64_t seen_[2048]; static int nseen_;
        uint64_t pat_ = ring_ent->x0; int dup_ = 0;
        for (int q_ = 0; q_ < nseen_; q_++) if (seen_[q_] == pat_) { dup_ = 1; break; }
        if (!dup_ && nseen_ < 2048) {
            seen_[nseen_++] = pat_;
            char tn_[200] = "?"; uint64_t r_ = c->x[0];
            if (r_ > 0x10000) { uint64_t isa_ = kp_rd8(r_); if (isa_ > 0x10000) { typedef struct { const char *p; uintptr_t n; } TNP; static TNP (*gtn_)(const void *, bool); if (!gtn_) gtn_ = (TNP (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName"); if (gtn_) { TNP t_ = gtn_((const void *)isa_, true); size_t l_ = t_.n < 170 ? t_.n : 170; if (t_.p) { memcpy(tn_, t_.p, l_); tn_[l_] = 0; } } } }
            fprintf(stderr, "[kpt] pat=%llx ret=%llx type=%s\n", (unsigned long long)pat_, (unsigned long long)r_, tn_);
        }
    }
    if (__builtin_expect(s->strret, 0) && !t_landed) swift_string_to_native(c);
    { static int si = -1; if (si < 0) si = rebar_env_on("REBAR_TRACE_STRIMP");
      uint64_t lr_ = ring_ent->lr;
      int in_val_ = (lr_ >= 0x107461350ULL && lr_ < 0x107461994ULL) || (lr_ >= 0x106731500ULL && lr_ < 0x106731700ULL);
      if (si && s->name && in_val_ && (strstr(s->name,"hasPrefix") || strstr(s->name,"hasSuffix") || strstr(s->name,"SS5countSivg") || strstr(s->name,"hexDigitValue") || strstr(s->name,"uuidStringAC") || strstr(s->name,"fromSubstring") || strstr(s->name,"SsySJ") || strstr(s->name,"Ss5index"))) {
          static int ns_; if (ns_++ < 5000) fprintf(stderr, "[strimp %s] in0=%llx in1=%llx in2=%llx in3=%llx ret0=%llx ret1=%llx lr=%llx\n", s->name, (unsigned long long)ring_ent->x0, (unsigned long long)ring_ent->x1, (unsigned long long)ring_ent->x2, (unsigned long long)c->x[3], (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)lr_);
      } }
    if (g_xi_watch_all != 0 && s->name && (strstr(s->name, "nw_") || strstr(s->name, "SSL") || strstr(s->name, "send") || strstr(s->name, "recv") || strstr(s->name, "_read") || strstr(s->name, "_write") || strstr(s->name, "poll") || strstr(s->name, "kevent") || strstr(s->name, "connect"))) { static int rn_; if (rn_++ < 6000) fprintf(stderr, "[wn ret thr=%llx] %s ret0=%llx ret1=%llx ret2=%llx lr=%llx\n", (unsigned long long)((uintptr_t)pthread_self() & 0xffff), s->name, (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)ring_ent->lr); }
    ring_ent->ret = c->x[0];
    { static int tt = -1; if (tt < 0) tt = rebar_env_on("REBAR_TRACE_TEXT"); if (tt && s->name && strstr(s->name, "4TextV") && strstr(s->name, "ufC")) fprintf(stderr, "[textinit] x0=%llx x1=%llx x2=%llx x3=%llx lr=%llx\n", (unsigned long long)c->x[0], (unsigned long long)c->x[1], (unsigned long long)c->x[2], (unsigned long long)c->x[3], (unsigned long long)c->x[30]); }
    { static uint64_t vm_; static int vmi_; if (!vmi_) { vmi_ = 1; const char *e_ = getenv("REBAR_TRACE_VIEWMD"); vm_ = e_ ? strtoull(e_, 0, 16) : 0; } if (vm_ && !t_landed && c->x[0] == vm_) { fprintf(stderr, "[viewmd] ret=%llx lr=%llx\n", (unsigned long long)c->x[0], (unsigned long long)c->x[30]); dump_backtrace(c); } }
    { static const char *ts_; static int tsi_; if (!tsi_) { tsi_ = 1; ts_ = getenv("REBAR_TRACE_SRET"); } if (ts_ && *ts_ && s->name && strstr(s->name, ts_) && c->x[8] > 0x10000) { uint64_t w_[6] = {0}; mach_vm_size_t g_ = 0; if (mach_vm_read_overwrite(mach_task_self(), c->x[8], sizeof w_, (mach_vm_address_t)w_, &g_) == KERN_SUCCESS) fprintf(stderr, "[sret %s] p=%llx %llx %llx %llx %llx %llx %llx\n", s->name, (unsigned long long)c->x[8], (unsigned long long)w_[0], (unsigned long long)w_[1], (unsigned long long)w_[2], (unsigned long long)w_[3], (unsigned long long)w_[4], (unsigned long long)w_[5]); } }
    { static const char *r0 = (const char *)1; if (r0 == (const char *)1) r0 = getenv("REBAR_TRACE_RET0");   // REBAR_TRACE_RET0=<name prefix>: imports of that kind that returned 0 (a metadata lookup that found nothing)
      if (r0 && c->x[0] == 0 && !strncmp(s->name, r0, strlen(r0))) { fprintf(stderr, "[ret0] %s(0x%llx, 0x%llx, 0x%llx) from 0x%llx\n", s->name, (unsigned long long)ring_ent->x0, (unsigned long long)ring_ent->x1, (unsigned long long)ring_ent->x2, (unsigned long long)ring_ent->lr);
        if (ring_ent->x0 > 0x10000 && ring_ent->x0 < 0x7fffffffffffull && !strncmp(s->name, "_swift_getTypeByMangledName", 27)) { char nm[80]; mach_vm_size_t got = 0; if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)ring_ent->x0, 79, (mach_vm_address_t)nm, &got) == 0) { nm[got < 79 ? got : 79] = 0; fprintf(stderr, "        name bytes: "); for (int k = 0; k < 40 && nm[k]; k++) fputc(nm[k] >= 32 && nm[k] < 127 ? nm[k] : '.', stderr); fputc('\n', stderr); } } } }
    if (g_trace_stubs && getenv("REBAR_TRACE_STUBS") && strcmp(getenv("REBAR_TRACE_STUBS"), "1") && trace_stub_wanted(s->name)) { char b[64]; int n = snprintf(b, sizeof b, "   -> %llx\n", (unsigned long long)c->x[0]); write(2, b, n);
        if (strstr(s->name, "EnvironmentValuesVy5Value")) { uint64_t rp = c->x[8]; if (rp > 0x10000) { uint64_t w[8] = {0}; mach_vm_size_t g = 0; if (mach_vm_read_overwrite(mach_task_self(), rp, sizeof w, (mach_vm_address_t)w, &g) == KERN_SUCCESS) { fprintf(stderr, "      x8buf @%llx:", (unsigned long long)rp); for (int q = 0; q < 8; q++) fprintf(stderr, " %llx", (unsigned long long)w[q]); fprintf(stderr, "\n"); } } } }
    if (g_trace_stubs && (!strcmp(s->name, "_mmap") || !strcmp(s->name, "_munmap") || !strcmp(s->name, "_mprotect"))) { char b[64]; int n = snprintf(b, sizeof b, "   -> %llx\n", (unsigned long long)c->x[0]); write(2, b, n); }
}

// REBAR_TRACE_STUBS=<sub1,sub2,...> logs only the imports whose name contains one of the words (with their results);
// REBAR_TRACE_STUBS=1 (or any value without a match list use) logs all of them.
static bool trace_stub_wanted(const char *name) {
    static const char *list; static int init;
    if (!init) { init = 1; list = getenv("REBAR_TRACE_STUBS"); if (list && (!*list || !strcmp(list, "1"))) list = NULL; }
    if (!list) return true;
    for (const char *p = list; *p;) {
        const char *e = strchr(p, ',');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        char tmp[128]; snprintf(tmp, sizeof tmp, "%.*s", (int)l, p);
        if (l && strstr(name, tmp)) return true;
        p += l + (e ? 1 : 0);
    }
    return false;
}

// Stubs by name: stub_for was a linear scan over every stub made so far (tens of thousands for Xcode: seconds of strcmp while its images are bound).
static int32_t g_stub_hash[MAX_STUBS * 2];   // stub index + 1, 0 = free
static inline uint32_t stub_name_hash(const char *s) { uint32_t h = 2166136261u; while (*s) h = (h ^ (uint8_t)*s++) * 16777619u; return h; }
static int stub_find(const char *name) {
    uint32_t m = MAX_STUBS * 2 - 1, h = stub_name_hash(name) & m;
    while (g_stub_hash[h]) { int k = g_stub_hash[h] - 1; if (!strcmp(g_stubs[k].name, name)) return k; h = (h + 1) & m; }
    return -1;
}
static int stub_new(const char *name, const char *lib, void *host, StubHandler h) {
    if (g_nstubs >= MAX_STUBS) { fprintf(stderr, "rebar: too many imports\n"); exit(1); }
    g_stubs[g_nstubs] = (Stub){strdup(name), lib ? strdup(lib) : NULL, host, h,
                               strstr(name, "9to_stringE") || strstr(name, "6substrE") || strstr(name, "6getlocE") || strstr(name, "17current_exceptionv"), NULL, 0, NULL, NULL, false, false};
    { uint32_t m = MAX_STUBS * 2 - 1, h = stub_name_hash(g_stubs[g_nstubs].name) & m; while (g_stub_hash[h]) h = (h + 1) & m; g_stub_hash[h] = g_nstubs + 1; }
    return g_nstubs++;
}

static void stubs_init(void) {
    g_stub_size = MAX_STUBS * 16;
    void *p = mmap((void *)0x4b00000000ull, g_stub_size, PROT_READ, MAP_ANON | MAP_PRIVATE, -1, 0);   // fixed: see jit_init (snapshot restore)
    if (p == MAP_FAILED) { perror("mmap stubs"); exit(1); }
    g_stub_base = (uint64_t)p;
    stub_new("<return>", NULL, NULL, NULL);
    stub_new("<exit>", NULL, NULL, NULL);
}

// The host has an x86_64 build of every system library at the same path; a library is
// usable exactly when it can be loaded. Calls then go through the generic forwarder, so
// functions with by-value structs or C++ classes in their signatures are only as good as
// the special cases in this file.
static struct { char *path; bool ok; } g_hostlibs[512];
static int g_nhostlibs;
static bool host_lib_ok(const char *path) {
    for (int k = 0; k < g_nhostlibs; k++) if (!strcmp(g_hostlibs[k].path, path)) return g_hostlibs[k].ok;
    if (g_nhostlibs >= 512) return false;
    g_hostlibs[g_nhostlibs].path = strdup(path);
    bool ok = dlopen(path, RTLD_NOW | RTLD_GLOBAL) != NULL;
    if (!ok && !strncmp(path, "/System/Library/", 16)) { char sp[400]; snprintf(sp, sizeof sp, "/System/iOSSupport%s", path); ok = dlopen(sp, RTLD_NOW | RTLD_GLOBAL) != NULL; }   // (an iOS framework that lives under /System/iOSSupport on the Mac: MarketplaceKit, ...)
    if (!ok && !strncmp(path, "@rpath/libswift", 15)) { char sp[300]; snprintf(sp, sizeof sp, "/usr/lib/swift/%s", path + 7); ok = dlopen(sp, RTLD_NOW | RTLD_GLOBAL) != NULL; }   // (an iOS app's back-deployed Swift runtime: the host's own)
    return g_hostlibs[g_nhostlibs++].ok = ok;
}
static bool lib_supported(const char *lib) { return !lib || host_lib_ok(lib); }
static void load_host_libraries(void) {  // dlopen every system library the guest images name
    for (int i = 0; i < g_nimages; i++)
        for (int k = 0; k < g_images[i]->ndeps; k++)
            if (g_images[i]->dep_host[k]) host_lib_ok(g_images[i]->dep_path[k]);
}

static bool stl_layout_dependent(const char *name);
// Apple's arm64 C++ ABI has constructors and (non-deleting) destructors return `this`, and optimized guest code uses
// the result; the host's x86_64 ones return nothing in particular, so such an import gets x0 back afterwards.
// Host functions that return a class by value which the Itanium ABI passes in memory (a class with a non-trivial copy constructor or destructor, or one over 16 bytes): the result's
// address travels in x8 on arm64 and in rdi on x86_64, and everything else shifts by one. The name does not tell the return type, so these are listed: std::locale (locale::global,
// ios_base::getloc / imbue, basic_ios::imbue, basic_streambuf::getloc / pubimbue), promise::get_future, std::current_exception and the std::filesystem functions that return file_status or space_info.
static bool returns_class_by_value(const char *n) {
    if (!strcmp(n, "__ZSt17current_exceptionv")) return true;   // std::exception_ptr: one pointer, but a destructor, so it comes back in memory
    if (strncmp(n, "__ZNSt3__1", 10) && strncmp(n, "__ZNKSt3__1", 11)) return false;
    return (strstr(n, "7promiseI") && strstr(n, "10get_futureEv")) || (strstr(n, "13packaged_taskI") && strstr(n, "10get_futureEv"))   // promise<T>::get_future returns a future<T>
        || strstr(n, "6locale6global") || strstr(n, "8ios_base6getloc") || strstr(n, "8ios_base5imbue") || (strstr(n, "9basic_ios") && strstr(n, "5imbueE"))
        || (strstr(n, "15basic_streambuf") && (strstr(n, "6getlocEv") || strstr(n, "8pubimbue")))
        || strstr(n, "10filesystem8__statusE") || strstr(n, "10filesystem16__symlink_statusE") || strstr(n, "10filesystem7__spaceE");
}
static bool returns_this(const char *name) {
    if (strncmp(name, "__ZN", 4) || !(strstr(name, "C1E") || strstr(name, "C2E") || strstr(name, "C3E") || strstr(name, "D1E") || strstr(name, "D2E"))) return false;
    if (!p_demangle) {
        p_demangle = HOSTFN("__cxa_demangle");
        if (!p_demangle) { void *h = dlopen("/usr/lib/libc++abi.dylib", RTLD_NOW); if (h) p_demangle = dlsym(h, "__cxa_demangle"); }
        if (!p_demangle) return false;
    }
    int st = 0;
    char *d = p_demangle(name + 1, NULL, NULL, &st);
    if (!d || st) { free(d); return false; }
    char *paren = strchr(d, '(');
    bool r = false;
    if (paren) {
        *paren = 0;
        // "ns::Class<targs>::Class" or "ns::Class::~Class": the last two components agree
        char *last = strrchr(d, ':');
        int depth = 0;
        for (char *q = paren - 1; q > d; q--) {  // skip template arguments of the last component when scanning back
            if (*q == '>') depth++; else if (*q == '<') depth--; else if (depth == 0 && q[0] == ':' && q > d) { last = q; break; }
        }
        if (last && last > d) {
            const char *fn = last + 1;
            if (*fn == '~') fn++;
            size_t fl = strlen(fn);
            // the component before the last "::"
            char *prev_end = last - 1;  // points at the first ':' of "::"
            if (prev_end >= d && *prev_end == ':') prev_end--;
            const char *pe = prev_end + 1;
            const char *ps = pe;
            int dp = 0;
            while (ps > d) {
                char ch = ps[-1];
                if (ch == '>') dp++; else if (ch == '<') dp--;
                else if (dp == 0 && ch == ':') break;
                ps--;
            }
            // strip template arguments of the class name
            size_t cl = (size_t)(pe - ps);
            const char *lt = memchr(ps, '<', cl);
            if (lt) cl = (size_t)(lt - ps);
            r = cl == fl && !strncmp(ps, fn, fl);
        }
    }
    free(d);
    return r;
}
// Swift's extra inhabitants of a class reference (the bit patterns an enum borrows from a pointer field to say "no value": Optional<Class> nil is 0, Optional<Optional<Class>> nil is
// the next one, a tuple or struct holding such a field borrows the same way) are numbered by the ABI of the machine: on arm64 the pattern for index i is the value i; on x86_64 the
// low bit belongs to Objective-C tagged pointers, so the pattern is i << 1 and an odd value is taken for a real pointer. Code compiled for arm64 writes the first, libswiftCore of
// this host reads the second: a "no value" read as a live reference (SwiftNIO's Optional<(Frame, Optional<Promise>)> array was destroyed as live and crashed). Both witnesses of the
// retainable-box value witness table are patched in memory to the arm64 numbering: the reader (index = value, no low-bit test) and the writer (no doubling).
// REBAR_NO_SWIFT_XI_PATCH=1 turns it off.
static void patch_swift_extra_inhabitants(void) {
    static bool done; if (done || getenv("REBAR_NO_SWIFT_XI_PATCH")) return; done = true;
    void *sym = dlsym(RTLD_DEFAULT, "swift_retain"); Dl_info di; if (!sym || !dladdr(sym, &di) || !di.dli_fbase) return;
    const struct mach_header_64 *mh = di.dli_fbase; const struct load_command *lc = (const void *)(mh + 1); uint64_t tb = 0, ts = 0;
    for (uint32_t k = 0; k < mh->ncmds; k++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) if (lc->cmd == LC_SEGMENT_64 && !strcmp(((const struct segment_command_64 *)lc)->segname, "__TEXT")) { const struct segment_command_64 *sg = (const void *)lc; ts = sg->vmsize; tb = (uint64_t)mh; break; }
    if (!tb) return;
    static const uint8_t rd[] = {0x48,0x89,0xca,0x48,0xc1,0xea,0x20,0x89,0xce,0x83,0xe6,0x01,0x48,0xd1,0xe9,0xff,0xc1,0x31,0xc0,0x48,0x09,0xd6,0x0f,0x44,0xc1};   // movq %rcx,%rdx; shrq $32,%rdx; movl %ecx,%esi; andl $1,%esi; shrq %rcx; incl %ecx; xorl %eax,%eax; orq %rdx,%rsi; cmovel %ecx,%eax
    static const uint8_t wr[] = {0xff,0xce,0x48,0x01,0xf6,0x48,0x89,0x37};   // decl %esi; addq %rsi,%rsi; movq %rsi,(%rdi)
    int nr = 0, nw = 0;
    for (uint64_t o = 0; o + sizeof rd < ts; o++) {
        uint8_t *q = (uint8_t *)(tb + o);
        int which = (q[0] == rd[0] && !memcmp(q, rd, sizeof rd)) ? 1 : (q[0] == wr[0] && !memcmp(q, wr, sizeof wr)) ? 2 : 0;
        if (!which) continue;
        if (which == 1 && getenv("REBAR_NO_XI_PATCH_RD")) continue;
        if (which == 2 && getenv("REBAR_NO_XI_PATCH_WR")) continue;
        mach_vm_address_t pg = (mach_vm_address_t)(uintptr_t)q & ~0xfffull;
        if (mach_vm_protect(mach_task_self(), pg, 0x2000, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) continue;
        if (which == 1) { q[11] = 0x00; q[12] = 0x0f; q[13] = 0x1f; q[14] = 0x00; nr++; }   // andl $0,%esi ; nop3 (instead of shrq %rcx)
        else { q[2] = 0x0f; q[3] = 0x1f; q[4] = 0x00; nw++; }                              // nop3 (instead of addq %rsi,%rsi)
        mach_vm_protect(mach_task_self(), pg, 0x2000, false, VM_PROT_READ | VM_PROT_EXECUTE);
    }
    if (rebar_env_on("REBAR_TRACE_SIGNALS")) fprintf(stderr, "[swift extra inhabitants: %d reader(s), %d writer(s) patched to the arm64 numbering]\n", nr, nw);
}
// A Swift function that returns Bool (or a Bool getter): the host's x86_64 code leaves the rest of rax undefined, and arm64 callers test the whole w0 (`bl swift_isUniquelyReferenced_nonNull; mov x8, x0; cbz w8, ...`).
// With garbage above bit 0 a shared array buffer looked uniquely referenced and was mutated in place (Xcode: Array.replaceSubrange moved the tail of a shared buffer with a negative length when a
// source file was opened). The runtime's own functions are listed; a mangled name is demangled once and its result type looked at. REBAR_NO_SWIFT_BOOL=1 turns it off.
static bool swift_returns_bool(const char *name) {
    static int off = -1; if (off < 0) off = rebar_env_on("REBAR_NO_SWIFT_BOOL");
    if (off) return false;
    static const char *const rt[] = {"_swift_isUniquelyReferenced_nonNull", "_swift_isUniquelyReferenced_nonNull_native", "_swift_isUniquelyReferencedNonObjC", "_swift_isUniquelyReferencedNonObjC_nonNull",
        "_swift_isUniquelyReferencedNonObjC_nonNull_bridgeObject", "_swift_isEscapingClosureAtFileLocation", "_swift_dynamicCast", "_swift_isClassType", "_swift_isOptionalType",
        "_swift_isDeallocating", "_swift_unknownObjectUnownedIsDeallocating", "_swift_bridgeObjectUnownedIsDeallocating", "_swift_unownedRetainStrong", "_swift_stdlib_isStackAllocationSafe", "_swift_isOptionalType", "_swift_conformsToProtocolCommon", NULL};
    for (const char *const *q = rt; *q; q++) if (!strcmp(*q, name)) return !!strcmp(name, "_swift_unownedRetainStrong") && !!strcmp(name, "_swift_conformsToProtocolCommon");
    if (name[0] != '_' || name[1] != '$' || (name[2] != 's' && name[2] != 'S') || !strstr(name, "Sb")) return false;
    static char *(*demangle)(const char *, size_t, char *, size_t *, uint32_t);
    if (!demangle) demangle = (char *(*)(const char *, size_t, char *, size_t *, uint32_t))dlsym(RTLD_DEFAULT, "swift_demangle");
    if (!demangle) return false;
    const char *m = name + 1; char *d = demangle(m, strlen(m), NULL, NULL, 0);
    if (!d) return false;
    size_t n = strlen(d); bool r = (n > 13 && !strcmp(d + n - 13, "-> Swift.Bool")) || (n > 20 && strstr(d, ".getter : Swift.Bool") && !strchr(strstr(d, ".getter : Swift.Bool") + 20, ' '));
    free(d); return r;
}
// swift_retain / swift_release dereference their object argument ([rdi+8]) without checking it is a pointer.
// The host SwiftUICore / AttributeGraph sometimes hands them a bogus small value (observed rdi=0x30 -> fault at 0x38).
// Patch their prologue in place: if (rdi < 0x10000) return (same path as the existing rdi<=0 check), else run the
// original instructions.  The original `test rdi,rdi; jle` (offset 0x0f) is replaced by `cmp rdi,0x10000; jb` and the
// following `movabs ...` instructions are re-emitted slightly shifted (fits in the padding that follows them).
static bool patch_code_16(void *addr, const uint8_t *bytes, size_t n) {
    mach_vm_address_t pg = (mach_vm_address_t)(uintptr_t)addr & ~0xfffull;
    if (mach_vm_protect(mach_task_self(), pg, 0x2000, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) return false;
    memcpy(addr, bytes, n);
    mach_vm_protect(mach_task_self(), pg, 0x2000, false, VM_PROT_READ | VM_PROT_EXECUTE);
    return true;
}
static void patch_swift_rc_tolerant(void) {
    static bool done; if (done || getenv("REBAR_NO_SWIFT_RC_PATCH")) return; done = true;
    {   // swift_retain: +0x0f is 48 85 ff 7e 3b (test rdi,rdi; jle: a negative value is an ObjC tagged pointer or a
        // small Swift.String object word (0xe4.. / 0xed..) and is returned as is).  We need that signed check AND one
        // for small positive values (< 0x10000): `cmp rdi, 0x10000; jle` (signed) covers both (negatives are <=).
        // Layout: cmp/jle rel8 -> movabs rsi, movabs rdx, and rdx,rdi; lea rcx,[rdx+8]; mov rax,[rdx+8]; nops to +0x40.
        uint8_t *p = (uint8_t *)dlsym(RTLD_DEFAULT, "swift_retain");
        if (p && p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xe5 && p[0x0f] == 0x48 && p[0x10] == 0x85 && p[0x11] == 0xff && p[0x12] == 0x7e) {
            static const uint8_t code[] = {
                0x48,0x81,0xFF,0x00,0x00,0x01,0x00,                                   // cmp rdi, 0x10000
                0x7E,0x37,                                                             // jle +0x37 (swift_retain+0x4f: mov rax,rdi; pop rbp; ret)
                0x48,0xBE,0x00,0x00,0x00,0x00,0x02,0x00,0x00,0x00,                   // movabs rsi, 0x200000000
                0x48,0xBA,0xF8,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x00,                   // movabs rdx, 0x00fffffffffffff8 (original immediate)
                0x48,0x21,0xFA,                                                       // and rdx, rdi
                0x48,0x89,0xF8,                                                       // mov rax, rdi
                0x48,0xC1,0xE8,0x2F,                                                  // shr rax, 47   (>= 2^47: not a user-space object pointer)
                0x75,0x17,                                                             // jnz +0x17 (swift_retain+0x4f: return rdi)
                0x48,0x8D,0x4A,0x08,                                                  // lea rcx, [rdx+8]
                0x48,0x8B,0x42,0x08,                                                  // mov rax, [rdx+8]
            };
            patch_code_16(p + 0x0f, code, sizeof code);
        }
    }
    {   // swift_release: +0x0f is 48 85 ff 7e 2b (same signed check).  Layout: cmp/jle rel8 -> movabs rcx,
        // mov rax,[rdi+8], add rdi,8, nops to +0x30.  Non-user-space (> 2^47) values also skipped by
        // the same out-of-range test (fits the original 33-byte slot).
        uint8_t *p = (uint8_t *)dlsym(RTLD_DEFAULT, "swift_release");
        if (p && p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xe5 && p[0x0f] == 0x48 && p[0x10] == 0x85 && p[0x11] == 0xff && p[0x12] == 0x7e) {
            static const uint8_t code[] = {
                0x48,0x81,0xFF,0x00,0x00,0x01,0x00,                                   // cmp rdi, 0x10000
                0x7E,0x27,                                                             // jle +0x27 (swift_release+0x3f: pop rbp; ret)
                0x48,0xB9,0x00,0x00,0x00,0x00,0xFE,0xFF,0xFF,0xFF,                   // movabs rcx, 0xfffffffe00000000
                0x48,0x8B,0x47,0x08,                                                  // mov rax, [rdi+8]
                0x48,0x83,0xC7,0x08,                                                  // add rdi, 8
                0x90,0x90,0x90,0x90,0x90,0x90                                          // nops
            };
            patch_code_16(p + 0x0f, code, sizeof code);
        }
    }
}
static uint64_t stub_for(const char *name, const char *lib, bool weak) {
    if (name && (!strncmp(name, "_swift_", 7) || !strncmp(name, "_$s", 3))) { patch_swift_extra_inhabitants(); patch_swift_rc_tolerant(); }
    { int k = stub_find(name); if (k >= 2) return stub_addr(k); }
    {   // debugging aid: REBAR_NOP=_vm_protect,_madvise makes those imports do nothing and return 0
        const char *nop = getenv("REBAR_NOP");
        if (nop) {
            size_t nl = strlen(name);
            for (const char *p = nop; *p;) {
                const char *e = strchr(p, ',');
                size_t l = e ? (size_t)(e - p) : strlen(p);
                if (l == nl && !strncmp(p, name, l)) return stub_addr(stub_new(name, lib, NULL, h_nop));
                p += l + (e ? 1 : 0);
            }
        }
    }
    StubHandler h = NULL;
    void *host = NULL;
    if (lib_supported(lib)) {
        for (const Special *s = k_special; s->name; s++) if (!strcmp(s->name, name)) h = s->h;
        if (!h) h = objc_x_handler(name);
        if (!h) {
            const char *sym = name + (name[0] == '_');
            char buf[512];
            static const char *const inode64[] = {"alphasort", "fdopendir", "fstat", "fstatat", "fstatfs", "fstatx_np", "fts_children", "fts_close", "fts_open", "fts_open_b", "fts_read", "fts_set", "ftw",
                "getfsstat", "getmntinfo", "glob", "glob_b", "lstat", "lstatx_np", "nftw", "opendir", "readdir", "readdir_r", "rewinddir", "scandir", "scandir_b", "seekdir", "stat", "statfs", "statx_np", "telldir", NULL};
            bool i64 = false; for (const char *const *q = inode64; *q; q++) if (!strcmp(*q, sym)) { i64 = true; break; }   // (a lookup that finds nothing walks every loaded image: only the names that have the variant are asked for it)
            snprintf(buf, sizeof buf, "%s$INODE64", sym);  // x86_64 stat() & co. need the 64-bit inode variants
            if (i64) host = dlsym(RTLD_DEFAULT, buf);
            if (!host) host = dlsym(RTLD_DEFAULT, sym);
        }
    }
    if (!h && !host && weak) { if (rebar_env_on("REBAR_TRACE_WEAK")) fprintf(stderr, "[weak] %s (%s) not found: null\n", name, lib ? lib : "?"); return 0; }
    int idx = stub_new(name, lib, host, h);
    if (host && !h) {  // returns bool/char/short? (generated table): the result needs extending for the arm64 caller
        int lo = 0, hi = (int)(sizeof k_narrow / sizeof k_narrow[0]) - 2;
        while (lo <= hi) {
            int mid = (lo + hi) / 2, cmp = strcmp(name, k_narrow[mid].name);
            if (!cmp) { g_stubs[idx].narrow = k_narrow[mid].kind; break; }
            if (cmp < 0) hi = mid - 1; else lo = mid + 1;
        }
    }
    if (host && !h) {  // stack-passed arguments narrower than 8 bytes? (generated table)
        int lo = 0, hi = (int)(sizeof k_stackargs / sizeof k_stackargs[0]) - 2;
        while (lo <= hi) {
            int mid = (lo + hi) / 2, cmp = strcmp(name, k_stackargs[mid].name);
            if (!cmp) { g_stubs[idx].stk = k_stackargs[mid].sizes; break; }
            if (cmp < 0) hi = mid - 1; else lo = mid + 1;
        }
    }
    if (host && !h && !g_stubs[idx].narrow && swift_returns_bool(name)) g_stubs[idx].narrow = 'B';
    if (host && !h && stl_layout_dependent(name))
        fprintf(stderr, "rebar: warning: %s takes libc++ objects whose arm64 layout rebar does not convert; expect it to misbehave\n", name);
    if (host && !h) g_stubs[idx].thisret = returns_this(name);
    if (host && !h && name[0] == '_' && name[1] == '$') { size_t nl = strlen(name); g_stubs[idx].strret = (nl > 4 && (!strcmp(name + nl - 4, "SSvg") || !strcmp(name + nl - 4, "SSyF"))); }   // (a getter or a method that returns a String)
    if (host && !h) g_stubs[idx].throwing = !strcmp(name, "___cxa_throw");
    g_stubs[idx].pathmask = pathmask_for(name);
    g_stubs[idx].async_host = host && name && (!strcmp(name, "_swift_task_switch") || !strcmp(name, "_swift_continuation_await") || !strcmp(name, "_swift_task_future_wait") || !strcmp(name, "_swift_task_future_wait_throwing") || !strcmp(name, "_swift_task_group_wait_next_throwing") || !strcmp(name, "_swift_asyncLet_get") || !strcmp(name, "_swift_asyncLet_get_throwing") || !strcmp(name, "_swift_asyncLet_finish") || !strcmp(name, "_swift_task_run_inline") || (name[0] == '_' && name[1] == '$' && strstr(name, "Ya") && (strstr(name, "YaF") || strstr(name, "YaKF") || strstr(name, "Yacig") || strstr(name, "YaKcfC"))));
    g_stubs[idx].heapret = !strncmp(name, "_realpath", 9) || !strcmp(name, "_strdup") || !strcmp(name, "_strndup") || !strcmp(name, "_getcwd") ? 1 : (!strcmp(name, "_asprintf") || !strcmp(name, "_vasprintf") ? 2 : 0);   // host functions that return memory from the system's malloc (see heapret_fix)
    if (host && !h && returns_class_by_value(name)) g_stubs[idx].sret = true;
    if (host && !h) g_stubs[idx].swift = (name[0] == '_' && name[1] == '$' && (name[2] == 's' || name[2] == 'S')) || !strcmp(name, "_swift_getAtKeyPath") || !strcmp(name, "_swift_setAtWritableKeyPath") || !strcmp(name, "_swift_modifyAtWritableKeyPath") || !strcmp(name, "_swift_getAtAnyKeyPath") || !strcmp(name, "_swift_getAtPartialKeyPath");   // a Swift symbol: Swift's calling convention (also the key path runtime functions: swiftcc with an indirect result in x8)
    if (host && !h) g_stubs[idx].cb9 = lib && (strstr(lib, "libxml2") || strstr(lib, "libexpat") || strstr(lib, "libxslt"));   // these parsers call SAX / declaration handlers with nine arguments (startElementNs, expat's EntityDeclHandler): the ninth is on the arm64 callee's stack
    if (host && !h) g_stubs[idx].ffi_closure = !strcmp(name, "_ffi_closure_alloc");   // the caller sizes the closure by the arm64 ffi_closure (40 bytes); the x86_64 libffi keeps its trampoline table and entry after its own, larger fields
    if (host && !h) g_stubs[idx].ffi_abi = !strcmp(name, "_ffi_prep_cif") || !strcmp(name, "_ffi_prep_cif_var");   // an arm64 libffi caller passes FFI_DEFAULT_ABI (FFI_SYSV = 1); the host libffi is the x86_64 one, where 1 is no ABI (FFI_UNIX64 = 2 is the default)
    if (host && !h && !strncmp(name, "_swift_getTypeByMangledName", 27)) g_stubs[idx].mangled_pre = strstr(name, "InMetadataState") ? 2 : 1;   // (the argument that holds the name: x1 after a metadata state, else x0)
    if (host && !h && g_stubs[idx].swift && !getenv("REBAR_NO_XI_STATE") && (!strncmp(name, "_$s7SwiftUI5StateV12wrappedValuex", 33) || !strncmp(name, "_$s7SwiftUI7BindingV12wrappedValuex", 35))) {
        size_t nl = strlen(name); if (!strcmp(name + nl - 3, "xvg")) g_stubs[idx].xi_state = 1; else if (!strcmp(name + nl - 3, "xvs")) g_stubs[idx].xi_state = 2;
    }
    if (host && !h && g_stubs[idx].swift) { g_stubs[idx].txn_mask = transaction_arg_mask(name); if (g_stubs[idx].txn_mask && g_trace_stubs) fprintf(stderr, "[stub] %s: Transaction? arguments %02x\n", name, g_stubs[idx].txn_mask); }
    if (host && !h) g_stubs[idx].maps = !strcmp(name, "_vm_map") || !strcmp(name, "_mach_vm_map") || !strcmp(name, "_vm_remap") || !strcmp(name, "_mach_vm_remap");
    if (host && !h) {
        StrSpec *sp = g_stubs[idx].str = str_spec_for(name);
        if (g_trace_stubs && sp) fprintf(stderr, "[string] %s: args %02x write-back %02x uninit %02x%s%s\n", name, sp->mask, sp->wb, sp->uninit, sp->sret ? " returns string" : "", sp->dtor ? " destructor" : "");
    }
    if (host && !h) {  // by-value struct signature? (generated table)
        int lo = 0, hi = (int)(sizeof k_csigs / sizeof k_csigs[0]) - 2;
        while (lo <= hi) {
            int mid = (lo + hi) / 2, cmp = strcmp(name, k_csigs[mid].name);
            if (!cmp) { g_stubs[idx].enc = k_csigs[mid].enc; break; }
            if (cmp < 0) hi = mid - 1; else lo = mid + 1;
        }
    }
    {   // classify once so the per-call paths need no name comparisons
        Stub *st_ = &g_stubs[idx]; uint8_t sp = 0;
        if (!strcmp(name, "_objc_release")) sp = 1; else if (!strcmp(name, "_objc_retain")) sp = 2;
        else if (!strcmp(name, "_swift_unknownObjectRetain")) sp = 3; else if (!strcmp(name, "_swift_unknownObjectRelease")) sp = 4;
        else if (!strcmp(name, "_swift_unknownObjectRetain_n")) sp = 5; else if (!strcmp(name, "_swift_unknownObjectRelease_n")) sp = 6;
        else if (!strcmp(name, "_swift_arrayDestroy")) sp = 7;
        else if (st_->swift && !strcmp(name, "_swift_arrayInitWithCopy")) sp = 8;
        else if (st_->swift && !strcmp(name, "_$sSQ2eeoiySbx_xtFZTj")) sp = 9;
        else if (st_->swift && !strcmp(name, "_$s7SwiftUI19SceneLaunchBehaviorV10suppressedACvgZ")) sp = 10;
        else if (st_->swift && !strcmp(name, "_$ss17_assertionFailure__4file4line5flagss5NeverOs12StaticStringV_SSAHSus6UInt32VtF")) sp = 11;
        else if (st_->swift && !strcmp(name, "_$s10Foundation6FileManagerV23fileHandleForWritingToURL10errorVSbSo7NSStringCSg_tcfC")) sp = 12;
        else if (strstr(name, "stringCompareWithSmolCheck")) sp = 13;
        else if (!strcmp(name, "_swift_getKeyPath")) sp = 14;
        else if (!strcmp(name, "_swift_retain")) sp = 15;
        else if (!strcmp(name, "_swift_release")) sp = 16;
        else if (!strcmp(name, "_swift_bridgeObjectRetain")) sp = 17;
        else if (!strcmp(name, "_swift_bridgeObjectRelease")) sp = 18;
        else if (!strcmp(name, "_swift_retain_n")) sp = 19;
        else if (!strcmp(name, "_swift_release_n")) sp = 20;
        else if (!strcmp(name, "_objc_autoreleaseReturnValue")) sp = 21;
        else if (!strcmp(name, "_objc_retainAutoreleasedReturnValue")) sp = 22;
        else if (!strcmp(name, "_objc_claimAutoreleasedReturnValue")) sp = 23;
        else if (!strcmp(name, "_objc_unsafeClaimAutoreleasedReturnValue")) sp = 24;
        else if (!strcmp(name, "_swift_beginAccess")) sp = 25;
        else if (!strcmp(name, "_swift_endAccess")) sp = 26;
        else if (!strcmp(name, "_swift_getEnumCaseMultiPayload")) sp = 27;
        else if (!strcmp(name, "_swift_storeEnumTagMultiPayload")) sp = 28;
        st_->special = sp;
        if (!rebar_env_on("REBAR_NO_RC_FAST") && ((sp >= 1 && sp <= 6) || (sp >= 15 && sp <= 28))) st_->handler = NULL;   // handled directly in stub_call_plain (no GIL, no host_call)
        uint8_t fk = 0;
        if (st_->swift && !h) {
            if (strstr(name, "swift_getEnumTagSinglePayloadGeneric")) fk = 1;
            else if (strstr(name, "swift_storeEnumTagSinglePayloadGeneric")) fk = 2;
            else if (!strncmp(name, "_$sSTsE", 7) || !strncmp(name, "_$sSlsE", 7) || !strncmp(name, "_$sSD", 5) || !strncmp(name, "_$sSh", 5) || !strncmp(name, "_$sSa", 5) || strstr(name, "NativeDictionary") || strstr(name, "RawDictionaryStorage")) fk = 4;
        }
        if (st_->async_host || strstr(name, "Scs") || !strncmp(name, "_swift_task", 11) || !strncmp(name, "_swift_continuation", 19) || !strncmp(name, "_swift_asyncLet", 15)) fk |= 8;
        st_->fpt_kind = fk;
    }
    if (host && !h && !g_stubs[idx].enc && !strncmp(name, "__ZNSt3__1", 10)) {  // libc++ stream positions: a std::fpos<mbstate_t> is 136 bytes (OpenColorIO's istream::seekg branched to junk)
        static const char F[] = "{fpos=q[16q]}";
        static const struct { const char *name, *enc; } cxx[] = {
            {"__ZNSt3__113basic_istreamIcNS_11char_traitsIcEEE5seekgENS_4fposI11__mbstate_tEE", "^v^v{fpos=q[16q]}"},
            {"__ZNSt3__113basic_istreamIcNS_11char_traitsIcEEE5tellgEv", "{fpos=q[16q]}^v"},
            {"__ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE5seekpENS_4fposI11__mbstate_tEE", "^v^v{fpos=q[16q]}"},
            {"__ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE5tellpEv", "{fpos=q[16q]}^v"},
            {"__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE10pubseekposENS_4fposI11__mbstate_tEEj", "{fpos=q[16q]}^v{fpos=q[16q]}I"},
            {"__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE10pubseekoffExNS_8ios_base7seekdirEj", "{fpos=q[16q]}^vqiI"},
        };
        (void)F;
        for (size_t k = 0; k < sizeof cxx / sizeof cxx[0]; k++) if (!strcmp(name, cxx[k].name)) { g_stubs[idx].enc = cxx[k].enc; break; }
    }
    return stub_addr(idx);
}

static const char *k_data_syms[] = {
    "___stderrp", "___stdoutp", "___stdinp", "___stack_chk_guard", "_environ", "_optarg", "_optind", "_opterr",
    "_optopt", "_optreset", "___progname", "_NXArgc", "_NXArgv", "__DefaultRuneLocale", "_tzname", "_timezone",
    "_daylight", "_signgam", "_sys_errlist", "_sys_nerr", "_sys_siglist", "_h_errno", "_in6addr_any",
    "_in6addr_loopback", "_mach_task_self_", "_stdin", "_stdout", "_stderr",
    "_vm_page_size", "_vm_page_mask", "_vm_page_shift", "_vm_kernel_page_size", "_vm_kernel_page_mask", "_vm_kernel_page_shift", NULL,
};

// arm64 macOS has 16KB pages: the page-size variables libSystem exports say so (Chromium's allocator reads them)
static uint64_t g_vm_page_size = GUEST_PAGE, g_vm_page_mask = GUEST_PAGE - 1;
static int g_vm_page_shift = 14;
static void *data_addr(const char *name) {
    if (!strcmp(name, "_vm_page_size") || !strcmp(name, "_vm_kernel_page_size")) return &g_vm_page_size;
    if (!strcmp(name, "_vm_page_mask") || !strcmp(name, "_vm_kernel_page_mask")) return &g_vm_page_mask;
    if (!strcmp(name, "_vm_page_shift") || !strcmp(name, "_vm_kernel_page_shift")) return &g_vm_page_shift;
    if (!strcmp(name, "_NXArgc")) return &g_argc;
    if (!strcmp(name, "_NXArgv")) return &g_argv;
    if (!strcmp(name, "___progname")) return &g_progname;
    if (!strcmp(name, "_environ")) return _NSGetEnviron();   // the host's own variable: setenv / putenv reallocate the array, a copy of the pointer goes stale (tmux's client read freed memory)
    return dlsym(RTLD_DEFAULT, name + 1);
}

// Is this host address code rather than data? Read-only constants live in __TEXT too (__TEXT,__const: CATransform3DIdentity,
// CGRectNull, CGAffineTransformIdentity, ... are structs of doubles with nothing to relocate), so the segment is not enough:
// only a section that holds instructions is code. Calling those constants "code" bound them to a stub that reads as zeros.
static bool host_addr_is_code(void *p) {
    Dl_info di;
    if (!dladdr(p, &di) || !di.dli_fbase) return true;
    const struct mach_header_64 *mh = di.dli_fbase;
    const struct load_command *lc = (const void *)(mh + 1);
    uint64_t slide = 0;
    for (uint32_t k = 0; k < mh->ncmds; k++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
        const struct segment_command_64 *sg = (const void *)lc;
        if (lc->cmd == LC_SEGMENT_64 && !strcmp(sg->segname, "__TEXT")) slide = (uint64_t)mh - sg->vmaddr;
    }
    lc = (const void *)(mh + 1);
    for (uint32_t k = 0; k < mh->ncmds; k++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
        const struct segment_command_64 *sg = (const void *)lc;
        if (lc->cmd != LC_SEGMENT_64) continue;
        uint64_t lo = sg->vmaddr + slide;
        if ((uint64_t)p < lo || (uint64_t)p >= lo + sg->vmsize) continue;
        if (strncmp(sg->segname, "__TEXT", 6)) return false;
        const struct section_64 *sc = (const void *)(sg + 1);
        for (uint32_t m = 0; m < sg->nsects; m++, sc++) {
            uint64_t a = sc->addr + slide;
            if ((uint64_t)p >= a && (uint64_t)p < a + sc->size) return (sc->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0;
        }
        return true;
    }
    return true;
}


static uint64_t find_guest_symbol(const char *name);
static uint64_t image_export_lookup(const GImage *img, const char *name);

// Returns the value to store in the guest's pointer slot for this import.
// The address of a variable the host defines (kCFRunLoopCommonModes, stdout, ...), or 0 if `name` is not one.
static uint64_t host_data_addr_uncached(const char *name);
// The same names are asked for by every image (objc_msgSend, __stack_chk_guard, ... in each of Xcode's thousand images), and each answer costs a scan of the special tables, a dlsym over
// every loaded image and a dladdr: the answers (also "not a variable") are kept.
static uint64_t host_data_addr(const char *name) {
    static struct { const char *name; uint64_t addr; } *tab; static const unsigned N = 1u << 17; static unsigned used; static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint64_t h = 1469598103934665603ull; for (const char *q = name; *q; q++) h = (h ^ (uint8_t)*q) * 1099511628211ull;
    pthread_mutex_lock(&mu);
    if (!tab) tab = calloc(N, sizeof *tab);
    if (tab) for (unsigned k = 0; k < N; k++) {
        unsigned j = (unsigned)((h >> 20) + k) & (N - 1);
        if (!tab[j].name) {
            pthread_mutex_unlock(&mu);
            uint64_t a = host_data_addr_uncached(name);
            pthread_mutex_lock(&mu);
            if (used < N / 2 && !tab[j].name) { tab[j].name = strdup(name); tab[j].addr = a; used++; }
            pthread_mutex_unlock(&mu);
            return a;
        }
        if (!strcmp(tab[j].name, name)) { uint64_t a = tab[j].addr; pthread_mutex_unlock(&mu); return a; }
    }
    pthread_mutex_unlock(&mu);
    return host_data_addr_uncached(name);
}
static uint64_t host_data_addr_uncached(const char *name) {
    for (const char **d = k_data_syms; *d; d++)
        if (!strcmp(*d, name)) { void *p = data_addr(name); if (p) return (uint64_t)p; }
    for (const Special *s = k_special; s->name; s++) if (!strcmp(s->name, name)) return 0;
    void *p = dlsym(RTLD_DEFAULT, name + (name[0] == '_'));  // anything the host defines in a data segment is a variable, not a function
    return p && !host_addr_is_code(p) ? (uint64_t)p : 0;
}

static uint64_t resolve_import(GImage *img, const char *name, int ordinal, bool weak) {
    const char *lib = NULL;
    GImage *dep = NULL;
    if (ordinal >= 1 && ordinal <= img->ndeps) {
        dep = img->dep_img[ordinal - 1];
        if (!dep) lib = img->dep_path[ordinal - 1];
    }
    // weak lookups, "self" and flat lookups see the guest's own definitions first (ObjC EH types,
    // C++ typeinfo, inline variables); a dependency that is itself a guest image is searched directly.
    if (!strcmp(name, "__tlv_bootstrap")) return tlv_thunk();   // a thread-local variable's descriptor starts with this: see tlv_thunk
    if (dep) { uint64_t a = image_export_lookup(dep, name); if (a) return a; }
    if (!lib || ordinal <= 0 || lib[0] == '@') { uint64_t a = find_guest_symbol(name); if (a) return a; }   // (an @rpath / @loader_path library that did not resolve to a file may still be one that is loaded: libjava's libjvm)
    if (!strcmp(name, "__ZTVNSt3__115basic_stringbufIcNS_11char_traitsIcEENS_9allocatorIcEEEE")) {  // see sb_proxy_vtable
        uint64_t a = sb_proxy_vtable();
        if (a) return a;
    }
    if (lib_supported(lib)) {
        uint64_t a = host_data_addr(name);
        if (getenv("REBAR_TRACE_DATAEMPTY") && strstr(name, "EmptyArrayStorage")) fprintf(stderr, "[data-empty] %s lib=%s -> %llx\n", name, lib ? lib : "?", (unsigned long long)a);
        if (getenv("REBAR_TRACE_DATABIND") && (strstr(name, "NSFont") || strstr(name, "CFConstantString"))) { void *hp = dlsym(RTLD_DEFAULT, name + (name[0] == '_')); fprintf(stderr, "[data] %s lib=%s host_data=%llx dlsym=%p is_code=%d\n", name, lib ? lib : "?", (unsigned long long)a, hp, hp ? (int)host_addr_is_code(hp) : -1); }
        if (a) return a;
    }
    if (!weak && !strncmp(name, "_OBJC_CLASS_$_", 14) && getenv("REBAR_IOS") && !getenv("REBAR_NO_CLASS_STANDIN")) {
        // An iOS framework that has no counterpart in Mac Catalyst (OpenGLES: EAGLContext; Google Maps' GMSIOSGLContext derives from it): the class does not exist, so a class that
        // derives from it could not be registered (objc_readClassPair faulted on the stub that stood for its superclass). A plain NSObject subclass of that name stands in.
        static Class (*gc)(const char *); static Class (*alloc)(Class, const char *, size_t); static void (*reg)(Class); if (!gc) { gc = dlsym(RTLD_DEFAULT, "objc_getClass"); alloc = dlsym(RTLD_DEFAULT, "objc_allocateClassPair"); reg = dlsym(RTLD_DEFAULT, "objc_registerClassPair"); }
        const char *cn = name + 14;
        if (gc && alloc && reg && !gc(cn)) {
            Class no = gc("NSObject"), k = no ? alloc(no, cn, 0) : NULL;
            if (k) { reg(k); if (rebar_env_on("REBAR_TRACE_BINDS")) fprintf(stderr, "[bind] class %s (lib %s) does not exist here: an NSObject subclass stands in\n", cn, lib ? lib : "?"); return (uint64_t)k; }
        } else if (gc && gc(cn)) return (uint64_t)gc(cn);
    }
    if (getenv("REBAR_TRACE_BINDS") && !strncmp(name, "_OBJC_CLASS_$_", 14)) fprintf(stderr, "[bind] class %s ordinal %d lib %s supported %d -> stub\n", name, ordinal, lib ? lib : "(none)", lib ? (int)lib_supported(lib) : -1);
    return stub_for(name, lib, weak);
}

// ----------------------------------------------------------- chained fixups

// std::string is converted at the call boundary (string_call), but only the char flavour, and only for objects
// the guest owns: the wide strings (wchar_t, char16_t, char32_t, char8_t) are not converted, nor are the strings
// inside objects the host library creates and the guest then reads (std::filesystem directory iterators and entries,
// path component iterators) or moves (stringbuf, stringstream). Arm64 code that calls into the host's x86_64 libc++
// for those would hand it objects it misreads. Rather than crash later, a dlopen of a library that does this is
// refused with an explanation, and a program that does it gets a warning when the import is bound.
static bool stl_layout_dependent(const char *name) {
    for (const char *p = name; (p = strstr(p, "12basic_stringI")); p += 15)
        if (p[15] == 'D') return true;   // (char16_t / char32_t strings; wchar_t ones are converted)
    if (strstr(name, "stringstreamIw") || strstr(name, "stringstreamID") || strstr(name, "stringbufIw") || strstr(name, "stringbufID")) return true;
    if (strstr(name, "directory_entry")) return true;   // (directory_iterator and recursive_directory_iterator work on the host's own state; only the entry they hand out is converted: h_dir_deref)
    if (strstr(name, "10filesystem4path8iterator") || strstr(name, "10filesystem4path5beginEv") || strstr(name, "10filesystem4path3endEv")) return true;
    return (strstr(name, "stringbufI") || strstr(name, "stringstreamI")) && (strstr(name, "C1EOS") || strstr(name, "C2EOS") || strstr(name, "aSEOS"));
}
static bool g_bind_scan;            // run_bind_opcodes only looks at the names (see image_stl_import)
static const char *g_bind_hit;
static void apply_classic_binds(GImage *img);
static const char *image_stl_import(GImage *img) {
    if (!img->chained) {
        if (!img->dyldinfo) return NULL;
        g_bind_scan = true; g_bind_hit = NULL;
        apply_classic_binds(img);
        g_bind_scan = false;
        return g_bind_hit;
    }
    const uint8_t *fx = img->slice + img->chained->dataoff;
    const struct dyld_chained_fixups_header *h = (const void *)fx;
    const uint8_t *imports = fx + h->imports_offset, *syms = fx + h->symbols_offset;
    for (uint32_t k = 0; k < h->imports_count; k++) {
        uint32_t nameoff = h->imports_format == DYLD_CHAINED_IMPORT ? ((const uint32_t *)imports)[k] >> 9
                         : h->imports_format == DYLD_CHAINED_IMPORT_ADDEND ? ((const uint32_t *)imports)[2 * k] >> 9
                         : (uint32_t)(((const uint64_t *)imports)[2 * k] >> 32);
        if (stl_layout_dependent((const char *)syms + nameoff)) return (const char *)syms + nameoff;
    }
    return NULL;
}

static void apply_chained_fixups(GImage *img) {
    const uint64_t base = img->base;
    const uint8_t *fx = img->slice + img->chained->dataoff;
    const struct dyld_chained_fixups_header *h = (const void *)fx;
    const struct dyld_chained_starts_in_image *si = (const void *)(fx + h->starts_offset);
    const uint8_t *imports = fx + h->imports_offset, *syms = fx + h->symbols_offset;

    uint64_t *bound = calloc(h->imports_count ? h->imports_count : 1, 8);
    int64_t *addend = calloc(h->imports_count ? h->imports_count : 1, 8);
    for (uint32_t k = 0; k < h->imports_count; k++) {
        uint32_t nameoff; int ord; bool weak;
        switch (h->imports_format) {
        case DYLD_CHAINED_IMPORT: {
            uint32_t v = ((const uint32_t *)imports)[k];
            ord = v & 0xff; weak = (v >> 8) & 1; nameoff = v >> 9;
            if (ord > 0xf0) ord = (int8_t)ord;
            break;
        }
        case DYLD_CHAINED_IMPORT_ADDEND: {
            uint32_t v = ((const uint32_t *)imports)[2 * k];
            ord = v & 0xff; weak = (v >> 8) & 1; nameoff = v >> 9;
            if (ord > 0xf0) ord = (int8_t)ord;
            addend[k] = ((const int32_t *)imports)[2 * k + 1];
            break;
        }
        default: {  // DYLD_CHAINED_IMPORT_ADDEND64
            uint64_t v = ((const uint64_t *)imports)[2 * k];
            ord = v & 0xffff; weak = (v >> 16) & 1; nameoff = (uint32_t)(v >> 32);
            if (ord > 0xfff0) ord = (int16_t)ord;
            addend[k] = ((const int64_t *)imports)[2 * k + 1];
            break;
        }
        }
        bound[k] = resolve_import(img, (const char *)syms + nameoff, ord, weak);
    }

    for (uint32_t s = 0; s < si->seg_count; s++) {
        if (!si->seg_info_offset[s]) continue;
        const struct dyld_chained_starts_in_segment *sg =
            (const void *)((const uint8_t *)si + si->seg_info_offset[s]);
        bool e64 = sg->pointer_format == 1 || sg->pointer_format == 9 || sg->pointer_format == 12;   // DYLD_CHAINED_PTR_ARM64E, _USERLAND, _USERLAND24 (arm64e: pointer authentication codes are never made here, the signed pointers are plain ones)
        if (sg->pointer_format != DYLD_CHAINED_PTR_64 && sg->pointer_format != DYLD_CHAINED_PTR_64_OFFSET && !e64) {
            fprintf(stderr, "rebar: unsupported chained pointer format %u\n", sg->pointer_format);
            exit(1);
        }
        for (uint32_t pg = 0; pg < sg->page_count; pg++) {
            uint16_t ps = sg->page_start[pg];
            if (ps == DYLD_CHAINED_PTR_START_NONE) continue;
            if (ps & DYLD_CHAINED_PTR_START_MULTI) { fprintf(stderr, "rebar: multi-start chains unsupported\n"); exit(1); }
            uint64_t *p = (uint64_t *)(base + sg->segment_offset + (uint64_t)pg * sg->page_size + ps);
            for (;;) {
                uint64_t raw = *p;
                if (e64) {
                    bool auth = raw >> 63, bind = (raw >> 62) & 1; uint32_t nx = (raw >> 51) & 0x7ff;
                    if (bind) {
                        uint32_t ordn = sg->pointer_format == 12 ? (uint32_t)(raw & 0xffffff) : (uint32_t)(raw & 0xffff);
                        int64_t inl = auth ? 0 : (int64_t)((raw >> 32) & 0x7ffff); if (!auth && (inl & 0x40000)) inl -= 0x80000;
                        *p = bound[ordn] + addend[ordn] + inl;
                    } else {
                        uint64_t target = auth ? (raw & 0xffffffffull) : (raw & 0x7ffffffffffull), high8 = auth ? 0 : (raw >> 43) & 0xff;
                        *p = (sg->pointer_format == 1 ? target + img->slide : base + target) | (high8 << 56);
                    }
                    if (!nx) break;
                    p = (uint64_t *)((uint8_t *)p + nx * 8);
                    continue;
                }
                uint32_t next = (raw >> 51) & 0xfff;
                if (raw >> 63) {
                    uint32_t ordn = raw & 0xffffff;
                    *p = bound[ordn] + addend[ordn] + ((raw >> 24) & 0xff);
                } else {
                    uint64_t target = raw & 0xfffffffffull, high8 = (raw >> 36) & 0xff;
                    *p = (sg->pointer_format == DYLD_CHAINED_PTR_64_OFFSET ? base + target : target + img->slide) | (high8 << 56);
                }
                if (!next) break;
                p = (uint64_t *)((uint8_t *)p + next * 4);
            }
        }
    }
    free(bound); free(addend);
}

// ----------------------------------------------- classic dyld info (bind opcodes)
// Loaded at the preferred address, so rebases are no-ops; only binds are needed.
// Lazy binds are resolved eagerly, so dyld_stub_binder is never reached.

static uint64_t uleb(const uint8_t **p) {
    uint64_t r = 0; int sh = 0;
    for (;;) { uint8_t b = *(*p)++; r |= (uint64_t)(b & 0x7f) << sh; sh += 7; if (!(b & 0x80)) break; }
    return r;
}
static int64_t sleb(const uint8_t **p) {
    int64_t r = 0; int sh = 0; uint8_t b;
    do { b = *(*p)++; r |= (int64_t)(b & 0x7f) << sh; sh += 7; } while (b & 0x80);
    if (sh < 64 && (b & 0x40)) r |= -((int64_t)1 << sh);
    return r;
}

// The weak-binding stream lists the places that must end up pointing at the first definition of a symbol among all the loaded images (operator new and delete, inline
// functions, typeinfo). The ordinary streams have bound most of them already; a place that only this stream mentions (OpenImageIO's operator new in Blender) is empty.
static bool g_bind_weak_stream;
static void run_bind_opcodes(GImage *img, const uint8_t *p, const uint8_t *end) {
    int ord = 0; const char *name = ""; bool weak = false; int64_t addend = 0; uint64_t addr = 0;
    while (p < end) {
        uint8_t op = *p++, imm = op & 0x0f;
        switch (op & 0xf0) {
        case 0x00: break;  // DONE (lazy streams continue)
        case 0x10: ord = imm; break;
        case 0x20: ord = (int)uleb(&p); break;
        case 0x30: ord = imm ? (int8_t)(0xf0 | imm) : 0; break;
        case 0x40: name = (const char *)p; p += strlen(name) + 1; weak = imm & 1;
                   if (g_bind_scan && !g_bind_hit && stl_layout_dependent(name)) g_bind_hit = name;
                   break;
        case 0x50: break;  // type
        case 0x60: addend = sleb(&p); break;
        case 0x70: if (imm >= (unsigned)img->nseg) { fprintf(stderr, "rebar: bad bind segment\n"); exit(1); } addr = img->segaddr[imm] + uleb(&p); break;
        case 0x80: addr += uleb(&p); break;
        case 0x90: case 0xa0: case 0xb0: case 0xc0: {
            uint64_t times = 1, skip = 0, after = 0;
            if ((op & 0xf0) == 0xc0) { times = uleb(&p); skip = uleb(&p); }
            if ((op & 0xf0) == 0xa0) after = uleb(&p);
            if ((op & 0xf0) == 0xb0) after = (uint64_t)imm * 8;
            for (uint64_t t = 0; t < times; t++) {
                if (g_bind_scan) {}
                else if (g_bind_weak_stream) {
                    uint64_t *slot = (uint64_t *)addr, a = find_guest_symbol(name);
                    if (a) *slot = a + addend;
                    else if (!*slot) { uint64_t d = host_data_addr(name); *slot = (d ? d : resolve_import(img, name, 0, true)) + addend; }
                } else *(uint64_t *)addr = resolve_import(img, name, ord, weak) + addend;
                addr += 8 + skip;
            }
            addr += after;
            break;
        }
        default: fprintf(stderr, "rebar: unsupported bind opcode 0x%02x\n", op); exit(1);
        }
    }
}

static void apply_classic_binds(GImage *img) {
    const struct dyld_info_command *di = img->dyldinfo;
    if (di->bind_size) run_bind_opcodes(img, img->slice + di->bind_off, img->slice + di->bind_off + di->bind_size);
    if (di->lazy_bind_size) run_bind_opcodes(img, img->slice + di->lazy_bind_off, img->slice + di->lazy_bind_off + di->lazy_bind_size);
    if (di->weak_bind_size && !g_bind_scan && !getenv("REBAR_NOWEAKBIND")) {
        g_bind_weak_stream = true;
        run_bind_opcodes(img, img->slice + di->weak_bind_off, img->slice + di->weak_bind_off + di->weak_bind_size);
        g_bind_weak_stream = false;
    }
}

#include "unwind.h"
static void jitcache_kick(int upto);
#include "loader.h"
