/* gbridge_main.hpp: runtime dispatch, import tracing/stops, heap guard, loader and process entry (included by gbridge.hpp). */
/* ---- dispatch, loader, entry ---- */
static bool gd_dbg_sig_log, gd_dbg_hcall_log, gd_dbg_hdump;   /* cached once in main: no getenv on the signal/hcall path */
static __thread int gd_last_import = -1;
static __thread const char* gd_recent_imp[64];
static __thread int gd_recent_n;
static unsigned* gd_trace;                                    /* GDYLD_TRACE_IMPORTS=1: calls per import, listed at exit */
static unsigned* gd_first; static unsigned gd_seq;            /* the order of each import's first call (1, 2, ...) */
static void gd_trace_hit(int k) {
  if (__atomic_fetch_add(&gd_trace[k], 1u, __ATOMIC_RELAXED) == 0) __atomic_store_n(&gd_first[k], __atomic_add_fetch(&gd_seq, 1u, __ATOMIC_RELAXED), __ATOMIC_RELAXED);
}
static void gd_trace_dump_as(const char* tag) {
  for (int k = 0; k < NIMP; k++) if (gd_trace[k]) fprintf(stderr, "%s %s %u first %u\n", tag, ENT[k].name, gd_trace[k], gd_first[k]);
  fflush(stderr);
}
static void gd_trace_dump() { gd_trace_dump_as("import-trace"); }
/* GDYLD_STOP_AT_IMPORT=name[,name...] (a runner option, unset by default): a guest call of a named import stops loudly before
   the host call happens, whichever route reaches it (direct, inline cache, dispatch, a dlsym'd pointer, objc_msgSend) */
static unsigned char* gd_stop;
extern "C" { int gd_imp_slow; }                               /* recompile GD_LEAF: set while a diagnostic must see every import call */
[[noreturn]] static void gd_stop_at(int k) {
  die_name("GDYLD_STOP_AT_IMPORT: the guest called this import; stopped before the host call", ENT[k].name);
}
static void gd_stop_arm(const char* list) {
  gd_stop = (unsigned char*)calloc((size_t)NIMP + 1, 1); gd_imp_slow = 1;
  for (const char* p = list; *p;) {
    size_t n = strcspn(p, ",");
    int hit = 0;
    for (int k = 0; k < NIMP; k++)                              /* with or without the C symbol's leading underscore */
      if ((strlen(ENT[k].name) == n && !strncmp(ENT[k].name, p, n)) || (strlen(ENT[k].name) == n + 1 && !strncmp(ENT[k].name + 1, p, n))) gd_stop[k] = 1, hit = 1;
    fprintf(stderr, "gdyld: GDYLD_STOP_AT_IMPORT %.*s: %s\n", (int)n, p, hit ? "armed" : "not an import of this program");
    p += n + (p[n] == ',');
  }
  fflush(stderr);
}
struct MdSwap { uint64_t md, saved, ro, view, mask; unsigned char* buf; bool armed; };
static bool gd_md_name(const char* n) {
  if (*n == '_') n++;
  return !strncmp(n, "swift_updateClassMetadata", 25);
}
/* Active MdSwap views: while a swift_updateClassMetadata* import is in flight the metadata's Data is temporarily a
   class_ro-like view. A nested guest callback can drive libobjc to inspect that class as a real class_rw_t (e.g.
   +[NSResponder initialize] -> _class_setCustomDeallocInitiation walks firstSubclass/nextSiblingClass). Suspend the
   views on every host->guest entry (restore Data to the rw bits libobjc knows) and resume on return. */
static MdSwap* GD_MD_ACTIVE[64]; static int GD_NADM;
static void gd_md_push(MdSwap* s) { if (s->armed && GD_NADM < 64) GD_MD_ACTIVE[GD_NADM++] = s; }
static void gd_md_pop(MdSwap* s) { if (s->armed && GD_NADM > 0 && GD_MD_ACTIVE[GD_NADM - 1] == s) GD_NADM--; }
namespace gd {
static void gd_md_suspend() {
  for (int i = GD_NADM - 1; i >= 0; i--) { MdSwap* s = GD_MD_ACTIVE[i]; if (s && s->armed) *(uint64_t*)(uintptr_t)(s->md + 0x20) = s->saved; }
}
static void gd_md_resume() {
  for (int i = 0; i < GD_NADM; i++) { MdSwap* s = GD_MD_ACTIVE[i]; if (s && s->armed) *(uint64_t*)(uintptr_t)(s->md + 0x20) = s->view; }
}
}  // namespace gd
static MdSwap gd_md_pre(CPU* c, int k) {
  MdSwap s{};
  if (!gd_md_name(ENT[k].name)) return s;
  uint64_t md = c->X[0];
  if (!md || !in_guest(md)) return s;
  uint64_t orig = go::tget(go::CLSRO, md);
  if (!orig) return s;
  uint64_t cur = *(uint64_t*)(uintptr_t)(md + 0x20);
  if (!(cur & (1ULL << 63))) return s;                         /* already an unrealized class_ro template */
  uint64_t rw = cur & 0x7ffffffffff8ULL, ro = orig & ~7ULL;
  if (rw > 0x1000) {                                           /* libobjc's current class_ro_t: rw->ro / rw_ext->ro */
    uint64_t ro_or = *(uint64_t*)(uintptr_t)(rw + 8);
    if (ro_or & 1) { uint64_t rwe = ro_or & ~1ULL; if (rwe > 0x1000) ro = *(uint64_t*)(uintptr_t)rwe; }
    else if (ro_or > 0x1000) ro = ro_or;
  }
  if (ro <= 0x1000) return s;
  size_t msz = malloc_size((const void*)(uintptr_t)ro);
  unsigned char* buf = nullptr;
  if (msz >= 0x48) {                                           /* host-heap duplicate class_ro_t: use it in place */
    uint64_t nv = (1ULL << 63) | ro | (cur & 7);
    s = MdSwap{md, cur, ro, nv, cur & 7, nullptr, true};
    *(uint64_t*)(uintptr_t)(md + 0x20) = nv;
  } else {                                                     /* static guest template: temporary writable ClassROData view */
    buf = (unsigned char*)malloc(0x48);
    if (!buf) return s;
    memcpy(buf, (const void*)(uintptr_t)ro, 0x48);
    uint64_t nv = (uint64_t)(uintptr_t)buf | (1ULL << 63);
    s = MdSwap{md, cur, ro, nv, 0, buf, true};
    *(uint64_t*)(uintptr_t)(md + 0x20) = nv;
  }
  if (getenv("GDYLD_MD_LOG")) fprintf(stderr, "gdyld: md view %#llx rw=%#llx ro=%#llx msz=%zu buf=%p\n", (unsigned long long)md, (unsigned long long)cur, (unsigned long long)ro, msz, (void*)buf);
  return s;
}
static void gd_md_post(MdSwap& s) {
  if (!s.armed) return;
  if (s.buf) { memcpy((void*)(uintptr_t)s.ro, s.buf, 0x48); free(s.buf); }
  *(uint64_t*)(uintptr_t)(s.md + 0x20) = s.saved;
  if (getenv("GDYLD_MD_LOG")) fprintf(stderr, "gdyld: md view back %#llx now=%#llx saved=%#llx\n", (unsigned long long)s.md, (unsigned long long)*(uint64_t*)(uintptr_t)(s.md + 0x20), (unsigned long long)s.saved);
  s.armed = false;
}
static uint64_t gd_watch_a, gd_watch_base;
static void gd_watch_init() {
  if (const char* p = getenv("GDYLD_WATCH_ADDR")) {
    uint64_t a = strtoull(p, nullptr, 0);
    if (a > 4096) { gd_watch_a = a; gd_watch_base = *(uint64_t*)(uintptr_t)a; fprintf(stderr, "gdyld: watch [%#llx]=%#llx\n", (unsigned long long)a, (unsigned long long)gd_watch_base); }
  }
}
static void gd_watch_check(const char* tag) {
  if (!gd_watch_a) return;
  uint64_t v = *(uint64_t*)(uintptr_t)gd_watch_a;
  if (v != gd_watch_base) { fprintf(stderr, "gdyld: WATCH changed at %s: %#llx -> %#llx\n", tag, (unsigned long long)gd_watch_base, (unsigned long long)v); gd_watch_base = v; }
}
extern "C" void gbridge(CPU* c, int k) {
  if (__builtin_expect(gd_stop != nullptr, 0) && gd_stop[k]) gd_stop_at(k);
  if (gd_trace) gd_trace_hit(k);
  gd_watch_check("gbridge-enter");
  TlsRestore g{tls_cur}; tls_cur = c;
  int gd_prev_import = gd_last_import; gd_last_import = k;
  gd_recent_imp[gd_recent_n++ & 63] = ENT[k].name;
  if (gd_dbg_switch_log && strstr(ENT[k].name, "swift_task_switch")) {
    char b[256]; uint64_t sp = c->X[22]; uint64_t s28 = sp ? *(uint64_t*)(uintptr_t)(sp + 0x28) : 0;
    int n = snprintf(b, sizeof b, "gdyld: task_switch x0=%llx x1=%llx x2=%llx x22=%llx [x22+0x28]=%llx [x22+8]=%llx\n",
                     (unsigned long long)c->X[0], (unsigned long long)c->X[1], (unsigned long long)c->X[2],
                     (unsigned long long)sp, (unsigned long long)s28, sp ? (unsigned long long)*(uint64_t*)(uintptr_t)(sp + 8) : 0ULL);
    if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; }
    if (getenv("GDYLD_SWITCH_TYPE")) {
      uint64_t meta = 0, w[8] = {0};
      bool ok = c->X[1] > 4096 && go::read_mem(c->X[1], &meta, 8);
      if (ok) go::read_mem(c->X[1], w, sizeof w);
      struct TNH { const char* p; size_t n; };
      typedef TNH (*TNF)(const void*, bool) GSW_SWIFTCC;
      static TNF tn; if (!tn) tn = (TNF)(uintptr_t)dlsym(RTLD_DEFAULT, "swift_getTypeName");
      n = snprintf(b, sizeof b, "gd: STYPE x1=%#llx meta=%#llx w=%#llx,%#llx,%#llx,%#llx", (unsigned long long)c->X[1], (unsigned long long)meta,
                   (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2], (unsigned long long)w[3]);
      if (ok && tn && meta > 4096 && in_guest(meta)) { TNH r = tn((const void*)(uintptr_t)meta, true); if (r.p && r.n > 0 && r.n < 200) n += snprintf(b + n, sizeof b - (size_t)n, " type=%.*s", (int)r.n, r.p); }
      if (n > 0 && n < (int)sizeof b) { b[n++] = '\n'; ssize_t wr = write(2, b, (size_t)n); (void)wr; }
    }
  }
  if (gd_dbg_yield_log && strstr(ENT[k].name, "ContinuationV5yield")) {
    uint64_t selfp = c->X[20], storage = 0, lockw = 0;
    bool ok = go::read_mem(selfp, &storage, 8);
    if (ok) go::read_mem(storage + 0x48, &lockw, 8);
    fprintf(stderr, "gdyld: yield %s x0=%#llx x1=%#llx x8=%#llx x20=%#llx storage=%#llx lock=%#llx\n", ENT[k].name,
            (unsigned long long)c->X[0], (unsigned long long)c->X[1], (unsigned long long)c->X[8],
            (unsigned long long)selfp, (unsigned long long)storage, (unsigned long long)lockw);
    if (ok && storage > 4096) {
      fprintf(stderr, "gdyld: storage words:");
      for (int i = 0; i < 16; i++) { uint64_t w = 0; if (go::read_mem(storage + i * 8, &w, 8)) fprintf(stderr, " %#llx", (unsigned long long)w); }
      fprintf(stderr, " msz=%zu\n", malloc_size((void*)(uintptr_t)storage));
    }
  }
  if (gd_dbg_imp_trace && *gd_dbg_imp_trace && strstr(ENT[k].name, gd_dbg_imp_trace)) {
    fprintf(stderr, "gdyld: imp+ %s x0=%#llx x1=%#llx x2=%#llx x3=%#llx x4=%#llx x8=%#llx x20=%#llx x21=%#llx x22=%#llx\n", ENT[k].name,
            (unsigned long long)c->X[0], (unsigned long long)c->X[1], (unsigned long long)c->X[2], (unsigned long long)c->X[3], (unsigned long long)c->X[4], (unsigned long long)c->X[8],
            (unsigned long long)c->X[20], (unsigned long long)c->X[21], (unsigned long long)c->X[22]);
  }
  if (gd_watch_a && strstr(ENT[k].name, "updateClassMetadata")) {
    fprintf(stderr, "gbridge %s x0=%#llx x1=%#llx x2=%#llx x3=%#llx x4=%#llx x5=%#llx\n", ENT[k].name,
            (unsigned long long)c->X[0], (unsigned long long)c->X[1], (unsigned long long)c->X[2],
            (unsigned long long)c->X[3], (unsigned long long)c->X[4], (unsigned long long)c->X[5]);
    if (const char* sp = getenv("GDYLD_WP_SRC")) {
      uint64_t src = strtoull(sp, nullptr, 0), pg = (uint64_t)getpagesize();
      if (src && c->X[0] == src) {
        fprintf(stderr, "gdyld: WP armed page %#llx for x0=%#llx\n", (unsigned long long)(gd_watch_a & ~(pg - 1)), (unsigned long long)src);
        mprotect((void*)(uintptr_t)(gd_watch_a & ~(pg - 1)), (size_t)pg, PROT_READ);
      }
    }
  }
  MdSwap mdsw = gd_md_pre(c, k);
  gd_md_push(&mdsw);
  go::host_side(c, [&] { ENT[k].call(c, k); });
  gd_md_pop(&mdsw);
  gd_md_post(mdsw);
  if (gd_dbg_imp_trace && *gd_dbg_imp_trace && strstr(ENT[k].name, gd_dbg_imp_trace))
    fprintf(stderr, "gdyld: imp- %s x0=%#llx x1=%#llx x2=%#llx x3=%#llx x4=%#llx x8=%#llx\n", ENT[k].name, (unsigned long long)c->X[0], (unsigned long long)c->X[1], (unsigned long long)c->X[2], (unsigned long long)c->X[3], (unsigned long long)c->X[4], (unsigned long long)c->X[8]);
  gd_watch_check(ENT[k].name);
  gd_last_import = gd_prev_import;
}
/* gbridge for an import gdyld lists in LEAF_IMPORTS (libc memory, string and math functions bridged by prototype): it
   never calls back into guest code, never raises an ObjC exception and never reads tls_cur, and tls_cur already is c
   while translated code runs on c (set before every entry: main, thread start, callbacks), so gbridge's TlsRestore and
   host_side are no-ops for it */
extern "C" void gbridge_leaf(CPU* c, int k) {
  if (__builtin_expect(gd_stop != nullptr, 0) && gd_stop[k]) gd_stop_at(k);
  if (gd_trace) gd_trace_hit(k);
  ENT[k].call(c, k);
}
/* recompile GD_MSGSEND: a send through import slot s, which gdyld bound to objc_msgSend (sup 0), objc_msgSendSuper (1) or
   objc_msgSendSuper2 (2), with the call site's cache (gobjc.hpp msg_fast); a slot bridged otherwise goes through gbridge.
   First, with no import diagnostic armed, an objc_msgSend site's cached guest method (gobjc.hpp msg_guest) is called with no
   slot check: ENT is const, and the entry was cached past that check for this site's slot */
__attribute__((noinline)) static void gd_msgsend_slow(CPU* c, go::MIc* ic, int sup, uint64_t s);
extern "C" void gd_msgsend(CPU* c, go::MIc* ic, int sup, uint64_t s) {
  if (__builtin_expect(sup == 0 && !gd_imp_slow, 1))
    if (const go::MEnt* e = go::msg_guest(c, ic)) { e->f(c); return; }
  gd_msgsend_slow(c, ic, sup, s);
}
static void gd_msgsend_slow(CPU* c, go::MIc* ic, int sup, uint64_t s) {
  int k = (int)((s - GD_IMPORT_BASE) / GD_IMP_SLOT);
  if (ENT[k].call != (sup == 0 ? &sp_objc_msgSend : sup == 1 ? &sp_objc_msgSendSuper : &sp_objc_msgSendSuper2)) { dispatch(c, s); return; }
  if (__builtin_expect(gd_stop != nullptr, 0) && gd_stop[k]) gd_stop_at(k);
  if (gd_trace) gd_trace_hit(k);
  if (go::msg_fast(c, ic, sup)) return;
  TlsRestore g{tls_cur}; tls_cur = c;
  go::host_side(c, [&] { go::send(c, sup, ic); });
}
/* gd_icall_slow (gdyld dispatch_text), before dispatch(): a host function that dispatch() reaches through its typed native
   slot (a malloc zone's size, free, ...) or that it found to be a host value witness gets a GPair of its own, a thunk from a
   fixed pool, so the call site's inline cache serves the next calls without dispatch's search; none when the pool is full
   or dispatch would resolve it otherwise. A value witness is recognised once, from the metadata of its first call (gsw::
   host_vwt_call); that address is the same witness on every later call: a runtime value witness is never also a block's
   invoke or an ObjC IMP (the checks dispatch runs before it), and its slot only decides whether x0 gets 32 bits */
struct NPair { uint64_t a; void (*f)(CPU*); const NSlot* s; int vwt; };   /* a, f: recompile GPair's layout; s null: value witness slot vwt */
enum { NPAIR_MAX = 4096 };                                        /* GD_NNSLOT=0 for a Swift app: the pool holds host value witnesses only; 64 overflowed on any real app (GSW_NVWT is in the thousands), so every witness past the cap re-entered dispatch+host_vwt_call on each call */
static NPair npair[NPAIR_MAX];
static int npair_n;                                           /* entries below it are complete (release store, acquire load) */
enum { NP_HASH = 16384 };                                     /* open-addressed address -> npair index (key 0 = empty) */
static uint64_t np_hash_k[NP_HASH];
static uint16_t np_hash_i[NP_HASH];
static pthread_mutex_t npair_mu = PTHREAD_MUTEX_INITIALIZER;
template<int I> static void nthunk(CPU* c) {
  const NPair& e = npair[I];
  if (!e.s) { go::host_side(c, [&] { gsw::vwt_run(c, e.a, e.vwt); }); return; }
  TlsRestore g{tls_cur}; tls_cur = c;
  go::host_side(c, [&] { e.s->call(c, (void*)(uintptr_t)e.a); });
}
#define GD_NT4(i) &nthunk<i>, &nthunk<i + 1>, &nthunk<i + 2>, &nthunk<i + 3>
#define GD_NT16(i) GD_NT4(i), GD_NT4(i + 4), GD_NT4(i + 8), GD_NT4(i + 12)
#define GD_NT64(i) GD_NT16(i), GD_NT16(i + 16), GD_NT16(i + 32), GD_NT16(i + 48)
#define GD_NT256(i) GD_NT64(i), GD_NT64(i + 64), GD_NT64(i + 128), GD_NT64(i + 192)
#define GD_NT1024(i) GD_NT256(i), GD_NT256(i + 256), GD_NT256(i + 512), GD_NT256(i + 768)
static void (*const NTHUNK[NPAIR_MAX])(CPU*) = {GD_NT1024(0), GD_NT1024(1024), GD_NT1024(2048), GD_NT1024(3072)};
static uint32_t np_hash(uint64_t a) { return (uint32_t)((a * 0x9E3779B97F4A7C15ULL) >> 50); }
static const NPair* npair_find(uint64_t a) {                  /* lock-free hash: was a linear scan over up to 4096 entries per miss */
  for (uint32_t h = np_hash(a);; h = (h + 1) & (NP_HASH - 1)) {
    uint64_t k = __atomic_load_n(&np_hash_k[h], __ATOMIC_ACQUIRE);
    if (!k) return nullptr;
    if (k == a) return &npair[np_hash_i[h]];
  }
}
static const NPair* npair_add(uint64_t a, const NSlot* s, int vwt) {
  pthread_mutex_lock(&npair_mu);
  const NPair* r = npair_find(a);
  if (int n = npair_n; !r && n < NPAIR_MAX) {
    npair[n] = NPair{a, NTHUNK[n], s, vwt};
    uint32_t h = np_hash(a);
    while (np_hash_k[h]) h = (h + 1) & (NP_HASH - 1);
    np_hash_i[h] = (uint16_t)n;
    __atomic_store_n(&np_hash_k[h], a, __ATOMIC_RELEASE);
    r = &npair[n];
    __atomic_store_n(&npair_n, n + 1, __ATOMIC_RELEASE);
  }
  pthread_mutex_unlock(&npair_mu);
  return r;
}
extern "C" const void* gd_native_pair(uint64_t a) {
  if (const NPair* p = npair_find(a)) return p;               /* already classified: skip every registry probe */
  if (import_slot(a) >= 0 || handle_index(a) >= 0 || gd::host_target(a) || go::clo_target(a) || gsw::tramp_target(a)) return nullptr;
  const NSlot* s = gd::native_slot(a);
  return s ? npair_add(a, s, -1) : npair_find(a);             /* else a value witness dispatch() has already recognised */
}
/* a host Swift async continuation reached from guest code: swiftasynccall (swiftasync context in the async register, swiftself
   in the context register). The call site is kept out of line so gd_hcall_ret_pop can recognise its swiftasync return (ret 8)
   when the chain tail-calls back into guest code. */
static bool gd_swift_resume_sym(const char* s) {
  size_t n = s ? strlen(s) : 0;
  if (n < 4 || s[n - 1] != '_') return false;
  size_t i = n - 2;
  if (s[i] < '0' || s[i] > '9') return false;
  while (i > 0 && s[i - 1] >= '0' && s[i - 1] <= '9') i--;
  return i >= 3 && s[i - 1] == 'Q' && s[i - 2] == 'T';
}
/* Swift async resume partials/thunks open with `bts rbp,0x3c` (48 0f ba ed) to mark the async frame; a
   stripped host function reached from guest with a live swiftasync context is one of these. */
static bool gd_async_resume_prologue(uint64_t a) {
  unsigned char p[4] = {0};
  return go::read_mem(a, p, 4) && p[0] == 0x48 && p[1] == 0x0f && p[2] == 0xba && p[3] == 0xed;
}
/* Local async return-resume partial functions (stripped frames in SwiftUI/other host images) have no named
   symbol dladdr can recognise; __TEXT,__swift_as_ret lists them as (i32,i32) offset pairs (entry,ret)
   relative to the section's own address, so a target is one of those offsets. */
static bool gd_in_swift_as_ret(uint64_t a, void* fbase) {
  if (!fbase) return false;
  const mach_header_64* h = (const mach_header_64*)fbase;
  if (h->magic != MH_MAGIC_64) return false;
  const load_command* lc = (const load_command*)(h + 1);
  for (uint32_t i = 0; i < h->ncmds; i++, lc = (const load_command*)((const char*)lc + lc->cmdsize)) {
    if (lc->cmd != LC_SEGMENT_64) continue;
    const segment_command_64* sg = (const segment_command_64*)lc;
    if (strcmp(sg->segname, "__TEXT") != 0) continue;
    uint64_t slide = (uint64_t)(uintptr_t)fbase - sg->vmaddr;
    const section_64* sec = (const section_64*)(sg + 1);
    for (uint32_t j = 0; j < sg->nsects; j++) {
      if (strncmp(sec[j].sectname, "__swift_as_ret", 16) != 0) continue;
      uint64_t lo = sec[j].addr + slide; unsigned char d[512];
      if (sec[j].size > sizeof d || !go::read_mem(lo, d, sec[j].size)) break;
      for (uint64_t o = 0; o + 8 <= sec[j].size; o += 8) {
        int32_t p, q; memcpy(&p, d + o, 4); memcpy(&q, d + o + 4, 4);
        if (lo + (uint64_t)(int64_t)p == a || lo + (uint64_t)(int64_t)q == a) return true;
      }
      break;
    }
    break;
  }
  return false;
}
extern "C" __attribute__((noinline)) void gd_host_async_resume_call(CPU* c, void* fn, int n) {
  typedef void (*F0)(void* GSW_ASYNC, void* GSW_CONTEXT) GSW_SWIFTASYNCCC;
  typedef void (*F1)(uint64_t, void* GSW_ASYNC, void* GSW_CONTEXT) GSW_SWIFTASYNCCC;
  typedef void (*F2)(uint64_t, uint64_t, void* GSW_ASYNC, void* GSW_CONTEXT) GSW_SWIFTASYNCCC;
  typedef void (*F3)(uint64_t, uint64_t, uint64_t, void* GSW_ASYNC, void* GSW_CONTEXT) GSW_SWIFTASYNCCC;
  typedef void (*F4)(uint64_t, uint64_t, uint64_t, uint64_t, void* GSW_ASYNC, void* GSW_CONTEXT) GSW_SWIFTASYNCCC;
  typedef void (*F5)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void* GSW_ASYNC, void* GSW_CONTEXT) GSW_SWIFTASYNCCC;
  typedef void (*F6)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void* GSW_ASYNC, void* GSW_CONTEXT) GSW_SWIFTASYNCCC;
  void* ctx = (void*)(uintptr_t)c->X[22];
  void* self = (void*)(uintptr_t)c->X[20];
  switch (n) {
    case 0: ((F0)fn)(ctx, self); break;
    case 1: ((F1)fn)(c->X[0], ctx, self); break;
    case 2: ((F2)fn)(c->X[0], c->X[1], ctx, self); break;
    case 3: ((F3)fn)(c->X[0], c->X[1], c->X[2], ctx, self); break;
    case 4: ((F4)fn)(c->X[0], c->X[1], c->X[2], c->X[3], ctx, self); break;
    case 5: ((F5)fn)(c->X[0], c->X[1], c->X[2], c->X[3], c->X[4], ctx, self); break;
    case 6: ((F6)fn)(c->X[0], c->X[1], c->X[2], c->X[3], c->X[4], c->X[5], ctx, self); break;
    default: break;
  }
  __asm__ __volatile__("nop");
}
extern "C" void dispatch(CPU* c, uint64_t a) {
  for (int k = 0; k < NIMG; k++)
    if (a - IMG[k].lo < IMG[k].size) {
      gfn f = IMG[k].lookup(a - IMG[k].slide);
      if (f) { f(c); return; }
      if (IMG[k].stub) { IMG[k].stub(c, a - IMG[k].slide); return; }   /* an import stub reached through a register: m<k>_extern_stub dispatches its GOT target */
      die("indirect branch to a non-function", a);
    }
  if (int k = import_slot(a); k >= 0) { gbridge(c, k); return; }
  if (int h = handle_index(a); h >= 0) {
    if (HND[h].ui) die_name(GD_UI_MARK ": the guest called a host function pointer into this framework", HND[h].ui);
    void (*call)(CPU*, void*) = __atomic_load_n(&HND[h].call, __ATOMIC_ACQUIRE);
    Dl_info di;
    bool imp = false;
    if (!call) go::host_side(c, [&] { imp = go::host_imp_call(c, (uint64_t)(uintptr_t)HND[h].fn); });
    if (imp) return;                                          /* an IMP: typed from its method */
    if (!call) die_name("call through an untyped host code pointer (dlsym result or void(*)(void)): no signature to bridge",
                        dladdr(HND[h].fn, &di) && di.dli_sname ? di.dli_sname : "?");
    TlsRestore g{tls_cur}; tls_cur = c;
    go::host_side(c, [&] { call(c, HND[h].fn); });
    return;
  }
  if (uint64_t g = gd::host_target(a)) { dispatch(c, g); return; }   /* closure or import host function: patched vtables */
  if (uint64_t g = go::clo_target(a)) { dispatch(c, g); return; }    /* a typed ObjC/block closure: its guest code */
  if (uint64_t g = gsw::tramp_target(a)) { dispatch(c, g); return; } /* a Swift record trampoline: its guest code */
  if (const NSlot* s = gd::native_slot(a)) { TlsRestore g{tls_cur}; tls_cur = c; go::host_side(c, [&] { s->call(c, (void*)(uintptr_t)a); }); return; }
  if (const NPair* p = npair_find(a)) { p->f(c); return; }    /* a host value witness recognised before (a site the inline cache misses) */
  if (const char* ui = ui_code((const void*)(uintptr_t)a)) die_name(GD_UI_MARK ": the guest branched into this framework's code", ui);
  if (host_code((const void*)(uintptr_t)a)) {                 /* Swift concurrency task completion: (swiftasync ctx, swift_context error) */
    int aok; Dl_info adi; int acode;
    acls_classify(a, &aok, &adi, &acode);                      /* memoized: was a raw dladdr per unresolved target */
    if (aok && adi.dli_sname && c->X[22] &&
        (gd_swift_resume_sym(adi.dli_sname) || gd_in_swift_as_ret(a, adi.dli_fbase) || gd_async_resume_prologue(a))) {   /* await resume partial function: swiftasynccall (args, swiftasync ctx, swiftself) */
      int nk = -1;
      for (int k = 0; k <= 6; k++) if (c->X[k] == a) { nk = k; break; }
      if (nk >= 0) {
        if (gd_dbg_async_log) fprintf(stderr, "gdyld: th=%p host async resume %s a=%#llx args=%d ctx=%#llx self=%#llx a0=%#llx\n", (void*)pthread_self(), adi.dli_sname, (unsigned long long)a, nk, (unsigned long long)c->X[22], (unsigned long long)c->X[20], (unsigned long long)c->X[0]);
        TlsRestore g{tls_cur}; tls_cur = c;
        go::host_side(c, [&] { gd_host_async_resume_call(c, (void*)(uintptr_t)a, nk); });
        if (gd_dbg_async_log) fprintf(stderr, "gdyld: th=%p host async resume returned\n", (void*)pthread_self());
        return;
      }
    }
    if (aok && adi.dli_sname && strstr(adi.dli_sname, "completeTask")) {
      typedef void (*GdTaskComplete)(void* GSW_ASYNC, void* GSW_CONTEXT) GSW_SWIFTASYNCCC;   /* swiftasynccall callee returns ret 8 */
      if (gd_dbg_async_log) {
        uint64_t rb; asm volatile("movq %%rbp, %0" : "=r"(rb)); Dl_info di3{}; dladdr(__builtin_return_address(0), &di3);
        char b[320]; int n = snprintf(b, sizeof b, "gdyld: th=%p c=%p completeTask enter ctx=%p err=%p rbp=%#llx [rbp+8]=%#llx callret=%p (%s+%#llx)\n", (void*)pthread_self(), (void*)c, (void*)(uintptr_t)c->X[22], (void*)(uintptr_t)c->X[20], (unsigned long long)rb, (unsigned long long)*(uint64_t*)(uintptr_t)(rb+8), __builtin_return_address(0), di3.dli_sname?di3.dli_sname:"?", (unsigned long long)((uint64_t)(uintptr_t)__builtin_return_address(0)-(uint64_t)(uintptr_t)di3.dli_saddr));
        if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; }
      }
      uint64_t sp0, sp1;
      asm volatile("movq %%rsp, %0" : "=r"(sp0) :: "memory");
      ((GdTaskComplete)(uintptr_t)a)((void*)(uintptr_t)c->X[22], (void*)(uintptr_t)c->X[20]);
      asm volatile("movq %%rsp, %0" : "=r"(sp1) :: "memory");
      if (gd_dbg_async_log) { char b[200]; int n = snprintf(b, sizeof b, "gdyld: th=%p c=%p completeTask left sp0=%#llx sp1=%#llx\n", (void*)pthread_self(), (void*)c, (unsigned long long)sp0, (unsigned long long)sp1); if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; } }
      return;
    }
  }
  bool done = false;
  int vs = -1;
  go::host_side(c, [&] { done = go::eh_call(c, a) || go::host_block_call(c, a) || go::host_imp_call(c, a) || (vs = gsw::host_vwt_call(c, a)) >= 0; });
  if (vs >= 0) npair_add(a, nullptr, vs);                     /* the next calls skip the search (gd_native_pair, npair_find) */
  if (done) return;                                           /* a host block's invoke, a host IMP (exact method match), a host value witness, libobjc's EH vtable */
  if (gd::zone_slot(a)) { dispatch(c, a); return; }           /* a malloc zone's function slot, bridged by its type */
  if (host_code((const void*)(uintptr_t)a)) {                 /* native code with no typed bridge: name it */
    Dl_info di;
    bool ok = dladdr((const void*)(uintptr_t)a, &di) && di.dli_sname;
    fprintf(stderr, "FATAL: indirect branch to native code 0x%llx with no typed bridge (nearest host symbol %s+0x%llx in %s) guest x0=%llx x1=%llx x2=%llx x3=%llx x8=%llx x20=%llx x21=%llx x22=%llx x29=%llx x30=%llx sp=%llx\n",
            (unsigned long long)a, ok ? di.dli_sname : "?", ok ? (unsigned long long)(a - (uint64_t)(uintptr_t)di.dli_saddr) : 0ULL,
            ok && di.dli_fname ? di.dli_fname : "?", (unsigned long long)c->X[0], (unsigned long long)c->X[1], (unsigned long long)c->X[2],
            (unsigned long long)c->X[3], (unsigned long long)c->X[8], (unsigned long long)c->X[20], (unsigned long long)c->X[21], (unsigned long long)c->X[22],
            (unsigned long long)c->X[29], (unsigned long long)c->X[30], (unsigned long long)c->SP);
    { uint64_t fp = c->X[29];
      for (int d = 0; d < 12 && fp > 4096; d++) {
        uint64_t nxt = 0, ra = 0;
        if (!go::read_mem(fp, &nxt, 8) || !go::read_mem(fp + 8, &ra, 8)) break;
        Dl_info gi{}; dladdr((const void*)(uintptr_t)ra, &gi);
        fprintf(stderr, "gdyld: gframe %d fp=%#llx ra=%#llx %s+%#llx\n", d, (unsigned long long)fp, (unsigned long long)ra,
                gi.dli_sname ? gi.dli_sname : "?", gi.dli_sname ? (unsigned long long)(ra - (uint64_t)(uintptr_t)gi.dli_saddr) : 0ULL);
        if (nxt <= fp) break; fp = nxt;
      }
    }
    fflush(stderr); stop70();
  }
  die("indirect branch to an unmapped target", a);
}
static void* map_at(uint64_t addr, size_t len, int prot) {    /* exact address or die; never MAP_FIXED over the host */
  void* p = mmap((void*)(uintptr_t)addr, len, prot, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (p != (void*)(uintptr_t)addr) die("guest region is not free at", addr);
  return p;
}
static uint64_t dyn_resolve(const char* nm, int* code) {     /* undeclared host symbol: code or data, from its segment */
  void* p = dlsym(RTLD_DEFAULT, nm);
  *code = host_code(p);
  return (uint64_t)(uintptr_t)p;
}
extern "C" int backtrace(void**, int); extern "C" void backtrace_symbols_fd(void* const*, int, int);

/* GDYLD_HEAP_GUARD=lo-hi (a diagnostic runner option, unset by default): the guest's malloc, calloc, aligned_alloc and
   default-zone malloc_zone_malloc of lo..hi bytes each get a page of their own that ends at an inaccessible page, and
   free makes the page inaccessible and keeps it out of reuse for the next QCAP frees. A write past a block's end or into
   a freed block then faults at the writing instruction: GDYLD_CRASH_TRACE prints the writer's host backtrace and gh::note
   the block's size and its allocation and free backtraces. The blocks form a registered malloc zone, so free, realloc
   and malloc_size from host or guest code find them. Unset, the gd_heap_* routes (gdyld.py HEAP_ROUTE) are the plain
   system calls. GDYLD_HEAP_GUARD=lo-hi,host also guards host allocations: the zone becomes the default zone (moved to
   the front of the zone list, as Mozilla's allocator does) and hands every other size to the system zone it displaced. */
#include <malloc/malloc.h>
#include <mach/mach.h>
#include <fts.h>
namespace gh {
enum { BT = 10 };
struct Meta { uint32_t size, state; uint64_t user; void* abt[BT]; void* fbt[BT]; };   /* state 0 unused, 1 live, 2 freed */
static bool on;
static size_t lo, hi, pg, slot, nslots, qcap;
static char* arena;                                           /* slot i: [data page][inaccessible page] */
static Meta* meta;
static uint32_t *reuse, *quar;                                /* slots back from quarantine; ring of freed slots */
static size_t next, nreuse, qhead, qlen;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static malloc_zone_t zone;
static malloc_introspection_t intro;
static malloc_zone_t* sys;                                    /* the system zone every other size and pointer goes to */
static bool in_arena(const void* p) { return on && (const char*)p >= arena && (const char*)p < arena + nslots * slot; }
static void* map_rw(size_t n) {
  void* p = mmap(nullptr, n, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (p == MAP_FAILED) die("GDYLD_HEAP_GUARD: mmap of the guard tables failed; bytes", (uint64_t)n);
  return p;
}
static void* alloc(size_t n, size_t al) {
  pthread_mutex_lock(&mu);
  size_t i = nreuse ? reuse[--nreuse] : next < nslots ? next++ : nslots;
  pthread_mutex_unlock(&mu);
  if (i == nslots) die("GDYLD_HEAP_GUARD: every guarded slot is live or in quarantine; slots", (uint64_t)nslots);
  char* base = arena + i * slot;
  if (mprotect(base, pg, PROT_READ | PROT_WRITE) != 0) die("GDYLD_HEAP_GUARD: mprotect failed; slot", (uint64_t)i);
  size_t r = n ? (n + 15) & ~(size_t)15 : 16;
  Meta& m = meta[i];
  m.size = (uint32_t)n; m.user = (uint64_t)(uintptr_t)(base + pg - r) & ~(uint64_t)(al - 1);
  memset(m.abt, 0, sizeof m.abt); memset(m.fbt, 0, sizeof m.fbt);
  backtrace(m.abt, BT);
  __atomic_store_n(&m.state, 1u, __ATOMIC_RELEASE);
  return (void*)(uintptr_t)m.user;
}
static void say(const char* s) { if (write(2, s, strlen(s)) < 0) {} }
static void bt_out(const char* what, void* const* f) {
  int n = 0; while (n < BT && f[n]) n++;
  say(what); backtrace_symbols_fd(f, n, 2);
}
[[noreturn]] static void misuse(const char* what, const void* p) {
  char b[200]; snprintf(b, sizeof b, "FATAL: GDYLD_HEAP_GUARD: %s: %p\n", what, p); say(b);
  void* f[BT + 1] = {}; backtrace(f, BT); bt_out("called from:\n", f);
  if (in_arena(p)) { const Meta& m = meta[((const char*)p - arena) / slot]; bt_out("block allocated at:\n", m.abt); if (m.state == 2) bt_out("block freed at:\n", m.fbt); }
  _exit(72);
}
static size_t live_index(const void* p) {
  size_t i = (size_t)((const char*)p - arena) / slot;
  const Meta& m = meta[i];
  if (m.user != (uint64_t)(uintptr_t)p) misuse("pointer inside a guarded slot that is not a block start", p);
  if (__atomic_load_n(&m.state, __ATOMIC_ACQUIRE) != 1) misuse("pointer to a guarded block that is already freed (double free or use after free)", p);
  return i;
}
static void release(void* p) {
  size_t i = live_index(p);
  Meta& m = meta[i];
  backtrace(m.fbt, BT);
  __atomic_store_n(&m.state, 2u, __ATOMIC_RELEASE);
  char* base = arena + i * slot;
  if (mmap(base, pg, PROT_NONE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0) == MAP_FAILED) die("GDYLD_HEAP_GUARD: page release failed; slot", (uint64_t)i);
  pthread_mutex_lock(&mu);
  if (qlen == qcap) { reuse[nreuse++] = quar[qhead]; qhead = (qhead + 1) % qcap; qlen--; }
  quar[(qhead + qlen) % qcap] = (uint32_t)i; qlen++;
  pthread_mutex_unlock(&mu);
}
static size_t z_size(malloc_zone_t*, const void* p) {        /* 0 for an interior pointer, as malloc_size wants */
  if (!in_arena(p)) return 0;
  const Meta& m = meta[(size_t)((const char*)p - arena) / slot];
  if (m.user != (uint64_t)(uintptr_t)p) return 0;
  return __atomic_load_n(&m.state, __ATOMIC_ACQUIRE) == 1 ? m.size : (misuse("size or free of a guarded block that is already freed", p), 0);
}
static void* z_malloc(malloc_zone_t*, size_t n) { return n >= lo && n <= hi ? alloc(n, 16) : malloc_zone_malloc(sys, n); }
static void* z_calloc(malloc_zone_t*, size_t c, size_t n) {
  size_t t; if (__builtin_mul_overflow(c, n, &t)) return nullptr;
  if (t < lo || t > hi) return malloc_zone_calloc(sys, c, n);
  void* p = alloc(t, 16); memset(p, 0, t); return p;
}
static void* z_valloc(malloc_zone_t*, size_t n) { return malloc_zone_valloc(sys, n); }
static malloc_zone_t* owner(void* p) { malloc_zone_t* o = malloc_zone_from_ptr(p); return o ? o : sys; }
static void z_free(malloc_zone_t*, void* p) {                 /* as the default zone it also gets other zones' pointers */
  if (!p) return;
  if (in_arena(p)) release(p); else malloc_zone_free(owner(p), p);
}
static void* z_realloc(malloc_zone_t*, void* p, size_t n) {
  if (!p) return z_malloc(nullptr, n);
  if (!in_arena(p)) return malloc_zone_realloc(owner(p), p, n);
  size_t old = meta[live_index(p)].size;
  void* q = z_malloc(nullptr, n ? n : 1);
  if (q) { memcpy(q, p, old < n ? old : n); release(p); }
  return q;
}
static void* z_memalign(malloc_zone_t*, size_t a, size_t n) {
  if (n >= lo && n <= hi && a && !(a & (a - 1)) && a <= pg) return alloc(n, a < 16 ? 16 : a);
  return malloc_zone_memalign(sys, a, n);
}
static void z_free_size(malloc_zone_t*, void* p, size_t) { z_free(nullptr, p); }
static void z_destroy(malloc_zone_t*) {}
static unsigned z_batch_malloc(malloc_zone_t*, size_t n, void** v, unsigned k) { return malloc_zone_batch_malloc(sys, n, v, k); }
static void z_batch_free(malloc_zone_t*, void** v, unsigned n) { for (unsigned i = 0; i < n; i++) z_free(nullptr, v[i]); }
static size_t z_pressure(malloc_zone_t*, size_t goal) { return malloc_zone_pressure_relief(sys, goal); }
static boolean_t z_claimed(malloc_zone_t*, void* p) { return in_arena(p); }
static kern_return_t i_enum(task_t, void*, unsigned, vm_address_t, memory_reader_t, vm_range_recorder_t) { return KERN_SUCCESS; }
static size_t i_good(malloc_zone_t*, size_t n) { return n; }
static boolean_t i_check(malloc_zone_t*) { return 1; }
static void i_print(malloc_zone_t*, boolean_t) {}
static void i_log(malloc_zone_t*, void*) {}
static void i_lock(malloc_zone_t*) { pthread_mutex_lock(&mu); }
static void i_unlock(malloc_zone_t*) { pthread_mutex_unlock(&mu); }
static void i_stats(malloc_zone_t*, malloc_statistics_t* s) { memset(s, 0, sizeof *s); }
static boolean_t i_locked(malloc_zone_t*) { return 0; }
static void i_reinit(malloc_zone_t*) { pthread_mutex_init(&mu, nullptr); }
/* the fault report's addition: which guarded block an address hits */
static void note(const void* a) {
  if (!in_arena(a)) return;
  size_t i = (size_t)((const char*)a - arena) / slot;
  const Meta& m = meta[i];
  bool guard = (const char*)a >= arena + i * slot + pg;
  static const char* const st[] = {"never used", "live", "freed"};
  char b[300];
  snprintf(b, sizeof b, "GDYLD_HEAP_GUARD: the fault address %p is %s of guarded slot %zu (%s): block %p, size %u, offset %+lld from the block\n",
           a, guard ? "in the inaccessible page after the data page (a write or read past the end)" : "in the data page", i,
           st[m.state < 3 ? m.state : 0], (void*)(uintptr_t)m.user, m.size, (long long)((const char*)a - (const char*)(uintptr_t)m.user));
  say(b);
  if (m.state) bt_out("block allocated at:\n", m.abt);
  if (m.state == 2) bt_out("block freed at:\n", m.fbt);
}
static malloc_zone_t* front_zone() {
  vm_address_t* zs = nullptr; unsigned nz = 0;
  return malloc_get_all_zones(mach_task_self(), nullptr, &zs, &nz) == KERN_SUCCESS && nz ? (malloc_zone_t*)zs[0] : nullptr;
}
static void init(const char* s) {
  if (!s || !*s) return;
  char mode[16] = "";
  int got = sscanf(s, "%zu-%zu,%15s", &lo, &hi, mode);
  if (got < 2 || lo > hi || hi > 3072 || (got == 3 && strcmp(mode, "host")))
    die_name("GDYLD_HEAP_GUARD wants lo-hi or lo-hi,host in bytes, hi at most 3072", s);
  bool host = got == 3;
  sys = host ? front_zone() : malloc_default_zone();
  if (!sys) die("GDYLD_HEAP_GUARD: no system zone to hand other sizes to", 0);
  malloc_zone_t* purge = host ? malloc_default_purgeable_zone() : nullptr;   /* made before the move, kept behind ours */
  pg = (size_t)getpagesize(); slot = 2 * pg; nslots = (size_t)1 << 22; qcap = (size_t)1 << 20;
  void* a = mmap((void*)(uintptr_t)0x200000000000ULL, nslots * slot, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (a == MAP_FAILED) die("GDYLD_HEAP_GUARD: arena reservation failed; bytes", (uint64_t)(nslots * slot));
  arena = (char*)a;
  meta = (Meta*)map_rw(nslots * sizeof(Meta)); reuse = (uint32_t*)map_rw(nslots * 4); quar = (uint32_t*)map_rw(qcap * 4);
  intro.enumerator = i_enum; intro.good_size = i_good; intro.check = i_check; intro.print = i_print; intro.log = i_log;
  intro.force_lock = i_lock; intro.force_unlock = i_unlock; intro.statistics = i_stats; intro.zone_locked = i_locked;
  intro.reinit_lock = i_reinit;
  zone.size = z_size; zone.malloc = z_malloc; zone.calloc = z_calloc; zone.valloc = z_valloc; zone.free = z_free;
  zone.realloc = z_realloc; zone.destroy = z_destroy; zone.zone_name = "GDYLD_HEAP_GUARD"; zone.batch_malloc = z_batch_malloc;
  zone.batch_free = z_batch_free; zone.introspect = &intro; zone.version = 10; zone.memalign = z_memalign;
  zone.free_definite_size = z_free_size; zone.pressure_relief = z_pressure; zone.claimed_address = z_claimed;
  on = true;
  malloc_zone_register(&zone);
  for (int t = 0; host && front_zone() != &zone; t++) {       /* unregister + register moves a zone to the back */
    if (t == 8) die("GDYLD_HEAP_GUARD host: the guard zone did not become the default zone; tries", (uint64_t)t);
    malloc_zone_unregister(sys); malloc_zone_register(sys);
    malloc_zone_unregister(purge); malloc_zone_register(purge);
  }
  fprintf(stderr, "gdyld: GDYLD_HEAP_GUARD %zu-%zu%s: %s blocks of that size are guarded (arena %p, %zu slots, quarantine %zu)\n",
          lo, hi, host ? ",host" : "", host ? "guest and host" : "guest", a, nslots, qcap);
  fflush(stderr);
}
static bool want(size_t n) { return on && n >= lo && n <= hi; }
}  // namespace gh
extern "C" void* gd_heap_malloc(size_t n) { return gh::want(n) ? gh::alloc(n, 16) : malloc(n); }
extern "C" void* gd_heap_calloc(size_t c, size_t n) {
  size_t t;
  return gh::on && !__builtin_mul_overflow(c, n, &t) && gh::want(t) ? gh::z_calloc(nullptr, c, n) : calloc(c, n);
}
extern "C" void* gd_heap_aligned_alloc(size_t a, size_t n) {
  return gh::want(n) && a && !(a & (a - 1)) && a <= gh::pg ? gh::alloc(n, a < 16 ? 16 : a) : aligned_alloc(a, n);
}
extern "C" void* gd_heap_zone_malloc(malloc_zone_t* z, size_t n) {
  return gh::want(n) && z == malloc_default_zone() ? gh::alloc(n, 16) : malloc_zone_malloc(z, n);
}
extern "C" void gd_heap_zone_free(malloc_zone_t* z, void* p) { if (gh::in_arena(p)) gh::release(p); else malloc_zone_free(z, p); }
extern "C" void* gd_heap_zone_realloc(malloc_zone_t* z, void* p, size_t n) {
  return gh::in_arena(p) ? gh::z_realloc(nullptr, p, n) : malloc_zone_realloc(z, p, n);
}

/* GDYLD_PROFILE=path[,hz] (a diagnostic runner option, unset by default): a sampler thread reads the instruction pointer
   of every running thread hz times a second (default 200): thread_suspend, thread_get_state, thread_resume, and nothing
   else while a thread is stopped. Every 4th tick it also records where each waiting thread waits: its stack's return
   addresses (read with vm_read_overwrite, so a bad frame pointer cannot fault), credited at dump time to the first frame
   outside libsystem and libdispatch (usually the import bridge Gen<&fn>::call, which names the blocking call). Every 10 s
   and at exit the counts go to path: the main thread's CPU, other threads' CPU, and the waits, grouped by image and
   symbol. Translated functions (symbols that carry a guest address) count as one group, "translated guest code", with
   the spread over the hottest of them; their names are never written. */
#include <ctype.h>
#include <sys/time.h>
#include <mach-o/dyld.h>
namespace gp {
enum : uint32_t { CAP = 1u << 20, GCAP = 1u << 14, FCAP = 1u << 16, NAMEW = 112, DEPTH = 8 };
struct Grp { char name[NAMEW]; uint64_t n; };
struct Tab { uint64_t* keys; uint32_t* cnt; int32_t* grp; uint64_t (*chain)[DEPTH]; uint64_t total, lost; };   /* grp: -1 until resolved */
static const char* path;
static unsigned hz = 200;
static uint64_t *fkeys, t0, ticks;
static uint32_t* fcnt;
static Tab tabs[4];                                           /* main thread CPU, other threads CPU, waits, CPU in libsystem by caller */
static uint64_t sys_lo[4], sys_hi[4]; static int nsys;        /* __TEXT of libsystem_kernel / libsystem_pthread / libsystem_platform */
struct Last { bool run; uint64_t rip; uint64_t ch[DEPTH]; };
static Last main_last;                                        /* the main thread at the latest sample */
static thread_act_t main_port;
static const void* self_base;                                 /* this image (runtime and translated code): not dyld image 0 under DYLD_INSERT_LIBRARIES */
static Grp* grps; static int32_t* gidx; static uint32_t ngrp;
static pthread_mutex_t dmu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t now_ms() { struct timeval tv; gettimeofday(&tv, nullptr); return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000; }
static void add(Tab& t, uint64_t key, const uint64_t* chain) {
  uint32_t h = (uint32_t)((key * 0x9E3779B97F4A7C15ULL) >> 44);
  t.total++;
  for (uint32_t probe = 0; probe < 64; probe++, h = (h + 1) & (CAP - 1)) {
    if (t.keys[h] == key) { t.cnt[h]++; return; }
    if (!t.keys[h]) { t.keys[h] = key; t.cnt[h] = 1; if (chain) memcpy(t.chain[h], chain, sizeof t.chain[h]); return; }
  }
  t.lost++;
}
static uint64_t peek(uint64_t a) {                            /* 8 bytes of our own memory, 0 if unreadable */
  uint64_t v = 0; vm_size_t got = 0;
  if (!a || (a & 7) || vm_read_overwrite(mach_task_self(), (vm_address_t)a, 8, (vm_address_t)&v, &got) != KERN_SUCCESS || got != 8) return 0;
  return v;
}
static bool hexrun(const char* s) { int r = 0; for (; s && *s; s++) { r = isxdigit((unsigned char)*s) ? r + 1 : 0; if (r >= 8) return true; } return false; }
static int32_t group(const char* name) {                     /* name -> group index, made on first use */
  uint32_t h = 2166136261u; for (const char* p = name; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
  for (uint32_t i = h & (GCAP - 1);; i = (i + 1) & (GCAP - 1)) {
    if (gidx[i] < 0) {
      if (ngrp + 1 >= GCAP / 2) return 0;                     /* group 0 is the overflow group */
      gidx[i] = (int32_t)ngrp; snprintf(grps[ngrp].name, NAMEW, "%s", name); return (int32_t)ngrp++;
    }
    if (!strcmp(grps[gidx[i]].name, name)) return gidx[i];
  }
}
static void fadd(uint64_t fn, uint32_t n) {                   /* per translated function, for the spread only */
  uint32_t h = (uint32_t)((fn * 0x9E3779B97F4A7C15ULL) >> 48);
  for (uint32_t probe = 0; probe < 64; probe++, h = (h + 1) & (FCAP - 1)) {
    if (fkeys[h] == fn) { fcnt[h] += n; return; }
    if (!fkeys[h]) { fkeys[h] = fn; fcnt[h] = n; return; }
  }
}
static int32_t resolve(uint64_t pc) {
  Dl_info di; char b[NAMEW];
  if (!dladdr((void*)(uintptr_t)pc, &di) || !di.dli_fname) return group("(no image)");
  const char* img = strrchr(di.dli_fname, '/'); img = img ? img + 1 : di.dli_fname;
  if ((const void*)di.dli_fbase == self_base && (!di.dli_sname || hexrun(di.dli_sname)))
    return group("translated guest code");
  snprintf(b, sizeof b, "%s: %s", img, di.dli_sname ? di.dli_sname : "?");
  return group(b);
}
static bool system_image(const char* img) {
  return !strncmp(img, "libsystem_", 10) || !strcmp(img, "libdispatch.dylib") || !strcmp(img, "libc++.1.dylib") ||
         !strcmp(img, "libc++abi.dylib") || !strcmp(img, "libdyld.dylib");
}
static int32_t wait_resolve(const uint64_t* ch, const char* pre) {   /* return addresses -> the first frame outside libsystem */
  char b[NAMEW]; Dl_info di;
  for (uint32_t k = 0; k < DEPTH && ch[k]; k++) {
    if (!dladdr((void*)(uintptr_t)(ch[k] - 1), &di) || !di.dli_fname) continue;
    const char* img = strrchr(di.dli_fname, '/'); img = img ? img + 1 : di.dli_fname;
    if (system_image(img)) continue;
    if ((const void*)di.dli_fbase == self_base && (!di.dli_sname || hexrun(di.dli_sname)))
      { snprintf(b, sizeof b, "%s in translated guest code", pre); return group(b); }
    snprintf(b, sizeof b, "%s %s: %s", pre, img, di.dli_sname ? di.dli_sname : "?");
    return group(b);
  }
  if (ch[0] && dladdr((void*)(uintptr_t)(ch[0] - 1), &di) && di.dli_sname) { snprintf(b, sizeof b, "%s (system frames only) %s", pre, di.dli_sname); return group(b); }
  snprintf(b, sizeof b, "%s (no frames)", pre); return group(b);
}
static void section(FILE* f, Tab& t, const char* title, const char* pre) {   /* pre: null for CPU samples, else a chain label */
  bool waits = pre != nullptr;
  for (uint32_t i = 0; i < ngrp; i++) grps[i].n = 0;
  memset(fcnt, 0, FCAP * sizeof *fcnt); memset(fkeys, 0, FCAP * sizeof *fkeys);
  for (uint32_t h = 0; h < CAP; h++) {
    if (!t.keys[h]) continue;
    if (t.grp[h] < 0) t.grp[h] = waits ? wait_resolve(t.chain[h], pre) : resolve(t.keys[h]);
    grps[t.grp[h]].n += t.cnt[h];
    if (!waits && !strcmp(grps[t.grp[h]].name, "translated guest code")) {
      Dl_info di; if (dladdr((void*)(uintptr_t)t.keys[h], &di)) fadd((uint64_t)(uintptr_t)di.dli_saddr, t.cnt[h]);
    }
  }
  static uint32_t ord[GCAP / 2]; uint32_t m = 0;
  for (uint32_t i = 0; i < ngrp; i++) if (grps[i].n) ord[m++] = i;
  for (uint32_t i = 1; i < m; i++) for (uint32_t j = i; j > 0 && grps[ord[j]].n > grps[ord[j - 1]].n; j--) { uint32_t s = ord[j]; ord[j] = ord[j - 1]; ord[j - 1] = s; }
  uint32_t top[10] = {}; uint32_t nf = 0;                     /* the ten hottest translated functions' counts */
  for (uint32_t h = 0; h < FCAP; h++) {
    if (!fkeys[h] || !fcnt[h]) continue;
    nf++;
    for (int k = 0; k < 10; k++) if (fcnt[h] > top[k]) { memmove(&top[k + 1], &top[k], (9 - k) * sizeof *top); top[k] = fcnt[h]; break; }
  }
  double tot = t.total ? (double)t.total : 1.0;
  fprintf(f, "\n== %s: %llu samples (%llu not counted: table full)\n", title, (unsigned long long)t.total, (unsigned long long)t.lost);
  for (uint32_t i = 0; i < m && i < 45; i++) {
    fprintf(f, "%6.2f%%  %s", 100.0 * grps[ord[i]].n / tot, grps[ord[i]].name);
    if (!strcmp(grps[ord[i]].name, "translated guest code")) {
      fprintf(f, "  (%u functions hit; the hottest ten:", nf);
      for (int k = 0; k < 10 && top[k]; k++) fprintf(f, " %.2f%%", 100.0 * top[k] / tot);
      fprintf(f, ")");
    }
    fprintf(f, "\n");
  }
}
static void dump() {
  pthread_mutex_lock(&dmu);
  char tmp[PATH_MAX]; snprintf(tmp, sizeof tmp, "%s.tmp", path);
  if (FILE* f = fopen(tmp, "w")) {
    fprintf(f, "GDYLD_PROFILE: %.1f s, %llu ticks at %u Hz (waits every 4th tick)\n", (now_ms() - t0) / 1000.0, (unsigned long long)ticks, hz);
    Last ml = main_last;
    if (ml.run) fprintf(f, "\nmain thread at the latest sample: running in %s\n", grps[resolve(ml.rip)].name);
    else {
      fprintf(f, "\nmain thread at the latest sample: waiting; frames:");
      for (uint32_t k = 0; k < DEPTH && ml.ch[k]; k++) fprintf(f, "  [%s]", grps[resolve(ml.ch[k] - 1)].name);
      fprintf(f, "\n");
    }
    section(f, tabs[0], "main thread, running", nullptr);
    section(f, tabs[1], "other threads, running", nullptr);
    section(f, tabs[3], "running inside libsystem (locks, yields, syscalls), by first caller outside it", "in libsystem, called from");
    section(f, tabs[2], "waiting threads (all), by wait site", "wait:");
    fclose(f);
    rename(tmp, path);
  }
  pthread_mutex_unlock(&dmu);
}
static void sample(thread_act_t th, bool waits) {
  thread_basic_info_data_t bi; mach_msg_type_number_t bc = THREAD_BASIC_INFO_COUNT;
  if (thread_info(th, THREAD_BASIC_INFO, (thread_info_t)&bi, &bc) != KERN_SUCCESS || (bi.flags & TH_FLAGS_IDLE)) return;
  bool run = bi.run_state == TH_STATE_RUNNING;
  if (!run && !(waits && (bi.run_state == TH_STATE_WAITING || bi.run_state == TH_STATE_UNINTERRUPTIBLE))) return;
  if (thread_suspend(th) != KERN_SUCCESS) return;
  x86_thread_state64_t st; mach_msg_type_number_t sc = x86_THREAD_STATE64_COUNT;
  bool ok = thread_get_state(th, x86_THREAD_STATE64, (thread_state_t)&st, &sc) == KERN_SUCCESS;
  uint64_t ch[DEPTH] = {}, key = 0;
  bool in_sys = false;
  for (int i = 0; ok && run && i < nsys; i++) in_sys |= st.__rip >= sys_lo[i] && st.__rip < sys_hi[i];
  if (ok && (!run || in_sys || th == main_port)) {            /* [rsp]: a leaf stub's return; then the rbp chain */
    ch[0] = peek(st.__rsp);
    uint64_t bp = st.__rbp;
    for (uint32_t k = 1; k < DEPTH && bp; k++) {
      ch[k] = peek(bp + 8);
      uint64_t up = peek(bp);
      if (!ch[k] || up <= bp) break;
      bp = up;
    }
    for (uint32_t k = 0; k < DEPTH; k++) key = (key ^ ch[k]) * 0x100000001B3ULL;
  }
  thread_resume(th);
  if (!ok) return;
  if (th == main_port) { Last l = {run, st.__rip, {}}; memcpy(l.ch, ch, sizeof ch); main_last = l; }
  if (run) add(tabs[th == main_port ? 0 : 1], st.__rip, nullptr);
  if (run && in_sys) add(tabs[3], key ? key : 1, ch);
  if (!run) add(tabs[2], key ? key : 1, ch);
}
static void* sampler(void*) {
  thread_act_t self = mach_thread_self();
  uint64_t next = now_ms() + 10000;
  for (;;) {
    thread_act_array_t th; mach_msg_type_number_t n;
    if (task_threads(mach_task_self(), &th, &n) == KERN_SUCCESS) {
      for (mach_msg_type_number_t i = 0; i < n; i++) {
        if (th[i] != self) sample(th[i], ticks % 4 == 0);
        mach_port_deallocate(mach_task_self(), th[i]);
      }
      vm_deallocate(mach_task_self(), (vm_address_t)th, n * sizeof(thread_act_t));
    }
    ticks++;
    usleep(1000000 / hz);
    if (now_ms() >= next) { dump(); next += 10000; }
  }
  return nullptr;
}
static void at_exit() { if (path) dump(); }
static Tab table(bool chains) {
  Tab t = {};
  t.keys = (uint64_t*)gh::map_rw(CAP * 8); t.cnt = (uint32_t*)gh::map_rw(CAP * 4); t.grp = (int32_t*)gh::map_rw(CAP * 4);
  for (uint32_t i = 0; i < CAP; i++) t.grp[i] = -1;
  if (chains) t.chain = (uint64_t (*)[DEPTH])gh::map_rw((size_t)CAP * DEPTH * 8);
  return t;
}
static void init(const char* s) {
  if (!s || !*s) return;
  static char p[PATH_MAX]; snprintf(p, sizeof p, "%s", s);
  if (char* c = strrchr(p, ',')) { *c = 0; hz = (unsigned)atoi(c + 1); if (hz < 1 || hz > 2000) die_name("GDYLD_PROFILE wants path[,hz] with hz 1..2000", s); }
  path = p; t0 = now_ms();
  main_port = pthread_mach_thread_np(pthread_self());         /* init runs on the main thread */
  Dl_info me; if (dladdr((const void*)&init, &me)) self_base = me.dli_fbase;
  if (!self_base) die("GDYLD_PROFILE: cannot find the runtime's own image", 0);
  tabs[0] = table(false); tabs[1] = table(false); tabs[2] = table(true); tabs[3] = table(true);
  for (uint32_t i = 0; i < _dyld_image_count() && nsys < 4; i++) {   /* the system images whose running samples get callers */
    const char* nm = _dyld_get_image_name(i);
    if (!nm || !(strstr(nm, "/libsystem_kernel.dylib") || strstr(nm, "/libsystem_pthread.dylib") || strstr(nm, "/libsystem_platform.dylib"))) continue;
    const mach_header_64* h = (const mach_header_64*)_dyld_get_image_header(i);
    const load_command* lc = (const load_command*)(h + 1);
    for (uint32_t c = 0; c < h->ncmds; c++, lc = (const load_command*)((const char*)lc + lc->cmdsize)) {
      const segment_command_64* sg = (const segment_command_64*)lc;
      if (lc->cmd == LC_SEGMENT_64 && !strcmp(sg->segname, "__TEXT")) {
        sys_lo[nsys] = sg->vmaddr + (uint64_t)_dyld_get_image_vmaddr_slide(i); sys_hi[nsys] = sys_lo[nsys] + sg->vmsize; nsys++; break;
      }
    }
  }
  fkeys = (uint64_t*)gh::map_rw(FCAP * 8); fcnt = (uint32_t*)gh::map_rw(FCAP * 4);
  grps = (Grp*)gh::map_rw(GCAP / 2 * sizeof(Grp)); gidx = (int32_t*)gh::map_rw(GCAP * 4);
  for (uint32_t i = 0; i < GCAP; i++) gidx[i] = -1;
  group("(overflow: too many groups)");
  pthread_t t;
  if (pthread_create(&t, nullptr, sampler, nullptr) != 0) die("GDYLD_PROFILE: sampler thread failed", 0);
  pthread_detach(t);
  atexit(at_exit);
  fprintf(stderr, "gdyld: GDYLD_PROFILE %s at %u Hz\n", path, hz); fflush(stderr);
}
}  // namespace gp

static void crash_trace(int s, siginfo_t* si, void* uc);
/* host native code (the host Swift runtime, SwiftUI, Combine, ...) may call a raw guest function pointer: a Swift closure
   stored in a guest struct, a metadata accessor read from guest data, a witness thunk. The guest image is not executable,
   so that call faults on the execute. The fault handler runs the guest function through the same host->guest entry the
   typed wrappers use, with the x86-64 Swift/System V argument registers mapped to the AAPCS64-Swift guest registers
   (r13 self -> x20, r12 error -> x21, r14 async -> x22, rax indirect result -> x8, stack arguments copied as a block), then
   resumes the host caller with the guest result registers (x0/x1 -> rax/rdx, v0-v3 -> xmm0-3). */
struct HCallState { uint64_t gpr[10]; uint64_t stack_args; unsigned char xmm[8][16]; uint64_t out_rax, out_rdx, out_rcx, out_r8; unsigned char out_xmm[4][16]; void* ret; };
struct GdFnEnt { uint64_t a; gfn f; };
static __thread GdFnEnt gd_fn_cache[256];                     /* guest fn address -> translated function (image is immutable): skips the double binary search per trap */
static gfn gd_guest_fn(uint64_t a) {
  GdFnEnt& e = gd_fn_cache[(uint32_t)((a >> 4) ^ (a >> 20)) & 255];
  if (__builtin_expect(e.a == a, 1)) return e.f;
  gfn f = nullptr;
  for (int k = 0; k < NIMG; k++) if (a - IMG[k].lo < IMG[k].size) { f = IMG[k].lookup(a - IMG[k].slide); break; }
  if (f) { e.a = a; e.f = f; }
  return f;
}
static void gd_hcall_run(uint64_t g, gfn gf, HCallState* h) {
  if (__builtin_expect(gd_dbg_hdump, 0)) {
    int idx = g == 0x2429bace0ULL ? 0 : g == 0x2429ba31cULL ? 1 : g == 0x242760d78ULL ? 2 : g == 0x242760dd0ULL ? 3 : -1;
    static int cnt[4];
    if (idx >= 0 && cnt[idx] < 3) {
      cnt[idx]++;
      uint64_t x22 = h->gpr[9], q[10] = {0};
      if (x22 > 4096) memcpy(q, (const void*)(uintptr_t)x22, sizeof q);
      char b[1024]; int n = snprintf(b, sizeof b, "gd: HDUMP idx=%d g=%#llx x22=%#llx q=%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx\n",
          idx, (unsigned long long)g, (unsigned long long)x22, (unsigned long long)q[0], (unsigned long long)q[1], (unsigned long long)q[2], (unsigned long long)q[3], (unsigned long long)q[4], (unsigned long long)q[5], (unsigned long long)q[6], (unsigned long long)q[7], (unsigned long long)q[8], (unsigned long long)q[9]);
      if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; }
      if (idx == 2 || idx == 3) {
        uint64_t obj = q[4], o[4] = {0}, m[12] = {0};
        if (obj > 4096) memcpy(o, (const void*)(uintptr_t)obj, sizeof o);
        uint64_t meta = o[0];
        if (meta > 4096) memcpy(m, (const void*)(uintptr_t)meta, sizeof m);
        n = snprintf(b, sizeof b, "gd: HDUMP obj=%#llx o=%#llx,%#llx,%#llx,%#llx meta=%#llx m=%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx\n",
            (unsigned long long)obj, (unsigned long long)o[0], (unsigned long long)o[1], (unsigned long long)o[2], (unsigned long long)o[3],
            (unsigned long long)meta, (unsigned long long)m[0], (unsigned long long)m[1], (unsigned long long)m[2], (unsigned long long)m[3], (unsigned long long)m[4], (unsigned long long)m[5], (unsigned long long)m[6], (unsigned long long)m[7], (unsigned long long)m[8], (unsigned long long)m[9], (unsigned long long)m[10], (unsigned long long)m[11]);
        if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; }
        struct TNH { const char* p; size_t n; };
        typedef TNH (*TNF)(const void*, bool) GSW_SWIFTCC;
        static TNF tn; if (!tn) tn = (TNF)(uintptr_t)dlsym(RTLD_DEFAULT, "swift_getTypeName");
        if (tn && meta > 4096 && in_guest(meta)) {
          TNH r = tn((const void*)(uintptr_t)meta, true);
          if (r.p && r.n > 0 && r.n < 300) { char t[360]; int k = snprintf(t, sizeof t, "gd: HDUMP typename=%.*s\n", (int)r.n, r.p); if (k > 0) { ssize_t w = write(2, t, (size_t)k); (void)w; } }
        }
        uint64_t vt[8] = {0}; if (meta > 4096) go::read_mem(meta + 0x100, vt, sizeof vt);
        uint64_t a3 = q[3], o3[4] = {0}, m3[4] = {0};
        if (a3 > 4096) { go::read_mem(a3, o3, sizeof o3); if (o3[0] > 4096) go::read_mem(o3[0], m3, sizeof m3); }
        n = snprintf(b, sizeof b, "gd: HDUMP vt=%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx a3=%#llx o3=%#llx,%#llx,%#llx,%#llx m3=%#llx,%#llx,%#llx,%#llx\n",
            (unsigned long long)vt[0], (unsigned long long)vt[1], (unsigned long long)vt[2], (unsigned long long)vt[3], (unsigned long long)vt[4], (unsigned long long)vt[5], (unsigned long long)vt[6], (unsigned long long)vt[7],
            (unsigned long long)a3, (unsigned long long)o3[0], (unsigned long long)o3[1], (unsigned long long)o3[2], (unsigned long long)o3[3],
            (unsigned long long)m3[0], (unsigned long long)m3[1], (unsigned long long)m3[2], (unsigned long long)m3[3]);
        if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; }
        if (tn && o3[0] > 4096 && in_guest(o3[0])) {
          TNH r = tn((const void*)(uintptr_t)o3[0], true);
          if (r.p && r.n > 0 && r.n < 300) { char t[360]; int k = snprintf(t, sizeof t, "gd: HDUMP a3typename=%.*s\n", (int)r.n, r.p); if (k > 0) { ssize_t w = write(2, t, (size_t)k); (void)w; } }
        }
        uint64_t slen = q[2] & 0xffffffffffffULL; char sb[80]; int sn = 0;
        if (slen > 0 && slen <= 64 && a3 > 4096) {
          unsigned char raw[64] = {0}; if (go::read_mem(a3 + 0x20, raw, (size_t)slen)) {
            sn = snprintf(sb, sizeof sb, "gd: HSTR len=%llu [", (unsigned long long)slen);
            for (uint64_t i = 0; i < slen && sn < (int)sizeof sb - 4; i++) sb[sn++] = (raw[i] >= 32 && raw[i] < 127) ? (char)raw[i] : '.';
            sb[sn++] = ']'; sb[sn++] = '\n';
          }
        }
        if (sn > 0) { ssize_t w = write(2, sb, (size_t)sn); (void)w; }
        uint64_t af[30] = {0};
        for (int i = 0; i < 30; i++) { static const uint16_t off[30] = {0x2b0,0x2c8,0x2d0,0x2d8,0x2e0,0x2e8,0x2f0,0x2f8,0x310,0x318,0x320,0x328,0x330,0x338,0x340,0x348,0x350,0x358,0x360,0x368,0x370,0x378,0x380,0x388,0x390,0x398,0x3a0,0x3a8,0x3b0,0x3b8}; go::read_mem(x22 + off[i], &af[i], 8); }
        n = snprintf(b, sizeof b, "gd: HFRAME 2b0=%#llx 2c8=%#llx 2e0=%#llx 2e8=%#llx 2f0=%#llx 2f8=%#llx 318=%#llx 330=%#llx 338=%#llx 348=%#llx 350=%#llx 358=%#llx 360=%#llx 368=%#llx 370=%#llx 378=%#llx 380=%#llx 388=%#llx 390=%#llx 398=%#llx 3a0=%#llx 3a8=%#llx 3b0=%#llx 3b8=%#llx\n",
            (unsigned long long)af[0],(unsigned long long)af[1],(unsigned long long)af[4],(unsigned long long)af[5],(unsigned long long)af[6],(unsigned long long)af[7],(unsigned long long)af[9],(unsigned long long)af[12],(unsigned long long)af[13],(unsigned long long)af[15],(unsigned long long)af[16],(unsigned long long)af[17],(unsigned long long)af[18],(unsigned long long)af[19],(unsigned long long)af[20],(unsigned long long)af[21],(unsigned long long)af[22],(unsigned long long)af[23],(unsigned long long)af[24],(unsigned long long)af[25],(unsigned long long)af[26],(unsigned long long)af[27],(unsigned long long)af[28],(unsigned long long)af[29]);
        if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; }
      }
    }
  }
  if (__builtin_expect(gd_dbg_hcall_log, 0)) {
    Dl_info di; dladdr(h->ret, &di);
    char b[320]; int n = snprintf(b, sizeof b, "gdyld: hcall guest=%#llx x0=%#llx x1=%#llx x2=%#llx x3=%#llx x8=%#llx self=%#llx async=%#llx caller=%s+%#llx\n", (unsigned long long)g, (unsigned long long)h->gpr[0], (unsigned long long)h->gpr[1], (unsigned long long)h->gpr[2], (unsigned long long)h->gpr[3], (unsigned long long)h->gpr[6], (unsigned long long)h->gpr[7], (unsigned long long)h->gpr[9], di.dli_sname ? di.dli_sname : (di.dli_fname ? di.dli_fname : "?"), (unsigned long long)((uint64_t)(uintptr_t)h->ret - (di.dli_sname ? (uint64_t)(uintptr_t)di.dli_saddr : (uint64_t)(uintptr_t)di.dli_fbase)));
    if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; }
    if (gd_last_import >= 0) { char b2[256]; int n2 = snprintf(b2, sizeof b2, "gdyld: hcall prev import=%s\n", ENT[gd_last_import].name); if (n2 > 0) { ssize_t w = write(2, b2, (size_t)n2); (void)w; } }
  }
  if (!gf) die("host called a guest address that is not a function", g);
  CPU nc;
  uint64_t sret = h->gpr[6], stk = h->stack_args;
  gd::enter_guest_w(nc, (void*)(uintptr_t)sret, g, [&](gd::Wr& w) {
    nc.X[0] = h->gpr[0]; nc.X[1] = h->gpr[1]; nc.X[2] = h->gpr[2]; nc.X[3] = h->gpr[3]; nc.X[4] = h->gpr[4]; nc.X[5] = h->gpr[5];
    nc.X[20] = h->gpr[7]; nc.X[21] = h->gpr[8]; nc.X[22] = h->gpr[9];
    for (int i = 0; i < 8; i++) memcpy(&nc.V[i], h->xmm[i], 16);
    uint64_t a = gd::wr_stk(w, 128, 16);
    memcpy((void*)(uintptr_t)a, (const void*)(uintptr_t)stk, 128);
  }, gf);
  h->out_rax = nc.X[0]; h->out_rdx = nc.X[1]; h->out_rcx = nc.X[2]; h->out_r8 = nc.X[3];
  for (int i = 0; i < 4; i++) memcpy(h->out_xmm[i], &nc.V[i], 16);
}
struct GdPopEnt { uintptr_t ret; uint8_t pop; };
static __thread GdPopEnt gd_pop_cache[512];
static int gd_hcall_ret_pop(void* ret) {                     /* swiftasynccall / swifttailcc callees return with `ret 8` (pop return address plus one 8-byte slot) */
  uintptr_t r = (uintptr_t)ret;
  uint32_t h = (uint32_t)((r >> 3) ^ (r >> 12)) & 511;
  if (__builtin_expect(gd_pop_cache[h].ret == r, 1)) return gd_pop_cache[h].pop;
  int pop = 8;
  int aok = 0, acode = 0; Dl_info di;
  acls_classify((uint64_t)r, &aok, &di, &acode);            /* memoized once per call site (was a raw dladdr per host->guest call) */
  if (aok) {
    if (di.dli_saddr == (const void*)(uintptr_t)&gd_host_async_resume_call) pop = 16;
    else if (di.dli_sname) {
      for (int i = 0; i < GSW_NASWB; i++) if (di.dli_saddr == GSW_ASWB[i]) { pop = 16; break; }
      if (pop == 8) {
        const char* sn = di.dli_sname;
        if (strstr(sn, "runJobInEstablishedExecutorContext") || strstr(sn, "swift_job_run") || strstr(sn, "swift_task_switch")) pop = 16;
      }
    }
  }
  gd_pop_cache[h].ret = r; gd_pop_cache[h].pop = (uint8_t)pop;
  return pop;
}
/* Host code tail-calling guest continuations (Swift concurrency actor hops, async loops) nests signal frames because the
   guest image is not executable. Give every host thread that takes such a fault a large alternate signal stack so long
   synchronous chains do not exhaust the (often 512 KiB) dispatch worker stack. Installed lazily from the handler; nested
   signals are delivered there once the outer frame has set it up. */
static __thread void* gd_alt_base;
static __thread bool gd_alt_ok;                               /* checked on every signal: was a sigaltstack() syscall per fault */
static void gd_altstack_ensure() {
  stack_t cur;
  if (sigaltstack(nullptr, &cur) == 0 && !(cur.ss_flags & SS_DISABLE)) { gd_alt_ok = true; return; }
  if (gd_alt_base) { gd_alt_ok = true; return; }
  const size_t sz = 64ULL << 20, pg = (size_t)getpagesize(), top_pad = 0x20000;
  /* Keep extra pages mapped above the logical top (ss_sp + ss_size). sendsig builds the frame from the top
     using the thread's current xstate mcontext size (AVX: 0x408). If code run inside the handler upgrades the
     thread to AVX512 (libsystem vector memcpy etc.), sigreturn copyins the larger AVX512 mcontext (0xa48) from
     the same frame address, reading past ss_sp + ss_size; without mapped pages there it fails with EFAULT and
     _sigtramp hits ud2 (SIGILL). The bytes past the original mcontext are unused upper-ZMM state; zero is fine. */
  void* b = mmap(nullptr, sz + pg + top_pad, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (b == MAP_FAILED) return;
  if (mprotect(b, pg, PROT_NONE) != 0) { munmap(b, sz + pg + top_pad); return; }
  stack_t ss; memset(&ss, 0, sizeof ss); ss.ss_sp = (char*)b + pg; ss.ss_size = sz;
  if (sigaltstack(&ss, nullptr) != 0) { munmap(b, sz + pg + top_pad); return; }
  gd_alt_base = b; gd_alt_ok = true;
}
static void gd_hcall_handler(int s, siginfo_t* si, void* ucv) {
  if (__builtin_expect(!gd_alt_ok, 0)) gd_altstack_ensure();
  ucontext_t* u = (ucontext_t*)ucv;
  uint64_t a = (uint64_t)(uintptr_t)(si ? si->si_addr : nullptr);
  if (__builtin_expect(gd_dbg_sig_log, 0)) {
    char b[160], *p = b;
    auto hx = [&](uint64_t v) { *p++ = ' '; *p++ = '0'; *p++ = 'x'; bool z = true; for (int i = 60; i >= 0; i -= 4) { int d = (int)((v >> i) & 15); if (!d && z && i) continue; z = false; *p++ = (char)(d < 10 ? '0' + d : 'a' + d - 10); } };
    const char* t = "gdyld: sig="; while (*t) *p++ = *t++;
    hx((uint64_t)s); *p++ = ' '; t = "addr="; while (*t) *p++ = *t++; hx(a);
    *p++ = ' '; t = "in="; while (*t) *p++ = *t++; hx((uint64_t)(a && in_guest(a)));
    *p++ = ' '; t = "fs="; while (*t) *p++ = *t++; hx((uint64_t)(a && in_guest(a) && guest_fn_start(a)));
    *p++ = ' '; t = "u="; while (*t) *p++ = *t++; hx((uint64_t)(uintptr_t)u); *p++ = '\n';
    ssize_t w = write(2, b, (size_t)(p - b)); (void)w;
  }
  gfn gf = (a && u) ? gd_guest_fn(a) : nullptr;              /* resolved once with a TLS cache: was guest_fn_start() here + binary search again in dispatch() */
  if (gf) {
    HCallState hs;
    auto& ss = u->uc_mcontext->__ss; auto& fs = u->uc_mcontext->__fs;
    hs.gpr[0] = ss.__rdi; hs.gpr[1] = ss.__rsi; hs.gpr[2] = ss.__rdx; hs.gpr[3] = ss.__rcx; hs.gpr[4] = ss.__r8; hs.gpr[5] = ss.__r9;
    hs.gpr[6] = ss.__rax; hs.gpr[7] = ss.__r13; hs.gpr[8] = ss.__r12; hs.gpr[9] = ss.__r14;
    uint64_t host_rsp = ss.__rsp;
    hs.ret = *(void**)(uintptr_t)host_rsp;
    hs.stack_args = host_rsp + 8;
    memcpy(hs.xmm[0], fs.__fpu_xmm0.__xmm_reg, 16); memcpy(hs.xmm[1], fs.__fpu_xmm1.__xmm_reg, 16);
    memcpy(hs.xmm[2], fs.__fpu_xmm2.__xmm_reg, 16); memcpy(hs.xmm[3], fs.__fpu_xmm3.__xmm_reg, 16);
    memcpy(hs.xmm[4], fs.__fpu_xmm4.__xmm_reg, 16); memcpy(hs.xmm[5], fs.__fpu_xmm5.__xmm_reg, 16);
    memcpy(hs.xmm[6], fs.__fpu_xmm6.__xmm_reg, 16); memcpy(hs.xmm[7], fs.__fpu_xmm7.__xmm_reg, 16);
    gd_watch_check("hcall-enter");
    gd_hcall_run(a, gf, &hs);
    gd_watch_check("hcall-exit");
    if (__builtin_expect(gd_dbg_hcall_log, 0)) { char b[192]; int n = snprintf(b, sizeof b, "gdyld: hcall done ret=%p rsp=%#llx pop=%d\n", hs.ret, (unsigned long long)host_rsp, gd_hcall_ret_pop(hs.ret)); if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; } }
    ss.__rax = hs.out_rax; ss.__rdx = hs.out_rdx; ss.__rcx = hs.out_rcx; ss.__r8 = hs.out_r8;
    memcpy(fs.__fpu_xmm0.__xmm_reg, hs.out_xmm[0], 16); memcpy(fs.__fpu_xmm1.__xmm_reg, hs.out_xmm[1], 16);
    memcpy(fs.__fpu_xmm2.__xmm_reg, hs.out_xmm[2], 16); memcpy(fs.__fpu_xmm3.__xmm_reg, hs.out_xmm[3], 16);
    ss.__rip = *(uint64_t*)(uintptr_t)host_rsp;
    ss.__rsp = host_rsp + (uint64_t)gd_hcall_ret_pop(hs.ret);
    return;
  }
  crash_trace(s, si, ucv);
}
static void crash_trace(int s, siginfo_t* si, void* uc) {     /* GDYLD_CRASH_TRACE=1: host backtrace of a fault, then die */
  static volatile int gd_crashing;
  if (__sync_lock_test_and_set(&gd_crashing, 1)) { if (getenv("GDYLD_CRASH_TYPE")) _exit(99); while (1) sleep(10); }
  void* f[64]; int n = backtrace(f, 64);
  const ucontext_t* u = (const ucontext_t*)uc;
  char m[320]; int k = snprintf(m, sizeof m, "FATAL: th=%p signal %d at %p (rip %p rsp %p rdi %p rsi %p rax %p rcx %p rdx %p r8 %p), host backtrace:\n", (void*)pthread_self(), s, si ? si->si_addr : nullptr,
                                u ? (void*)u->uc_mcontext->__ss.__rip : nullptr, u ? (void*)u->uc_mcontext->__ss.__rsp : nullptr,
                                u ? (void*)u->uc_mcontext->__ss.__rdi : nullptr, u ? (void*)u->uc_mcontext->__ss.__rsi : nullptr,
                                u ? (void*)u->uc_mcontext->__ss.__rax : nullptr, u ? (void*)u->uc_mcontext->__ss.__rcx : nullptr,
                                u ? (void*)u->uc_mcontext->__ss.__rdx : nullptr, u ? (void*)u->uc_mcontext->__ss.__r8 : nullptr);
  if (write(2, m, (size_t)k) < 0) {}
  if (u) {
    auto& s2 = u->uc_mcontext->__ss;
    fprintf(stderr, "gdyld: D_regs rip=%#llx rsp=%#llx rbp=%#llx rbx=%#llx r12=%#llx r13=%#llx r14=%#llx r15=%#llx rax=%#llx rcx=%#llx rdx=%#llx rdi=%#llx rsi=%#llx r8=%#llx r9=%#llx r10=%#llx r11=%#llx rflags=%#llx\n",
            (unsigned long long)s2.__rip, (unsigned long long)s2.__rsp, (unsigned long long)s2.__rbp, (unsigned long long)s2.__rbx,
            (unsigned long long)s2.__r12, (unsigned long long)s2.__r13, (unsigned long long)s2.__r14, (unsigned long long)s2.__r15,
            (unsigned long long)s2.__rax, (unsigned long long)s2.__rcx, (unsigned long long)s2.__rdx, (unsigned long long)s2.__rdi,
            (unsigned long long)s2.__rsi, (unsigned long long)s2.__r8, (unsigned long long)s2.__r9, (unsigned long long)s2.__r10,
            (unsigned long long)s2.__r11, (unsigned long long)s2.__rflags);
  }
  backtrace_symbols_fd(f, n, 2);
  if (u && getenv("GDYLD_CRASH_DUMP")) {
    auto& s2 = u->uc_mcontext->__ss;
    Dl_info rdi{}; dladdr((void*)(uintptr_t)s2.__rip, &rdi);
    fprintf(stderr, "gdyld: CRASH sym=%s+%#llx lib=%s base=%p\n", rdi.dli_sname ? rdi.dli_sname : "?", rdi.dli_sname ? (unsigned long long)(s2.__rip - (uint64_t)(uintptr_t)rdi.dli_saddr) : 0ULL, rdi.dli_fname ? rdi.dli_fname : "?", rdi.dli_fbase);
    auto srd = [](uint64_t a, void* out, size_t n) -> bool {
      if (!a) return false;
      mach_vm_size_t got = 0;
      return mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)a, (mach_vm_size_t)n, (mach_vm_address_t)(uintptr_t)out, &got) == KERN_SUCCESS && got == n;
    };
    const CPU* gc = tls_cur;
    if (gc) {
      fprintf(stderr, "gdyld: GX"); for (int i = 0; i < 31; i++) fprintf(stderr, " x%d=%#llx", i, (unsigned long long)gc->X[i]);
      fprintf(stderr, " sp=%#llx\n", (unsigned long long)gc->SP);
      uint64_t x22 = gc->X[22];
      if (x22 > 4096) {
        uint64_t q[16] = {0};
        if (srd(x22, q, sizeof q)) { fprintf(stderr, "gdyld: X22 @%#llx:", (unsigned long long)x22); for (int i = 0; i < 16; i++) fprintf(stderr, " %#llx", (unsigned long long)q[i]); fprintf(stderr, "\n"); }
        uint64_t p = 0;
        if (srd(x22 + 64, &p, 8) && p > 4096) {
          uint64_t w[8] = {0};
          fprintf(stderr, "gdyld: X22+64 P=%#llx", (unsigned long long)p);
          if (srd(p, w, sizeof w)) { for (int i = 0; i < 8; i++) fprintf(stderr, " %#llx", (unsigned long long)w[i]); }
          fprintf(stderr, "\n");
        }
        uint64_t w = 0;
        if (srd(x22 + 56, &w, 8)) { uint64_t w2[8] = {0}; fprintf(stderr, "gdyld: X22+56 C=%#llx", (unsigned long long)w); if (w > 4096 && srd(w, w2, sizeof w2)) for (int i = 0; i < 8; i++) fprintf(stderr, " %#llx", (unsigned long long)w2[i]); fprintf(stderr, "\n"); }
      }
      uint64_t fp = gc->X[29], sp = gc->SP;
      fprintf(stderr, "gdyld: GFP sp=%#llx", (unsigned long long)fp);
      if (sp > 4096) { uint64_t st[48] = {0}; if (srd(sp, st, sizeof st)) for (int i = 0; i < 48; i++) fprintf(stderr, " %#llx", (unsigned long long)st[i]); }
      fprintf(stderr, "\n");
      for (int d = 0; d < 16 && fp > 4096; d++) {
        uint64_t fr[2] = {0};
        if (!srd(fp, fr, 16)) break;
        fprintf(stderr, "gdyld: GFR %d fp=%#llx nxt=%#llx ra=%#llx\n", d, (unsigned long long)fp, (unsigned long long)fr[0], (unsigned long long)fr[1]);
        if (d == 3) {
          uint64_t actx = 0;
          if (srd(fp - 8, &actx, 8) && actx > 4096) {
            uint64_t q[24] = {0};
            fprintf(stderr, "gdyld: ACTX @%#llx", (unsigned long long)actx);
            if (srd(actx, q, sizeof q)) { for (int i = 0; i < 24; i++) fprintf(stderr, " %#llx", (unsigned long long)q[i]); }
            fprintf(stderr, "\n");
            uint64_t P = 0; if (srd(actx + 64, &P, 8) && P > 4096) {
              uint64_t w[8] = {0}; fprintf(stderr, "gdyld: AP64 P=%#llx", (unsigned long long)P);
              if (srd(P, w, sizeof w)) for (int i = 0; i < 8; i++) fprintf(stderr, " %#llx", (unsigned long long)w[i]);
              fprintf(stderr, "\n");
              if (P > 0x100) { uint64_t y[32] = {0}; if (srd(P - 0x70, y, sizeof y)) { fprintf(stderr, "gdyld: ACTXPARENT @%#llx", (unsigned long long)(P - 0x70)); for (int i = 0; i < 32; i++) fprintf(stderr, " %#llx", (unsigned long long)y[i]); fprintf(stderr, "\n"); } }
              for (int k = 2; k < 8; k++) if (w[k] > 4096 && w[k] < 0x800000000000ULL) {
                uint64_t z[8] = {0}; if (srd(w[k], z, sizeof z)) {
                  fprintf(stderr, "gdyld: P[%d]->%#llx", k, (unsigned long long)w[k]);
                  for (int j = 0; j < 8; j++) fprintf(stderr, " %#llx", (unsigned long long)z[j]);
                  fprintf(stderr, "\n");
                }
              }
            }
            uint64_t C = 0; if (srd(actx + 56, &C, 8) && C > 4096) {
              uint64_t w[12] = {0}; fprintf(stderr, "gdyld: AP56 C=%#llx", (unsigned long long)C);
              if (srd(C, w, sizeof w)) for (int i = 0; i < 12; i++) fprintf(stderr, " %#llx", (unsigned long long)w[i]);
              fprintf(stderr, "\n");
              if (w[3] > 4096) { uint64_t z[12] = {0}; if (srd(w[3], z, sizeof z)) { fprintf(stderr, "gdyld: C3->%#llx", (unsigned long long)w[3]); for (int j = 0; j < 12; j++) fprintf(stderr, " %#llx", (unsigned long long)z[j]); fprintf(stderr, "\n"); } }
            }
            { uint64_t mcache = IMG[0].lo + 0x139d2eb8ULL; uint64_t mp = 0; if (srd(mcache, &mp, 8)) {
                fprintf(stderr, "gdyld: MCACHE @%#llx = %#llx", (unsigned long long)mcache, (unsigned long long)mp);
                if (mp > 4096) { uint64_t z[8] = {0}; if (srd(mp, z, sizeof z)) for (int j = 0; j < 8; j++) fprintf(stderr, " %#llx", (unsigned long long)z[j]); }
                fprintf(stderr, "\n");
              } }
          }
        }
        if (fr[0] <= fp) break;
        fp = fr[0];
      }
    }
  }
  if (s == SIGILL) {                                           /* diagnostic: inspect the outermost altstack signal frame (top - 0xb8) */
    stack_t cur; memset(&cur, 0, sizeof cur);
    if (sigaltstack(nullptr, &cur) == 0 && !(cur.ss_flags & SS_DISABLE) && cur.ss_size >= 0x4000) {
      uintptr_t top = (uintptr_t)cur.ss_sp + cur.ss_size, au = top - 0xb8;
      uint32_t* w = (uint32_t*)au; uint64_t* q = (uint64_t*)au;
      fprintf(stderr, "gdyld: SIGILL altstack sp=%p sz=%#llx flags=%#x top=%#llx A_uctx=%#llx\n", cur.ss_sp, (unsigned long long)cur.ss_size, cur.ss_flags, (unsigned long long)top, (unsigned long long)au);
      fprintf(stderr, "gdyld: A_uctx onstack=%#x sigmask=%#x ss_sp=%#llx ss_size=%#llx ss_flags=%#x link=%#llx mcsize=%#llx mc=%#llx\n",
              w[0], w[1], (unsigned long long)q[1], (unsigned long long)q[2], (unsigned)w[6], (unsigned long long)q[4], (unsigned long long)q[5], (unsigned long long)q[6]);
      uint64_t mc = q[6];
      if (mc > 4096) {
        uint64_t* ms = (uint64_t*)mc;   /* es: 16 bytes, then x86_thread_state64 */
        fprintf(stderr, "gdyld: A_mctx trap=%#llx faddr=%#llx\n", (unsigned long long)ms[0], (unsigned long long)ms[1]);
        fprintf(stderr, "gdyld: A_ss rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rdi=%#llx rsi=%#llx rbp=%#llx rsp=%#llx\n",
                (unsigned long long)ms[2], (unsigned long long)ms[3], (unsigned long long)ms[4], (unsigned long long)ms[5],
                (unsigned long long)ms[6], (unsigned long long)ms[7], (unsigned long long)ms[8], (unsigned long long)ms[9]);
        fprintf(stderr, "gdyld: A_ss r8=%#llx r9=%#llx r10=%#llx r11=%#llx r12=%#llx r13=%#llx r14=%#llx r15=%#llx rip=%#llx rflags=%#llx cs=%#llx\n",
                (unsigned long long)ms[10], (unsigned long long)ms[11], (unsigned long long)ms[12], (unsigned long long)ms[13],
                (unsigned long long)ms[14], (unsigned long long)ms[15], (unsigned long long)ms[16], (unsigned long long)ms[17],
                (unsigned long long)ms[18], (unsigned long long)ms[19], (unsigned long long)ms[20]);
      }
    }
  }
  if (gd_last_import >= 0 && gd_last_import < NIMP) fprintf(stderr, "gdyld: last import %s (k=%d)\n", ENT[gd_last_import].name, gd_last_import);
  if (gd_recent_n) { fprintf(stderr, "gdyld: recent imports:"); for (int i = gd_recent_n > 64 ? gd_recent_n - 64 : 0; i < gd_recent_n; i++) fprintf(stderr, " %s", gd_recent_imp[i & 63]); fprintf(stderr, "\n"); }
  if (getenv("GDYLD_CRASH_QFN")) {
    void* qf = QFN ? QFN[5424] : nullptr;
    void* ds = dlsym((void*)-2, "$sScI4next7ElementQzSgyYaKFTj");
    Dl_info mi{}; dladdr((void*)&crash_trace, &mi);
    uint64_t gotv = 0;
    if (mi.dli_fbase) gotv = *(uint64_t*)((const char*)mi.dli_fbase + 0x54628078ULL);
    fprintf(stderr, "gdyld: QFN=%p QFN[5424]=%p dlsymTj=%p fbase=%p got078=%#llx\n", (void*)QFN, qf, ds, mi.dli_fbase, (unsigned long long)gotv);
    if (u) {
      uint64_t rdx = u->uc_mcontext->__ss.__rdx, rsi = u->uc_mcontext->__ss.__rsi, rdi = u->uc_mcontext->__ss.__rdi;
      fprintf(stderr, "gdyld: rdi=%#llx rsi=%#llx rdx=%#llx\n", (unsigned long long)rdi, (unsigned long long)rsi, (unsigned long long)rdx);
      if (rdx > 4096) {
        for (int i = 0; i < 8; i++) {
          uint64_t w = *(uint64_t*)(uintptr_t)(rdx + i * 8);
          fprintf(stderr, "gdyld: rdx[%d]=%#llx\n", i, (unsigned long long)w);
        }
        uint64_t p = *(uint64_t*)(uintptr_t)(rdx + 0x20);
        if (p > 4096) {
          fprintf(stderr, "gdyld: rdx20=%#llx *rdx20=%#llx int=%d\n", (unsigned long long)p, (unsigned long long)*(uint64_t*)(uintptr_t)p, *(int32_t*)(uintptr_t)p);
          uint64_t q = p + (int64_t)*(int32_t*)(uintptr_t)p;
          Dl_info qi{}; dladdr((void*)(uintptr_t)q, &qi);
          fprintf(stderr, "gdyld: target=%#llx near=%s+%#llx\n", (unsigned long long)q, qi.dli_sname ? qi.dli_sname : "?", qi.dli_sname ? (unsigned long long)(q - (uint64_t)(uintptr_t)qi.dli_saddr) : 0ULL);
        }
      }
    }
  }
  gh::note(si ? si->si_addr : nullptr);                       /* GDYLD_HEAP_GUARD: the guarded block it hit, if any */
  if (u && getenv("GDYLD_CRASH_MEM")) {
    uint64_t rdi = u->uc_mcontext->__ss.__rdi;
    if (rdi > 4096) { uint64_t sup = *(uint64_t*)(uintptr_t)(rdi + 8); uint64_t isa = *(uint64_t*)(uintptr_t)rdi;
      fprintf(stderr, "gdyld: mem rdi=%#llx [rdi]=%#llx [rdi+8]=%#llx [sup]=%#llx [sup+8]=%#llx [sup+0x20]=%#llx [isa]=%#llx\n",
              (unsigned long long)rdi, (unsigned long long)isa, (unsigned long long)sup,
              sup > 4096 ? (unsigned long long)*(uint64_t*)(uintptr_t)sup : 0ULL,
              sup > 4096 ? (unsigned long long)*(uint64_t*)(uintptr_t)(sup + 8) : 0ULL,
              sup > 4096 ? (unsigned long long)*(uint64_t*)(uintptr_t)(sup + 0x20) : 0ULL,
              isa > 4096 ? (unsigned long long)*(uint64_t*)(uintptr_t)isa : 0ULL);
    }
  }
  if (u && getenv("GDYLD_CRASH_CHAIN")) {
    auto& s2 = u->uc_mcontext->__ss;
    uint64_t md = s2.__r8, data = md ? (*(uint64_t*)(uintptr_t)(md + 0x20) & 0x7ffffffffff8ULL) : 0;
    uint64_t t = data ? *(uint64_t*)(uintptr_t)(data + 0x30) : 0;
    fprintf(stderr, "gdyld: chain r14=%#llx md=%#llx [md+0x20]=%#llx data=%#llx [data+0x30]=%#llx [t+8]=%#llx\n",
            (unsigned long long)s2.__r14, (unsigned long long)md, md ? (unsigned long long)*(uint64_t*)(uintptr_t)(md + 0x20) : 0ULL,
            (unsigned long long)data, (unsigned long long)t, t > 4096 ? (unsigned long long)*(uint64_t*)(uintptr_t)(t + 8) : 0ULL);
  }
  if (u && getenv("GDYLD_CRASH_TYPE")) {
    struct TNRet { const char* p; size_t n; };
    typedef TNRet (*TN)(const void*, bool) GSW_SWIFTCC;
    TN tn = (TN)(uintptr_t)dlsym(RTLD_DEFAULT, "swift_getTypeName");
    auto& s2 = u->uc_mcontext->__ss;
    fprintf(stderr, "gdyld: typefn=%p rbx=%#llx r14=%#llx\n", (void*)tn, (unsigned long long)s2.__rbx, (unsigned long long)s2.__r14);
    if (s2.__rbx > 4096) {
      uint64_t em = 0, md = s2.__rbx - 0x20; go::read_mem(s2.__rbx - 8, &em, 8);
      uint64_t q[12] = {0}, e[8] = {0};
      go::read_mem(md, q, sizeof q); if (em) go::read_mem(em - 16, e, sizeof e);
      fprintf(stderr, "gdyld: md=%#llx q=", (unsigned long long)md);
      for (int i = 0; i < 12; i++) fprintf(stderr, " %#llx", (unsigned long long)q[i]);
      fprintf(stderr, "\ngdyld: em=%#llx e=", (unsigned long long)em);
      for (int i = 0; i < 8; i++) fprintf(stderr, " %#llx", (unsigned long long)e[i]);
      fprintf(stderr, "\n");
      if (tn && s2.__r14 > 4096 && em) {
        uint64_t pay = 0; go::read_mem(em + 16, &pay, 8);
        uint64_t pq[8] = {0}; bool okpay = pay && go::read_mem(pay, pq, sizeof pq);
        fprintf(stderr, "gdyld: pay=%#llx p=", (unsigned long long)pay);
        for (int i = 0; i < 8; i++) fprintf(stderr, " %#llx", (unsigned long long)pq[i]);
        fprintf(stderr, "\n");
        TNRet b = tn((const void*)(uintptr_t)em, true);
        if (b.p && b.n < 500) fprintf(stderr, "gdyld: typeem=%.*s\n", (int)b.n, b.p);
        if (okpay && (pq[0] & 0x3ff) && (pq[0] & 0x3ff) != 0x3ff) { TNRet c = tn((const void*)(uintptr_t)pay, true); if (c.p && c.n < 500) fprintf(stderr, "gdyld: typepay=%.*s\n", (int)c.n, c.p); }
        for (int k = 0; k < 32; k++) {
          uint64_t cand = s2.__rbx - 0x20 - (uint64_t)k * 0x10, w = 0, ne = 0;
          if (cand < 4096 || !go::read_mem(cand, &w, 8) || !go::read_mem(cand + 8, &ne, 8)) break;
          if ((w & 0x3ff) == 0x301) {
            TNRet t = tn((const void*)(uintptr_t)cand, true);
            if (t.p && t.n < 500) fprintf(stderr, "gdyld: tuplemd=%#llx ne=%llu type=%.*s\n", (unsigned long long)cand, (unsigned long long)ne, (int)t.n, t.p);
            break;
          }
        }
        uint64_t vq[32] = {0}, hq[8] = {0};
        bool okv = s2.__r14 > 0x20 && go::read_mem(s2.__r14, vq, sizeof vq);
        if (s2.__r14 > 0x20) go::read_mem(s2.__r14 - 0x20, hq, sizeof hq);
        fprintf(stderr, "gdyld: val ok=%d hdr=", (int)okv); for (int i = 0; i < 8; i++) fprintf(stderr, " %#llx", (unsigned long long)hq[i]);
        fprintf(stderr, "\ngdyld: val q="); for (int i = 0; i < 32; i++) fprintf(stderr, " %#llx", (unsigned long long)vq[i]);
        fprintf(stderr, "\n");
      }
    }
  }
  if (u && getenv("GDYLD_CRASH_STACK")) {
    auto& s2 = u->uc_mcontext->__ss;
    if (const CPU* gc = tls_cur) {
      fprintf(stderr, "gdyld: guest x0=%#llx x1=%#llx x2=%#llx x3=%#llx x8=%#llx x20=%#llx x30=%#llx sp=%#llx\n",
              (unsigned long long)gc->X[0], (unsigned long long)gc->X[1], (unsigned long long)gc->X[2], (unsigned long long)gc->X[3],
              (unsigned long long)gc->X[8], (unsigned long long)gc->X[20], (unsigned long long)gc->X[30], (unsigned long long)gc->SP);
      uint64_t mem[8] = {0};
      if (gc->X[0] > 4096 && go::read_mem(gc->X[0], mem, sizeof mem)) {
        fprintf(stderr, "gdyld: guest x0mem=%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx\n",
                (unsigned long long)mem[0], (unsigned long long)mem[1], (unsigned long long)mem[2], (unsigned long long)mem[3],
                (unsigned long long)mem[4], (unsigned long long)mem[5], (unsigned long long)mem[6], (unsigned long long)mem[7]);
      }
      for (int gi = 1; gi <= 3; gi++) {
        uint64_t mp = gc->X[gi], mq[6] = {0};
        if (mp > 4096 && go::read_mem(mp - 8, mq, sizeof mq)) {
          fprintf(stderr, "gdyld: guest x%d md=%#llx prev=%#llx w=%#llx,%#llx,%#llx,%#llx,%#llx\n", gi,
                  (unsigned long long)mp, (unsigned long long)mq[0], (unsigned long long)mq[1], (unsigned long long)mq[2],
                  (unsigned long long)mq[3], (unsigned long long)mq[4], (unsigned long long)mq[5]);
          struct TNH { const char* p; size_t n; };
          typedef TNH (*TNF)(const void*, bool) GSW_SWIFTCC;
          static TNF tn; if (!tn) tn = (TNF)(uintptr_t)dlsym(RTLD_DEFAULT, "swift_getTypeName");
          if (tn) { TNH r = tn((const void*)(uintptr_t)mp, true); if (r.p && r.n > 0 && r.n < 300) fprintf(stderr, "gdyld: guest x%d type=%.*s\n", gi, (int)r.n, r.p); }
        }
      }
    }
    fprintf(stderr, "gdyld: regs rbp=%#llx rbx=%#llx r12=%#llx r13=%#llx r14=%#llx r15=%#llx rsp=%#llx\n",
            (unsigned long long)s2.__rbp, (unsigned long long)s2.__rbx, (unsigned long long)s2.__r12, (unsigned long long)s2.__r13,
            (unsigned long long)s2.__r14, (unsigned long long)s2.__r15, (unsigned long long)s2.__rsp);
    uint64_t sp = s2.__rsp;
    Dl_info dri{}; dladdr((const void*)(uintptr_t)s2.__rip, &dri);
    fprintf(stderr, "gdyld: rip sym=%s base=%p off=%#llx r9=%#llx r10=%#llx r11=%#llx rdi=%#llx rsi=%#llx rdx=%#llx rcx=%#llx rax=%#llx\n",
            dri.dli_sname ? dri.dli_sname : "?", dri.dli_saddr, (unsigned long long)(s2.__rip - (uint64_t)(uintptr_t)dri.dli_saddr),
            (unsigned long long)s2.__r9, (unsigned long long)s2.__r10, (unsigned long long)s2.__r11,
            (unsigned long long)s2.__rdi, (unsigned long long)s2.__rsi, (unsigned long long)s2.__rdx, (unsigned long long)s2.__rcx, (unsigned long long)s2.__rax);
    for (int i = -8; i < 32; i++) { uint64_t v = 0; if (!go::read_mem(sp + 8 * i, &v, 8)) break; fprintf(stderr, "  stk[%+03d] @%#llx = %#llx\n", i, (unsigned long long)(sp + 8 * i), (unsigned long long)v); }
    if (s2.__rbx > 4096) { uint64_t a = 0, b = 0; bool oa = go::read_mem(s2.__rbx, &a, 8), ob = go::read_mem(s2.__rbx - 8, &b, 8);
      fprintf(stderr, "gdyld: rbx=%#llx [rbx]=%#llx ok=%d prev=%#llx ok=%d\n", (unsigned long long)s2.__rbx, (unsigned long long)a, (int)oa, (unsigned long long)b, (int)ob); }
    if (s2.__r14 > 4096) { uint64_t q[4] = {0}; bool ok = go::read_mem(s2.__r14, q, sizeof q);
      fprintf(stderr, "gdyld: r14=%#llx q=%#llx,%#llx,%#llx,%#llx ok=%d\n", (unsigned long long)s2.__r14, (unsigned long long)q[0], (unsigned long long)q[1], (unsigned long long)q[2], (unsigned long long)q[3], (int)ok); }
    { uint64_t fp = s2.__rbp;
      for (int d = 0; d < 12 && fp > 4096; d++) {
        uint64_t nxt = 0, ra = 0;
        if (!go::read_mem(fp, &nxt, 8) || !go::read_mem(fp + 8, &ra, 8)) break;
        Dl_info di{}; dladdr((const void*)(uintptr_t)ra, &di);
        fprintf(stderr, "gdyld: frame %d rbp=%#llx ra=%#llx %s+%#llx\n", d, (unsigned long long)fp, (unsigned long long)ra, di.dli_sname ? di.dli_sname : "?", di.dli_sname ? (unsigned long long)(ra - (uint64_t)(uintptr_t)di.dli_saddr) : 0ULL);
        if (di.dli_sname && strstr(di.dli_sname, "LayoutDescriptor")) {
          uint64_t q[20] = {0};
          for (int i = 0; i < 20; i++) go::read_mem(fp - 0x80 + 8 * i, &q[i], 8);
          for (int i = 0; i < 20; i += 4) fprintf(stderr, "gdyld: LF%+03x: %#llx %#llx %#llx %#llx\n", -0x80 + 8 * i, (unsigned long long)q[i], (unsigned long long)q[i+1], (unsigned long long)q[i+2], (unsigned long long)q[i+3]);
          uint64_t lb = 0, rb = 0, off = s2.__r14;
          go::read_mem(fp - 0x38, &lb, 8); go::read_mem(fp - 0x40, &rb, 8);
          fprintf(stderr, "gdyld: LBUFS off=%#llx lhs=%#llx rhs=%#llx\n", (unsigned long long)off, (unsigned long long)lb, (unsigned long long)rb);
          for (int side = 0; side < 2; side++) {
            uint64_t b = (side ? rb : lb) + off;
            if (b <= 4096) continue;
            unsigned char v[64] = {0};
            if (go::read_mem(b, v, sizeof v)) {
              fprintf(stderr, "gdyld: LBUF%d @%#llx:", side, (unsigned long long)b);
              for (int i = 0; i < 64; i++) fprintf(stderr, "%s%02x", i % 8 ? " " : " | ", v[i]);
              fprintf(stderr, "\n");
            }
          }
          { uint64_t sv[6] = {0};
            for (int i = 0; i < 6; i++) go::read_mem(fp - 8 - 8 * i, &sv[i], 8);
            fprintf(stderr, "gdyld: SAVED %#llx %#llx %#llx %#llx %#llx %#llx\n", (unsigned long long)sv[0], (unsigned long long)sv[1], (unsigned long long)sv[2], (unsigned long long)sv[3], (unsigned long long)sv[4], (unsigned long long)sv[5]);
            if (di.dli_sname && strstr(di.dli_sname, "compareE")) {
              uint64_t md = sv[2], vwt = 0, w[6] = {0};
              bool okw = md > 4096 && go::read_mem(md - 8, &vwt, 8) && go::read_mem(md, w, sizeof w);
              uint64_t msz = 0; if (vwt > 4096) go::read_mem(vwt + 0x40, &msz, 8);
              fprintf(stderr, "gdyld: ROOTMD %#llx vwt=%#llx size=%#llx ok=%d w=%#llx,%#llx,%#llx,%#llx,%#llx,%#llx\n", (unsigned long long)md, (unsigned long long)vwt, (unsigned long long)msz, (int)okw, (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2], (unsigned long long)w[3], (unsigned long long)w[4], (unsigned long long)w[5]);
              struct TNH { const char* p; size_t n; };
              typedef TNH (*TNF)(const void*, bool) GSW_SWIFTCC;
              static TNF tn; if (!tn) tn = (TNF)(uintptr_t)dlsym(RTLD_DEFAULT, "swift_getTypeName");
              if (tn && okw && vwt > 4096 && msz < 0x10000) {
                TNH r = tn((const void*)(uintptr_t)md, true);
                if (r.p && r.n > 0 && r.n < 300) fprintf(stderr, "gdyld: ROOTNAME %.*s\n", (int)r.n, r.p);
              }
            }
            uint64_t ds = sv[0];
            if (ds > 4096 && ds < 0x700000000000ULL) {
              unsigned char dv[192] = {0};
              if (go::read_mem(ds - 64, dv, sizeof dv)) {
                fprintf(stderr, "gdyld: DESC @%#llx-64:", (unsigned long long)ds);
                for (int i = 0; i < 192; i++) fprintf(stderr, "%s%02x", i % 16 ? " " : " | ", dv[i]);
                fprintf(stderr, "\n");
              }
            }
          }
        }
        if (nxt <= fp) break;
        fp = nxt;
      }
    }
    fflush(stderr);
  }
  if (gd_trace) gd_trace_dump();                              /* GDYLD_TRACE_IMPORTS: what ran before the fault (not async-signal-safe; dying anyway) */
  _exit(71);
}
static void gd_peek(const char* tag) {
  if (const char* p = getenv("GDYLD_PEEK")) { uint64_t a = strtoull(p, nullptr, 0); if (a > 4096) fprintf(stderr, "peek %s [%#llx]=%#llx\n", tag, (unsigned long long)a, (unsigned long long)*(uint64_t*)(uintptr_t)a); }
}
int main(int argc, char** argv, char** envp) {
  gd_init_paths();
  gsw::patch_host_std_vwts();
  size_t pg = (size_t)getpagesize();
  if (!GD_UI_GUARD) { fprintf(stderr, "gdyld: UI guard OFF (built with ui_guard=False): window, AppKit and GPU calls run\n"); fflush(stderr); }
  if (getenv("GDYLD_CRASH_TRACE")) {
    gd_stop_trace = true;
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_sigaction = crash_trace; sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, nullptr); sigaction(SIGBUS, &sa, nullptr); sigaction(SIGILL, &sa, nullptr); sigaction(SIGTRAP, &sa, nullptr);
  }
  if (getenv("GDYLD_TRACE_IMPORTS")) {
    gd_trace = (unsigned*)calloc((size_t)NIMP + 1, sizeof(unsigned)); gd_first = (unsigned*)calloc((size_t)NIMP + 1, sizeof(unsigned));
    gd_imp_slow = 1;
    atexit(gd_trace_dump); gd_die_hook = gd_trace_dump;
  }
  map_at(GD_IMPORT_BASE, ((size_t)NIMP * GD_IMP_SLOT + pg) & ~(pg - 1), PROT_READ | PROT_WRITE);
  map_at(GD_DLH, 4096 + (((size_t)GD_MAX_HANDLES * GD_HANDLE_SLOT + pg - 1) & ~(pg - 1)), PROT_NONE);   /* dlopen handles, sentinel,
                                                                                                          handles: reserved, never read */
  for (int k = 0; k < NIMG; k++) {
    void* b = map_at(IMG[k].lo, (size_t)IMG[k].size, PROT_READ | PROT_WRITE);
    FILE* f = open_guest_image(IMG[k].file);
    if (!f) die_name("cannot open guest image", IMG[k].file);
    size_t got = fread(b, 1, (size_t)IMG[k].size, f);
    bool exact = fgetc(f) == EOF && !ferror(f);
    fclose(f);
    if (got != IMG[k].size) die_name("short guest image", IMG[k].file);
    CC_SHA256_CTX sha;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Init(&sha);
    for (size_t off = 0; off < got;) {
      CC_LONG n = (CC_LONG)(got - off > UINT32_MAX ? UINT32_MAX : got - off);
      CC_SHA256_Update(&sha, (unsigned char*)b + off, n);
      off += n;
    }
    CC_SHA256_Final(digest, &sha);
    if (!exact || memcmp(digest, IMG[k].digest, sizeof digest)) die_name("mismatched guest image", IMG[k].file);
  }
  {                                                           /* host -> raw guest function pointer fallback (closures in guest values, metadata accessors, ...) */
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_sigaction = gd_hcall_handler; sa.sa_flags = SA_SIGINFO | SA_NODEFER | SA_ONSTACK;   /* host runtime -> guest callback -> host runtime -> guest callback can nest */
    sigaction(SIGSEGV, &sa, nullptr); sigaction(SIGBUS, &sa, nullptr); sigaction(SIGILL, &sa, nullptr); sigaction(SIGTRAP, &sa, nullptr);
  }
  uint64_t* impv = (uint64_t*)calloc((size_t)NIMP + 1, 8);
  QFN = (void**)calloc((size_t)NIMP + 1, sizeof(void*));
  for (int k = 0; k < NIMP; k++) {
    int code = 1;
    uint64_t slot = GD_IMPORT_BASE + (uint64_t)k * GD_IMP_SLOT;
    if (ENT[k].kind == EK_DATA) impv[k] = ENT[k].data;
    else if (ENT[k].kind == EK_FN) impv[k] = ENT[k].addr ? slot : 0;   /* an absent weak host function reads as NULL */
    else if (ENT[k].kind == EK_SPECIAL) impv[k] = slot;
    else {                                                    /* EK_DYN / EK_QUAL / EK_QDATA: code -> slot, data -> host address */
      void* lib = ENT[k].kind != EK_DYN ? dlopen(ENT[k].lib, RTLD_LAZY | RTLD_LOCAL) : nullptr;
      if (ENT[k].kind != EK_DYN && !lib) die_name("host library not loadable", ENT[k].lib);
      uint64_t p = lib ? (uint64_t)(uintptr_t)dlsym(lib, ENT[k].name + 1) : dyn_resolve(ENT[k].name + 1, &code);
      if (lib) { code = ENT[k].kind == EK_QUAL && host_code((const void*)(uintptr_t)p); QFN[k] = (void*)(uintptr_t)p; }
      impv[k] = !p ? 0 : code ? slot : p;
      if (ENT[k].kind == EK_DYN && code && p && ENT[k].call == &sp_undeclared && getenv("GDYLD_INIT_ONLY"))
        fprintf(stderr, "gdyld-init: dynamic import resolved as code (loud if called): %s\n", ENT[k].name);
    }
  }
  for (int i = 0; i < NHB; i++) {
    uint64_t v = impv[HB[i].k];
    if (!v && !HB[i].weak) die_name("symbol not found in the host", ENT[HB[i].k].name);
    *(uint64_t*)(uintptr_t)HB[i].addr = v ? v + (uint64_t)HB[i].addend : 0;
  }
  gd_dbg_switch_log = getenv("GDYLD_SWITCH_LOG") != nullptr;         /* cached once here: gbridge/dispatch read these on every crossing, getenv per call was scanning environ millions of times */
  gd_dbg_yield_log = getenv("GDYLD_YIELD_LOG") != nullptr;
  gd_dbg_async_log = getenv("GDYLD_ASYNC_LOG") != nullptr;
  gd_dbg_imp_trace = getenv("GDYLD_IMP_TRACE");
  gd_dbg_imp_log = getenv("GDYLD_IMP_LOG") != nullptr;
  gd_dbg_enter_log = getenv("GDYLD_ENTER_LOG") != nullptr;
  gd_dbg_sig_log = getenv("GDYLD_SIG_LOG") != nullptr;
  gd_dbg_hcall_log = getenv("GDYLD_HCALL_LOG") != nullptr;
  gd_dbg_hdump = getenv("GDYLD_HDUMP") != nullptr;
  if (const char* s = getenv("GDYLD_CLO_TRACE_ADDR")) gd_clo_trace_addr = strtoull(s, nullptr, 0);
  if (const char* p = getenv("GDYLD_CLO_TRACE_FILE")) gd_clo_trace_fd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (const char* s = getenv("GDYLD_STOP_AT_IMPORT")) if (*s) gd_stop_arm(s);   /* before any guest code runs */
  gh::init(getenv("GDYLD_HEAP_GUARD"));                       /* likewise: guest allocations are routed from the first */
  gp::init(getenv("GDYLD_PROFILE"));                          /* sampling profile of every running thread */
  gd_peek("binds");
  gd::vpatch_all();                                           /* once, after the binds: slots may hold import slots */
  gd::nslots_resolve();
  gd_peek("vpatch");
  go::sent_init();                                            /* the sentinel frame is ready before any guest code runs */
  gd_peek("sent");
  gsw::map_records();                                         /* Swift records patched and registered before Swift class completion */
  gd_peek("swift-records");
  go::objc_map_images();                                      /* selectors, protocols, guest classes (Swift metadata completion), categories */
  gd_peek("objc");
  gsw::map_images();                                          /* Swift class patterns and eager value metadata, after the classes */
  gd_peek("swift");
  gd_watch_init();
  if (const char* wp = getenv("GDYLD_WATCH_PAGE")) {
    uint64_t a = strtoull(wp, nullptr, 0) & ~(uint64_t)(pg - 1);
    if (a > 4096) mprotect((void*)(uintptr_t)a, pg, PROT_READ);
  }
  TLVK = (pthread_key_t*)calloc((size_t)NTLV + 1, sizeof(pthread_key_t));
  for (int t = 0; t < NTLV; t++) pthread_key_create(&TLVK[t], tlv_free);
  for (int i = 0; i < NTLVD; i++) ((uint64_t*)(uintptr_t)TLVD[i])[1] = (uint64_t)TLVD_IMG[i];
  GStack st = gstack(GD_MAIN_STACK);
  gd::stk_enter(st);
  CPU* c = (CPU*)calloc(1, sizeof(CPU));
  tls_cur = c;                                                /* a signal handler runs below the live guest sp */
  g_init_only = getenv("GDYLD_INIT_ONLY") != nullptr;         /* run every image's +load and initializers, exit before main */
  g_argc = argc; g_argv = argv; g_envp = envp;
  istate = (unsigned char*)calloc((size_t)NIMG + 1, 1);
  global_image = (unsigned char*)calloc((size_t)NIMG + 1, 1);
  if (!istate || !global_image) die("image state allocation failed", NIMG);
  for (int i = 0; i < NORDER; i++) global_image[ORDER[i]] = 1;
  try {
    init_from(0, c, st.top);                                  /* dependency order: +load methods, then initializers */
    if (g_init_only) {                                        /* no atexit / static destructors: they belong to a finished run */
      fprintf(stderr, "gdyld-init: all %d initializers of %d images ran; exiting before main (GDYLD_INIT_ONLY)\n", NINIT, NORDER);
      fflush(stdout); fflush(stderr); _exit(0);
    }
    if (gd_trace) { fprintf(stderr, "gdyld-trace: initializers done, entering main at first-call order %u\n", gd_seq); gd_trace_dump_as("import-trace-init"); }
    seg_start(c, st.top, 0, 0); c->X[0] = (uint64_t)argc; c->X[1] = (uint64_t)(uintptr_t)argv;
    c->X[2] = (uint64_t)(uintptr_t)envp; c->X[3] = (uint64_t)(uintptr_t)g_apple; c->X[29] = 0;
    dispatch(c, GD_MAIN_ADDR); guest_returned(c);
  } catch (GuestResume& r) {
    if (r.pc == GD_SENTINEL) gobjc_boundary_throw();          /* an uncaught ObjC exception: the host's handler */
    die("non-local transfer found no owning frame on the main thread", r.pc);
  }
  sp_exit(c, -1);                                             /* LC_MAIN: thread_local dtors, then libSystem's exit */
}
