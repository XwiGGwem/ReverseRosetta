/* gswift.hpp: Swift for translated code (included by gbridge.hpp after gobjc.hpp; tables and bridges come from the
   generated swift_gen.hpp, gswift.py).
   - Imports: every Swift import with a signature in gswift's IR database gets a bridge swb_* (guest Apple-arm64 registers:
     x0-x7 / v0-v7, packed stack, x8 indirect result, x20 self, x21 error -> clang swiftcall on the host: rdi.. / xmm0..,
     rax indirect result, r13 self, r12 error; up to four results each way).
   - Guest code the host runtime calls: relative function pointers in the guest's Swift records (metadata accessors, resilient
     witnesses, generic instantiation / completion, witness-table instantiators) are rewritten to trampolines near the image
     (GSW_TRAMP_BASE, within +-2 GB) that jump to typed closures (swe_* entries); absolute ones (value witness tables, heap
     destroyers of classes and boxes) are rewritten in place to closures. The guest calling such an address goes back to
     its own code (dispatch: closure -> rev_find, trampoline -> gsw::tramp_target).
   - Registration: __swift5_protos, __swift5_types, __swift5_proto of every guest image go to the host runtime before the
     initializers (after gobjc has registered the guest classes, Swift ones included, under _TtCs12_SwiftObject).
   - Host value witnesses the guest calls (resilient host types: NWPath, DispatchQoS): typed from the metadata argument. */
#define GSW_SWIFTCC __attribute__((swiftcall))
#define GSW_SWIFTASYNCCC __attribute__((swiftasynccall))
#define GSW_CONTEXT __attribute__((swift_context))
#define GSW_ERRORRESULT __attribute__((swift_error_result))
#define GSW_INDIRECT __attribute__((swift_indirect_result))
#define GSW_ASYNC __attribute__((swift_async_context))
struct GswRel { uint64_t field; const void* entry; const char* what; };   /* int32 relative field -> trampoline -> entry */
struct GswSect { uint64_t types, ntypes, proto, nproto, protos, nprotos; };   /* per image: address, bytes */
struct GswEager { uint64_t accessor; int kind; };              /* non-generic value type: metadata hostified at map time */
struct GswRo { uint64_t ro; int meta; };                       /* class_ro_t in a runtime-built class's pattern: methods -> host IMPs */
struct GswMeth { const void* desc; void (*call)(CPU*, void*); };   /* host method descriptor '...Tq' -> caller of its implementation */
static const uint64_t GSW_TRAMP_BASE = GD_IMPORT_BASE + 0xC000000ULL;   /* below the guest images, above the handles */
/* trampolines: GSW_NREL static ones (Swift records) + room for those made at run time (key path patterns); each is
   `jmp *slot(%rip)` with its slot in a data page after the code, so adding one never writes executable memory */
enum { GSW_TRAMP_SZ = 16, GSW_TRAMP_DYN = 1 << 20, GSW_VWT_ENUM = 0x00200000 };

namespace gsw {
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
/* a closure stub whose slot names guest code g and the typed entry e (one shared table with gbridge's Pool) */
static void* closure(uint64_t g, const void* e) {
  GD_ASSERT(g != 0 && e != nullptr, "gsw: closure requires non-null guest and entry");
  int i = cslot_get_or_add(g, e);
  if (i < 0) { void* f[32]; int n = backtrace(f, 32); backtrace_symbols_fd(f, n, 2); die("closure table full (GD_MAX_CLOSURES) [gsw]", g); }
  return CSTUB + i * CSTUB_SZ;
}
/* a host Swift function value handed to the guest through a host -> guest entry: host code -> typed handle the guest calls */
static void* closure_in(void* fn, void (*entry)(CPU*, void*)) {
  return fn ? (void*)(uintptr_t)code_to_guest((uint64_t)(uintptr_t)fn, entry) : nullptr;
}
/* a Swift function value the guest hands to the host: guest code -> closure; null stays null */
static void* closure_or_host(uint64_t g, void* e) {
  if (!g) return nullptr;
  if (guest_fn_start(g)) return closure(g, e);
  if (int h = handle_index(g); h >= 0) return HND[h].fn;
  if (import_slot(g) >= 0) die_name("a host import passed to the host as a Swift function value (no plain host function)", ENT[import_slot(g)].name);
  return (void*)(uintptr_t)g;
}
static bool patch_fn(uint64_t* slot, const void* e) {         /* guest code in a function-pointer field -> closure, in place */
  uint64_t v = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
  if (!v || !guest_fn_start(v)) return false;
  __atomic_store_n(slot, (uint64_t)(uintptr_t)closure(v, e), __ATOMIC_RELEASE);
  return true;
}
static void* heapmd(void* md);
static void* keypath(void* pattern);
static uint64_t host_method(uint64_t fn, uint64_t desc);
static uint64_t tramp_target(uint64_t a);
static void* blk(void* b) { gobjc_hostify((uint64_t)(uintptr_t)b); return b; }   /* a guest block in a @convention(block) API */
/* a pointer parameter of a @convention(c) API whose callback signature was never derived: a host function or data passes,
   guest code stops (native code would jump into guest memory) */
static void* cfn_raw(uint64_t v) {
  if (guest_fn_start(v)) die("guest code passed to a Swift API's C function pointer parameter (no callback signature derived)", v);
  if (int h = handle_index(v); h >= 0) return HND[h].fn;
  if (int k = import_slot(v); k >= 0) {
    if (!ENT[k].hostfn) die_name("a host import passed to a Swift API's C function pointer parameter (no plain host function)", ENT[k].name);
    return ENT[k].hostfn;
  }
  return (void*)(uintptr_t)v;
}
static bool trace;                                            /* GSW_TRACE=1: every Swift bridge call on stderr */
static void trace_call(const char* name, const CPU* c) {
  fprintf(stderr, "gsw: %s x0=%llx x1=%llx x2=%llx x3=%llx x8=%llx x20=%llx\n", name, (unsigned long long)c->X[0], (unsigned long long)c->X[1],
          (unsigned long long)c->X[2], (unsigned long long)c->X[3], (unsigned long long)c->X[8], (unsigned long long)c->X[20]);
}
}  // namespace gsw

#if __has_include("swift_gen.hpp")
#include "swift_gen.hpp"
#endif
#ifndef GSW_HAVE_GEN                                          /* a build without gdyld's Swift pass: nothing to map */
static const GswRel GSW_REL[] = {{0, nullptr, nullptr}}; static const int GSW_NREL = 0;
static const GswSect GSW_SECT[] = {{0, 0, 0, 0, 0, 0}};
static const GswEager GSW_EAGER[] = {{0, 0}}; static const int GSW_NEAGER = 0;
static const uint64_t GSW_VWTS[] = {0}; static const int GSW_NVWT = 0;
static const GswRo GSW_RO[] = {{0, 0}}; static const int GSW_NRO = 0;
static const int GSW_NEED_TRAMP = 0;
static const void* const GSW_ASWB[] = {nullptr}; static const int GSW_NASWB = 0;
static const GswMeth GSW_MDESC[] = {{nullptr, nullptr}}; static const int GSW_NMDESC = 0;
#define GSW_E_HEAPDESTROY nullptr
#endif

namespace gsw {
static uint64_t* TR_GUEST; static uint64_t* TR_SLOT; static int NTR, CAPTR;   /* trampoline i -> its guest code, its jump slot */
static uint64_t tramp_target(uint64_t a) {
  uint64_t o = a - GSW_TRAMP_BASE;
  int n = __atomic_load_n(&NTR, __ATOMIC_ACQUIRE);
  return TR_GUEST && o < (uint64_t)n * GSW_TRAMP_SZ && o % GSW_TRAMP_SZ == 0 ? TR_GUEST[o / GSW_TRAMP_SZ] : 0;
}
/* the int32 relative field at `field` (guest data, maybe unaligned) -> a new trampoline to entry e for its guest target g;
   caller holds mu or runs before any other thread */
static void tramp_field(uint64_t field, uint64_t g, const void* e) {
  int i = NTR;
  if (i >= CAPTR) die("Swift trampoline area full (GSW_TRAMP_DYN)", field);
  uint64_t t = GSW_TRAMP_BASE + (uint64_t)i * GSW_TRAMP_SZ;
  int64_t d = (int64_t)t - (int64_t)field;
  if (d != (int32_t)d) die("Swift relative pointer cannot reach the trampoline area", field);
  TR_GUEST[i] = g; __atomic_store_n(&TR_SLOT[i], (uint64_t)(uintptr_t)closure(g, e), __ATOMIC_RELEASE);
  __atomic_store_n(&NTR, i + 1, __ATOMIC_RELEASE);
  int32_t d32 = (int32_t)d; memcpy((void*)(uintptr_t)field, &d32, 4);
}
/* a relative field the host runtime calls through at run time: guest code -> trampoline; null, host code or an existing
   trampoline stay (so a pattern is converted once however often it is used) */
static void retarget(uint64_t field, const void* e) {
  int32_t off; memcpy(&off, (const void*)(uintptr_t)field, 4);
  uint64_t g = field + (int64_t)off;
  if (off && guest_fn_start(g)) tramp_field(field, g, e);
}
/* the host runtime called a guest witness whose requirement has no signature in gswift's database */
static void loud() {
  uint64_t g = cpop()->guest;
  for (int i = 0; i < GSW_NREL; i++)
    if (TR_GUEST && TR_GUEST[i] == g) die_name("the host Swift runtime called a guest function with no bridged signature", GSW_REL[i].what);
  die("the host Swift runtime called a guest function with no bridged signature", g);
}
#ifdef GSW_HAVE_GEN
static void patch_vwt(uint64_t vwt) {                         /* a guest value witness table: entries -> typed closures */
  if (!vwt || !in_guest(vwt)) return;
  uint64_t* w = (uint64_t*)(uintptr_t)vwt;
  static const void* const E[14] = {GSW_E_VWT0, GSW_E_VWT1, GSW_E_VWT2, GSW_E_VWT3, GSW_E_VWT4, GSW_E_VWT5, GSW_E_VWT6, GSW_E_VWT7,
                                    nullptr, nullptr, nullptr, GSW_E_VWT11, GSW_E_VWT12, GSW_E_VWT13};
  for (int s = 0; s < 8; s++) patch_fn(&w[s], E[s]);
  if (*(const uint32_t*)(uintptr_t)(vwt + 80) & GSW_VWT_ENUM) for (int s = 11; s < 14; s++) patch_fn(&w[s], E[s]);
}
#endif
/* The arm64 guest reserves no low bits in heap-object pointers, so its extra inhabitants are 0,1,2,...
   The x86-64 host runtime reserves bit 0 for ObjC tagged pointers, so its standard VWT tables encode
   them as 0,2,4,... and treat odd small values as valid pointers. Patch the shared host tables of the
   heap-object leaf types to use the guest encoding: generic Optional/tuple/enum witnesses delegate
   their extra-inhabitant tests to these leaf witnesses. */
static const unsigned GUEST_EXTRA_INHABITANTS_8 = 0x7fffffffU;
static uint32_t gv_load_enum_elem(const uint8_t* p, unsigned size) {
  uint32_t r = 0;
  if (size >= 4) memcpy(&r, p, 4);
  else if (size) memcpy(&r, p, size);
  return r;
}
static void gv_store_enum_elem(uint8_t* p, uint32_t v, unsigned size) {
  if (size >= 4) { memcpy(p, &v, 4); if (size > 4) memset(p + 4, 0, size - 4); }
  else if (size) memcpy(p, &v, size);
}
static unsigned gv_tag_counts(unsigned size, unsigned emptyCases, unsigned payloadCases) {
  unsigned tags = payloadCases;
  if (emptyCases) {
    if (size >= 4) tags += 1;
    else { unsigned bits = size * 8U; tags += (emptyCases + ((1U << bits) - 1U)) >> bits; }
  }
  return tags <= 1 ? 0 : tags < 256 ? 1 : tags < 65536 ? 2 : 4;
}
static unsigned guest_vwt_get_enum_tag_8(const void* value, unsigned emptyCases, const void* self) {
  (void)self;
  const uint8_t* v = (const uint8_t*)value;
  const unsigned payloadSize = 8, payloadExtra = GUEST_EXTRA_INHABITANTS_8;
  if (emptyCases > payloadExtra) {
    unsigned numBytes = payloadSize >= 4 ? gv_tag_counts(payloadSize, emptyCases - payloadExtra, 1) : 0;
    unsigned extraTagBits = gv_load_enum_elem(v + payloadSize, numBytes);
    if (extraTagBits > 0) {
      unsigned caseIndexFromExtraTagBits = payloadSize >= 4 ? 0 : (extraTagBits - 1U) << (payloadSize * 8U);
      unsigned caseIndexFromValue = gv_load_enum_elem(v, payloadSize);
      unsigned noPayloadIndex = (caseIndexFromExtraTagBits | caseIndexFromValue) + payloadExtra;
      return noPayloadIndex + 1;
    }
  }
  uint64_t raw = 0; memcpy(&raw, v, 8);
  if (raw >= 0x100000000ULL) return 0;
  return (unsigned)raw + 1;
}
static void guest_vwt_store_enum_tag_8(void* value, unsigned whichCase, unsigned emptyCases, const void* self) {
  (void)self;
  uint8_t* v = (uint8_t*)value;
  const unsigned payloadSize = 8, payloadExtra = GUEST_EXTRA_INHABITANTS_8;
  unsigned numExtraTagBytes = emptyCases > payloadExtra ? gv_tag_counts(payloadSize, emptyCases - payloadExtra, 1) : 0;
  if (whichCase <= payloadExtra) {
    if (numExtraTagBytes) gv_store_enum_elem(v + payloadSize, 0, numExtraTagBytes);
    if (whichCase == 0) return;
    uint64_t raw = (uint64_t)(whichCase - 1);
    memcpy(v, &raw, 8);
    return;
  }
  unsigned noPayloadIndex = whichCase - 1, caseIndex = noPayloadIndex - payloadExtra;
  unsigned payloadIndex, extraTagIndex;
  if (payloadSize >= 4) { extraTagIndex = 1; payloadIndex = caseIndex; }
  else { unsigned bits = payloadSize * 8U; extraTagIndex = 1U + (caseIndex >> bits); payloadIndex = caseIndex & ((1U << bits) - 1U); }
  if (payloadSize) gv_store_enum_elem(v, payloadIndex, payloadSize);
  if (numExtraTagBytes) gv_store_enum_elem(v + payloadSize, extraTagIndex, numExtraTagBytes);
}
/* SwiftUI.Text's specialized VWT witnesses inline the x86 spare-bit encoding for its
   modifiers array pointer at +24 instead of delegating to a patched leaf VWT. */
static unsigned guest_vwt_get_enum_tag_text(const void* value, unsigned emptyCases, const void* self) {
  (void)self;
  if (emptyCases == 0) return 0;
  const uint8_t* v = (const uint8_t*)value;
  if ((int32_t)emptyCases < 0 && v[0x20]) return 0x7fffffffU + *(const uint32_t*)v;
  uint64_t raw = 0; memcpy(&raw, v + 24, 8);
  if (raw >= 0x100000000ULL) return 0;
  if (raw == 0) return 1;
  return (raw & 1) ? (unsigned)raw + 1 : (unsigned)(raw >> 1) + 1;
}
static void guest_vwt_store_enum_tag_text(void* value, unsigned whichCase, unsigned emptyCases, const void* self) {
  (void)emptyCases; (void)self;
  if (!whichCase) return;
  uint64_t raw = (uint64_t)(whichCase - 1);
  memcpy((uint8_t*)value + 24, &raw, 8);
}
/* Swift.String / Character (and _StringGuts) encode extra inhabitants in the low bits of the
   String object-pointer word. The x86-64 host runtime reserves bit 0 (ObjC tagged pointers) and
   encodes extra inhabitant k as 2k; the arm64 guest compiler encodes it as k (0,1,2,...). */
static uint32_t guest_vwt_get_enum_tag_str(const void* value, uint32_t emptyCases, const void* self) {
  (void)self;
  if (emptyCases == 0) return 0;
  const uint8_t* v = (const uint8_t*)value;
  if ((int32_t)emptyCases < 0 && v[16] != 0) return (uint32_t)(0x80000000U + *(const uint32_t*)v);
  uint64_t w1; memcpy(&w1, v + 8, 8);
  if ((w1 & 0xFFFFFFFF80000000ULL) == 0) return (uint32_t)w1 + 1;
  return 0;
}
static void guest_vwt_store_enum_tag_str(void* value, uint32_t whichCase, uint32_t emptyCases, const void* self) {
  (void)self;
  uint8_t* v = (uint8_t*)value;
  if ((int32_t)whichCase < 0) {
    uint32_t w = whichCase & 0x7fffffffU;
    memcpy(v, &w, 4); memset(v + 4, 0, 4); memset(v + 8, 0, 8);
    if ((int32_t)emptyCases < 0) v[16] = 1;
    return;
  }
  if ((int32_t)emptyCases < 0) {
    v[16] = 0;
    if (whichCase == 0) return;
  } else if (whichCase == 0) return;
  uint64_t w1 = (uint64_t)(whichCase - 1);
  memcpy(v + 8, &w1, 8);
}
static void patch_host_std_vwts() {
  void* h = dlopen("/usr/lib/swift/libswiftCore.dylib", RTLD_LAZY | RTLD_NOLOAD);
  if (!h) h = dlopen("/usr/lib/swift/libswiftCore.dylib", RTLD_LAZY | RTLD_GLOBAL);
  static const char* const names[] = {"$sBoWV", "$sBbWV", "$sBOWV"};   /* NativeObject, BridgeObject, UnknownObject */
  size_t pgsz = (size_t)getpagesize();
  for (const char* nm : names) {
    void* p = dlsym(h ? h : RTLD_DEFAULT, nm);
    if (!p) p = dlsym(RTLD_DEFAULT, nm);
    if (!p) continue;
    uintptr_t a = (uintptr_t)p;
    uintptr_t lo = (a + 6 * 8) & ~(uintptr_t)(pgsz - 1), hi = (a + 8 * 8 - 1) & ~(uintptr_t)(pgsz - 1);
    if (mprotect((void*)lo, (size_t)(hi - lo + pgsz), PROT_READ | PROT_WRITE) != 0) continue;
    uint64_t* w = (uint64_t*)p;
    w[6] = (uint64_t)(uintptr_t)&guest_vwt_get_enum_tag_8;
    w[7] = (uint64_t)(uintptr_t)&guest_vwt_store_enum_tag_8;
  }
  /* String / Character metadata VWTs: switch their tag witnesses to the arm64 spare-bit mapping */
  static const char* const str_mds[] = {"$sSSN", "$sSJN"};
  for (int si = 0; si < 2; si++) {
    void* md = dlsym(RTLD_DEFAULT, str_mds[si]);
    if (!md) continue;
    uint64_t vwt = 0; memcpy(&vwt, (const char*)md - 8, 8);
    if (vwt <= 4096) continue;
    uintptr_t a = (uintptr_t)vwt + 6 * 8;
    uintptr_t lo = a & ~(uintptr_t)(pgsz - 1), hi = (a + 16 - 1) & ~(uintptr_t)(pgsz - 1);
    if (mprotect((void*)lo, (size_t)(hi - lo + pgsz), PROT_READ | PROT_WRITE) != 0) continue;
    uint64_t* w = (uint64_t*)(uintptr_t)vwt;
    w[6] = (uint64_t)(uintptr_t)&guest_vwt_get_enum_tag_str;
    w[7] = (uint64_t)(uintptr_t)&guest_vwt_store_enum_tag_str;
  }
  auto patch_xi24 = [pgsz](uint64_t vwt) {
    if (vwt <= 4096) return;
    uintptr_t a = (uintptr_t)vwt + 6 * 8;
    uintptr_t lo = a & ~(uintptr_t)(pgsz - 1), hi = (a + 16 - 1) & ~(uintptr_t)(pgsz - 1);
    if (mprotect((void*)lo, (size_t)(hi - lo + pgsz), PROT_READ | PROT_WRITE) != 0) return;
    uint64_t* w = (uint64_t*)(uintptr_t)vwt;
    w[6] = (uint64_t)(uintptr_t)&guest_vwt_get_enum_tag_text;
    w[7] = (uint64_t)(uintptr_t)&guest_vwt_store_enum_tag_text;
  };
  uintptr_t tmd = (uintptr_t)(void*)dlsym(RTLD_DEFAULT, "$s7SwiftUI4TextVN");
  if (tmd > 4096) { uint64_t vwt = 0; memcpy(&vwt, (const void*)(tmd - 8), 8); patch_xi24(vwt); }
  { /* Any: metadata header word at $sypN holds the VWT pointer */
    void* p = dlsym(RTLD_DEFAULT, "$sypN");
    if (p) { uint64_t vwt = 0; memcpy(&vwt, p, 8); patch_xi24(vwt); }
  }
  { /* all single-protocol existentials share one VWT */
    typedef const void* (*ExMetaFn)(size_t, const void*, size_t, const void* const*);
    ExMetaFn em = (ExMetaFn)(uintptr_t)dlsym(RTLD_DEFAULT, "swift_getExistentialTypeMetadata");
    void* pd = dlsym(RTLD_DEFAULT, "$s7SwiftUI4ViewMp");
    if (em && pd) { const void* arr[1] = {pd}; const void* md = em(1, nullptr, 1, arr);
      if ((uintptr_t)md > 4096) { uint64_t vwt = 0; memcpy(&vwt, (const void*)((uintptr_t)md - 8), 8); patch_xi24(vwt); } }
  }
}
/* guest metadata about to be used by the host: its value witnesses, or a class's destroy / ivar destroyer */
static void hostify_md(uint64_t md) {
#ifdef GSW_HAVE_GEN
  if (!md || !in_guest(md)) return;
  pthread_mutex_lock(&mu);
  uint64_t kind = *(const uint64_t*)(uintptr_t)md;
  if (kind < 0x800) patch_vwt(*(const uint64_t*)(uintptr_t)(md - 8));   /* value metadata (struct 0x200, enum 0x201, ...) */
  else {                                                      /* class: isa; Swift bits in the rodata word */
    patch_fn((uint64_t*)(uintptr_t)(md - 16), GSW_E_HEAPDESTROY);
    if (*(const uint64_t*)(uintptr_t)(md + 32) & 3) patch_fn((uint64_t*)(uintptr_t)(md + 72), GSW_E_HEAPDESTROY);
  }
  pthread_mutex_unlock(&mu);
#else
  (void)md;
#endif
}
/* swift_allocObject / swift_initStackObject: heap metadata (a class, a closure context or box) whose destroy is guest code */
static void* heapmd(void* m) {
#ifdef GSW_HAVE_GEN
  uint64_t md = (uint64_t)(uintptr_t)m;
  if (md && in_guest(md)) {
    pthread_mutex_lock(&mu); patch_fn((uint64_t*)(uintptr_t)(md - 16), GSW_E_HEAPDESTROY); pthread_mutex_unlock(&mu);
    if (*(const uint64_t*)(uintptr_t)md >= 0x800) hostify_md(md);
  }
#endif
  return m;
}
#ifdef GSW_HAVE_GEN
/* key path patterns (stdlib KeyPath.swift, _walkKeyPathPattern): every guest function the host runtime calls through one */
static uint32_t kw(uint64_t a) { uint32_t v; memcpy(&v, (const void*)(uintptr_t)a, 4); return v; }
static void kp_ref(uint64_t field) {                          /* a metadata reference: '\xff\x09' + relative accessor */
  uint64_t r = field + (int64_t)(int32_t)kw(field);
  if ((r & 1) && in_guest(r - 1) && *(const uint8_t*)(uintptr_t)(r - 1) == 0xFF && *(const uint8_t*)(uintptr_t)r == 9) retarget(r + 1, GSW_E_CPTR1);
}
/* a computed component's body at c (header payload pay): id (a resolver when unresolved by function call), getter,
   setter, then for arguments the layout function, witness table (absolute pointers) and initializer; end of the body */
static uint64_t kp_computed(uint64_t c, uint32_t pay, bool args) {
  if ((pay & 0xF) == 1) retarget(c, GSW_E_CPTR1);
  retarget(c + 4, GSW_E_KPGET); c += 8;
  if (pay & 0x400000) { retarget(c, GSW_E_KPSET); c += 4; }
  if (args && (pay & 0x80000)) {
    retarget(c, GSW_E_KPLAYOUT);
    if (int32_t w = (int32_t)kw(c + 4)) {
      uint64_t* t = (uint64_t*)(uintptr_t)(c + 4 + (int64_t)w);
      patch_fn(&t[0], GSW_E_KPDESTROY); patch_fn(&t[1], GSW_E_KPCOPY); patch_fn(&t[2], GSW_E_KPEQUALS); patch_fn(&t[3], GSW_E_KPHASH);
    }
    retarget(c + 8, GSW_E_KPINIT); c += 12;
  }
  return c;
}
#endif
/* a class method lookup ('...Mu', swift_lookUpClassMethod) returned fn for method descriptor desc: host code becomes a
   handle typed by the method's signature (untyped, so a call stops loudly, when the descriptor is not known); guest
   code (a guest override, a trampoline) stays */
static uint64_t host_method(uint64_t fn, uint64_t desc) {
  if (!fn || !host_code((const void*)(uintptr_t)fn)) return fn;
  for (int i = 0; i < GSW_NMDESC; i++)
    if (GSW_MDESC[i].desc && (uint64_t)(uintptr_t)GSW_MDESC[i].desc == desc) return code_to_guest(fn, GSW_MDESC[i].call);
  return code_to_guest(fn, nullptr);
}
/* swift_getKeyPath(pattern, arguments): a guest pattern's functions -> typed closures before the host instantiates it */
static void* keypath(void* pp) {
#ifdef GSW_HAVE_GEN
  uint64_t p = (uint64_t)(uintptr_t)pp;
  if (!p || !in_guest(p)) return pp;
  pthread_mutex_lock(&mu);
  /* once-token, then the walked pattern: generic environment, root type, leaf type, KVC string, KeyPathBuffer header */
  kp_ref(p + 8); kp_ref(p + 12);
  uint64_t c = p + 24, end = c + (kw(p + 20) & 0xFFFFFF);
  while (c < end) {
    uint32_t h = kw(c), disc = (h >> 24) & 0x7F, pay = h & 0xFFFFFF;
    c += 4;
    if (disc == 1 || disc == 3) c += (pay & 0x7FFFFF) >= 0x7FFFFD ? 4 : 0;   /* stored: an out-of-line / unresolved offset */
    else if (disc == 2) c = kp_computed(c, pay, true);
    else if (disc == 0) {                                     /* external: descriptor, generic args, then the local candidate */
      int32_t v = (int32_t)kw(c);
      uint64_t d = c + (int64_t)(v & ~1);
      if (v & 1) d = *(const uint64_t*)(uintptr_t)d;
      if (v && in_guest(d) && ((kw(d) >> 24) & 0x7F) == 2) kp_computed(d + 4, kw(d) & 0xFFFFFF, false);
      for (uint32_t k = 0; k < pay; k++) kp_ref(c + 4 + 4 * k);
      c += 4 * (1 + (uint64_t)pay);
      continue;                                               /* no component type between it and its candidate */
    }
    if (c < end) { kp_ref(c); c += 4; }                       /* the next component's type */
  }
  pthread_mutex_unlock(&mu);
#endif
  return pp;
}
/* GDYLD_VWT_TRACE=substr: log host value witness calls whose metadata type name contains substr (diagnostic) */
static const int VWT_MDREG[14] = {2, 1, 2, 2, 2, 2, 2, 3, -1, -1, -1, 1, 1, 2};
static const char* vwt_trace; static int vwt_trace_init;
static void vwt_typename(uint64_t md, char* out, size_t n) {
  out[0] = '?'; out[1] = 0;
  if (md < 4096) return;
  static void* tnp; static int tried;
  if (!tried) { tried = 1; tnp = dlsym(RTLD_DEFAULT, "swift_getTypeName"); }
  if (!tnp) return;
  struct TNH { const char* p; size_t n; };
  typedef TNH (*TNF)(const void*, bool) GSW_SWIFTCC;
  TNH r = ((TNF)(uintptr_t)tnp)((const void*)(uintptr_t)md, true);
  if (!r.p || !r.n) return;
  size_t k = r.n < n - 1 ? r.n : n - 1;
  memcpy(out, r.p, k); out[k] = 0;
}
static void vwt_dump(const char* tag, uint64_t p, int nw) {
  uint64_t w[4] = {0};
  bool ok = p > 4096 && go::read_mem(p, w, (size_t)nw * 8);
  char b[256]; int n = snprintf(b, sizeof b, "gsw: %s @%#llx =%s %#llx %#llx %#llx %#llx\n", tag, (unsigned long long)p,
                                ok ? "" : " (unreadable)", (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2], (unsigned long long)w[3]);
  if (n > 0) { ssize_t wr = write(2, b, (size_t)n); (void)wr; }
}
/* a call of host value witness a, slot s: value witnesses are C functions of pointer / 32-bit arguments; x0 gets 32 bits
   from the two that return unsigned (getEnumTagSinglePayload, getEnumTag) */
static void vwt_run(CPU* c, uint64_t a, int s) {
  if (__builtin_expect(!vwt_trace_init, 0)) { vwt_trace = getenv("GDYLD_VWT_TRACE"); vwt_trace_init = 1; }
  bool vt = vwt_trace && *vwt_trace && s >= 0 && s < 14 && VWT_MDREG[s] >= 0;
  if (vt) {
    uint64_t md = c->X[VWT_MDREG[s]]; char tn[320]; vwt_typename(md, tn, sizeof tn);
    vt = strstr(tn, vwt_trace) != nullptr;
    if (vt) {
      Dl_info di; const char* fn = "?";
      if (dladdr((void*)(uintptr_t)a, &di) && di.dli_sname) fn = di.dli_sname;
      char b[768]; int n = snprintf(b, sizeof b, "gsw: VWT%02d fn=%#llx(%s) s=%d md=%#llx type=%s x0=%#llx x1=%#llx x2=%#llx x3=%#llx x19=%#llx x20=%#llx x22=%#llx x30=%#llx sp=%#llx\n",
          s, (unsigned long long)a, fn, s, (unsigned long long)md, tn,
          (unsigned long long)c->X[0], (unsigned long long)c->X[1], (unsigned long long)c->X[2], (unsigned long long)c->X[3],
          (unsigned long long)c->X[19], (unsigned long long)c->X[20], (unsigned long long)c->X[22], (unsigned long long)c->X[30], (unsigned long long)c->SP);
      if (n > 0) { ssize_t wr = write(2, b, (size_t)n); (void)wr; }
      if (s == 0 || s == 2 || s == 3 || s == 4 || s == 5 || s == 7) {
        if (s == 0) { vwt_dump("VWT dst", c->X[0], 4); vwt_dump("VWT src", c->X[1], 4); }
        else if (s == 7) { vwt_dump("VWT dst", c->X[0], 4); }
        else { vwt_dump("VWT dst", c->X[0], 4); vwt_dump("VWT src", c->X[1], 4); }
      }
      void* bt[10]; int nb = backtrace(bt, 10);
      for (int bi = 0; bi < nb && bi < 7; bi++) {
        Dl_info di2; const char* bn = "?"; uint64_t bo = 0, bb = 0;
        if (dladdr(bt[bi], &di2)) { bn = di2.dli_sname ? di2.dli_sname : (di2.dli_fname ? di2.dli_fname : "?"); bb = (uint64_t)(uintptr_t)di2.dli_fbase; bo = (uint64_t)(uintptr_t)bt[bi] - (di2.dli_sname ? (uint64_t)(uintptr_t)di2.dli_saddr : bb); }
        char b2[256]; int n2 = snprintf(b2, sizeof b2, "gsw: VWT bt%d %p %s+%#llx base=%#llx\n", bi, bt[bi], bn, (unsigned long long)bo, (unsigned long long)bb);
        if (n2 > 0) { ssize_t wr = write(2, b2, (size_t)n2); (void)wr; }
      }
    }
  }
  uint64_t sx0 = c->X[0];
  TlsRestore g{tls_cur}; tls_cur = c;
  uint64_t r = ((uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t))(uintptr_t)a)(c->X[0], c->X[1], c->X[2], c->X[3]);
  c->X[0] = s == 6 || s == 11 ? (uint32_t)r : r;
  if (vt) {
    char b[320]; int n = snprintf(b, sizeof b, "gsw: VWT%02d done -> %#llx\n", s, (unsigned long long)c->X[0]);
    if (n > 0) { ssize_t wr = write(2, b, (size_t)n); (void)wr; }
    if (s == 0 || s == 2 || s == 3 || s == 4 || s == 5 || s == 7) vwt_dump("VWT post", sx0, 4);
  }
  if (trace) fprintf(stderr, "gsw: host value witness %d -> %llx\n", s, (unsigned long long)c->X[0]);
}
/* the guest called native code with no bridge (and no ObjC method has it as IMP): a host value witness, recognised from
   the metadata argument it passes (slot s takes the metadata in x[MDREG[s]]) whose witness table is host memory. The
   slot it was called in, else -1 (not called) */
static int host_vwt_call(CPU* c, uint64_t a) {
  static const int (&MDREG)[14] = VWT_MDREG;
  for (int s = 0; s < 14; s++) {
    if (MDREG[s] < 0) continue;
    uint64_t md = c->X[MDREG[s]], vwt = 0, fn = 0;
    if (md < 4096 + 8 || !go::read_mem(md - 8, &vwt, 8)) continue;   /* guest or host metadata: the host runtime writes host witnesses into guest VWTs too (swift_initStructMetadata) */
    if (!go::read_mem(vwt + 8 * (uint64_t)s, &fn, 8) || fn != a) continue;
    if (s >= 11) {
      uint32_t fl = 0;
      if (!go::read_mem(vwt + 80, &fl, 4) || !(fl & GSW_VWT_ENUM)) continue;
    }
    if (trace) fprintf(stderr, "gsw: host value witness %d of %llx\n", s, (unsigned long long)md), trace_call("vwt", c);
    vwt_run(c, a, s);
    return s;
  }
  return -1;
}
using RegFn = void (*)(const void*, const void*);
static void reg(const char* fn, uint64_t at, uint64_t len) {
  if (!len) return;
  RegFn f = (RegFn)dlsym(RTLD_DEFAULT, fn);
  if (!f) die_name("the host Swift runtime is not loaded (no registration entry point)", fn);
  f((const void*)(uintptr_t)at, (const void*)(uintptr_t)(at + len));
}
/* Swift records and host runtime registration for every guest image, before the ObjC classes: gobjc's Swift class
   registration runs the Swift metadata initializer, which calls back into the host Swift runtime and needs the relative
   record patches (trampolines), the registered type/protocol/conformance sections and the value witness tables */
static void map_records() {
  trace = getenv("GSW_TRACE") != nullptr;
  if (GSW_NEED_TRAMP) {                                       /* static record patches, or key path patterns to convert */
    CAPTR = GSW_NREL + GSW_TRAMP_DYN;
    size_t pg = (size_t)getpagesize(), code = ((size_t)CAPTR * GSW_TRAMP_SZ + pg - 1) & ~(pg - 1), data = ((size_t)CAPTR * 8 + pg - 1) & ~(pg - 1);
    unsigned char* t = (unsigned char*)mmap((void*)(uintptr_t)GSW_TRAMP_BASE, code + data, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (t != (unsigned char*)(uintptr_t)GSW_TRAMP_BASE) die("Swift trampoline area is not free at", GSW_TRAMP_BASE);
    TR_GUEST = (uint64_t*)calloc((size_t)CAPTR, 8); TR_SLOT = (uint64_t*)(uintptr_t)(t + code);
    for (int i = 0; i < CAPTR; i++) {                         /* jmp *slot(%rip); int3 padding */
      unsigned char* p = t + (size_t)i * GSW_TRAMP_SZ;
      int32_t d = (int32_t)((int64_t)(uintptr_t)&TR_SLOT[i] - (int64_t)(uintptr_t)(p + 6));
      p[0] = 0xFF; p[1] = 0x25; memcpy(p + 2, &d, 4); memset(p + 6, 0xCC, GSW_TRAMP_SZ - 6);
    }
    if (mprotect(t, code, PROT_READ | PROT_EXEC)) die("Swift trampoline mprotect failed", code);
    for (int i = 0; i < GSW_NREL; i++) {                      /* static records first: trampoline i stands for GSW_REL[i] */
      int32_t off; memcpy(&off, (const void*)(uintptr_t)GSW_REL[i].field, 4);
      tramp_field(GSW_REL[i].field, GSW_REL[i].field + (int64_t)off, GSW_REL[i].entry ? GSW_REL[i].entry : (const void*)&loud);
    }
  }
  for (int k = 0; k < NIMG; k++) {
    const GswSect& s = GSW_SECT[k];
    if (!s.ntypes && !s.nproto && !s.nprotos) continue;
    reg("swift_registerProtocols", s.protos, s.nprotos);
    reg("swift_registerTypeMetadataRecords", s.types, s.ntypes);
    reg("swift_registerProtocolConformances", s.proto, s.nproto);
  }
#ifdef GSW_HAVE_GEN
  for (int i = 0; i < GSW_NVWT; i++) { pthread_mutex_lock(&mu); patch_vwt(GSW_VWTS[i]); pthread_mutex_unlock(&mu); }
#endif
}
/* the rest of dyld's Swift image callbacks, after the ObjC classes and before any initializer */
static void map_images() {
#ifdef GSW_HAVE_GEN
  for (int i = 0; i < GSW_NRO; i++) {                         /* class_ro_t the Swift runtime hands to libobjc for classes it builds */
    uint64_t ro = GSW_RO[i].ro;
    *(uint64_t*)(uintptr_t)(ro + 32) = go::host_methods(0, GSW_RO[i].meta, *(const uint64_t*)(uintptr_t)(ro + 32), nullptr);
    go::fix_protolist(*(const uint64_t*)(uintptr_t)(ro + 40));
  }
#endif
  for (int i = 0; i < GSW_NEAGER; i++) {                     /* non-generic structs and enums only (compiler-made accessors) */
    uint64_t req = 0;
    hostify_md(gd::call_guest<uint64_t, uint64_t>(GSW_EAGER[i].accessor, req));
  }
}
}  // namespace gsw

static void gswift_class_fix(uint64_t cls) { gsw::hostify_md(cls); }   /* gobjc: a guest Swift class was registered */
