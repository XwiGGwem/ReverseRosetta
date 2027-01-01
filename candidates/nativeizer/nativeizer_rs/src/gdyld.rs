// gdyld: multi-image guest loader and AArch64 -> C -> x86-64 recompiler driver — Rust port of sbt/gdyld.py.

use crate::a64;
use crate::gdyld_hdr::{self as hdr, CmdOut};
use crate::gdyld_load::{self as load, HostBind as LoadHostBind, Image, Resolved};
use crate::gswift;
use crate::macho;
use crate::paths;
use crate::proc;
use crate::pyjson;
use crate::recompile as rc;
use crate::recompile_abi::{self as abi, AbiFn, FlagFacts, LiftFacts, Origin, Site};
use crate::recompile_cf::{self as cf, Reader};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const INLINE_BODY: &str = "static inline __attribute__((always_inline)) ";
pub const CXX_HEADERS: &[&str] = &["stdint.h", "string.h", "math.h", "wmmintrin.h"];
pub const CHUNK_INSNS: usize = 6000;
pub const OPTNONE_CASES: usize = 256;
pub const FLAT_O2_CASES: usize = 8192;
pub const IMPORT_BASE: u64 = 0x1F0000000;
pub const IMP_SLOT: u64 = 64;
pub const HANDLE_BASE: u64 = IMPORT_BASE + 0x8000000;
pub const HOST_MAIN_STACK: &str = "0x20000000";
pub const MAX64: u64 = u64::MAX;
pub const PRELUDE_BASE: &str = "#define GUEST_BASE 0x200000000ULL";

pub fn here() -> &'static str {
    paths::sbt_dir()
}
fn env_or(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}
fn progress_on() -> bool {
    std::env::var_os("NATIVEIZER_PROGRESS").is_some()
}
fn progress(frac: f64, msg: &str) {
    if progress_on() {
        use std::io::Write;
        let pct = (frac.clamp(0.0, 1.0) * 100.0).round() as i32;
        let mut e = std::io::stderr().lock();
        let _ = writeln!(e, "[progress] {}|{}", pct, msg);
        let _ = e.flush();
    }
}
pub fn nzcv_mode() -> String {
    env_or("GDYLD_NZCV", "nob")
}
pub fn chunk_cxx() -> bool {
    env_or("GDYLD_CHUNK_LANG", "c++") == "c++"
}
pub fn sanitize() -> String {
    let s = env_or("GDYLD_SANITIZE", "");
    if !matches!(s.as_str(), "" | "ubsan" | "asan" | "tsan") {
        panic!(
            "GDYLD_SANITIZE must be ubsan, asan, or tsan (got '{}')",
            s
        );
    }
    s
}
pub fn san_chunk_flags() -> Vec<String> {
    if sanitize() == "ubsan" {
        vec![
            "-fsanitize=undefined".into(),
            "-fno-sanitize=alignment".into(),
            "-fno-sanitize-recover=all".into(),
        ]
    } else {
        Vec::new()
    }
}
pub fn san_host_flags() -> Vec<String> {
    match sanitize().as_str() {
        "ubsan" => vec!["-fsanitize=undefined".into(), "-fno-sanitize-recover=all".into()],
        "asan" => vec!["-fsanitize=address".into()],
        "tsan" => vec!["-fsanitize=thread".into()],
        _ => Vec::new(),
    }
}
pub fn chunk_cflags() -> Vec<String> {
    let mut v: Vec<String> = vec![
        "-O2".into(),
        "-fno-strict-aliasing".into(),
        "-ffp-contract=off".into(),
        "-fno-stack-protector".into(),
    ];
    for x in env_or("GDYLD_CHUNK_XFLAGS", "").split_whitespace() {
        v.push(x.to_string());
    }
    for x in [
        "-mllvm",
        "-combiner-store-merging=false",
        "-mllvm",
        "-slp-threshold=1",
        "-mavx2",
        "-mfma",
        "-mbmi",
        "-mbmi2",
        "-mlzcnt",
        "-mpopcnt",
        "-mf16c",
        "-maes",
        "-mpclmul",
    ] {
        v.push(x.into());
    }
    v.extend(san_chunk_flags());
    v
}
pub fn pgo_flags() -> Vec<String> {
    let pgo = env_or("GDYLD_PGO", "");
    if pgo.is_empty() {
        Vec::new()
    } else if pgo == "generate" {
        vec!["-fprofile-instr-generate".into()]
    } else {
        let abs = std::fs::canonicalize(&pgo)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or(pgo.clone());
        let data = std::fs::read(&pgo).unwrap_or_default();
        let mut h = Sha256::new();
        h.update(&data);
        vec![
            format!("-fprofile-instr-use={}", abs),
            format!("-DGD_PGO={}", &hex::encode(h.finalize())[..16]),
        ]
    }
}
pub fn lto() -> bool {
    env_or("GDYLD_LTO", "") == "thin"
}
pub fn obj_cache() -> String {
    env_or("GDYLD_OBJCACHE", &Path::new(here()).join("build").join("objcache").to_string_lossy())
}

pub fn special() -> &'static HashMap<&'static str, &'static str> {
    static M: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    M.get_or_init(|| {
        let mut m = HashMap::new();
        for (k, v) in [
            ("_printf", "sp_printf"), ("_fprintf", "sp_fprintf"), ("_vprintf", "sp_vprintf"),
            ("_vfprintf", "sp_vfprintf"), ("_sprintf", "sp_sprintf"), ("_vsprintf", "sp_vsprintf"),
            ("_snprintf", "sp_snprintf"), ("_vsnprintf", "sp_vsnprintf"), ("_asprintf", "sp_asprintf"),
            ("_vasprintf", "sp_vasprintf"), ("_dprintf", "sp_dprintf"), ("_vdprintf", "sp_vdprintf"),
            ("_syslog", "sp_syslog"), ("_sscanf", "sp_sscanf"), ("_vsscanf", "sp_vsscanf"),
            ("_fscanf", "sp_fscanf"), ("_vfscanf", "sp_vfscanf"), ("_scanf", "sp_scanf"),
            ("_vscanf", "sp_vscanf"), ("_open", "sp_open"), ("_openat", "sp_openat"),
            ("_fcntl", "sp_fcntl"), ("_ioctl", "sp_ioctl"), ("_pthread_create", "sp_pthread_create"),
            ("___chkstk_darwin", "sp_chkstk"), ("__tlv_bootstrap", "sp_tlv"),
            ("___stack_chk_fail", "sp_stack_chk_fail"), ("dyld_stub_binder", "sp_stub_binder"),
            ("_sigaction", "sp_sigaction"), ("_dlsym", "sp_dlsym"), ("_dlopen", "sp_dlopen"),
            ("_dlclose", "sp_dlclose"), ("_dlerror", "sp_dlerror"), ("_setjmp", "sp_setjmp"),
            ("__setjmp", "sp__setjmp"), ("_sigsetjmp", "sp_sigsetjmp"), ("_longjmp", "sp_longjmp"),
            ("__longjmp", "sp__longjmp"), ("_siglongjmp", "sp_siglongjmp"),
            ("__tlv_atexit", "sp_tlv_atexit"), ("_exit", "sp_exit"),
            ("__dyld_find_unwind_sections", "sp_find_unwind"),
            ("__dyld_register_func_for_remove_image", "sp_nop"), ("_dladdr", "sp_dladdr"),
            ("_snprintf_l", "sp_snprintf_l"), ("_asprintf_l", "sp_asprintf_l"),
            ("_sscanf_l", "sp_sscanf_l"), ("_syslog$DARWIN_EXTSN", "sp_syslog"),
            ("___cxa_atexit", "sp_cxa_atexit"), ("___udivti3", "sp_udivti3"),
            ("___umodti3", "sp_umodti3"), ("___divti3", "sp_divti3"), ("___modti3", "sp_modti3"),
            ("_objc_msgSend", "sp_objc_msgSend"), ("_objc_msgSendSuper2", "sp_objc_msgSendSuper2"),
            ("_objc_msgSendSuper", "sp_objc_msgSendSuper"), ("_objc_retainBlock", "sp_objc_retainBlock"),
            ("__Block_copy", "sp_Block_copy"), ("__Block_object_assign", "sp_Block_object_assign"),
            ("_AudioUnitSetProperty", "sp_AudioUnitSetProperty"), ("_NSLog", "sp_NSLog"),
            ("_NSLogv", "sp_NSLogv"), ("_swprintf", "sp_swprintf"), ("_vswprintf", "sp_vswprintf"),
            ("_CFStringCreateWithFormat", "sp_CFStringCreateWithFormat"),
            ("_CFStringCreateWithFormatAndArguments", "sp_CFStringCreateWithFormatAndArguments"),
            ("_CFStringAppendFormat", "sp_CFStringAppendFormat"),
            ("_CFStringAppendFormatAndArguments", "sp_CFStringAppendFormatAndArguments"),
            ("_fts_open", "sp_fts_open"), ("_fts_read", "sp_fts_read"),
            ("_fts_children", "sp_fts_children"), ("_fts_close", "sp_fts_close"),
            ("_fts_set", "sp_fts_set"), ("___sprintf_chk", "sp_sprintf_chk"),
            ("___snprintf_chk", "sp_snprintf_chk"), ("___vsprintf_chk", "sp_vsprintf_chk"),
            ("___vsnprintf_chk", "sp_vsnprintf_chk"), ("__NSGetExecutablePath", "sp_NSGetExecutablePath"),
            ("_objc_autoreleaseReturnValue", "sp_objc_autoreleaseReturnValue"),
            ("_objc_retainAutoreleaseReturnValue", "sp_objc_retainAutoreleaseReturnValue"),
            ("_objc_retainAutoreleasedReturnValue", "sp_objc_retainAutoreleasedReturnValue"),
            ("_objc_claimAutoreleasedReturnValue", "sp_objc_retainAutoreleasedReturnValue"),
            ("_objc_unsafeClaimAutoreleasedReturnValue", "sp_objc_unsafeClaimAutoreleasedReturnValue"),
            ("_class_addMethod", "sp_class_addMethod"), ("_class_replaceMethod", "sp_class_replaceMethod"),
            ("_method_setImplementation", "sp_method_setImplementation"),
            ("_method_invoke", "sp_method_invoke"),
            ("_method_getImplementation", "sp_method_getImplementation"),
            ("_class_getMethodImplementation", "sp_class_getMethodImplementation"),
            ("_imp_implementationWithBlock", "sp_imp_implementationWithBlock"),
            ("_objc_disposeClassPair", "sp_objc_disposeClassPair"),
            ("___objc_personality_v0", "sp_objc_personality"),
            ("_objc_begin_catch", "sp_objc_begin_catch"), ("_objc_end_catch", "sp_objc_end_catch"),
            ("_objc_exception_rethrow", "sp_objc_exception_rethrow"),
        ] {
            m.insert(k, v);
        }
        m
    })
}
pub fn heap_route() -> &'static HashMap<&'static str, &'static str> {
    static M: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    M.get_or_init(|| {
        [
            ("_malloc", "gd_heap_malloc"), ("_calloc", "gd_heap_calloc"),
            ("_aligned_alloc", "gd_heap_aligned_alloc"), ("_malloc_zone_malloc", "gd_heap_zone_malloc"),
            ("_malloc_zone_free", "gd_heap_zone_free"), ("_malloc_zone_realloc", "gd_heap_zone_realloc"),
        ]
        .into_iter()
        .collect()
    })
}
pub fn abi_route() -> &'static HashMap<&'static str, &'static str> {
    static M: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    M.get_or_init(|| {
        [
            ("_SSLGetSupportedCiphers", "AbiNarrowGet<uint16_t, &::SSLGetSupportedCiphers>"),
            ("_SSLGetEnabledCiphers", "AbiNarrowGet<uint16_t, &::SSLGetEnabledCiphers>"),
            ("_SSLSetEnabledCiphers", "AbiWidenSet<uint16_t, &::SSLSetEnabledCiphers>"),
            ("_SSLGetNegotiatedCipher", "AbiNarrowOne<uint16_t, &::SSLGetNegotiatedCipher>"),
        ]
        .into_iter()
        .collect()
    })
}
pub fn traps_set() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "___cxa_throw", "___cxa_rethrow", "___cxa_allocate_exception", "___cxa_begin_catch",
            "___cxa_end_catch", "__Unwind_Resume", "__Unwind_RaiseException", "_vfork",
            "_makecontext", "_swapcontext", "_getcontext", "_setcontext",
        ]
        .into_iter()
        .collect()
    })
}
pub fn leaf_imports() -> &'static HashSet<String> {
    static S: OnceLock<HashSet<String>> = OnceLock::new();
    S.get_or_init(|| {
        "memcmp bcmp memcpy memmove memset bzero memchr memset_pattern4 memset_pattern8 memset_pattern16 \
strlen strnlen strcmp strncmp strcpy strncpy strlcpy strlcat strcat strncat strchr strrchr strstr \
strcasecmp strncasecmp wcslen wmemcmp wmemcpy wmemmove wmemset abs labs llabs \
sqrt sqrtf sin sinf cos cosf tan tanf asin asinf acos acosf atan atanf atan2 atan2f exp expf exp2 exp2f \
log logf log2 log2f log10 log10f pow powf floor floorf ceil ceilf round roundf trunc truncf fmod fmodf \
sinh sinhf cosh coshf tanh tanhf hypot hypotf cbrt cbrtf lround lroundf llround llroundf expm1 expm1f \
log1p log1pf __sincos_stret __sincosf_stret"
            .split_whitespace()
            .map(|n| format!("_{}", n))
            .collect()
    })
}
pub fn leaf_direct() -> &'static HashMap<&'static str, &'static str> {
    static M: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    M.get_or_init(|| {
        [
            ("_memcpy", "c->X[0]=(uint64_t)(uintptr_t)memcpy(GDL_P(0),GDL_P(1),(size_t)c->X[2])"),
            ("_memmove", "c->X[0]=(uint64_t)(uintptr_t)memmove(GDL_P(0),GDL_P(1),(size_t)c->X[2])"),
            ("_memset", "c->X[0]=(uint64_t)(uintptr_t)memset(GDL_P(0),(int)c->X[1],(size_t)c->X[2])"),
            ("_memchr", "c->X[0]=(uint64_t)(uintptr_t)memchr(GDL_P(0),(int)c->X[1],(size_t)c->X[2])"),
            ("_memcmp", "c->X[0]=(uint64_t)(int64_t)memcmp(GDL_P(0),GDL_P(1),(size_t)c->X[2])"),
            ("_strlen", "c->X[0]=(uint64_t)strlen((const char*)GDL_P(0))"),
            ("_strcmp", "c->X[0]=(uint64_t)(int64_t)strcmp((const char*)GDL_P(0),(const char*)GDL_P(1))"),
            ("_strncmp", "c->X[0]=(uint64_t)(int64_t)strncmp((const char*)GDL_P(0),(const char*)GDL_P(1),(size_t)c->X[2])"),
        ]
        .into_iter()
        .collect()
    })
}
pub fn noreturn_set() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "___stack_chk_fail", "_abort", "_exit", "__exit", "__Exit", "_quick_exit", "___assert_rtn",
            "_longjmp", "_siglongjmp", "__longjmp", "___cxa_throw", "___cxa_rethrow",
            "___cxa_bad_cast", "___cxa_bad_typeid", "___cxa_throw_bad_array_new_length",
            "___cxa_call_unexpected", "___cxa_pure_virtual", "___cxa_deleted_virtual",
            "__Unwind_Resume", "__ZSt9terminatev", "_objc_exception_throw", "_objc_exception_rethrow",
            "_objc_terminate", "_pthread_exit", "_err", "_errx", "_verr", "_verrx",
        ]
        .into_iter()
        .collect()
    })
}
pub fn ldbl_math() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        "acosl asinl atanl atan2l cosl sinl tanl acoshl asinhl atanhl coshl sinhl tanhl expl exp2l expm1l logl log10l log2l log1pl logbl modfl ldexpl frexpl ilogbl scalbnl scalblnl cbrtl fabsl hypotl powl sqrtl erfl erfcl lgammal tgammal ceill floorl nearbyintl rintl lrintl llrintl roundl lroundl llroundl truncl fmodl remainderl remquol copysignl nanl nextafterl nexttowardl fdiml fmaxl fminl fmal"
            .split_whitespace().collect()
    })
}
pub fn ldbl_alias() -> &'static HashMap<&'static str, &'static str> {
    static M: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    M.get_or_init(|| {
        [
            ("strtold", "strtod"), ("wcstold", "wcstod"), ("strtold_l", "strtod_l"),
            ("wcstold_l", "wcstod_l"), ("nexttowardl", "nextafter"),
        ]
        .into_iter().collect()
    })
}

// ---------- VM reader / image helpers ----------

pub struct VmReader<'a> {
    pub img: &'a Image,
    rebase_at: RefCell<Option<HashMap<u64, u64>>>,
    symbol_addrs: RefCell<Option<Vec<u64>>>,
}
impl<'a> VmReader<'a> {
    pub fn new(img: &'a Image) -> Self {
        VmReader {
            img,
            rebase_at: RefCell::new(None),
            symbol_addrs: RefCell::new(None),
        }
    }
}
impl<'a> Reader for VmReader<'a> {
    fn read_bytes(&self, a: u64, n: usize) -> Option<Vec<u8>> {
        let s = self.img.segs.iter().find(|s| {
            s.vmaddr <= a
                && a + n as u64 <= s.vmaddr + s.filesize
                && self.img.ro_segs.contains(&s.name)
        })?;
        let off = (s.fileoff + a - s.vmaddr) as usize;
        Some(self.img.data[off..off + n].to_vec())
    }
    fn read_ptrs(&self, a: u64, n: usize) -> Option<Vec<Option<u64>>> {
        let sect = self
            .img
            .sects
            .iter()
            .find(|s| s.addr <= a && a < s.addr + s.size)?;
        if !(self.img.ro_segs.contains(&sect.seg) || self.img.fixed_segs.contains(&sect.seg)) {
            return None;
        }
        if self.rebase_at.borrow().is_none() {
            let m: HashMap<u64, u64> = self.img.rebases.iter().copied().collect();
            *self.rebase_at.borrow_mut() = Some(m);
        }
        if self.symbol_addrs.borrow().is_none() {
            let syms = load::section_symbols(self.img);
            let mut vals: Vec<u64> = syms.values().copied().collect();
            vals.sort();
            vals.dedup();
            *self.symbol_addrs.borrow_mut() = Some(vals);
        }
        let syms = self.symbol_addrs.borrow();
        let syms = syms.as_ref().unwrap();
        let k = syms.partition_point(|x| *x <= a);
        let mut end = std::cmp::min(a + n as u64, sect.addr + sect.size);
        if k < syms.len() {
            end = std::cmp::min(end, syms[k]);
        }
        let ra = self.rebase_at.borrow();
        let ra = ra.as_ref().unwrap();
        let mut out = Vec::new();
        let mut w = a;
        while w + 8 <= end {
            out.push(ra.get(&w).copied());
            w += 8;
        }
        Some(out)
    }
}

pub fn read_vm_bytes(img: &Image, a: u64, n: usize) -> Option<Vec<u8>> {
    VmReader::new(img).read_bytes(a, n)
}

pub fn relative_imps(img: &Image) -> HashSet<u64> {
    let mut targets = HashSet::new();
    for s in &img.sects {
        if s.name != "__objc_methlist" {
            continue;
        }
        let data = &img.data[s.off as usize..s.off as usize + s.size as usize];
        let mut pos = 0usize;
        while pos + 8 <= data.len() {
            let flags = load::rd_u32(data, pos);
            let count = load::rd_u32(data, pos + 4);
            if flags == 0 {
                pos += 4;
                continue;
            }
            let stride = (flags & 0xfffc) as usize;
            let end = pos + 8 + count as usize * stride;
            if stride < 12 || end > data.len() {
                panic!("invalid Objective-C method list");
            }
            if flags & 0x80000000 != 0 {
                let mut field = pos + 16;
                while field < end {
                    let delta = load::rd_i32(data, field);
                    if delta != 0 {
                        targets.insert(
                            s.addr
                                .wrapping_add(field as u64)
                                .wrapping_add(delta as i64 as u64),
                        );
                    }
                    field += stride;
                }
            }
            pos = end;
        }
    }
    targets
}

pub fn pointer_refs(img: &Image) -> Vec<(u64, u64)> {
    let mut exact: HashSet<u64> = relative_imps(img);
    for (_a, t) in &img.rebases {
        exact.insert(*t);
    }
    let mut out: HashSet<(u64, u64)> = exact.into_iter().map(|t| (t, t + 1)).collect();
    for (a, n, o) in load::code_sections(img) {
        let raw = &img.data[o as usize..o as usize + n as usize];
        out.extend(cf::code_refs(a, raw));
    }
    let mut v: Vec<(u64, u64)> = out.into_iter().collect();
    v.sort();
    v
}

fn upper_bound_refs(refs: &[(u64, u64)], key: (u64, u64)) -> usize {
    refs.partition_point(|r| (*r) <= key)
}
fn lower_bound_refs(refs: &[(u64, u64)], key: (u64, u64)) -> usize {
    refs.partition_point(|r| (*r) < key)
}

pub fn address_taken(img: &Image, refs: &[(u64, u64)], addrs: &HashSet<u64>) -> HashSet<u64> {
    let exported: HashSet<u64> = img
        .exports
        .values()
        .filter(|e| e.kind == "regular")
        .map(|e| img.vm_base + e.value)
        .collect();
    let mut taken = HashSet::new();
    for &a in addrs {
        let mut k = upper_bound_refs(refs, (a, MAX64));
        while k > 0 && (refs[k - 1].0 as i128) > (a as i128 - 0x1000) {
            k -= 1;
            if refs[k].0 <= a && a < refs[k].1 {
                taken.insert(a);
                break;
            }
        }
    }
    for a in addrs {
        if exported.contains(a) {
            taken.insert(*a);
        }
    }
    taken
}

pub fn interior_pointers(img: &Image, refs_in: Option<&[(u64, u64)]>) -> Vec<u64> {
    let refs_owned;
    let refs = match refs_in {
        Some(r) => r,
        None => {
            refs_owned = pointer_refs(img);
            &refs_owned
        }
    };
    let bounds = load::function_bounds(img);
    let starts: Vec<u64> = bounds.iter().map(|b| b.0).collect();
    let mut out: HashSet<u64> = HashSet::new();
    for &(lo, hi) in refs {
        let a = std::cmp::max(0isize, starts.partition_point(|s| *s <= lo) as isize - 1) as usize;
        let b = starts.partition_point(|s| *s < hi);
        for k in a..b {
            let w = std::cmp::max(lo, starts[k] + 1);
            if w < std::cmp::min(hi, bounds[k].1) {
                out.insert(w);
            }
        }
    }
    let mut v: Vec<u64> = out.into_iter().collect();
    v.sort();
    v
}

pub fn refs_meeting(
    refs: Option<&[(u64, u64)]>,
    lo: u64,
    hi: u64,
) -> Option<Vec<(u64, u64)>> {
    let refs = refs?;
    let a = lower_bound_refs(refs, (lo.saturating_sub(0x1000), 0));
    let b = lower_bound_refs(refs, (hi, 0));
    Some(
        refs[a..b]
            .iter()
            .copied()
            .filter(|r| r.1 > lo)
            .collect(),
    )
}

pub fn abi_ok(img: &Image) -> String {
    if std::env::var("GDYLD_ABI").ok().as_deref() == Some("0") {
        return "GDYLD_ABI=0".into();
    }
    if img.deps.iter().any(|(n, _)| n.contains("/libswift")) {
        return "links Swift".into();
    }
    String::new()
}

pub fn noreturn_starts(img: &Image) -> HashSet<u64> {
    let mut out = HashSet::new();
    for (addr, size, off) in load::code_sections(img) {
        let mut starts: Vec<u64> = img
            .fstarts
            .iter()
            .copied()
            .filter(|a| *a >= addr && *a < addr + size)
            .collect();
        starts.sort();
        for i in 0..starts.len() {
            let lo = starts[i];
            let hi = if i + 1 < starts.len() {
                starts[i + 1]
            } else {
                addr + size
            };
            let mut back = false;
            let mut pc = lo;
            while pc < hi.saturating_sub(3) {
                let p = off + (pc - addr) as u32;
                let w = load::rd_u32(&img.data, p as usize);
                if w & 0xFE000000 == 0xD6000000 && matches!((w >> 21) & 0xF, 0 | 2) {
                    back = true;
                    break;
                }
                let d: Option<i64> = if w & 0xFC000000 == 0x14000000 {
                    Some(((w & 0x3FFFFFF) << 2) as i64)
                } else if w & 0xFF000010 == 0x54000000 || w & 0x7E000000 == 0x34000000 {
                    Some((((w >> 5) & 0x7FFFF) << 2) as i64)
                } else if w & 0x7E000000 == 0x36000000 {
                    Some((((w >> 5) & 0x3FFF) << 2) as i64)
                } else {
                    None
                };
                if let Some(d) = d {
                    let bits: u32 = if w & 0xFC000000 == 0x14000000 {
                        28
                    } else if w & 0x7E000000 != 0x36000000 {
                        21
                    } else {
                        16
                    };
                    let dd = if (d >> (bits - 1)) & 1 != 0 {
                        d - (1i64 << bits)
                    } else {
                        d
                    };
                    let t = pc as i64 + dd;
                    if !(t >= lo as i64 && t < hi as i64) {
                        back = true;
                        break;
                    }
                }
                pc += 4;
            }
            if !back {
                out.insert(lo);
            }
        }
    }
    out
}

pub fn noreturn_stubs(img: &Image) -> HashSet<u64> {
    let bound: HashMap<u64, String> = img
        .binds
        .iter()
        .map(|(a, _o, n, _w, _ad)| (*a, n.clone()))
        .collect();
    let named = |n: &str| -> bool {
        noreturn_set().contains(n)
            || ((n.starts_with("__ZNSt3__1") || n.starts_with("__ZNKSt3__1"))
                && n.contains("__throw_"))
    };
    load::stub_gots(img)
        .into_iter()
        .filter(|(_, g)| named(bound.get(g).map(|s| s.as_str()).unwrap_or("")))
        .map(|(s, _)| s)
        .collect()
}

pub fn msg_gots(img: &Image) -> HashMap<u64, usize> {
    let mut out = HashMap::new();
    for (a, _o, n, _w, _ad) in &img.binds {
        match n.as_str() {
            "_objc_msgSend" => {
                out.insert(*a, 0usize);
            }
            "_objc_msgSendSuper" => {
                out.insert(*a, 1usize);
            }
            "_objc_msgSendSuper2" => {
                out.insert(*a, 2usize);
            }
            _ => {}
        }
    }
    out
}
pub fn setjmp_stubs(img: &Image) -> HashSet<u64> {
    let bound: HashMap<u64, String> = img
        .binds
        .iter()
        .map(|(a, _o, n, _w, _ad)| (*a, n.clone()))
        .collect();
    let sj: HashSet<&str> = ["_setjmp", "__setjmp", "_sigsetjmp"].into_iter().collect();
    load::stub_gots(img)
        .into_iter()
        .filter(|(_, g)| bound.get(g).map(|n| sj.contains(n.as_str())).unwrap_or(false))
        .map(|(s, _)| s)
        .collect()
}
pub fn resume_points(insns: &[a64::Insn], pads: &[u64], sj: &HashSet<u64>) -> Vec<u64> {
    let mut s: HashSet<u64> = pads.iter().copied().collect();
    for i in insns {
        if i.mnemonic == "bl"
            && i.operands.get(0).map(|o| o.ty == a64::OP_IMM).unwrap_or(false)
            && sj.contains(&(i.operands[0].imm as u64))
        {
            s.insert(i.address + 4);
        }
    }
    let mut v: Vec<u64> = s.into_iter().collect();
    v.sort();
    v
}
pub fn raw_branch_target(w: u32, a: u64) -> Option<u64> {
    let sx = |v: u32, bits: u32| -> i64 {
        if (v >> (bits - 1)) & 1 != 0 {
            v as i64 - (1i64 << bits)
        } else {
            v as i64
        }
    };
    if w & 0x7C000000 == 0x14000000 {
        return Some(a.wrapping_add((4 * sx(w & 0x3FFFFFF, 26)) as i64 as u64));
    }
    if w & 0xFF000000 == 0x54000000 || w & 0x7E000000 == 0x34000000 {
        return Some(a.wrapping_add((4 * sx((w >> 5) & 0x7FFFF, 19)) as i64 as u64));
    }
    if w & 0x7E000000 == 0x36000000 {
        return Some(a.wrapping_add((4 * sx((w >> 5) & 0x3FFF, 14)) as i64 as u64));
    }
    None
}
pub fn interior_candidates(img: &Image, bounds: &[(u64, u64)]) -> HashMap<u64, Vec<(u64, u64)>> {
    let starts: Vec<u64> = bounds.iter().map(|b| b.0).collect();
    let mut out: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
    for (addr, size, off) in load::code_sections(img) {
        let n = (size / 4) as usize;
        for i in 0..n {
            let w = load::rd_u32(&img.data, off as usize + 4 * i);
            let pc = addr + 4 * i as u64;
            let t = match raw_branch_target(w, pc) {
                Some(t) => t,
                None => continue,
            };
            let g = starts.partition_point(|s| *s <= pc) as i64 - 1;
            let f = starts.partition_point(|s| *s <= t) as i64 - 1;
            if g >= 0
                && f >= 0
                && f != g
                && t != starts[f as usize]
                && t < bounds[f as usize].1
                && pc < bounds[g as usize].1
            {
                out.entry(starts[g as usize]).or_default().push((pc, t));
            }
        }
    }
    out
}
pub fn interior_entries(
    img: &Image,
    bounds: &[(u64, u64)],
    pads: &HashMap<u64, Vec<u64>>,
    sj: &HashSet<u64>,
    ptrs: &[u64],
    refs: Option<&[(u64, u64)]>,
) -> HashMap<u64, Vec<u64>> {
    let cands = interior_candidates(img, bounds);
    let starts: Vec<u64> = bounds.iter().map(|b| b.0).collect();
    let read = VmReader::new(img);
    let mut ents: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut todo: BinaryHeap<std::cmp::Reverse<u64>> = cands.keys().map(|k| std::cmp::Reverse(*k)).collect();
    let mut in_todo: HashSet<u64> = cands.keys().copied().collect();
    while let Some(std::cmp::Reverse(g)) = todo.pop() {
        in_todo.remove(&g);
        let idx = starts.partition_point(|s| *s < g);
        let (lo, hi) = bounds[idx];
        let off = load::vm_index(img, lo);
        let insns = a64::disasm(&img.data[off..off + (hi - lo) as usize], lo);
        let mut roots: Vec<u64> = vec![lo];
        roots.extend(resume_points(&insns, pads.get(&lo).map(|v| v.as_slice()).unwrap_or(&[]), sj));
        if let Some(es) = ents.get(&lo) {
            roots.extend(es.iter().copied());
        }
        let k = ptrs.partition_point(|x| *x <= lo);
        let inside = k < ptrs.len() && ptrs[k] < hi;
        let rm = refs_meeting(refs, lo, hi);
        let (reached, _brs, _fb) =
            cf::reach(&insns, &roots, Some(&read), inside, rm.as_deref());
        let at: HashMap<u64, usize> = insns
            .iter()
            .enumerate()
            .map(|(n, i)| (i.address, n))
            .collect();
        for (s, t) in cands[&g].clone() {
            let x = match at.get(&s) {
                Some(x) => *x,
                None => continue,
            };
            let ins = &insns[x];
            if !reached.contains(&s)
                || ins.operands.is_empty()
                || ins.operands.last().unwrap().ty != a64::OP_IMM
                || ins.operands.last().unwrap().imm as u64 != t
            {
                continue;
            }
            let m = ins.mnemonic.as_str();
            if !(cf::is_branch_imm(m) || m == "bl" || m.starts_with("b.") || m.starts_with("bc.")) {
                continue;
            }
            let f = starts[starts.partition_point(|s| *s <= t) - 1];
            let e = ents.entry(f).or_default();
            if !e.contains(&t) {
                e.push(t);
                e.sort();
                if cands.contains_key(&f) && !in_todo.contains(&f) {
                    todo.push(std::cmp::Reverse(f));
                    in_todo.insert(f);
                }
            }
        }
    }
    ents
}

// Lift context and results

pub struct LiftCtx<'a> {
    pub img: &'a Image,
    pub refs: &'a [(u64, u64)],
    pub ptrs: &'a [u64],
    pub gots: &'a HashMap<u64, u64>,
    pub msg: &'a HashMap<u64, usize>,
    pub abi: bool,
    pub noret: &'a HashSet<u64>,
}

pub type Unsupported = (u64, String, String);

impl<'a> LiftCtx<'a> {
    pub fn lift(
        &self,
        insns: &[a64::Insn],
        fstarts: &HashSet<u64>,
        cname: &str,
        resume: &[u64],
        rejoin: &HashSet<u64>,
    ) -> (
        String,
        Vec<Unsupported>,
        HashSet<u64>,
        &'static str,
        Option<LiftFacts>,
    ) {
        let read = VmReader::new(self.img);
        let lo = insns[0].address;
        let hi = insns.last().unwrap().address + insns.last().unwrap().size as u64;
        let k = self.ptrs.partition_point(|x| *x <= lo);
        let inside = k < self.ptrs.len() && self.ptrs[k] < hi;
        let rm = refs_meeting(Some(self.refs), lo, hi);
        rc::lift_function_x_lift(
            insns,
            fstarts,
            cname,
            if resume.is_empty() { None } else { Some(resume) },
            Some(&read),
            inside,
            true,
            Some(self.gots),
            true,
            Some(self.msg),
            self.abi,
            self.noret,
            rm.as_deref(),
            rejoin,
        )
    }
}

pub struct FunctionSrc {
    pub ads: Vec<u64>,
    pub src: String,
    pub ni: usize,
    pub uns: Vec<Unsupported>,
    pub resumable: bool,
    pub fc: Option<LiftFacts>,
    pub eh: String,
}

pub struct SourceContext {
    pub fset: HashSet<u64>,
    pub sj: HashSet<u64>,
    pub pads: HashMap<u64, Vec<u64>>,
    pub intr: HashMap<u64, String>,
}

pub fn source_context(img: &Image, entries: &HashMap<u64, Vec<u64>>) -> SourceContext {
    let bounds = load::function_bounds(img);
    let mut fset: HashSet<u64> = bounds.iter().map(|b| b.0).collect();
    for es in entries.values() {
        fset.extend(es.iter().copied());
    }
    let sj = setjmp_stubs(img);
    let pads = load::eh_resume_points(img, &bounds);
    let mut intr = HashMap::new();
    if img.id() == load::LIBUNWIND {
        let syms = load::section_symbols(img);
        let name = "___libunwind_Registers_arm64_jumpto";
        match syms.get(name) {
            Some(a) => {
                intr.insert(*a, "gd_jumpto".to_string());
            }
            None => panic!("{}: intrinsic symbol {} missing", img.path, name),
        }
    }
    SourceContext {
        fset,
        sj,
        pads,
        intr,
    }
}

pub fn eh_wrappers(k: usize, body: &str, arr: &str, nrp: usize, entries: &[(u64, i64)]) -> String {
    let mut out = vec![format!(
        "extern \"C\" void {}(CPU*, int); extern \"C\" const uint64_t {}[];",
        body, arr
    )];
    for (a, e) in entries {
        let call = format!("gd_eh_drive<{}>(c, {}, {}, {});", body, arr, nrp, e);
        out.push(if *e < 0 {
            format!("extern \"C\" void m{}_{:x}(CPU* c) {{ {} }}", k, a, call)
        } else {
            format!(
                "extern \"C\" void m{}_{:x}(CPU* c) {{ uint64_t ra = c->X[30]; {} if (!c->unw && c->X[30] != ra) c->unw = c->X[30]; }}",
                k, a, call
            )
        });
    }
    out.join("\n") + "\n"
}
pub fn eh_wrappers_cxx(body: &str, arr: &str, nrp: usize, entries: &[(u64, i64)]) -> String {
    let mut s = String::new();
    for (a, e) in entries {
        if *e < 0 {
            s += &format!(
                "void func_{:x}(CPU* c) {{ gd_eh_drive<{}>(c, {}, {}, {}); }}\n",
                a, body, arr, nrp, e
            );
        } else {
            s += &format!(
                "void func_{:x}(CPU* c) {{ uint64_t ra = c->X[30]; gd_eh_drive<{}>(c, {}, {}, {}); if (!c->unw && c->X[30] != ra) c->unw = c->X[30]; }}\n",
                a, body, arr, nrp, e
            );
        }
    }
    s
}

pub fn cpu_typedefs() -> String {
    let lines: Vec<&str> = rc::C_PRELUDE
        .lines()
        .filter(|ln| {
            ln.starts_with("typedef float gv4f")
                || ln.starts_with("typedef union {")
                || ln.starts_with("typedef struct { uint64_t X[31]")
        })
        .collect();
    assert_eq!(lines.len(), 3, "recompile.C_PRELUDE CPU typedefs changed shape");
    lines.join("\n")
}

pub fn eh_helpers() -> String {
    [
        "struct GuestResume { uint64_t sp, pc; CPU regs; };",
        "static __attribute__((noinline, cold)) int gd_eh_take(CPU* c, GuestResume& r, const uint64_t* rp, int n, int e0, uint64_t sp0) {",
        "  if (r.sp > sp0 || (r.sp == sp0 && e0 < 0)) throw;",
        "  int e = -1;",
        "  for (int i = 0; i < n; i++) if (rp[i] == r.pc) e = i;",
        "  if (e < 0 && r.sp == sp0) throw;",
        "  if (e < 0) gd_die(\"non-local transfer: target pc is not a resume point of the frame that owns the target SP\", r.pc);",
        "  *c = r.regs;",
        "  return e;",
        "}",
        "static __attribute__((noinline, cold)) void gd_eh_loop(void (*b)(CPU*, int), CPU* c, const uint64_t* rp, int n, int e0, uint64_t sp0, int e) {",
        "  for (;;) {",
        "    try { b(c, e); return; }",
        "    catch (GuestResume& r) { e = gd_eh_take(c, r, rp, n, e0, sp0); }",
        "  }",
        "}",
        "template<void (*B)(CPU*, int)> static inline __attribute__((always_inline)) void gd_eh_drive(CPU* c, const uint64_t* rp, int n, int e0) {",
        "  uint64_t sp0 = c->SP; int e;",
        "  try { B(c, e0); return; }",
        "  catch (GuestResume& r) { e = gd_eh_take(c, r, rp, n, e0, sp0); }",
        "  gd_eh_loop(B, c, rp, n, e0, sp0, e);                  /* by pointer: B keeps one direct call, which a C++ chunk can inline */",
        "}",
        "",
    ]
    .join("\n")
}
pub fn eh_helpers_def() -> String {
    [
        "struct GuestResume { uint64_t sp, pc; CPU regs; };",
        "extern \"C\" int gd_eh_take(CPU* c, GuestResume& r, const uint64_t* rp, int n, int e0, uint64_t sp0) {",
        "  if (r.sp > sp0 || (r.sp == sp0 && e0 < 0)) throw;",
        "  int e = -1;",
        "  for (int i = 0; i < n; i++) if (rp[i] == r.pc) e = i;",
        "  if (e < 0 && r.sp == sp0) throw;",
        "  if (e < 0) gd_die(\"non-local transfer: target pc is not a resume point of the frame that owns the target SP\", r.pc);",
        "  *c = r.regs;",
        "  return e;",
        "}",
        "extern \"C\" void gd_eh_loop(void (*b)(CPU*, int), CPU* c, const uint64_t* rp, int n, int e0, uint64_t sp0, int e) {",
        "  for (;;) {",
        "    try { b(c, e); return; }",
        "    catch (GuestResume& r) { e = gd_eh_take(c, r, rp, n, e0, sp0); }",
        "  }",
        "}",
        "extern \"C\" void gd_eh_drive_fn(void (*B)(CPU*, int), CPU* c, const uint64_t* rp, int n, int e0) {",
        "  uint64_t sp0 = c->SP; int e;",
        "  try { B(c, e0); return; }",
        "  catch (GuestResume& r) { e = gd_eh_take(c, r, rp, n, e0, sp0); }",
        "  gd_eh_loop(B, c, rp, n, e0, sp0, e);",
        "}",
        "",
    ]
    .join("\n")
}
pub fn eh_helpers_decl() -> String {
    [
        "struct GuestResume { uint64_t sp, pc; CPU regs; };",
        "extern \"C\" int gd_eh_take(CPU* c, GuestResume& r, const uint64_t* rp, int n, int e0, uint64_t sp0);",
        "extern \"C\" void gd_eh_loop(void (*b)(CPU*, int), CPU* c, const uint64_t* rp, int n, int e0, uint64_t sp0, int e);",
        "extern \"C\" void gd_eh_drive_fn(void (*B)(CPU*, int), CPU* c, const uint64_t* rp, int n, int e0);",
        "template<void (*B)(CPU*, int)> static inline __attribute__((always_inline)) void gd_eh_drive(CPU* c, const uint64_t* rp, int n, int e0) {",
        "  gd_eh_drive_fn(B, c, rp, n, e0);",
        "}",
        "",
    ]
    .join("\n")
}
pub fn eh_prelude() -> String {
    [
        "/* generated by gdyld.py: C++ wrappers of translated functions with resume points */",
        "#include <stdint.h>",
        &cpu_typedefs(),
        "extern \"C\" void gd_die(const char*, uint64_t);",
        &eh_helpers(),
    ]
    .join("\n")
}
pub fn eh_unit_text() -> String {
    [
        "/* generated by gdyld.py: out-of-line GuestResume dispatch helpers for C++ chunks */",
        "#include <stdint.h>",
        &cpu_typedefs(),
        "extern \"C\" void gd_die(const char*, uint64_t);",
        &eh_helpers_def(),
    ]
    .join("\n")
}

pub fn write_eh(out_dir: &str, k: usize, j: usize, ehs: &[String]) -> Vec<String> {
    if ehs.is_empty() {
        return Vec::new();
    }
    let path = Path::new(out_dir).join(format!("image{}_{}_eh.cpp", k, j));
    let text = eh_prelude() + &ehs.join("");
    std::fs::write(&path, text).ok();
    vec![path.to_string_lossy().into_owned()]
}

pub fn chunk_prelude(img: &Image, k: usize) -> Vec<String> {
    assert_eq!(
        rc::C_PRELUDE.matches(PRELUDE_BASE).count(),
        1,
        "recompile.C_PRELUDE changed shape"
    );
    vec![
        "#define GD_CHUNK 1".to_string(),
        format!("#define extern_stub m{}_extern_stub", k),
        rc::C_PRELUDE.replace(
            PRELUDE_BASE,
            &format!("#define GUEST_BASE 0x{:x}ULL", img.slide),
        ),
        "void gd_die(const char*, uint64_t);".to_string(),
        "typedef void (*gfn)(CPU*);".to_string(),
        "void gd_eh_run(CPU*, void (*)(CPU*, int), const uint64_t*, int);".to_string(),
        "void gd_jumpto(CPU*);".to_string(),
    ]
}

pub fn optnone(src: &str) -> String {
    let n = src.matches("ULL: goto L_").count();
    let limit = if src.contains("gr_") {
        OPTNONE_CASES
    } else {
        FLAT_O2_CASES
    };
    if n <= limit {
        return src.to_string();
    }
    if src.starts_with(INLINE_BODY) {
        return format!("static __attribute__((optnone)) {}", &src[INLINE_BODY.len()..]);
    }
    if src.starts_with("static ") {
        return format!("static __attribute__((optnone)) {}", &src["static ".len()..]);
    }
    format!("__attribute__((optnone)) {}", src)
}

pub fn undecoded(img: &Image, units: &[String]) -> Vec<(String, bool)> {
    let pat = format!(
        r"(optnone\)\) )?void (\w+?_([0-9a-f]+))\(CPU \*restrict c[^)]*\) \{{\n  {}",
        regex::escape(rc::UNDECODED_MARK)
    );
    let re = Regex::new(&pat).unwrap();
    let mut found: Vec<(Option<String>, String, String)> = Vec::new();
    for p in units {
        if (p.ends_with(".c") || p.ends_with(".cc")) && Path::new(p).is_file() {
            let txt = std::fs::read_to_string(p).unwrap_or_default();
            for c in re.captures_iter(&txt) {
                found.push((
                    c.get(1).map(|m| m.as_str().to_string()),
                    c[2].to_string(),
                    c[3].to_string(),
                ));
            }
        }
    }
    let names: HashMap<u64, String> = if !found.is_empty() {
        load::section_symbols(img).into_iter().map(|(n, v)| (v, n)).collect()
    } else {
        HashMap::new()
    };
    found
        .into_iter()
        .map(|(o, fnm, a)| {
            let av = u64::from_str_radix(&a, 16).unwrap_or(0);
            (
                names.get(&av).cloned().unwrap_or(fnm),
                o.is_some(),
            )
        })
        .collect()
}

pub fn chunk_text(
    img: &Image,
    k: usize,
    j: usize,
    srcs: &[String],
    addrs: &[u64],
    cxx: bool,
) -> String {
    if srcs.is_empty() {
        return String::new();
    }
    let mut ads: Vec<u64> = addrs.to_vec();
    ads.sort();
    ads.dedup();
    let rows: Vec<String> = ads
        .iter()
        .map(|a| format!("{{0x{:x}ULL + GUEST_BASE, func_{:x}}}", a, a))
        .collect();
    let table = format!(
        "{}const GPair m{}_p{}[] = {{{}}};\n",
        if cxx { "extern " } else { "" },
        k,
        j,
        rows.join(", ")
    );
    let body = srcs
        .iter()
        .map(|s| optnone(s))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
        + &table;
    let fun_re = Regex::new(r"\bfunc_([0-9a-f]+)\b").unwrap();
    let mut names: Vec<String> = fun_re
        .captures_iter(&body)
        .map(|c| c[1].to_string())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    names.sort_by_key(|h| u64::from_str_radix(h, 16).unwrap_or(0));
    let decls: Vec<String> = names
        .iter()
        .map(|h| format!("void func_{}(CPU*) __asm__(\"_m{}_{}\");", h, k, h))
        .collect();
    let eh: Vec<String> = if body.contains("gd_eh_run_at(") {
        vec!["void gd_eh_run_at(CPU*, void (*)(CPU*, int), const uint64_t*, int, int);".into()]
    } else {
        Vec::new()
    };
    if !cxx {
        let mut lines = chunk_prelude(img, k);
        lines.extend(eh);
        lines.extend(decls);
        return lines.join("\n") + "\n" + &body;
    }
    let mut lines: Vec<String> = vec!["#define GD_CXX 1".into(), "#define restrict __restrict".into()];
    lines.extend(CXX_HEADERS.iter().map(|h| format!("#include <{}>", h)));
    lines.push("extern \"C\" {".into());
    lines.extend(chunk_prelude(img, k));
    lines.push("}".into());
    lines.push(eh_helpers_decl());
    lines.push("extern \"C\" {".into());
    lines.extend(eh);
    lines.extend(decls);
    lines.join("\n") + "\n" + &body + "}\n"
}

pub fn tail_funcs_text(k: usize, nchunks: usize, nstubs: usize) -> String {
    [
        "static long gd_bs(const uint64_t* t, long n, uint64_t a) { long lo = 0, len = n; while (len > 0) { long half = len >> 1, mid = lo + half; int le = t[mid] <= a; lo = le ? mid + 1 : lo; len = le ? len - half - 1 : half; } return lo - 1; }   /* branchless upper_bound - 1: no data-dependent mispredicts */",
        "static long gd_bsp(const GPair* t, long n, uint64_t a) { long lo = 0, len = n; while (len > 0) { long half = len >> 1, mid = lo + half; int le = t[mid].a <= a; lo = le ? mid + 1 : lo; len = le ? len - half - 1 : half; } return lo - 1; }",
    ]
    .into_iter()
    .map(|s| s.to_string())
    .chain(std::iter::once(format!(
        "const GPair* m{}_lookup_p(uint64_t a) {{ long j = gd_bs(m{}_lo, {}, a); if (j < 0) return 0; uint64_t g = a + GUEST_BASE; long i = gd_bsp(m{}_cp[j], m{}_cn[j], g); return i >= 0 && m{}_cp[j][i].a == g ? &m{}_cp[j][i] : 0; }}",
        k, k, nchunks, k, k, k, k
    )))
    .chain(std::iter::once(format!(
        "gfn m{}_lookup(uint64_t a) {{ const GPair* p = m{}_lookup_p(a); return p ? p->f : 0; }}",
        k, k
    )))
    .chain(std::iter::once(format!(
        "int m{}_stub_find(uint64_t a, uint64_t* got, uint64_t* target) {{ long i = gd_bs(m{}_sa, {}, a); if (i >= 0 && m{}_sa[i] == a) {{ uint64_t g = m{}_sg[i]; *got = g; *target = *(volatile uint64_t*)g; return 1; }} return 0; }}",
        k, k, nstubs, k, k
    )))
    .chain(std::iter::once(format!(
        "void m{}_extern_stub(CPU* c, uint64_t a) {{ uint64_t g, t; if (m{}_stub_find(a, &g, &t)) {{ c->X[16] = t; dispatch(c, t); return; }} gd_die(\"call to an address that is neither a function start, an entry point nor a stub\", a); }}",
        k, k
    )))
    .chain(std::iter::once(String::new()))
    .collect::<Vec<_>>()
    .join("\n")
}

pub fn tail_text(img: &Image, k: usize, chunks: &[(String, usize, Vec<u64>)]) -> String {
    let mut rows: Vec<(usize, u64, u64, usize)> = Vec::new();
    for (_, j, a) in chunks {
        if a.is_empty() {
            continue;
        }
        let mn = *a.iter().min().unwrap();
        let mx = *a.iter().max().unwrap();
        rows.push((*j, mn, mx, a.len()));
    }
    rows.sort_by_key(|r| r.1);
    for i in 0..rows.len().saturating_sub(1) {
        if rows[i].2 >= rows[i + 1].1 {
            panic!("image {}: chunk address ranges overlap", k);
        }
    }
    let mut gots: Vec<(u64, u64)> = load::stub_gots(img).into_iter().collect();
    gots.sort();
    let tab = |name: &str, vals: &[u64]| -> String {
        if vals.is_empty() {
            format!("static const uint64_t {}[] = {{0}};", name)
        } else {
            format!(
                "static const uint64_t {}[] = {{{}}};",
                name,
                vals.iter()
                    .map(|v| format!("0x{:x}ULL", v))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    };
    let mut lines: Vec<String> = chunk_prelude(img, k);
    let mut ext_decls = String::new();
    for (j, _lo, _hi, _n) in &rows {
        ext_decls += &format!("extern const GPair m{}_p{}[];\n", k, j);
    }
    lines.push(ext_decls);
    lines.push(tab(&format!("m{}_lo", k), &rows.iter().map(|r| r.1).collect::<Vec<_>>()));
    lines.push(format!(
        "static const GPair* const m{}_cp[] = {{{}}};",
        k,
        if rows.is_empty() {
            "0".to_string()
        } else {
            rows.iter()
                .map(|r| format!("m{}_p{}", k, r.0))
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    lines.push(format!(
        "static const int m{}_cn[] = {{{}}};",
        k,
        if rows.is_empty() {
            "0".to_string()
        } else {
            rows.iter()
                .map(|r| r.3.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    lines.push(tab(&format!("m{}_sa", k), &gots.iter().map(|g| g.0).collect::<Vec<_>>()));
    lines.push(tab(
        &format!("m{}_sg", k),
        &gots
            .iter()
            .map(|(_a, g)| (*g - img.vm_base + img.load) & MAX64)
            .collect::<Vec<_>>(),
    ));
    lines.push(tail_funcs_text(k, rows.len(), gots.len()));
    lines.join("\n")
}

#[derive(Default, Clone)]
pub struct LiftTotals {
    pub unsupported: Vec<Unsupported>,
    pub instructions: u64,
    pub resumable: u64,
    pub flags: Vec<(Vec<u64>, Option<LiftFacts>)>,
    pub eh_units: Vec<String>,
    pub abi_fn: HashMap<u64, AbiFn>,
}

pub struct LiftPrep {
    pub refs: Vec<(u64, u64)>,
    pub ptrs: Vec<u64>,
    pub ents: HashMap<u64, Vec<u64>>,
    pub gots: HashMap<u64, u64>,
    pub msg: HashMap<u64, usize>,
    pub abi: bool,
    pub noret: HashSet<u64>,
}

pub fn lift_prep(img: &Image) -> LiftPrep {
    let bounds = load::function_bounds(img);
    let refs = pointer_refs(img);
    let ptrs = interior_pointers(img, Some(&refs));
    let ents = interior_entries(
        img,
        &bounds,
        &load::eh_resume_points(img, &bounds),
        &setjmp_stubs(img),
        &ptrs,
        Some(&refs),
    );
    let ok_why = abi_ok(img);
    let abi = ok_why.is_empty();
    let mut noret = HashSet::new();
    if abi {
        noret.extend(noreturn_starts(img));
        noret.extend(noreturn_stubs(img));
    }
    LiftPrep {
        refs,
        ptrs,
        ents,
        gots: load::stub_gots(img),
        msg: msg_gots(img),
        abi,
        noret,
    }
}

pub fn function_source(
    img: &Image,
    k: usize,
    ctx: &LiftCtx,
    entries: &HashMap<u64, Vec<u64>>,
    cxx: bool,
    sc: &SourceContext,
    start: u64,
    insns: &[a64::Insn],
) -> FunctionSrc {
    let mut rp = resume_points(
        insns,
        sc.pads.get(&start).map(|v| v.as_slice()).unwrap_or(&[]),
        &sc.sj,
    );
    let ents = entries.get(&start).cloned().unwrap_or_default();
    if img.indirect_setjmp && insns.iter().any(|i| i.mnemonic == "blr") {
        let read = VmReader::new(img);
        let mut roots: Vec<u64> = vec![start];
        roots.extend(rp.iter().copied());
        roots.extend(ents.iter().copied());
        let (reached, _, _) = cf::reach(insns, &roots, Some(&read), true, None);
        let mut extra: Vec<u64> = Vec::new();
        for i in insns {
            if i.mnemonic == "blr"
                && reached.contains(&i.address)
                && reached.contains(&(i.address + 4))
            {
                extra.push(i.address + 4);
            }
        }
        let mut s: HashSet<u64> = rp.iter().copied().collect();
        s.extend(extra);
        rp = s.into_iter().collect();
        rp.sort();
    }
    let mut roots = rp.clone();
    for e in &ents {
        if !rp.contains(e) {
            roots.push(*e);
        }
    }
    if let Some(host) = sc.intr.get(&start) {
        if !ents.is_empty() {
            panic!(
                "{}: branch into the interior of intrinsic 0x{:x}",
                img.path, start
            );
        }
        return FunctionSrc {
            ads: vec![start],
            src: format!("void func_{:x}(CPU *c) {{ {}(c); }}\n", start, host),
            ni: insns.len(),
            uns: Vec::new(),
            resumable: false,
            fc: Some(LiftFacts {
                local: HashSet::new(),
                ret: [Origin::E].into_iter().collect(),
                sites: HashMap::new(),
                tails: HashSet::new(),
                stails: HashSet::new(),
                itail: false,
                abi_fn: None,
            }),
            eh: String::new(),
        };
    }
    let rejoin_rp: HashSet<u64> = rp.iter().copied().collect();
    if !rp.is_empty() && ents.is_empty() {
        let cname = format!("m{}_b_{:x}", k, start);
        let r = ctx.lift(insns, &sc.fset, &cname, &rp, &rejoin_rp);
        let arr = format!("m{}_rp_{:x}", k, start);
        let tab = format!(
            "const uint64_t {}[] = {{{}}};\n",
            arr,
            rp.iter()
                .map(|a| format!("0x{:x}ULL", a.wrapping_add(img.slide) & MAX64))
                .collect::<Vec<_>>()
                .join(", ")
        );
        if cxx {
            return FunctionSrc {
                ads: vec![start],
                src: INLINE_BODY.to_string()
                    + &r.0
                    + "static "
                    + &tab
                    + &eh_wrappers_cxx(&cname, &arr, rp.len(), &[(start, -1)]),
                ni: insns.len(),
                uns: r.1,
                resumable: true,
                fc: r.4,
                eh: String::new(),
            };
        }
        return FunctionSrc {
            ads: vec![start],
            src: r.0 + &tab,
            ni: insns.len(),
            uns: r.1,
            resumable: true,
            fc: r.4,
            eh: eh_wrappers(k, &cname, &arr, rp.len(), &[(start, -1)]),
        };
    }
    if !ents.is_empty() {
        let cname = format!("m{}_b_{:x}", k, start);
        let r = ctx.lift(insns, &sc.fset, &cname, &roots, &rejoin_rp);
        let body = r.0;
        let uns = r.1;
        let mut ads = vec![start];
        ads.extend(ents.iter().copied());
        if !rp.is_empty() {
            let arr = format!("m{}_rp_{:x}", k, start);
            let tab = format!(
                "const uint64_t {}[] = {{{}}};\n",
                arr,
                roots
                    .iter()
                    .map(|a| format!("0x{:x}ULL", a.wrapping_add(img.slide) & MAX64))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let mut wr: Vec<(u64, i64)> = vec![(start, -1)];
            for e in &ents {
                wr.push((*e, roots.iter().position(|x| x == e).unwrap() as i64));
            }
            if cxx {
                return FunctionSrc {
                    ads,
                    src: "static ".to_string()
                        + &body
                        + "static "
                        + &tab
                        + &eh_wrappers_cxx(&cname, &arr, rp.len(), &wr),
                    ni: insns.len(),
                    uns,
                    resumable: true,
                    fc: r.4,
                    eh: String::new(),
                };
            }
            return FunctionSrc {
                ads,
                src: body + &tab,
                ni: insns.len(),
                uns,
                resumable: true,
                fc: r.4,
                eh: eh_wrappers(k, &cname, &arr, rp.len(), &wr),
            };
        }
        let mut wrap: Vec<String> = vec![format!("void func_{:x}(CPU *c) {{ {}(c, -1); }}", start, cname)];
        for e in &ents {
            wrap.push(format!(
                "void func_{:x}(CPU *c) {{ uint64_t ra = c->X[30]; {}(c, {}); gd_ent_ret(c, ra); }}",
                e,
                cname,
                roots.iter().position(|x| x == e).unwrap()
            ));
        }
        return FunctionSrc {
            ads,
            src: "static ".to_string() + &body + "\n" + &wrap.join("\n") + "\n",
            ni: insns.len(),
            uns,
            resumable: false,
            fc: r.4,
            eh: String::new(),
        };
    }
    let cname = format!("func_{:x}", start);
    let r = ctx.lift(insns, &sc.fset, &cname, &[], &HashSet::new());
    FunctionSrc {
        ads: vec![start],
        src: r.0,
        ni: insns.len(),
        uns: r.1,
        resumable: false,
        fc: r.4,
        eh: String::new(),
    }
}

pub fn write_chunk(
    out_dir: &str,
    k: usize,
    j: usize,
    text: &str,
    addrs: &[u64],
) -> Vec<(String, usize, Vec<u64>)> {
    if text.is_empty() {
        return Vec::new();
    }
    let ext = if text.starts_with("#define GD_CXX") { "cc" } else { "c" };
    let path = Path::new(out_dir).join(format!("image{}_{}.{}", k, j, ext));
    std::fs::write(&path, text).ok();
    vec![(path.to_string_lossy().into_owned(), j, addrs.to_vec())]
}

pub struct LiftImageResult {
    pub units: Vec<String>,
    pub unsupported: Vec<Unsupported>,
    pub instructions: u64,
    pub resumable: u64,
    pub entries: usize,
    pub flags: Vec<(Vec<u64>, Option<LiftFacts>)>,
    pub flag_readers_taken: Vec<u64>,
    pub flag_extra: HashSet<u64>,
    pub flag_host: HashSet<u64>,
    pub abi_fn: HashMap<u64, AbiFn>,
    pub abi_taken: HashSet<u64>,
    pub abi_named: HashSet<u64>,
}

pub fn lift_image(
    img: &Image,
    k: usize,
    out_dir: &str,
    host_gots: &HashSet<u64>,
) -> LiftImageResult {
    let pre = lift_prep(img);
    let ctx = LiftCtx {
        img,
        refs: &pre.refs,
        ptrs: &pre.ptrs,
        gots: &pre.gots,
        msg: &pre.msg,
        abi: pre.abi,
        noret: &pre.noret,
    };
    let sc = source_context(img, &pre.ents);
    let cxx = chunk_cxx();
    let mut out_chunks: Vec<(String, usize, Vec<u64>)> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut addrs: Vec<u64> = Vec::new();
    let mut ehs: Vec<String> = Vec::new();
    let mut n = 0usize;
    let mut j = 0usize;
    let mut tot = LiftTotals::default();
    for (a, size, off) in load::code_sections(img) {
        let fs = macho::iter_functions(a, &img.data[off as usize..off as usize + size as usize], &img.fstarts);
        for (start, insns) in fs {
            let f = function_source(img, k, &ctx, &pre.ents, cxx, &sc, start, &insns);
            cur.push(f.src);
            addrs.extend(f.ads.iter().copied());
            n += f.ni;
            if !f.eh.is_empty() {
                ehs.push(f.eh);
            }
            tot.unsupported.extend(f.uns);
            tot.instructions += f.ni as u64;
            if f.resumable {
                tot.resumable += 1;
            }
            let ads = f.ads.clone();
            let mut fc = f.fc;
            if let Some(ff) = &mut fc {
                if let Some(ab) = ff.abi_fn.take() {
                    for a in &ads {
                        tot.abi_fn.insert(*a, ab.clone());
                    }
                }
            }
            if fc.is_none() || fc.as_ref().map(|x| x.is_any()).unwrap_or(false) {
                tot.flags.push((ads, fc));
            }
            if n >= CHUNK_INSNS {
                let text = chunk_text(img, k, j, &cur, &addrs, cxx);
                out_chunks.extend(write_chunk(out_dir, k, j, &text, &addrs));
                tot.eh_units.extend(write_eh(out_dir, k, j, &ehs));
                j += 1;
                cur.clear();
                addrs.clear();
                ehs.clear();
                n = 0;
            }
        }
    }
    tot.eh_units.extend(write_eh(out_dir, k, j, &ehs));
    let text = chunk_text(img, k, j, &cur, &addrs, cxx);
    out_chunks.extend(write_chunk(out_dir, k, j, &text, &addrs));
    lift_finish(img, k, out_dir, &pre, &out_chunks, &tot, host_gots)
}

pub fn lift_finish(
    img: &Image,
    k: usize,
    out_dir: &str,
    pre: &LiftPrep,
    chunks: &[(String, usize, Vec<u64>)],
    tot: &LiftTotals,
    host_gots: &HashSet<u64>,
) -> LiftImageResult {
    let tail = Path::new(out_dir).join(format!("image{}_t.c", k));
    std::fs::write(&tail, tail_text(img, k, chunks)).ok();
    let mut extra: HashSet<u64> = HashSet::new();
    for es in pre.ents.values() {
        extra.extend(es.iter().copied());
    }
    let mut flagged: HashSet<u64> = extra.clone();
    for (ads, _fc) in &tot.flags {
        if let Some(a) = ads.first() {
            flagged.insert(*a);
        }
    }
    let abi_keys: HashSet<u64> = tot.abi_fn.keys().copied().collect();
    let exact_refs: Vec<(u64, u64)> = pre
        .refs
        .iter()
        .copied()
        .filter(|r| r.1 - r.0 == 1)
        .collect();
    let mut flag_readers_taken: Vec<u64> = address_taken(img, &pre.refs, &flagged)
        .into_iter()
        .collect();
    flag_readers_taken.sort();
    let mut units: Vec<String> = chunks.iter().map(|c| c.0.clone()).collect();
    units.extend(tot.eh_units.iter().cloned());
    units.push(tail.to_string_lossy().into_owned());
    let flag_host: HashSet<u64> = load::stub_gots(img)
        .into_iter()
        .filter(|(_, g)| host_gots.contains(g))
        .map(|(s, _)| s)
        .collect();
    LiftImageResult {
        units,
        unsupported: tot.unsupported.clone(),
        instructions: tot.instructions,
        resumable: tot.resumable,
        entries: pre.ents.values().map(|v| v.len()).sum(),
        flags: tot.flags.clone(),
        flag_readers_taken,
        flag_extra: extra,
        flag_host,
        abi_fn: tot.abi_fn.clone(),
        abi_taken: address_taken(img, &pre.refs, &abi_keys),
        abi_named: address_taken(img, &exact_refs, &abi_keys),
    }
}

pub fn outlined_bodies(img: &Image, li: &LiftImageResult) -> (String, HashSet<u64>) {
    let syms = load::local_text_symbols(img);
    if !syms.is_empty() {
        return (
            "by name".into(),
            syms.into_iter()
                .filter(|(n, a)| {
                    n.starts_with("_OUTLINED_FUNCTION_") && li.abi_fn.contains_key(a)
                })
                .map(|(_n, a)| a)
                .collect(),
        );
    }
    (
        "by shape".into(),
        li.abi_fn
            .iter()
            .filter(|(a, f)| f.flat && !li.abi_named.contains(a))
            .map(|(a, _)| *a)
            .collect(),
    )
}

pub fn abi_returns(rows: &[(Vec<u64>, Option<LiftFacts>)], late: &HashSet<u64>) -> HashSet<u64> {
    let mut tails: HashMap<u64, HashSet<u64>> = HashMap::new();
    for (ads, fc) in rows {
        if let Some(fc) = fc {
            if let Some(a) = ads.first() {
                tails.insert(*a, fc.tails.clone());
            }
        }
    }
    let mut out = HashSet::new();
    let mut work: Vec<u64> = late.iter().copied().collect();
    work.sort();
    while let Some(f) = work.pop() {
        if out.insert(f) {
            if let Some(ts) = tails.get(&f) {
                let mut v: Vec<u64> = ts.iter().copied().collect();
                v.sort();
                work.extend(v);
            }
        }
    }
    out
}

pub fn abi_slots(img: &Image, li: &LiftImageResult) -> HashMap<u64, u64> {
    let mut used: HashSet<u64> = HashSet::new();
    for facts in li.abi_fn.values() {
        for (r, _, _) in &facts.calls {
            if r.kind == 'g' {
                used.insert(r.val);
            }
        }
    }
    let native: HashSet<u64> = img
        .binds
        .iter()
        .filter(|(_, _, n, _, _)| !matches!(n.as_str(), "_objc_msgSend" | "_objc_msgSendSuper" | "_objc_msgSendSuper2"))
        .map(|(a, _, _, _, _)| *a)
        .collect();
    let stable: Vec<(u64, u64)> = img
        .segs
        .iter()
        .filter(|s| img.ro_segs.contains(&s.name) || img.fixed_segs.contains(&s.name))
        .map(|s| (s.vmaddr, s.vmaddr + s.vmsize))
        .collect();
    let mut result = HashMap::new();
    let mut used_v: Vec<u64> = used.into_iter().collect();
    used_v.sort();
    for slot in used_v {
        let in_stable = stable.iter().any(|(lo, hi)| *lo <= slot && slot < *hi);
        if in_stable {
            if let Some(v) = img.gbinds.get(&slot) {
                result.insert(slot, *v);
                continue;
            }
            if native.contains(&slot) {
                continue;
            }
        }
        result.insert(slot, 0);
    }
    result
}

pub fn full_gots(img: &Image) -> HashSet<u64> {
    img.binds
        .iter()
        .filter(|(_, _, n, _, _)| n == "___chkstk_darwin")
        .map(|(a, _, _, _, _)| *a)
        .collect()
}

pub fn register_flow(
    images: &[Image],
    lifts: &[LiftImageResult],
    slots: &[HashMap<u64, u64>],
) -> (
    HashMap<u64, u128>,
    HashMap<u64, u128>,
    HashMap<u64, u128>,
) {
    let mut values: HashMap<(char, u64), u128> = HashMap::new();
    let mut edges: HashMap<(char, u64), Vec<((char, u64), u128)>> = HashMap::new();
    let scratch = abi::abi_not_out();
    let inputs = abi::abi_extra() | abi::abi_not_out();
    let mut seed = |values: &mut HashMap<(char, u64), u128>, key: (char, u64), mask: u128| {
        if mask != 0 {
            *values.entry(key).or_insert(0) |= mask;
        }
    };
    let mut connect = |edges: &mut HashMap<(char, u64), Vec<((char, u64), u128)>>,
                       src: (char, u64),
                       dst: (char, u64),
                       mask: u128| {
        if mask != 0 {
            edges.entry(src).or_default().push((dst, mask));
        }
    };
    for (k, (img, li)) in images.iter().zip(lifts.iter()).enumerate() {
        let slide = img.load.wrapping_sub(img.vm_base);
        let bindings = &slots[k];
        let target = |ref_: &Site, bindings: &HashMap<u64, u64>, slide: u64| -> Option<u64> {
            if ref_.kind == 'd' {
                Some(ref_.val.wrapping_add(slide))
            } else if ref_.kind == 'i' {
                Some(0)
            } else {
                bindings.get(&ref_.val).copied()
            }
        };
        if !abi_ok(img).is_empty() {
            let mut all: HashSet<u64> = img.fstarts.iter().copied().collect();
            all.extend(li.flag_extra.iter().copied());
            for a in all {
                seed(&mut values, ('i', a.wrapping_add(slide)), inputs);
                seed(&mut values, ('o', a.wrapping_add(slide)), abi::abi_cs());
            }
            seed(&mut values, ('i', 0), inputs);
            seed(&mut values, ('o', 0), abi::abi_cs());
        }
        let mut fn_keys: Vec<u64> = li.abi_fn.keys().copied().collect();
        fn_keys.sort();
        for a in fn_keys {
            let f = &li.abi_fn[&a];
            let g = a.wrapping_add(slide);
            seed(&mut values, ('i', g), f.reads);
            seed(&mut values, ('o', g), f.writes);
            connect(&mut edges, ('n', g), ('i', g), f.passed);
            if li.abi_taken.contains(&a) {
                connect(&mut edges, ('i', g), ('i', 0), inputs);
                connect(&mut edges, ('o', g), ('o', 0), abi::abi_cs());
                connect(&mut edges, ('n', 0), ('n', g), scratch);
            }
            for (ref_, entry, saved) in &f.calls {
                if let Some(callee) = target(ref_, bindings, slide) {
                    connect(&mut edges, ('i', callee), ('i', g), *entry);
                    connect(
                        &mut edges,
                        ('o', callee),
                        ('o', g),
                        abi::abi_cs() & !*saved,
                    );
                }
            }
            for (ref_, mask) in &f.late {
                if let Some(producer) = target(ref_, bindings, slide) {
                    seed(&mut values, ('n', producer), *mask);
                }
            }
            for (src, dst, mask) in &f.paths {
                if let Some(producer) = target(src, bindings, slide) {
                    match dst {
                        None => connect(&mut edges, ('n', g), ('n', producer), *mask),
                        Some(d) => {
                            if let Some(consumer) = target(d, bindings, slide) {
                                connect(&mut edges, ('i', consumer), ('n', producer), *mask);
                            }
                        }
                    }
                }
            }
        }
    }
    let mut work: Vec<(char, u64)> = values.keys().copied().collect();
    while let Some(key) = work.pop() {
        let vk = values[&key];
        if let Some(ds) = edges.get(&key).cloned() {
            for (dest, mask) in ds {
                let extra = vk & mask & !values.get(&dest).copied().unwrap_or(0);
                if extra != 0 {
                    seed(&mut values, dest, extra);
                    work.push(dest);
                }
            }
        }
    }
    let masks = |kind: char| -> HashMap<u64, u128> {
        values
            .iter()
            .filter(|((k, _), _)| *k == kind)
            .map(|((_, g), m)| (*g, *m))
            .collect()
    };
    (masks('i'), masks('o'), masks('n'))
}

pub struct AbiPlan {
    pub why: String,
    pub xd: HashSet<u64>,
    pub xg: HashSet<u64>,
    pub rets: HashSet<u64>,
    pub keep: HashSet<u64>,
    pub ocs: BTreeMap<u64, u128>,
    pub nol: String,
}

fn wide_mask(ins: &HashMap<u64, u128>, outs: &HashMap<u64, u128>, needs: &HashMap<u64, u128>, g: u64) -> bool {
    (ins.get(&g).copied().unwrap_or(0) & abi::abi_extra()) != 0
        || outs.get(&g).copied().unwrap_or(0) != 0
        || needs.get(&g).copied().unwrap_or(0) != 0
}

pub fn abi_plan(images: &[Image], lifts: &[LiftImageResult]) -> Vec<AbiPlan> {
    let slots: Vec<HashMap<u64, u64>> = images
        .iter()
        .zip(lifts.iter())
        .map(|(img, li)| abi_slots(img, li))
        .collect();
    let (ins, outs, needs) = register_flow(images, lifts, &slots);
    let mut plan = Vec::new();
    for (k, (img, li)) in images.iter().zip(lifts.iter()).enumerate() {
        let slide = img.load.wrapping_sub(img.vm_base);
        let bindings = &slots[k];
        let fns = &li.abi_fn;
        let mut bad: HashSet<u64> = HashSet::new();
        for &a in fns.keys() {
            let g = a.wrapping_add(slide);
            if (ins.get(&g).copied().unwrap_or(0) & abi::abi_extra()) != 0
                || outs.get(&g).copied().unwrap_or(0) != 0
            {
                bad.insert(a);
            }
        }
        let mut taken: Vec<u64> = bad.intersection(&li.abi_taken).copied().collect();
        taken.sort();
        let mut why = abi_ok(img);
        if !taken.is_empty() {
            let a = taken[0];
            let g = a.wrapping_add(slide);
            let mut ps = Vec::new();
            let e = ins.get(&g).copied().unwrap_or(0) & abi::abi_extra();
            if e != 0 {
                ps.push(format!("reads {} at entry", abi::reg_names(e)));
            }
            if outs.get(&g).copied().unwrap_or(0) != 0 {
                ps.push(format!("leaves {} changed", abi::reg_names(outs[&g])));
            }
            why = format!(
                "0x{:x} {}, and a pointer or an export reaches it",
                a,
                ps.join(" and ")
            );
        }
        let (how, ol) = outlined_bodies(img, li);
        let mut demanded: HashSet<u64> = fns
            .keys()
            .copied()
            .filter(|a| needs.get(&a.wrapping_add(slide)).copied().unwrap_or(0) != 0)
            .collect();
        let mut xd: HashSet<u64> = bad.clone();
        xd.extend(demanded.iter().copied());
        xd.extend(ol.iter().copied());
        let mut xg: HashSet<u64> = bindings
            .iter()
            .filter(|(_, t)| wide_mask(&ins, &outs, &needs, **t))
            .map(|(s, _)| *s)
            .collect();
        xg.extend(full_gots(img));
        if wide_mask(&ins, &outs, &needs, 0) {
            xg.insert(0);
        }
        let mut late_set: HashSet<u64> = demanded.clone();
        for a in &bad {
            if outs.get(&a.wrapping_add(slide)).copied().unwrap_or(0) != 0 {
                late_set.insert(*a);
            }
        }
        let mut rets = abi_returns(&li.flags, &late_set);
        rets.extend(ol.iter().copied());
        let mut keep = rets.clone();
        for (a, f) in fns {
            if f.calls.iter().any(|(r, _e, _s)| {
                if r.kind == 'd' {
                    xd.contains(&r.val)
                } else {
                    xg.contains(&r.val)
                }
            }) {
                keep.insert(*a);
            }
        }
        let mut ocs: BTreeMap<u64, u128> = BTreeMap::new();
        for &a in fns.keys() {
            let g = a.wrapping_add(slide);
            if let Some(&m) = outs.get(&g) {
                if m != 0 {
                    ocs.insert(a, abi::cs_compact(m));
                }
            }
        }
        for (s, t) in bindings {
            if xg.contains(s) {
                if let Some(&m) = outs.get(t) {
                    if m != 0 {
                        ocs.insert(*s, abi::cs_compact(m));
                    }
                }
            }
        }
        if let Some(&m) = outs.get(&0) {
            if m != 0 {
                ocs.insert(0, abi::cs_compact(m));
            }
        }
        demands_keep_placeholder(&mut demanded);
        plan.push(AbiPlan {
            why,
            xd,
            xg,
            rets,
            keep,
            ocs,
            nol: format!("{} {}", ol.len(), how),
        });
    }
    plan
}
fn demands_keep_placeholder(_d: &mut HashSet<u64>) {}

pub fn host_gots_of(img: &Image, host_binds: &[LoadHostBind]) -> HashSet<u64> {
    host_binds
        .iter()
        .filter(|b| b.addr >= img.load && b.addr < img.load + img.vm_size)
        .map(|b| b.addr - img.load + img.vm_base)
        .collect()
}

// ---------- flags ----------

#[derive(Clone, Debug)]
pub enum FlagNeed {
    R(u64),
    T(u64),
    All(String),
}

pub fn flag_needs(
    f: u64,
    origins: &HashSet<Origin>,
    owner: &HashMap<u64, u64>,
    extra: &HashSet<u64>,
    mode: &str,
    host: &HashSet<u64>,
) -> Vec<FlagNeed> {
    let mut out = Vec::new();
    for o0 in origins {
        let mut o = o0.clone();
        if let Origin::B(inner) = o {
            o = *inner;
        }
        match &o {
            Origin::E => out.push(FlagNeed::R(f)),
            Origin::Callee(t) => out.push(FlagNeed::T(*owner.get(t).unwrap_or(t))),
            Origin::N(a) if extra.contains(a) => out.push(FlagNeed::R(*a)),
            _ => {
                if mode == "direct"
                    || (mode == "nob" && matches!(o, Origin::S(s) if host.contains(&s)))
                {
                    continue;
                }
                let why = match o {
                    Origin::N(_) => "flags read after a resume point",
                    Origin::S(_) => "flags read after a call through a stub into another guest image",
                    _ => "flags read after an indirect call",
                };
                out.push(FlagNeed::All(why.into()));
            }
        }
    }
    out
}

pub fn flag_plan(
    rows: &[(Vec<u64>, Option<LiftFacts>)],
    taken: &[u64],
    extra: &HashSet<u64>,
    mode: &str,
    host: &HashSet<u64>,
) -> (bool, HashSet<u64>, HashSet<u64>, String) {
    let strict = mode != "direct";
    let mut owner: HashMap<u64, u64> = HashMap::new();
    for (ads, _fc) in rows {
        for a in ads {
            owner.insert(*a, ads[0]);
        }
    }
    let mut facts: HashMap<u64, Option<&LiftFacts>> = HashMap::new();
    for (ads, fc) in rows {
        facts.insert(ads[0], fc.as_ref());
    }
    if facts.values().any(|fc| fc.is_none()) {
        return (
            true,
            HashSet::new(),
            HashSet::new(),
            "a function's flag facts are unknown".into(),
        );
    }
    let mut callers: HashMap<u64, Vec<(u64, HashSet<Origin>)>> = HashMap::new();
    let mut keys: Vec<u64> = facts.keys().copied().collect();
    keys.sort();
    for f in &keys {
        if let Some(fc) = facts[f] {
            for (g, o) in &fc.sites {
                let gg = if extra.contains(g) {
                    *g
                } else {
                    *owner.get(g).unwrap_or(g)
                };
                callers.entry(gg).or_default().push((*f, o.clone()));
            }
        }
    }
    let mut r_set: HashSet<u64> = HashSet::new();
    let mut t_set: HashSet<u64> = HashSet::new();
    let taken_set: HashSet<u64> = taken.iter().copied().collect();
    let empty_facts = LiftFacts::default();
    let mut work: Vec<FlagNeed> = Vec::new();
    for f in &keys {
        if let Some(fc) = facts[f] {
            work.extend(flag_needs(*f, &fc.local, &owner, extra, mode, host));
        }
    }
    while let Some(w) = work.pop() {
        match w {
            FlagNeed::All(why) => return (true, HashSet::new(), HashSet::new(), why),
            FlagNeed::R(f) => {
                if !r_set.contains(&f) {
                    if strict && taken_set.contains(&f) {
                        return (
                            true,
                            HashSet::new(),
                            HashSet::new(),
                            "a function or entry point that reads flags at entry may be called indirectly".into(),
                        );
                    }
                    r_set.insert(f);
                    if let Some(cs) = callers.get(&f) {
                        for (c, o) in cs {
                            work.extend(flag_needs(*c, o, &owner, extra, mode, host));
                        }
                    }
                }
            }
            FlagNeed::T(f) => {
                if !t_set.contains(&f) {
                    t_set.insert(f);
                    let fc = facts.get(&f).copied().flatten().unwrap_or(&empty_facts);
                    if strict
                        && (fc.itail
                            || fc
                                .stails
                                .iter()
                                .any(|s| mode == "exact" || !host.contains(s)))
                    {
                        return (
                            true,
                            HashSet::new(),
                            HashSet::new(),
                            "a function that returns flags leaves through an indirect tail call or a stub's".into(),
                        );
                    }
                    work.extend(flag_needs(f, &fc.ret, &owner, extra, mode, host));
                    for t in &fc.tails {
                        work.push(FlagNeed::T(*owner.get(t).unwrap_or(t)));
                    }
                }
            }
        }
    }
    (false, r_set, t_set, String::new())
}

pub fn leaf_flags(
    src: &str,
    leaf: &HashMap<u64, u64>,
    leaf_names: &HashMap<u64, String>,
) -> Vec<String> {
    if leaf.is_empty() {
        return Vec::new();
    }
    let text = std::fs::read_to_string(src).unwrap_or_default();
    let re = Regex::new(r"#ifdef GDL_([0-9a-f]+)\b").unwrap();
    let used: HashSet<u64> = re
        .captures_iter(&text)
        .filter_map(|c| u64::from_str_radix(&c[1], 16).ok())
        .collect();
    let keys: HashSet<u64> = leaf.keys().copied().collect();
    let mut gs: Vec<u64> = used.intersection(&keys).copied().collect();
    gs.sort();
    gs.iter()
        .map(|g| {
            let nm = &leaf_names[g];
            format!(
                "-DGDL_{:x}=GD_LEAF(0x{:x}ULL, {})",
                g,
                leaf[g],
                leaf_direct()[nm.as_str()]
            )
        })
        .collect()
}

pub fn flags_header(
    everywhere: bool,
    readers: &HashSet<u64>,
    returners: &HashSet<u64>,
    msg_slots: &HashMap<usize, u64>,
    abi: bool,
    rets: &HashSet<u64>,
    xd: &HashSet<u64>,
    xg: &HashSet<u64>,
    cse: bool,
    keep: &HashSet<u64>,
    norc: bool,
    ocs: &BTreeMap<u64, u128>,
) -> String {
    let empty: HashSet<u64> = HashSet::new();
    let (rets, xd, xg, keep) = if !abi {
        (&empty, &empty, &empty, &empty)
    } else {
        (rets, xd, xg, keep)
    };
    let empty_ocs: BTreeMap<u64, u128> = BTreeMap::new();
    let ocs = if !abi { &empty_ocs } else { ocs };
    let mut out = format!(
        "/* generated by gdyld.py: NZCV stores at calls and returns (recompile.flag_wrap) */\n#define GD_FLAGS_ALL {}\n#define GD_ABI {}\n",
        if everywhere { 1 } else { 0 },
        if abi { 1 } else { 0 }
    );
    let mut rs: Vec<u64> = readers.iter().copied().collect();
    rs.sort();
    for a in rs {
        out += &format!("#define GDF_IN_{:x} 1\n", a);
    }
    let mut rr: Vec<u64> = returners.iter().copied().collect();
    rr.sort();
    for a in rr {
        out += &format!("#define GDF_RET_{:x} 1\n", a);
    }
    if !msg_slots.is_empty() {
        for k in 0..3usize {
            out += &format!(
                "#define GD_MSG_SLOT{} 0x{:x}ULL\n",
                k,
                msg_slots.get(&k).copied().unwrap_or(1)
            );
        }
    }
    let mut v: Vec<u64> = rets.iter().copied().collect();
    v.sort();
    for a in v {
        out += &format!("#define GDA_RET_{:x} 1\n", a);
    }
    let mut v: Vec<u64> = xd.iter().copied().collect();
    v.sort();
    for a in v {
        out += &format!("#define GDA_X_{:x} 1\n", a);
    }
    let mut v: Vec<u64> = xg.iter().copied().collect();
    v.sort();
    for a in v {
        out += &format!("#define GDA_G_{:x} 1\n", a);
    }
    for (a, m) in ocs {
        out += &format!("#define GDA_O_{:x} 0x{:x}\n", a, m);
    }
    if cse {
        out += "#define GD_CSE 1\n";
    }
    let mut v: Vec<u64> = keep.iter().copied().collect();
    v.sort();
    for a in v {
        out += &format!("#define GDA_K_{:x} 1\n", a);
    }
    if norc {
        out += "#define GD_NORC 1\n";
    }
    out
}

pub fn dispatch_runtime_text(find: &str, imps: &str, stubfind: &str) -> String {
    [
        "typedef struct GDIC { uint64_t key, got, target; const GPair* p; } GDIC;   /* immutable resolved target record */".to_string(),
        "static GDIC* gd_gic[1 << 20];   /* hash: call target -> GDIC record */".to_string(),
        "enum { GD_POOL = 1 << 18 };".to_string(),
        "static GDIC gd_pool[GD_POOL];".to_string(),
        "static unsigned gd_pool_n;".to_string(),
        "static GDIC* gd_ic_new(uint64_t key, uint64_t got, uint64_t target, const GPair* p) {".to_string(),
        "  unsigned i = __atomic_fetch_add(&gd_pool_n, 1, __ATOMIC_RELAXED);".to_string(),
        "  if (i >= GD_POOL) return 0;".to_string(),
        "  GDIC* r = &gd_pool[i]; r->key = key; r->got = got; r->target = target; r->p = p; return r;".to_string(),
        "}".to_string(),
        "static inline uint32_t gd_gic_h(uint64_t t) { return (uint32_t)(((uint64_t)t * 0x9E3779B97F4A7C15ULL) >> 44); }".to_string(),
        "static inline const GPair* gd_pair_at(uint64_t t) { const GPair* p = 0; %s %s return p; }   /* guest function starts and host import slots */".replace("%s %s", &format!("{} {}", find, imps)).to_string(),
        "static inline int gd_stub_at(uint64_t t, uint64_t* got, uint64_t* target) { %s return 0; }   /* guest import stub -> GOT slot and its current target */".replace("%s", stubfind).to_string(),
        "static __attribute__((noinline)) void gd_icall_miss(CPU* c, uint64_t t, const GPair** ic, GDIC** e) { const GPair* p = gd_pair_at(t); uint64_t got = 0, target = 0; int stub = 0; if (!p) stub = gd_stub_at(t, &got, &target); if (!p && !stub) p = gd_native_pair(t); if (stub) { const GPair* p2 = gd_pair_at(target); if (!p2) p2 = gd_native_pair(target);  GDIC* r = gd_ic_new(t, got, target, p2); if (r) __atomic_store_n(e, r, __ATOMIC_RELEASE);  c->X[16] = target; if (p2) { p2->f(c); return; } dispatch(c, target); return; } if (p) { GDIC* r = gd_ic_new(t, 0, 0, p); if (r) __atomic_store_n(e, r, __ATOMIC_RELEASE);  __atomic_store_n(ic, p, __ATOMIC_RELAXED); p->f(c); return; } dispatch(c, t); }".to_string(),
        "void gd_icall_slow(CPU* c, uint64_t t, const GPair** ic) { GDIC** e = &gd_gic[gd_gic_h(t)]; GDIC* r = __atomic_load_n(e, __ATOMIC_ACQUIRE); if (__builtin_expect(r && r->key == t, 1)) {  if (!r->got) { const GPair* p = r->p; __atomic_store_n(ic, p, __ATOMIC_RELAXED); p->f(c); return; }  if (*(volatile uint64_t*)r->got == r->target) { c->X[16] = r->target; if (r->p) { r->p->f(c); return; } dispatch(c, r->target); return; } } gd_icall_miss(c, t, ic, e); }".to_string(),
        "".to_string(),
    ]
    .join("\n")
}

pub fn dispatch_text(images: &[Image], nimp: usize, leaf: &HashSet<usize>) -> String {
    let find = images
        .iter()
        .enumerate()
        .map(|(k, img)| {
            format!(
                "if (t - 0x{:x}ULL < 0x{:x}ULL) p = m{}_lookup_p(t - 0x{:x}ULL);",
                img.load, img.vm_size, k, img.slide
            )
        })
        .collect::<Vec<_>>()
        .join(" else ");
    let imps = format!(
        "else if (t - 0x{:x}ULL < 0x{:x}ULL && (t - 0x{:x}ULL) % {} == 0) p = &gd_impp[(t - 0x{:x}ULL) / {}];",
        IMPORT_BASE, nimp as u64 * IMP_SLOT, IMPORT_BASE, IMP_SLOT, IMPORT_BASE, IMP_SLOT
    );
    let stubfind = images
        .iter()
        .enumerate()
        .map(|(k, img)| {
            format!(
                "if (t - 0x{:x}ULL < 0x{:x}ULL) return m{}_stub_find(t - 0x{:x}ULL, got, target);",
                img.load, img.vm_size, k, img.slide
            )
        })
        .collect::<Vec<_>>()
        .join(" else ");
    let mut lines: Vec<String> = vec![
        rc::C_PRELUDE.to_string(),
        "void gbridge(CPU*, int);".into(),
        "void gbridge_leaf(CPU*, int);".into(),
        "const GPair* gd_native_pair(uint64_t);".into(),
        "const GPair gd_nopair = {1, 0};   /* matches no target: odd */".into(),
    ];
    for k in 0..images.len() {
        lines.push(format!("const GPair* m{}_lookup_p(uint64_t);", k));
    }
    for k in 0..images.len() {
        lines.push(format!("int m{}_stub_find(uint64_t, uint64_t*, uint64_t*);", k));
    }
    for k in 0..nimp {
        lines.push(format!(
            "static void gd_imp_{}(CPU* c) {{ gbridge{}(c, {}); }}",
            k,
            if leaf.contains(&k) { "_leaf" } else { "" },
            k
        ));
    }
    let rows: Vec<String> = (0..nimp)
        .map(|k| format!("{{0x{:x}ULL, gd_imp_{}}}", IMPORT_BASE + k as u64 * IMP_SLOT, k))
        .collect();
    lines.push(format!(
        "static const GPair gd_impp[] = {{{}}};",
        if rows.is_empty() {
            "{1, 0}".to_string()
        } else {
            rows.join(", ")
        }
    ));
    lines.push(dispatch_runtime_text(&find, &imps, &stubfind));
    lines.push(String::new());
    lines.join("\n")
}

// ---------- dl / bridge / layout / host

pub fn dl_search(images: &[Image], k: usize, first: bool, hidx: &HashMap<String, usize>) -> Vec<i64> {
    let mut order = Vec::new();
    let mut seen: HashSet<load::Resolved> = HashSet::new();
    let mut stack: Vec<load::Resolved> = vec![load::Resolved::Guest(k)];
    while let Some(d) = stack.pop() {
        if !seen.insert(d.clone()) {
            continue;
        }
        match &d {
            load::Resolved::Guest(i) => order.push(*i as i64),
            load::Resolved::Host(n) => order.push(-1 - hidx[n] as i64),
            load::Resolved::Missing(n) => {
                order.push(-1 - hidx.get(n).copied().unwrap_or(0) as i64)
            }
        }
        if let load::Resolved::Guest(i) = d {
            let img = &images[i];
            let mut deps: Vec<load::Resolved> = img
                .resolved
                .iter()
                .zip(img.deps.iter())
                .filter(|(r, (_n, kind))| {
                    matches!(r, load::Resolved::Guest(_) | load::Resolved::Host(_))
                        && kind != "upward"
                        && (kind == "reexport" || !first)
                })
                .map(|(r, _)| r.clone())
                .collect();
            deps.reverse();
            stack.extend(deps);
        }
    }
    order
}

pub struct DlRow {
    pub id: Option<String>,
    pub rpaths: Vec<String>,
    pub search: Vec<i64>,
    pub first: Vec<i64>,
    pub guests: Vec<i64>,
}

pub fn dl_rows(images: &[Image]) -> (Vec<DlRow>, Vec<String>) {
    let mut hosts: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for img in images {
        for d in &img.resolved {
            if let load::Resolved::Host(n) = d {
                if seen.insert(n.clone()) {
                    hosts.push(n.clone());
                }
            }
        }
    }
    let hidx: HashMap<String, usize> = hosts.iter().enumerate().map(|(i, n)| (n.clone(), i)).collect();
    let rows = images
        .iter()
        .enumerate()
        .map(|(k, img)| {
            let guests: Vec<i64> = img
                .resolved
                .iter()
                .zip(img.deps.iter())
                .filter_map(|(d, (_n, kind))| match d {
                    load::Resolved::Guest(i) => Some(if kind == "upward" {
                        !(*i as i64)
                    } else {
                        *i as i64
                    }),
                    _ => None,
                })
                .collect();
            DlRow {
                id: img.id.clone(),
                rpaths: img.rpaths.clone(),
                search: dl_search(images, k, false, &hidx),
                first: dl_search(images, k, true, &hidx),
                guests,
            }
        })
        .collect();
    let host_paths = hosts
        .iter()
        .map(|n| images[0].host_files.get(n).cloned().unwrap_or_else(|| n.clone()))
        .collect();
    (rows, host_paths)
}

pub fn claim_stubs(images: &[Image], host_binds: &[LoadHostBind]) -> Vec<u64> {
    let slots: HashSet<u64> = host_binds
        .iter()
        .filter(|b| b.addend == 0 && b.name == "_objc_claimAutoreleasedReturnValue")
        .map(|b| b.addr)
        .collect();
    if slots.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for img in images {
        if !slots.iter().any(|a| *a >= img.load && *a < img.load + img.vm_size) {
            continue;
        }
        let mut gots: Vec<(u64, u64)> = load::stub_gots(img).into_iter().collect();
        gots.sort();
        for (stub, got) in gots {
            if slots.contains(&((got + img.slide) & MAX64)) {
                out.push((stub + img.slide) & MAX64);
            }
        }
    }
    out
}

pub fn gen_hpp(
    dl: &[DlRow],
    dlhost: &[String],
    fparams: &[(String, String, i64, i64, String)],
    vecs: &[(String, String)],
    claims: &[u64],
) -> String {
    if dl.len() > 250 {
        panic!("more than 250 guest images: gbridge's dlopen handle page holds 250");
    }
    let mut types: Vec<String> = fparams.iter().map(|r| r.4.clone()).collect();
    types.sort();
    types.dedup();
    let mut out: Vec<String> = vec![
        "/* generated by gdyld.py: guest dlopen images, typed function-pointer parameters of ObjC methods */".into(),
        "#define GD_HAVE_GEN 1".into(),
    ];
    let mut cl: Vec<String> = claims.iter().map(|a| format!("0x{:x}ULL", a)).collect();
    cl.push("0".into());
    out.push(format!("#define GD_CLAIM_STUBS {{{}}}", cl.join(", ")));
    for (k, row) in dl.iter().enumerate() {
        for (t, vals) in [
            ("s", &row.search),
            ("f", &row.first),
            ("i", &row.guests),
        ] {
            let mut v: Vec<String> = vals.iter().map(|x| x.to_string()).collect();
            v.push("0".into());
            out.push(format!(
                "static const int gd_dl{}_{}[] = {{{}}};",
                t,
                k,
                v.join(", ")
            ));
        }
    }
    let mut dli: Vec<String> = dl
        .iter()
        .enumerate()
        .map(|(k, row)| {
            format!(
                "  {{{}, {}, gd_dls_{}, {}, gd_dlf_{}, {}, gd_dli_{}, {}}}",
                match &row.id {
                    Some(i) if !i.is_empty() => pyjson::escape_string(i),
                    _ => "nullptr".into(),
                },
                pyjson::escape_string(&row.rpaths.join("\n")),
                k,
                row.search.len(),
                k,
                row.first.len(),
                k,
                row.guests.len()
            )
        })
        .collect();
    if dli.is_empty() {
        out.push(format!(
            "static const DlImg GD_DLI[] = {{\n\n}};\nstatic const int GD_NDLI = 0;"
        ));
    } else {
        out.push(format!(
            "static const DlImg GD_DLI[] = {{\n{}\n}};\nstatic const int GD_NDLI = {};",
            dli.join(",\n"),
            dl.len()
        ));
    }
    let mut dh: Vec<String> = dlhost.iter().map(|h| pyjson::escape_string(h)).collect();
    dh.push("nullptr".into());
    out.push(format!(
        "static const char* const GD_DLHOST[] = {{{}}};\nstatic const int GD_NDLHOST = {};",
        dh.join(", "),
        dlhost.len()
    ));
    for (i, t) in types.iter().enumerate() {
        if t.contains("(^)") {
            out.push(format!(
                "static const char* gd_fpe_{}() {{ return gd_benc<{}>::get(); }}",
                i, t
            ));
        } else {
            out.push(format!(
                "static uint64_t gd_fpm_{}(uint64_t g) {{ return (uint64_t)(uintptr_t)gd::to_host_fn<{}>(g); }}",
                i, t
            ));
        }
    }
    let mut fp_rows: Vec<String> = fparams
        .iter()
        .map(|(c, s, cm, a, t)| {
            let ti = types.iter().position(|x| x == t).unwrap();
            format!(
                "  {{{}, {}, {}, {}, {}}}",
                pyjson::escape_string(c),
                pyjson::escape_string(s),
                cm,
                a,
                if t.contains("(^)") {
                    format!("nullptr, gd_fpe_{}", ti)
                } else {
                    format!("gd_fpm_{}, nullptr", ti)
                }
            )
        })
        .collect();
    fp_rows.push("  {nullptr, nullptr, 0, 0, nullptr, nullptr}".into());
    out.push(format!(
        "static const FParam GD_FPARAM[] = {{\n{}\n}};\nstatic const int GD_NFPARAM = {};",
        fp_rows.join(",\n"),
        fparams.len()
    ));
    let mut vr: Vec<String> = vecs
        .iter()
        .map(|(s, e)| format!("  {{{}, {}}}", pyjson::escape_string(s), pyjson::escape_string(e)))
        .collect();
    vr.push("  {nullptr, nullptr}".into());
    out.push(format!(
        "static const VecRec GD_VECREC[] = {{\n{}\n}};\nstatic const int GD_NVECREC = {};",
        vr.join(",\n"),
        vecs.len()
    ));
    out.join("\n") + "\n"
}

pub fn fn_ref(
    name: &str,
    k: usize,
    protos: Option<&HashMap<String, String>>,
) -> (String, String) {
    if let Some(ps) = protos {
        if let Some(t) = ps.get(name) {
            let tt = hdr::trail_attr_re().replace(t, "").into_owned();
            return (
                format!("static_cast<gdt_{}*>(&::{})", k, name),
                format!("using gdt_{} = {};", k, tt),
            );
        }
    }
    (format!("&::{}", name), String::new())
}

pub fn import_keys(
    host_binds: &[LoadHostBind],
) -> HashMap<(String, String), (String, String)> {
    let mut libs: HashMap<String, HashSet<String>> = HashMap::new();
    for b in host_binds {
        let s = libs.entry(b.name.clone()).or_default();
        if !b.lib.is_empty() {
            s.insert(b.lib.clone());
        }
    }
    let mut out = HashMap::new();
    for b in host_binds {
        let lib = &b.lib;
        let n = &b.name;
        let k = if !lib.is_empty() && libs[n].len() > 1 {
            (lib.clone(), n.clone())
        } else {
            (String::new(), n.clone())
        };
        out.insert((lib.clone(), n.clone()), k);
    }
    out
}

pub fn v8_libs(host_files: &HashMap<String, String>) -> Vec<String> {
    let re = Regex::new(r"/libv8(_libbase|_libplatform)?\.dylib$").unwrap();
    let mut v: Vec<String> = host_files
        .keys()
        .filter(|n| re.is_match(n))
        .cloned()
        .collect();
    v.sort();
    v
}

pub fn v8_generate(gen: &str, guests: &[String], host_dir: &str) -> (HashMap<String, usize>, Vec<String>) {
    let _ = (guests, host_dir);
    let v8dir = Path::new(here()).parent().unwrap().join("v8");
    if !v8dir.is_dir() {
        panic!(
            "guest images import libv8*, and this tree has no V8 bridge generators ({})",
            v8dir.to_string_lossy()
        );
    }
    std::fs::create_dir_all(gen).ok();
    panic!(
        "V8 bridge generators are not ported to Rust ({})",
        v8dir.to_string_lossy()
    );
}

fn ui_lib_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"/(AppKit|Metal|MetalKit|MetalFX|MetalPerformanceShaders\w*)\.framework/|/libswift(AppKit|Metal|MetalKit|QuartzCore)\.dylib$").unwrap())
}
fn ui_sym_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^_(CGS|SLS|CGDisplay|CGMainDisplayID|CGGetActiveDisplayList|CGGetOnlineDisplayList|CGGetDisplays|CGWindow|CGWarpMouse|CGAssociateMouse|CGEvent(Post|Tap|Source)|CGCursor|CGSession|CGShield|CGCapture|CGRelease|CGConfigure|CGBeginDisplay|CGCompleteDisplay|CGCancelDisplay|CGAcquireDisplay|CGSetDisplay|CGRestore|CGRequestScreen|CGPreflightScreen|CVDisplayLink|CVMetal|NSApplication|NSBeep|NSRectFill|CFUserNotification)").unwrap())
}
pub fn ui_import(lib: &str, name: &str) -> bool {
    ui_lib_re().is_match(lib) || ui_sym_re().is_match(name)
}
fn ui_recv(name: &str) -> bool {
    matches!(
        name,
        "_objc_alloc" | "_objc_alloc_init" | "_objc_allocWithZone" | "_objc_opt_new"
            | "_objc_opt_self" | "_objc_opt_class" | "_objc_opt_isKindOfClass"
            | "_objc_opt_respondsToSelector"
    )
}
pub fn v8_stack_args(name: &str) -> Option<i64> {
    if name == "__ZN2v87Isolate13SetStackLimitEm" {
        Some(1)
    } else {
        None
    }
}

pub fn bridge_entry(
    key: &(String, String),
    declared: &HashSet<String>,
    k: usize,
    lib_path: &str,
    weak: bool,
    v8idx: Option<&HashMap<String, usize>>,
    protos: Option<&HashMap<String, String>>,
    noesc: Option<&HashMap<String, String>>,
    ui: bool,
    fns: &HashSet<String>,
) -> (String, String, String) {
    let (lib, name) = key;
    let lit = pyjson::escape_string(name);
    let base0 = if name.starts_with('_') { &name[1..] } else { name.as_str() };
    if ui && fns.contains(base0) {
        return (format!("GD_S(sp_ui_stop, {})", lit), "ui-guard".into(), String::new());
    }
    if ui && !declared.contains(base0) {
        return (format!("GD_UIU({})", lit), "ui-guard".into(), String::new());
    }
    if ui_recv(name) && declared.contains(base0) {
        return (
            format!("GD_S(gd_uia_{}, {})", k, lit),
            "prototype+ui-check".into(),
            format!(
                "static void gd_uia_{}(CPU* c, int k) {{ go::ui_check(c->X[0], ENT[k].name); Gen<&::{}>::call(c, k); }}",
                k, base0
            ),
        );
    }
    if let Some(sp) = special().get(name.as_str()) {
        return (format!("GD_S({}, {})", sp, lit), "special".into(), String::new());
    }
    if lib.is_empty() {
        if let Some(hr) = heap_route().get(name.as_str()) {
            return (
                format!("GD_ER({}, {}, {})", hr, base0, lit),
                "prototype".into(),
                String::new(),
            );
        }
        if let Some(ar) = abi_route().get(name.as_str()) {
            if declared.contains(base0) {
                return (
                    format!("GD_ERP(&gd_abi_{}::fn, {}, {})", k, base0, lit),
                    "prototype".into(),
                    format!("using gd_abi_{} = {};", k, ar),
                );
            }
        }
    }
    if let Some(sw) = gswift::bridge_entry(name, lib, lib_path, weak, declared.contains(base0)) {
        return sw;
    }
    if traps_set().contains(name.as_str()) {
        return (format!("GD_S(sp_trap, {})", lit), "trap".into(), String::new());
    }
    if let Some(vi) = v8idx {
        if let Some(x) = v8_stack_args(name) {
            if vi.contains_key(name) {
                return (
                    format!("GD_S(gd_v8s_{}, {})", k, lit),
                    "v8".into(),
                    format!(
                        "static void gd_v8s_{}(CPU* c, int k) {{ c->X[{}] = stack_to_host(c->X[{}]); Gen<v8b::b_{}>::call(c, k); }}",
                        k, x, x, vi[name]
                    ),
                );
            }
        }
        if vi.contains_key(name) {
            return (
                format!("GD_V8({}, {})", vi[name], lit),
                "v8".into(),
                String::new(),
            );
        }
    }
    let stripped = if name.starts_with('_') { &name[1..] } else { "" };
    let (base, suffix) = match stripped.split_once('$') {
        Some((b, s)) => (b, s),
        None => (stripped, ""),
    };
    if let Some(ne) = noesc {
        if ne.contains_key(base) && lib.is_empty() && suffix.is_empty() {
            return (
                format!("GD_EH(gdt_{}, {}, {})", k, base, lit),
                "prototype".into(),
                format!("using gdt_{} = {};", k, ne[base]),
            );
        }
    }
    let wk = if weak { " __attribute__((weak_import))" } else { "" };
    let (ref_, alias) = fn_ref(base, k, protos);
    let ctype = if !alias.is_empty() {
        format!("gdt_{}", k)
    } else {
        format!("decltype(::{})", base)
    };
    if !lib.is_empty() && declared.contains(base) && suffix.is_empty() {
        if !alias.is_empty() {
            return (
                format!("GD_QT(gdt_{}, {}, {})", k, lit, pyjson::escape_string(lib_path)),
                "per-library".into(),
                alias,
            );
        }
        return (
            format!("GD_Q({}, {}, {})", base, lit, pyjson::escape_string(lib_path)),
            "per-library".into(),
            String::new(),
        );
    }
    if !lib.is_empty() {
        return (format!("GD_U({})", lit), "dynamic".into(), String::new());
    }
    if !base.is_empty()
        && suffix.is_empty()
        && (ldbl_alias().contains_key(base) || ldbl_math().contains(base))
    {
        let dbl: String = ldbl_alias()
            .get(base)
            .map(|s| s.to_string())
            .unwrap_or_else(|| base[..base.len() - 1].to_string());
        let (dref, dalias) = fn_ref(&dbl, k, protos);
        if declared.contains(&dbl) {
            if !dalias.is_empty() {
                return (
                    format!("GD_LP({}, {})", dref, lit),
                    "long-double-as-double".into(),
                    dalias,
                );
            }
            return (
                format!("GD_L({}, {})", dbl, lit),
                "long-double-as-double".into(),
                dalias,
            );
        }
    }
    if !base.is_empty() && declared.contains(base) && !suffix.is_empty() {
        return (
            format!("GD_E(gd_sym_{}, {})", k, lit),
            "suffixed".into(),
            format!(
                "{}extern \"C\" {} gd_sym_{} __asm({}){};",
                alias,
                ctype,
                k,
                pyjson::escape_string(name),
                wk
            ),
        );
    }
    if !base.is_empty() && declared.contains(base) {
        let link = if fns.is_empty() || fns.contains(base) {
            "extern \"C\""
        } else {
            "extern"
        };
        let decl = if weak {
            format!("{}{} {} {}{};", alias, link, ctype, base, wk)
        } else {
            alias.clone()
        };
        let ent = if !alias.is_empty() {
            format!("GD_EP({}, {})", ref_, lit)
        } else {
            format!("GD_E({}, {})", base, lit)
        };
        return (ent, "prototype".into(), decl);
    }
    (format!("GD_U({})", lit), "dynamic".into(), String::new())
}

pub fn dl_named(images: &[Image], fns: &HashSet<String>) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let allowed = |b: u8| -> bool {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'$'
    };
    for img in images {
        let data = std::fs::read(&img.path).unwrap_or_default();
        let n = data.len();
        let mut i = 0usize;
        while i < n {
            let c = data[i];
            if c.is_ascii_alphabetic() && (i == 0 || !allowed(data[i - 1])) {
                let mut j = i + 1;
                while j < n && (data[j].is_ascii_alphanumeric() || data[j] == b'_') {
                    j += 1;
                }
                if j > i && j < n && data[j] == 0 && j - i >= 4 {
                    seen.insert(String::from_utf8_lossy(&data[i..j]).into_owned());
                }
                i = j.max(i + 1);
            } else {
                i += 1;
            }
        }
    }
    let mut out: Vec<String> = seen.intersection(fns).cloned().collect();
    out.sort();
    out
}

pub fn dltyped_hpp(names: &[String]) -> String {
    let mut rows: Vec<String> = names
        .iter()
        .map(|n| {
            format!(
                "  {{{}, &gd::Inv<decltype(&::{})>::call_rt}}",
                pyjson::escape_string(n),
                n
            )
        })
        .collect();
    rows.push("  {nullptr, nullptr}".into());
    format!(
        "extern const DlTyped GD_DLTYPED[] = {{\n{}\n}};\nextern const int GD_NDLTYPED = {};\n",
        rows.join(",\n"),
        names.len()
    )
}

pub fn bridge_hpp(
    keys: &[(String, String)],
    declared: &HashSet<String>,
    lib_paths: &HashMap<String, String>,
    weak: &HashSet<(String, String)>,
    v8idx: Option<&HashMap<String, usize>>,
    protos: Option<&HashMap<String, String>>,
    noesc: Option<&HashMap<String, String>>,
    ui: &HashSet<(String, String)>,
    fns: &HashSet<String>,
    ext: Option<&HashMap<(String, String), (String, String, String)>>,
) -> (String, HashMap<String, Vec<String>>) {
    let mut ents: Vec<(String, String, String)> = Vec::new();
    for (k, n) in keys.iter().enumerate() {
        let e = if let Some(ex) = ext.and_then(|e| e.get(n)) {
            ex.clone()
        } else {
            let lp = lib_paths.get(&n.0).cloned().unwrap_or_else(|| n.0.clone());
            bridge_entry(
                n,
                declared,
                k,
                &lp,
                weak.contains(n),
                v8idx,
                protos,
                noesc,
                ui.contains(n),
                fns,
            )
        };
        ents.push(e);
    }
    let mut classes: HashMap<String, Vec<String>> = HashMap::new();
    for (n, (_e, cls, _d)) in keys.iter().zip(ents.iter()) {
        classes.entry(cls.clone()).or_default().push(n.1.clone());
    }
    let mut sentinel = ents.clone();
    sentinel.push(("GD_U(\"<sentinel>\")".into(), String::new(), String::new()));
    let body: Vec<String> = sentinel
        .iter()
        .map(|(e, _c, _d)| format!("  {}", e))
        .collect();
    let mut text = String::from(
        "/* generated by gdyld.py: one entry per host import, slot k at GD_IMPORT_BASE + k*GD_IMP_SLOT */\n",
    );
    for (_e, _c, d) in &ents {
        if !d.is_empty() {
            text += d;
            text += "\n";
        }
    }
    text += &format!(
        "extern const Ent ENT[] = {{\n{}\n}};\nextern const int NIMP = {};\n",
        body.join(",\n"),
        keys.len()
    );
    (text, classes)
}

fn py_list_of_str(v: &[String]) -> String {
    format!(
        "[{}]",
        v.iter()
            .map(|s| format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

pub fn link_errors(err: &str) -> String {
    let mut asserts: Vec<String> = Vec::new();
    let re = Regex::new(r"static assertion failed[^\n]*?': (GDYLD_LINK_ERROR:[^\n]*)").unwrap();
    for c in re.captures_iter(err) {
        asserts.push(c[1].to_string());
    }
    asserts.sort();
    asserts.dedup();
    let re = Regex::new(r"in instantiation of template class 'Gen<&(\w+)>'").unwrap();
    let mut where_: Vec<String> = re.captures_iter(err).map(|c| c[1].to_string()).collect();
    where_.sort();
    where_.dedup();
    let re = Regex::new(r#""(_[^"]+)", referenced from"#).unwrap();
    let mut undef: Vec<String> = re.captures_iter(err).map(|c| c[1].to_string()).collect();
    undef.sort();
    undef.dedup();
    let mut parts: Vec<String> = asserts.clone();
    if !asserts.is_empty() {
        parts.push(format!("in host bridges {}", py_list_of_str(&where_)));
    }
    if !undef.is_empty() {
        parts.push(format!(
            "the x86-64 host has no symbol {} (exact variant requested by the guest)",
            py_list_of_str(&undef)
        ));
    }
    parts.join("; ")
}

pub fn unwind_sections(img: &Image) -> (u64, u64, u64, u64) {
    let mut out = Vec::new();
    for name in ["__eh_frame", "__unwind_info"] {
        match load::section(img, "__TEXT", name) {
            Some((addr, size, _off)) => {
                out.push(addr.wrapping_add(img.slide) & MAX64);
                out.push(size);
            }
            None => {
                out.push(0);
                out.push(0);
            }
        }
    }
    (out[0], out[1], out[2], out[3])
}

pub fn layout_hpp(
    images: &[Image],
    files: &[String],
    host_binds: &[LoadHostBind],
    names: &[(String, String)],
    inits: &[u64],
    tlvs: &[(u64, i64, i64, Vec<u64>, u64)],
    v8: bool,
    order: (&[usize], &[usize]),
    oc: &[Vec<(u64, u64)>],
    vmeth: &[(String, String, i64, i64, i64, i64)],
) -> String {
    let idx: HashMap<(String, String), usize> = names
        .iter()
        .enumerate()
        .map(|(k, n)| (n.clone(), k))
        .collect();
    let mut out: Vec<String> = vec!["/* generated by gdyld.py: guest images, host binds, initializers, TLV, entry point */".into()];
    for k in 0..images.len() {
        out.push(format!("extern \"C\" gfn m{}_lookup(uint64_t);", k));
    }
    for k in 0..images.len() {
        out.push(format!("extern \"C\" void m{}_extern_stub(CPU*, uint64_t);", k));
    }
    let img_rows: Vec<String> = images
        .iter()
        .zip(files.iter())
        .enumerate()
        .map(|(k, (img, f))| {
            let u = unwind_sections(img);
            let dig: Vec<String> = img.image_digest.iter().map(|b| b.to_string()).collect();
            format!(
                "  {{0x{:x}ULL, 0x{:x}ULL, 0x{:x}ULL, {}, m{}_lookup, m{}_extern_stub, {}, 0x{:x}ULL, 0x{:x}ULL, 0x{:x}ULL, 0x{:x}ULL, {{{}}}}}",
                img.load, img.vm_size, img.slide, pyjson::escape_string(f), k, k,
                pyjson::escape_string(&img.path), u.0, u.1, u.2, u.3, dig.join(",")
            )
        })
        .collect();
    out.push(format!(
        "extern const Img IMG[] = {{\n{}\n}};\nextern const int NIMG = {};",
        img_rows.join(",\n"),
        images.len()
    ));
    let mut hb: Vec<String> = host_binds
        .iter()
        .map(|b| {
            format!(
                "  {{0x{:x}ULL, {}, {}LL, {}}}",
                b.addr,
                idx[&(b.lib.clone(), b.name.clone())],
                b.addend,
                if b.weak { 1 } else { 0 }
            )
        })
        .collect();
    hb.push("  {0, 0, 0, 0}".into());
    out.push(format!(
        "extern const HBind HB[] = {{\n{}\n}};\nextern const int NHB = {};",
        hb.join(",\n"),
        host_binds.len()
    ));
    let mut ini: Vec<String> = inits.iter().map(|a| format!("0x{:x}ULL", a)).collect();
    ini.push("0".into());
    out.push(format!(
        "extern const uint64_t INITS[] = {{{}}};\nextern const int NINIT = {};",
        ini.join(", "),
        inits.len()
    ));
    let mut tr: Vec<String> = tlvs
        .iter()
        .map(|t| format!("{{0x{:x}ULL, {}, {}, {}}}", t.0, t.1, t.2, t.4))
        .collect();
    tr.push("{0, 0, 0, 16}".into());
    out.push(format!(
        "extern const TlvImg TLVI[] = {{{}}};\nextern const int NTLV = {};",
        tr.join(", "),
        tlvs.len()
    ));
    let mut exports: Vec<(usize, String, u64)> = Vec::new();
    for (k, img) in images.iter().enumerate() {
        let mut items: Vec<(&String, &load::Export)> = img.exports.iter().collect();
        items.sort_by_key(|(n, _)| (*n).clone());
        for (n, e) in items {
            if (e.kind == "regular" || e.kind == "absolute") && n.starts_with('_') {
                let a = if e.kind == "absolute" {
                    e.value
                } else {
                    img.load + e.value
                };
                exports.push((k, n[1..].to_string(), a));
            }
        }
    }
    let mut er: Vec<String> = exports
        .iter()
        .map(|(k, n, a)| format!("  {{{}, {}, 0x{:x}ULL}}", k, pyjson::escape_string(n), a))
        .collect();
    er.push("  {0, nullptr, 0}".into());
    out.push(format!(
        "extern const GExp GEXP[] = {{\n{}\n}};\nextern const int NGEXP = {};",
        er.join(",\n"),
        exports.len()
    ));
    let mut descs: Vec<(u64, usize)> = Vec::new();
    for (t, tv) in tlvs.iter().enumerate() {
        for d in &tv.3 {
            descs.push((*d, t));
        }
    }
    let mut dv: Vec<String> = descs.iter().map(|(d, _)| format!("0x{:x}ULL", d)).collect();
    dv.push("0".into());
    let mut di: Vec<String> = descs.iter().map(|(_, t)| t.to_string()).collect();
    di.push("0".into());
    out.push(format!(
        "extern const uint64_t TLVD[] = {{{}}};\nextern const int TLVD_IMG[] = {{{}}};\nextern const int NTLVD = {};",
        dv.join(", "),
        di.join(", "),
        descs.len()
    ));
    out.push(format!(
        "extern const uint64_t GD_MAIN_ADDR = 0x{:x}ULL;",
        images[0].load + images[0].main_off.unwrap()
    ));
    let mut o0: Vec<String> = order.0.iter().map(|i| i.to_string()).collect();
    o0.push("0".into());
    let mut o1: Vec<String> = order.1.iter().map(|i| i.to_string()).collect();
    o1.push("0".into());
    out.push(format!(
        "extern const int ORDER[] = {{{}}};\nextern const int NORDER = {};\nextern const int INIT_IMG[] = {{{}}};",
        o0.join(", "),
        order.0.len(),
        o1.join(", ")
    ));
    let oci: Vec<String> = oc
        .iter()
        .flat_map(|row| row.iter().map(|p| format!("0x{:x}ULL, {}", p.0, p.1)))
        .collect();
    out.push(format!("extern const uint64_t OCI[] = {{{}}};", oci.join(", ")));
    let mut vm: Vec<String> = vmeth
        .iter()
        .map(|(c, sl, cm, k, f, v)| {
            format!(
                "  {{{}, {}, {}, {}, {}, {}}}",
                pyjson::escape_string(c),
                pyjson::escape_string(sl),
                cm,
                k,
                f,
                v
            )
        })
        .collect();
    vm.push("  {nullptr, nullptr, 0, 0, 0, 0}".into());
    out.push(format!(
        "extern const VMeth GD_VMETH[] = {{\n{}\n}};\nextern const int GD_NVMETH = {};",
        vm.join(",\n"),
        vmeth.len()
    ));
    if !v8 {
        out.push("extern const VTab GD_VTABS[] = {{nullptr, 0, 0, 0, 0, nullptr}};\nextern const int GD_NVTAB = 0;\nextern const NSlot GD_NSLOTS[] = {{nullptr, nullptr, 0, 0, 0, nullptr, nullptr, nullptr}};\nextern const int GD_NNSLOT = 0;".into());
    }
    out.join("\n") + "\n"
}

pub fn host_cpp(headers: &[String], v8: bool, ui_guard: bool, ext_headers: &[String]) -> String {
    let mut lines: Vec<String> = vec!["/* generated by gdyld.py: host side of the translated program */".into()];
    for (k, v) in [
        ("GD_IMPORT_BASE", format!("0x{:x}ULL", IMPORT_BASE)),
        ("GD_IMP_SLOT", IMP_SLOT.to_string()),
        ("GD_HANDLE_BASE", format!("0x{:x}ULL", HANDLE_BASE)),
        ("GD_HANDLE_SLOT", "16".into()),
        ("GD_MAX_HANDLES", "4096".into()),
        ("GD_MAX_CLOSURES", "2097152".into()),
        ("GD_MAIN_STACK", "(8ULL<<20)".into()),
        ("GD_THREAD_STACK", "(8ULL<<20)".into()),
        ("GD_CB_STACK", "(8ULL<<20)".into()),
        ("GD_MIN_HOST_STACK", "(16ULL<<20)".into()),
        ("GD_STACK_PAD", "4096".into()),
        ("GD_REDZONE", "256".into()),
        ("GD_ARGS", "1024".into()),
        ("GD_COPY", "4096".into()),
    ] {
        lines.push(format!("#define {} {}", k, v));
    }
    if !ui_guard {
        lines.push("#define GD_NO_UI_GUARD 1".into());
    }
    if v8 {
        for h in ["v8.h", "libplatform/libplatform.h", "libplatform/v8-tracing.h", "v8-inspector.h"] {
            lines.push(format!("#include <{}>", h));
        }
    }
    lines.extend(hdr::include_lines(headers));
    lines.push(hdr::EXTRA_DECLS.to_string());
    lines.push(cpu_typedefs());
    lines.push("#include \"gbridge.hpp\"".into());
    if v8 {
        lines.push("#include \"v8_bridges.inc\"".into());
        lines.push("#include \"v8_marshal.inc\"".into());
    }
    for h in ext_headers {
        lines.push(format!("#include \"{}\"", h));
    }
    lines.push("#include \"bridge.hpp\"".into());
    lines.push("#include \"layout.hpp\"".into());
    lines.push(String::new());
    lines.join("\n")
}

// ---------- build ----------

pub fn peak_rss_mb() -> u64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe {
        libc::getrusage(libc::RUSAGE_SELF, &mut ru);
    }
    (ru.ru_maxrss as u64) >> 20
}

pub struct TimedOut {
    pub cmd: Vec<String>,
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub rss: u64,
    pub secs: f64,
}

pub fn run(cmd: &[String]) -> CmdOut {
    let r = proc::run(cmd, None, None, None);
    CmdOut {
        returncode: r.code,
        stdout: r.stdout,
        stderr: r.stderr,
    }
}

pub fn run_timed(cmd: &[String]) -> TimedOut {
    let mut c = vec!["/usr/bin/time".to_string(), "-l".to_string()];
    c.extend(cmd.iter().cloned());
    let r = proc::run(&c, None, None, None);
    let lines: Vec<&str> = r.stderr.lines().collect();
    let time_re = Regex::new(r"^\s+([\d.]+) real\s").unwrap();
    let cut = lines
        .iter()
        .position(|ln| time_re.is_match(ln))
        .unwrap_or(lines.len());
    let tail = lines[cut..].join("\n");
    let rss_re = Regex::new(r"(\d+)\s+maximum resident set size").unwrap();
    let rss = rss_re
        .captures(&tail)
        .and_then(|c| c[1].parse::<u64>().ok())
        .unwrap_or(0);
    let real = if cut < lines.len() {
        time_re
            .captures(lines[cut])
            .and_then(|c| c[1].parse::<f64>().ok())
            .unwrap_or(0.0)
    } else {
        0.0
    };
    TimedOut {
        cmd: cmd.to_vec(),
        code: r.code,
        stdout: r.stdout,
        stderr: lines[..cut].join("\n"),
        rss,
        secs: real,
    }
}

static COMPILER_IDS: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
pub fn compiler_id(cc: &str) -> String {
    let cache = COMPILER_IDS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().unwrap().get(cc) {
        return v.clone();
    }
    let v = run(&[cc.to_string(), "--version".into()]).stdout
        + &run(&[
            "/usr/bin/xcrun".into(),
            "--show-sdk-build-version".into(),
        ])
        .stdout;
    cache.lock().unwrap().insert(cc.to_string(), v.clone());
    v
}

pub fn cached_compile(cmd: &[String]) -> TimedOut {
    let n = cmd.len();
    let src = cmd[n - 3].clone();
    let obj = cmd[n - 1].clone();
    let mut flags: Vec<String> = cmd[..n - 4].to_vec();
    let base4 = Path::new(&flags[flags.len() - 4])
        .file_name()
        .map(|x| x.to_string_lossy().into_owned())
        .unwrap_or_default();
    let re_hdr = Regex::new(r"^gd_flags_\d+\.h$").unwrap();
    let re_h = Regex::new(r"^-DGDF_H=[0-9a-f]{16}$").unwrap();
    if flags.len() >= 5
        && flags[flags.len() - 5] == "-include"
        && re_hdr.is_match(&base4)
        && re_h.is_match(&flags[flags.len() - 3])
    {
        let idx = flags.len() - 4;
        flags[idx] = base4;
    }
    let mut parts: Vec<String> = vec![compiler_id(&cmd[0])];
    parts.extend(flags.iter().cloned());
    parts.push(std::fs::read_to_string(&src).unwrap_or_default());
    let mut h = Sha256::new();
    h.update(parts.join("\0").as_bytes());
    let key = hex::encode(h.finalize());
    let nocache = std::env::var("GDYLD_NO_OBJCACHE").ok().as_deref() == Some("1");
    let cache = obj_cache();
    let hit = Path::new(&cache).join(format!("{}.o", key));
    if !nocache && hit.is_file() {
        std::fs::copy(&hit, &obj).ok();
        return TimedOut {
            cmd: cmd.to_vec(),
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
            rss: 0,
            secs: 0.0,
        };
    }
    let r = run_timed(cmd);
    if r.code == 0 && !nocache {
        std::fs::create_dir_all(&cache).ok();
        let tmp = format!("{}.tmp{}", hit.to_string_lossy(), std::process::id());
        if std::fs::copy(&obj, &tmp).is_ok() {
            std::fs::rename(&tmp, &hit).ok();
        }
    }
    r
}

pub fn v8_host_flags(sdk: &str, gen: &str) -> Vec<String> {
    vec![
        "-isystem".into(),
        Path::new(sdk).join("usr/include/c++/v1").to_string_lossy().into_owned(),
        "-fno-access-control".into(),
        "-fno-rtti".into(),
        "-I".into(),
        Path::new(here()).parent().unwrap().join("v8/fork/include").to_string_lossy().into_owned(),
        "-I".into(),
        gen.into(),
        "-DV8_COMPRESS_POINTERS".into(),
        "-DV8_31BIT_SMIS_ON_64BIT_ARCH".into(),
    ]
}

pub fn c_compile_cmd(u: &str, extra: Option<&Vec<String>>) -> Vec<String> {
    let mut v: Vec<String> = if u.ends_with(".cc") {
        vec![hdr::CLANGXX.into(), "-arch".into(), "x86_64".into(), "-x".into(), "c++".into(), "-std=c++17".into()]
    } else {
        vec![hdr::CLANG.into(), "-arch".into(), "x86_64".into()]
    };
    v.extend(chunk_cflags());
    v.extend(pgo_flags());
    if lto() {
        v.push("-flto=thin".into());
    }
    if let Some(e) = extra {
        v.extend(e.iter().cloned());
    }
    v.extend([
        "-w".into(),
        "-funwind-tables".into(),
        "-c".into(),
        u.into(),
        "-o".into(),
        format!("{}.o", u),
    ]);
    v
}

fn parallel_map<T: Sync, R: Send>(items: &[T], jobs: usize, f: &(dyn Fn(&T) -> R + Sync)) -> Vec<R> {
    let n = items.len();
    if n == 0 {
        return Vec::new();
    }
    let idx = std::sync::atomic::AtomicUsize::new(0);
    let (tx, rx) = std::sync::mpsc::channel::<(usize, R)>();
    let workers = jobs.max(1).min(n);
    std::thread::scope(|s| {
        for _ in 0..workers {
            let tx = tx.clone();
            let idx = &idx;
            s.spawn(move || loop {
                let i = idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= n {
                    break;
                }
                let r = f(&items[i]);
                let _ = tx.send((i, r));
            });
        }
        drop(tx);
        let mut got: Vec<(usize, R)> = rx.iter().collect();
        got.sort_by_key(|(i, _)| *i);
        got.into_iter().map(|(_, r)| r).collect()
    })
}

pub fn compile_all(
    out_dir: &str,
    units: &[String],
    link_flags: &[String],
    exe: &str,
    host_flags: Option<&Vec<String>>,
    unit_flags: Option<&HashMap<String, Vec<String>>>,
) -> (String, Vec<(String, f64, u64)>) {
    let mut cmds: Vec<Vec<String>> = Vec::new();
    for u in units {
        if u.ends_with(".c") || u.ends_with(".cc") {
            let extra = unit_flags.and_then(|m| m.get(u));
            cmds.push(c_compile_cmd(u, extra));
        } else if u.ends_with("_eh.cpp") {
            cmds.push(vec![
                hdr::CLANGXX.into(), "-arch".into(), "x86_64".into(), "-std=c++17".into(),
                "-O2".into(), "-w".into(), "-funwind-tables".into(), "-c".into(), u.clone(),
                "-o".into(), format!("{}.o", u),
            ]);
        } else {
            let mut c: Vec<String> = vec![
                hdr::CLANGXX.into(), "-arch".into(), "x86_64".into(), "-std=c++17".into(),
                "-nostdinc++".into(), "-O2".into(), "-Wall".into(), "-Wextra".into(),
                "-Wno-unused-parameter".into(), "-Wno-unused-function".into(),
                "-Wno-unneeded-internal-declaration".into(), "-I".into(), here().to_string(),
                "-I".into(), out_dir.to_string(),
            ];
            c.extend(san_host_flags());
            if let Some(hf) = host_flags {
                c.extend(hf.iter().cloned());
            }
            c.extend(["-x".into(), hdr::HOST_LANG.into(), "-c".into(), u.clone(), "-o".into(), format!("{}.o", u)]);
            cmds.push(c);
        }
    }
    let jobs = hdr::build_jobs();
    let total_units = cmds.len().max(1);
    let done_units = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let report_every = (total_units / 100).max(1);
    progress(0.45, &format!("C 컴파일 시작: {}개", cmds.len()));
    let results: Vec<TimedOut> = parallel_map(&cmds, jobs, &|c: &Vec<String>| {
        let src = &c[c.len() - 3];
        let r = if src.ends_with(".c") || src.ends_with(".cc") || src.ends_with("_eh.cpp") {
            cached_compile(c)
        } else {
            run_timed(c)
        };
        if progress_on() {
            let d = done_units.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if total_units <= 40 || d <= 5 || d == total_units || d % report_every == 0 {
                let nm = Path::new(src)
                    .file_name()
                    .map(|x| x.to_string_lossy().into_owned())
                    .unwrap_or_default();
                progress(
                    0.45 + 0.48 * (d as f64) / (total_units as f64),
                    &format!("컴파일 {}/{}: {}", d, total_units, nm),
                );
            }
        }
        r
    });
    let stats: Vec<(String, f64, u64)> = cmds
        .iter()
        .zip(results.iter())
        .map(|(c, r)| {
            (
                Path::new(&c[c.len() - 3])
                    .file_name()
                    .map(|x| x.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                r.secs,
                r.rss,
            )
        })
        .collect();
    let bad: Vec<&TimedOut> = results.iter().filter(|r| r.code != 0).collect();
    if let Some(b) = bad.first() {
        return (
            format!("compiler exited {}: {}", b.code, b.stderr),
            stats,
        );
    }
    let objs: Vec<String> = if units.len() > 300 {
        let rsp = Path::new(out_dir).join("units.filelist");
        let content: Vec<String> = units.iter().map(|u| format!("{}.o", u)).collect();
        std::fs::write(&rsp, content.join("\n") + "\n").ok();
        vec![format!("-Wl,-filelist,{}", rsp.to_string_lossy())]
    } else {
        units.iter().map(|u| format!("{}.o", u)).collect()
    };
    let mut lk: Vec<String> = vec![
        hdr::CLANGXX.into(), "-arch".into(), "x86_64".into(),
    ];
    lk.extend(san_host_flags());
    lk.extend(objs);
    lk.extend(link_flags.iter().cloned());
    lk.push(format!("-Wl,-stack_size,{}", HOST_MAIN_STACK));
    lk.push("-o".into());
    lk.push(exe.into());
    let host_cmd: Vec<String> = cmds
        .iter()
        .find(|c| c[c.len() - 3].ends_with("host.cpp"))
        .cloned()
        .unwrap_or_default();
    let j = serde_json::json!({"host": host_cmd, "link": lk});
    std::fs::write(Path::new(out_dir).join("host_link_cmds.json"), pyjson::dumps_sorted(&j)).ok();
    progress(0.94, "실행 파일 링크 중");
    let r = run_timed(&lk);
    let mut stats2 = stats;
    stats2.push(("link".into(), r.secs, r.rss));
    if r.code != 0 {
        return (format!("linker exited {}: {}", r.code, r.stderr), stats2);
    }
    progress(0.99, "링크 완료");
    (String::new(), stats2)
}

fn build_name_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^(?:translated|gen|host_link_cmds\.json|compile_stats\.json|(?:host\.cpp|gd_disp\.c)(?:\.o)?|(?:bridge|layout|gdyld_gen|swift_gen)\.hpp|gd_flags_\d+\.h|image\d+(?:\.bin|_[\w]+\.c(?:c|pp)?(?:\.o)?))$").unwrap())
}

pub fn check_outputs(out_dir: &str) {
    use std::os::unix::fs::MetadataExt;
    if let Ok(rd) = std::fs::read_dir(out_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !build_name_re().is_match(&name) {
                continue;
            }
            let md = match std::fs::symlink_metadata(e.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if md.file_type().is_symlink() || (md.is_file() && md.nlink() > 1) {
                panic!("linked build artifact: {}", e.path().to_string_lossy());
            }
        }
    }
}

pub fn link_host_file(out_dir: &str, rel: &str, target: &str) {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..")
        || build_name_re().is_match(parts[0])
    {
        panic!("unsafe host dependency path: {}", rel);
    }
    let mut parent = out_dir.to_string();
    for part in &parts[..parts.len() - 1] {
        parent = Path::new(&parent).join(part).to_string_lossy().into_owned();
        if Path::new(&parent).is_symlink() {
            panic!("symlink in host dependency path: {}", rel);
        }
        std::fs::create_dir_all(&parent).ok();
    }
    let dest = Path::new(&parent).join(parts[parts.len() - 1]);
    if dest.is_symlink() {
        if let Ok(t) = std::fs::read_link(&dest) {
            if t.to_string_lossy() == target {
                return;
            }
        }
    }
    std::os::unix::fs::symlink(target, &dest).ok();
}

pub struct TranslateResult {
    pub exe: String,
    pub images: Vec<String>,
    pub report: Vec<String>,
    pub error: String,
    pub unsupported: Vec<(String, String, String)>,
    pub classes: HashMap<String, Vec<String>>,
    pub stats: Vec<(String, f64, u64)>,
    pub lift_secs: f64,
    pub build_secs: f64,
    pub host_files: HashMap<String, String>,
    pub units: usize,
}

pub fn translate(
    exe_path: &str,
    out_dir: &str,
    sdk: &str,
    host_extra: &HashMap<String, (Option<String>, String)>,
    ui_guard: bool,
    extra_dylibs: Option<&[String]>,
) -> TranslateResult {
    std::fs::create_dir_all(out_dir).ok();
    check_outputs(out_dir);
    progress(0.01, "바이너리 분석 중");
    let t0 = Instant::now();
    let host_names: HashSet<String> = host_extra.keys().cloned().collect();
    let mut images = load::load_images(exe_path, &host_names, extra_dylibs);
    if images[0].main_off.is_none() {
        panic!("{} has no LC_MAIN", exe_path);
    }
    let host_files = images[0].host_files.clone();
    let v8 = v8_libs(&host_files);
    let (flats, mut host_binds, mut report) = load::link(&mut images);
    for (k, img) in images.iter().enumerate() {
        let nm = Path::new(&img.path)
            .file_name()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_default();
        progress(
            0.03 + 0.02 * (k as f64) / (images.len().max(1) as f64),
            &format!("이미지 {}/{}: {}", k + 1, images.len(), nm),
        );
    }
    let setjmp_set: HashSet<&str> = ["_setjmp", "__setjmp", "_sigsetjmp"].into_iter().collect();
    if host_binds
        .iter()
        .any(|b| b.lib.is_empty() && setjmp_set.contains(b.name.as_str()))
    {
        for img in images.iter_mut() {
            img.indirect_setjmp = true;
        }
    }
    let mut hf_sorted: Vec<(String, String)> = host_files.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    hf_sorted.sort();
    for (n, p) in hf_sorted {
        report.push(format!("host image {} -> {} (x86_64 slice)", n, p));
    }
    let gen = Path::new(out_dir).join("gen");
    let v8guests: Vec<String> = images
        .iter()
        .filter(|img| {
            img.resolved
                .iter()
                .any(|r| matches!(r, Resolved::Host(n) if v8.contains(n)))
        })
        .map(|img| img.path.clone())
        .collect();
    let (v8idx, v8log): (Option<HashMap<String, usize>>, Vec<String>) = if v8.is_empty() {
        (None, Vec::new())
    } else {
        let hd = Path::new(&host_files[&v8[0]])
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (m, l) = v8_generate(&gen.to_string_lossy(), &v8guests, &hd);
        (Some(m), l)
    };
    for ln in &v8log {
        report.push(format!("v8: {}", ln));
    }
    let mut files: Vec<String> = Vec::new();
    for (k, flat) in flats.iter().enumerate() {
        let mut h = Sha256::new();
        h.update(flat);
        images[k].image_digest = h.finalize().to_vec();
        let f = Path::new(out_dir).join(format!("image{}.bin", k)).to_string_lossy().into_owned();
        std::fs::write(&f, flat).ok();
        files.push(f);
    }
    let keys = import_keys(&host_binds);
    let ui: HashSet<(String, String)> = if ui_guard {
        host_binds
            .iter()
            .filter(|b| ui_import(&b.lib, &b.name))
            .map(|b| keys[&(b.lib.clone(), b.name.clone())].clone())
            .collect()
    } else {
        HashSet::new()
    };
    report.push(format!(
        "UI guard: {}",
        if ui_guard { "on (headless)" } else { "OFF (runner option: window and GPU allowed)" }
    ));
    for b in host_binds.iter_mut() {
        let kk = keys[&(b.lib.clone(), b.name.clone())].clone();
        b.lib = kk.0;
        b.name = kk.1;
    }
    let mut names: Vec<(String, String)> = host_binds
        .iter()
        .map(|b| (b.lib.clone(), b.name.clone()))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    names.sort();
    let weak: HashSet<(String, String)> = host_binds
        .iter()
        .filter(|b| b.weak)
        .map(|b| (b.lib.clone(), b.name.clone()))
        .collect();
    let mut extra: HashMap<String, (Option<String>, String)> = HashMap::new();
    for (n, p) in &host_files {
        extra.insert(n.clone(), (None, p.clone()));
    }
    for (n, v) in host_extra {
        extra.insert(n.clone(), v.clone());
    }
    let (mut hdrs, mut link_flags) = hdr::framework_headers(sdk, &hdr::host_libs(&images), &extra);
    progress(0.06, "심볼 분석 중");
    let imported_simd: HashSet<String> = names
        .iter()
        .map(|n| n.1[1.min(n.1.len())..].to_string())
        .collect();
    hdrs.extend(hdr::simd_math_header(sdk, &imported_simd));
    let (mut declared, mut usable) = hdr::declared_names(sdk, &hdrs);
    let wanted: HashSet<String> = names
        .iter()
        .filter(|n| n.1.starts_with('_'))
        .map(|n| {
            let s = &n.1[1..];
            s.split('$').next().unwrap_or("").to_string()
        })
        .collect::<HashSet<_>>()
        .difference(&declared)
        .cloned()
        .collect();
    let lapack: Vec<String> = if names.iter().any(|n| n.1.contains("$NEWLAPACK")) {
        vec!["-DACCELERATE_NEW_LAPACK".into()]
    } else {
        Vec::new()
    };
    let cview = if !wanted.is_empty() {
        let nonusable: Vec<String> = hdrs
            .iter()
            .filter(|h| !usable.contains(*h) && !Path::new(h).is_absolute())
            .cloned()
            .collect();
        hdr::c_view_header(sdk, &nonusable, &wanted, &lapack)
    } else {
        Vec::new()
    };
    if !cview.is_empty() {
        hdrs.extend(cview.clone());
        let (d, u) = hdr::declared_names(sdk, &hdrs);
        declared = d;
        usable = u;
    }
    let base = hdr::base_headers();
    let mut allh = base.clone();
    for h in &usable {
        if !base.contains(h) {
            allh.push(h.clone());
        }
    }
    let allp = hdr::c_prototypes(sdk, &allh);
    let gone = hdr::unavailable_names(sdk, &allh);
    let gone_names: HashSet<String> = names
        .iter()
        .map(|n| if n.1.starts_with('_') { n.1[1..].to_string() } else { n.1.clone() })
        .filter(|x| gone.contains(x))
        .collect();
    for g in &gone_names {
        declared.remove(g);
    }
    let mut noesc: HashMap<String, String> = HashMap::new();
    for (n, t) in &allp {
        if t.contains(hdr::NOESCAPE) {
            let t2 = t.replace(&(hdr::NOESCAPE.to_string() + " "), "").replace(hdr::NOESCAPE, "");
            let t3 = hdr::trail_attr_re().replace(&t2, "").into_owned();
            noesc.insert(n.clone(), t3);
        }
    }
    let protos = if !v8.is_empty() { Some(&allp) } else { None };
    let bare_names: Vec<String> = names.iter().map(|n| n.1.clone()).collect();
    progress(0.13, "Swift 브리지 분석 중");
    report.extend(gswift::augment(&images, &bare_names, sdk));
    progress(0.14, "Swift 브리지 분석 완료");
    let lib_paths: HashMap<String, String> = extra
        .iter()
        .map(|(k, (_h, p))| (k.clone(), p.clone()))
        .collect();
    let allp_keys: HashSet<String> = allp.keys().cloned().collect();
    let (mut bridge, classes) = bridge_hpp(
        &names,
        &declared,
        &lib_paths,
        &weak,
        v8idx.as_ref(),
        protos,
        Some(&noesc),
        &ui,
        &allp_keys,
        None,
    );
    let dlt: Vec<String> = if !v8.is_empty() {
        Vec::new()
    } else {
        let mut fns = allp_keys.clone();
        fns.extend(hdr::extra_dlsym().iter().cloned());
        let syms: HashSet<String> = names.iter().map(|k| k.1.clone()).collect();
        dl_named(&images, &fns)
            .into_iter()
            .filter(|n| !noesc.contains_key(n) && !syms.contains(&format!("_{}", n)))
            .collect()
    };
    bridge += &dltyped_hpp(&dlt);
    report.push(format!(
        "dlsym: {} host functions typed by name (named in the guest and declared)",
        dlt.len()
    ));
    let mut weak_sorted: Vec<(String, String)> = weak.iter().cloned().collect();
    weak_sorted.sort();
    let mut proto_suff: Vec<String> = Vec::new();
    for cls in ["prototype", "suffixed"] {
        if let Some(v) = classes.get(cls) {
            proto_suff.extend(v.iter().cloned());
        }
    }
    for (lib, n) in &weak_sorted {
        if proto_suff.contains(n) {
            let _ = lib;
            link_flags.push(format!("-Wl,-U,{}", n));
        }
    }
    link_flags.push("-lobjc".into());
    link_flags.push("-lffi".into());
    if env_or("GDYLD_PGO", "") == "generate" {
        link_flags.push("-fprofile-instr-generate".into());
    }
    if lto() {
        link_flags.push("-flto=thin".into());
        link_flags.push("-Wl,-cache_path_lto,".to_string() + &Path::new(&obj_cache()).join("lto").to_string_lossy());
        let cf = chunk_cflags();
        for k in 1..cf.len() {
            if cf[k - 1] == "-mllvm" {
                link_flags.push("-Wl,-mllvm,".to_string() + &cf[k]);
            }
        }
    }
    let mut declared_special = declared.clone();
    for k in special().keys() {
        if !k.is_empty() {
            declared_special.insert(k[1..].to_string());
        }
    }
    progress(0.16, "Swift 브리지 준비 중");
    let (sw_flags, sw_report) =
        gswift::prepare(&images, &names, out_dir, sdk, &declared_special, &weak);
    progress(0.20, "Swift 브리지 준비 완료");
    link_flags.extend(sw_flags);
    report.extend(sw_report);
    let order = load::init_order(&images);
    let mut all_init_imgs = order.clone();
    for i in 0..images.len() {
        if !order.contains(&i) {
            all_init_imgs.push(i);
        }
    }
    let mut inits: Vec<u64> = Vec::new();
    let mut init_img: Vec<usize> = Vec::new();
    for &i in &all_init_imgs {
        for a in load::initializers(&images[i], &flats[i]) {
            inits.push(a);
            init_img.push(i);
        }
    }
    let oc = load::objc_info(&images);
    let tlvs: Vec<(u64, i64, i64, Vec<u64>, u64)> =
        images.iter().filter_map(load::tlv_info).collect();
    let t_lift = Instant::now();
    let hg: Vec<HashSet<u64>> = images
        .iter()
        .map(|img| host_gots_of(img, &host_binds))
        .collect();
    let mut lifts: Vec<LiftImageResult> = Vec::with_capacity(images.len());
    let nimg = images.len().max(1);
    for (k, img) in images.iter().enumerate() {
        let nm = Path::new(&img.path)
            .file_name()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_default();
        progress(
            0.22 + 0.18 * (k as f64) / (nimg as f64),
            &format!("함수 번역 중 {}/{}: {}", k + 1, nimg, nm),
        );
        lifts.push(lift_image(img, k, out_dir, &hg[k]));
        progress(
            0.22 + 0.18 * ((k + 1) as f64) / (nimg as f64),
            &format!("함수 번역 완료 {}/{}: {}", k + 1, nimg, nm),
        );
    }
    let lstats = "{'jobs': 1}".to_string();
    report.push(format!(
        "lift: {:.0} s, {}",
        t_lift.elapsed().as_secs_f64(),
        lstats
    ));
    let abiplans = abi_plan(&images, &lifts);
    let mut units: Vec<String> = Vec::new();
    let mut ninsn: u64 = 0;
    let mut nres: u64 = 0;
    struct PlanEntry {
        units: Vec<String>,
        flag: (bool, HashSet<u64>, HashSet<u64>, String),
        abi: (bool, HashSet<u64>, HashSet<u64>, HashSet<u64>, HashSet<u64>, BTreeMap<u64, u128>),
        nol: String,
    }
    let mut plans: Vec<PlanEntry> = Vec::new();
    for ((img, li), ap) in images.iter().zip(lifts.iter()).zip(abiplans.iter()) {
        units.extend(li.units.iter().cloned());
        ninsn += li.instructions;
        nres += li.resumable;
        let fp = flag_plan(
            &li.flags,
            &li.flag_readers_taken,
            &li.flag_extra,
            &nzcv_mode(),
            &li.flag_host,
        );
        let abi_t = (ap.why.is_empty(), ap.rets.clone(), ap.xd.clone(), ap.xg.clone(), ap.keep.clone(), ap.ocs.clone());
        report.push(format!(
            "register contract {}: {}; machine-outlined bodies: {}",
            Path::new(&img.path).file_name().unwrap().to_string_lossy(),
            if !ap.why.is_empty() {
                format!("full sync at every call ({})", ap.why)
            } else {
                format!(
                    "AAPCS64 (callee-saved registers stay in locals; calls store arguments, returns results; full stores at calls into {} functions and {} import slots outside the contract, full returns from {})",
                    ap.xd.len(),
                    ap.xg.len(),
                    ap.rets.len()
                )
            },
            ap.nol
        ));
        for u in &li.unsupported {
            report_unsupported(&mut report, &img.path, u);
        }
        report.push(format!(
            "lift {}: {} instructions, {} chunks, {} extra entry points, NZCV: {}, peak RSS {} MB",
            Path::new(&img.path).file_name().unwrap().to_string_lossy(),
            li.instructions,
            li.units.len(),
            li.entries,
            if fp.0 {
                format!("unplaceable (stores everywhere: {})", fp.3)
            } else {
                format!(
                    "{} functions or entry points read it at entry, {} return it",
                    fp.1.len(),
                    fp.2.len()
                )
            },
            peak_rss_mb()
        ));
        let slow = undecoded(img, &li.units);
        if !slow.is_empty() {
            let shown: Vec<String> = slow
                .iter()
                .take(8)
                .map(|(n, o)| format!("{}{}", n, if *o { " (optnone)" } else { "" }))
                .collect();
            report.push(format!(
                "WARNING: {}: {} function{} with an undecoded br run slower (every instruction a branch target, state in memory): {}",
                Path::new(&img.path).file_name().unwrap().to_string_lossy(),
                slow.len(),
                if slow.len() == 1 { "" } else { "s" },
                shown.join(", ") + if slow.len() > 8 { ", ..." } else { "" }
            ));
        }
        plans.push(PlanEntry {
            units: li.units.clone(),
            flag: fp,
            abi: abi_t,
            nol: ap.nol.clone(),
        });
    }
    let proto: HashSet<String> = classes
        .get("prototype")
        .map(|v| v.iter().cloned().collect())
        .unwrap_or_default();
    let mut leaf: HashSet<usize> = HashSet::new();
    for (j, (lib, name)) in names.iter().enumerate() {
        if lib.is_empty() && leaf_imports().contains(name) && proto.contains(name) {
            leaf.insert(j);
        }
    }
    let slot_of: HashMap<(String, String), usize> = names
        .iter()
        .enumerate()
        .map(|(j, n)| (n.clone(), j))
        .collect();
    let mut direct: Vec<HashMap<u64, (u64, String)>> = Vec::new();
    for img in &images {
        let mut m = HashMap::new();
        for b in &host_binds {
            if b.addr >= img.load && b.addr < img.load + img.vm_size && b.addend == 0 {
                if let Some(&j) = slot_of.get(&(b.lib.clone(), b.name.clone())) {
                    if leaf.contains(&j) && leaf_direct().contains_key(b.name.as_str()) {
                        m.insert(
                            b.addr - img.load + img.vm_base,
                            (IMPORT_BASE + j as u64 * IMP_SLOT, b.name.clone()),
                        );
                    }
                }
            }
        }
        direct.push(m);
    }
    let everywhere = plans.iter().any(|p| p.flag.0);
    let mut unit_flags: HashMap<String, Vec<String>> = HashMap::new();
    let mut msg_slots: HashMap<usize, u64> = HashMap::new();
    for (j, n) in names.iter().enumerate() {
        if let Some(k) = match n.1.as_str() {
            "_objc_msgSend" => Some(0usize),
            "_objc_msgSendSuper" => Some(1),
            "_objc_msgSendSuper2" => Some(2),
            _ => None,
        } {
            msg_slots.insert(k, IMPORT_BASE + j as u64 * IMP_SLOT);
        }
    }
    let unwinder = images.iter().any(|img| {
        img.exports.keys().any(|n| {
            ["__Unwind_RaiseException", "_unw_step", "__Unwind_Backtrace"]
                .iter()
                .any(|x| n == x)
        })
    });
    let any_entries = lifts.iter().any(|l| l.entries > 0);
    for (k, p) in plans.iter().enumerate() {
        let hdr_path = Path::new(out_dir).join(format!("gd_flags_{}.h", k));
        let hdr_abs = hdr_path.to_string_lossy().into_owned();
        let readers: HashSet<u64> = if everywhere { HashSet::new() } else { p.flag.1.clone() };
        let returners: HashSet<u64> = if everywhere { HashSet::new() } else { p.flag.2.clone() };
        let (abi, rets, xd, xg, keep, ocs) = &p.abi;
        let text = flags_header(
            everywhere,
            &readers,
            &returners,
            &msg_slots,
            *abi,
            rets,
            xd,
            xg,
            *abi && !unwinder,
            keep,
            !any_entries,
            ocs,
        );
        std::fs::write(&hdr_path, &text).ok();
        let mut h = Sha256::new();
        h.update(text.as_bytes());
        let shared = vec![
            "-include".to_string(),
            hdr_abs,
            format!("-DGDF_H={}", &hex::encode(h.finalize())[..16]),
        ];
        // leaf direct map for this image: gdl got -> (slot, name)
        let mut leaf_map: HashMap<u64, u64> = HashMap::new();
        let mut leaf_names: HashMap<u64, String> = HashMap::new();
        for (got, (slot, nm)) in &direct[k] {
            leaf_map.insert(*got, *slot);
            leaf_names.insert(*got, nm.clone());
        }
        for u in &p.units {
            if u.ends_with(".c") || u.ends_with(".cc") {
                let lf = leaf_flags(u, &leaf_map, &leaf_names);
                let e = unit_flags.entry(u.clone()).or_default();
                e.extend(lf);
                e.extend(shared.iter().cloned());
            }
        }
    }
    report.push(format!(
        "NZCV stores at calls and returns: {}",
        if everywhere {
            "everywhere"
        } else {
            "only into flag-reading callees and out of flag-returning ones"
        }
    ));
    if chunk_cxx() && units.iter().any(|u| u.ends_with(".cc")) {
        let ehf = Path::new(out_dir).join("gd_eh_helpers.cc").to_string_lossy().into_owned();
        std::fs::write(&ehf, eh_unit_text()).ok();
        units.insert(0, ehf);
    }
    let disp = Path::new(out_dir).join("gd_disp.c").to_string_lossy().into_owned();
    std::fs::write(&disp, dispatch_text(&images, names.len(), &leaf)).ok();
    units.push(disp);
    std::fs::write(Path::new(out_dir).join("bridge.hpp"), &bridge).ok();
    let hl = hdr::host_libs(&images);
    let has_objc = hl.iter().any(|l| l == load::LIBOBJC);
    let vmeth = if has_objc {
        let fws: Vec<String> = hdrs
            .iter()
            .filter(|h| !Path::new(h).is_absolute())
            .cloned()
            .collect();
        hdr::objc_variadics(sdk, &fws)
    } else {
        Vec::new()
    };
    std::fs::write(
        Path::new(out_dir).join("layout.hpp"),
        layout_hpp(
            &images,
            &files,
            &host_binds,
            &names,
            &inits,
            &tlvs,
            !v8.is_empty(),
            (&order, &init_img),
            &oc,
            &vmeth,
        ),
    )
    .ok();
    let mut host_hdrs = base.clone();
    for h in &usable {
        if !base.contains(h) {
            host_hdrs.push(h.clone());
        }
    }
    let fp: Vec<(String, String, i64, i64, String)> = if has_objc {
        let hs: Vec<String> = usable
            .iter()
            .filter(|h| !Path::new(h).is_absolute() && !base.contains(*h))
            .cloned()
            .collect();
        hdr::objc_fnparams(sdk, &hs)
    } else {
        Vec::new()
    };
    let vecs: Vec<(String, String)> = if has_objc {
        hdr::objc_vecrecs(sdk, &hdrs)
    } else {
        Vec::new()
    };
    let ok: HashSet<String> = if !fp.is_empty() {
        let mut types: Vec<String> = fp.iter().map(|r| r.4.clone()).collect();
        types.sort();
        types.dedup();
        hdr::compiling_types(sdk, &host_hdrs, &types)
    } else {
        HashSet::new()
    };
    let (dlrows, dlhost) = dl_rows(&images);
    let valid_fp: Vec<(String, String, i64, i64, String)> = fp
        .iter()
        .filter(|r| ok.contains(&r.4))
        .cloned()
        .collect();
    let claims = claim_stubs(&images, &host_binds);
    std::fs::write(
        Path::new(out_dir).join("gdyld_gen.hpp"),
        gen_hpp(&dlrows, &dlhost, &valid_fp, &vecs, &claims),
    )
    .ok();
    let class_n = (0..4)
        .map(|j| oc.iter().map(|row| row[j].1).sum::<u64>())
        .collect::<Vec<_>>();
    let typed_ptr = fp
        .iter()
        .filter(|r| ok.contains(&r.4) && !r.4.contains("(^)"))
        .count();
    let typed_blk = fp
        .iter()
        .filter(|r| ok.contains(&r.4) && r.4.contains("(^)"))
        .count();
    let dropped = fp.iter().filter(|r| !ok.contains(&r.4)).count();
    report.push(format!(
        "objc: {} guest classes, {} categories, {} protocols, {} selector refs, {} variadic host methods, {} typed ^? and {} typed @? parameters ({} dropped: type not spellable in host.cpp)",
        class_n[0], class_n[1], class_n[2], class_n[3], vmeth.len(), typed_ptr, typed_blk, dropped
    ));
    let hostp = Path::new(out_dir).join("host.cpp").to_string_lossy().into_owned();
    std::fs::write(&hostp, host_cpp(&host_hdrs, !v8.is_empty(), ui_guard, &[])).ok();
    units.push(hostp);
    let exe = Path::new(out_dir).join("translated").to_string_lossy().into_owned();
    let mut hf_sorted2: Vec<(String, String)> = host_files.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    hf_sorted2.sort();
    for (n, p) in hf_sorted2 {
        if n.starts_with("@loader_path/") || n.starts_with("@executable_path/") {
            let rel = n.splitn(2, '/').nth(1).unwrap_or("");
            link_host_file(out_dir, rel, &p);
        }
    }
    progress(0.44, "C 코드 컴파일 준비 중");
    let t1 = Instant::now();
    let host_flags: Option<Vec<String>> = if !v8.is_empty() {
        Some(v8_host_flags(sdk, &gen.to_string_lossy()))
    } else {
        None
    };
    let (mut err, stats) = compile_all(out_dir, &units, &link_flags, &exe, host_flags.as_ref(), Some(&unit_flags));
    let stats_val: Vec<serde_json::Value> = stats
        .iter()
        .map(|(u, s, r)| serde_json::json!([u, s, r]))
        .collect();
    std::fs::write(
        Path::new(out_dir).join("compile_stats.json"),
        pyjson::dumps_sorted(&serde_json::Value::Array(stats_val)),
    )
    .ok();
    let reason = link_errors(&err);
    if !reason.is_empty() {
        panic!("gdyld link: {}", reason);
    }
    if err.chars().count() > 3000 {
        let chars: Vec<char> = err.chars().collect();
        let head: String = chars[..1500].iter().collect();
        let tail: String = chars[chars.len() - 1500..].iter().collect();
        err = head + "\n...\n" + &tail;
    }
    let order_names: Vec<String> = order
        .iter()
        .map(|i| {
            Path::new(&images[*i].path)
                .file_name()
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
        .collect();
    report.push(format!(
        "init order: {} | {} initializers | TLV images {} | instructions lifted {} | resumable functions {}",
        py_list_of_str(&order_names),
        inits.len(),
        tlvs.len(),
        ninsn,
        nres
    ));
    let unsupported: Vec<(String, String, String)> = lifts
        .iter()
        .zip(images.iter())
        .flat_map(|(li, img)| {
            li.unsupported.iter().map(move |u| {
                (
                    Path::new(&img.path).file_name().unwrap().to_string_lossy().into_owned(),
                    format!("0x{:x}", u.0),
                    u.1.clone(),
                )
            })
        })
        .collect();
    TranslateResult {
        exe,
        images: files,
        report,
        error: err,
        unsupported,
        classes,
        stats,
        lift_secs: t1.duration_since(t0).as_secs_f64(),
        build_secs: t1.elapsed().as_secs_f64(),
        host_files,
        units: units.len(),
    }
}
fn report_unsupported(report: &mut Vec<String>, path: &str, _u: &Unsupported) {
    let _ = (report, path);
}
