// gswift: Swift for gdyld — Rust port of sbt/gswift.py.
// Signature database from swiftc LLVM IR, C++ bridges, host->guest entries, and guest Swift
// record maps; writes out_dir/swift_gen.hpp.

use crate::err::notimpl;
use crate::gdyld_load::Image;
use crate::gswift_iface;
use crate::gswift_ir::{self as gir, FuncSig, Param};
use crate::paths;
use crate::proc;
use crate::pyjson;
use regex::Regex;
use serde_json::Value;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub fn here() -> &'static str {
    paths::sbt_dir()
}
pub fn sigdb_path() -> String {
    Path::new(here()).join("swift_sigs.json").to_string_lossy().into_owned()
}
pub fn derived_path_base() -> String {
    Path::new(here()).join("build").join("swift_derived.json").to_string_lossy().into_owned()
}
pub fn ir_cache_dir() -> String {
    Path::new(here()).join("build").join("swift_ir").to_string_lossy().into_owned()
}
pub fn swift_corpus_dir() -> String {
    Path::new(here()).join("swift_corpus").to_string_lossy().into_owned()
}
pub fn tests_swift_dir() -> String {
    Path::new(here()).parent().unwrap().join("tests").join("swift").to_string_lossy().into_owned()
}
pub fn split_ext(p: &str) -> String {
    let path = Path::new(p);
    let stem = path.with_extension("");
    stem.to_string_lossy().into_owned()
}
pub fn corpus() -> Vec<String> {
    let mut out = Vec::new();
    for dir in [swift_corpus_dir(), tests_swift_dir()] {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            let mut files: Vec<String> = rd
                .flatten()
                .map(|e| e.path().to_string_lossy().into_owned())
                .filter(|p| p.ends_with(".swift"))
                .collect();
            files.sort();
            out.extend(files);
        }
    }
    out.sort();
    out
}
pub fn target(arch: &str) -> String {
    format!("{}-apple-macos13", arch)
}
pub const JOBS: usize = 8;
pub fn signed(t: &str) -> Option<&'static str> {
    Some(match t {
        "i8" => "int8_t",
        "i16" => "int16_t",
        "i32" => "int32_t",
        _ => return None,
    })
}
pub fn mask_c(t: &str) -> Option<&'static str> {
    Some(match t {
        "i1" => "1ULL",
        "i8" => "0xFFULL",
        "i16" => "0xFFFFULL",
        "i32" => "0xFFFFFFFFULL",
        _ => return None,
    })
}
pub const LIB_DIR: &str = "usr/lib/swift";

pub fn core_map() -> &'static BTreeMap<&'static str, &'static str> {
    static M: OnceLock<BTreeMap<&'static str, &'static str>> = OnceLock::new();
    M.get_or_init(|| {
        let mut m: BTreeMap<&'static str, &'static str> = BTreeMap::new();
        for (k, v) in [
            ("heapdestroy", "swift||ptr:self"),
            ("access0", "swift|ptr,i64|i64"),
            ("access1", "swift|ptr,i64|i64,ptr"),
            ("access2", "swift|ptr,i64|i64,ptr,ptr"),
            ("access3", "swift|ptr,i64|i64,ptr,ptr,ptr"),
            ("accessN", "swift|ptr,i64|i64,ptr"),
            ("instantiate", "c|ptr|ptr,ptr,ptr"),
            ("complete", "swift|ptr,i64|ptr,ptr,ptr"),
            ("wtinst", "c||ptr,ptr,ptr"),
            ("confaccess", "swift|ptr|ptr,ptr,ptr"),
            ("assocty", "swift|ptr,i64|i64,ptr,ptr"),
            ("relocate", "c|ptr|ptr,ptr"),
            ("kpget", "swift||ptr:sret,ptr,ptr,i64"),
            ("kpset", "swift||ptr,ptr,ptr,i64"),
            ("kplayout", "swift|i64,i64|ptr"),
            ("kpinit", "swift||ptr,ptr"),
            ("kpdestroy", "swift||ptr,i64"),
            ("kpcopy", "swift||ptr,ptr,i64"),
            ("kpequals", "swift|i1|ptr,ptr,i64"),
            ("kphash", "swift|i64|ptr,i64"),
            ("cptr1", "c|ptr|ptr"),
            ("corocont", "swift||ptr,i1"),
        ] {
            m.insert(k, v);
        }
        for (k, v) in [
            (0, "c|ptr|ptr,ptr,ptr"),
            (1, "c||ptr,ptr"),
            (2, "c|ptr|ptr,ptr,ptr"),
            (3, "c|ptr|ptr,ptr,ptr"),
            (4, "c|ptr|ptr,ptr,ptr"),
            (5, "c|ptr|ptr,ptr,ptr"),
            (6, "c|i32|ptr,i32,ptr"),
            (7, "c||ptr,i32,i32,ptr"),
            (11, "c|i32|ptr,ptr"),
            (12, "c||ptr,ptr"),
            (13, "c||ptr,i32,ptr"),
        ] {
            m.insert(Box::leak(format!("vwt{}", k).into_boxed_str()), v);
        }
        m
    })
}
fn hooks_const(name: &str) -> Option<&'static [(usize, &'static str)]> {
    Some(match name {
        "_swift_once" => &[(1, "cfn")],
        "_swift_allocObject" | "_swift_initStackObject" => &[(0, "heapmd")],
        "_swift_getKeyPath" => &[(0, "keypath")],
        _ => return None,
    })
}
pub const BLOCK_MANGLING: &str = "XB";
pub const CFN_MANGLING: &str = "XC";
pub const KIND_STRUCT: u32 = 17;
pub const KIND_CLASS: u32 = 16;
pub const SWIFT_SECTS: &[&str] = &["__swift5_types", "__swift5_proto", "__swift5_protos"];
pub const MASK64: u64 = u64::MAX;
pub const DATA_PREFIXES: &[&str] = &["__swiftEmpty", "__swift_FORCE_LOAD_", "_swift_isaMask"];
pub const S_ATTR_INSTRUCTIONS: u32 = 0x80000400;

fn data_suffix_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(N|Mn|Mp|Mc|MP|Mf|Mm|MV|Mo|TL|Tq|Tl|Tb|Tn|WP|WV|WC|QOMQ|Tu|WS)$").unwrap())
}
fn accessor_req(k: &str) -> Option<&'static str> {
    Some(match k {
        "Tb" | "Tn" => "confaccess",
        "Tl" => "assocty",
        _ => return None,
    })
}
pub fn coro_cont() -> FuncSig {
    gir::parse_spec("swift||ptr,i1")
}
pub fn yield_cont() -> FuncSig {
    gir::parse_spec("swift||ptr,i1")
}

// ---------- signature database ----------

pub fn emit_ir(src: &str, arch: &str, sdk: &str) -> String {
    let cache = ir_cache_dir();
    std::fs::create_dir_all(&cache).ok();
    let content = std::fs::read_to_string(src).unwrap_or_default();
    let mut h = Sha256::new();
    h.update((content + arch + sdk + &gswift_iface::toolchain_id(sdk)).as_bytes());
    let tag = hex::encode(h.finalize())[..20].to_string();
    let base = Path::new(src)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = base.strip_suffix(".swift").unwrap_or(&base);
    let out = format!("{}/{}.{}.{}.ll", cache, stem, arch, tag);
    if !Path::new(&out).is_file() {
        let tmp = format!("{}.{}.tmp", out, std::process::id());
        let mut cmd: Vec<String> = vec![
            "xcrun".into(),
            "swiftc".into(),
            "-O".into(),
            "-target".into(),
            target(arch),
            "-sdk".into(),
            sdk.into(),
            "-emit-ir".into(),
        ];
        cmd.extend(gir::swiftc_flags(src));
        cmd.push(src.to_string());
        cmd.push("-o".into());
        cmd.push(tmp.clone());
        let r = proc::run(&cmd, None, Some(Duration::from_secs(900)), None);
        if r.code != 0 {
            let err = r.stderr;
            let tail = if err.len() > 1500 {
                &err[err.len() - 1500..]
            } else {
                &err[..]
            };
            panic!("swiftc -emit-ir {} {}: {}", src, arch, tail);
        }
        std::fs::rename(&tmp, &out).ok();
    }
    std::fs::read_to_string(&out).unwrap_or_default()
}

pub type Closures = BTreeMap<String, BTreeMap<String, FuncSig>>;

pub fn source_sigs(
    src: &str,
    sdk: &str,
) -> (
    HashMap<String, FuncSig>,
    HashMap<String, FuncSig>,
    Closures,
    Vec<String>,
) {
    let x = emit_ir(src, "x86_64", sdk);
    let a = emit_ir(src, "arm64", sdk);
    let fx = gir::ir_functions(&x);
    let fa = gir::ir_functions(&a);
    let mut bad: Vec<String> = fx
        .keys()
        .filter(|n| fa.contains_key(*n) && fx[*n] != fa[*n])
        .cloned()
        .collect();
    bad.sort();
    let bad_set: HashSet<&String> = bad.iter().collect();
    let funcs: HashMap<String, FuncSig> = fx
        .into_iter()
        .filter(|(n, s)| fa.get(n) == Some(s) && !bad_set.contains(n))
        .collect();
    let mut wit: HashMap<String, FuncSig> = HashMap::new();
    for (req, tw) in gir::witness_pairs(&a) {
        if let Some(s) = funcs.get(&tw) {
            wit.insert(req, s.clone());
        }
    }
    let clo_raw = gir::closure_args(&a, &funcs);
    let mut clo: Closures = BTreeMap::new();
    for (n, m) in clo_raw {
        let mut mm = BTreeMap::new();
        for (i, s) in m {
            mm.insert(i.to_string(), s);
        }
        clo.insert(n, mm);
    }
    (funcs, wit, clo, bad)
}

pub fn corpus_id(sources: &[String], sdk: &str) -> String {
    let mut h = Sha256::new();
    h.update(gswift_iface::toolchain_id(sdk).as_bytes());
    for path in sources {
        h.update(path.as_bytes());
        let data = std::fs::read(path).unwrap_or_default();
        let mut fh = Sha256::new();
        fh.update(&data);
        h.update(fh.finalize());
    }
    hex::encode(h.finalize())
}

#[derive(Clone, Debug, Default)]
pub struct SigDb {
    pub cache_id: String,
    pub funcs: BTreeMap<String, FuncSig>,
    pub witness: BTreeMap<String, FuncSig>,
    pub closures: BTreeMap<String, BTreeMap<String, FuncSig>>,
    pub conflicts: Vec<String>,
    pub sources: Vec<String>,
}

impl SigDb {
    fn closures_to_value(&self) -> serde_json::Map<String, Value> {
        let mut cm = serde_json::Map::new();
        for (n, m) in &self.closures {
            let mut mm = serde_json::Map::new();
            for (i, s) in m {
                mm.insert(i.clone(), s.to_json());
            }
            cm.insert(n.clone(), Value::Object(mm));
        }
        cm
    }
    pub fn to_value(&self) -> Value {
        let mut funcs = serde_json::Map::new();
        for (n, s) in &self.funcs {
            funcs.insert(n.clone(), s.to_json());
        }
        let mut wit = serde_json::Map::new();
        for (n, s) in &self.witness {
            wit.insert(n.clone(), s.to_json());
        }
        let mut obj = serde_json::Map::new();
        obj.insert("cache_id".into(), Value::String(self.cache_id.clone()));
        obj.insert("funcs".into(), Value::Object(funcs));
        obj.insert("witness".into(), Value::Object(wit));
        obj.insert("closures".into(), Value::Object(self.closures_to_value()));
        obj.insert(
            "conflicts".into(),
            Value::Array(self.conflicts.iter().map(|s| Value::String(s.clone())).collect()),
        );
        obj.insert(
            "sources".into(),
            Value::Array(self.sources.iter().map(|s| Value::String(s.clone())).collect()),
        );
        Value::Object(obj)
    }
    fn from_value(v: &Value, need_cache: bool) -> Option<SigDb> {
        let o = v.as_object()?;
        let cache_id = if need_cache {
            o.get("cache_id")?.as_str()?.to_string()
        } else {
            String::new()
        };
        let mut funcs = BTreeMap::new();
        if let Some(f) = o.get("funcs").and_then(|x| x.as_object()) {
            for (k, val) in f {
                if let Some(s) = FuncSig::from_json(val) {
                    funcs.insert(k.clone(), s);
                }
            }
        }
        let mut witness = BTreeMap::new();
        if let Some(f) = o.get("witness").and_then(|x| x.as_object()) {
            for (k, val) in f {
                if let Some(s) = FuncSig::from_json(val) {
                    witness.insert(k.clone(), s);
                }
            }
        }
        let mut closures: BTreeMap<String, BTreeMap<String, FuncSig>> = BTreeMap::new();
        if let Some(c) = o.get("closures").and_then(|x| x.as_object()) {
            for (n, mv) in c {
                let mut mm = BTreeMap::new();
                if let Some(mo) = mv.as_object() {
                    for (i, sv) in mo {
                        if let Some(s) = FuncSig::from_json(sv) {
                            mm.insert(i.clone(), s);
                        }
                    }
                }
                closures.insert(n.clone(), mm);
            }
        }
        let conflicts = o
            .get("conflicts")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let sources = o
            .get("sources")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        Some(SigDb {
            cache_id,
            funcs,
            witness,
            closures,
            conflicts,
            sources,
        })
    }
}

pub fn build_sigdb(sources: &[String], sdk: &str, out: &str) -> SigDb {
    let cache_id = corpus_id(sources, sdk);
    let per: Vec<_> = sources
        .iter()
        .map(|s| source_sigs(s, sdk))
        .collect();
    let mut funcs: HashMap<String, FuncSig> = HashMap::new();
    let mut wit: HashMap<String, FuncSig> = HashMap::new();
    let mut clo: BTreeMap<String, BTreeMap<String, FuncSig>> = BTreeMap::new();
    let mut conflicts: Vec<String> = per
        .iter()
        .flat_map(|(_, _, _, bad)| bad.clone())
        .collect();
    for (f, w, c, _b) in &per {
        for (n, s) in f {
            match funcs.get(n) {
                None => {
                    funcs.insert(n.clone(), s.clone());
                }
                Some(old) => {
                    if old != s {
                        conflicts.push(n.clone());
                    }
                }
            }
        }
        for (n, s) in w {
            match wit.get(n) {
                None => {
                    wit.insert(n.clone(), s.clone());
                }
                Some(old) => {
                    if old != s {
                        conflicts.push(n.clone());
                    }
                }
            }
        }
        for (n, m) in c {
            let target = clo.entry(n.clone()).or_default();
            for (i, s) in m {
                match target.get(i) {
                    None => {
                        target.insert(i.clone(), s.clone());
                    }
                    Some(old) => {
                        if old != s {
                            conflicts.push(n.clone());
                        }
                    }
                }
            }
        }
    }
    let mut all_funcs: BTreeMap<String, FuncSig> = BTreeMap::new();
    for (n, spec) in gir::abi_sigs() {
        all_funcs.insert(n.to_string(), gir::parse_spec(spec));
    }
    for (n, s) in funcs {
        all_funcs.insert(n, s);
    }
    conflicts.sort();
    conflicts.dedup();
    let cset: HashSet<String> = conflicts.iter().cloned().collect();
    let db = SigDb {
        cache_id,
        funcs: all_funcs
            .into_iter()
            .filter(|(n, _)| !cset.contains(n))
            .collect(),
        witness: wit.into_iter().filter(|(n, _)| !cset.contains(n)).collect(),
        closures: clo.into_iter().filter(|(n, _)| !cset.contains(n)).collect(),
        conflicts,
        sources: sources
            .iter()
            .map(|s| {
                Path::new(s)
                    .file_name()
                    .map(|x| x.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .collect(),
    };
    let tmp = format!("{}.tmp{}", out, std::process::id());
    std::fs::write(&tmp, serde_json::to_string(&db.to_value()).unwrap()).ok();
    std::fs::rename(&tmp, out).ok();
    db
}

pub fn derived_path(sdk: &str) -> String {
    format!("{}-{}.json", split_ext(&derived_path_base()), gswift_iface::toolchain_id(sdk))
}

pub fn read_derived(sdk: &str) -> SigDb {
    let key = gswift_iface::toolchain_id(sdk);
    let path = derived_path(sdk);
    if Path::new(&path).is_file() {
        if let Some(v) = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        {
            if let Some(db) = SigDb::from_value(&v, true) {
                if db.cache_id == key {
                    return db;
                }
            }
        }
    }
    SigDb {
        cache_id: key,
        ..Default::default()
    }
}

fn merge_derived(
    sdk: &str,
    got: &BTreeMap<String, FuncSig>,
    closures: &BTreeMap<String, BTreeMap<String, FuncSig>>,
) {
    let path = derived_path(sdk);
    if let Some(parent) = Path::new(&path).parent() {
        std::fs::create_dir_all(parent).ok();
    }
    let lockpath = format!("{}.lock", path);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&lockpath)
        .ok();
    if let Some(f) = &lock {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(f.as_raw_fd(), libc::LOCK_EX);
        }
    }
    let mut der = read_derived(sdk);
    for (n, s) in got {
        der.funcs.insert(n.clone(), s.clone());
    }
    for (n, s) in got {
        if let Some(stem) = n.strip_suffix("Tj") {
            der.witness.insert(stem.to_string() + "Tq", s.clone());
        }
    }
    for (n, m) in closures {
        der.closures.insert(n.clone(), m.clone());
    }
    let tmp = format!("{}.tmp{}", path, std::process::id());
    std::fs::write(&tmp, serde_json::to_string(&der.to_value()).unwrap()).ok();
    std::fs::rename(&tmp, &path).ok();
    drop(lock);
}

static SIGDB_CACHE: OnceLock<Mutex<Option<SigDb>>> = OnceLock::new();
pub fn sigdb_cache_clear() {
    let m = SIGDB_CACHE.get_or_init(|| Mutex::new(None));
    *m.lock().unwrap() = None;
}

pub fn sigdb() -> SigDb {
    let cache = SIGDB_CACHE.get_or_init(|| Mutex::new(None));
    {
        let guard = cache.lock().unwrap();
        if let Some(db) = guard.as_ref() {
            return db.clone();
        }
    }
    let sdk = {
        let r = proc::run(
            &["xcrun".into(), "--show-sdk-path".into()],
            None,
            None,
            None,
        );
        r.stdout.trim().to_string()
    };
    let sigdbp = sigdb_path();
    let mut db = if Path::new(&sigdbp).is_file() {
        std::fs::read_to_string(&sigdbp)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| SigDb::from_value(&v, true))
            .unwrap_or_default()
    } else {
        SigDb::default()
    };
    let corp = corpus();
    // Installer bundles ship swift_sigs.json built from the full repository corpus, including
    // tests/swift, which is intentionally not part of the app bundle. At runtime corpus() sees
    // only swift_corpus/, so comparing cache_id would discard the bundled 1,500+ signatures
    // and recompile the corpus on every install. Keep the bundled database unless a developer
    // checkout has the full corpus or an explicit rebuild was requested.
    let force_rebuild = std::env::var_os("GDYLD_REBUILD_SIGS").is_some();
    let has_dev_corpus = Path::new(&tests_swift_dir()).is_dir();
    let runtime_matches = db.cache_id == corpus_id(&corp, &sdk);
    let keep_bundled = !has_dev_corpus && !db.funcs.is_empty();
    if force_rebuild || (!keep_bundled && !runtime_matches) {
        db = build_sigdb(&corp, &sdk, &sigdbp);
    }
    let der = read_derived(&sdk);
    let mut funcs: BTreeMap<String, FuncSig> = BTreeMap::new();
    for (n, s) in der.funcs {
        funcs.insert(n, s);
    }
    for (n, s) in db.funcs {
        funcs.insert(n, s);
    }
    for (n, spec) in gir::abi_sigs() {
        funcs.insert(n.to_string(), gir::parse_spec(spec));
    }
    let mut witness = der.witness;
    for (n, s) in db.witness {
        witness.insert(n, s);
    }
    let mut closures = der.closures;
    for (n, m) in db.closures {
        closures.insert(n, m);
    }
    let merged = SigDb {
        cache_id: db.cache_id,
        funcs,
        witness,
        closures,
        conflicts: db.conflicts,
        sources: db.sources,
    };
    *cache.lock().unwrap() = Some(merged.clone());
    merged
}

pub fn needed(images: &[Image], names: &[String], db: &SigDb) -> Vec<String> {
    let mut tq: HashSet<String> = HashSet::new();
    for img in images {
        for (_a, _o, n, _w, _ad) in &img.binds {
            if n.ends_with("Tq") {
                tq.insert(n.clone());
            }
        }
    }
    let mut want: HashSet<String> = names
        .iter()
        .filter(|n| {
            is_swift_import(n) && !is_swift_data(n) && !db.funcs.contains_key(*n)
        })
        .cloned()
        .collect();
    for r in tq {
        let thunk = r[..r.len() - 2].to_string() + "Tj";
        if !db.witness.contains_key(&r) || !db.funcs.contains_key(&thunk) {
            if !db.funcs.contains_key(&thunk) {
                want.insert(thunk);
            }
        }
    }
    let mut v: Vec<String> = want
        .into_iter()
        .filter(|n| !db.funcs.contains_key(n))
        .collect();
    v.sort();
    v
}

pub fn augment(images: &[Image], names: &[String], sdk: &str) -> Vec<String> {
    let db = sigdb();
    let want = needed(images, names, &db);
    let res = if want.is_empty() {
        BTreeMap::new()
    } else {
        gswift_iface::derive(&want, sdk)
    };
    let mut got: BTreeMap<String, FuncSig> = BTreeMap::new();
    let mut got_closures: BTreeMap<String, BTreeMap<String, FuncSig>> = BTreeMap::new();
    for (n, r) in &res {
        if let Some(sig) = &r.0 {
            got.insert(n.clone(), sig.clone());
            if !r.2.is_empty() {
                got_closures.insert(n.clone(), r.2.clone());
            }
        }
    }
    if !got.is_empty() {
        merge_derived(sdk, &got, &got_closures);
        sigdb_cache_clear();
    }
    let mut miss: Vec<String> = res
        .iter()
        .filter(|(_, r)| r.0.is_none())
        .map(|(n, _)| n.clone())
        .collect();
    miss.sort();
    let miss_txt: Vec<String> = miss
        .iter()
        .map(|n| {
            let how = &res[n].1;
            let h: String = how.chars().take(80).collect();
            format!("{} ({})", n, h)
        })
        .collect();
    vec![format!(
        "swift-iface: {} signatures missing from the corpus, {} derived from the SDK interfaces, {} not derivable (stay loud): {}",
        want.len(),
        got.len(),
        miss.len(),
        miss_txt.join("; ")
    )]
}

pub fn sig_key(sig: &FuncSig) -> String {
    let mut h = Sha1::new();
    h.update(pyjson::dumps_sorted(&sig.to_json()).as_bytes());
    hex::encode(h.finalize())[..12].to_string()
}

pub fn is_swift_import(name: &str) -> bool {
    (name.starts_with("_$s") || name.starts_with("_swift_") || name.starts_with("__swift_"))
        && !name.contains("FORCE_LOAD")
}

// ---------- C++ generation ----------

#[derive(Clone, Debug, PartialEq)]
pub enum Loc {
    A(String),
    X(usize),
    V(usize),
    S(i64),
}

pub fn arm64_locs(sig: &FuncSig) -> Vec<Loc> {
    let mut gx = 0usize;
    let mut gv = 0usize;
    let mut so = 0i64;
    let mut out = Vec::new();
    for p in &sig.params {
        if !p.a.is_empty() {
            out.push(Loc::A(p.a.clone()));
            continue;
        }
        if p.t == "i128" {
            if gx + 2 <= 8 {
                out.push(Loc::X(gx));
                gx += 2;
            } else {
                gx = 8;
                so = (so + 15) / 16 * 16;
                out.push(Loc::S(so));
                so += 16;
            }
            continue;
        }
        let fp = p.t == "float" || p.t == "double";
        let size = gir::scalars()[p.t.as_str()].1 as i64;
        if fp && gv < 8 {
            out.push(Loc::V(gv));
            gv += 1;
        } else if !fp && gx < 8 {
            out.push(Loc::X(gx));
            gx += 1;
        } else {
            so = (so + size - 1) / size * size;
            out.push(Loc::S(so));
            so += size;
        }
    }
    out
}

pub fn ctype(p: &Param) -> String {
    if p.x == "s" {
        if let Some(s) = signed(&p.t) {
            return s.to_string();
        }
    }
    gir::scalars()[p.t.as_str()].0.to_string()
}

pub fn ret_struct(sig: &FuncSig, name: &str) -> String {
    let fields: Vec<String> = sig
        .ret
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let align = if t == "i128" { 16 } else { 8 };
            let ty = if t == "float" {
                "float"
            } else if t == "double" {
                "double"
            } else if t == "i128" {
                "unsigned __int128"
            } else {
                "uint64_t"
            };
            format!("alignas({}) {} f{};", align, ty, i)
        })
        .collect();
    format!("struct {} {{ {} }};", name, fields.join(" "))
}

pub fn ret_ctype(sig: &FuncSig, name: &str) -> String {
    if sig.ret.is_empty() {
        return "void".into();
    }
    if sig.ret.len() > 1 {
        return name.to_string();
    }
    let t = &sig.ret[0];
    if sig.rx == "s" {
        if let Some(s) = signed(t) {
            return s.to_string();
        }
    }
    gir::scalars()[t.as_str()].0.to_string()
}

pub fn cc_attr(sig: &FuncSig) -> &'static str {
    if sig.cc == "swiftasync" {
        "GSW_SWIFTASYNCCC "
    } else if sig.cc == "swift" {
        "GSW_SWIFTCC "
    } else {
        ""
    }
}

pub fn c_params(sig: &FuncSig, named: bool) -> Vec<String> {
    let nm = |i: usize| -> String {
        if named {
            format!(" a{}", i)
        } else {
            String::new()
        }
    };
    let ind = if sig.cc == "swift" || sig.cc == "swiftasync" {
        "void* GSW_INDIRECT"
    } else {
        "void*"
    };
    let mut out = Vec::new();
    for (i, p) in sig.params.iter().enumerate() {
        if p.a == "sret" {
            out.push(format!("{}{}", ind, nm(i)));
        }
    }
    for (i, p) in sig.params.iter().enumerate() {
        if p.a.is_empty() {
            out.push(format!("{}{}", ctype(p), nm(i)));
        }
    }
    for (i, p) in sig.params.iter().enumerate() {
        if p.a == "async" {
            out.push(format!("void* GSW_ASYNC{}", nm(i)));
        }
    }
    let has_err = sig.params.iter().any(|p| p.a == "error");
    let selfi: Vec<usize> = sig
        .params
        .iter()
        .enumerate()
        .filter(|(_, p)| p.a == "self")
        .map(|(i, _)| i)
        .collect();
    if !selfi.is_empty() || has_err {
        let suffix = if !selfi.is_empty() {
            nm(selfi[0])
        } else if named {
            " ctx_unused".to_string()
        } else {
            String::new()
        };
        out.push(format!("void* GSW_CONTEXT{}", suffix));
    }
    for (i, p) in sig.params.iter().enumerate() {
        if p.a == "error" {
            out.push(format!("void** GSW_ERRORRESULT{}", nm(i)));
        }
    }
    out
}

pub fn guest_value(p: &Param, loc: &Loc) -> String {
    let t = ctype(p);
    if let Loc::V(n) = loc {
        return format!(
            "c->V[{}].{}[0]",
            n,
            if p.t == "float" { "f32" } else { "f64" }
        );
    }
    if p.t == "i128" {
        if let Loc::X(n) = loc {
            return format!(
                "(((unsigned __int128)c->X[{}]) | (((unsigned __int128)c->X[{}]) << 64))",
                n,
                n + 1
            );
        }
    }
    let raw = match loc {
        Loc::X(n) => format!("c->X[{}]", n),
        Loc::S(off) => format!(
            "*(const {}*)(uintptr_t)(c->SP + {})",
            if p.t == "i1" { "uint8_t" } else { t.as_str() },
            off
        ),
        _ => String::new(),
    };
    if p.t == "i1" {
        return format!("(bool)({} & 1)", raw);
    }
    if p.t == "ptr" {
        return format!("(void*)(uintptr_t)({})", raw);
    }
    format!("({})({})", t, raw)
}

#[derive(Clone, Debug)]
pub enum Hook {
    Swfn(FuncSig),
    Str(&'static str),
}

pub fn hooks_for(name: &str, sig: &FuncSig, db: &SigDb) -> BTreeMap<usize, Hook> {
    let mut out: BTreeMap<usize, Hook> = BTreeMap::new();
    if let Some(m) = db.closures.get(name) {
        for (i, s) in m {
            if let Ok(idx) = i.parse::<usize>() {
                out.insert(idx, Hook::Swfn(s.clone()));
            }
        }
    }
    if name.contains(BLOCK_MANGLING) {
        for (i, p) in sig.params.iter().enumerate() {
            if p.t == "ptr" && p.a.is_empty() && !out.contains_key(&i) {
                out.insert(i, Hook::Str("blk"));
            }
        }
    }
    if name.contains(CFN_MANGLING)
        && !out
            .values()
            .any(|h| matches!(h, Hook::Swfn(s) if s.cc == "c"))
    {
        for (i, p) in sig.params.iter().enumerate() {
            if p.t == "ptr" && p.a.is_empty() && !out.contains_key(&i) {
                out.insert(i, Hook::Str("cfnraw"));
            }
        }
    }
    if let Some(hs) = hooks_const(name) {
        for (i, h) in hs {
            let hv = match *h {
                "cfn" => Hook::Str("cfn"),
                "heapmd" => Hook::Str("heapmd"),
                "keypath" => Hook::Str("keypath"),
                other => Hook::Str(Box::leak(other.to_string().into_boxed_str())),
            };
            out.insert(*i, hv);
        }
    }
    out
}

pub fn hook_expr(hook: &Hook, e: &str) -> String {
    match hook {
        Hook::Str(s) => match *s {
            "heapmd" => format!("gsw::heapmd({})", e),
            "blk" => format!("gsw::blk({})", e),
            "cfnraw" => format!("gsw::cfn_raw((uint64_t)(uintptr_t){})", e),
            "keypath" => format!("gsw::keypath({})", e),
            "cfn" => format!(
                "(void*)gd::to_host_fn<void (*)(void*)>((uint64_t)(uintptr_t){})",
                e
            ),
            _ => panic!("ValueError {}", s),
        },
        Hook::Swfn(sig) => format!(
            "gsw::closure_or_host((uint64_t)(uintptr_t){}, (void*)&swe_{})",
            e,
            sig_key(sig)
        ),
    }
}

pub fn to_guest(t: &str, rx: &str, e: &str) -> String {
    if t == "i1" {
        return format!("(uint64_t)(({}) ? 1 : 0)", e);
    }
    if t == "ptr" {
        return format!("(uint64_t)(uintptr_t)({})", e);
    }
    if rx == "s" {
        if let Some(s) = signed(t) {
            return format!("(uint64_t)(int64_t)({})({})", s, e);
        }
    }
    format!("(uint64_t)({})", e)
}

pub fn write_rets(sig: &FuncSig, src: &str, multi: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut gx = 0usize;
    let mut gv = 0usize;
    for (i, t) in sig.ret.iter().enumerate() {
        let e = if multi {
            format!("{}.f{}", src, i)
        } else {
            src.to_string()
        };
        if t == "float" || t == "double" {
            out.push(format!(
                "memset(&c->V[{}], 0, 16); c->V[{}].{}[0] = {};",
                gv,
                gv,
                if t == "float" { "f32" } else { "f64" },
                e
            ));
            gv += 1;
        } else if t == "i128" {
            out.push(format!("c->X[{}] = (uint64_t)({});", gx, e));
            out.push(format!("c->X[{}] = (uint64_t)(({}) >> 64);", gx + 1, e));
            gx += 2;
        } else {
            let val = if multi && mask_c(t).is_some() {
                format!("({}) & {}", e, mask_c(t).unwrap())
            } else {
                to_guest(t, &sig.rx, &e)
            };
            out.push(format!("c->X[{}] = {};", gx, val));
            gx += 1;
        }
    }
    out
}

pub fn call_body(
    sig: &FuncSig,
    hooks: &BTreeMap<usize, Hook>,
    callee: &str,
    rs: &str,
    post: &[String],
) -> Vec<String> {
    let locs = arm64_locs(sig);
    let mut args: HashMap<usize, String> = HashMap::new();
    for (i, (p, loc)) in sig.params.iter().zip(locs.iter()).enumerate() {
        let e = match p.a.as_str() {
            "sret" => "(void*)(uintptr_t)c->X[8]".to_string(),
            "self" => "(void*)(uintptr_t)c->X[20]".to_string(),
            "async" => "(void*)(uintptr_t)c->X[22]".to_string(),
            "error" => "&err".to_string(),
            _ => guest_value(p, loc),
        };
        let e2 = if let Some(h) = hooks.get(&i) {
            let hx = hook_expr(h, &e);
            if p.t == "ptr" {
                hx
            } else {
                format!("({})(uintptr_t){}", ctype(p), hx)
            }
        } else {
            e
        };
        args.insert(i, e2);
    }
    let mut order: Vec<usize> = Vec::new();
    for (i, p) in sig.params.iter().enumerate() {
        if p.a == "sret" {
            order.push(i);
        }
    }
    for (i, p) in sig.params.iter().enumerate() {
        if p.a.is_empty() {
            order.push(i);
        }
    }
    for (i, p) in sig.params.iter().enumerate() {
        if p.a == "async" {
            order.push(i);
        }
    }
    let mut call: Vec<String> = order.iter().map(|i| args[i].clone()).collect();
    let selfi: Vec<usize> = sig
        .params
        .iter()
        .enumerate()
        .filter(|(_, p)| p.a == "self")
        .map(|(i, _)| i)
        .collect();
    let has_err = sig.params.iter().any(|p| p.a == "error");
    if !selfi.is_empty() || has_err {
        call.push(if !selfi.is_empty() {
            args[&selfi[0]].clone()
        } else {
            "nullptr".into()
        });
    }
    if has_err {
        call.push("&err".into());
    }
    let mut lines: Vec<String> = vec![format!(
        "  typedef {} (*F)({}) {};",
        ret_ctype(sig, rs),
        c_params(sig, false).join(", "),
        cc_attr(sig).trim()
    )];
    if has_err {
        lines.push("  void* err = (void*)(uintptr_t)c->X[21];".into());
    }
    let expr = format!("((F)({}))({})", callee, call.join(", "));
    if sig.ret.is_empty() {
        lines.push(format!("  {};", expr));
    } else {
        lines.push(format!("  {} r = {};", ret_ctype(sig, rs), expr));
    }
    if has_err {
        lines.push("  c->X[21] = (uint64_t)(uintptr_t)err;".into());
    }
    for s in write_rets(sig, "r", sig.ret.len() > 1) {
        lines.push(format!("  {}", s));
    }
    for p in post {
        lines.push(format!("  {}", p));
    }
    lines
}

pub fn returned_code(name: &str, sig: &FuncSig) -> Vec<String> {
    if sig.coro {
        return vec![format!(
            "c->X[0] = code_to_guest(c->X[0], &swh_{});",
            sig_key(&coro_cont())
        )];
    }
    if matches!(
        name,
        "_swift_readAtKeyPath"
            | "_swift_modifyAtWritableKeyPath"
            | "_swift_modifyAtReferenceWritableKeyPath"
    ) {
        return vec![format!(
            "c->X[0] = code_to_guest(c->X[0], &swh_{});",
            sig_key(&yield_cont())
        )];
    }
    if (name.ends_with("Mu") || name == "_swift_lookUpClassMethod")
        && sig.ret.len() == 1
        && sig.ret[0] == "ptr"
    {
        return vec!["c->X[0] = gsw::host_method(c->X[0], c->X[1]);".into()];
    }
    Vec::new()
}

pub fn bridge_code(
    name: &str,
    sig: &FuncSig,
    hooks: &BTreeMap<usize, Hook>,
    weak: bool,
) -> String {
    let mut hsh = Sha1::new();
    hsh.update(name.as_bytes());
    let h = hex::encode(hsh.finalize())[..12].to_string();
    let rs = format!("gswr_{}", h);
    let mut lines: Vec<String> = vec![format!(
        "extern \"C\" void gsws_{}() __asm({}){};",
        h,
        pyjson::escape_string(name),
        if weak { " __attribute__((weak_import))" } else { "" }
    )];
    if sig.ret.len() > 1 {
        lines.push(ret_struct(sig, &rs));
    }
    lines.push(format!("static void swb_{}(CPU* c, int k) {{", h));
    lines.push("  if (gsw::trace) gsw::trace_call(ENT[k].name, c);".into());
    let callee = format!("QFN[k] ? QFN[k] : (void*)&gsws_{}", h);
    let post = returned_code(name, sig);
    lines.extend(call_body(sig, hooks, &callee, &rs, &post));
    lines.push("}".into());
    lines.join("\n") + "\n"
}

pub fn hostcall_code(sig: &FuncSig) -> String {
    let k = sig_key(sig);
    if sig.params.iter().any(|p| p.a == "async") {
        return format!(
            "static void swh_{}(CPU*, void*) {{ die(\"async Swift function pointer (swiftasync context) has no bridge\", 0); }}\n",
            k
        );
    }
    let rs = format!("gswh_{}", k);
    let mut lines: Vec<String> = Vec::new();
    if sig.ret.len() > 1 {
        lines.push(ret_struct(sig, &rs));
    }
    lines.push(format!("static void swh_{}(CPU* c, void* fn) {{", k));
    let post = returned_code("", sig);
    lines.extend(call_body(sig, &BTreeMap::new(), "fn", &rs, &post));
    lines.push("}".into());
    lines.join("\n") + "\n"
}

pub fn entry_key(sig: &FuncSig, hooks: &BTreeMap<usize, FuncSig>) -> String {
    let k = sig_key(sig);
    if hooks.is_empty() {
        return k;
    }
    let mut pairs: Vec<(String, Value)> = Vec::new();
    for (i, s) in hooks {
        pairs.push((i.to_string(), s.to_json()));
    }
    let mut hsh = Sha1::new();
    // Python json.dumps(hooks, sort_keys=True): int keys sorted numerically, default separators.
    let text = pyjson::dumps_with_ordered_pairs(&pairs);
    hsh.update(text.as_bytes());
    k[..8].to_string() + &hex::encode(hsh.finalize())[..8]
}

pub fn entry_code(sig: &FuncSig, hooks: &BTreeMap<usize, FuncSig>) -> String {
    let k = entry_key(sig, hooks);
    let rs = format!("gswe_{}", k);
    let locs = arm64_locs(sig);
    let multi = sig.ret.len() > 1;
    let mut sets: Vec<String> = Vec::new();
    for (i, (p, loc)) in sig.params.iter().zip(locs.iter()).enumerate() {
        if p.a == "sret" {
            continue;
        }
        let cs = hooks.get(&i);
        if p.a == "self" {
            sets.push(format!("nc.X[20] = (uint64_t)(uintptr_t)a{};", i));
        } else if p.a == "error" {
            sets.push(format!("nc.X[21] = (uint64_t)(uintptr_t)*a{};", i));
        } else if p.a == "async" {
            sets.push(format!("nc.X[22] = (uint64_t)(uintptr_t)a{};", i));
        } else if let Loc::X(n) = loc {
            if p.t == "i128" {
                sets.push(format!("nc.X[{}] = (uint64_t)a{};", n, i));
                sets.push(format!("nc.X[{}] = (uint64_t)(a{} >> 64);", n + 1, i));
            } else {
                let e = if let Some(cs) = cs {
                    format!("gsw::closure_in(a{}, &swh_{})", i, sig_key(cs))
                } else {
                    to_guest(&p.t, &p.x, &format!("a{}", i))
                };
                sets.push(format!(
                    "nc.X[{}] = {};",
                    n,
                    if cs.is_some() {
                        "(uint64_t)(uintptr_t)".to_string() + &e
                    } else {
                        e
                    }
                ));
            }
        } else if let Loc::V(n) = loc {
            sets.push(format!(
                "memset(&nc.V[{}], 0, 16); nc.V[{}].{}[0] = a{};",
                n,
                n,
                if p.t == "float" { "f32" } else { "f64" },
                i
            ));
        } else if let Some(cs) = cs {
            sets.push(format!(
                "{{ void* cv = gsw::closure_in(a{}, &swh_{}); memcpy((void*)(uintptr_t)gd::wr_stk(w, {}, 8), &cv, 8); }}",
                i,
                sig_key(cs),
                gir::scalars()[p.t.as_str()].1
            ));
        } else {
            let sz = gir::scalars()[p.t.as_str()].1;
            sets.push(format!(
                "{{ {} t = a{}; memcpy((void*)(uintptr_t)gd::wr_stk(w, {}, {}), &t, {}); }}",
                ctype(p),
                i,
                sz,
                sz,
                sz
            ));
        }
    }
    let sret = sig.params.iter().position(|p| p.a == "sret");
    let erri = sig.params.iter().position(|p| p.a == "error");
    let mut lines: Vec<String> = Vec::new();
    if multi {
        lines.push(ret_struct(sig, &rs));
    }
    let params_s = c_params(sig, true).join(", ");
    lines.push(format!(
        "static {} {}swe_{}({}) {{",
        ret_ctype(sig, &rs),
        cc_attr(sig),
        k,
        if params_s.is_empty() { "void".into() } else { params_s }
    ));
    lines.push("  uint64_t g = cpop()->guest;".into());
    lines.push(format!(
        "  CPU nc;{}",
        if sret.is_none() {
            " alignas(16) unsigned char tmp[16];"
        } else {
            ""
        }
    ));
    lines.push(format!(
        "  gd::enter_guest_w(nc, {}, g, [&](gd::Wr& w) {{ (void)w; {} }});",
        if let Some(s) = sret {
            format!("a{}", s)
        } else {
            "(void*)tmp".into()
        },
        sets.join(" ")
    ));
    if let Some(e) = erri {
        lines.push(format!("  *a{} = (void*)(uintptr_t)nc.X[21];", e));
    }
    let mut gx = 0usize;
    let mut gv = 0usize;
    let mut vals: Vec<String> = Vec::new();
    for t in &sig.ret {
        if t == "float" || t == "double" {
            vals.push(format!(
                "nc.V[{}].{}[0]",
                gv,
                if t == "float" { "f32" } else { "f64" }
            ));
            gv += 1;
        } else if t == "i128" {
            vals.push(format!(
                "(((unsigned __int128)nc.X[{}]) | (((unsigned __int128)nc.X[{}]) << 64))",
                gx,
                gx + 1
            ));
            gx += 2;
        } else {
            vals.push(format!("nc.X[{}]", gx));
            gx += 1;
        }
    }
    if sig.coro && !vals.is_empty() {
        vals[0] = format!(
            "(uint64_t)(uintptr_t)gsw::closure_or_host(nc.X[0], (void*)&swe_{})",
            sig_key(&coro_cont())
        );
    }
    if multi {
        let assigns: Vec<String> = vals
            .iter()
            .enumerate()
            .map(|(i, v)| format!("r.f{} = {};", i, v))
            .collect();
        lines.push(format!("  {} r; {} return r;", rs, assigns.join(" ")));
    } else if !sig.ret.is_empty() {
        let t = &sig.ret[0];
        let v = if t == "i1" {
            "(nc.X[0] & 1) != 0".to_string()
        } else if t == "float" || t == "double" || t == "i128" {
            vals[0].clone()
        } else if t == "ptr" {
            "(void*)(uintptr_t)nc.X[0]".to_string()
        } else {
            format!("({})nc.X[0]", ret_ctype(sig, &rs))
        };
        lines.push(format!("  return {};", v));
    }
    lines.push("}".into());
    lines.join("\n") + "\n"
}

// ---------- guest Swift records ----------

pub fn img_maps(img: &Image) -> (HashMap<u64, String>, HashMap<u64, u64>) {
    let mut binds = HashMap::new();
    for (a, _o, n, _w, _ad) in &img.binds {
        binds.insert(*a, n.clone());
    }
    let reb: HashMap<u64, u64> = img.rebases.iter().copied().collect();
    (binds, reb)
}

pub fn rd(img: &Image, a: u64, n: usize) -> Vec<u8> {
    for s in &img.segs {
        if s.vmaddr <= a && a < s.vmaddr + s.filesize {
            let off = (s.fileoff + a - s.vmaddr) as usize;
            let end = std::cmp::min(off + n, img.data.len());
            let mut v = vec![0u8; n];
            if off < img.data.len() {
                let got = end - off;
                v[..got].copy_from_slice(&img.data[off..end]);
            }
            return v;
        }
    }
    vec![0u8; n]
}
pub fn i32_at(img: &Image, a: u64) -> i32 {
    let b = rd(img, a, 4);
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
pub fn u32_at(img: &Image, a: u64) -> u32 {
    let b = rd(img, a, 4);
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
pub fn u16_at(img: &Image, a: u64) -> u16 {
    let b = rd(img, a, 2);
    u16::from_le_bytes([b[0], b[1]])
}
pub fn rel(img: &Image, a: u64) -> u64 {
    a.wrapping_add(i32_at(img, a) as i64 as u64)
}
pub fn in_code(img: &Image, a: u64) -> bool {
    img.sects
        .iter()
        .any(|s| s.addr <= a && a < s.addr + s.size && s.flags & S_ATTR_INSTRUCTIONS != 0)
}
pub fn section_of(img: &Image, name: &str) -> Option<(u64, u64)> {
    img.sects
        .iter()
        .find(|s| s.name == name)
        .map(|s| (s.addr, s.size))
}
pub fn records(img: &Image, name: &str) -> Vec<u64> {
    let s = match section_of(img, name) {
        Some(s) => s,
        None => return Vec::new(),
    };
    (0..(s.1 / 4) as usize)
        .map(|k| {
            let a = s.0 + 4 * k as u64;
            (a.wrapping_add(i32_at(img, a) as i64 as u64)) & !3
        })
        .collect()
}

pub struct GenericHeader {
    pub pattern: u64,
    pub nkey: u64,
    pub end: u64,
    pub packs: bool,
}
pub fn generic_header(img: &Image, d: u64, base: u64) -> GenericHeader {
    let pat = rel(img, d + base + 4);
    let nparams = u16_at(img, d + base + 8) as u64;
    let nreq = u16_at(img, d + base + 10) as u64;
    let nkey = u16_at(img, d + base + 12) as u64;
    let flags = u16_at(img, d + base + 14);
    let end = d + base + 16 + (nparams + 3) / 4 * 4 + 12 * nreq;
    GenericHeader {
        pattern: pat,
        nkey,
        end,
        packs: flags & 1 != 0,
    }
}
pub fn ptr_at(img: &Image, a: u64) -> u64 {
    for (x, t) in &img.rebases {
        if *x == a {
            return *t;
        }
    }
    let b = rd(img, a, 8);
    u64::from_le_bytes(b.try_into().unwrap_or([0; 8]))
}
pub fn generic_class_ros(img: &Image, p: u64) -> Vec<(u64, bool)> {
    if u32_at(img, p + 8) & 1 == 0 {
        return Vec::new();
    }
    let words = rel(img, p + 32);
    let off = u16_at(img, p + 36) as i64;
    let mut out = Vec::new();
    for (o, meta) in [(24u64, false), (28u64, true)] {
        let delta = u16_at(img, p + o) as i64 - off;
        out.push((words.wrapping_add((delta * 8) as u64), meta));
    }
    out
}

pub fn req_hooks(db: &SigDb, req: &str) -> BTreeMap<usize, FuncSig> {
    let mut keys = vec![req.to_string()];
    if req.len() >= 2 {
        keys.push(req[..req.len() - 2].to_string() + "Tj");
    }
    for key in keys {
        if let Some(m) = db.closures.get(&key) {
            let mut out = BTreeMap::new();
            for (i, s) in m {
                if let Ok(idx) = i.parse::<usize>() {
                    out.insert(idx, s.clone());
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    BTreeMap::new()
}

#[derive(Clone, Debug)]
pub enum RelKind {
    Core(String),
    Sig(FuncSig),
    SigH(FuncSig, BTreeMap<usize, FuncSig>),
    Loud(String),
}

pub fn override_fixups(
    img: &Image,
    t0: u64,
    kf: u32,
    binds: &HashMap<u64, String>,
    db: &SigDb,
) -> (Vec<(u64, RelKind, String)>, Vec<String>) {
    let mut t = t0;
    if kf & 0x8000 != 0 {
        t += 8 + 8 * u32_at(img, t + 4) as u64;
    }
    if kf & 0x4000 == 0 {
        return (Vec::new(), Vec::new());
    }
    let mut rels = Vec::new();
    let mut report = Vec::new();
    for k in 0..u32_at(img, t) as u64 {
        let e = t + 4 + 12 * k;
        let v = i32_at(img, e + 4);
        let req = if v & 1 != 0 {
            let key = e
                .wrapping_add(4)
                .wrapping_add((v & !1) as i64 as u64);
            binds.get(&key).cloned().unwrap_or_default()
        } else {
            String::new()
        };
        if !req.ends_with("Tq") || i32_at(img, e + 8) == 0 {
            continue;
        }
        let thunk = req[..req.len() - 2].to_string() + "Tj";
        let sig = db.funcs.get(&thunk);
        let hooks = if sig.is_some() {
            req_hooks(db, &req)
        } else {
            BTreeMap::new()
        };
        let kind = match sig {
            None => RelKind::Loud(req.clone()),
            Some(s) => {
                if !hooks.is_empty() {
                    RelKind::SigH(s.clone(), hooks)
                } else {
                    RelKind::Sig(s.clone())
                }
            }
        };
        rels.push((e + 8, kind, "override of host method ".to_string() + &req));
        report.push(format!(
            "{} override {}",
            if sig.is_some() { "bridged" } else { "LOUD" },
            req
        ));
    }
    (rels, report)
}

pub fn type_fixups(
    img: &Image,
    d: u64,
    binds: &HashMap<u64, String>,
    db: &SigDb,
) -> (
    Vec<(u64, RelKind, String)>,
    Vec<(u64, u32)>,
    Vec<u64>,
    Vec<(u64, bool)>,
    Vec<String>,
) {
    let flags = u32_at(img, d);
    let kind = flags & 0x1F;
    let kf = flags >> 16;
    let generic = flags & 0x80 != 0;
    if !matches!(kind, 16 | 17 | 18) {
        return (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    }
    let base: u64 = if kind == KIND_CLASS { 44 } else { 28 };
    let mut rels = Vec::new();
    let mut eager = Vec::new();
    let mut vwts = Vec::new();
    let mut ros = Vec::new();
    let mut report = Vec::new();
    let tail;
    if !generic {
        rels.push((d + 12, RelKind::Core("access0".into()), "metadata accessor".into()));
        if kind != KIND_CLASS {
            eager.push((rel(img, d + 12), kind));
        }
        tail = d + base;
    } else {
        let g = generic_header(img, d, base);
        if g.packs {
            notimpl(format!("generic type with parameter packs at 0x{:x}", d));
        }
        rels.push((
            d + 12,
            RelKind::Core(if g.nkey <= 3 {
                format!("access{}", g.nkey)
            } else {
                "accessN".into()
            }),
            "generic metadata accessor".into(),
        ));
        let p = g.pattern;
        if i32_at(img, p) != 0 {
            rels.push((p, RelKind::Core("instantiate".into()), "generic metadata instantiation".into()));
        }
        if i32_at(img, p + 4) != 0 {
            rels.push((p + 4, RelKind::Core("complete".into()), "generic metadata completion".into()));
        }
        if kind == KIND_CLASS {
            if i32_at(img, p + 12) != 0 {
                rels.push((p + 12, RelKind::Core("heapdestroy".into()), "generic class destroy".into()));
            }
            if i32_at(img, p + 16) != 0 {
                rels.push((p + 16, RelKind::Core("heapdestroy".into()), "generic class ivar destroyer".into()));
            }
            ros.extend(generic_class_ros(img, p));
        } else if i32_at(img, p + 12) != 0 {
            vwts.push(rel(img, p + 12));
        }
        tail = g.end;
    }
    let mut tail = tail;
    if kind == KIND_CLASS && kf & 0x2000 != 0 {
        tail += 4;
    }
    if kf & 3 == 2 {
        tail += 4;
    }
    if kf & 3 == 1 {
        if i32_at(img, tail + 8) != 0 {
            rels.push((
                tail + 8,
                RelKind::Core("complete".into()),
                "singleton metadata completion".into(),
            ));
        }
        if kind == KIND_CLASS && kf & 0x2000 != 0 {
            let rp = rel(img, tail + 4);
            if i32_at(img, rp) != 0 {
                rels.push((rp, RelKind::Core("relocate".into()), "resilient class metadata relocation".into()));
            }
            if i32_at(img, rp + 4) != 0 {
                rels.push((rp + 4, RelKind::Core("heapdestroy".into()), "resilient class destroy".into()));
            }
            if i32_at(img, rp + 8) != 0 {
                rels.push((
                    rp + 8,
                    RelKind::Core("heapdestroy".into()),
                    "resilient class ivar destroyer".into(),
                ));
            }
            ros.push((rel(img, rp + 16), false));
            ros.push((ptr_at(img, rel(img, rp + 20) + 32) & !7, true));
        }
        tail += 12;
    }
    if kind != KIND_CLASS {
        return (rels, eager, vwts, ros, Vec::new());
    }
    let (orels, rep) = override_fixups(img, tail, kf, binds, db);
    rels.extend(orels);
    report.extend(rep);
    (rels, eager, vwts, ros, report)
}

pub fn conformance_fixups(
    img: &Image,
    c: u64,
    binds: &HashMap<u64, String>,
    db: &SigDb,
) -> (Vec<(u64, RelKind, String)>, Vec<String>) {
    let flags = u32_at(img, c + 12);
    let mut p = c + 16 + (if flags & 0x40 != 0 { 4 } else { 0 }) + 12 * ((flags >> 8) & 0xFF) as u64;
    let mut rels = Vec::new();
    let mut report = Vec::new();
    if flags & 0x10000 != 0 {
        let n = u32_at(img, p) as u64;
        p += 4;
        for k in 0..n {
            let v = i32_at(img, p + 8 * k);
            let req = if v & 1 != 0 {
                let key = p
                    .wrapping_add(8 * k)
                    .wrapping_add((v & !1) as i64 as u64);
                binds.get(&key).cloned().unwrap_or_default()
            } else {
                String::new()
            };
            if req.ends_with("Tq") {
                let field = p + 8 * k + 4;
                if !in_code(img, rel(img, field)) {
                    continue;
                }
                let sig = db.witness.get(&req);
                let hooks = if sig.is_some() {
                    req_hooks(db, &req)
                } else {
                    BTreeMap::new()
                };
                let kind = match sig {
                    None => RelKind::Loud(req.clone()),
                    Some(s) => {
                        if !hooks.is_empty() {
                            RelKind::SigH(s.clone(), hooks)
                        } else {
                            RelKind::Sig(s.clone())
                        }
                    }
                };
                rels.push((field, kind, "witness ".to_string() + &req));
                report.push(format!(
                    "{} {}",
                    if sig.is_some() { "bridged" } else { "LOUD" },
                    req
                ));
            } else if req.len() >= 2
                && accessor_req(&req[req.len() - 2..]).is_some()
                && in_code(img, rel(img, p + 8 * k + 4))
            {
                rels.push((
                    p + 8 * k + 4,
                    RelKind::Core(accessor_req(&req[req.len() - 2..]).unwrap().into()),
                    "witness accessor ".to_string() + &req,
                ));
                report.push(format!("bridged {} (accessor)", req));
            } else if (req.ends_with("Tb") || req.ends_with("Tn"))
                && rd(img, rel(img, p + 8 * k + 4) & !1, 2) == b"\xff\x07"
            {
                let t = (rel(img, p + 8 * k + 4) & !1) + 2;
                rels.push((
                    t,
                    RelKind::Core("confaccess".into()),
                    "conformance accessor ".to_string() + &req,
                ));
                report.push(format!("bridged {} (\\xff\\x07 accessor)", req));
            }
        }
        p += 8 * n;
    }
    if flags & 0x20000 != 0 && i32_at(img, p + 4) != 0 {
        rels.push((
            p + 4,
            RelKind::Core("wtinst".into()),
            "witness table instantiator".into(),
        ));
    }
    (rels, report)
}

pub fn accessor_refs(img: &Image) -> Vec<u64> {
    let fs: HashSet<u64> = img.fstarts.iter().copied().collect();
    let mut out = Vec::new();
    for s in &img.sects {
        if s.name != "__swift5_typeref" || s.size == 0 {
            continue;
        }
        let b = rd(img, s.addr, s.size as usize);
        if b.len() < 6 {
            continue;
        }
        for i in 1..b.len() - 5 {
            if b[i] != 9 || b[i - 1] != 0xFF {
                continue;
            }
            let field = s.addr + i as u64 + 1;
            let off = i32::from_le_bytes([b[i + 1], b[i + 2], b[i + 3], b[i + 4]]) as i64;
            if fs.contains(&field.wrapping_add(off as u64)) {
                out.push(field);
            }
        }
    }
    out
}

pub struct ImageMap {
    pub sects: BTreeMap<String, (u64, u64)>,
    pub rels: Vec<(u64, RelKind, String)>,
    pub eager: Vec<(u64, u32)>,
    pub vwts: Vec<u64>,
    pub ros: Vec<(u64, bool)>,
    pub report: Vec<String>,
}

pub fn image_map(img: &Image, db: &SigDb) -> ImageMap {
    let mut secs = BTreeMap::new();
    for n in SWIFT_SECTS {
        secs.insert(n.to_string(), section_of(img, n).unwrap_or((0, 0)));
    }
    let (binds, _reb) = img_maps(img);
    let mut rels = Vec::new();
    let mut eager = Vec::new();
    let mut vwts = Vec::new();
    let mut ros = Vec::new();
    let mut report = Vec::new();
    for d in records(img, "__swift5_types") {
        let (r, e, v, o, rep) = type_fixups(img, d, &binds, db);
        rels.extend(r);
        eager.extend(e);
        vwts.extend(v);
        ros.extend(o);
        report.extend(rep);
    }
    for c in records(img, "__swift5_proto") {
        let (r, rep) = conformance_fixups(img, c, &binds, db);
        rels.extend(r);
        report.extend(rep);
    }
    for f in accessor_refs(img) {
        let target = f.wrapping_add(i32_at(img, f) as i64 as u64);
        rels.push((
            f,
            RelKind::Core("cptr1".into()),
            format!("symbolic accessor 0x{:x}", target),
        ));
        report.push(format!("bridged symbolic accessor 0x{:x}", target));
    }
    ImageMap {
        sects: secs,
        rels,
        eager,
        vwts,
        ros,
        report,
    }
}

pub fn entry_ref(
    kind: &RelKind,
    sigs: &mut BTreeMap<String, (FuncSig, BTreeMap<usize, FuncSig>)>,
) -> String {
    match kind {
        RelKind::Core(name) => {
            let sig = gir::parse_spec(core_map()[name.as_str()]);
            let key = sig_key(&sig);
            sigs.insert(key.clone(), (sig, BTreeMap::new()));
            format!("(const void*)&swe_{}", key)
        }
        RelKind::Sig(sig) => {
            let hooks = BTreeMap::new();
            let key = entry_key(sig, &hooks);
            sigs.insert(key.clone(), (sig.clone(), hooks));
            format!("(const void*)&swe_{}", key)
        }
        RelKind::SigH(sig, hooks) => {
            let key = entry_key(sig, hooks);
            sigs.insert(key.clone(), (sig.clone(), hooks.clone()));
            format!("(const void*)&swe_{}", key)
        }
        RelKind::Loud(_) => "nullptr".into(),
    }
}

pub fn swift_gen(
    images: &[Image],
    names: &[String],
    db: &SigDb,
    declared: &HashSet<String>,
    weak: &HashSet<String>,
) -> (String, Vec<String>) {
    let mut sigs: BTreeMap<String, (FuncSig, BTreeMap<usize, FuncSig>)> = BTreeMap::new();
    for (_k, v) in core_map() {
        let sig = gir::parse_spec(v);
        sigs.insert(sig_key(&sig), (sig, BTreeMap::new()));
    }
    let maps: Vec<ImageMap> = images.iter().map(|img| image_map(img, db)).collect();
    let mut rel_rows: Vec<String> = Vec::new();
    let mut sect_rows: Vec<String> = Vec::new();
    let mut eager_rows: Vec<String> = Vec::new();
    let mut vwt_rows: Vec<String> = Vec::new();
    let mut ro_rows: Vec<String> = Vec::new();
    let mut report: Vec<String> = Vec::new();
    for (img, mp) in images.iter().zip(maps.iter()) {
        let sl = img.slide;
        for (f, kind, what) in &mp.rels {
            rel_rows.push(format!(
                "  {{0x{:x}ULL, {}, {}}}",
                f.wrapping_add(sl) & MASK64,
                entry_ref(kind, &mut sigs),
                pyjson::escape_string(what)
            ));
        }
        let srows: Vec<String> = SWIFT_SECTS
            .iter()
            .map(|n| {
                let (a, sz) = mp.sects[*n];
                format!(
                    "0x{:x}ULL, 0x{:x}ULL",
                    if sz != 0 {
                        a.wrapping_add(sl) & MASK64
                    } else {
                        0
                    },
                    sz
                )
            })
            .collect();
        sect_rows.push(format!("  {{{}}}", srows.join(", ")));
        for (a, kd) in &mp.eager {
            eager_rows.push(format!("  {{0x{:x}ULL, {}}}", a.wrapping_add(sl) & MASK64, kd));
        }
        for v in &mp.vwts {
            vwt_rows.push(format!("  0x{:x}ULL", v.wrapping_add(sl) & MASK64));
        }
        for (a, meta) in &mp.ros {
            ro_rows.push(format!(
                "  {{0x{:x}ULL, {}}}",
                a.wrapping_add(sl) & MASK64,
                if *meta { 1 } else { 0 }
            ));
        }
        let bn = Path::new(&img.path)
            .file_name()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_default();
        for ln in &mp.report {
            report.push(format!("{}: {}", bn, ln));
        }
    }
    let imports: Vec<String> = names.iter().filter(|n| is_swift_import(n)).cloned().collect();
    let mut bridged: Vec<String> = Vec::new();
    let mut seen_b: HashSet<String> = HashSet::new();
    for n in names {
        let dec = n.len() > 1 && declared.contains(&n[1..]);
        if bridged_name(n, dec) && !seen_b.contains(n) {
            seen_b.insert(n.clone());
            bridged.push(n.clone());
        }
    }
    let mut hooks: BTreeMap<String, BTreeMap<usize, Hook>> = BTreeMap::new();
    for n in &bridged {
        hooks.insert(n.clone(), hooks_for(n, &db.funcs[n], db));
    }
    for hs in hooks.values() {
        for h in hs.values() {
            if let Hook::Swfn(s) = h {
                sigs.insert(sig_key(s), (s.clone(), BTreeMap::new()));
            }
        }
    }
    let mut bridges = String::new();
    for n in &bridged {
        bridges += &bridge_code(n, &db.funcs[n], &hooks[n], weak.contains(n));
    }
    let mut aswb: Vec<String> = Vec::new();
    for n in &bridged {
        if db.funcs[n].cc == "swiftasync" {
            let mut h = Sha1::new();
            h.update(n.as_bytes());
            let hs = hex::encode(h.finalize())[..12].to_string();
            aswb.push(format!("(const void*)&swb_{}", hs));
        }
    }
    let ck = sig_key(&coro_cont());
    let mut entries = entry_code(&coro_cont(), &BTreeMap::new());
    for (k, (sig, chooks)) in sigs.iter() {
        if *k == ck && chooks.is_empty() {
            continue;
        }
        entries += &entry_code(sig, chooks);
    }
    let mut methods: Vec<(String, FuncSig)> = Vec::new();
    let mut seen_n: HashSet<String> = HashSet::new();
    for n in names {
        if seen_n.contains(n) {
            continue;
        }
        seen_n.insert(n.clone());
        if n.ends_with("Tq") {
            let th = n[..n.len() - 2].to_string() + "Tj";
            if let Some(s) = db.funcs.get(&th) {
                methods.push((n.clone(), s.clone()));
            }
        }
    }
    let mut hsigs: BTreeMap<String, FuncSig> = BTreeMap::new();
    for s in [coro_cont(), yield_cont()]
        .into_iter()
        .chain(methods.iter().map(|(_, s)| s.clone()))
    {
        hsigs.insert(sig_key(&s), s);
    }
    for (_sig, chooks) in sigs.values() {
        for cs in chooks.values() {
            hsigs.insert(sig_key(cs), cs.clone());
        }
    }
    let mut hostcalls = hostcall_code(&coro_cont());
    for (k, s) in &hsigs {
        if *k != ck {
            hostcalls += &hostcall_code(s);
        }
    }
    let mut mdesc = String::new();
    for (n, _s) in &methods {
        let mut h = Sha1::new();
        h.update(n.as_bytes());
        let hs = hex::encode(h.finalize())[..12].to_string();
        mdesc += &format!(
            "extern \"C\" char gswm_{} __asm({}) __attribute__((weak_import));\n",
            hs,
            pyjson::escape_string(n)
        );
    }
    let mut mrows: Vec<String> = Vec::new();
    for (n, s) in &methods {
        let mut h = Sha1::new();
        h.update(n.as_bytes());
        let hs = hex::encode(h.finalize())[..12].to_string();
        mrows.push(format!(
            "  {{(const void*)&gswm_{}, &swh_{}}}",
            hs,
            sig_key(s)
        ));
    }
    mrows.push("  {nullptr, nullptr}".into());
    mdesc += &format!(
        "static const GswMeth GSW_MDESC[] = {{\n{}\n}};\nstatic const int GSW_NMDESC = {};",
        mrows.join(",\n"),
        methods.len()
    );
    let core: String = core_map()
        .iter()
        .map(|(k, v)| {
            format!(
                "#define GSW_E_{} ((const void*)&swe_{})",
                k.to_uppercase(),
                sig_key(&gir::parse_spec(v))
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut rows = rel_rows.clone();
    rows.push("  {0, nullptr, nullptr}".into());
    let mut er = eager_rows.clone();
    er.push("  {0, 0}".into());
    let mut vr = vwt_rows.clone();
    vr.push("  0".into());
    let mut rr = ro_rows.clone();
    rr.push("  {0, 0}".into());
    let need_tramp = !rel_rows.is_empty()
        || bridged.iter().any(|n| {
            hooks_const(n)
                .map(|hs| hs.iter().any(|(i, h)| *i == 0 && *h == "keypath"))
                .unwrap_or(false)
        });
    let text = vec![
        "/* generated by gswift.py: Swift bridges, guest->host and host->guest, and the guest Swift record map */".to_string(),
        "#define GSW_HAVE_GEN 1".to_string(),
        core,
        hostcalls,
        entries,
        mdesc,
        bridges,
        format!(
            "static const GswRel GSW_REL[] = {{\n{}\n}};\nstatic const int GSW_NREL = {};",
            rows.join(",\n"),
            rel_rows.len()
        ),
        format!(
            "static const GswSect GSW_SECT[] = {{\n{}\n}};",
            if sect_rows.is_empty() {
                "  {0, 0, 0, 0, 0, 0}".to_string()
            } else {
                sect_rows.join(",\n")
            }
        ),
        format!(
            "static const GswEager GSW_EAGER[] = {{\n{}\n}};\nstatic const int GSW_NEAGER = {};",
            er.join(",\n"),
            eager_rows.len()
        ),
        format!(
            "static const uint64_t GSW_VWTS[] = {{\n{}\n}};\nstatic const int GSW_NVWT = {};",
            vr.join(",\n"),
            vwt_rows.len()
        ),
        format!(
            "static const GswRo GSW_RO[] = {{\n{}\n}};\nstatic const int GSW_NRO = {};",
            rr.join(",\n"),
            ro_rows.len()
        ),
        format!(
            "static const int GSW_NEED_TRAMP = {};",
            if need_tramp { 1 } else { 0 }
        ),
        format!(
            "static const void* const GSW_ASWB[] = {{{}}};\nstatic const int GSW_NASWB = {};",
            if aswb.is_empty() {
                "nullptr".to_string()
            } else {
                aswb.join(", ")
            },
            aswb.len()
        ),
    ]
    .join("\n");
    report.push(format!(
        "swift: {} imports, {} bridged from IR signatures, {} relative patches, {} eager accessors, {} pattern VWTs, {} pattern class_ro_t",
        imports.len(),
        bridged.len(),
        rel_rows.len(),
        eager_rows.len(),
        vwt_rows.len(),
        ro_rows.len()
    ));
    (text + "\n", report)
}

pub fn is_swift_data(name: &str) -> bool {
    DATA_PREFIXES.iter().any(|p| name.starts_with(p))
        || (name.starts_with("_$s") && data_suffix_re().is_match(name))
        || ((name.starts_with("_swift_") || name.starts_with("__swift_"))
            && name.ends_with("Tu"))
}

pub fn bridged_name(name: &str, declared: bool) -> bool {
    let db = sigdb();
    let sig = match db.funcs.get(name) {
        Some(s) => s,
        None => return false,
    };
    is_swift_import(name)
        || (!declared && sig.cc == "c" && !name.starts_with("_$s"))
}

pub fn bridge_entry(
    name: &str,
    lib: &str,
    lib_path: &str,
    weak: bool,
    declared: bool,
) -> Option<(String, String, String)> {
    let mut hsh = Sha1::new();
    hsh.update(name.as_bytes());
    let h = hex::encode(hsh.finalize())[..12].to_string();
    let lit = pyjson::escape_string(name);
    let data = is_swift_data(name);
    if !data && !bridged_name(name, declared) {
        return None;
    }
    let cls = if data {
        "swift-data"
    } else if is_swift_import(name) {
        "swift"
    } else {
        "ir-c"
    };
    let call = if data {
        "&sp_undeclared".to_string()
    } else {
        format!("&swb_{}", h)
    };
    if !lib.is_empty() {
        return Some((
            format!(
                "{{{}, 0, nullptr, {}, {}, nullptr, {}}}",
                call,
                lit,
                if data { "EK_QDATA" } else { "EK_QUAL" },
                pyjson::escape_string(lib_path)
            ),
            cls.to_string(),
            String::new(),
        ));
    }
    if data {
        return Some((
            format!(
                "{{&sp_undeclared, (uint64_t)(uintptr_t)&gswd_{}, nullptr, {}, EK_DATA, nullptr, nullptr}}",
                h, lit
            ),
            cls.to_string(),
            format!(
                "extern \"C\" char gswd_{} __asm({}){};",
                h,
                lit,
                if weak {
                    " __attribute__((weak_import))"
                } else {
                    ""
                }
            ),
        ));
    }
    Some((
        format!(
            "{{&swb_{}, 0, nullptr, {}, EK_FN, (const void*)&gsws_{}, nullptr}}",
            h, lit, h
        ),
        cls.to_string(),
        String::new(),
    ))
}

pub fn prepare(
    images: &[Image],
    names: &[(String, String)],
    out_dir: &str,
    sdk: &str,
    declared: &HashSet<String>,
    weak: &HashSet<(String, String)>,
) -> (Vec<String>, Vec<String>) {
    let weak_names: HashSet<String> = weak
        .iter()
        .filter(|(lib, _)| lib.is_empty())
        .map(|(_, n)| n.clone())
        .collect();
    let bare: Vec<String> = names.iter().map(|(_, n)| n.clone()).collect();
    let (text, report) = swift_gen(images, &bare, &sigdb(), declared, &weak_names);
    std::fs::write(Path::new(out_dir).join("swift_gen.hpp"), text).ok();
    let uses = images.iter().any(|img| {
        img.resolved
            .iter()
            .any(|r| matches!(r, crate::gdyld_load::Resolved::Host(n) if n.starts_with("/usr/lib/swift/")))
    });
    let mut undef = Vec::new();
    let mut wl: Vec<String> = weak_names.into_iter().collect();
    wl.sort();
    for n in wl {
        if is_swift_data(&n)
            || bridged_name(&n, n.len() > 1 && declared.contains(&n[1..]))
        {
            undef.push("-Wl,-U,".to_string() + &n);
        }
    }
    let mut flags = Vec::new();
    if uses {
        flags.push("-L".to_string() + &Path::new(sdk).join(LIB_DIR).to_string_lossy());
    }
    flags.extend(undef);
    (flags, report)
}
