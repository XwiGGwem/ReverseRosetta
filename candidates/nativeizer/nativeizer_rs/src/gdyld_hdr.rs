// SDK header scanning and libclang Objective-C/C declaration extraction — Rust port of sbt/gdyld_hdr.py.
// Uses the system libclang C API through dlopen, mirroring Python clang.cindex queries.

use crate::gdyld_load::Image;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, OnceLock};

pub const CLANG: &str = "/usr/bin/clang";
pub const CLANGXX: &str = "/usr/bin/clang++";
pub fn build_jobs() -> usize {
    std::env::var("GDYLD_BUILD_JOBS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8)
}
pub const EXTRA_DECLS: &str = include_str!("extra_decls.txt");
pub const HOST_LANG: &str = "objective-c++";
pub const NOESCAPE: &str = "__attribute__((noescape))";

pub fn base_headers() -> &'static Vec<String> {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| {
        include_str!("base_headers.txt")
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| l.to_string())
            .collect()
    })
}
fn extra_not_fn() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "void", "int", "char", "bool", "size_t", "uint32_t", "uint64_t", "ptrdiff_t", "id",
            "Class", "BOOL", "signed", "unsigned", "long", "short", "float", "double", "const",
            "struct",
        ]
        .into_iter()
        .collect()
    })
}
pub fn extra_dlsym() -> &'static HashSet<String> {
    static S: OnceLock<HashSet<String>> = OnceLock::new();
    S.get_or_init(|| {
        let re = Regex::new(r"\b([A-Za-z_]\w*)\s*\(").unwrap();
        re.captures_iter(EXTRA_DECLS)
            .map(|c| c[1].to_string())
            .filter(|n| !extra_not_fn().contains(n.as_str()))
            .collect()
    })
}
pub fn noreturn_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\s*__attribute__\(\(noreturn\)\)$").unwrap())
}
pub fn trail_attr_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(\s*__attribute__\(\(\w+\)\))+$").unwrap())
}
pub fn vk(kind: &str) -> i64 {
    match kind {
        "nil" => 1,
        "fmt" => 2,
        "valist" => 3,
        _ => 4,
    }
}

pub struct CmdOut {
    pub returncode: i32,
    pub stdout: String,
    pub stderr: String,
}
pub fn run_cmd(cmd: &[String], input: Option<&str>) -> CmdOut {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..]);
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        c.stdin(Stdio::piped());
    } else {
        c.stdin(Stdio::null());
    }
    let mut child = c.spawn().unwrap_or_else(|e| panic!("spawn {:?}: {}", cmd, e));
    if let Some(inp) = input {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(inp.as_bytes());
        }
    }
    let out = child.wait_with_output().expect("wait");
    CmdOut {
        returncode: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn parallel_map<T: Sync, R: Send>(items: &[T], jobs: usize, f: &(dyn Fn(&T) -> R + Sync)) -> Vec<R> {
    let n = items.len();
    if n == 0 {
        return Vec::new();
    }
    let idx = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<(usize, R)>();
    let workers = jobs.max(1).min(n);
    std::thread::scope(|s| {
        for _ in 0..workers {
            let tx = tx.clone();
            let idx = &idx;
            s.spawn(move || loop {
                let i = idx.fetch_add(1, Ordering::Relaxed);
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
        let mut out = Vec::with_capacity(n);
        for (_, r) in got {
            out.push(r);
        }
        out
    })
}

pub fn host_libs(images: &[Image]) -> Vec<String> {
    let mut s: HashSet<String> = HashSet::new();
    for img in images {
        for d in &img.resolved {
            if let crate::gdyld_load::Resolved::Host(name) = d {
                s.insert(name.clone());
            }
        }
    }
    let mut v: Vec<String> = s.into_iter().collect();
    v.sort();
    v
}

pub fn framework_headers(
    sdk: &str,
    libs: &[String],
    extra: &HashMap<String, (Option<String>, String)>,
) -> (Vec<String>, Vec<String>) {
    let mut headers = Vec::new();
    let mut flags = Vec::new();
    let fw_re = Regex::new(r"/([^/]+)\.framework/").unwrap();
    for lib in libs {
        let fw = fw_re.captures(lib);
        if let Some((h, p)) = extra.get(lib) {
            if let Some(h) = h {
                headers.push(h.clone());
            }
            flags.push(p.clone());
            flags.push(format!(
                "-Wl,-rpath,{}",
                Path::new(p).parent().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default()
            ));
        } else if let Some(c) = fw {
            let name = c[1].to_string();
            flags.push("-framework".into());
            flags.push(name.clone());
            let h = format!("{}/{}.h", name, name);
            let p = Path::new(sdk)
                .join("System")
                .join("Library")
                .join("Frameworks")
                .join(format!("{}.framework", name))
                .join("Headers")
                .join(format!("{}.h", name));
            if p.is_file() {
                headers.push(h);
            }
        } else {
            let base = Path::new(lib)
                .file_name()
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_else(|| lib.clone());
            let base = base.split('.').next().unwrap_or("").to_string();
            if matches!(base.as_str(), "libSystem" | "libc++" | "libc++abi") {
                continue;
            }
            if base.starts_with("libswift") {
                let mut found = false;
                'outer: for d in ["usr/lib/swift", "usr/lib", "usr/lib/system"] {
                    for e in ["tbd", "dylib"] {
                        if Path::new(sdk)
                            .join(d)
                            .join(format!("{}.{}", base, e))
                            .is_file()
                        {
                            found = true;
                            break 'outer;
                        }
                    }
                }
                if !found {
                    continue;
                }
            }
            flags.push(format!("-l{}", &base[3..]));
        }
    }
    (headers, flags)
}

pub fn include_lines(headers: &[String]) -> Vec<String> {
    headers
        .iter()
        .map(|h| {
            if Path::new(h).is_absolute() {
                format!("extern \"C\" {{\n#include \"{}\"\n}}", h)
            } else {
                format!("#include <{}>", h)
            }
        })
        .collect()
}

pub fn host_clang(sdk: &str, headers: &[String], mode: &str) -> CmdOut {
    let src = include_lines(headers).join("\n") + "\n" + EXTRA_DECLS;
    let mut cmd: Vec<String> = vec![CLANGXX.to_string(), mode.to_string()];
    if mode == "-E" {
        cmd.push("-P".into());
    }
    for x in [
        "-x",
        HOST_LANG,
        "-std=c++17",
        "-nostdinc++",
        "-isysroot",
        sdk,
        "-arch",
        "x86_64",
        "-",
    ] {
        cmd.push(x.into());
    }
    run_cmd(&cmd, Some(&src))
}

fn simd_decl_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^extern simd_\w+ (_simd_\w+|__\w+_[fd]\d+)\([^;]*\);$").unwrap())
}

pub fn simd_math_header(sdk: &str, imported: &HashSet<String>) -> Vec<String> {
    let path = Path::new(sdk).join("usr").join("include").join("simd").join("math.h");
    let content = std::fs::read_to_string(&path).unwrap_or_default();
    // Python re.M: ^ matches at line starts
    let decls: Vec<(String, String)> = content
        .lines()
        .filter_map(|line| {
            let line2 = line.strip_suffix('\r').unwrap_or(line);
            simd_decl_re().captures(line2).map(|c| (c[0].to_string(), c[1].to_string()))
        })
        .collect();
    if !decls.iter().any(|(_, g)| imported.contains(g)) {
        return Vec::new();
    }
    let body = "#include <simd/vector_types.h>\n".to_string()
        + &decls
            .iter()
            .map(|(m, _)| m.clone() + "\n")
            .collect::<String>();
    let mut h = Sha256::new();
    h.update(body.as_bytes());
    let tag = hex::encode(h.finalize());
    let out = Path::new(crate::paths::sbt_dir())
        .join("build")
        .join(format!("simd_math_{}.h", &tag[..16]));
    if !out.is_file() {
        std::fs::create_dir_all(out.parent().unwrap()).ok();
        let tmp = format!("{}.tmp{}", out.to_string_lossy(), std::process::id());
        std::fs::write(&tmp, &body).unwrap();
        std::fs::rename(&tmp, &out).unwrap();
    }
    vec![out.to_string_lossy().into_owned()]
}

pub fn declared_names(sdk: &str, headers: &[String]) -> (HashSet<String>, Vec<String>) {
    let base = base_headers();
    let ok: Vec<bool> = parallel_map(headers, build_jobs(), &|h: &String| {
        if base.contains(h) {
            true
        } else {
            let mut hs = base.clone();
            hs.push(h.clone());
            host_clang(sdk, &hs, "-fsyntax-only").returncode == 0
        }
    });
    let usable: Vec<String> = headers
        .iter()
        .zip(ok.iter())
        .filter(|(_, good)| **good)
        .map(|(h, _)| h.clone())
        .collect();
    let mut hs = base.clone();
    for h in &usable {
        if !base.contains(h) {
            hs.push(h.clone());
        }
    }
    let r = host_clang(sdk, &hs, "-E");
    if r.returncode != 0 {
        let tail = if r.stderr.len() > 800 {
            &r.stderr[r.stderr.len() - 800..]
        } else {
            &r.stderr[..]
        };
        panic!("umbrella headers do not preprocess: {}", tail);
    }
    let fn_re = Regex::new(r"\b([A-Za-z_]\w*)\s*\(").unwrap();
    let data_re =
        Regex::new(r"\bextern\b[^;(){}]*?\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:__attribute__|__asm|;)").unwrap();
    let mut names: HashSet<String> = HashSet::new();
    for c in fn_re.captures_iter(&r.stdout) {
        names.insert(c[1].to_string());
    }
    for c in data_re.captures_iter(&r.stdout) {
        names.insert(c[1].to_string());
    }
    (names, usable)
}

// ---------- libclang FFI ----------

#[repr(C)]
#[derive(Clone, Copy)]
struct CXString {
    data: *const libc::c_void,
    private_flags: u32,
    _pad: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CXCursor {
    kind: i32,
    xdata: i32,
    data: [*mut libc::c_void; 3],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CXType {
    kind: i32,
    _pad: i32,
    data: [*mut libc::c_void; 2],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CXSourceRange {
    ptr_data: [*mut libc::c_void; 2],
    begin_int_data: u32,
    end_int_data: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CXToken {
    int_data: [u32; 4],
    ptr_data: *mut libc::c_void,
}
#[repr(C)]
struct CXUnsavedFile {
    name: *const libc::c_char,
    contents: *const libc::c_char,
    length: u64,
}

type FnCreateIndex = unsafe extern "C" fn(i32, i32) -> *mut libc::c_void;
type FnDisposeIndex = unsafe extern "C" fn(*mut libc::c_void);
type FnParseTu = unsafe extern "C" fn(
    *mut libc::c_void,
    *const libc::c_char,
    *const *const libc::c_char,
    i32,
    *mut CXUnsavedFile,
    i32,
    i32,
) -> *mut libc::c_void;
type FnDisposeTu = unsafe extern "C" fn(*mut libc::c_void);
type FnGetTuCursor = unsafe extern "C" fn(*mut libc::c_void) -> CXCursor;
type FnVisitChildren =
    unsafe extern "C" fn(CXCursor, Option<unsafe extern "C" fn(CXCursor, CXCursor, *mut libc::c_void) -> u32>, *mut libc::c_void) -> u32;
type FnNumDiag = unsafe extern "C" fn(*mut libc::c_void) -> u32;
type FnGetDiag = unsafe extern "C" fn(*mut libc::c_void, u32) -> *mut libc::c_void;
type FnDisposeDiag = unsafe extern "C" fn(*mut libc::c_void);
type FnDiagSeverity = unsafe extern "C" fn(*mut libc::c_void) -> i32;
type FnDiagSpelling = unsafe extern "C" fn(*mut libc::c_void) -> CXString;
type FnFormatDiag = unsafe extern "C" fn(*mut libc::c_void, u32) -> CXString;
type FnDefaultDiagOpts = unsafe extern "C" fn() -> u32;
type FnCursorString = unsafe extern "C" fn(CXCursor) -> CXString;
type FnCursorType = unsafe extern "C" fn(CXCursor) -> CXType;
type FnCursorAvail = unsafe extern "C" fn(CXCursor) -> i32;
type FnCursorU32 = unsafe extern "C" fn(CXCursor) -> u32;
type FnCursorExtent = unsafe extern "C" fn(CXCursor) -> CXSourceRange;
type FnTypeString = unsafe extern "C" fn(CXType) -> CXString;
type FnTypeToType = unsafe extern "C" fn(CXType) -> CXType;
type FnTypeArg = unsafe extern "C" fn(CXType, u32) -> CXType;
type FnTypeU32 = unsafe extern "C" fn(CXType) -> u32;
type FnTypeBool = unsafe extern "C" fn(CXType) -> bool;
type FnTypeSize = unsafe extern "C" fn(CXType) -> i64;
type FnTypeDecl = unsafe extern "C" fn(CXType) -> CXCursor;
type FnFieldVisitor =
    unsafe extern "C" fn(CXType, Option<unsafe extern "C" fn(CXCursor, *mut libc::c_void) -> u32>, *mut libc::c_void) -> u32;
type FnTokenize = unsafe extern "C" fn(*mut libc::c_void, CXSourceRange, *mut *mut CXToken, *mut u32);
type FnDisposeTokens = unsafe extern "C" fn(*mut libc::c_void, *mut CXToken, u32);
type FnTokenSpelling = unsafe extern "C" fn(*mut libc::c_void, CXToken) -> CXString;
type FnGetCString = unsafe extern "C" fn(CXString) -> *const libc::c_char;
type FnDisposeString = unsafe extern "C" fn(CXString);

struct ClangLib {
    _dl: *mut libc::c_void,
    create_index: FnCreateIndex,
    dispose_index: FnDisposeIndex,
    parse_tu: FnParseTu,
    dispose_tu: FnDisposeTu,
    get_tu_cursor: FnGetTuCursor,
    visit_children: FnVisitChildren,
    num_diag: FnNumDiag,
    get_diag: FnGetDiag,
    dispose_diag: FnDisposeDiag,
    diag_severity: FnDiagSeverity,
    diag_spelling: FnDiagSpelling,
    format_diag: FnFormatDiag,
    default_diag_opts: FnDefaultDiagOpts,
    cursor_spelling: FnCursorString,
    cursor_type: FnCursorType,
    cursor_result_type: FnCursorType,
    cursor_availability: FnCursorAvail,
    cursor_is_inlined: FnCursorU32,
    cursor_mangling: FnCursorString,
    cursor_extent: FnCursorExtent,
    type_spelling: FnTypeString,
    type_canonical: FnTypeToType,
    type_pointee: FnTypeToType,
    type_result: FnTypeToType,
    type_arg: FnTypeArg,
    type_num_args: FnTypeU32,
    type_is_variadic: FnTypeBool,
    type_size_of: FnTypeSize,
    type_element: FnTypeToType,
    type_declaration: FnTypeDecl,
    enum_decl_int_type: FnCursorType,
    visit_fields: FnFieldVisitor,
    decl_objc_encoding: FnCursorString,
    tokenize: FnTokenize,
    dispose_tokens: FnDisposeTokens,
    token_spelling: FnTokenSpelling,
    get_c_string: FnGetCString,
    dispose_string: FnDisposeString,
}
unsafe impl Send for ClangLib {}
unsafe impl Sync for ClangLib {}

static CLANGLIB: OnceLock<ClangLib> = OnceLock::new();

fn find_libclang() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("GDYLD_LIBCLANG") {
        if Path::new(&p).is_file() {
            return p.into();
        }
    }
    let mut cands: Vec<String> = Vec::new();
    // Prefer the sbtenv-bundled libclang 18.1.1 that the Python clang bindings use (exact spelling parity).
    let sbtenv_lib = Path::new(crate::paths::sbt_dir()).parent().map(|p| p.join("sbtenv").join("lib"));
    if let Some(libdir) = sbtenv_lib {
        if let Ok(rd) = std::fs::read_dir(&libdir) {
            for e in rd.flatten() {
                let p = e.path().join("site-packages/clang/native/libclang.dylib");
                if p.is_file() {
                    cands.push(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    cands.push("/Library/Developer/CommandLineTools/usr/lib/libclang.dylib".into());
    cands.push("/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/libclang.dylib".into());
    if let Ok(out) = std::process::Command::new("xcrun").args(["--find", "clang"]).output() {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            let cp = Path::new(&p);
            if let Some(bin) = cp.parent() {
                if let Some(usr) = bin.parent() {
                    cands.push(usr.join("lib").join("libclang.dylib").to_string_lossy().into_owned());
                }
            }
        }
    }
    for c in cands {
        if Path::new(&c).is_file() {
            return c.into();
        }
    }
    panic!("libclang.dylib not found (set GDYLD_LIBCLANG)");
}

fn clang() -> &'static ClangLib {
    CLANGLIB.get_or_init(|| unsafe {
        let path = find_libclang();
        let cp = CString::new(path.to_string_lossy().as_bytes()).unwrap();
        let dl = libc::dlopen(cp.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if dl.is_null() {
            let e = libc::dlerror();
            panic!(
                "dlopen libclang {:?}: {}",
                path,
                if e.is_null() {
                    "?".to_string()
                } else {
                    CStr::from_ptr(e).to_string_lossy().into_owned()
                }
            );
        }
        unsafe fn sym<T>(dl: *mut libc::c_void, name: &str) -> T {
            let cn = CString::new(name).unwrap();
            let p = libc::dlsym(dl, cn.as_ptr());
            assert!(!p.is_null(), "libclang missing symbol {}", name);
            std::mem::transmute_copy(&p)
        }
        ClangLib {
            _dl: dl,
            create_index: sym(dl, "clang_createIndex"),
            dispose_index: sym(dl, "clang_disposeIndex"),
            parse_tu: sym(dl, "clang_parseTranslationUnit"),
            dispose_tu: sym(dl, "clang_disposeTranslationUnit"),
            get_tu_cursor: sym(dl, "clang_getTranslationUnitCursor"),
            visit_children: sym(dl, "clang_visitChildren"),
            num_diag: sym(dl, "clang_getNumDiagnostics"),
            get_diag: sym(dl, "clang_getDiagnostic"),
            dispose_diag: sym(dl, "clang_disposeDiagnostic"),
            diag_severity: sym(dl, "clang_getDiagnosticSeverity"),
            diag_spelling: sym(dl, "clang_getDiagnosticSpelling"),
            format_diag: sym(dl, "clang_formatDiagnostic"),
            default_diag_opts: sym(dl, "clang_defaultDiagnosticDisplayOptions"),
            cursor_spelling: sym(dl, "clang_getCursorSpelling"),
            cursor_type: sym(dl, "clang_getCursorType"),
            cursor_result_type: sym(dl, "clang_getCursorResultType"),
            cursor_availability: sym(dl, "clang_getCursorAvailability"),
            cursor_is_inlined: sym(dl, "clang_Cursor_isFunctionInlined"),
            cursor_mangling: sym(dl, "clang_Cursor_getMangling"),
            cursor_extent: sym(dl, "clang_getCursorExtent"),
            type_spelling: sym(dl, "clang_getTypeSpelling"),
            type_canonical: sym(dl, "clang_getCanonicalType"),
            type_pointee: sym(dl, "clang_getPointeeType"),
            type_result: sym(dl, "clang_getResultType"),
            type_arg: sym(dl, "clang_getArgType"),
            type_num_args: sym(dl, "clang_getNumArgTypes"),
            type_is_variadic: sym(dl, "clang_isFunctionTypeVariadic"),
            type_size_of: sym(dl, "clang_Type_getSizeOf"),
            type_element: sym(dl, "clang_getElementType"),
            type_declaration: sym(dl, "clang_getTypeDeclaration"),
            enum_decl_int_type: sym(dl, "clang_getEnumDeclIntegerType"),
            visit_fields: sym(dl, "clang_Type_visitFields"),
            decl_objc_encoding: sym(dl, "clang_getDeclObjCTypeEncoding"),
            tokenize: sym(dl, "clang_tokenize"),
            dispose_tokens: sym(dl, "clang_disposeTokens"),
            token_spelling: sym(dl, "clang_getTokenSpelling"),
            get_c_string: sym(dl, "clang_getCString"),
            dispose_string: sym(dl, "clang_disposeString"),
        }
    })
}

fn cxstr(s: CXString) -> String {
    let lib = clang();
    let p = unsafe { (lib.get_c_string)(s) };
    let out = if p.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
    };
    unsafe { (lib.dispose_string)(s) };
    out
}

struct Tu {
    index: *mut libc::c_void,
    tu: *mut libc::c_void,
}
impl Drop for Tu {
    fn drop(&mut self) {
        unsafe {
            (clang().dispose_tu)(self.tu);
            (clang().dispose_index)(self.index);
        }
    }
}

fn parse_tu(filename: &str, args: &[String], unsaved: &[(&str, &str)], options: u32) -> Tu {
    let lib = clang();
    let index = unsafe { (lib.create_index)(0, 0) };
    let cf = CString::new(filename).unwrap();
    let cargs: Vec<CString> = args.iter().map(|a| CString::new(a.as_str()).unwrap()).collect();
    let arg_ptrs: Vec<*const libc::c_char> = cargs.iter().map(|a| a.as_ptr()).collect();
    let unames: Vec<CString> = unsaved.iter().map(|(n, _)| CString::new(*n).unwrap()).collect();
    let ucontents: Vec<CString> = unsaved.iter().map(|(_, c)| CString::new(*c).unwrap()).collect();
    let ufiles: Vec<CXUnsavedFile> = unames
        .iter()
        .zip(ucontents.iter())
        .map(|(n, c)| CXUnsavedFile {
            name: n.as_ptr(),
            contents: c.as_ptr(),
            length: c.as_bytes().len() as u64,
        })
        .collect();
    let tu = unsafe {
        (lib.parse_tu)(
            index,
            cf.as_ptr(),
            arg_ptrs.as_ptr(),
            arg_ptrs.len() as i32,
            if ufiles.is_empty() {
                std::ptr::null_mut()
            } else {
                ufiles.as_ptr() as *mut CXUnsavedFile
            },
            ufiles.len() as i32,
            options as i32,
        )
    };
    if tu.is_null() {
        unsafe { (lib.dispose_index)(index) };
        panic!("TranslationUnitLoadError: Error parsing translation unit.");
    }
    Tu { index, tu }
}

unsafe extern "C" fn cursor_child_cb(
    c: CXCursor,
    _p: CXCursor,
    data: *mut libc::c_void,
) -> u32 {
    let v = &mut *(data as *mut Vec<CXCursor>);
    v.push(c);
    1
}
fn children(cursor: CXCursor) -> Vec<CXCursor> {
    let lib = clang();
    let mut v: Vec<CXCursor> = Vec::new();
    unsafe {
        (lib.visit_children)(
            cursor,
            Some(cursor_child_cb),
            &mut v as *mut Vec<CXCursor> as *mut libc::c_void,
        );
    }
    v
}
unsafe extern "C" fn field_cb(c: CXCursor, data: *mut libc::c_void) -> u32 {
    let v = &mut *(data as *mut Vec<CXCursor>);
    v.push(c);
    1
}
fn type_fields(t: CXType) -> Vec<CXCursor> {
    let lib = clang();
    let mut v: Vec<CXCursor> = Vec::new();
    unsafe {
        (lib.visit_fields)(
            t,
            Some(field_cb),
            &mut v as *mut Vec<CXCursor> as *mut libc::c_void,
        );
    }
    v
}
fn root_cursor(tu: &Tu) -> CXCursor {
    unsafe { (clang().get_tu_cursor)(tu.tu) }
}
fn spelling(c: CXCursor) -> String {
    cxstr(unsafe { (clang().cursor_spelling)(c) })
}
fn cursor_type(c: CXCursor) -> CXType {
    unsafe { (clang().cursor_type)(c) }
}
fn cursor_result_type(c: CXCursor) -> CXType {
    unsafe { (clang().cursor_result_type)(c) }
}
fn canonical(t: CXType) -> CXType {
    unsafe { (clang().type_canonical)(t) }
}
fn type_spelling(t: CXType) -> String {
    cxstr(unsafe { (clang().type_spelling)(t) })
}
fn tokens(tu: &Tu, cursor: CXCursor) -> Vec<String> {
    let lib = clang();
    let extent = unsafe { (lib.cursor_extent)(cursor) };
    let mut ptr: *mut CXToken = std::ptr::null_mut();
    let mut n: u32 = 0;
    unsafe { (lib.tokenize)(tu.tu, extent, &mut ptr, &mut n) };
    if n == 0 || ptr.is_null() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(n as usize);
    unsafe {
        for i in 0..n as usize {
            let tok = std::ptr::read(ptr.add(i));
            out.push(cxstr((lib.token_spelling)(tu.tu, tok)));
        }
        (lib.dispose_tokens)(tu.tu, ptr, n);
    }
    out
}
fn diag_severity(tu: &Tu, lib: &ClangLib, i: u32) -> i32 {
    unsafe {
        let d = (lib.get_diag)(tu.tu, i);
        let s = (lib.diag_severity)(d);
        (lib.dispose_diag)(d);
        s
    }
}
fn diag_text(tu: &Tu, lib: &ClangLib, i: u32) -> String {
    unsafe {
        let d = (lib.get_diag)(tu.tu, i);
        let opts = (lib.default_diag_opts)();
        let s = cxstr((lib.format_diag)(d, opts));
        (lib.dispose_diag)(d);
        s
    }
}

const TK_VOID: i32 = 2;
const TK_BOOL: i32 = 3;
const TK_CHAR_U: i32 = 4;
const TK_UCHAR: i32 = 5;
const TK_USHORT: i32 = 8;
const TK_UINT: i32 = 9;
const TK_ULONG: i32 = 10;
const TK_ULONGLONG: i32 = 11;
const TK_CHAR_S: i32 = 13;
const TK_SCHAR: i32 = 14;
const TK_SHORT: i32 = 16;
const TK_INT: i32 = 17;
const TK_LONG: i32 = 18;
const TK_LONGLONG: i32 = 19;
const TK_FLOAT: i32 = 21;
const TK_DOUBLE: i32 = 22;
const TK_COMPLEX: i32 = 100;
const TK_POINTER: i32 = 101;
const TK_BLOCKPOINTER: i32 = 102;
const TK_RECORD: i32 = 105;
const TK_ENUM: i32 = 106;
const TK_FUNCTIONPROTO: i32 = 111;
const TK_FUNCTIONNOPROTO: i32 = 110;
const TK_CONSTANTARRAY: i32 = 112;
const TK_VECTOR: i32 = 113;
const TK_EXTVECTOR: i32 = 176;

fn abi_spelling(t0: CXType) -> Option<String> {
    let lib = clang();
    let mut t = canonical(t0);
    if t.kind == TK_ENUM {
        let decl = unsafe { (lib.type_declaration)(t) };
        let et = unsafe { (lib.enum_decl_int_type)(decl) };
        t = canonical(et);
    }
    let k = t.kind;
    if k == TK_VOID {
        return Some("void".into());
    }
    if k == TK_BOOL {
        return Some("bool".into());
    }
    if k == TK_FLOAT || k == TK_DOUBLE {
        return Some(type_spelling(t));
    }
    if matches!(k, TK_CHAR_S | TK_SCHAR | TK_SHORT | TK_INT | TK_LONG | TK_LONGLONG) {
        let sz = unsafe { (lib.type_size_of)(t) };
        return Some(format!("int{}_t", 8 * sz));
    }
    if matches!(k, TK_CHAR_U | TK_UCHAR | TK_USHORT | TK_UINT | TK_ULONG | TK_ULONGLONG) {
        let sz = unsafe { (lib.type_size_of)(t) };
        return Some(format!("uint{}_t", 8 * sz));
    }
    if k == TK_POINTER {
        let p = canonical(unsafe { (lib.type_pointee)(t) });
        if p.kind == TK_FUNCTIONPROTO || p.kind == TK_FUNCTIONNOPROTO {
            return None;
        }
        return Some("void*".into());
    }
    if k == TK_COMPLEX {
        let elem = canonical(unsafe { (lib.type_element)(t) });
        return match elem.kind {
            TK_FLOAT => Some("float _Complex".into()),
            TK_DOUBLE => Some("double _Complex".into()),
            _ => None,
        };
    }
    None
}

pub fn c_view_header(
    sdk: &str,
    headers: &[String],
    wanted: &HashSet<String>,
    defines: &[String],
) -> Vec<String> {
    let res = run_cmd(
        &[CLANG.to_string(), "-print-resource-dir".to_string()],
        None,
    )
    .stdout
    .trim()
    .to_string();
    let lib = clang();
    let mut decls: HashMap<String, String> = HashMap::new();
    for h in headers {
        let mut args: Vec<String> = vec![
            "-x".into(),
            "c".into(),
            "-isysroot".into(),
            sdk.into(),
            "-target".into(),
            "x86_64-apple-macos11".into(),
            "-resource-dir".into(),
            res.clone(),
        ];
        args.extend(defines.iter().cloned());
        let src = format!("#include <{}>\n", h);
        let tu = parse_tu("cview.c", &args, &[("cview.c", &src)], 64);
        let nd = unsafe { (lib.num_diag)(tu.tu) };
        if (0..nd).any(|i| diag_severity(&tu, lib, i) >= 3) {
            continue;
        }
        for c in children(root_cursor(&tu)) {
            if c.kind != 8 {
                continue;
            }
            let nm = spelling(c);
            if !wanted.contains(&nm) || decls.contains_key(&nm) {
                continue;
            }
            let ft = cursor_type(c);
            if unsafe { (lib.type_is_variadic)(ft) } {
                continue;
            }
            let res_t = unsafe { (lib.type_result)(ft) };
            let nargs = unsafe { (lib.type_num_args)(ft) };
            let mut sp: Vec<Option<String>> = vec![abi_spelling(res_t)];
            for i in 0..nargs {
                let at = unsafe { (lib.type_arg)(ft, i) };
                sp.push(abi_spelling(at));
            }
            if sp.iter().all(|s| s.is_some()) {
                let sps: Vec<String> = sp.into_iter().flatten().collect();
                let params = if sps.len() > 1 {
                    sps[1..].join(", ")
                } else {
                    "void".to_string()
                };
                decls.insert(nm.clone(), format!("{} {}({});", sps[0], nm, params));
            }
        }
    }
    if decls.is_empty() {
        return Vec::new();
    }
    let mut keys: Vec<String> = decls.keys().cloned().collect();
    keys.sort();
    let mut body = String::from("#include <stdint.h>\n");
    for k in keys {
        body.push_str(&decls[&k]);
        body.push('\n');
    }
    let mut hh = Sha256::new();
    hh.update(body.as_bytes());
    let tag = hex::encode(hh.finalize());
    let out = Path::new(crate::paths::sbt_dir())
        .join("build")
        .join(format!("cview_{}.h", &tag[..16]));
    if !out.is_file() {
        std::fs::create_dir_all(out.parent().unwrap()).ok();
        let tmp = format!("{}.tmp{}", out.to_string_lossy(), std::process::id());
        std::fs::write(&tmp, &body).unwrap();
        std::fs::rename(&tmp, &out).unwrap();
    }
    vec![out.to_string_lossy().into_owned()]
}

pub fn c_prototypes(sdk: &str, headers: &[String]) -> HashMap<String, String> {
    let res = run_cmd(
        &[CLANG.to_string(), "-print-resource-dir".to_string()],
        None,
    )
    .stdout
    .trim()
    .to_string();
    let src = headers
        .iter()
        .map(|h| format!("#include <{}>\n", h))
        .collect::<String>()
        + EXTRA_DECLS;
    let args: Vec<String> = vec![
        "-x".into(),
        HOST_LANG.into(),
        "-std=c++17".into(),
        "-nostdinc++".into(),
        "-isysroot".into(),
        sdk.into(),
        "-target".into(),
        "x86_64-apple-macos11".into(),
        "-resource-dir".into(),
        res,
    ];
    let tu = parse_tu("protos.cpp", &args, &[("protos.cpp", &src)], 64);
    let mut out: HashMap<String, String> = HashMap::new();
    let mut todo: VecDeque<CXCursor> = children(root_cursor(&tu)).into_iter().collect();
    while let Some(c) = todo.pop_front() {
        if c.kind == 23 {
            for ch in children(c).into_iter().rev() {
                todo.push_front(ch);
            }
        } else if c.kind == 8 {
            let nm = spelling(c);
            if !out.contains_key(&nm) {
                let sp = type_spelling(cursor_type(c));
                let sp = noreturn_re().replace(&sp, "").into_owned();
                out.insert(nm, sp);
            }
        }
    }
    out
}

pub fn unavailable_names(sdk: &str, headers: &[String]) -> HashSet<String> {
    let res = run_cmd(
        &[CLANG.to_string(), "-print-resource-dir".to_string()],
        None,
    )
    .stdout
    .trim()
    .to_string();
    let src = headers
        .iter()
        .map(|h| format!("#include <{}>\n", h))
        .collect::<String>()
        + EXTRA_DECLS;
    let args: Vec<String> = vec![
        "-x".into(),
        HOST_LANG.into(),
        "-std=c++17".into(),
        "-nostdinc++".into(),
        "-isysroot".into(),
        sdk.into(),
        "-resource-dir".into(),
        res,
    ];
    let tu = parse_tu("unavail.cpp", &args, &[("unavail.cpp", &src)], 64);
    let lib = clang();
    let mut out: HashSet<String> = HashSet::new();
    let mut todo: Vec<CXCursor> = children(root_cursor(&tu));
    let is_cpp_linkage = |c: CXCursor| -> bool {
        let m = cxstr(unsafe { (lib.cursor_mangling)(c) });
        m.starts_with("__Z") || m.starts_with("_Z")
    };
    while let Some(c) = todo.pop() {
        if c.kind == 23 {
            todo.extend(children(c));
        } else if c.kind == 8 || c.kind == 9 {
            let avail = unsafe { (lib.cursor_availability)(c) };
            // C++ inline functions from C headers such as ctype.h (isspace, tolower, ...)
            // get a C++ mangled name in an Objective-C++ parse, but taking their address
            // emits a local weak definition in host.cpp, so they are callable without any
            // C symbol. Only remove non-inline C++ declarations, which have no host body.
            let cpp_no_body = c.kind == 8
                && is_cpp_linkage(c)
                && unsafe { (lib.cursor_is_inlined)(c) } == 0;
            if avail == 2 || cpp_no_body {
                out.insert(spelling(c));
            }
        }
    }
    out
}

fn method_variadic(
    tu: &Tu,
    m: CXCursor,
    owner: &str,
    cmeth: i64,
) -> Option<(String, String, i64, i64, i64, i64)> {
    let params: Vec<(String, String)> = children(m)
        .into_iter()
        .filter(|c| c.kind == 10)
        .map(|c| (spelling(c), type_spelling(cursor_type(c))))
        .collect();
    let toks = tokens(tu, m);
    let va = params
        .iter()
        .position(|(_, t)| t.contains("va_list"))
        .map(|i| (i + 1) as i64)
        .unwrap_or(0);
    if !toks.iter().any(|t| t == "...") && va == 0 {
        return None;
    }
    let mut fmt: i64 = 0;
    if toks.len() >= 5 {
        for i in 0..toks.len().saturating_sub(5) {
            if (toks[i] == "NS_FORMAT_FUNCTION" || toks[i] == "CF_FORMAT_FUNCTION")
                && toks[i + 1] == "("
                && toks[i + 2].chars().all(|c| c.is_ascii_digit())
                && !toks[i + 2].is_empty()
            {
                fmt = toks[i + 2].parse().unwrap();
                break;
            }
        }
    }
    if fmt == 0 {
        fmt = params
            .iter()
            .position(|(n, _)| n.to_lowercase().contains("format"))
            .map(|i| (i + 1) as i64)
            .unwrap_or(0);
    }
    let nil = toks
        .iter()
        .any(|t| t == "NS_REQUIRES_NIL_TERMINATION" || t == "sentinel");
    let kind = if va != 0 && fmt != 0 {
        "valist"
    } else if nil && va == 0 {
        "nil"
    } else if fmt != 0 && va == 0 {
        "fmt"
    } else {
        "unknown"
    };
    Some((
        owner.to_string(),
        spelling(m),
        cmeth,
        vk(kind),
        fmt,
        va,
    ))
}

pub fn objc_variadics(sdk: &str, headers: &[String]) -> Vec<(String, String, i64, i64, i64, i64)> {
    if headers.is_empty() {
        return Vec::new();
    }
    let lib = clang();
    let res = run_cmd(
        &[CLANG.to_string(), "-print-resource-dir".to_string()],
        None,
    )
    .stdout
    .trim()
    .to_string();
    let args: Vec<String> = vec![
        "-x".into(),
        "objective-c".into(),
        "-isysroot".into(),
        sdk.into(),
        "-target".into(),
        "x86_64-apple-macos11".into(),
        "-resource-dir".into(),
        res,
    ];
    let src = headers
        .iter()
        .map(|h| format!("#import <{}>\n", h))
        .collect::<String>();
    let tu = parse_tu("vmeth.m", &args, &[("vmeth.m", &src)], 64);
    let mut out: HashSet<(String, String, i64, i64, i64, i64)> = HashSet::new();
    for c in children(root_cursor(&tu)) {
        if !(11..=13).contains(&c.kind) {
            continue;
        }
        let owner = if c.kind == 13 {
            String::new()
        } else if c.kind == 11 {
            spelling(c)
        } else {
            children(c)
                .into_iter()
                .find(|k| k.kind == 42)
                .map(|k| spelling(k))
                .unwrap_or_default()
        };
        if c.kind == 12 && owner.is_empty() {
            continue;
        }
        for m in children(c) {
            if m.kind == 16 || m.kind == 17 {
                if let Some(v) = method_variadic(&tu, m, &owner, if m.kind == 17 { 1 } else { 0 }) {
                    out.insert(v);
                }
            }
        }
    }
    let _ = lib;
    let mut v: Vec<_> = out.into_iter().collect();
    v.sort_by(|a, b| (a.1.clone(), a.0.clone(), a.2).cmp(&(b.1.clone(), b.0.clone(), b.2)));
    v
}

fn fn_pointer(t: CXType) -> bool {
    let c = canonical(t);
    if c.kind != TK_POINTER {
        return false;
    }
    let p = unsafe { (clang().type_pointee)(c) };
    p.kind == TK_FUNCTIONPROTO || p.kind == TK_FUNCTIONNOPROTO
}
fn blk_pointer(t: CXType) -> bool {
    let c = canonical(t);
    if c.kind != TK_BLOCKPOINTER {
        return false;
    }
    let p = unsafe { (clang().type_pointee)(c) };
    p.kind == TK_FUNCTIONPROTO && !unsafe { (clang().type_is_variadic)(p) }
}

fn prop_setter_tu(tu: &Tu, p: CXCursor) -> Option<String> {
    let toks = tokens(tu, p);
    if toks.iter().any(|t| t == "readonly") {
        return None;
    }
    for i in 0..toks.len().saturating_sub(3) {
        if toks[i] == "setter" && toks[i + 1] == "=" {
            return Some(format!("{}:", toks[i + 2]));
        }
    }
    let sp = spelling(p);
    let mut it = sp.chars();
    let first = it.next().map(|c| c.to_uppercase().collect::<String>()).unwrap_or_default();
    let rest: String = it.collect();
    Some(format!("set{}{}:", first, rest))
}

fn vec_record(t: CXType, depth: usize) -> bool {
    let c = canonical(t);
    if depth > 16 {
        return false;
    }
    if c.kind == TK_VECTOR || c.kind == TK_EXTVECTOR {
        return depth > 0;
    }
    if c.kind == TK_CONSTANTARRAY {
        let e = unsafe { (clang().type_element)(c) };
        return vec_record(e, depth + 1);
    }
    if c.kind != TK_RECORD {
        return false;
    }
    type_fields(c)
        .into_iter()
        .any(|f| vec_record(cursor_type(f), depth + 1))
}

fn enc_key(enc: &str) -> String {
    enc.chars()
        .filter(|c| !c.is_ascii_digit() && !"rnNoORV+".contains(*c))
        .collect()
}

fn vec_rows(tu: &Tu, m: CXCursor) -> HashSet<(String, String)> {
    let mut out = HashSet::new();
    if m.kind == 16 || m.kind == 17 {
        let parms: Vec<CXType> = children(m)
            .into_iter()
            .filter(|p| p.kind == 10)
            .map(cursor_type)
            .collect();
        let enc = cxstr(unsafe { (clang().decl_objc_encoding)(m) });
        if parms
            .iter()
            .copied()
            .chain(std::iter::once(cursor_result_type(m)))
            .any(|t| vec_record(t, 0))
        {
            out.insert((spelling(m), enc_key(&enc)));
        }
        return out;
    }
    if m.kind != 14 || !vec_record(cursor_type(m), 0) {
        return out;
    }
    let enc = cxstr(unsafe { (clang().decl_objc_encoding)(m) });
    let body = if enc.len() > 1 { &enc[1..] } else { "" };
    let t = body.split(',').next().unwrap_or("").to_string();
    let toks = tokens(tu, m);
    let mut g = spelling(m);
    if toks.len() >= 3 {
        for i in 0..toks.len().saturating_sub(3) {
            if toks[i] == "getter" && toks[i + 1] == "=" {
                g = toks[i + 2].clone();
                break;
            }
        }
    }
    out.insert((g, enc_key(&(t.clone() + "@:"))));
    if let Some(s) = prop_setter_tu(tu, m) {
        out.insert((s, enc_key(&("v@:".to_string() + &t))));
    }
    out
}

pub fn objc_vecrecs(sdk: &str, headers: &[String]) -> Vec<(String, String)> {
    if headers.is_empty() {
        return Vec::new();
    }
    let lib = clang();
    let res = run_cmd(
        &[CLANG.to_string(), "-print-resource-dir".to_string()],
        None,
    )
    .stdout
    .trim()
    .to_string();
    let args: Vec<String> = vec![
        "-x".into(),
        "objective-c".into(),
        "-isysroot".into(),
        sdk.into(),
        "-target".into(),
        "x86_64-apple-macos11".into(),
        "-resource-dir".into(),
        res,
    ];
    let src = headers
        .iter()
        .map(|h| {
            if Path::new(h).is_absolute() {
                format!("#import \"{}\"\n", h)
            } else {
                format!("#import <{}>\n", h)
            }
        })
        .collect::<String>();
    let tu = parse_tu("vecrec.m", &args, &[("vecrec.m", &src)], 64);
    let nd = unsafe { (lib.num_diag)(tu.tu) };
    for i in 0..nd {
        if diag_severity(&tu, lib, i) >= 4 {
            panic!(
                "SIMD record scan: the framework headers do not parse: {}",
                diag_text(&tu, lib, i)
            );
        }
    }
    let mut out: HashSet<(String, String)> = HashSet::new();
    for c in children(root_cursor(&tu)) {
        if (11..=13).contains(&c.kind) {
            for m in children(c) {
                out.extend(vec_rows(&tu, m));
            }
        }
    }
    let mut v: Vec<_> = out.into_iter().collect();
    v.sort();
    v
}

pub fn objc_fnparams(sdk: &str, headers: &[String]) -> Vec<(String, String, i64, i64, String)> {
    if headers.is_empty() {
        return Vec::new();
    }
    let res = run_cmd(
        &[CLANG.to_string(), "-print-resource-dir".to_string()],
        None,
    )
    .stdout
    .trim()
    .to_string();
    let args: Vec<String> = vec![
        "-x".into(),
        HOST_LANG.into(),
        "-std=c++17".into(),
        "-nostdinc++".into(),
        "-isysroot".into(),
        sdk.into(),
        "-target".into(),
        "x86_64-apple-macos11".into(),
        "-resource-dir".into(),
        res,
    ];
    let src = headers
        .iter()
        .map(|h| format!("#import <{}>\n", h))
        .collect::<String>();
    let tu = parse_tu("fparam.mm", &args, &[("fparam.mm", &src)], 64);
    let mut out: HashSet<(String, String, i64, i64, String)> = HashSet::new();
    for c in children(root_cursor(&tu)) {
        if !(11..=13).contains(&c.kind) {
            continue;
        }
        let owner = if c.kind == 13 {
            String::new()
        } else if c.kind == 11 {
            spelling(c)
        } else {
            children(c)
                .into_iter()
                .find(|k| k.kind == 42)
                .map(|k| spelling(k))
                .unwrap_or_default()
        };
        if c.kind == 12 && owner.is_empty() {
            continue;
        }
        for m in children(c) {
            if m.kind == 16 || m.kind == 17 {
                let parms: Vec<CXCursor> = children(m).into_iter().filter(|p| p.kind == 10).collect();
                for (i, p) in parms.iter().enumerate() {
                    let pt = cursor_type(*p);
                    if fn_pointer(pt) || blk_pointer(pt) {
                        out.insert((
                            owner.clone(),
                            spelling(m),
                            if m.kind == 17 { 1 } else { 0 },
                            i as i64,
                            type_spelling(canonical(pt)),
                        ));
                    }
                }
            } else if m.kind == 14 {
                let mt = cursor_type(m);
                if (fn_pointer(mt) || blk_pointer(mt)) {
                    if let Some(s) = prop_setter_tu(&tu, m) {
                        let cls = tokens(&tu, m).iter().any(|t| t == "class");
                        out.insert((
                            owner.clone(),
                            s,
                            if cls { 1 } else { 0 },
                            0,
                            type_spelling(canonical(mt)),
                        ));
                    }
                }
            }
        }
    }
    let generic = ["void (*)()", "void (*)(void)"];
    let mut v: Vec<_> = out
        .into_iter()
        .filter(|r| !generic.contains(&r.4.as_str()))
        .collect();
    v.sort_by(|a, b| {
        (a.1.clone(), a.0.clone(), a.2, a.3).cmp(&(b.1.clone(), b.0.clone(), b.2, b.3))
    });
    v
}

pub fn compiling_types(sdk: &str, headers: &[String], types: &[String]) -> HashSet<String> {
    let head = include_lines(headers).join("\n") + "\n" + EXTRA_DECLS + "\n";
    let mut src = head.clone();
    for (i, t) in types.iter().enumerate() {
        src.push_str(&format!("using gd_fpt_{} = {};\n", i, t));
    }
    let args: Vec<String> = vec![
        "-fsyntax-only".into(),
        "-ferror-limit=0".into(),
        "-x".into(),
        HOST_LANG.into(),
        "-std=c++17".into(),
        "-nostdinc++".into(),
        "-isysroot".into(),
        sdk.into(),
        "-arch".into(),
        "x86_64".into(),
        "-".into(),
    ];
    let r = run_cmd(&[CLANGXX.to_string()].into_iter().chain(args).collect::<Vec<_>>(), Some(&src));
    let first = head.matches('\n').count() as i64 + 1;
    let re = Regex::new(r"(?m)^<stdin>:(\d+):\d+: error").unwrap();
    let mut bad: HashSet<i64> = HashSet::new();
    for c in re.captures_iter(&r.stderr) {
        let n: i64 = c[1].parse().unwrap();
        bad.insert(n - first);
    }
    let mut out = HashSet::new();
    for (i, t) in types.iter().enumerate() {
        if !bad.contains(&(i as i64)) {
            out.insert(t.clone());
        }
    }
    out
}
