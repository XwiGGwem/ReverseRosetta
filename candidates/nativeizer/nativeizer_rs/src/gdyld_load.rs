// Mach-O parsing, guest load-graph resolution, dyld fixups/interposing, and unwind/LSDA
// exception-table extraction — Rust port of sbt/gdyld_load.py. Imports only macho.

use crate::a64;
use crate::macho;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub fn guestrt() -> String {
    std::env::var("GDYLD_GUESTRT").unwrap_or_else(|_| {
        let here = env!("CARGO_MANIFEST_DIR");
        let p = Path::new(here).parent().unwrap().join("guestrt").join("lib");
        p.to_string_lossy().into_owned()
    })
}

pub fn runtime_map(name: &str) -> Option<&'static str> {
    Some(match name {
        "/usr/lib/libunwind.1.dylib" => "libunwind.1.dylib",
        "/usr/lib/libc++abi.1.dylib" => "libc++abi.1.dylib",
        "/usr/lib/libc++abi.dylib" => "libc++abi.1.dylib",
        "/usr/lib/libc++.1.dylib" => "libc++.1.dylib",
        _ => return None,
    })
}
pub fn runtime_load(name: &str) -> Option<u64> {
    Some(match name {
        "/usr/lib/libunwind.1.dylib" => 0x400000000,
        "/usr/lib/libc++abi.1.dylib" => 0x410000000,
        "/usr/lib/libc++.1.dylib" => 0x420000000,
        _ => return None,
    })
}
pub const LIBSYSTEM: &str = "/usr/lib/libSystem.B.dylib";
pub const LIBUNWIND: &str = "/usr/lib/libunwind.1.dylib";
pub const LIBOBJC: &str = "/usr/lib/libobjc.A.dylib";
pub const LIBCXXABI: &str = "/usr/lib/libc++abi.dylib";
const LC_SYMTAB: u32 = 0x2;
const N_TYPE: u8 = 0x0E;
const N_SECT: u8 = 0x0E;
const N_STAB: u8 = 0xE0;
const N_EXT: u8 = 0x01;
pub const GUEST_BASE: u64 = 0x240000000;
pub const IMAGE_ALIGN: u64 = 0x1000000;
pub const MH_MAGIC_64: u32 = 0xFEEDFACF;
pub const CPU_ARM64: u32 = 0x0100000C;
pub const MH_DYLIB: u32 = 6;
pub const MH_BUNDLE: u32 = 8;
pub const MH_WEAK_DEFINES: u32 = 0x8000;
pub const CPU_X86_64: u32 = 0x01000007;
pub const FAT_MAGIC: u32 = 0xCAFEBABE;
pub const FAT_MAGIC_64: u32 = 0xCAFEBABF;
const LC_SEGMENT_64: u32 = 0x19;
const LC_ID_DYLIB: u32 = 0xD;
const LC_RPATH: u32 = 0x8000001C;
const LC_MAIN: u32 = 0x80000028;
const LC_ROUTINES_64: u32 = 0x1A;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x80000034;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x80000033;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x80000022;
fn dylib_cmd(cmd: u32) -> Option<&'static str> {
    Some(match cmd {
        0xC => "load",
        0x80000018 => "weak",
        0x8000001F => "reexport",
        0x20 => "load",
        0x80000023 => "upward",
        _ => return None,
    })
}
pub const S_SYMBOL_STUBS: u32 = 0x8;
const S_MOD_INIT_FUNC_POINTERS: u32 = 0x9;
const S_INTERPOSING: u32 = 0xD;
pub const S_ATTR_INSTRUCTIONS: u32 = 0x80000400;
const VM_PROT_WRITE: u32 = 2;
const SG_READ_ONLY: u32 = 0x10;
const S_THREAD_LOCAL_REGULAR: u32 = 0x11;
const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
const S_THREAD_LOCAL_VARIABLES: u32 = 0x13;
const S_INIT_FUNC_OFFSETS: u32 = 0x16;
const CHAINED_PTR_64: u16 = 2;
const CHAINED_PTR_64_OFFSET: u16 = 6;
const EXPORT_KIND_MASK: u64 = 0x3;
const EXPORT_ABSOLUTE: u64 = 0x2;
const EXPORT_WEAK: u64 = 0x4;
const EXPORT_REEXPORT: u64 = 0x8;
const EXPORT_RESOLVER: u64 = 0x10;
const BIND_FLAT: i32 = -2;
const BIND_WEAK: i32 = -3;
pub const SYSTEM_PREFIXES: &[&str] = &["/usr/lib/", "/System/"];
pub const OBJC_SECTS: &[&str] = &[
    "__objc_classlist",
    "__objc_catlist",
    "__objc_protolist",
    "__objc_selrefs",
    "__objc_nlclslist",
    "__objc_nlcatlist",
    "__objc_protorefs",
];
pub const MASK64: u64 = u64::MAX;

pub fn rd_u16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
pub fn rd_u32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
pub fn rd_u64(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
pub fn rd_i32(b: &[u8], i: usize) -> i32 {
    i32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
pub fn rd_i64(b: &[u8], i: usize) -> i64 {
    i64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn rd_be_u32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}

pub fn cstr(b: &[u8], i: usize) -> String {
    let end = b[i..].iter().position(|&x| x == 0).unwrap_or(b.len() - i) + i;
    String::from_utf8_lossy(&b[i..end]).into_owned()
}

fn basename(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.to_string())
}
fn dirname(p: &str) -> String {
    Path::new(p)
        .parent()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}
pub fn realpath(p: &str) -> String {
    // Python posixpath.realpath(strict=False): resolve symlinks component by component while
    // preserving the input's Unicode normalization (macOS canonicalize returns NFD).
    use std::collections::VecDeque;
    let input = if p.starts_with('/') {
        p.to_string()
    } else {
        let cwd = std::env::current_dir()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/".to_string());
        if cwd == "/" {
            format!("/{}", p)
        } else {
            format!("{}/{}", cwd, p)
        }
    };
    let mut resolved = String::from("/");
    let mut queue: VecDeque<String> = input
        .split('/')
        .filter(|x| !x.is_empty())
        .map(|x| x.to_string())
        .collect();
    let mut links = 0;
    while let Some(name) = queue.pop_front() {
        if name == "." {
            continue;
        }
        if name == ".." {
            if let Some(pos) = resolved.rfind('/') {
                if pos == 0 {
                    resolved = "/".to_string();
                } else {
                    resolved.truncate(pos);
                }
            }
            continue;
        }
        let candidate = if resolved == "/" {
            format!("/{}", name)
        } else {
            format!("{}/{}", resolved, name)
        };
        match std::fs::symlink_metadata(&candidate) {
            Ok(md) if md.file_type().is_symlink() && links < 40 => {
                links += 1;
                if let Ok(target) = std::fs::read_link(&candidate) {
                    let t = target.to_string_lossy().into_owned();
                    if t.starts_with('/') {
                        resolved = "/".to_string();
                    }
                    let comps: Vec<String> = t
                        .split('/')
                        .filter(|x| !x.is_empty())
                        .map(|x| x.to_string())
                        .collect();
                    for c in comps.into_iter().rev() {
                        queue.push_front(c);
                    }
                } else {
                    resolved = candidate;
                }
            }
            _ => resolved = candidate,
        }
    }
    resolved
}

#[allow(dead_code)]
fn nfc(s: &str) -> String {
    // Minimal NFC: compose Hangul L+V(+T) jamo (paths under this repo use Korean NFD names).
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if ('\u{1100}'..='\u{1112}').contains(&c)
            && i + 1 < chars.len()
            && ('\u{1161}'..='\u{1175}').contains(&chars[i + 1])
        {
            let l = c as u32 - 0x1100;
            let v = chars[i + 1] as u32 - 0x1161;
            let mut t = 0u32;
            let mut adv = 2;
            if i + 2 < chars.len() && ('\u{11A8}'..='\u{11C2}').contains(&chars[i + 2]) {
                t = chars[i + 2] as u32 - 0x11A7;
                adv = 3;
            }
            out.push(char::from_u32(0xAC00 + (l * 21 + v) * 28 + t).unwrap());
            i += adv;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct Seg {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
}
#[derive(Clone, Debug)]
pub struct Sect {
    pub seg: String,
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub off: u32,
    pub flags: u32,
    pub r2: u32,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Resolved {
    Host(String),
    Guest(usize),
    Missing(String),
}
impl Resolved {
    pub fn kind(&self) -> &'static str {
        match self {
            Resolved::Host(_) => "host",
            Resolved::Guest(_) => "guest",
            Resolved::Missing(_) => "missing",
        }
    }
}
#[derive(Clone, Debug)]
pub struct Export {
    pub kind: String,
    pub value: u64,
    pub other: String,
    pub weak: bool,
}

pub struct Image {
    pub path: String,
    pub data: Vec<u8>,
    pub filetype: u32,
    pub segs: Vec<Seg>,
    pub sects: Vec<Sect>,
    pub deps: Vec<(String, String)>,
    pub rpaths: Vec<String>,
    pub main_off: Option<u64>,
    pub chained: Option<(u32, u32)>,
    pub dyld_info: Option<Vec<u32>>,
    pub exports_lc: Option<(u32, u32)>,
    pub fstarts_lc: Option<(u32, u32)>,
    pub flags: u32,
    pub routines: Option<u64>,
    pub id: Option<String>,
    pub symtab: Option<(u32, u32, u32, u32)>,
    pub sect_align: HashMap<(String, String), u64>,
    pub ro_segs: HashSet<String>,
    pub fixed_segs: HashSet<String>,
    pub vm_base: u64,
    pub vm_size: u64,
    pub runtime: bool,
    pub load: u64,
    pub slide: u64,
    pub exports: HashMap<String, Export>,
    pub rebases: Vec<(u64, u64)>,
    pub binds: Vec<(u64, i32, String, bool, i64)>,
    pub fstarts: Vec<u64>,
    pub resolved: Vec<Resolved>,
    pub gbinds: HashMap<u64, u64>,
    pub host_files: HashMap<String, String>,
    pub image_digest: Vec<u8>,
    pub indirect_setjmp: bool,
    pub rebase_at: Option<HashMap<u64, u64>>,
    pub symbol_addrs: Option<Vec<u64>>,
}

impl Image {
    pub fn id(&self) -> &str {
        self.id.as_deref().unwrap_or("")
    }
}

pub fn parse_image(path: &str) -> Image {
    let data = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {}", path, e));
    if data.len() < 32 {
        panic!("{}: truncated Mach-O header", path);
    }
    let magic = rd_u32(&data, 0);
    let cpu = rd_u32(&data, 4);
    let filetype = rd_u32(&data, 12);
    let ncmds = rd_u32(&data, 16);
    if magic != MH_MAGIC_64 || cpu != CPU_ARM64 {
        panic!("{}: not a thin arm64 Mach-O", path);
    }
    let rp = realpath(path);
    let mut img = Image {
        path: rp.clone(),
        data,
        filetype,
        segs: Vec::new(),
        sects: Vec::new(),
        deps: Vec::new(),
        rpaths: Vec::new(),
        main_off: None,
        chained: None,
        dyld_info: None,
        exports_lc: None,
        fstarts_lc: None,
        flags: rd_u32(
            // placeholder replaced below
            &[0, 0, 0, 0],
            0,
        ),
        routines: None,
        id: None,
        symtab: None,
        sect_align: HashMap::new(),
        ro_segs: HashSet::new(),
        fixed_segs: HashSet::new(),
        vm_base: 0,
        vm_size: 0,
        runtime: false,
        load: 0,
        slide: 0,
        exports: HashMap::new(),
        rebases: Vec::new(),
        binds: Vec::new(),
        fstarts: Vec::new(),
        resolved: Vec::new(),
        gbinds: HashMap::new(),
        host_files: HashMap::new(),
        image_digest: Vec::new(),
        indirect_setjmp: false,
        rebase_at: None,
        symbol_addrs: None,
    };
    img.data = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {}", path, e));
    img.flags = rd_u32(&img.data, 24);
    let data = &img.data;
    let mut i = 32usize;
    let end = i + rd_u32(data, 20) as usize;
    if end > data.len() || ncmds as usize > (end - i) / 8 {
        panic!("{}: invalid load command table", path);
    }
    let minimum = |cmd: u32| -> usize {
        match cmd {
            LC_SEGMENT_64 => 72,
            LC_MAIN => 24,
            LC_SYMTAB => 24,
            LC_ID_DYLIB => 24,
            LC_RPATH => 12,
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => 48,
            LC_ROUTINES_64 => 72,
            LC_FUNCTION_STARTS => 16,
            LC_DYLD_CHAINED_FIXUPS => 16,
            LC_DYLD_EXPORTS_TRIE => 16,
            c if dylib_cmd(c).is_some() => 24,
            _ => 8,
        }
    };
    for _ in 0..ncmds {
        if i + 8 > end {
            panic!("{}: truncated load command", path);
        }
        let cmd = rd_u32(data, i);
        let sz = rd_u32(data, i + 4) as usize;
        if sz < minimum(cmd) || sz % 8 != 0 || i + sz > end {
            panic!("{}: invalid load command size at {}", path, i);
        }
        if dylib_cmd(cmd).is_some() || cmd == LC_ID_DYLIB || cmd == LC_RPATH {
            let start = rd_u32(data, i + 8) as usize;
            let min_start = if cmd == LC_RPATH { 12 } else { 24 };
            if start < min_start || data[i + start..i + sz].iter().position(|&c| c == 0).is_none() {
                panic!("{}: invalid load command string", path);
            }
        }
        if cmd == LC_ID_DYLIB {
            let start = rd_u32(data, i + 8) as usize;
            img.id = Some(cstr(data, i + start));
        } else if cmd == LC_SYMTAB {
            let symoff = rd_u32(data, i + 8);
            let count = rd_u32(data, i + 12);
            let stroff = rd_u32(data, i + 16);
            let strsize = rd_u32(data, i + 20);
            img.symtab = Some((symoff, count, stroff, strsize));
            if symoff as usize + count as usize * 16 > data.len()
                || stroff as usize + strsize as usize > data.len()
            {
                panic!("{}: symbol table outside image", path);
            }
        } else if cmd == LC_SEGMENT_64 {
            let name = cstr(&data[i + 8..i + 24], 0);
            let vmaddr = rd_u64(data, i + 24);
            let vmsize = rd_u64(data, i + 32);
            let fileoff = rd_u64(data, i + 40);
            let filesize = rd_u64(data, i + 48);
            img.segs.push(Seg {
                name: name.clone(),
                vmaddr,
                vmsize,
                fileoff,
                filesize,
            });
            if filesize > vmsize || fileoff + filesize > data.len() as u64 {
                panic!("{}: segment outside image", path);
            }
            let initprot = rd_u32(data, i + 60);
            if initprot & VM_PROT_WRITE == 0 {
                img.ro_segs.insert(name.clone());
            }
            let sg_flags = rd_u32(data, i + 68);
            if sg_flags & SG_READ_ONLY != 0 {
                img.fixed_segs.insert(name.clone());
            }
            let count = rd_u32(data, i + 64) as usize;
            if 72 + count * 80 > sz {
                panic!("{}: truncated section table", path);
            }
            for k in 0..count {
                let s = i + 72 + 80 * k;
                let addr = rd_u64(data, s + 32);
                let size = rd_u64(data, s + 40);
                let off = rd_u32(data, s + 48);
                let align = rd_u32(data, s + 52);
                if align > 31 {
                    panic!("{}: invalid section alignment", path);
                }
                if addr < vmaddr || addr + size > vmaddr + vmsize {
                    panic!("{}: section outside segment", path);
                }
                let flags = rd_u32(data, s + 64);
                let r2 = rd_u32(data, s + 72);
                let sec_name = cstr(&data[s..s + 16], 0);
                let seg_name = cstr(&data[s + 16..s + 32], 0);
                img.sect_align
                    .insert((seg_name.clone(), sec_name.clone()), 1u64 << align);
                img.sects.push(Sect {
                    seg: seg_name,
                    name: sec_name,
                    addr,
                    size,
                    off,
                    flags,
                    r2,
                });
            }
        } else if let Some(kind) = dylib_cmd(cmd) {
            let start = rd_u32(data, i + 8) as usize;
            img.deps.push((cstr(data, i + start), kind.to_string()));
        } else if cmd == LC_RPATH {
            let start = rd_u32(data, i + 8) as usize;
            img.rpaths.push(cstr(data, i + start));
        } else if cmd == LC_MAIN {
            img.main_off = Some(rd_u64(data, i + 8));
        } else if cmd == LC_DYLD_CHAINED_FIXUPS {
            img.chained = Some((rd_u32(data, i + 8), rd_u32(data, i + 12)));
        } else if cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY {
            let mut v = Vec::with_capacity(10);
            for k in 0..10 {
                v.push(rd_u32(data, i + 8 + 4 * k));
            }
            img.dyld_info = Some(v);
        } else if cmd == LC_DYLD_EXPORTS_TRIE {
            img.exports_lc = Some((rd_u32(data, i + 8), rd_u32(data, i + 12)));
        } else if cmd == LC_FUNCTION_STARTS {
            img.fstarts_lc = Some((rd_u32(data, i + 8), rd_u32(data, i + 12)));
        } else if cmd == LC_ROUTINES_64 {
            img.routines = Some(rd_u64(data, i + 8));
        }
        i += sz;
    }
    img.segs.retain(|s| s.name != "__PAGEZERO");
    if i != end || !img.segs.iter().any(|s| s.name == "__TEXT") {
        panic!("{}: invalid command table or missing __TEXT", path);
    }
    img.vm_base = img
        .segs
        .iter()
        .find(|s| s.name == "__TEXT")
        .unwrap()
        .vmaddr;
    if img.segs.iter().any(|s| s.vmaddr < img.vm_base) {
        panic!("{}: segment below __TEXT", path);
    }
    let l = img.data.len() as u64;
    for table in [img.chained, img.exports_lc, img.fstarts_lc] {
        if let Some((a, b)) = table {
            if a as u64 + b as u64 > l {
                panic!("{}: linkedit table outside file", path);
            }
        }
    }
    img.vm_size = img
        .segs
        .iter()
        .map(|s| s.vmaddr + s.vmsize)
        .max()
        .unwrap()
        - img.vm_base;
    img
}

pub fn section_symbols(m: &Image) -> HashMap<String, u64> {
    let (symoff, nsyms, stroff, _strsize) = match m.symtab {
        Some(x) => x,
        None => return HashMap::new(),
    };
    let mut out = HashMap::new();
    for k in 0..nsyms as usize {
        let off = symoff as usize + 16 * k;
        let strx = rd_u32(&m.data, off) as usize;
        let ntype = m.data[off + 4];
        let value = rd_u64(&m.data, off + 8);
        if ntype & N_TYPE == N_SECT && ntype & N_STAB == 0 {
            out.entry(cstr(&m.data, stroff as usize + strx))
                .or_insert(value);
        }
    }
    out
}

pub fn code_sections(img: &Image) -> Vec<(u64, u64, u32)> {
    img.sects
        .iter()
        .filter(|s| {
            s.flags & S_ATTR_INSTRUCTIONS != 0
                && s.flags & 0xFF != S_SYMBOL_STUBS
                && s.size != 0
        })
        .map(|s| (s.addr, s.size, s.off))
        .collect()
}

pub fn local_text_symbols(m: &Image) -> Vec<(String, u64)> {
    let (symoff, nsyms, stroff, _strsize) = match m.symtab {
        Some(x) => x,
        None => return Vec::new(),
    };
    let code = code_sections(m);
    let mut out = Vec::new();
    for k in 0..nsyms as usize {
        let off = symoff as usize + 16 * k;
        let strx = rd_u32(&m.data, off) as usize;
        let ntype = m.data[off + 4];
        let value = rd_u64(&m.data, off + 8);
        if ntype & N_TYPE == N_SECT
            && ntype & (N_STAB | N_EXT) == 0
            && code.iter().any(|(a, size, _)| *a <= value && value < *a + *size)
        {
            out.push((cstr(&m.data, stroff as usize + strx), value));
        }
    }
    out
}

pub fn all_segments(data: &[u8]) -> Vec<(u64, u64, u64, u64)> {
    let ncmds = rd_u32(data, 16) as usize;
    let mut i = 32usize;
    let mut out = Vec::new();
    for _ in 0..ncmds {
        let cmd = rd_u32(data, i);
        let sz = rd_u32(data, i + 4) as usize;
        if cmd == LC_SEGMENT_64 {
            out.push((
                rd_u64(data, i + 24),
                rd_u64(data, i + 32),
                rd_u64(data, i + 40),
                rd_u64(data, i + 48),
            ));
        }
        i += sz;
    }
    out
}

pub fn function_starts(m: &Image) -> Vec<u64> {
    let (off, size) = m.fstarts_lc.unwrap_or((0, 0));
    let b = &m.data[off as usize..off as usize + size as usize];
    let mut a = m.vm_base;
    let mut j = 0usize;
    let mut out = Vec::new();
    while j < b.len() {
        let (d, nj) = macho::uleb(b, j).expect("uleb");
        j = nj;
        if d == 0 {
            break;
        }
        a += d;
        out.push(a);
    }
    out
}

pub fn chained_fixups(
    m: &Image,
) -> (
    Vec<(u64, u64)>,
    Vec<(u64, i32, String, bool, i64)>,
) {
    let (off, size) = m.chained.unwrap();
    let data = &m.data;
    let cf = &data[off as usize..off as usize + size as usize];
    let starts_off = rd_u32(cf, 4) as usize;
    let imports_off = rd_u32(cf, 8) as usize;
    let syms_off = rd_u32(cf, 12) as usize;
    let count = rd_u32(cf, 16) as usize;
    let fmt = rd_u32(cf, 20);
    let mut imports: Vec<(i32, String, bool, i64)> = Vec::new();
    for k in 0..count {
        let (ordv, weak, name_off, add): (i32, bool, usize, i64);
        if fmt == 1 {
            let v = rd_u32(cf, imports_off + 4 * k);
            let o = (v & 0xFF) as i32;
            let o = if o > 0xF0 { o - 0x100 } else { o };
            ordv = o;
            weak = (v >> 8) & 1 != 0;
            name_off = (v >> 9) as usize;
            add = 0;
        } else if fmt == 2 {
            let v = rd_u32(cf, imports_off + 8 * k);
            let a = rd_i32(cf, imports_off + 8 * k + 4) as i64;
            let o = (v & 0xFF) as i32;
            let o = if o > 0xF0 { o - 0x100 } else { o };
            ordv = o;
            weak = (v >> 8) & 1 != 0;
            name_off = (v >> 9) as usize;
            add = a;
        } else if fmt == 3 {
            let v = rd_u32(cf, imports_off + 16 * k);
            let no = rd_u32(cf, imports_off + 16 * k + 4) as usize;
            let a = rd_i64(cf, imports_off + 16 * k + 8);
            let o = (v & 0xFFFF) as i32;
            let o = if o > 0xFFF0 { o - 0x10000 } else { o };
            ordv = o;
            weak = (v >> 16) & 1 != 0;
            name_off = no;
            add = a;
        } else {
            panic!("chained import format {}", fmt);
        }
        imports.push((ordv, cstr(cf, syms_off + name_off), weak, add));
    }
    let segs = all_segments(data);
    let mut rebases = Vec::new();
    let mut binds = Vec::new();
    let seg_count = rd_u32(cf, starts_off) as usize;
    for si in 0..seg_count {
        let so = rd_u32(cf, starts_off + 4 + 4 * si) as usize;
        if so == 0 {
            continue;
        }
        let p = starts_off + so;
        let _flags = rd_u32(cf, p);
        let page_size = rd_u16(cf, p + 4) as usize;
        let pfmt = rd_u16(cf, p + 6);
        let page_count = rd_u16(cf, p + 20) as usize;
        if pfmt != CHAINED_PTR_64 && pfmt != CHAINED_PTR_64_OFFSET {
            panic!("chained pointer format {}", pfmt);
        }
        let (vmaddr, _vmsize, fileoff, filesize) = segs[si];
        for pi in 0..page_count {
            let ps = rd_u16(cf, p + 22 + 2 * pi);
            if ps == macho::PAGE_NO_FIXUPS {
                continue;
            }
            let mut o = pi * page_size + ps as usize;
            loop {
                let lim = std::cmp::min(filesize as usize, (pi + 1) * page_size);
                if o + 8 > lim {
                    panic!("chained fixup outside its page");
                }
                let v = rd_u64(data, fileoff as usize + o);
                if v >> 63 != 0 {
                    let idx = (v & 0xFFFFFF) as usize;
                    let (ordv, name, weak, add) = imports[idx].clone();
                    binds.push((
                        vmaddr + o as u64,
                        ordv,
                        name,
                        weak,
                        add + ((v >> 24) & 0xFF) as i64,
                    ));
                } else {
                    let high8 = (v >> 36) & 0xFF;
                    let tgt = (v & 0xFFFFFFFFF)
                        + if pfmt == CHAINED_PTR_64_OFFSET {
                            m.vm_base
                        } else {
                            0
                        }
                        + (high8 << 56);
                    rebases.push((vmaddr + o as u64, tgt));
                }
                let nxt = (v >> 51) & 0xFFF;
                if nxt == 0 {
                    break;
                }
                o += (nxt * 4) as usize;
            }
        }
    }
    (rebases, binds)
}

pub fn sleb(b: &[u8], mut i: usize) -> (i64, usize) {
    let mut r: u64 = 0;
    let mut s: u32 = 0;
    loop {
        if i >= b.len() || s > 63 || (s == 63 && b[i] != 0 && b[i] != 0x7f) {
            panic!("truncated or overflowing SLEB128");
        }
        let c = b[i];
        i += 1;
        r |= ((c & 0x7F) as u64) << s;
        s += 7;
        if c < 0x80 {
            if c & 0x40 != 0 {
                let v = (r as i64) - ((1i64) << s.min(63));
                return (v, i);
            }
            return (r as i64, i);
        }
    }
}

fn seg_word(data: &[u8], segs: &[(u64, u64, u64, u64)], a: u64) -> u64 {
    let s = segs
        .iter()
        .find(|s| s.0 <= a && a < s.0 + s.1)
        .expect("seg_word");
    rd_u64(data, s.2 as usize + (a - s.0) as usize)
}

pub fn classic_rebases(m: &Image, segs: &[(u64, u64, u64, u64)]) -> Vec<(u64, u64)> {
    let info = m.dyld_info.as_ref().unwrap();
    let off = info[0] as usize;
    let size = info[1] as usize;
    let b = &m.data[off..off + size];
    let mut i = 0usize;
    let mut out = Vec::new();
    let mut addr: u64 = 0;
    while i < b.len() {
        let op = b[i] & 0xF0;
        let imm = (b[i] & 0x0F) as u64;
        i += 1;
        match op {
            0x00 => break,
            0x10 => {}
            0x20 => {
                let (v, ni) = macho::uleb(b, i).expect("uleb");
                i = ni;
                addr = segs[imm as usize].0.wrapping_add(v);
            }
            0x30 => {
                let (v, ni) = macho::uleb(b, i).expect("uleb");
                i = ni;
                addr = addr.wrapping_add(v);
            }
            0x40 => addr = addr.wrapping_add(imm * 8),
            0x50 | 0x60 => {
                let n = if op == 0x60 {
                    let (v, ni) = macho::uleb(b, i).expect("uleb");
                    i = ni;
                    v
                } else {
                    imm
                };
                for _ in 0..n {
                    out.push((addr, seg_word(&m.data, segs, addr)));
                    addr = addr.wrapping_add(8);
                }
            }
            0x70 => {
                let (v, ni) = macho::uleb(b, i).expect("uleb");
                i = ni;
                out.push((addr, seg_word(&m.data, segs, addr)));
                addr = addr.wrapping_add(8).wrapping_add(v);
            }
            0x80 => {
                let (n, ni) = macho::uleb(b, i).expect("uleb");
                i = ni;
                let (skip, ni) = macho::uleb(b, i).expect("uleb");
                i = ni;
                for _ in 0..n {
                    out.push((addr, seg_word(&m.data, segs, addr)));
                    addr = addr.wrapping_add(8).wrapping_add(skip);
                }
            }
            _ => panic!("rebase opcode 0x{:x}", op),
        }
    }
    out
}

pub fn classic_binds(
    stream: &[u8],
    segs: &[(u64, u64, u64, u64)],
    lazy: bool,
    ordv0: i32,
) -> Vec<(u64, i32, String, bool, i64)> {
    let mut i = 0usize;
    let mut out = Vec::new();
    let mut addr: u64 = 0;
    let mut ordv = ordv0;
    let mut name = String::new();
    let mut weak = false;
    let mut add: i64 = 0;
    while i < stream.len() {
        let op = stream[i] & 0xF0;
        let imm = (stream[i] & 0x0F) as i32;
        i += 1;
        match op {
            0x00 => {
                if !lazy {
                    break;
                }
            }
            0x10 => ordv = imm,
            0x20 => {
                let (v, ni) = macho::uleb(stream, i).expect("uleb");
                i = ni;
                ordv = v as i32;
            }
            0x30 => ordv = if imm != 0 { imm - 16 } else { 0 },
            0x40 => {
                weak = (imm & 1) != 0;
                name = cstr(stream, i);
                i += name.len() + 1;
            }
            0x50 => {}
            0x60 => {
                let (v, ni) = sleb(stream, i);
                i = ni;
                add = v;
            }
            0x70 => {
                let (v, ni) = macho::uleb(stream, i).expect("uleb");
                i = ni;
                addr = segs[imm as usize].0 + v;
            }
            0x80 => {
                let (v, ni) = macho::uleb(stream, i).expect("uleb");
                i = ni;
                addr = addr.wrapping_add(v);
            }
            0x90 => {
                out.push((addr, ordv, name.clone(), weak, add));
                addr = addr.wrapping_add(8);
            }
            0xA0 => {
                let (v, ni) = macho::uleb(stream, i).expect("uleb");
                i = ni;
                out.push((addr, ordv, name.clone(), weak, add));
                addr = addr.wrapping_add(8).wrapping_add(v);
            }
            0xB0 => {
                out.push((addr, ordv, name.clone(), weak, add));
                addr = addr.wrapping_add(8 + imm as u64 * 8);
            }
            0xC0 => {
                let (n, ni) = macho::uleb(stream, i).expect("uleb");
                i = ni;
                let (skip, ni) = macho::uleb(stream, i).expect("uleb");
                i = ni;
                if n > 0
                    && !segs.iter().any(|s| {
                        s.0 <= addr && addr + (n - 1) * (8 + skip) + 8 <= s.0 + s.1
                    })
                {
                    panic!("bind run outside segment");
                }
                for _ in 0..n {
                    out.push((addr, ordv, name.clone(), weak, add));
                    addr = addr.wrapping_add(8 + skip);
                }
            }
            _ => panic!("bind opcode 0x{:x}", op),
        }
    }
    out
}

pub fn fixups(m: &Image) -> (Vec<(u64, u64)>, Vec<(u64, i32, String, bool, i64)>) {
    if m.chained.is_some() {
        return chained_fixups(m);
    }
    let d = match &m.dyld_info {
        Some(d) => d,
        None => return (Vec::new(), Vec::new()),
    };
    let segs = all_segments(&m.data);
    let data = &m.data;
    let mut binds = classic_binds(
        &data[d[2] as usize..(d[2] + d[3]) as usize],
        &segs,
        false,
        0,
    );
    binds.extend(classic_binds(
        &data[d[6] as usize..(d[6] + d[7]) as usize],
        &segs,
        true,
        0,
    ));
    binds.extend(classic_binds(
        &data[d[4] as usize..(d[4] + d[5]) as usize],
        &segs,
        false,
        BIND_WEAK,
    ));
    (classic_rebases(m, &segs), binds)
}

pub fn export_trie(m: &Image) -> HashMap<String, Export> {
    let (off, size) = match m.exports_lc {
        Some(x) => x,
        None => match &m.dyld_info {
            Some(d) => (d[8], d[9]),
            None => (0, 0),
        },
    };
    let b = &m.data[off as usize..off as usize + size as usize];
    let size = size as usize;
    if b.len() != size {
        panic!("export trie outside image");
    }
    let mut out = HashMap::new();
    let mut stack: Vec<(usize, String)> = vec![(0, String::new())];
    let mut seen: HashSet<usize> = HashSet::new();
    while !stack.is_empty() && size != 0 {
        let (node, prefix) = stack.pop().unwrap();
        if seen.contains(&node) {
            panic!("repeated node in export trie");
        }
        seen.insert(node);
        let (term, mut j) = macho::uleb(b, node).expect("uleb");
        let term = term as usize;
        if j + term >= size {
            panic!("truncated export node");
        }
        if term != 0 {
            let (flags, mut k) = macho::uleb(b, j).expect("uleb");
            if flags & EXPORT_REEXPORT != 0 {
                let (ordv, nk) = macho::uleb(b, k).expect("uleb");
                k = nk;
                let other = cstr(b, k as usize);
                let other = if other.is_empty() {
                    prefix.clone()
                } else {
                    other
                };
                out.insert(
                    prefix.clone(),
                    Export {
                        kind: "reexport".into(),
                        value: ordv,
                        other,
                        weak: false,
                    },
                );
            } else if flags & EXPORT_RESOLVER != 0 {
                let (v, _nk) = macho::uleb(b, k).expect("uleb");
                out.insert(
                    prefix.clone(),
                    Export {
                        kind: "resolver".into(),
                        value: v,
                        other: String::new(),
                        weak: false,
                    },
                );
            } else {
                let (v, _nk) = macho::uleb(b, k).expect("uleb");
                let kind = if flags & EXPORT_KIND_MASK == EXPORT_ABSOLUTE {
                    "absolute"
                } else {
                    "regular"
                };
                out.insert(
                    prefix.clone(),
                    Export {
                        kind: kind.into(),
                        value: v,
                        other: String::new(),
                        weak: flags & EXPORT_WEAK != 0,
                    },
                );
            }
        }
        j += term;
        let n = b[j];
        j += 1;
        for _ in 0..n {
            let edge = cstr(b, j);
            j += edge.len() + 1;
            let (child, nj) = macho::uleb(b, j).expect("uleb");
            j = nj;
            stack.push((child as usize, prefix.clone() + &edge));
        }
    }
    out
}

pub fn expand(path: &str, loader: &Image, exe: &Image) -> String {
    path.replace("@executable_path", &dirname(&exe.path))
        .replace("@loader_path", &dirname(&loader.path))
}

pub fn locate(name: &str, images: &[Image], chain: &[usize]) -> Option<String> {
    if SYSTEM_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return None;
    }
    let exe = &images[0];
    let loader = &images[*chain.last().unwrap()];
    let cands: Vec<String> = if let Some(rest) = name.strip_prefix("@rpath/") {
        let mut v = Vec::new();
        for &j in chain.iter().rev() {
            for rp in &images[j].rpaths {
                let expanded = expand(rp, &images[j], exe);
                v.push(
                    Path::new(&expanded)
                        .join(rest)
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
        v
    } else {
        vec![expand(name, loader, exe)]
    };
    for c in cands {
        if std::path::Path::new(&c).is_file() {
            return Some(realpath(&c));
        }
    }
    None
}

pub fn host_slice(path: &str) -> bool {
    let mut head = [0u8; 4096];
    let n = match std::fs::File::open(path) {
        Ok(mut f) => {
            use std::io::Read;
            f.read(&mut head).unwrap_or(0)
        }
        Err(_) => return false,
    };
    let head = &head[..n];
    if head.len() < 8 {
        return false;
    }
    if rd_u32(head, 0) == MH_MAGIC_64 && rd_u32(head, 4) == CPU_X86_64 {
        return true;
    }
    let magic = rd_be_u32(head, 0);
    let cnt = rd_be_u32(head, 4) as usize;
    let step = match magic {
        FAT_MAGIC => Some(20usize),
        FAT_MAGIC_64 => Some(32usize),
        _ => None,
    };
    let step = match step {
        Some(s) => s,
        None => return false,
    };
    if 8 + step * cnt.min(64) > head.len() {
        panic!("{}: truncated universal header", path);
    }
    for i in 0..cnt.min(64) {
        if rd_be_u32(head, 8 + step * i) == CPU_X86_64 {
            return true;
        }
    }
    false
}

pub fn is_arm64_only_dylib(path: &str) -> bool {
    let mut head = [0u8; 32];
    let n = match std::fs::File::open(path) {
        Ok(mut f) => {
            use std::io::Read;
            f.read(&mut head).unwrap_or(0)
        }
        Err(_) => return false,
    };
    if n < 16 {
        return false;
    }
    let magic = rd_u32(&head, 0);
    let cpu = rd_u32(&head, 4);
    let filetype = rd_u32(&head, 12);
    magic == MH_MAGIC_64 && cpu == CPU_ARM64 && (filetype == MH_DYLIB || filetype == MH_BUNDLE)
}

pub fn scan_bundle(exe_path: &str) -> Vec<String> {
    let real_exe = realpath(exe_path);
    let mut cur = dirname(&real_exe);
    let mut contents = String::new();
    while !cur.is_empty() && cur != dirname(&cur) {
        if basename(&cur) == "Contents" && dirname(&cur).ends_with(".app") {
            contents = cur.clone();
            break;
        }
        cur = dirname(&cur);
    }
    if contents.is_empty() {
        return Vec::new();
    }
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(real_exe.clone());
    let mut found = Vec::new();
    for sub in ["Frameworks", "PlugIns", "XPCServices", "MacOS"] {
        let root = Path::new(&contents).join(sub);
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            let rd = match std::fs::read_dir(&dir) {
                Ok(x) => x,
                Err(_) => continue,
            };
            let mut names: Vec<(String, PathBuf)> = Vec::new();
            for e in rd.flatten() {
                names.push((e.file_name().to_string_lossy().into_owned(), e.path()));
            }
            names.sort_by(|a, b| a.0.cmp(&b.0));
            for (nm, p) in names {
                let md = match std::fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if md.file_type().is_symlink() {
                    continue;
                }
                if md.is_dir() {
                    stack.push(p);
                    continue;
                }
                if !md.is_file() {
                    continue;
                }
                let _ = nm;
                let rp = realpath(&p.to_string_lossy());
                if seen.contains(&rp) {
                    continue;
                }
                seen.insert(rp.clone());
                if is_arm64_only_dylib(&rp) {
                    found.push(rp);
                }
            }
        }
    }
    found.sort();
    found
}

fn drain_deps(
    images: &mut Vec<Image>,
    by_path: &mut HashMap<String, usize>,
    done: &mut HashSet<usize>,
    stack: &mut Vec<(usize, Vec<usize>)>,
    host_names: &HashSet<String>,
) {
    while let Some((i, chain)) = stack.pop() {
        if done.contains(&i) {
            continue;
        }
        done.insert(i);
        if images[i].deps.iter().any(|d| d.0 == LIBOBJC)
            && !images[i].deps.iter().any(|d| runtime_map(&d.0).is_some())
        {
            images[i].deps.push((LIBCXXABI.to_string(), "load".to_string()));
        }
        let deps = images[i].deps.clone();
        let img_path = images[i].path.clone();
        let mut resolved: Vec<Resolved> = Vec::new();
        for (name, kind) in deps {
            let rt = runtime_map(&name).map(|f| {
                realpath(
                    &Path::new(&guestrt())
                        .join(f)
                        .to_string_lossy(),
                )
            });
            if rt.is_none()
                && (SYSTEM_PREFIXES.iter().any(|p| name.starts_with(p))
                    || host_names.contains(&name))
            {
                resolved.push(Resolved::Host(name));
                continue;
            }
            let f = rt.clone().or_else(|| locate(&name, images, &chain));
            let f = match f {
                Some(f) => f,
                None => {
                    if kind != "weak" {
                        panic!("{}: required dylib {} not found", img_path, name);
                    }
                    resolved.push(Resolved::Missing(name));
                    continue;
                }
            };
            if rt.is_none() && host_slice(&f) {
                images[0].host_files.entry(name.clone()).or_insert(f.clone());
                resolved.push(Resolved::Host(name));
                continue;
            }
            let idx = if let Some(&idx) = by_path.get(&f) {
                idx
            } else {
                let idx = images.len();
                by_path.insert(f.clone(), idx);
                images.push(parse_image(&f));
                idx
            };
            resolved.push(Resolved::Guest(idx));
        }
        images[i].resolved = resolved.clone();
        for d in resolved.iter().rev() {
            if let Resolved::Guest(idx) = d {
                if !done.contains(idx) {
                    let mut c2 = chain.clone();
                    c2.push(*idx);
                    stack.push((*idx, c2));
                }
            }
        }
    }
}

pub fn load_images(
    exe_path: &str,
    host_names: &HashSet<String>,
    extra_dylibs: Option<&[String]>,
) -> Vec<Image> {
    let mut images = vec![parse_image(exe_path)];
    let mut by_path: HashMap<String, usize> = HashMap::new();
    by_path.insert(images[0].path.clone(), 0);
    let mut done: HashSet<usize> = HashSet::new();
    let mut stack = vec![(0usize, vec![0usize])];
    drain_deps(&mut images, &mut by_path, &mut done, &mut stack, host_names);
    if let Some(extra) = extra_dylibs {
        for p in extra {
            let fp = realpath(p);
            if by_path.contains_key(&fp) || host_slice(&fp) {
                continue;
            }
            let idx = images.len();
            by_path.insert(fp.clone(), idx);
            images.push(parse_image(&fp));
            let mut st = vec![(idx, vec![0usize, idx])];
            drain_deps(&mut images, &mut by_path, &mut done, &mut st, host_names);
        }
    }
    let mut base = GUEST_BASE;
    let rt_dir = realpath(&guestrt());
    for img in images.iter_mut() {
        img.runtime = dirname(&img.path) == rt_dir
            && runtime_load(img.id()).is_some();
        img.load = if img.runtime {
            runtime_load(img.id()).unwrap()
        } else {
            base
        };
        img.slide = img.load.wrapping_sub(img.vm_base);
        img.exports = export_trie(img);
        let (rb, bd) = fixups(img);
        img.rebases = rb;
        img.binds = bd;
        let lc_starts: Vec<u64> = if img.fstarts_lc.is_some() {
            function_starts(img)
        } else {
            Vec::new()
        };
        let mut fs: HashSet<u64> = lc_starts.iter().copied().collect();
        if !img.runtime && lc_starts.is_empty() {
            for a in fallback_function_starts(img) {
                fs.insert(a);
            }
        }
        for a in objc_stub_starts(img) {
            fs.insert(a);
        }
        let mut fv: Vec<u64> = fs.into_iter().collect();
        fv.sort();
        img.fstarts = fv;
        if !img.runtime {
            base = (base + img.vm_size + IMAGE_ALIGN - 1) / IMAGE_ALIGN * IMAGE_ALIGN + IMAGE_ALIGN;
        }
    }
    let min_rt = [0x400000000u64, 0x410000000, 0x420000000]
        .iter()
        .copied()
        .min()
        .unwrap();
    if base > min_rt {
        panic!("guest images reach the fixed runtime bases at 0x{:x}", base);
    }
    images
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Resolution {
    Guest { addr: u64, weak: bool },
    Host { lib: String, name: String },
}
impl Resolution {
    pub fn weak(&self) -> bool {
        match self {
            Resolution::Guest { weak, .. } => *weak,
            Resolution::Host { .. } => false,
        }
    }
    pub fn kind(&self) -> &'static str {
        match self {
            Resolution::Guest { .. } => "guest",
            Resolution::Host { .. } => "host",
        }
    }
}

pub fn find_export(
    images: &[Image],
    j: usize,
    name: &str,
    shallow: bool,
    depth: usize,
) -> Option<Resolution> {
    if depth > 16 {
        panic!("re-export cycle for {}", name);
    }
    let img = &images[j];
    if let Some(e) = img.exports.get(name) {
        if e.kind == "reexport" {
            return lookup_dep(
                images,
                &img.resolved[(e.value as usize) - 1],
                &e.other,
                shallow && e.other == name,
                depth + 1,
            );
        }
        if e.kind == "resolver" {
            panic!("stub-and-resolver export {}", name);
        }
        let addr = if e.kind == "absolute" {
            e.value
        } else {
            img.load.wrapping_add(e.value)
        };
        return Some(Resolution::Guest {
            addr,
            weak: e.weak,
        });
    }
    if shallow {
        return None;
    }
    for (dep, (_n, kind)) in img.resolved.iter().zip(img.deps.iter()) {
        if kind == "reexport" {
            if let Some(r) = lookup_dep(images, dep, name, false, depth + 1) {
                return Some(r);
            }
        }
    }
    None
}

pub fn lookup_dep(
    images: &[Image],
    dep: &Resolved,
    name: &str,
    shallow: bool,
    depth: usize,
) -> Option<Resolution> {
    if let Resolved::Guest(idx) = dep {
        return find_export(images, *idx, name, shallow, depth);
    }
    if let Resolved::Host(lib) = dep {
        if lib == LIBSYSTEM {
            if let Some(j) = images
                .iter()
                .position(|img| img.runtime && img.id() == LIBUNWIND)
            {
                if let Some(r) = find_export(images, j, name, true, 0) {
                    return Some(r);
                }
            }
        }
        return Some(Resolution::Host {
            lib: lib.clone(),
            name: name.to_string(),
        });
    }
    None
}

pub fn weak_lookup(images: &[Image], name: &str) -> Resolution {
    let mut found: Vec<Resolution> = Vec::new();
    for j in 0..images.len() {
        if images[j].flags & MH_WEAK_DEFINES != 0 {
            if let Some(r) = find_export(images, j, name, true, 0) {
                found.push(r);
            }
        }
    }
    if found.is_empty() {
        return Resolution::Host {
            lib: String::new(),
            name: name.to_string(),
        };
    }
    for r in &found {
        if !r.weak() {
            return r.clone();
        }
    }
    found[0].clone()
}

pub fn resolve_bind(images: &[Image], i: usize, ordv: i32, name: &str) -> Option<Resolution> {
    if ordv > 0 {
        return lookup_dep(
            images,
            &images[i].resolved[(ordv - 1) as usize],
            name,
            false,
            0,
        );
    }
    if ordv == 0 {
        return find_export(images, i, name, false, 0);
    }
    if ordv == -1 {
        return find_export(images, 0, name, false, 0);
    }
    if ordv == BIND_FLAT {
        for j in 0..images.len() {
            if let Some(r) = find_export(images, j, name, true, 0) {
                return Some(r);
            }
        }
        return Some(Resolution::Host {
            lib: String::new(),
            name: name.to_string(),
        });
    }
    if ordv == BIND_WEAK {
        return Some(weak_lookup(images, name));
    }
    panic!(
        "{}: unknown library ordinal {} binding {}",
        images[i].path, ordv, name
    );
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IKey {
    Guest(u64),
    Host(String),
}
pub fn ikey(r: &Resolution) -> IKey {
    match r {
        Resolution::Guest { addr, .. } => IKey::Guest(*addr),
        Resolution::Host { name, .. } => IKey::Host(name.clone()),
    }
}

pub fn sections_of(img: &Image, stype: u32) -> Vec<&Sect> {
    img.sects
        .iter()
        .filter(|s| s.flags & 0xFF == stype)
        .collect()
}

pub fn interposes(images: &[Image]) -> (HashMap<IKey, Resolution>, HashMap<(usize, IKey), Resolution>) {
    let mut generic: HashMap<IKey, Resolution> = HashMap::new();
    let mut specific: HashMap<(usize, IKey), Resolution> = HashMap::new();
    for (j, img) in images.iter().enumerate() {
        if img.filetype != MH_DYLIB {
            continue;
        }
        let rb: HashMap<u64, u64> = img.rebases.iter().copied().collect();
        let bd: HashMap<u64, (i32, String)> = img
            .binds
            .iter()
            .map(|(a, o, n, _w, _ad)| (*a, (*o, n.clone())))
            .collect();
        let tuples: Vec<&Sect> = img
            .sects
            .iter()
            .filter(|s| {
                s.flags & 0xFF == S_INTERPOSING
                    || (s.name == "__interpose" && s.seg.starts_with("__DATA"))
            })
            .collect();
        for s in tuples {
            let mut t = s.addr;
            while t < s.addr + s.size {
                let orig = if rb.contains_key(&t) && bd.contains_key(&(t + 8)) {
                    let (o, n) = &bd[&(t + 8)];
                    resolve_bind(images, j, *o, n)
                } else {
                    None
                };
                if let Some(orig) = orig {
                    let k = ikey(&orig);
                    let prev = generic.get(&k).cloned();
                    generic.insert(
                        k.clone(),
                        Resolution::Guest {
                            addr: rb[&t] - img.vm_base + img.load,
                            weak: false,
                        },
                    );
                    specific.insert((j, k), prev.unwrap_or(orig));
                }
                t += 16;
            }
        }
    }
    (generic, specific)
}

#[derive(Clone, Debug)]
pub struct HostBind {
    pub addr: u64,
    pub lib: String,
    pub name: String,
    pub addend: i64,
    pub weak: bool,
}

fn py_res_str(r: &Resolution) -> String {
    match r {
        Resolution::Guest { addr, weak } => format!(
            "('guest', {}, {})",
            addr,
            if *weak { "True" } else { "False" }
        ),
        Resolution::Host { lib, name } => format!(
            "('host', ({}, {}), False)",
            py_str(lib),
            py_str(name)
        ),
    }
}
fn py_ikey_str(k: &IKey) -> String {
    match k {
        IKey::Guest(addr) => format!("('guest', {})", addr),
        IKey::Host(name) => format!("('host', {})", py_str(name)),
    }
}
fn py_str(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}
fn py_list_str(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|s| py_str(s))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

pub fn link(
    images: &mut Vec<Image>,
) -> (Vec<Vec<u8>>, Vec<HostBind>, Vec<String>) {
    let (generic, specific) = interposes(images);
    let mut flats: Vec<Vec<u8>> = Vec::new();
    let mut host_binds: Vec<HostBind> = Vec::new();
    let mut report: Vec<String> = Vec::new();
    for i in 0..images.len() {
        let mut flat = vec![0u8; images[i].vm_size as usize];
        for seg in &images[i].segs {
            let dst = (seg.vmaddr - images[i].vm_base) as usize;
            let src = seg.fileoff as usize;
            let n = seg.filesize as usize;
            flat[dst..dst + n].copy_from_slice(&images[i].data[src..src + n]);
        }
        let slide = images[i].slide;
        for (a, tgt) in &images[i].rebases {
            let v = tgt.wrapping_add(slide);
            let p = (*a - images[i].vm_base) as usize;
            flat[p..p + 8].copy_from_slice(&v.to_le_bytes());
        }
        // final: preserve insertion order with replacement (Python dict semantics)
        let mut final_order: Vec<u64> = Vec::new();
        let mut final_pos: HashMap<u64, usize> = HashMap::new();
        let mut final_vals: Vec<(Option<Resolution>, String, i64, bool)> = Vec::new();
        for (a, ordv, name, weak, add) in &images[i].binds {
            let r0 = resolve_bind(images, i, *ordv, name);
            let r = r0.map(|x| {
                let k = ikey(&x);
                if let Some(v) = specific.get(&(i, k.clone())) {
                    v.clone()
                } else if let Some(v) = generic.get(&k) {
                    v.clone()
                } else {
                    x
                }
            });
            if r.is_none() && !*weak {
                panic!(
                    "{}: symbol {} (ordinal {}) not found",
                    basename(&images[i].path),
                    name,
                    ordv
                );
            }
            if let Some(&pos) = final_pos.get(a) {
                final_vals[pos] = (r, name.clone(), *add, *weak);
            } else {
                final_pos.insert(*a, final_order.len());
                final_order.push(*a);
                final_vals.push((r, name.clone(), *add, *weak));
            }
        }
        let mut gbinds: HashMap<u64, u64> = HashMap::new();
        for (a, (r, _name, add, _weak)) in final_order.iter().zip(final_vals.iter()) {
            if let Some(Resolution::Guest { addr, .. }) = r {
                gbinds.insert(*a, addr.wrapping_add(*add as u64));
            }
        }
        for (a, (r, _name, add, weak)) in final_order.iter().zip(final_vals.iter()) {
            let p = (*a - images[i].vm_base) as usize;
            match r {
                None => {
                    flat[p..p + 8].copy_from_slice(&0u64.to_le_bytes());
                }
                Some(Resolution::Guest { addr, .. }) => {
                    let v = addr.wrapping_add(*add as u64);
                    flat[p..p + 8].copy_from_slice(&v.to_le_bytes());
                }
                Some(Resolution::Host { lib, name }) => {
                    host_binds.push(HostBind {
                        addr: *a - images[i].vm_base + images[i].load,
                        lib: lib.clone(),
                        name: name.clone(),
                        addend: *add,
                        weak: *weak,
                    });
                }
            }
        }
        let host_count = host_binds
            .iter()
            .filter(|b| b.addr >= images[i].load && b.addr < images[i].load + images[i].vm_size)
            .count();
        let deps_str: Vec<String> = images[i]
            .resolved
            .iter()
            .map(|d| match d {
                Resolved::Guest(idx) => format!("guest:{}", basename(&images[*idx].path)),
                Resolved::Host(n) => format!("host:{}", basename(n)),
                Resolved::Missing(n) => format!("missing:{}", basename(n)),
            })
            .collect();
        report.push(format!(
            "{} @0x{:x}: {} rebases, {} binds ({} host), {} exports, deps {}",
            basename(&images[i].path),
            images[i].load,
            images[i].rebases.len(),
            images[i].binds.len(),
            host_count,
            images[i].exports.len(),
            py_list_str(&deps_str)
        ));
        images[i].gbinds = gbinds;
        flats.push(flat);
    }
    for (orig, rep) in generic.iter() {
        report.push(format!(
            "interpose: {} replaces {} for every image but its interposers",
            py_res_str(rep),
            py_ikey_str(orig)
        ));
    }
    (flats, host_binds, report)
}

pub fn bottom_up(
    images: &[Image],
    root: usize,
    seen: &HashSet<usize>,
) -> (Vec<usize>, Vec<usize>, HashSet<usize>) {
    if seen.contains(&root) {
        return (Vec::new(), Vec::new(), seen.clone());
    }
    let mut visited: HashSet<usize> = seen.clone();
    visited.insert(root);
    let mut order = Vec::new();
    let mut dangling = Vec::new();
    let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
    while let Some((i, k)) = stack.pop() {
        let deps: Vec<(usize, String)> = images[i]
            .resolved
            .iter()
            .zip(images[i].deps.iter())
            .filter_map(|(r, (_n, kind))| match r {
                Resolved::Guest(idx) => Some((*idx, kind.clone())),
                _ => None,
            })
            .collect();
        if k == deps.len() {
            order.push(i);
            continue;
        }
        stack.push((i, k + 1));
        let (child, kind) = &deps[k];
        if kind == "upward" {
            if !dangling.contains(child) {
                dangling.push(*child);
            }
        } else if !visited.contains(child) {
            visited.insert(*child);
            stack.push((*child, 0));
        }
    }
    (order, dangling, visited)
}

pub fn init_order(images: &[Image]) -> Vec<usize> {
    let (mut order, dangling, mut seen) = bottom_up(images, 0, &HashSet::new());
    let mut extra = Vec::new();
    for d in dangling {
        let (o, x, s2) = bottom_up(images, d, &seen);
        order.extend(o);
        seen = s2;
        for e in x {
            if !extra.contains(&e) {
                extra.push(e);
            }
        }
    }
    for d in extra {
        let (o, _x, s2) = bottom_up(images, d, &seen);
        order.extend(o);
        seen = s2;
    }
    order
}

pub fn initializers(img: &Image, flat: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    if let Some(r) = img.routines {
        out.push(img.load + r - img.vm_base);
    }
    for s in &img.sects {
        let o = (s.addr - img.vm_base) as usize;
        if s.flags & 0xFF == S_MOD_INIT_FUNC_POINTERS {
            for k in 0..(s.size / 8) as usize {
                out.push(rd_u64(flat, o + 8 * k));
            }
        } else if s.flags & 0xFF == S_INIT_FUNC_OFFSETS {
            for k in 0..(s.size / 4) as usize {
                out.push(img.load + rd_u32(flat, o + 4 * k) as u64);
            }
        }
    }
    out
}

pub fn tlv_info(img: &Image) -> Option<(u64, i64, i64, Vec<u64>, u64)> {
    let regs = sections_of(img, S_THREAD_LOCAL_REGULAR);
    let zf = sections_of(img, S_THREAD_LOCAL_ZEROFILL);
    let mut descs = Vec::new();
    for s in sections_of(img, S_THREAD_LOCAL_VARIABLES) {
        for k in 0..(s.size / 24) {
            descs.push(img.load + s.addr - img.vm_base + 24 * k);
        }
    }
    if descs.is_empty() {
        return None;
    }
    let mut tsects: Vec<&Sect> = regs.clone();
    tsects.extend(zf.iter().copied());
    let start = tsects.iter().map(|s| s.addr).min().unwrap_or(0);
    let init = if regs.is_empty() {
        0
    } else {
        regs.iter().map(|s| s.addr + s.size).max().unwrap() as i64 - start as i64
    };
    let total = if tsects.is_empty() {
        0
    } else {
        tsects.iter().map(|s| s.addr + s.size).max().unwrap() as i64 - start as i64
    };
    let mut align: u64 = 16;
    for s in &tsects {
        if let Some(a) = img.sect_align.get(&(s.seg.clone(), s.name.clone())) {
            align = align.max(*a);
        }
    }
    Some((img.load + start - img.vm_base, init, total, descs, align))
}

pub fn stub_gots(img: &Image) -> HashMap<u64, u64> {
    let mut out = HashMap::new();
    for s in sections_of(img, S_SYMBOL_STUBS) {
        let step = if s.r2 != 0 {
            s.r2 as u64
        } else {
            macho::STUB_SIZE as u64
        };
        let mut a = s.addr;
        while a < s.addr + s.size {
            let start = (s.off as u64 + a - s.addr) as usize;
            let end = start + step as usize;
            let ins = a64::disasm(&img.data[start..end], a);
            if ins.len() < 3 || ins[0].mnemonic != "adrp" || ins[1].mnemonic != "ldr" || ins[2].mnemonic != "br" {
                let ms: Vec<&str> = ins.iter().take(3).map(|i| i.mnemonic.as_str()).collect();
                panic!("stub shape at 0x{:x}: {:?}", a, ms);
            }
            let v = (ins[0].operands[1].imm + ins[1].operands[1].mem.disp) as u64;
            out.insert(a, v);
            a += step;
        }
    }
    out
}

pub fn section(img: &Image, seg: &str, name: &str) -> Option<(u64, u64, u32)> {
    img.sects
        .iter()
        .find(|s| s.seg == seg && s.name == name)
        .map(|s| (s.addr, s.size, s.off))
}

pub fn objc_stub_starts(img: &Image) -> Vec<u64> {
    let s = match section(img, "__TEXT", "__objc_stubs") {
        Some(x) => x,
        None => return Vec::new(),
    };
    let (addr, size, off) = s;
    let mut out = Vec::new();
    for i in 0..(size / 4) as usize {
        let w = rd_u32(&img.data, off as usize + 4 * i);
        if w & 0x9F00001F == 0x90000001 {
            out.push(addr + 4 * i as u64);
        }
    }
    out
}

pub fn objc_info(images: &[Image]) -> Vec<Vec<(u64, u64)>> {
    images
        .iter()
        .map(|img| {
            OBJC_SECTS
                .iter()
                .map(|n| {
                    let found = img
                        .sects
                        .iter()
                        .find(|s| s.name == *n && s.seg.starts_with("__DATA"));
                    match found {
                        Some(s) => (img.load + s.addr - img.vm_base, s.size / 8),
                        None => (0, 0),
                    }
                })
                .collect()
        })
        .collect()
}

pub fn read_enc(b: &[u8], i: usize, enc: u8, here: u64) -> (u64, usize) {
    let fmt = enc & 0x0F;
    let app = enc & 0x70;
    let (v, j): (u64, usize) = if fmt == 0x1 {
        let (v, j) = macho::uleb(b, i).expect("uleb");
        (v, j)
    } else if fmt == 0x9 {
        let (v, j) = sleb(b, i);
        (v as u64, j)
    } else {
        match fmt {
            0x0 | 0x4 => (rd_u64(b, i), i + 8),
            0x2 => (rd_u16(b, i) as u64, i + 2),
            0x3 => (rd_u32(b, i) as u64, i + 4),
            0xA => (rd_i32(b, i) as i16 as i64 as u64, i + 2),
            0xB => (rd_i32(b, i) as i64 as u64, i + 4),
            0xC => (rd_i64(b, i) as u64, i + 8),
            _ => panic!("DW_EH_PE format 0x{:x}", fmt),
        }
    };
    let v = if app == 0x10 {
        v.wrapping_add(here)
    } else if app != 0 {
        panic!("DW_EH_PE application 0x{:x}", app);
    } else {
        v
    };
    (v & MASK64, j)
}

pub fn eh_frame_function_ranges(img: &Image) -> Vec<(u64, u64)> {
    let (addr, size, off) = match section(img, "__TEXT", "__eh_frame") {
        Some(x) => x,
        None => return Vec::new(),
    };
    let b = &img.data[off as usize..off as usize + size as usize];
    let size = size as usize;
    let mut i = 0usize;
    let mut cies: HashMap<usize, u8> = HashMap::new();
    let mut out = Vec::new();
    while i + 4 <= size {
        let ln = rd_u32(b, i) as usize;
        if ln == 0 {
            break;
        }
        if ln == 0xFFFFFFFF {
            panic!("64-bit DWARF eh_frame record");
        }
        let start = i + 4;
        let end = i + 4 + ln;
        if end > size {
            break;
        }
        let cid = rd_u32(b, start) as usize;
        if cid == 0 {
            let mut j = start + 5;
            let aug = cstr(b, j);
            j += aug.len() + 1;
            let (_, nj) = macho::uleb(b, j).expect("uleb");
            j = nj;
            let (_, nj) = sleb(b, j);
            j = nj;
            if b[start + 4] == 1 {
                j += 1;
            } else {
                let (_, nj) = macho::uleb(b, j).expect("uleb");
                j = nj;
            }
            let mut fde_enc = 0u8;
            if aug.starts_with('z') {
                let (_alen, nj) = macho::uleb(b, j).expect("uleb");
                j = nj;
                for ch in aug[1..].chars() {
                    if ch == 'P' {
                        let (_, nj) = read_enc(b, j + 1, b[j] & 0x7F, addr + (j + 1) as u64);
                        j = nj;
                    } else if ch == 'L' {
                        j += 1;
                    } else if ch == 'R' {
                        fde_enc = b[j];
                        j += 1;
                    } else if ch != 'S' {
                        break;
                    }
                }
            }
            cies.insert(i, fde_enc);
        } else if let Some(&fde_enc) = cies.get(&(start - cid)) {
            let (pc, j) = read_enc(b, start + 4, fde_enc, addr + (start + 4) as u64);
            let (len, _j) = read_enc(b, j, fde_enc & 0x0F, 0);
            out.push((pc, pc.wrapping_add(len)));
        }
        i = end;
    }
    out
}

pub fn fallback_function_starts(img: &Image) -> Vec<u64> {
    let code = code_sections(img);
    let in_code = |a: u64| code.iter().any(|(addr, size, _)| *addr <= a && a < *addr + *size);
    let fde = eh_frame_function_ranges(img);
    let in_fde_interior = |a: u64| fde.iter().any(|(s, e)| *s < a && a < *e);
    let mut out: HashSet<u64> = HashSet::new();
    for (s, _e) in &fde {
        out.insert(*s);
    }
    let mut add = |a: u64, out: &mut HashSet<u64>| {
        if a % 4 == 0 && in_code(a) && !in_fde_interior(a) {
            out.insert(a);
        }
    };
    for a in crate::gdyld::relative_imps(img) {
        add(a, &mut out);
    }
    for (_site, tgt) in &img.rebases {
        add(*tgt, &mut out);
    }
    for e in img.exports.values() {
        if e.kind == "regular" {
            add(img.vm_base.wrapping_add(e.value), &mut out);
        }
    }
    if let Some(off) = img.main_off {
        add(img.vm_base.wrapping_add(off), &mut out);
    }
    for (addr, size, off) in &code {
        let n = (*size / 4) as usize;
        for i in 0..n {
            let pc = *addr + 4 * i as u64;
            let w = rd_u32(&img.data, *off as usize + 4 * i);
            if w & 0xFC000000 == 0x94000000 {
                let imm = w & 0x03FFFFFF;
                let simm = if imm & 0x02000000 != 0 {
                    imm as i64 - 0x04000000
                } else {
                    imm as i64
                };
                add(pc.wrapping_add((simm * 4) as i64 as u64), &mut out);
            }
        }
        let start = *off as usize;
        let end = start + *size as usize;
        if end <= img.data.len() {
            for (t, _e) in crate::recompile_cf::code_refs_adrp(*addr, &img.data[start..end]) {
                add(t, &mut out);
            }
        }
    }
    let meta_sects = [
        "__const",
        "__constg_swiftt",
        "__constg_objc",
        "__swift5_typeref",
        "__swift5_entry",
        "__swift5_types",
        "__swift5_proto",
        "__swift5_protos",
        "__objc_const",
        "__objc_data",
        "__data",
    ];
    let noreturn_stubs = crate::gdyld::noreturn_stubs(img);
    for s in &img.sects {
        if !meta_sects.contains(&s.name.as_str()) || s.size < 4 {
            continue;
        }
        let off = s.off as usize;
        let end = off + s.size as usize;
        if end > img.data.len() {
            continue;
        }
        let step = if s.name == "__swift5_typeref" { 1 } else { 4 };
        let mut i = off;
        while i + 4 <= end {
            let delta = rd_i32(&img.data, i) as i64;
            let field = s.addr.wrapping_add((i - off) as u64);
            let tgt = field.wrapping_add(delta as u64);
            // A metadata offset that lands right after a returning call is a continuation inside
            // that function, not a function entry; splitting there would drop the fallthrough path.
            let mut continuation = false;
            if tgt % 4 == 0 && in_code(tgt) && !in_fde_interior(tgt) && tgt >= 4 && in_code(tgt - 4) {
                let pi = vm_index(img, tgt - 4);
                if pi + 4 <= img.data.len() {
                    let pw = rd_u32(&img.data, pi);
                    if pw & 0xFC000000 == 0x94000000 {
                        let imm = pw & 0x03FFFFFF;
                        let simm = if imm & 0x02000000 != 0 {
                            imm as i64 - 0x04000000
                        } else {
                            imm as i64
                        };
                        let bt = (tgt - 4).wrapping_add((simm * 4) as i64 as u64);
                        if !noreturn_stubs.contains(&bt) {
                            continuation = true;
                        }
                    }
                }
            }
            if !continuation {
                add(tgt, &mut out);
            }
            i += step;
        }
    }
    let mut v: Vec<u64> = out.into_iter().filter(|a| a % 4 == 0 && in_code(*a)).collect();
    v.sort();
    v.dedup();
    v
}

pub fn eh_frame_lsdas(img: &Image) -> HashMap<u64, u64> {
    let (addr, size, off) = match section(img, "__TEXT", "__eh_frame") {
        Some(x) => x,
        None => return HashMap::new(),
    };
    let b = &img.data[off as usize..off as usize + size as usize];
    let size = size as usize;
    let mut i = 0usize;
    let mut cies: HashMap<usize, (u8, Option<u8>, String)> = HashMap::new();
    let mut out = HashMap::new();
    while i + 4 <= size {
        let ln = rd_u32(b, i) as usize;
        if ln == 0 {
            break;
        }
        if ln == 0xFFFFFFFF {
            panic!("64-bit DWARF eh_frame record");
        }
        let start = i + 4;
        let end = i + 4 + ln;
        let cid = rd_u32(b, start) as usize;
        if cid == 0 {
            let mut j = start + 5;
            let aug = cstr(b, j);
            j += aug.len() + 1;
            let (_, nj) = macho::uleb(b, j).expect("uleb");
            j = nj;
            let (_, nj) = sleb(b, j);
            j = nj;
            if b[start + 4] == 1 {
                j += 1;
            } else {
                let (_, nj) = macho::uleb(b, j).expect("uleb");
                j = nj;
            }
            let mut fde_enc = 0u8;
            let mut lsda_enc: Option<u8> = None;
            if aug.starts_with('z') {
                let (_alen, nj) = macho::uleb(b, j).expect("uleb");
                j = nj;
                for ch in aug[1..].chars() {
                    if ch == 'P' {
                        let (_, nj) = read_enc(b, j + 1, b[j] & 0x7F, addr + (j + 1) as u64);
                        j = nj;
                    } else if ch == 'L' {
                        lsda_enc = Some(b[j]);
                        j += 1;
                    } else if ch == 'R' {
                        fde_enc = b[j];
                        j += 1;
                    } else if ch != 'S' {
                        break;
                    }
                }
            }
            cies.insert(i, (fde_enc, lsda_enc, aug));
        } else {
            let (fde_enc, lsda_enc, aug) = cies
                .get(&(start - cid))
                .cloned()
                .expect("missing CIE");
            let (pc, j) = read_enc(b, start + 4, fde_enc, addr + (start + 4) as u64);
            let (_r2, j) = read_enc(b, j, fde_enc & 0x0F, addr + j as u64);
            let mut j = j;
            if aug.starts_with('z') && lsda_enc.is_some() && lsda_enc != Some(0xFF) {
                let (alen, nj) = macho::uleb(b, j).expect("uleb");
                j = nj;
                let lsda = if alen != 0 {
                    read_enc(b, j, lsda_enc.unwrap(), addr + j as u64).0
                } else {
                    0
                };
                if lsda != 0 {
                    out.insert(pc, lsda);
                }
            }
        }
        i = end;
    }
    out
}

pub fn unwind_info_lsdas(img: &Image) -> HashMap<u64, u64> {
    let (addr, size, off) = match section(img, "__TEXT", "__unwind_info") {
        Some(x) => x,
        None => return HashMap::new(),
    };
    let _ = addr;
    let b = &img.data[off as usize..off as usize + size as usize];
    let idx_off = rd_u32(b, 20) as usize;
    let idx_cnt = rd_u32(b, 24) as usize;
    if idx_cnt < 2 {
        return HashMap::new();
    }
    let first = rd_u32(b, idx_off + 8) as usize;
    let last = rd_u32(b, idx_off + 12 * (idx_cnt - 1) + 8) as usize;
    let mut out = HashMap::new();
    let mut o = first;
    while o < last {
        let f = rd_u32(b, o) as u64;
        let l = rd_u32(b, o + 4) as u64;
        out.insert(img.vm_base + f, img.vm_base + l);
        o += 8;
    }
    out
}

pub fn vm_bytes_index(img: &Image, a: u64) -> usize {
    let seg = img
        .segs
        .iter()
        .find(|s| s.vmaddr <= a && a < s.vmaddr + s.filesize)
        .expect("vm_bytes");
    (seg.fileoff + a - seg.vmaddr) as usize
}

pub fn landing_pads(img: &Image, lsda: u64, fstart: u64) -> Vec<u64> {
    let b = &img.data;
    let mut i = vm_bytes_index(img, lsda);
    let i0 = i;
    let lp_enc = b[i];
    i += 1;
    let mut lp_start = fstart;
    if lp_enc != 0xFF {
        let (v, ni) = read_enc(b, i, lp_enc, lsda + (i - i0) as u64);
        lp_start = v;
        i = ni;
    }
    let tt_enc = b[i];
    i += 1;
    if tt_enc != 0xFF {
        let (_, ni) = macho::uleb(b, i).expect("uleb");
        i = ni;
    }
    let cs_enc = b[i];
    i += 1;
    let (cs_len, ni) = macho::uleb(b, i).expect("uleb");
    i = ni;
    let end = i + cs_len as usize;
    let mut pads: HashSet<u64> = HashSet::new();
    while i < end {
        let (_, ni) = read_enc(b, i, cs_enc, lsda + (i - i0) as u64);
        i = ni;
        let (_, ni) = read_enc(b, i, cs_enc, lsda + (i - i0) as u64);
        i = ni;
        let (lp, ni) = read_enc(b, i, cs_enc, lsda + (i - i0) as u64);
        i = ni;
        let (_, ni) = macho::uleb(b, i).expect("uleb");
        i = ni;
        if lp != 0 {
            pads.insert(lp_start + lp);
        }
    }
    let mut v: Vec<u64> = pads.into_iter().collect();
    v.sort();
    v
}

pub fn function_bounds(img: &Image) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for (addr, size, _off) in code_sections(img) {
        let mut starts: Vec<u64> = img
            .fstarts
            .iter()
            .copied()
            .filter(|a| *a >= addr && *a < addr + size)
            .collect();
        starts.sort();
        for k in 0..starts.len() {
            let end = if k + 1 < starts.len() {
                starts[k + 1]
            } else {
                addr + size
            };
            out.push((starts[k], end));
        }
    }
    out.sort();
    out
}

pub fn eh_resume_points(img: &Image, bounds: &[(u64, u64)]) -> HashMap<u64, Vec<u64>> {
    let mut out: HashMap<u64, Vec<u64>> = HashMap::new();
    let starts: Vec<u64> = bounds.iter().map(|b| b.0).collect();
    let mut merged: HashMap<u64, u64> = eh_frame_lsdas(img);
    for (k, v) in unwind_info_lsdas(img) {
        merged.insert(k, v);
    }
    let mut items: Vec<(u64, u64)> = merged.into_iter().collect();
    items.sort();
    for (fn_, lsda) in items {
        let k: i64 = match starts.binary_search(&fn_) {
            Ok(i) => i as i64,
            Err(i) => i as i64 - 1,
        };
        if k < 0 || fn_ >= bounds[k as usize].1 {
            panic!(
                "{}: LSDA for 0x{:x} outside every function",
                basename(&img.path),
                fn_
            );
        }
        let (lo, hi) = bounds[k as usize];
        let pads = landing_pads(img, lsda, fn_);
        if pads.iter().any(|p| *p < lo || *p >= hi) {
            panic!(
                "{}: landing pad of 0x{:x} outside its function [0x{:x},0x{:x}): {:?}",
                basename(&img.path),
                fn_,
                lo,
                hi,
                pads
            );
        }
        let e = out.entry(lo).or_default();
        e.extend(pads);
        e.sort();
        e.dedup();
    }
    out
}

pub fn vm_index(img: &Image, a: u64) -> usize {
    vm_bytes_index(img, a)
}
