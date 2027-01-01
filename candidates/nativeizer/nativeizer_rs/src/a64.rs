// AArch64 disassembler binding to the same libcapstone 5.0.7 the Python translator uses.
// Uses dlopen directly so the exact capstone version/layout (including arm64 post_index and svcr)
// matches the Python binding. Exposes Python-capstone-shaped Insn/Operand values.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::sync::OnceLock;

pub const CS_ARCH_ARM64: u32 = 1;
pub const CS_MODE_ARM: u32 = 0;
pub const CS_OPT_DETAIL: i32 = 2;
pub const CS_OPT_SKIPDATA: i32 = 5;
pub const CS_OPT_ON: usize = 3;

pub const OP_INVALID: u32 = 0;
pub const OP_REG: u32 = 1;
pub const OP_IMM: u32 = 2;
pub const OP_MEM: u32 = 3;
pub const OP_FP: u32 = 4;

// capstone 5.0.7 arm64 shifter/extender constants
pub const SFT_INVALID: u32 = 0;
pub const SFT_LSL: u32 = 1;
pub const SFT_MSL: u32 = 2;
pub const SFT_LSR: u32 = 3;
pub const SFT_ASR: u32 = 4;
pub const SFT_ROR: u32 = 5;
pub const EXT_INVALID: u32 = 0;
pub const EXT_UXTB: u32 = 1;
pub const EXT_UXTH: u32 = 2;
pub const EXT_UXTW: u32 = 3;
pub const EXT_UXTX: u32 = 4;
pub const EXT_SXTB: u32 = 5;
pub const EXT_SXTH: u32 = 6;
pub const EXT_SXTW: u32 = 7;
pub const EXT_SXTX: u32 = 8;

// VAS enum -> (count, esize)
pub fn vas_parts(vas: u32) -> Option<(u32, u32)> {
    Some(match vas {
        1 => (16, 8),  // 16B
        2 => (8, 8),   // 8B
        3 => (4, 8),   // 4B
        4 => (1, 8),   // 1B
        5 => (8, 16),  // 8H
        6 => (4, 16),  // 4H
        7 => (2, 16),  // 2H
        8 => (1, 16),  // 1H
        9 => (4, 32),  // 4S
        10 => (2, 32), // 2S
        11 => (1, 32), // 1S
        12 => (2, 64), // 2D
        13 => (1, 64), // 1D
        14 => (1, 128),// 1Q
        _ => return None,
    })
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CsArm64OpValue {
    _data: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CsArm64Op {
    vector_index: i32,
    vas: u32,
    shift_type: u32,
    shift_value: u32,
    ext: u32,
    op_type: u32,
    svcr: u32,
    _pad0: u32,
    value: CsArm64OpValue,
    access: u8,
    _pad1: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CsArm64 {
    cc: u32,
    update_flags: bool,
    writeback: bool,
    post_index: bool,
    op_count: u8,
    operands: [CsArm64Op; 8],
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct CsArch {
    _data: [u8; 1768],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CsDetail {
    regs_read: [u16; 20],
    regs_read_count: u8,
    regs_write: [u16; 20],
    regs_write_count: u8,
    groups: [u8; 8],
    groups_count: u8,
    writeback: bool,
    arch: CsArch,
}

#[repr(C)]
struct CsInsn {
    id: u32,
    address: u64,
    size: u16,
    bytes: [u8; 24],
    mnemonic: [u8; 32],
    op_str: [u8; 160],
    detail: *const CsDetail,
}

type FnOpen = unsafe extern "C" fn(u32, u32, *mut usize) -> i32;
type FnOption = unsafe extern "C" fn(usize, i32, usize) -> i32;
type FnDisasm = unsafe extern "C" fn(usize, *const u8, usize, u64, usize, *mut *mut CsInsn) -> usize;
type FnFree = unsafe extern "C" fn(*mut CsInsn, usize);
type FnClose = unsafe extern "C" fn(*mut usize) -> i32;
type FnRegName = unsafe extern "C" fn(usize, u32) -> *const libc::c_char;
type FnRegsAccess =
    unsafe extern "C" fn(usize, *const CsInsn, *mut u16, *mut u8, *mut u16, *mut u8) -> i32;

struct CapLib {
    _dl: *mut libc::c_void,
    open: FnOpen,
    option: FnOption,
    disasm: FnDisasm,
    free: FnFree,
    reg_name: FnRegName,
    regs_access: FnRegsAccess,
    _close: FnClose,
}
unsafe impl Send for CapLib {}
unsafe impl Sync for CapLib {}

static CAPLIB: OnceLock<CapLib> = OnceLock::new();

fn find_capstone_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("GDYLD_LIBCAPSTONE") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let nativeizer = manifest.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let mut bases: Vec<PathBuf> = vec![nativeizer.clone(), PathBuf::from(".")];
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent().map(|p| p.to_path_buf());
        for _ in 0..6 {
            if let Some(c) = cur {
                bases.push(c.clone());
                cur = c.parent().map(|p| p.to_path_buf());
            }
        }
    }
    for base in bases {
        for rel in [
            "sbtenv/lib/python3.9/site-packages/capstone/lib/libcapstone.dylib",
            "sbtenv/lib/python3.10/site-packages/capstone/lib/libcapstone.dylib",
            "sbtenv/lib/python3.11/site-packages/capstone/lib/libcapstone.dylib",
            "sbtenv/lib/python3.12/site-packages/capstone/lib/libcapstone.dylib",
            "sbtenv/lib/python3.13/site-packages/capstone/lib/libcapstone.dylib",
            "candidates/nativeizer/sbtenv/lib/python3.9/site-packages/capstone/lib/libcapstone.dylib",
            "sbtenv/lib//site-packages/capstone/lib/libcapstone.dylib",
        ] {
            let p = base.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
        // scan sbtenv/lib for python*/site-packages/capstone/lib/libcapstone.dylib
        let libdir = base.join("sbtenv").join("lib");
        if let Ok(rd) = std::fs::read_dir(&libdir) {
            for e in rd.flatten() {
                let p = e
                    .path()
                    .join("site-packages/capstone/lib/libcapstone.dylib");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        // maybe base itself is python* dir
        if base.join("site-packages/capstone/lib/libcapstone.dylib").is_file() {
            return Some(base.join("site-packages/capstone/lib/libcapstone.dylib"));
        }
    }
    for p in [
        "/opt/homebrew/lib/libcapstone.dylib",
        "/usr/local/lib/libcapstone.dylib",
    ] {
        if std::path::Path::new(p).is_file() {
            return Some(PathBuf::from(p));
        }
    }
    None
}

fn caplib() -> &'static CapLib {
    CAPLIB.get_or_init(|| unsafe {
        let path = find_capstone_path().expect(
            "libcapstone.dylib not found (set GDYLD_LIBCAPSTONE or provide candidates/nativeizer/sbtenv)",
        );
        let cpath = CString::new(path.to_string_lossy().as_bytes()).unwrap();
        let dl = libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if dl.is_null() {
            let err = libc::dlerror();
            let msg = if err.is_null() {
                "dlopen failed".to_string()
            } else {
                CStr::from_ptr(err).to_string_lossy().into_owned()
            };
            panic!("dlopen libcapstone {:?}: {}", path, msg);
        }
        unsafe fn sym<T>(dl: *mut libc::c_void, name: &str) -> T {
            let cn = CString::new(name).unwrap();
            let p = libc::dlsym(dl, cn.as_ptr());
            assert!(!p.is_null(), "libcapstone missing symbol {}", name);
            std::mem::transmute_copy(&p)
        }
        CapLib {
            _dl: dl,
            open: sym::<FnOpen>(dl, "cs_open"),
            option: sym::<FnOption>(dl, "cs_option"),
            disasm: sym::<FnDisasm>(dl, "cs_disasm"),
            free: sym::<FnFree>(dl, "cs_free"),
            reg_name: sym::<FnRegName>(dl, "cs_reg_name"),
            regs_access: sym::<FnRegsAccess>(dl, "cs_regs_access"),
            _close: sym::<FnClose>(dl, "cs_close"),
        }
    })
}

thread_local! {
    static HANDLE: RefCell<Option<usize>> = const { RefCell::new(None) };
}

fn with_handle<T>(f: impl FnOnce(&CapLib, usize) -> T) -> T {
    let lib = caplib();
    HANDLE.with(|h| {
        let mut b = h.borrow_mut();
        if let Some(handle) = *b {
            return f(lib, handle);
        }
        let mut handle: usize = 0;
        let rc = unsafe { (lib.open)(CS_ARCH_ARM64, CS_MODE_ARM, &mut handle) };
        assert_eq!(rc, 0, "cs_open failed: {}", rc);
        let rc = unsafe { (lib.option)(handle, CS_OPT_DETAIL, CS_OPT_ON) };
        assert_eq!(rc, 0, "cs_option detail failed: {}", rc);
        let rc = unsafe { (lib.option)(handle, CS_OPT_SKIPDATA, CS_OPT_ON) };
        assert_eq!(rc, 0, "cs_option skipdata failed: {}", rc);
        *b = Some(handle);
        f(lib, handle)
    })
}

#[derive(Clone, Debug, Default)]
pub struct Mem {
    pub base: u32,
    pub index: u32,
    pub disp: i64,
}

#[derive(Clone, Debug)]
pub struct Operand {
    pub ty: u32,
    pub reg: u32,
    pub imm: i64,
    pub fp: f64,
    pub mem: Mem,
    pub shift_type: u32,
    pub shift_value: u32,
    pub ext: u32,
    pub vas: u32,
    pub vector_index: i32,
    pub access: u8,
}

impl Default for Operand {
    fn default() -> Self {
        Operand {
            ty: OP_INVALID,
            reg: 0,
            imm: 0,
            fp: 0.0,
            mem: Mem::default(),
            shift_type: 0,
            shift_value: 0,
            ext: 0,
            vas: 0,
            vector_index: -1,
            access: 0,
        }
    }
}

impl Operand {
    pub fn is_reg(&self) -> bool {
        self.ty == OP_REG
    }
    pub fn is_imm(&self) -> bool {
        self.ty == OP_IMM
    }
    pub fn is_mem(&self) -> bool {
        self.ty == OP_MEM
    }
    pub fn is_fp(&self) -> bool {
        self.ty == OP_FP
    }
    pub fn is_valid_reg(&self) -> bool {
        self.ty == OP_REG && self.reg != 0
    }
}

#[derive(Clone, Debug)]
pub struct Insn {
    pub address: u64,
    pub size: u32,
    pub mnemonic: String,
    pub op_str: String,
    pub cc: u32,
    pub update_flags: bool,
    pub writeback: bool,
    pub post_index: bool,
    pub operands: Vec<Operand>,
    pub regs_write: Vec<String>,
    pub regs_write_ids: Vec<u32>,
    regnames: HashMap<u32, String>,
}

impl Insn {
    pub fn reg_name(&self, reg: u32) -> &str {
        self.regnames.get(&reg).map(|s| s.as_str()).unwrap_or("")
    }
    pub fn op(&self, i: usize) -> &Operand {
        &self.operands[i]
    }
    pub fn is_data(&self) -> bool {
        self.mnemonic == ".byte" || self.mnemonic.is_empty()
    }
}

fn c_buf_to_string(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn reg_name_raw(lib: &CapLib, handle: usize, reg: u32) -> String {
    if reg == 0 {
        return String::new();
    }
    let p = unsafe { (lib.reg_name)(handle, reg) };
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

pub fn disasm(code: &[u8], addr: u64) -> Vec<Insn> {
    with_handle(|lib, handle| {
        if code.is_empty() {
            return Vec::new();
        }
        let mut ptr: *mut CsInsn = std::ptr::null_mut();
        let n = unsafe {
            (lib.disasm)(
                handle,
                code.as_ptr(),
                code.len(),
                addr,
                0,
                &mut ptr as *mut *mut CsInsn,
            )
        };
        if n == 0 || ptr.is_null() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(n);
        unsafe {
            for k in 0..n {
                let raw = &*ptr.add(k);
                let mnemonic = c_buf_to_string(&raw.mnemonic);
                let op_str = c_buf_to_string(&raw.op_str);
                let mut operands = Vec::new();
                let mut cc = 0u32;
                let mut update_flags = false;
                let mut writeback = false;
                let mut post_index = false;
                let mut regnames: HashMap<u32, String> = HashMap::new();
                let mut written_ids: Vec<u32> = Vec::new();
                let mut written_names: Vec<String> = Vec::new();
                if raw.id != 0 && !raw.detail.is_null() {
                    let det = &*raw.detail;
                    let a = &*(det.arch._data.as_ptr() as *const CsArm64);
                    cc = a.cc;
                    update_flags = a.update_flags;
                    writeback = a.writeback;
                    post_index = a.post_index;
                    // Rust capstone-sys precedent computes post_index from op_str if needed; but
                    // libcapstone 5.0.7 provides the field directly.
                    let _ = &op_str;
                    for j in 0..(a.op_count as usize).min(8) {
                        let ro = &a.operands[j];
                        let mut op = Operand {
                            ty: ro.op_type,
                            vector_index: ro.vector_index,
                            vas: ro.vas,
                            shift_type: ro.shift_type,
                            shift_value: ro.shift_value,
                            ext: ro.ext,
                            access: ro.access,
                            ..Default::default()
                        };
                        if ro.op_type == OP_REG {
                            let v = *(&ro.value as *const CsArm64OpValue as *const u32);
                            op.reg = v;
                            if v != 0 {
                                let nm = reg_name_raw(lib, handle, v);
                                regnames.entry(v).or_insert_with(|| nm.clone());
                            }
                        } else if ro.op_type == OP_IMM {
                            op.imm = *(&ro.value as *const CsArm64OpValue as *const i64);
                        } else if ro.op_type == OP_FP {
                            op.fp = *(&ro.value as *const CsArm64OpValue as *const f64);
                        } else if ro.op_type == OP_MEM {
                            let v = &ro.value as *const CsArm64OpValue as *const u32;
                            let base = *v;
                            let index = *v.add(1);
                            let disp = *v.add(2) as i32;
                            op.mem = Mem {
                                base,
                                index,
                                disp: disp as i64,
                            };
                            if base != 0 {
                                let nm = reg_name_raw(lib, handle, base);
                                regnames.entry(base).or_insert(nm);
                            }
                            if index != 0 {
                                let nm = reg_name_raw(lib, handle, index);
                                regnames.entry(index).or_insert(nm);
                            }
                        }
                        operands.push(op);
                    }
                    // regs_access gives explicit+implicit written registers like Python's regs_access()[1]
                    let mut rr = [0u16; 64];
                    let mut rc: u8 = 0;
                    let mut rw = [0u16; 64];
                    let mut wc: u8 = 0;
                    let st = (lib.regs_access)(
                        handle,
                        raw as *const CsInsn,
                        rr.as_mut_ptr(),
                        &mut rc,
                        rw.as_mut_ptr(),
                        &mut wc,
                    );
                    if st == 0 {
                        for j in 0..wc as usize {
                            let id = rw[j] as u32;
                            if id == 0 {
                                continue;
                            }
                            written_ids.push(id);
                            let nm = reg_name_raw(lib, handle, id);
                            regnames.entry(id).or_insert_with(|| nm.clone());
                            written_names.push(nm);
                        }
                    }
                }
                out.push(Insn {
                    address: raw.address,
                    size: raw.size as u32,
                    mnemonic: mnemonic.clone(),
                    op_str: op_str.clone(),
                    cc,
                    update_flags,
                    writeback,
                    post_index,
                    operands,
                    regs_write: written_names,
                    regs_write_ids: written_ids,
                    regnames,
                });
            }
            (lib.free)(ptr, n);
        }
        out
    })
}

/// Python capstone's md.disasm on a raw function slice: all items, skipdata words as ".byte".
pub fn disasm_slice(code: &[u8], addr: u64) -> Vec<Insn> {
    disasm(code, addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_capstone_507() {
        assert_eq!(std::mem::size_of::<CsArm64Op>(), 56);
        assert_eq!(std::mem::size_of::<CsArm64>(), 456);
        assert_eq!(std::mem::size_of::<CsDetail>(), 1864);
        assert_eq!(std::mem::size_of::<CsInsn>(), 248);
    }

    #[test]
    fn disasm_stp_preindex() {
        let v = disasm(&[0xfd, 0x7b, 0xbf, 0xa9], 0x1000);
        assert_eq!(v.len(), 1);
        let i = &v[0];
        assert_eq!(i.mnemonic, "stp");
        assert!(i.writeback);
        assert!(!i.post_index);
        assert_eq!(i.op_str, "x29, x30, [sp, #-0x10]!");
        assert_eq!(i.operands.len(), 3);
        assert_eq!(i.reg_name(i.operands[0].reg), "fp");
        assert_eq!(i.reg_name(i.operands[2].mem.base), "sp");
        assert_eq!(i.operands[2].mem.disp, -16);
        assert!(i.regs_write.iter().any(|r| r == "sp"));
    }

    #[test]
    fn disasm_postindex() {
        // ldr x0, [x1], #8
        let v = disasm(&[0x20, 0x84, 0x40, 0xf8], 0x1000);
        assert_eq!(v.len(), 1);
        let i = &v[0];
        assert!(i.writeback);
        assert!(i.post_index, "op_str={}", i.op_str);
        assert_eq!(i.mnemonic, "ldr");
    }

    #[test]
    fn skipdata_byte() {
        let v = disasm(&[0xff, 0xff, 0xff, 0xff], 0x1000);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnemonic, ".byte");
        assert_eq!(v[0].size, 4);
    }
}
