// Control-flow recovery for recompile.rs — Rust port of sbt/recompile_cf.py.
// Pure leaf module; no local sbt imports.

use crate::a64::*;
use std::collections::{HashMap, HashSet};

pub const DATA_MNEMONIC: &str = ".byte";
pub const NO_FALL: &[&str] = &[
    "b", "br", "ret", "retaa", "retab", "eret", "udf", "brk", "hlt", "braa", "brab", "braaz",
    "brabz", "drps",
];
pub const BRANCH_IMM: &[&str] = &["b", "cbz", "cbnz", "tbz", "tbnz"];
pub const DEF_WINDOW: i64 = 48;
pub const MAX_TABLE: i64 = 4096;
pub const PAGE_WINDOW: usize = 16;

pub fn is_call(m: &str) -> bool {
    matches!(m, "bl" | "blr" | "blraa" | "blrab" | "blraaz" | "blrabz")
}
pub fn is_no_fall(m: &str) -> bool {
    NO_FALL.contains(&m)
}
pub fn is_branch_imm(m: &str) -> bool {
    BRANCH_IMM.contains(&m)
}

pub fn call_clobber() -> &'static HashSet<String> {
    use std::sync::OnceLock;
    static S: OnceLock<HashSet<String>> = OnceLock::new();
    S.get_or_init(|| (0..19).map(|k| format!("x{}", k)).chain(std::iter::once("x30".into())).collect())
}

pub fn table_loads(m: &str) -> Option<(u32, char)> {
    Some(match m {
        "ldrb" => (1, 'B'),
        "ldrsb" => (1, 'b'),
        "ldrh" => (2, 'H'),
        "ldrsh" => (2, 'h'),
        "ldrsw" => (4, 'i'),
        "ldr" => (4, 'I'),
        _ => return None,
    })
}

pub fn xname(name: &str) -> String {
    let n = match name {
        "lr" => "x30",
        "fp" => "x29",
        "wsp" => "sp",
        "wzr" => "xzr",
        other => other,
    };
    let b = n.as_bytes();
    if b.len() >= 2 && b[0] == b'w' && b[1..].iter().all(|c| c.is_ascii_digit()) {
        return format!("x{}", &n[1..]);
    }
    n.to_string()
}

/// Integer registers (canonical x names) one instruction writes; calls clobber x0-x18 and x30.
pub fn writes(ins: &Insn) -> HashSet<String> {
    if is_call(&ins.mnemonic) {
        return call_clobber().clone();
    }
    if ins.mnemonic == DATA_MNEMONIC {
        return HashSet::new();
    }
    ins.regs_write
        .iter()
        .map(|r| xname(r))
        .collect::<HashSet<_>>()
}

pub fn jump_edges(insns: &[Insn]) -> HashSet<u64> {
    let mut out = HashSet::new();
    for i in insns {
        let m = i.mnemonic.as_str();
        if (is_branch_imm(m) || m.starts_with("b.") || m.starts_with("bc."))
            && !i.operands.is_empty()
            && i.operands.last().unwrap().ty == OP_IMM
        {
            out.insert(i.operands.last().unwrap().imm as u64);
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RV {
    Unreached,
    Nac,
    Const(u64),
}

fn is_imm_target(ins: &Insn) -> Option<u64> {
    let m = ins.mnemonic.as_str();
    if (is_branch_imm(m) || m.starts_with("b.") || m.starts_with("bc."))
        && !ins.operands.is_empty()
        && ins.operands.last().unwrap().ty == OP_IMM
    {
        Some(ins.operands.last().unwrap().imm as u64)
    } else {
        None
    }
}

/// Successor indexes per instruction as the guest runs.
pub fn guest_edges(
    insns: &[Insn],
    at: &HashMap<u64, usize>,
    brs: &HashMap<u64, (String, Vec<u64>)>,
) -> Vec<Vec<usize>> {
    let mut out = Vec::with_capacity(insns.len());
    for (n, ins) in insns.iter().enumerate() {
        let m = ins.mnemonic.as_str();
        if m == DATA_MNEMONIC {
            out.push(vec![]);
            continue;
        }
        let mut tg: Vec<u64> = Vec::new();
        if m == "br" {
            if let Some((_, ts)) = brs.get(&ins.address) {
                tg = ts.clone();
            }
        } else if let Some(t) = is_imm_target(ins) {
            tg.push(t);
        }
        let mut succ: Vec<usize> = tg.iter().filter_map(|t| at.get(t).copied()).collect();
        if !is_no_fall(m) && n + 1 < insns.len() {
            succ.push(n + 1);
        }
        out.push(succ);
    }
    out
}

fn mask64(w: u32) -> u64 {
    if w >= 64 {
        u64::MAX
    } else {
        (1u64 << w) - 1
    }
}

fn reg_after(insns: &[Insn], n: usize, reg: &str, v: u64, joins: &HashSet<u64>) -> RV {
    let i = &insns[n];
    if !writes(i).contains(reg) {
        return RV::Const(v);
    }
    let ops = &i.operands;
    if ops.is_empty() || ops[0].ty != OP_REG {
        return RV::Nac;
    }
    let dname = i.reg_name(ops[0].reg);
    if !dname.starts_with('x') || xname(dname) != reg {
        return RV::Nac;
    }
    if i.mnemonic == "adr" || i.mnemonic == "adrp" {
        return RV::Const(ops[1].imm as u64);
    }
    if i.mnemonic == "mov" && ops.len() == 2 && ops[1].ty == OP_IMM {
        return RV::Const((ops[1].imm as u64).wrapping_add(0));
    }
    if (i.mnemonic == "add" || i.mnemonic == "mov")
        && ops.len() >= 2
        && ops[1].ty == OP_REG
    {
        let src = xname(i.reg_name(ops[1].reg));
        let b = if src == reg {
            Some(v)
        } else {
            const_val(insns, n, &src, joins, 0)
        };
        let b = match b {
            Some(x) => x,
            None => return RV::Nac,
        };
        if i.mnemonic == "mov" && ops.len() == 2 {
            return RV::Const(b);
        }
        if i.mnemonic == "add" && ops.len() == 3 && ops[2].ty == OP_IMM {
            let sh = if ops[2].shift_type != 0 {
                ops[2].shift_value
            } else {
                0
            };
            let add = ((ops[2].imm as u64 as u128) << sh) as u128;
            return RV::Const(((b as u128 + add) & u64::MAX as u128) as u64);
        }
    }
    RV::Nac
}

pub fn reg_values(
    insns: &[Insn],
    at: &HashMap<u64, usize>,
    roots: &[u64],
    edges: &[Vec<usize>],
    reg: &str,
    joins: &HashSet<u64>,
) -> Vec<RV> {
    let mut val = vec![RV::Unreached; insns.len()];
    let mut work: Vec<usize> = Vec::new();
    for r in roots {
        if let Some(&idx) = at.get(r) {
            val[idx] = RV::Nac;
            work.push(idx);
        }
    }
    while let Some(n) = work.pop() {
        let vn = match val[n] {
            RV::Const(v) => v,
            _ => {
                if val[n] == RV::Unreached {
                    continue;
                }
                // Nac value: reg_after with v ignored for writes; use 0 only when reg unchanged? Python asserts vn not None; vn=NAC integer -1 passed to reg_after; if reg not written returns -1 (NAC). If written, returns NAC except mov/adr constants which don't depend on v unless src==reg (then v=-1 used!). Python NAC=-1 passes to add/mov src==reg => b=-1 then mask => -1&mask. Our RV::Nac cannot carry -1. Need emulate v=-1 for NAC pass-through when src==reg.
                u64::MAX // placeholder handled below
            }
        };
        let out = if val[n] == RV::Nac {
            // emulate Python v = NAC = -1
            let out_rv = reg_after_nac(insns, n, reg, joins);
            out_rv
        } else {
            reg_after(insns, n, reg, vn, joins)
        };
        for &t in &edges[n] {
            let old = val[t];
            let v = match old {
                RV::Unreached => out,
                _ => {
                    if old == out {
                        old
                    } else {
                        RV::Nac
                    }
                }
            };
            if v != val[t] {
                val[t] = v;
                work.push(t);
            }
        }
    }
    val
}

// Python passes v = NAC (-1) through reg_after when input is NAC.
fn reg_after_nac(insns: &[Insn], n: usize, reg: &str, joins: &HashSet<u64>) -> RV {
    let i = &insns[n];
    if !writes(i).contains(reg) {
        return RV::Nac;
    }
    let ops = &i.operands;
    if ops.is_empty() || ops[0].ty != OP_REG {
        return RV::Nac;
    }
    let dname = i.reg_name(ops[0].reg);
    if !dname.starts_with('x') || xname(dname) != reg {
        return RV::Nac;
    }
    if i.mnemonic == "adr" || i.mnemonic == "adrp" {
        return RV::Const(ops[1].imm as u64);
    }
    if i.mnemonic == "mov" && ops.len() == 2 && ops[1].ty == OP_IMM {
        return RV::Const(ops[1].imm as u64);
    }
    if (i.mnemonic == "add" || i.mnemonic == "mov") && ops.len() >= 2 && ops[1].ty == OP_REG {
        let src = xname(i.reg_name(ops[1].reg));
        if i.mnemonic == "mov" && ops.len() == 2 && src == reg {
            return RV::Nac; // Python returns b = v = NAC (-1)
        }
        let b: u64 = if src == reg {
            u64::MAX // Python NAC = -1
        } else {
            match const_val(insns, n, &src, joins, 0) {
                Some(x) => x,
                None => return RV::Nac,
            }
        };
        if i.mnemonic == "mov" && ops.len() == 2 {
            return RV::Const(b);
        }
        if i.mnemonic == "add" && ops.len() == 3 && ops[2].ty == OP_IMM {
            let sh = if ops[2].shift_type != 0 {
                ops[2].shift_value
            } else {
                0
            };
            let add = ((ops[2].imm as u64 as u128) << sh) as u128;
            return RV::Const(((b as u128 + add) & u64::MAX as u128) as u64);
        }
    }
    RV::Nac
}

pub struct Hoist<'a> {
    pub edges: Option<Vec<Vec<usize>>>,
    pub vals: HashMap<String, Vec<RV>>,
    pub uses: Vec<(usize, String, u64)>,
    pub insns: &'a [Insn],
    pub at: &'a HashMap<u64, usize>,
    pub roots: &'a [u64],
    pub brs: &'a HashMap<u64, (String, Vec<u64>)>,
    pub joins: &'a HashSet<u64>,
}

impl<'a> Hoist<'a> {
    pub fn new(
        insns: &'a [Insn],
        at: &'a HashMap<u64, usize>,
        roots: &'a [u64],
        brs: &'a HashMap<u64, (String, Vec<u64>)>,
        joins: &'a HashSet<u64>,
    ) -> Self {
        Hoist {
            edges: None,
            vals: HashMap::new(),
            uses: Vec::new(),
            insns,
            at,
            roots,
            brs,
            joins,
        }
    }
}

fn hoisted(h: &mut Hoist, k: usize, reg: &str) -> Option<u64> {
    if h.edges.is_none() {
        h.edges = Some(guest_edges(h.insns, h.at, h.brs));
    }
    if !h.vals.contains_key(reg) {
        let edges = h.edges.as_ref().unwrap();
        let vals = reg_values(h.insns, h.at, h.roots, edges, reg, h.joins);
        h.vals.insert(reg.to_string(), vals);
    }
    match h.vals.get(reg).and_then(|v| v.get(k).copied()) {
        Some(RV::Const(x)) => Some(x),
        _ => None,
    }
}

pub fn find_def(insns: &[Insn], k: usize, reg: &str, joins: &HashSet<u64>) -> Option<usize> {
    let mut j = k as i64 - 1;
    let stop = std::cmp::max(-1i64, k as i64 - DEF_WINDOW);
    while j > stop {
        let ju = j as usize;
        if joins.contains(&insns[ju + 1].address) {
            return None;
        }
        if is_no_fall(&insns[ju].mnemonic) || insns[ju].mnemonic == DATA_MNEMONIC {
            return None;
        }
        if writes(&insns[ju]).contains(reg) {
            return Some(ju);
        }
        j -= 1;
    }
    None
}

pub fn const_val(
    insns: &[Insn],
    k: usize,
    reg: &str,
    joins: &HashSet<u64>,
    depth: usize,
) -> Option<u64> {
    let j = find_def(insns, k, reg, joins)?;
    if depth > 4 {
        return None;
    }
    let i = &insns[j];
    let ops = &i.operands;
    if i.mnemonic == "adr" || i.mnemonic == "adrp" {
        return Some(ops[1].imm as u64);
    }
    if !(i.mnemonic == "add" || i.mnemonic == "mov")
        || ops.len() < 2
        || ops[1].ty != OP_REG
    {
        return None;
    }
    let dst_name = i.reg_name(ops[0].reg);
    let mask: u64 = if dst_name.starts_with('w') {
        0xFFFFFFFF
    } else {
        u64::MAX
    };
    if i.mnemonic == "add" && ops.len() == 3 && ops[2].ty == OP_IMM {
        let base = const_val(insns, j, &xname(i.reg_name(ops[1].reg)), joins, depth + 1)?;
        let sh = if ops[2].shift_type != 0 {
            ops[2].shift_value
        } else {
            0
        };
        let add = ((ops[2].imm as u64 as u128) << sh) as u128;
        return Some(((base as u128 + add) & mask as u128) as u64);
    }
    if i.mnemonic == "mov" && ops.len() == 2 {
        let v = const_val(insns, j, &xname(i.reg_name(ops[1].reg)), joins, depth + 1)?;
        return Some(v & mask);
    }
    None
}

pub fn zero_upper(insns: &[Insn], k: usize, reg: &str, joins: &HashSet<u64>) -> bool {
    let j = match find_def(insns, k, reg, joins) {
        Some(j) => j,
        None => return false,
    };
    let o = &insns[j].operands;
    !o.is_empty() && o[0].ty == OP_REG && insns[j].reg_name(o[0].reg).starts_with('w')
}

pub fn flag_setter(
    insns: &[Insn],
    j: usize,
    stop: i64,
    idx: &str,
    joins: &HashSet<u64>,
) -> Option<usize> {
    let mut s = j as i64 - 1;
    while s > stop {
        let su = s as usize;
        if joins.contains(&insns[su + 1].address) {
            return None;
        }
        let i = &insns[su];
        if is_no_fall(&i.mnemonic) || is_call(&i.mnemonic) || i.mnemonic == DATA_MNEMONIC {
            return None;
        }
        let w = writes(i);
        if w.contains("nzcv") {
            return Some(su);
        }
        if w.contains(idx) {
            return None;
        }
        s -= 1;
    }
    None
}

pub fn copy_of(insns: &[Insn], s: usize, a: &str, b: &str, joins: &HashSet<u64>) -> bool {
    let j = match find_def(insns, s, a, joins) {
        Some(j) => j,
        None => return false,
    };
    let i = &insns[j];
    let o = &i.operands;
    if i.mnemonic != "mov"
        || o.len() != 2
        || o[1].ty != OP_REG
        || xname(i.reg_name(o[1].reg)) != b
    {
        return false;
    }
    for t in j + 1..s {
        if writes(&insns[t]).contains(b) {
            return false;
        }
    }
    true
}

pub fn and_twin_bound(
    insns: &[Insn],
    j: usize,
    src: &str,
    mask: u64,
    stop: i64,
    joins: &HashSet<u64>,
) -> Option<u64> {
    let mut t = j as i64 - 1;
    while t > stop {
        let tu = t as usize;
        if joins.contains(&insns[tu + 1].address) {
            return None;
        }
        let i = &insns[tu];
        if is_no_fall(&i.mnemonic) || i.mnemonic == DATA_MNEMONIC || writes(i).contains(src) {
            return None;
        }
        if (i.mnemonic != "b.hi" && i.mnemonic != "b.hs") || joins.contains(&i.address) {
            t -= 1;
            continue;
        }
        let s = flag_setter(insns, tu, stop, "", joins)?;
        let c = &insns[s];
        if c.mnemonic != "cmp" || c.operands.len() < 2 || c.operands[1].ty != OP_IMM {
            return None;
        }
        let o = &c.operands;
        let d = find_def(insns, s, &xname(c.reg_name(o[0].reg)), joins);
        let d = match d {
            Some(d) => d,
            None => return None,
        };
        let do_ = &insns[d].operands;
        if insns[d].mnemonic != "and"
            || do_.len() != 3
            || do_[1].ty != OP_REG
            || do_[2].ty != OP_IMM
            || xname(insns[d].reg_name(do_[1].reg)) != src
            || do_[2].imm as u64 != mask
        {
            return None;
        }
        for u in d + 1..j {
            if writes(&insns[u]).contains(src) {
                return None;
            }
        }
        let sh = if o[1].shift_type != 0 {
            o[1].shift_value
        } else {
            0
        };
        let base = ((o[1].imm as u64 as u128) << sh) as u128;
        return Some((base + if i.mnemonic == "b.hi" { 1 } else { 0 }) as u64);
    }
    None
}

pub fn table_bound(
    insns: &[Insn],
    k: usize,
    idx: &str,
    wide0: bool,
    joins: &HashSet<u64>,
) -> Option<u64> {
    let mut wide = wide0;
    let mut idx = idx.to_string();
    let stop = std::cmp::max(-1i64, k as i64 - DEF_WINDOW);
    let mut j = k as i64 - 1;
    while j > stop {
        let ju = j as usize;
        if joins.contains(&insns[ju + 1].address) {
            return None;
        }
        let i = &insns[ju];
        if is_no_fall(&i.mnemonic) || i.mnemonic == DATA_MNEMONIC {
            return None;
        }
        let s = if (i.mnemonic == "b.hi" || i.mnemonic == "b.hs") && !joins.contains(&i.address)
        {
            flag_setter(insns, ju, stop, &idx, joins)
        } else {
            None
        };
        if let Some(s) = s {
            let c = &insns[s];
            if c.mnemonic == "cmp" {
                let o = &c.operands;
                if o.len() >= 2 {
                    let cw = c.reg_name(o[0].reg).to_string();
                    let same = xname(&cw) == idx || copy_of(insns, s, &idx, &xname(&cw), joins);
                    if same
                        && o[1].ty == OP_IMM
                        && (!wide || cw.starts_with('x') || zero_upper(insns, s, &idx, joins))
                    {
                        let sh = if o[1].shift_type != 0 {
                            o[1].shift_value
                        } else {
                            0
                        };
                        let base = ((o[1].imm as u64 as u128) << sh) as u128;
                        return Some(
                            (base + if i.mnemonic == "b.hi" { 1 } else { 0 }) as u64,
                        );
                    }
                }
            }
        }
        if writes(i).contains(&idx) {
            let o = &i.operands;
            if i.mnemonic == "mov" && o.len() == 2 && o[1].ty == OP_REG {
                wide = wide && i.reg_name(o[0].reg).starts_with('x');
                idx = xname(i.reg_name(o[1].reg));
                j -= 1;
                continue;
            }
            if i.mnemonic == "and"
                && o.len() >= 3
                && o[2].ty == OP_IMM
                && ((o[2].imm as u64).wrapping_add(1) & (o[2].imm as u64)) == 0
            {
                let mask = o[2].imm as u64;
                let t = if o[1].ty == OP_REG && mask < (1u64 << 32) {
                    and_twin_bound(insns, ju, &xname(i.reg_name(o[1].reg)), mask, stop, joins)
                } else {
                    None
                };
                return Some(match t {
                    None => mask + 1,
                    Some(t) => std::cmp::min(mask + 1, t),
                });
            }
            return None;
        }
        j -= 1;
    }
    None
}

pub trait Reader {
    fn read_bytes(&self, a: u64, n: usize) -> Option<Vec<u8>>;
    fn read_ptrs(&self, _a: u64, _n: usize) -> Option<Vec<Option<u64>>> {
        None
    }
}

impl<T: Reader + ?Sized> Reader for &T {
    fn read_bytes(&self, a: u64, n: usize) -> Option<Vec<u8>> {
        (**self).read_bytes(a, n)
    }
    fn read_ptrs(&self, a: u64, n: usize) -> Option<Vec<Option<u64>>> {
        (**self).read_ptrs(a, n)
    }
}

pub type Brs = HashMap<u64, (String, Vec<u64>)>;

fn read_entries(raw: &[u8], n: usize, fmt: char) -> Vec<u64> {
    let w = match fmt.to_ascii_uppercase() {
        'B' | 'b' => 1,
        'H' | 'h' => 2,
        'I' | 'i' => 4,
        'Q' | 'q' => 8,
        _ => 8,
    };
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let off = i * w;
        if off + w > raw.len() {
            break;
        }
        let v: u64 = match w {
            1 => raw[off] as u64,
            2 => u16::from_le_bytes([raw[off], raw[off + 1]]) as u64,
            4 => u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as u64,
            _ => u64::from_le_bytes(raw[off..off + 8].try_into().unwrap()),
        };
        out.push(v);
    }
    out
}

pub fn jump_table(
    insns: &[Insn],
    j: usize,
    lo: u64,
    hi: u64,
    read: Option<&dyn Reader>,
    joins: &HashSet<u64>,
    mut hoist: Option<&mut Hoist>,
) -> Option<Vec<u64>> {
    let i = &insns[j];
    let ops = &i.operands;
    if i.mnemonic != "add" || ops.len() != 3 || ops[2].ty != OP_REG || read.is_none() {
        return None;
    }
    let read = read.unwrap();
    let mut pend: Vec<(usize, String, u64)> = Vec::new();
    let mut breg = xname(i.reg_name(ops[1].reg));
    let mut base = const_val(insns, j, &breg, joins, 0);
    if base.is_none() {
        if let Some(h) = hoist.as_deref_mut() {
            if let Some(b) = hoisted(h, j, &breg) {
                pend.push((j, breg.clone(), b));
                base = Some(b);
            }
        }
    }
    let e = xname(i.reg_name(ops[2].reg));
    let jl = find_def(insns, j, &e, joins);
    let base = base?;
    let jl = jl?;
    let ld = &insns[jl];
    if table_loads(&ld.mnemonic).is_none() {
        return None;
    }
    let mo = &ld.operands[1];
    if mo.ty != OP_MEM || mo.mem.index == 0 || mo.mem.disp != 0 {
        return None;
    }
    let treg = xname(ld.reg_name(mo.mem.base));
    let mut tab = const_val(insns, jl, &treg, joins, 0);
    if tab.is_none() {
        if let Some(h) = hoist.as_deref_mut() {
            if let Some(t) = hoisted(h, jl, &treg) {
                pend.push((jl, treg.clone(), t));
                tab = Some(t);
            }
        }
    }
    let tab = tab?;
    let idx_name = xname(ld.reg_name(mo.mem.index));
    let wide = ld.reg_name(mo.mem.index).starts_with('x');
    let n = table_bound(insns, jl, &idx_name, wide, joins)?;
    let (width, fmt) = table_loads(&ld.mnemonic).unwrap();
    if !(n > 0 && n <= MAX_TABLE as u64) {
        return None;
    }
    if ld.mnemonic == "ldr" && !ld.reg_name(ld.operands[0].reg).starts_with('w') {
        return None;
    }
    let mo_shift = if mo.shift_type != 0 { mo.shift_value } else { 0 };
    if (1u32 << mo_shift) != width {
        return None;
    }
    let raw = read.read_bytes(tab, (n * width as u64) as usize)?;
    if raw.len() != (n * width as u64) as usize {
        return None;
    }
    let wdst = ld.reg_name(ld.operands[0].reg).starts_with('w');
    let mut ents = read_entries(&raw, n as usize, fmt);
    if wdst {
        for x in ents.iter_mut() {
            *x &= 0xFFFFFFFF;
        }
    }
    if ops[2].ext == EXT_SXTW {
        for x in ents.iter_mut() {
            let v = (*x & 0xFFFFFFFF) as u64;
            let signed = if (v & 0x80000000) != 0 {
                (v as i64) - (1i64 << 32)
            } else {
                v as i64
            };
            *x = signed as u64;
        }
    } else if ops[2].ext == EXT_UXTW {
        for x in ents.iter_mut() {
            *x &= 0xFFFFFFFF;
        }
    } else if ops[2].ext != 0 {
        return None;
    }
    if ops[2].shift_type != 0 && ops[2].shift_type != SFT_LSL {
        return None;
    }
    let sh = if ops[2].shift_type == SFT_LSL {
        ops[2].shift_value
    } else {
        0
    };
    let mut tg: Vec<u64> = Vec::new();
    for x in ents {
        let t = base.wrapping_add(x.wrapping_shl(sh));
        if !(t >= lo && t < hi && t % 4 == 0) {
            return None;
        }
        tg.push(t);
    }
    if let Some(h) = hoist {
        h.uses.extend(pend);
    }
    Some(tg)
}

pub fn label_table(
    insns: &[Insn],
    j: usize,
    lo: u64,
    hi: u64,
    read: Option<&dyn Reader>,
    joins: &HashSet<u64>,
    mut hoist: Option<&mut Hoist>,
) -> Option<Vec<u64>> {
    let i = &insns[j];
    let read = read?;
    if !i.operands[0].is_reg()
        || !i.reg_name(i.operands[0].reg).starts_with('x')
        || i.operands[1].ty != OP_MEM
    {
        return None;
    }
    let mo = &i.operands[1];
    if mo.mem.disp != 0 || mo.shift_type != SFT_LSL || mo.shift_value != 3 {
        return None;
    }
    let idx = i.reg_name(mo.mem.index).to_string();
    if !(mo.ext == 0 || mo.ext == EXT_UXTW) || (idx.starts_with('x')) != (mo.ext == 0) {
        return None;
    }
    let mut pend: Vec<(usize, String, u64)> = Vec::new();
    let mut treg = xname(i.reg_name(mo.mem.base));
    let mut tab = const_val(insns, j, &treg, joins, 0);
    if tab.is_none() {
        if let Some(h) = hoist.as_deref_mut() {
            if let Some(t) = hoisted(h, j, &treg) {
                pend.push((j, treg.clone(), t));
                tab = Some(t);
            }
        }
    }
    let tab = tab?;
    let wide = idx.starts_with('x');
    let n = table_bound(insns, j, &xname(&idx), wide, joins)?;
    if !(n > 0 && n <= MAX_TABLE as u64) {
        return None;
    }
    let tg_raw = read.read_ptrs(tab, (n * 8) as usize)?;
    let mut tg: Vec<u64> = Vec::new();
    for t in tg_raw {
        let t = t?;
        if !(t >= lo && t < hi && t % 4 == 0) {
            return None;
        }
        tg.push(t);
    }
    if tg.is_empty() {
        return None;
    }
    if let Some(h) = hoist {
        h.uses.extend(pend);
    }
    Some(tg)
}

pub fn label_word(
    insns: &[Insn],
    j: usize,
    lo: u64,
    hi: u64,
    read: Option<&dyn Reader>,
    joins: &HashSet<u64>,
) -> Option<u64> {
    let i = &insns[j];
    let read = read?;
    if i.operands.len() < 2 || i.operands[1].ty != OP_MEM {
        return None;
    }
    let mo = &i.operands[1];
    let base = const_val(insns, j, &xname(i.reg_name(mo.mem.base)), joins, 0)?;
    if !i.reg_name(i.operands[0].reg).starts_with('x') {
        return None;
    }
    let t = read.read_ptrs(base.wrapping_add(mo.mem.disp as u64), 8)?;
    let t0 = t.get(0).copied().flatten()?;
    if t0 >= lo && t0 < hi && t0 % 4 == 0 {
        Some(t0)
    } else {
        None
    }
}

pub fn table_load(insns: &[Insn], k0: usize, joins: &HashSet<u64>) -> Option<usize> {
    let mut k = k0;
    let mut reg = xname(
        insns[k].reg_name(
            insns[k]
                .operands
                .get(0)
                .map(|o| o.reg)
                .unwrap_or(0),
        ),
    );
    for _hop in 0..4 {
        let j = find_def(insns, k, &reg, joins)?;
        let i = &insns[j];
        let ops = &i.operands;
        if i.mnemonic == "mov" && ops.len() == 2 && ops[1].ty == OP_REG {
            k = j;
            reg = xname(i.reg_name(ops[1].reg));
            continue;
        }
        if i.mnemonic == "ldr"
            && ops.len() == 2
            && ops[1].ty == OP_MEM
            && ops[1].mem.index != 0
        {
            return Some(j);
        }
        if i.mnemonic != "add" || ops.len() != 3 || ops[2].ty != OP_REG {
            return None;
        }
        let jl = find_def(insns, j, &xname(i.reg_name(ops[2].reg)), joins)?;
        return if table_loads(&insns[jl].mnemonic).is_some() {
            Some(jl)
        } else {
            None
        };
    }
    None
}

pub fn br_kind(
    insns: &[Insn],
    k0: usize,
    lo: u64,
    hi: u64,
    read: Option<&dyn Reader>,
    joins: &HashSet<u64>,
    mut hoist: Option<&mut Hoist>,
) -> (String, Vec<u64>) {
    let mut k = k0;
    let mut reg = xname(
        insns[k]
            .reg_name(insns[k].operands[0].reg),
    );
    for _hop in 0..4 {
        let j = find_def(insns, k, &reg, joins);
        if reg == "x30" && (j.is_none() || is_call(&insns[j.unwrap()].mnemonic)) {
            return ("undecoded".into(), vec![]);
        }
        let j = match j {
            Some(j) => j,
            None => return ("pointer".into(), vec![]),
        };
        if is_call(&insns[j].mnemonic) {
            return ("pointer".into(), vec![]);
        }
        let i = &insns[j];
        let ops = &i.operands;
        if let Some(cv) = const_val(insns, k, &reg, joins, 0) {
            return if cv >= lo && cv < hi {
                ("const".into(), vec![cv])
            } else {
                ("tail".into(), vec![])
            };
        }
        if i.mnemonic == "mov" && ops.len() == 2 && ops[1].ty == OP_REG {
            k = j;
            reg = xname(i.reg_name(ops[1].reg));
            continue;
        }
        if (i.mnemonic == "ldp" || i.mnemonic == "ldnp")
            && ops.len() >= 3
            && ops[2].ty == OP_MEM
            && ops[2].mem.index == 0
        {
            return ("pointer".into(), vec![]);
        }
        if matches!(i.mnemonic.as_str(), "ldr" | "ldur" | "ldapr" | "ldar")
            && ops.len() >= 2
            && ops[1].ty == OP_MEM
        {
            let m = &ops[1].mem;
            let tg = if i.mnemonic == "ldr" && m.index != 0 {
                label_table(insns, j, lo, hi, read, joins, hoist.as_deref_mut())
            } else {
                None
            };
            if let Some(tg) = tg {
                return ("label".into(), tg);
            }
            let cv = if (i.mnemonic == "ldr" || i.mnemonic == "ldur") && m.index == 0 {
                label_word(insns, j, lo, hi, read, joins)
            } else {
                None
            };
            if let Some(cv) = cv {
                return ("lword".into(), vec![cv]);
            }
            let static_base = m.index != 0
                && const_val(insns, j, &xname(i.reg_name(m.base)), joins, 0).is_some();
            return if static_base {
                ("undecoded".into(), vec![])
            } else {
                ("pointer".into(), vec![])
            };
        }
        let tg = jump_table(
            insns,
            j,
            lo,
            hi,
            read,
            joins,
            hoist.as_deref_mut(),
        );
        return match tg {
            Some(t) => ("table".into(), t),
            None => ("undecoded".into(), vec![]),
        };
    }
    ("undecoded".into(), vec![])
}

#[allow(clippy::too_many_arguments)]
pub fn walk(
    insns: &[Insn],
    at: &HashMap<u64, usize>,
    roots: &[u64],
    read: Option<&dyn Reader>,
    joins: &HashSet<u64>,
    mut hoist: Option<&mut Hoist>,
    held: &[u64],
) -> (HashSet<u64>, Brs) {
    let lo = insns[0].address;
    let hi = insns.last().unwrap().address + insns.last().unwrap().size as u64;
    let mut seen: HashSet<u64> = HashSet::new();
    let mut brs: Brs = HashMap::new();
    let mut work: Vec<u64> = roots.iter().copied().filter(|a| at.contains_key(a)).collect();
    while let Some(a) = work.pop() {
        let mut n = at[&a];
        while n < insns.len() && !seen.contains(&insns[n].address) {
            let ins = &insns[n];
            let m = ins.mnemonic.as_str();
            seen.insert(ins.address);
            if m == DATA_MNEMONIC {
                break;
            }
            if m == "br" {
                let (kd, mut tg) = br_kind(
                    insns,
                    n,
                    lo,
                    hi,
                    read,
                    joins,
                    hoist.as_deref_mut(),
                );
                if (kd == "label" || kd == "lword") && !held.is_empty() {
                    for t in held {
                        if !tg.contains(t) {
                            tg.push(*t);
                        }
                    }
                }
                brs.insert(ins.address, (kd, tg.clone()));
                for t in &tg {
                    if at.contains_key(t) {
                        work.push(*t);
                    }
                }
                break;
            }
            if m.starts_with("b.") || m.starts_with("bc.") || is_branch_imm(m) {
                if let Some(t) = is_imm_target(ins) {
                    if at.contains_key(&t) {
                        work.push(t);
                    }
                }
            }
            if is_no_fall(m) {
                break;
            }
            n += 1;
        }
    }
    (seen, brs)
}

pub fn reach(
    insns: &[Insn],
    roots: &[u64],
    read: Option<&dyn Reader>,
    inside: bool,
    refs: Option<&[(u64, u64)]>,
) -> (HashSet<u64>, Brs, bool) {
    let at: HashMap<u64, usize> = insns
        .iter()
        .enumerate()
        .map(|(n, i)| (i.address, n))
        .collect();
    let mut held: Vec<u64> = refs
        .map(|r| {
            r.iter()
                .filter(|(l, h)| *h - *l == 1 && at.contains_key(l))
                .map(|(l, _)| *l)
                .collect::<HashSet<_>>()
        })
        .unwrap_or_default()
        .into_iter()
        .collect();
    held.sort();
    let mut joins = jump_edges(insns);
    joins.extend(roots.iter().copied());
    let mut brs: Brs = HashMap::new();
    let mut last_uses: Vec<(usize, String, u64)> = Vec::new();
    for _round in 0..=insns.len() {
        let (seen, new_brs, uses) = {
            let mut hoist = Hoist::new(insns, &at, roots, &brs, &joins);
            let (seen, new_brs) = walk(
                insns,
                &at,
                roots,
                read,
                &joins,
                Some(&mut hoist),
                &held,
            );
            (seen, new_brs, hoist.uses)
        };
        brs = new_brs;
        last_uses = uses;
        let mut found: HashSet<u64> = HashSet::new();
        for (_k, (_kd, ts)) in brs.iter() {
            for t in ts {
                if !joins.contains(t) {
                    found.insert(*t);
                }
            }
        }
        if found.is_empty() {
            // Python left hoist from this round
            if !last_uses.is_empty() {
                let edges = guest_edges(insns, &at, &brs);
                let mut vals: HashMap<String, Vec<RV>> = HashMap::new();
                for (k, reg, v) in &last_uses {
                    if !vals.contains_key(reg) {
                        vals.insert(
                            reg.clone(),
                            reg_values(insns, &at, roots, &edges, reg, &joins),
                        );
                    }
                    if vals.get(reg).unwrap()[*k] != RV::Const(*v) {
                        let all: HashSet<u64> = insns
                            .iter()
                            .filter(|i| i.mnemonic != DATA_MNEMONIC)
                            .map(|i| i.address)
                            .collect();
                        return (all, brs, true);
                    }
                }
            }
            if brs
                .values()
                .any(|(k, _)| k == "undecoded" || (k == "pointer" && inside))
            {
                let all: HashSet<u64> = insns
                    .iter()
                    .filter(|i| i.mnemonic != DATA_MNEMONIC)
                    .map(|i| i.address)
                    .collect();
                return (all, brs, true);
            }
            return (seen, brs, false);
        }
        joins.extend(found);
    }
    // loop exhausted (Python falls through after for loop with last hoist)
    if brs
        .values()
        .any(|(k, _)| k == "undecoded" || (k == "pointer" && inside))
    {
        let all: HashSet<u64> = insns
            .iter()
            .filter(|i| i.mnemonic != DATA_MNEMONIC)
            .map(|i| i.address)
            .collect();
        return (all, brs, true);
    }
    let seen: HashSet<u64> = insns
        .iter()
        .filter(|i| i.mnemonic != DATA_MNEMONIC)
        .map(|i| i.address)
        .collect();
    (seen, brs, true)
}

pub fn page_uses(page: u64, d: u32, w: &[u32]) -> HashSet<(u64, u64)> {
    let mut regs: u64 = 1u64 << d;
    let mut out: HashSet<(u64, u64)> = HashSet::new();
    let whole = (page, page + 0x1000);
    for &y in w {
        let rd = y & 31;
        let rn = (y >> 5) & 31;
        let rm = (y >> 16) & 31;
        let ra = (y >> 10) & 31;
        if (y & 0x9F000000) == 0x10000000 || (y & 0x9F000000) == 0x90000000 {
            regs &= !(1u64 << rd);
        } else if (y & 0xBF800000) == 0x91000000 {
            let v = (((y >> 10) & 0xFFF) as u64) << (if (y >> 22) & 1 != 0 { 12 } else { 0 });
            if (regs >> rn) & 1 != 0 {
                let lo = if (y >> 30) & 1 != 0 {
                    page.wrapping_sub(v)
                } else {
                    page.wrapping_add(v)
                };
                out.insert((lo, lo + 1));
            }
            regs &= !(1u64 << rd);
        } else if (y & 0xFFE0FFE0) == 0xAA0003E0 {
            if (regs >> rm) & 1 != 0 {
                regs |= 1u64 << rd;
            } else {
                regs &= !(1u64 << rd);
            }
        } else if (y & 0x3B000000) == 0x39000000 {
            let simd = (y >> 26) & 1;
            let opc = (y >> 22) & 3;
            let gpr_load = simd == 0 && opc != 0 && !((y >> 30) == 3 && opc == 2);
            if simd == 0 && opc == 0 && (regs >> rd) & 1 != 0 {
                out.insert(whole);
                return out;
            }
            if (regs >> rn) & 1 != 0 {
                let v = (((y >> 10) & 0xFFF) as u64) << (y >> 30);
                out.insert((page + v, page + v + 1));
            }
            if gpr_load {
                regs &= !(1u64 << rd);
            }
        } else if (y & 0x7C000000) == 0x14000000
            || (y & 0xFE000000) == 0x54000000
            || (y & 0xFE000000) == 0xD6000000
            || (y & 0x7E000000) == 0x34000000
            || (y & 0x7E000000) == 0x36000000
        {
            if regs != 0 {
                out.insert(whole);
            }
            return out;
        } else if ((1u64 << rd) | (1u64 << rn) | (1u64 << rm) | (1u64 << ra)) & regs != 0 {
            out.insert(whole);
            return out;
        }
        if regs == 0 {
            return out;
        }
    }
    if regs != 0 {
        out.insert(whole);
    }
    out
}

pub fn code_refs(addr: u64, raw: &[u8]) -> HashSet<(u64, u64)> {
    code_refs_inner(addr, raw, true)
}

pub fn code_refs_adrp(addr: u64, raw: &[u8]) -> HashSet<(u64, u64)> {
    // Fallback function starts only trust adrp/add page references: self-relative adr
    // constants can point at data words that coincide with instruction addresses.
    code_refs_inner(addr, raw, false)
}

fn code_refs_inner(addr: u64, raw: &[u8], include_adr: bool) -> HashSet<(u64, u64)> {
    let n = raw.len() / 4;
    let mut w: Vec<u32> = Vec::with_capacity(n);
    for i in 0..n {
        w.push(u32::from_le_bytes([
            raw[4 * i],
            raw[4 * i + 1],
            raw[4 * i + 2],
            raw[4 * i + 3],
        ]));
    }
    let sx = |v: u32| -> i64 {
        let v = v & 0x1FFFFF;
        if v & (1 << 20) != 0 {
            v as i64 - (1i64 << 21)
        } else {
            v as i64
        }
    };
    let mut out = HashSet::new();
    for (i, &x) in w.iter().enumerate() {
        if include_adr && (x & 0x9F000000) == 0x10000000 {
            let imm = sx(((x >> 5) & 0x7FFFF) << 2 | (x >> 29) & 3);
            let t = (addr as i64 + 4 * i as i64 + imm) as u64;
            out.insert((t, t + 1));
        } else if (x & 0x9F000000) == 0x90000000 && (x & 31) != 31 {
            let imm = sx(((x >> 5) & 0x7FFFF) << 2 | (x >> 29) & 3);
            let pc = addr.wrapping_add(4 * i as u64);
            let page = ((pc & !0xFFFu64) as i64 + (imm << 12)) as u64;
            let end = std::cmp::min(w.len(), i + 1 + PAGE_WINDOW);
            out.extend(page_uses(page, x & 31, &w[i + 1..end]));
        }
    }
    out
}
