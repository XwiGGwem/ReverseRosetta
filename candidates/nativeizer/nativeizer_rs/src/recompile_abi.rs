// Register localization, NZCV flag-origin analysis, and AAPCS64 contract verification for
// recompile.rs — Rust port of sbt/recompile_abi.py.

use crate::a64::*;
use crate::cgen::{rd, reg_parts, wr};
use crate::recompile_cf::*;
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

pub const RELOAD: &str = " GD_RELOAD";
pub const TAIL: &str = "GD_TAIL;";

fn re_reg_ref() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"c->(?:X\[(\d+)\]|V\[(\d+)\]|(SP|NF|ZF|CF|VF)\b)").unwrap())
}
fn re_local_name() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\bgr_(?:[xv]\d+|sp|nf|zf|cf|vf)\b").unwrap())
}
fn re_local_write() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?:&|\+\+|--)\s*(gr_(?:[xv]\d+|sp|nf|zf|cf|vf))\b|\b(gr_(?:[xv]\d+|sp|nf|zf|cf|vf))\b(?:\.\w+(?:\[[^\]]*\])?)?\s*(?:(?:[-+*/%&|^]|<<|>>)?=(=?)|\+\+|--)").unwrap()
    })
}
fn re_plain_write() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(gr_(?:[xv]\d+|sp))\s*=(=?)").unwrap())
}
fn re_dead_dest() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\bV128 _d=gr_v\d+; ").unwrap())
}
fn re_d() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b_d\b").unwrap())
}
fn re_lane_write() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"\b(gr_v\d+)\.(u8|u16|u32|u64|f32|f64|v\w+)(?:\[(\d+)\])?\s*=(=?)")
            .unwrap()
    })
}
fn re_cs_store() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\*\(uint64_t\*\)\([^;]*?\) = \(uint64_t\)\((gr_x\d+)\);|\{ V128 _s=(gr_v\d+); \*\(uint64_t\*\)\([^;]*?\)=_s\.u64\[0\]; \}").unwrap())
}
fn re_flag_read() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\bgr_[nzcv]f\b").unwrap())
}
fn re_spill_mark() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"GD_SPILL(D[0-9a-f]+|R)? ").unwrap())
}
fn re_site() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"GD_SPILLD([0-9a-f]+) ").unwrap())
}

pub fn local_bit(name: &str) -> u32 {
    let k = name.strip_prefix("gr_").unwrap_or(name);
    match k {
        "sp" => 31,
        "nf" => 32,
        "zf" => 33,
        "cf" => 34,
        "vf" => 35,
        _ => {
            if let Some(rest) = k.strip_prefix('x') {
                if let Ok(i) = rest.parse::<u32>() {
                    return i;
                }
            }
            if let Some(rest) = k.strip_prefix('v') {
                if let Ok(i) = rest.parse::<u32>() {
                    return 36 + i;
                }
            }
            panic!("local_bit {}", name)
        }
    }
}

pub fn local_at() -> &'static Vec<String> {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| {
        let mut v: Vec<(u32, String)> = Vec::new();
        for i in 0..31 {
            v.push((i, format!("gr_x{}", i)));
        }
        v.push((31, "gr_sp".into()));
        v.push((32, "gr_nf".into()));
        v.push((33, "gr_zf".into()));
        v.push((34, "gr_cf".into()));
        v.push((35, "gr_vf".into()));
        for i in 0..32 {
            v.push((36 + i, format!("gr_v{}", i)));
        }
        v.sort_by_key(|(b, _)| *b);
        v.into_iter().map(|(_, n)| n).collect()
    })
}

pub const FLAG_BIT0: u32 = 32;
pub const N_LOCAL: u32 = 68;

fn flags_mask() -> u128 {
    15u128 << FLAG_BIT0
}
pub fn nzcv_bits() -> u128 {
    flags_mask()
}
fn all_local_bits() -> u128 {
    (1u128 << N_LOCAL) - 1
}
fn mask_bits(names: &[&str]) -> u128 {
    let mut m = 0u128;
    for n in names {
        m |= 1u128 << local_bit(n);
    }
    m
}
pub fn reg_bits() -> u128 {
    all_local_bits() & !flags_mask()
}
pub fn abi_in() -> u128 {
    let mut names: Vec<String> = (0..9).map(|i| format!("gr_x{}", i)).collect();
    for x in ["gr_x16", "gr_x17", "gr_x29", "gr_x30", "gr_sp"] {
        names.push(x.to_string());
    }
    for i in 0..8 {
        names.push(format!("gr_v{}", i));
    }
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    mask_bits(&refs) | nzcv_bits()
}
pub fn abi_out() -> u128 {
    let mut names: Vec<String> = vec!["gr_x0".into(), "gr_x1".into(), "gr_x29".into(), "gr_sp".into()];
    for i in 0..4 {
        names.push(format!("gr_v{}", i));
    }
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    mask_bits(&refs) | nzcv_bits()
}
pub fn abi_back() -> u128 {
    let mut names: Vec<String> = vec!["gr_x0".into(), "gr_x1".into()];
    for i in 0..4 {
        names.push(format!("gr_v{}", i));
    }
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    mask_bits(&refs) | nzcv_bits()
}
pub fn abi_clobber() -> u128 {
    let mut names: Vec<String> = (0..19).map(|i| format!("gr_x{}", i)).collect();
    names.push("gr_x30".into());
    for i in 0..8 {
        names.push(format!("gr_v{}", i));
    }
    for i in 16..32 {
        names.push(format!("gr_v{}", i));
    }
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    mask_bits(&refs)
}
pub fn abi_not_in() -> u128 {
    let mut names: Vec<String> = (9..16).map(|i| format!("gr_x{}", i)).collect();
    names.push("gr_x18".into());
    for i in 16..32 {
        names.push(format!("gr_v{}", i));
    }
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    mask_bits(&refs)
}
pub fn abi_not_out() -> u128 {
    abi_clobber() & !abi_back() & !(1u128 << local_bit("gr_x30"))
}
pub fn abi_cs() -> u128 {
    let mut names: Vec<String> = (19..29).map(|i| format!("gr_x{}", i)).collect();
    for i in 8..16 {
        names.push(format!("gr_v{}", i));
    }
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    mask_bits(&refs)
}
pub fn abi_extra() -> u128 {
    abi_not_in() | abi_cs()
}
pub fn cs_order() -> &'static Vec<u32> {
    static V: OnceLock<Vec<u32>> = OnceLock::new();
    V.get_or_init(|| {
        let mut v: Vec<u32> = (19..29).map(|i| local_bit(&format!("gr_x{}", i))).collect();
        v.extend((8..16).map(|i| local_bit(&format!("gr_v{}", i))));
        v
    })
}

pub const SAVE_OPS: &[&str] = &["stp", "stnp", "str", "stur"];
pub const CSE_KEEP: &str = "!GD_ABI || !defined(GD_CSE) || defined(GDA_K_%x)";
pub const NARROW_ACCESS: &[(&str, i64)] = &[
    ("ldrb", 1),
    ("ldurb", 1),
    ("ldrsb", 1),
    ("ldursb", 1),
    ("ldrh", 2),
    ("ldurh", 2),
    ("ldrsh", 2),
    ("ldursh", 2),
    ("ldrsw", 4),
    ("ldursw", 4),
    ("ldpsw", 4),
    ("strb", 1),
    ("sturb", 1),
    ("strh", 2),
    ("sturh", 2),
];
pub const FLAG_KILL: &[&str] = &[
    "adds", "subs", "cmp", "cmn", "ands", "tst", "bics", "adcs", "sbcs", "negs", "ngcs", "fcmp",
    "fcmpe", "ccmp", "ccmn", "fccmp", "fccmpe",
];

pub fn local_of_caps(m: &regex::Captures) -> String {
    if let Some(x) = m.get(1) {
        format!("gr_x{}", x.as_str())
    } else if let Some(v) = m.get(2) {
        format!("gr_v{}", v.as_str())
    } else {
        format!("gr_{}", m.get(3).map(|x| x.as_str()).unwrap_or("").to_lowercase())
    }
}

pub fn local_of_names(m: &regex::Captures) -> String {
    local_of_caps(m)
}

pub fn field_of(name: &str) -> String {
    let k = &name[3..];
    if !k.chars().skip(1).all(|c| c.is_ascii_digit()) {
        return format!("c->{}", k.to_uppercase());
    }
    if k.starts_with('x') {
        format!("c->X[{}]", &k[1..])
    } else {
        format!("c->V[{}]", &k[1..])
    }
}

pub fn local_type(name: &str) -> &'static str {
    let k = &name[3..];
    if k == "sp" || k.starts_with('x') {
        "uint64_t"
    } else if k.chars().skip(1).all(|c| c.is_ascii_digit()) {
        "V128"
    } else {
        "uint32_t"
    }
}

pub fn mask_of_names<'a>(names: impl IntoIterator<Item = &'a str>) -> u128 {
    let mut m = 0u128;
    for n in names {
        m |= 1u128 << local_bit(n);
    }
    m
}

pub fn spill_text() -> &'static Vec<String> {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| {
        let mut v: Vec<String> = Vec::new();
        for i in 0..31 {
            v.push(format!("c->X[{}]=gr_x{}; ", i, i));
        }
        v.push("c->SP=gr_sp; ".into());
        for f in ["NF", "ZF", "CF", "VF"] {
            v.push(format!("c->{}=gr_{}; ", f, f.to_lowercase()));
        }
        for i in 0..32 {
            v.push(format!("c->V[{}]=gr_v{}; ", i, i));
        }
        v
    })
}

pub fn spill_of(mask: u128, fwrap: &str) -> String {
    let st = spill_text();
    let mut regs = String::new();
    for k in 0..(FLAG_BIT0 as usize) {
        if (mask >> k) & 1 != 0 {
            regs.push_str(&st[k]);
        }
    }
    for k in (FLAG_BIT0 as usize + 4)..(N_LOCAL as usize) {
        if (mask >> k) & 1 != 0 {
            regs.push_str(&st[k]);
        }
    }
    let mut flags = String::new();
    for k in (FLAG_BIT0 as usize)..((FLAG_BIT0 + 4) as usize) {
        if (mask >> k) & 1 != 0 {
            flags.push_str(&st[k]);
        }
    }
    if !flags.is_empty() {
        regs.push_str(&fwrap.replace("%s", &flags));
    }
    regs
}

pub fn flag_wrap(kind: &str, self_start: u64) -> String {
    let cond = if kind.starts_with('D') {
        format!("defined(GDF_IN_{})", &kind[1..])
    } else if kind == "R" {
        format!("defined(GDF_RET_{:x})", self_start)
    } else {
        "0".to_string()
    };
    format!("\n#if GD_FLAGS_ALL || {}\n%s\n#endif\n", cond)
}

// ---------- flag dataflow ----------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    E,
    I,
    N(u64),
    S(u64),
    Callee(u64),
    B(Box<Origin>),
}

pub type OS = HashSet<Origin>;

#[derive(Clone, Debug, Default)]
pub struct FlagFacts {
    pub local: OS,
    pub ret: OS,
    pub sites: HashMap<u64, OS>,
    pub tails: HashSet<u64>,
    pub stails: HashSet<u64>,
    pub itail: bool,
}

impl FlagFacts {
    pub fn no_flags() -> Self {
        FlagFacts::default()
    }
    pub fn host_flags() -> Self {
        let mut f = FlagFacts::default();
        f.ret.insert(Origin::E);
        f
    }
    pub fn is_any(&self) -> bool {
        !self.local.is_empty()
            || !self.ret.is_empty()
            || !self.sites.is_empty()
            || !self.tails.is_empty()
            || !self.stails.is_empty()
            || self.itail
    }
}

pub fn flag_out(ins: &Insn, o: &OS, fstarts: &HashSet<u64>, call: bool) -> OS {
    if call {
        let t = if ins.mnemonic == "bl"
            && !ins.operands.is_empty()
            && ins.operands[0].ty == OP_IMM
        {
            Some(ins.operands[0].imm as u64)
        } else {
            None
        };
        let mut out = OS::new();
        match t {
            Some(t) => {
                if fstarts.contains(&t) {
                    out.insert(Origin::Callee(t));
                } else {
                    out.insert(Origin::S(t));
                }
            }
            None => {
                out.insert(Origin::I);
            }
        }
        return out;
    }
    if FLAG_KILL.contains(&ins.mnemonic.as_str()) {
        return OS::new();
    }
    o.clone()
}

pub fn flag_origins(
    edges: &[(Vec<usize>, bool)],
    entries: &[usize],
    insns: &[Insn],
    fstarts: &HashSet<u64>,
    blind: &HashSet<usize>,
) -> Vec<Option<OS>> {
    let mut inn: Vec<Option<OS>> = vec![None; edges.len()];
    let mut work: Vec<usize> = Vec::new();
    for (k, &e) in entries.iter().enumerate() {
        let o = inn[e].get_or_insert_with(OS::new);
        if k == 0 {
            o.insert(Origin::E);
        } else {
            o.insert(Origin::N(insns[e].address));
        }
        work.push(e);
    }
    while let Some(n) = work.pop() {
        let (succ, call) = &edges[n];
        let in_n = inn[n].clone().unwrap_or_default();
        let mut o = flag_out(&insns[n], &in_n, fstarts, *call);
        if blind.contains(&n) {
            o = o
                .into_iter()
                .map(|x| match x {
                    Origin::B(_) => x,
                    other => Origin::B(Box::new(other)),
                })
                .collect();
        }
        for &s in succ {
            let need = match &inn[s] {
                None => true,
                Some(existing) => !o.is_subset(existing),
            };
            if need {
                let entry = inn[s].get_or_insert_with(OS::new);
                entry.extend(o.iter().cloned());
                work.push(s);
            }
        }
    }
    inn
}

pub fn flag_facts(
    parts: &[(i64, String)],
    edges: &[(Vec<usize>, bool)],
    entries: &[usize],
    insns: &[Insn],
    fstarts: &HashSet<u64>,
    blind: &HashSet<usize>,
) -> FlagFacts {
    let inn = flag_origins(edges, entries, insns, fstarts, blind);
    let addrs: HashSet<u64> = insns.iter().map(|i| i.address).collect();
    let mut out = FlagFacts::default();
    let last: i64 = (0..edges.len())
        .filter(|&n| inn[n].is_some())
        .map(|n| n as i64)
        .max()
        .unwrap_or(-1);
    for (n, t) in parts {
        let o: OS = if *n >= 0 && (n.unsigned_abs() as usize) < inn.len() {
            inn[*n as usize].clone().unwrap_or_default()
        } else {
            OS::new()
        };
        if *n < 0
            && t.contains("GD_SPILLR")
            && last >= 0
            && !is_no_fall(&insns[last as usize].mnemonic)
        {
            if let Some(il) = &inn[last as usize] {
                let fo = flag_out(&insns[last as usize], il, fstarts, edges[last as usize].1);
                out.ret.extend(fo);
            }
        }
        if *n < 0 || o.is_empty() {
            continue;
        }
        if flag_read(t) {
            out.local.extend(o.iter().cloned());
        }
        if t.contains("GD_SPILLR") {
            out.ret.extend(o.iter().cloned());
        }
        for g in re_site().captures_iter(t) {
            let key = u64::from_str_radix(&g[1], 16).unwrap_or(0);
            out.sites.entry(key).or_default().extend(o.iter().cloned());
        }
    }
    for (n, ins) in insns.iter().enumerate() {
        if inn[n].is_none() {
            continue;
        }
        let m = ins.mnemonic.as_str();
        if (is_branch_imm(m) || m.starts_with("b.") || m.starts_with("bc."))
            && !ins.operands.is_empty()
            && ins.operands.last().unwrap().ty == OP_IMM
        {
            let t = ins.operands.last().unwrap().imm as u64;
            if !addrs.contains(&t) {
                if fstarts.contains(&t) {
                    out.tails.insert(t);
                } else {
                    out.stails.insert(t);
                }
            }
        }
        if m == "br" {
            out.itail = true;
        }
    }
    out
}

// Flag read search (Python FLAG_READ has a negative lookahead)
pub fn flag_read(t: &str) -> bool {
    for m in re_flag_read().find_iter(t) {
        let s = m.start();
        let e = m.end();
        if s > 0 && t.as_bytes()[s - 1] == b'&' {
            continue;
        }
        let bytes = t.as_bytes();
        let mut i = e;
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' && !(i + 1 < bytes.len() && bytes[i + 1] == b'=') {
            continue;
        }
        return true;
    }
    false
}

// ---------- edges and dirty masks ----------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Site {
    pub kind: char,
    pub val: u64,
}

pub fn flow_edges(
    insns: &[Insn],
    reached: &HashSet<u64>,
    cases: &HashSet<u64>,
    shared: Option<&HashMap<usize, usize>>,
) -> Vec<(Vec<usize>, bool)> {
    let at: HashMap<u64, usize> = insns
        .iter()
        .enumerate()
        .map(|(n, i)| (i.address, n))
        .collect();
    let mut sorted_cases: Vec<u64> = cases.iter().copied().collect();
    sorted_cases.sort();
    let mut out = Vec::with_capacity(insns.len());
    for (n, ins) in insns.iter().enumerate() {
        let m = ins.mnemonic.as_str();
        if !reached.contains(&ins.address) || m == DATA_MNEMONIC {
            out.push((vec![], false));
            continue;
        }
        let mut tg: Vec<u64> = Vec::new();
        if let Some(shared) = shared {
            if let Some(&br) = shared.get(&n) {
                tg.push(insns[br].address);
            } else if m == "br" {
                tg.extend(sorted_cases.iter().copied());
            } else if (is_branch_imm(m) || m.starts_with("b.") || m.starts_with("bc."))
                && !ins.operands.is_empty()
                && ins.operands.last().unwrap().ty == OP_IMM
            {
                tg.push(ins.operands.last().unwrap().imm as u64);
            }
        } else if m == "br" {
            tg.extend(sorted_cases.iter().copied());
        } else if (is_branch_imm(m) || m.starts_with("b.") || m.starts_with("bc."))
            && !ins.operands.is_empty()
            && ins.operands.last().unwrap().ty == OP_IMM
        {
            tg.push(ins.operands.last().unwrap().imm as u64);
        }
        let mut succ: Vec<usize> = Vec::new();
        for t in tg {
            if let Some(&idx) = at.get(&t) {
                if reached.contains(&t) {
                    succ.push(idx);
                }
            }
        }
        if !is_no_fall(m) && n + 1 < insns.len() {
            succ.push(n + 1);
        }
        out.push((succ, m == "bl" || m == "blr"));
    }
    out
}

pub fn dirty_in(
    edges: &[(Vec<usize>, bool)],
    writes: &[u128],
    entries: &[usize],
    edge_clean: Option<&HashMap<(usize, usize), u128>>,
    keep: u128,
    after_call: u128,
) -> Vec<Option<u128>> {
    let mut din: Vec<Option<u128>> = vec![None; edges.len()];
    let mut work: Vec<usize> = Vec::new();
    for &e in entries {
        if din[e].is_none() {
            din[e] = Some(0);
            work.push(e);
        }
    }
    while let Some(n) = work.pop() {
        let (succ, call) = &edges[n];
        let dn = din[n].unwrap();
        let out = if *call {
            ((dn | writes[n]) & keep) | after_call
        } else {
            dn | writes[n]
        };
        for &s in succ {
            let o = if let Some(ec) = edge_clean {
                out & !ec.get(&(n, s)).copied().unwrap_or(0)
            } else {
                out
            };
            let need = match din[s] {
                None => true,
                Some(d) => (d | o) != d,
            };
            if need {
                din[s] = Some(din[s].map(|d| d | o).unwrap_or(o));
                work.push(s);
            }
        }
    }
    din
}

pub fn loop_entry_spills(
    edges: &[(Vec<usize>, bool)],
    writes: &[u128],
    din: &[Option<u128>],
    texts: &HashMap<usize, String>,
    insns: &[Insn],
) -> HashMap<(usize, usize), u128> {
    let mut last: BTreeMap<usize, usize> = BTreeMap::new();
    let mut preds: HashMap<usize, HashSet<usize>> = HashMap::new();
    let mut ncall: Vec<usize> = vec![0];
    for (n, (succ, call)) in edges.iter().enumerate() {
        ncall.push(ncall.last().unwrap() + if *call { 1 } else { 0 });
        for &s in succ {
            if s <= n {
                let e = last.entry(s).or_insert(n);
                if n > *e {
                    *e = n;
                }
            } else {
                preds.entry(s).or_default().insert(n);
            }
        }
    }
    let mut out = HashMap::new();
    for (h, l) in last.iter() {
        let h = *h;
        let l = *l;
        if ncall[l + 1] == ncall[h] {
            continue;
        }
        let mut inloop = 0u128;
        for n in h..=l {
            inloop |= writes[n];
        }
        let mut ps: Vec<usize> = preds.get(&h).map(|s| s.iter().copied().collect()).unwrap_or_default();
        ps.sort();
        for p in ps {
            if din[p].is_none() || edges[p].1 {
                continue;
            }
            let m = (din[p].unwrap() | writes[p]) & reg_bits() & !inloop;
            let fall = h == p + 1 && !is_no_fall(&insns[p].mnemonic);
            let go = format!("goto L_{:x};", insns[h].address);
            if m != 0 && (fall || texts.get(&p).map(|t| t.contains(&go)).unwrap_or(false)) {
                out.insert((p, h), m);
            }
        }
    }
    out
}

pub fn prune_spills(
    edges: &[(Vec<usize>, bool)],
    writes: &[u128],
    entries: &[usize],
    spills: &HashMap<(usize, usize), u128>,
    keep: u128,
    split: bool,
) -> HashMap<(usize, usize), u128> {
    if spills.is_empty() {
        return spills.clone();
    }
    let after = if split {
        all_local_bits() & !abi_out() & !keep
    } else {
        0
    };
    let din = dirty_in(edges, writes, entries, Some(spills), keep, after);
    let mut out = HashMap::new();
    for (&(p, h), &m0) in spills {
        let mask = if let Some(d) = din[p] {
            m0 & (d | writes[p])
        } else {
            m0
        };
        if mask != 0 {
            out.insert((p, h), mask);
        }
    }
    out
}

pub fn cs_compact(mask: u128) -> u128 {
    let mut out = 0u128;
    for (k, &b) in cs_order().iter().enumerate() {
        if (mask >> b) & 1 != 0 {
            out |= 1u128 << k;
        }
    }
    out
}

pub fn abi_split(mask: u128, keep: u128, fwrap: &str, split: bool, cond: &str) -> String {
    if !split || (mask & !keep) == 0 {
        return spill_of(mask, fwrap);
    }
    spill_of(mask & keep, fwrap)
        + &format!("\n#if {}\n{}\n#endif\n", cond, spill_of(mask & !keep, ""))
}

pub fn reg_names(mask: u128) -> String {
    let at = local_at();
    let mut out = Vec::new();
    for k in 0..(N_LOCAL as usize) {
        if (mask >> k) & 1 != 0 {
            out.push(at[k][3..].to_string());
        }
    }
    out.join(", ")
}

// ---------- path values ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PV {
    Unseen,
    Unknown,
    Known(i64),
}

fn pv_to_opt(v: PV) -> Option<i64> {
    match v {
        PV::Known(x) => Some(x),
        _ => None,
    }
}

pub fn path_values(
    succs: &[Vec<usize>],
    entries: &[usize],
    rejoin: &HashSet<usize>,
    calls: &[usize],
    first: Option<i64>,
    step: &dyn Fn(usize, Option<i64>) -> Option<i64>,
) -> Vec<PV> {
    let n = succs.len();
    let run = |join: bool| -> (Vec<PV>, HashSet<Option<i64>>) {
        let mut vals = vec![PV::Unseen; n];
        vals[0] = match first {
            Some(x) => PV::Known(x),
            None => PV::Unknown,
        };
        let go = |vals: &mut Vec<PV>, mut work: Vec<usize>| {
            while let Some(i) = work.pop() {
                let d = step(i, pv_to_opt(vals[i]));
                let dv = match d {
                    Some(x) => PV::Known(x),
                    None => PV::Unknown,
                };
                for &s in &succs[i] {
                    if vals[s] == PV::Unseen {
                        vals[s] = dv;
                        work.push(s);
                    } else if vals[s] != PV::Unknown && vals[s] != dv {
                        vals[s] = PV::Unknown;
                        work.push(s);
                    }
                }
            }
        };
        go(&mut vals, vec![0]);
        let mut seen: HashSet<Option<i64>> = HashSet::new();
        for &i in calls {
            if vals[i] != PV::Unseen {
                seen.insert(pv_to_opt(vals[i]));
            }
        }
        let back: Option<i64> = if join && seen.len() == 1 {
            seen.iter().next().copied().unwrap_or(None)
        } else {
            None
        };
        for &e in &entries[1..] {
            let v = if rejoin.contains(&e) {
                back
            } else {
                None
            };
            let vv = match v {
                Some(x) => PV::Known(x),
                None => PV::Unknown,
            };
            vals[e] = if vals[e] == PV::Unseen || vals[e] == vv {
                vv
            } else {
                PV::Unknown
            };
        }
        go(&mut vals, entries[1..].to_vec());
        let mut seen2: HashSet<Option<i64>> = HashSet::new();
        for &i in calls {
            if vals[i] != PV::Unseen {
                seen2.insert(pv_to_opt(vals[i]));
            }
        }
        (vals, seen2)
    };
    let (vals, seen) = run(!rejoin.is_empty());
    if rejoin.is_empty() || seen.len() <= 1 {
        vals
    } else {
        run(false).0
    }
}

pub fn sp_after(ins: &Insn, d: Option<i64>) -> Option<i64> {
    let d = d?;
    if !writes(ins).contains("sp") {
        return Some(d);
    }
    let ops = &ins.operands;
    let mem: Vec<&Operand> = ins.operands.iter().filter(|o| o.ty == OP_MEM).collect();
    if (ins.mnemonic == "add" || ins.mnemonic == "sub")
        && ops.len() == 3
        && ops[2].ty == OP_IMM
        && ins.reg_name(ops[1].reg) == "sp"
    {
        let sh = if ops[2].shift_type == SFT_LSL {
            ops[2].shift_value
        } else {
            0
        };
        let v = ops[2].imm << sh;
        return Some(if ins.mnemonic == "sub" { d - v } else { d + v });
    }
    if ins.writeback
        && !mem.is_empty()
        && ins.reg_name(mem[0].mem.base) == "sp"
        && mem[0].mem.index == 0
    {
        let inc = if ins.post_index {
            ops.last().map(|o| o.imm).unwrap_or(0)
        } else {
            mem[0].mem.disp
        };
        return Some(d + inc);
    }
    None
}

pub fn saved_by(ins: &Insn, d: Option<i64>) -> u128 {
    let d = match d {
        Some(d) => d,
        None => return 0,
    };
    if !SAVE_OPS.contains(&ins.mnemonic.as_str()) {
        return 0;
    }
    let mem: Vec<&Operand> = ins.operands.iter().filter(|o| o.ty == OP_MEM).collect();
    if mem.is_empty() || ins.reg_name(mem[0].mem.base) != "sp" || mem[0].mem.index != 0 {
        return 0;
    }
    let off = if ins.post_index { 0 } else { mem[0].mem.disp };
    if d + off >= 0 {
        return 0;
    }
    let mut names: Vec<String> = Vec::new();
    for o in &ins.operands {
        if o.ty != OP_REG {
            continue;
        }
        let r = ins.reg_name(o.reg);
        let b = r.as_bytes();
        if b.len() < 2 || !b[1..].iter().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if b[0] == b'x' {
            names.push(format!("gr_x{}", &r[1..]));
        } else if b[0] == b'd' || b[0] == b'q' {
            names.push(format!("gr_v{}", &r[1..]));
        }
    }
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    mask_of_names(refs) & abi_cs()
}

// ---------- abi check ----------

fn plain_writes(t: &str) -> Vec<String> {
    let bytes = t.as_bytes();
    let mut out = Vec::new();
    for c in re_plain_write().captures_iter(t) {
        let s = c.get(0).unwrap().start();
        if s > 0 {
            let p = bytes[s - 1] as char;
            if p.is_ascii_alphanumeric() || p == '_' || p == '&' || p == '.' || p == '>' {
                continue;
            }
        }
        if !c.get(2).map(|m| m.as_str().is_empty()).unwrap_or(true) {
            continue;
        }
        out.push(c[1].to_string());
    }
    out
}

fn local_writes(t: &str) -> Vec<String> {
    let mut out = Vec::new();
    for c in re_local_write().captures_iter(t) {
        if let Some(g1) = c.get(1) {
            out.push(g1.as_str().to_string());
        } else if let Some(g2) = c.get(2) {
            if c.get(3).map(|m| m.as_str().is_empty()).unwrap_or(true) {
                out.push(g2.as_str().to_string());
            }
        }
    }
    out
}

fn lane_writes(t: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for c in re_lane_write().captures_iter(t) {
        if !c.get(4).map(|m| m.as_str().is_empty()).unwrap_or(true) {
            continue;
        }
        out.push((
            c[1].to_string(),
            c[2].to_string(),
            c.get(3).map(|m| m.as_str()).unwrap_or("").to_string(),
        ));
    }
    out
}

fn results_paths(
    sites: &BTreeMap<usize, Site>,
    edges: &[(Vec<usize>, bool)],
    preds: &[Vec<usize>],
    kills: &[u128],
    insns: &[Insn],
) -> Vec<(Site, Option<Site>, u128)> {
    if sites.is_empty() {
        return Vec::new();
    }
    let mut links: Vec<((Site, Option<Site>), u128)> = Vec::new();
    let mut link_idx: HashMap<(Site, Option<Site>), usize> = HashMap::new();
    let mut add_link = |key: (Site, Option<Site>), mask: u128, links: &mut Vec<((Site, Option<Site>), u128)>, link_idx: &mut HashMap<(Site, Option<Site>), usize>| {
        if let Some(&i) = link_idx.get(&key) {
            links[i].1 |= mask;
        } else {
            link_idx.insert(key.clone(), links.len());
            links.push((key, mask));
        }
    };
    let mut work: Vec<(usize, Option<Site>, u128)> = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if sites.contains_key(&i) || ins.mnemonic == "ret" {
            work.push((i, sites.get(&i).cloned(), abi_not_out()));
        }
    }
    for (i, ref_) in sites.iter() {
        if !edges[*i].1 {
            add_link(
                (ref_.clone(), None),
                abi_not_out(),
                &mut links,
                &mut link_idx,
            );
        }
    }
    let mut seen: HashMap<(usize, Option<Site>), u128> = HashMap::new();
    while let Some((i, consumer, mask0)) = work.pop() {
        let key = (i, consumer.clone());
        let mut mask = mask0 & !seen.get(&key).copied().unwrap_or(0);
        if mask == 0 {
            continue;
        }
        *seen.entry(key).or_insert(0) |= mask;
        for &pred in &preds[i] {
            if edges[pred].1 && sites.contains_key(&pred) {
                let k2 = (sites[&pred].clone(), consumer.clone());
                add_link(k2, mask, &mut links, &mut link_idx);
            } else if mask & !kills[pred] != 0 {
                work.push((pred, consumer.clone(), mask & !kills[pred]));
            }
        }
        let _ = &mut mask;
    }
    links.into_iter().map(|((s, d), m)| (s, d, m)).collect()
}

#[derive(Clone, Debug, Default)]
pub struct AbiFn {
    pub reads: u128, // incoming | back (named `reads` in Python tuple)
    pub writes: u128,
    pub calls: Vec<(Site, u128, u128)>,
    pub flat: bool,
    pub late: Vec<(Site, u128)>,
    pub paths: Vec<(Site, Option<Site>, u128)>,
    pub passed: u128,
}

pub fn flow_masks(
    vals: &mut [Option<u128>],
    mut work: Vec<usize>,
    succs: &[Vec<usize>],
    step: &dyn Fn(usize, u128) -> u128,
    use_and: bool,
) {
    while let Some(i) = work.pop() {
        let o = step(i, vals[i].unwrap());
        for &s in &succs[i] {
            let v = match vals[s] {
                None => o,
                Some(old) => {
                    if use_and {
                        old & o
                    } else {
                        old | o
                    }
                }
            };
            if vals[s] != Some(v) {
                vals[s] = Some(v);
                work.push(s);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn abi_check(
    parts: &[(i64, String)],
    edges: &[(Vec<usize>, bool)],
    entries: &[usize],
    insns: &[Insn],
    noret: &HashSet<u64>,
    brt: Option<&HashMap<usize, Vec<usize>>>,
    sites_in: Option<&BTreeMap<usize, Site>>,
    blind: &HashSet<usize>,
    rejoin: &HashSet<usize>,
) -> (HashMap<usize, u128>, AbiFn, HashMap<usize, u128>) {
    let n = edges.len();
    let mut texts: HashMap<usize, String> = HashMap::new();
    for (i, t) in parts {
        if *i >= 0 {
            let e = texts.entry(*i as usize).or_default();
            e.push_str(t);
            e.push('\n');
        }
    }
    let mut rd = vec![0u128; n];
    let mut kl = vec![0u128; n];
    let mut anyw = vec![0u128; n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (&i, t0) in texts.iter() {
        let mut t = t0.clone();
        if re_dead_dest().is_match(&t) && re_d().find_iter(&t).count() == 1 {
            t = re_dead_dest().replace_all(&t, "").into_owned();
        }
        let mut occ: HashMap<String, usize> = HashMap::new();
        for m in re_local_name().find_iter(&t) {
            *occ.entry(m.as_str().to_string()).or_insert(0) += 1;
        }
        let mut whole: HashMap<String, usize> = HashMap::new();
        for w in plain_writes(&t) {
            *whole.entry(w).or_insert(0) += 1;
        }
        let mut lanes: HashMap<String, usize> = HashMap::new();
        let mut cover: HashMap<String, HashSet<usize>> = HashMap::new();
        for (r, f, k) in lane_writes(&t) {
            *lanes.entry(r.clone()).or_insert(0) += 1;
            if f.starts_with('v') {
                cover.insert(r, (0..16).collect());
            } else {
                let w: usize = match f.as_str() {
                    "u8" => 1,
                    "u16" => 2,
                    "u32" => 4,
                    "u64" => 8,
                    "f32" => 4,
                    "f64" => 8,
                    _ => 1,
                };
                let kk: usize = k.parse().unwrap_or(0);
                cover
                    .entry(r)
                    .or_default()
                    .extend(kk * w..kk * w + w);
            }
        }
        let mut rd_names: Vec<String> = Vec::new();
        for (x, c) in occ.iter() {
            if *c > *whole.get(x).unwrap_or(&0) + *lanes.get(x).unwrap_or(&0) {
                rd_names.push(x.clone());
            }
        }
        let refs: Vec<&str> = rd_names.iter().map(|s| s.as_str()).collect();
        rd[i] = mask_of_names(refs) & !nzcv_bits();
        kl[i] = if t.contains("if (") {
            0
        } else {
            let mut names: Vec<String> = whole.keys().cloned().collect();
            for (r, c) in cover.iter() {
                if c.len() >= 16 {
                    names.push(r.clone());
                }
            }
            let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
            mask_of_names(refs)
        };
        let mut names: Vec<String> = whole.keys().cloned().collect();
        names.extend(lanes.keys().cloned());
        let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
        anyw[i] = mask_of_names(refs);
    }
    let mut succs: Vec<Vec<usize>> = Vec::with_capacity(n);
    for (i, (succ, call)) in edges.iter().enumerate() {
        let ins = &insns[i];
        let s = if blind.contains(&i)
            || (*call
                && ins.mnemonic == "bl"
                && !ins.operands.is_empty()
                && ins.operands[0].ty == OP_IMM
                && noret.contains(&(ins.operands[0].imm as u64)))
        {
            Vec::new()
        } else if ins.mnemonic == "br" {
            if let Some(brt) = brt {
                if let Some(v) = brt.get(&i) {
                    v.clone()
                } else {
                    succ.iter().copied().filter(|x| *x != 0).collect()
                }
            } else {
                succ.iter().copied().filter(|x| *x != 0).collect()
            }
        } else {
            succ.clone()
        };
        succs.push(s);
    }
    for i in 0..n {
        if edges[i].1 {
            kl[i] |= abi_clobber();
        }
        for &s in &succs[i] {
            preds[s].push(i);
        }
    }
    let call_at: Vec<usize> = edges
        .iter()
        .enumerate()
        .filter(|(_, (_, c))| *c)
        .map(|(i, _)| i)
        .collect();
    let spd = path_values(&succs, entries, rejoin, &call_at, Some(0), &|i, d| {
        sp_after(&insns[i], d)
    });
    let mut sv = vec![0u128; n];
    for i in 0..n {
        if spd[i] != PV::Unseen {
            sv[i] = saved_by(&insns[i], pv_to_opt(spd[i]));
        }
    }
    let mut saved: Vec<Option<u128>> = vec![None; n];
    let mut entry: Vec<Option<u128>> = vec![None; n];
    saved[0] = Some(0);
    entry[0] = Some(all_local_bits());
    flow_masks(
        &mut saved,
        vec![0],
        &succs,
        &|i, v| v | sv[i],
        true,
    );
    let restores: HashSet<usize> = insns
        .iter()
        .enumerate()
        .filter(|(i, ins)| {
            anyw[*i] & abi_cs() != 0
                && ins.mnemonic.starts_with("ld")
                && ins.operands.iter().any(|o| {
                    o.ty == OP_MEM
                        && matches!(ins.reg_name(o.mem.base), "sp" | "fp" | "x29")
                })
        })
        .map(|(i, _)| i)
        .collect();
    fn entry_step_fn(
        i: usize,
        v: u128,
        saved: &[Option<u128>],
        restores: &HashSet<usize>,
        anyw: &[u128],
        kl: &[u128],
    ) -> u128 {
        let restored = if restores.contains(&i) {
            anyw[i] & saved[i].unwrap_or(0)
        } else {
            0
        };
        (v & !kl[i]) | restored
    }
    flow_masks(
        &mut entry,
        vec![0],
        &succs,
        &|i, v| entry_step_fn(i, v, &saved, &restores, &anyw, &kl),
        false,
    );
    let at_calls: Vec<usize> = edges
        .iter()
        .enumerate()
        .filter(|(i, (_, c))| *c && saved[*i].is_some())
        .map(|(i, _)| i)
        .collect();
    for &e in &entries[1..] {
        let mut s = abi_cs();
        for &i in &at_calls {
            s &= sv[i] | saved[i].unwrap();
        }
        let mut v = 0u128;
        for &i in &at_calls {
            v |= entry_step_fn(i, entry[i].unwrap_or(0), &saved, &restores, &anyw, &kl);
        }
        if !rejoin.contains(&e) {
            s = 0;
            v = reg_bits();
        }
        saved[e] = Some(saved[e].map(|x| x & s).unwrap_or(s));
        entry[e] = Some(entry[e].map(|x| x | v).unwrap_or(v));
    }
    flow_masks(&mut saved, entries[1..].to_vec(), &succs, &|i, v| v | sv[i], true);
    flow_masks(
        &mut entry,
        entries[1..].to_vec(),
        &succs,
        &|i, v| entry_step_fn(i, v, &saved, &restores, &anyw, &kl),
        false,
    );
    let raw = rd.clone();
    for i in 0..n {
        rd[i] &= !sv[i];
    }
    let exit_live = abi_out() & !nzcv_bits();
    let mut live = vec![0u128; n];
    let mut work: Vec<usize> = (0..n).collect();
    while let Some(i) = work.pop() {
        let mut out = if succs[i].is_empty() || insns[i].mnemonic == "br" {
            exit_live
        } else {
            0
        };
        for &s in &succs[i] {
            out |= live[s];
        }
        let v = rd[i] | (out & !kl[i]);
        if v != live[i] {
            live[i] = v;
            work.extend(preds[i].iter().copied());
        }
    }
    let mut late: HashMap<usize, u128> = HashMap::new();
    for (i, (_, call)) in edges.iter().enumerate() {
        if *call {
            let mut after = if blind.contains(&i) { abi_not_out() } else { 0 };
            for &s in &succs[i] {
                after |= live[s];
            }
            if after & abi_not_out() != 0 {
                late.insert(i, after & abi_not_out());
            }
        }
    }
    let mut wrote = 0u128;
    for i in 0..n {
        if let Some(si) = saved[i] {
            wrote |= anyw[i] & abi_cs() & !si;
        }
    }
    let empty_sites: BTreeMap<usize, Site> = BTreeMap::new();
    let sites = sites_in.unwrap_or(&empty_sites);
    let inputs = abi_extra() | abi_not_out();
    let mut calls = Vec::new();
    for (i, r) in sites.iter() {
        let ent = entry[*i].unwrap_or(inputs) & inputs;
        calls.push((r.clone(), ent, saved[*i].unwrap_or(0)));
    }
    let mut incoming = 0u128;
    for &e in entries {
        if !rejoin.contains(&e) {
            incoming |= live[e] & inputs;
        }
    }
    let mut passed = 0u128;
    for (i, ins) in insns.iter().enumerate() {
        if ins.mnemonic == "ret" {
            passed |= entry[i].unwrap_or(0) & abi_not_out();
        }
    }
    let reads: Vec<(Site, u128)> = late
        .iter()
        .filter(|(i, _)| sites.contains_key(i))
        .map(|(i, m)| (sites[i].clone(), *m))
        .collect();
    let paths = results_paths(sites, edges, &preds, &kl, insns);
    let (unread, back) = saved_reads(
        insns, &succs, &preds, entries, &spd, &sv, &anyw, &kl, &raw, rejoin, &call_at,
    );
    let mut flat = true;
    for w in &anyw {
        if (w >> local_bit("gr_x29")) & 1 != 0 {
            flat = false;
            break;
        }
    }
    if flat {
        for (k, (succ, _)) in edges.iter().enumerate() {
            for &s in succ {
                if k + 1 < n || insns[k].mnemonic != "br" {
                    if s != k + 1 {
                        flat = false;
                        break;
                    }
                }
            }
            if !flat {
                break;
            }
        }
    }
    let fn_facts = AbiFn {
        reads: incoming | back,
        writes: wrote,
        calls,
        flat,
        late: reads,
        paths,
        passed,
    };
    let cse = if late.is_empty() { unread } else { HashMap::new() };
    (late, fn_facts, cse)
}

#[allow(clippy::too_many_arguments)]
pub fn saved_reads(
    insns: &[Insn],
    succs: &[Vec<usize>],
    preds: &[Vec<usize>],
    entries: &[usize],
    spd: &[PV],
    sv: &[u128],
    anyw: &[u128],
    kl: &[u128],
    raw: &[u128],
    rejoin: &HashSet<usize>,
    call_at: &[usize],
) -> (HashMap<usize, u128>, u128) {
    let n = insns.len();
    let every = all_local_bits();
    let mut must: Vec<Option<u128>> = vec![None; n];
    must[0] = Some(every);
    flow_masks(&mut must, vec![0], succs, &|i, v| v & !anyw[i], true);
    let span = |ins: &Insn, d: i64| -> (i64, i64, Vec<String>) {
        let m = ins
            .operands
            .iter()
            .find(|o| o.ty == OP_MEM)
            .unwrap()
            .mem
            .clone();
        let regs: Vec<String> = ins
            .operands
            .iter()
            .filter(|o| o.ty == OP_REG)
            .map(|o| ins.reg_name(o.reg).to_string())
            .collect();
        let a = d + if ins.post_index { 0 } else { m.disp };
        let size = NARROW_ACCESS
            .iter()
            .find(|(k, _)| *k == ins.mnemonic)
            .map(|(_, v)| *v)
            .unwrap_or(0);
        let mut total: i64 = 0;
        for r in &regs {
            let sz = if size != 0 {
                size
            } else {
                match r.chars().next().unwrap_or(' ') {
                    'q' | 'v' => 16,
                    'x' | 'd' => 8,
                    'w' | 's' => 4,
                    'h' => 2,
                    'b' => 1,
                    _ => 16,
                }
            };
            total += sz;
        }
        (a, a + total, regs)
    };
    let mut slots: Vec<(usize, u128, i64, i64)> = Vec::new();
    for i in 0..n {
        let mi = must[i];
        if sv[i] == 0 || mi.is_none() {
            continue;
        }
        let d = match spd[i] {
            PV::Known(d) => d,
            _ => continue,
        };
        if sv[i] & !mi.unwrap() != 0 {
            continue;
        }
        let (a, _e, regs) = span(&insns[i], d);
        let mut mapped: Vec<String> = Vec::new();
        for r in &regs {
            let b = r.as_bytes();
            if b.len() < 2 || !b[1..].iter().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if b[0] == b'x' {
                mapped.push(format!("gr_x{}", &r[1..]));
            } else if b[0] == b'd' {
                mapped.push(format!("gr_v{}", &r[1..]));
            }
        }
        let refs: Vec<&str> = mapped.iter().map(|s| s.as_str()).collect();
        if mask_of_names(refs) != sv[i] || regs.len() != sv[i].count_ones() as usize {
            continue;
        }
        for (k, r) in regs.iter().enumerate() {
            let b = r.as_bytes();
            if b.len() < 2 || !b[1..].iter().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let nm = if b[0] == b'x' {
                format!("gr_x{}", &r[1..])
            } else {
                format!("gr_v{}", &r[1..])
            };
            slots.push((
                i,
                1u128 << local_bit(&nm),
                a + 8 * k as i64,
                a + 8 * k as i64 + 8,
            ));
        }
    }
    if slots.is_empty() {
        return (HashMap::new(), 0);
    }
    let fp_step = |i: usize, d: Option<i64>| -> Option<i64> {
        let ins = &insns[i];
        if !writes(ins).contains("x29") {
            return d;
        }
        let o = &ins.operands;
        if (ins.mnemonic == "add" || ins.mnemonic == "mov")
            && (o.len() == 2 || o.len() == 3)
            && o.get(1).map(|x| x.ty == OP_REG && ins.reg_name(x.reg) == "sp").unwrap_or(false)
            && (o.len() == 2
                || (o[2].ty == OP_IMM && o[2].shift_type == 0))
            && matches!(spd[i], PV::Known(_))
        {
            let base = match spd[i] {
                PV::Known(x) => x,
                _ => return None,
            };
            return Some(base + if o.len() == 3 { o[2].imm } else { 0 });
        }
        None
    };
    let fpd = path_values(succs, entries, rejoin, call_at, None, &fp_step);
    let access = |ins: &Insn, j: usize| -> Acc {
        let mem: Vec<&Operand> = ins.operands.iter().filter(|o| o.ty == OP_MEM).collect();
        let base = if mem.is_empty() {
            String::new()
        } else {
            ins.reg_name(mem[0].mem.base).to_string()
        };
        if base != "sp" && base != "x29" && base != "fp" {
            return Acc::NotStack;
        }
        let d = if base == "sp" { spd[j] } else { fpd[j] };
        let dv = match d {
            PV::Known(x) => x,
            _ => return Acc::Unknown,
        };
        if mem.is_empty() || mem[0].mem.index != 0 {
            return Acc::Unknown;
        }
        let (a, e, _r) = span(ins, dv);
        Acc::Span(a, std::cmp::max(e, a + 1))
    };
    let mut gen = vec![0u128; n];
    let mut kill = vec![0u128; n];
    for (j, ins) in insns.iter().enumerate() {
        if ins.mnemonic.starts_with("st") && ins.mnemonic != DATA_MNEMONIC {
            if let Acc::Span(r0, r1) = access(ins, j) {
                for (k, (i, _b, a, e)) in slots.iter().enumerate() {
                    if *i == j {
                        gen[j] |= 1u128 << k;
                    } else if r0 <= *a && *e <= r1 {
                        kill[j] |= 1u128 << k;
                    }
                }
            }
        }
    }
    let mut held: Vec<Option<u128>> = vec![None; n];
    held[0] = Some(0);
    for &e in &entries[1..] {
        held[e] = Some((1u128 << slots.len()) - 1);
    }
    let mut init_entries: Vec<usize> = vec![0];
    init_entries.extend(entries[1..].iter().copied());
    flow_masks(
        &mut held,
        init_entries,
        succs,
        &|i, v| (v & !kill[i]) | gen[i],
        false,
    );
    let mut live = vec![0u128; n];
    let mut work: Vec<usize> = (0..n).collect();
    while let Some(i) = work.pop() {
        let mut out = 0u128;
        for &s in &succs[i] {
            out |= live[s];
        }
        let v = raw[i] | (out & !kl[i]);
        if v != live[i] {
            live[i] = v;
            work.extend(preds[i].iter().copied());
        }
    }
    let mut read = 0u128;
    let mut used: HashSet<usize> = HashSet::new();
    for (j, ins) in insns.iter().enumerate() {
        let hj = match held[j] {
            Some(h) if h != 0 => h,
            _ => continue,
        };
        if !ins.mnemonic.starts_with("ld") || ins.mnemonic == DATA_MNEMONIC {
            continue;
        }
        let r2 = access(ins, j);
        if matches!(r2, Acc::NotStack) {
            continue;
        }
        let mut after = 0u128;
        for &s in &succs[j] {
            after |= live[s];
        }
        let dest = anyw[j] & !(1u128 << local_bit("gr_sp"));
        if dest & !abi_cs() == 0 && dest & after == 0 {
            continue;
        }
        for (k, (i, b, a, e)) in slots.iter().enumerate() {
            if (hj >> k) & 1 != 0 {
                let hit = match r2 {
                    Acc::Unknown => true,
                    Acc::Span(r0, r1) => *a < r1 && r0 < *e,
                    Acc::NotStack => false,
                };
                if hit {
                    read |= *b;
                    used.insert(*i);
                }
            }
        }
    }
    let unread = if entries.len() <= 1 {
        let mut m = HashMap::new();
        for (i, _b, _a, _e) in &slots {
            if !used.contains(i) {
                m.insert(*i, sv[*i]);
            }
        }
        m
    } else {
        HashMap::new()
    };
    (unread, read)
}

#[derive(Clone, Copy, Debug)]
enum Acc {
    NotStack,
    Unknown,
    Span(i64, i64),
}

// ---------- spill placement / localization ----------

pub fn place_edge_spills(
    parts: &[(i64, String)],
    spills: &HashMap<(usize, usize), u128>,
    insns: &[Insn],
    split: bool,
    cond: &str,
) -> Vec<(i64, String)> {
    let mut by_pred: HashMap<usize, Vec<(usize, u128)>> = HashMap::new();
    for (&(p, h), &m) in spills {
        by_pred.entry(p).or_default().push((h, m));
    }
    let mut last_part: HashMap<i64, usize> = HashMap::new();
    for (k, (n, _t)) in parts.iter().enumerate() {
        if *n >= 0 {
            last_part.insert(*n, k);
        }
    }
    let mut out = Vec::new();
    for (k, (n, t0)) in parts.iter().enumerate() {
        let mut t = t0.clone();
        if *n >= 0 {
            if let Some(v) = by_pred.get(&(*n as usize)) {
                for (h, m) in v {
                    let go = format!("goto L_{:x};", insns[*h].address);
                    let rep = format!("{{ {}{} }}", abi_split(*m, abi_in(), "", split, cond), go);
                    t = t.replace(&go, &rep);
                }
            }
        }
        out.push((*n, t));
        if *n >= 0 && last_part.get(n) == Some(&k) {
            if let Some(v) = by_pred.get(&(*n as usize)) {
                for (h, m) in v {
                    if *h == (*n as usize) + 1 && !is_no_fall(&insns[*n as usize].mnemonic) {
                        out.push((
                            *n,
                            "  ".to_string() + &abi_split(*m, abi_in(), "", split, cond),
                        ));
                    }
                }
            }
        }
    }
    out
}

pub fn cs_keep(t: &str, mask: u128, start: u64) -> String {
    let hits: Vec<(usize, usize, String)> = re_cs_store()
        .captures_iter(t)
        .filter_map(|m| {
            let name = m
                .get(1)
                .or_else(|| m.get(2))
                .map(|x| x.as_str())?;
            if (mask >> local_bit(name)) & 1 != 0 {
                let full = m.get(0).unwrap();
                Some((
                    full.start(),
                    full.end(),
                    full.as_str().to_string(),
                ))
            } else {
                None
            }
        })
        .collect();
    if hits.len() != mask.count_ones() as usize {
        return t.to_string();
    }
    let keep = CSE_KEEP.replace("%x", &format!("{:x}", start));
    let mut out = String::new();
    let mut pos = 0usize;
    for (s, e, txt) in hits {
        out.push_str(&t[pos..s]);
        out.push_str(&format!("\n#if {}\n{}\n#endif\n", keep, txt));
        pos = e;
    }
    out.push_str(&t[pos..]);
    out
}

#[derive(Clone, Debug)]
pub struct LiftFacts {
    pub local: OS,
    pub ret: OS,
    pub sites: HashMap<u64, OS>,
    pub tails: HashSet<u64>,
    pub stails: HashSet<u64>,
    pub itail: bool,
    pub abi_fn: Option<AbiFn>,
}

impl Default for LiftFacts {
    fn default() -> Self {
        LiftFacts {
            local: OS::new(),
            ret: OS::new(),
            sites: HashMap::new(),
            tails: HashSet::new(),
            stails: HashSet::new(),
            itail: false,
            abi_fn: None,
        }
    }
}

impl LiftFacts {
    pub fn is_any(&self) -> bool {
        !self.local.is_empty()
            || !self.ret.is_empty()
            || !self.sites.is_empty()
            || !self.tails.is_empty()
            || !self.stails.is_empty()
            || self.itail
            || self.abi_fn.is_some()
    }
    pub fn from_flag_facts(f: FlagFacts) -> Self {
        LiftFacts {
            local: f.local,
            ret: f.ret,
            sites: f.sites,
            tails: f.tails,
            stails: f.stails,
            itail: f.itail,
            abi_fn: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn localize(
    parts_in: &[(i64, String)],
    edges: &[(Vec<usize>, bool)],
    entries: &[usize],
    regs: bool,
    insns: &[Insn],
    fstarts: &HashSet<u64>,
    blind: &HashSet<usize>,
    abi: bool,
    noret: &HashSet<u64>,
    brt: Option<&HashMap<usize, Vec<usize>>>,
    sites: Option<&BTreeMap<usize, Site>>,
    rejoin: &HashSet<usize>,
) -> (String, String, Option<LiftFacts>) {
    let parts: Vec<(i64, String)> = parts_in
        .iter()
        .map(|(n, t)| {
            (
                *n,
                if t.contains("return;") {
                    t.replace("return;", "GD_SPILLR return;")
                } else {
                    t.clone()
                },
            )
        })
        .collect();
    let lparts: Vec<(i64, String)> = parts
        .iter()
        .map(|(n, t)| {
            // Python: REG_REF.sub(local_of, t.replace("flags_add(c, ", "...")).replace("GD_SPW;", "c->SP=gr_sp; GD_SIGF;")
            let t2 = t.replace(
                "flags_add(c, ",
                "flags_add_l(&c->NF,&c->ZF,&c->CF,&c->VF, ",
            );
            let t3 = re_reg_ref()
                .replace_all(&t2, |caps: &regex::Captures| local_of_caps(caps))
                .into_owned();
            (*n, t3.replace("GD_SPW;", "c->SP=gr_sp; GD_SIGF;"))
        })
        .collect();
    let (late, fn_facts, cse) = if abi {
        abi_check(
            &lparts, edges, entries, insns, noret, brt, sites, blind, rejoin,
        )
    } else {
        (HashMap::new(), AbiFn::default(), HashMap::new())
    };
    let abi_flag = abi;
    if !regs {
        let joined: Vec<String> = parts
            .iter()
            .map(|(_, t)| {
                re_spill_mark()
                    .replace_all(t, "")
                    .replace(RELOAD, "")
                    .replace(TAIL, "return;")
            })
            .collect();
        let mut facts = LiftFacts::from_flag_facts(flag_facts(
            &lparts, edges, entries, insns, fstarts, blind,
        ));
        if abi_flag {
            facts.abi_fn = Some(fn_facts);
        }
        return (joined.join("\n"), String::new(), Some(facts));
    }
    let split = abi && entries.len() == 1;
    if split && !rejoin.is_empty() {
        panic!("a landing pad or setjmp return is an extra entry: its function is never split");
    }
    let parts: Vec<(i64, String)> = lparts
        .iter()
        .map(|(n, t)| {
            if split && *n >= 0 && cse.contains_key(&(*n as usize)) {
                (*n, cs_keep(t, cse[&(*n as usize)], insns[0].address))
            } else {
                (*n, t.clone())
            }
        })
        .collect();
    let mut writes = vec![0u128; edges.len()];
    let mut every = 0u128;
    let mut texts: HashMap<usize, String> = HashMap::new();
    for (n, t) in &parts {
        let names = local_writes(t);
        let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
        let w = mask_of_names(refs);
        every |= w;
        if *n >= 0 {
            writes[*n as usize] |= w;
            texts.entry(*n as usize).or_default().push_str(t);
        }
    }
    let keep = if split { abi_cs() } else { 0 };
    let din = dirty_in(edges, &writes, entries, None, keep, 0);
    let les = loop_entry_spills(edges, &writes, &din, &texts, insns);
    let spills = prune_spills(edges, &writes, entries, &les, keep, split);
    let mut parts = parts;
    let mut din = din;
    if !spills.is_empty() {
        let cond = format!("!GD_ABI || defined(GDA_K_{:x})", insns[0].address);
        parts = place_edge_spills(&parts, &spills, insns, split, &cond);
        din = dirty_in(edges, &writes, entries, Some(&spills), keep, 0);
    }
    let all_names: Vec<String> = parts
        .iter()
        .flat_map(|(_, t)| {
            re_local_name()
                .find_iter(t)
                .map(|m| m.as_str().to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    let refs: Vec<&str> = all_names.iter().map(|s| s.as_str()).collect();
    let used = mask_of_names(refs);
    let at = local_at();
    let names: Vec<String> = (0..(N_LOCAL as usize))
        .filter(|&k| (used >> k) & 1 != 0)
        .map(|k| at[k].clone())
        .collect();
    let mut reload = String::from(" ");
    for n in &names {
        if !split || (abi_back() >> local_bit(n)) & 1 != 0 {
            reload.push_str(&format!("{}={}; ", n, field_of(n)));
        }
    }
    let mut rest = String::new();
    for n in &names {
        if split && ((abi_back() | abi_cs()) >> local_bit(n)) & 1 == 0 {
            rest.push_str(&format!("{}={}; ", n, field_of(n)));
        }
    }
    let cs: Vec<String> = names
        .iter()
        .filter(|n| split && (abi_cs() >> local_bit(*n)) & 1 != 0)
        .cloned()
        .collect();
    let cs_of = |n: usize| -> String {
        if cs.is_empty() {
            return String::new();
        }
        let has_site = sites.map(|s| s.contains_key(&n)).unwrap_or(false);
        if !has_site {
            let mut body = String::new();
            for r in &cs {
                body.push_str(&format!("{}={}; ", r, field_of(r)));
            }
            return format!("\n#if !GD_ABI\n{}\n#endif\n", body);
        }
        let site = sites.unwrap().get(&n).unwrap().clone();
        let mut out = String::new();
        for r in &cs {
            let bit = local_bit(r);
            let pos = cs_order().iter().position(|x| *x == bit).unwrap();
            out.push_str(&format!(
                "\n#if !GD_ABI || (GDA_O_{:x} >> {} & 1)\n{}={};\n#endif\n",
                site.val,
                pos,
                r,
                field_of(r)
            ));
        }
        out
    };
    let mut site_map: HashMap<usize, String> = HashMap::new();
    if let Some(sites) = sites {
        for (i, r) in sites {
            site_map.insert(
                *i,
                format!(
                    " || defined(GDA_{}_{:x})",
                    if r.kind == 'd' { "X" } else { "G" },
                    r.val
                ),
            );
        }
    }
    let mut full = String::from(" ");
    for n in &names {
        full.push_str(&format!("{}={}; ", n, field_of(n)));
    }
    let reload_of = |n: usize| -> String {
        if !split {
            return full.clone();
        }
        if late.contains_key(&n) {
            return reload.clone() + &rest;
        }
        if rest.is_empty() {
            reload.clone()
        } else {
            reload.clone()
                + &format!(
                    "\n#if !GD_ABI{}\n{}\n#endif\n",
                    site_map.get(&n).cloned().unwrap_or_default(),
                    rest
                )
        }
    };
    let back = format!("!GD_ABI || defined(GDA_RET_{:x})", insns[0].address);
    let own = format!("GD_ABI && defined(GDA_K_{:x})", insns[0].address);
    let exit_cs = |mask: u128| -> String {
        if split && (mask & abi_cs()) != 0 {
            format!(
                "\n#if {}\n{}\n#endif\n",
                own,
                spill_of(mask & abi_cs(), "")
            )
        } else {
            String::new()
        }
    };
    let mut facts = LiftFacts::from_flag_facts(flag_facts(
        &parts, edges, entries, insns, fstarts, blind,
    ));
    if abi_flag {
        facts.abi_fn = Some(fn_facts);
    }
    let start = insns[0].address;
    let mut body: Vec<String> = Vec::new();
    for (n, t_in) in parts {
        let mut t = t_in.clone();
        let mut restore = if t.contains(RELOAD) {
            reload_of(n as usize)
        } else {
            String::new()
        };
        if t.contains("GD_SPILL") {
            let dn = if n < 0 { None } else { din[n as usize] };
            let mut mask = match dn {
                None => every,
                Some(d) => d | writes[n as usize],
            };
            let nidx = if n >= 0 { n as usize } else { usize::MAX };
            if t.contains(RELOAD)
                && split
                && !cs.is_empty()
                && t.contains("#ifdef GDL_")
                && t.contains("GD_ICALL(_t);")
            {
                let cond = "!GD_ABI".to_string() + site_map.get(&nidx).map(|s| s.as_str()).unwrap_or("");
                let save = abi_split(mask & abi_cs(), 0, "", true, &cond);
                let repl = format!("{{ {}GD_ICALL(_t);{} }}", save, cs_of(nidx));
                t = t.replace("GD_ICALL(_t);", &repl);
                mask &= !abi_cs();
            } else if t.contains(RELOAD) {
                restore.push_str(&cs_of(nidx));
            }
            let cur_t = t.clone();
            let rep = re_spill_mark()
                .replace_all(&cur_t, |m: &regex::Captures| -> String {
                    let g = m.get(1).map(|x| x.as_str()).unwrap_or("");
                    let is_r = g == "R";
                    let tail = cur_t.contains(TAIL);
                    let keepmask = if is_r {
                        abi_out()
                    } else if n >= 0 && late.contains_key(&(n as usize)) {
                        !abi_cs()
                    } else {
                        abi_in()
                    };
                    let condbase = if is_r || tail { back.clone() } else { "!GD_ABI".to_string() };
                    let cond = condbase + site_map.get(&nidx).map(|s| s.as_str()).unwrap_or("");
                    let mut s = abi_split(
                        mask,
                        keepmask,
                        &flag_wrap(g, start),
                        split,
                        &cond,
                    );
                    if is_r || tail {
                        s.push_str(&exit_cs(mask));
                    }
                    s
                })
                .into_owned();
            t = rep;
        }
        if t.contains("GD_") {
            t = t.replace(RELOAD, &restore).replace(TAIL, "return;");
        }
        body.push(t);
    }
    let decl: String = names
        .iter()
        .map(|n| format!("  {} {}={};\n", local_type(n), n, field_of(n)))
        .collect();
    (body.join("\n"), decl, Some(facts))
}
