// AArch64 -> C static recompiler (library) — Rust port of sbt/recompile.py.

use crate::a64::*;
use crate::cgen::*;
use crate::err::{catch_lift, notimpl, LiftError};
use crate::lift_neon;
use crate::lift_scalar::{self, py_repr_float};
use crate::recompile_abi::*;
use crate::recompile_cf::{
    self, const_val, find_def, is_branch_imm, is_no_fall, jump_edges, table_load, xname, Brs,
    Reader, DATA_MNEMONIC,
};
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

pub const C_PRELUDE: &str = include_str!("c_prelude.txt");
pub const UNDECODED_MARK: &str = "/* GD_UNDECODED_BR */";
pub const HUGE_SWITCH: usize = 256;
pub const SPILL: &str = "GD_SPILL ";
pub const RELOAD: &str = " GD_RELOAD";
pub const TAIL: &str = "GD_TAIL;";

fn sve_reg() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b(?:[zp]\d{1,2}|za\d*[hvbsdq]?)\b").unwrap())
}
fn nan_op() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"^\{ (?:V128 _[abd]=c->V\[\d+\]; )+V128 _r=\{0\}; .*c->V\[(\d+)\]=_r; \}$")
            .unwrap()
    })
}
fn nan_chk() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r" (?:gv4i|gv2l) _m=_r\.vf(?:32|64)!=_r\.vf(?:32|64); if \(__builtin_expect\(\(__builtin_ia32_movmsk(?:ps|pd)\(\((?:gv4f|gv2d)\)_m\) & \d+\)!=0, 0\)\) \{ _r\.vf(?:32|64)=n_fixv_\w+\(.*?\); \}").unwrap()
    })
}
fn flag_write_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"c->(?:NF|ZF|CF|VF)\s*=(=?)").unwrap())
}
fn sysreg_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b(midr|mpidr|revidr|id_[a-z0-9_]+)_el1\b").unwrap())
}

pub const SVE_ONLY: &[&str] = &[
    "addvl", "addpl", "rdvl", "cntb", "cnth", "cntw", "cntd", "incb", "inch", "incw", "incd",
    "decb", "dech", "decw", "decd", "ptrue", "ptrues", "pfalse", "setffr", "rdffr", "wrffr",
    "smstart", "smstop", "zero",
];

pub const SCALAR_FAMILIES: &[&str] = &[
    "add", "sub", "adds", "subs", "cmp", "cmn", "adc", "sbc", "adcs", "sbcs", "neg", "negs", "and",
    "orr", "eor", "ands", "tst", "bic", "orn", "eon", "mvn", "bics", "lsl", "lsr", "asr", "ror",
    "lslv", "lsrv", "asrv", "rorv", "sbfm", "ubfm", "bfm", "sbfiz", "sbfx", "ubfiz", "ubfx", "bfi",
    "bfxil", "bfc", "sxtb", "sxth", "sxtw", "uxtb", "uxth", "extr", "mul", "madd", "msub", "mneg",
    "smull", "umull", "smulh", "umulh", "smaddl", "umaddl", "smsubl", "umsubl", "udiv", "sdiv",
    "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "clz", "rbit",
    "rev", "rev16", "rev32", "cls",
];

fn fuse_setter(m: &str) -> Option<(&'static str, i32)> {
    Some(match m {
        "cmp" => ("sub", 0),
        "subs" => ("sub", 1),
        "negs" => ("sub", -1),
        "cmn" => ("add", 0),
        "adds" => ("add", 1),
        "tst" => ("and", 0),
        "ands" => ("and", 1),
        "fcmp" => ("fp", 0),
        "fcmpe" => ("fp", 0),
        _ => return None,
    })
}

fn fused_cc(kind: &str, cc: u32) -> Option<&'static str> {
    Some(match (kind, cc) {
        ("sub", 1) => "(U)gf_a==(U)gf_b",
        ("sub", 2) => "(U)gf_a!=(U)gf_b",
        ("sub", 3) => "(U)gf_a>=(U)gf_b",
        ("sub", 4) => "(U)gf_a<(U)gf_b",
        ("sub", 9) => "(U)gf_a>(U)gf_b",
        ("sub", 10) => "(U)gf_a<=(U)gf_b",
        ("sub", 11) => "(S)gf_a>=(S)gf_b",
        ("sub", 12) => "(S)gf_a<(S)gf_b",
        ("sub", 13) => "(S)gf_a>(S)gf_b",
        ("sub", 14) => "(S)gf_a<=(S)gf_b",
        ("sub", 5) => "(S)(U)(gf_a-gf_b)<0",
        ("sub", 6) => "(S)(U)(gf_a-gf_b)>=0",
        ("add", 1) => "(U)(gf_a+gf_b)==0",
        ("add", 2) => "(U)(gf_a+gf_b)!=0",
        ("add", 5) => "(S)(U)(gf_a+gf_b)<0",
        ("add", 6) => "(S)(U)(gf_a+gf_b)>=0",
        ("and", 1) => "(U)(gf_a&gf_b)==0",
        ("and", 2) => "(U)(gf_a&gf_b)!=0",
        ("and", 5) => "(S)(U)(gf_a&gf_b)<0",
        ("and", 6) => "(S)(U)(gf_a&gf_b)>=0",
        ("and", 11) => "(S)(U)(gf_a&gf_b)>=0",
        ("and", 12) => "(S)(U)(gf_a&gf_b)<0",
        ("and", 13) => "(S)(U)(gf_a&gf_b)>0",
        ("and", 14) => "(S)(U)(gf_a&gf_b)<=0",
        ("and", 3) => "0",
        ("and", 4) => "1",
        ("and", 9) => "0",
        ("and", 10) => "1",
        ("fp", 1) => "gf_fa==gf_fb",
        ("fp", 2) => "!(gf_fa==gf_fb)",
        ("fp", 3) => "!(gf_fa<gf_fb)",
        ("fp", 4) => "gf_fa<gf_fb",
        ("fp", 5) => "gf_fa<gf_fb",
        ("fp", 6) => "!(gf_fa<gf_fb)",
        ("fp", 7) => "(gf_fa!=gf_fa||gf_fb!=gf_fb)",
        ("fp", 8) => "!(gf_fa!=gf_fa||gf_fb!=gf_fb)",
        ("fp", 9) => "!(gf_fa<=gf_fb)",
        ("fp", 10) => "gf_fa<=gf_fb",
        ("fp", 11) => "gf_fa>=gf_fb",
        ("fp", 12) => "!(gf_fa>=gf_fb)",
        ("fp", 13) => "gf_fa>gf_fb",
        ("fp", 14) => "!(gf_fa>gf_fb)",
        _ => return None,
    })
}

fn loads(m: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match m {
        "ldr" => ("uint", None),
        "ldrb" => ("uint8_t", None),
        "ldrh" => ("uint16_t", None),
        "ldur" => ("uint", None),
        "ldurb" => ("uint8_t", None),
        "ldurh" => ("uint16_t", None),
        "ldrsb" => ("int8_t", Some("s")),
        "ldrsh" => ("int16_t", Some("s")),
        "ldrsw" => ("int32_t", Some("s")),
        "ldursb" => ("int8_t", Some("s")),
        "ldursh" => ("int16_t", Some("s")),
        "ldursw" => ("int32_t", Some("s")),
        _ => return None,
    })
}
fn stores(m: &str) -> Option<&'static str> {
    Some(match m {
        "str" => "uint",
        "strb" => "uint8_t",
        "strh" => "uint16_t",
        "stur" => "uint",
        "sturb" => "uint8_t",
        "sturh" => "uint16_t",
        _ => return None,
    })
}

fn flag_write_search(t: &str) -> bool {
    if t.contains("flags_add(") {
        return true;
    }
    for c in flag_write_re().captures_iter(t) {
        if c.get(1).map(|m| m.as_str().is_empty()).unwrap_or(true) {
            return true;
        }
    }
    false
}

pub fn trap_kind(ins: &Insn) -> &'static str {
    if ins.mnemonic == DATA_MNEMONIC {
        return "data";
    }
    if ins.mnemonic == "udf" {
        return "udf";
    }
    if ins.mnemonic == "mrs" && sysreg_re().is_match(&ins.op_str) {
        return "sysreg";
    }
    if SVE_ONLY.contains(&ins.mnemonic.as_str()) || sve_reg().is_match(&ins.op_str) {
        "sve"
    } else {
        ""
    }
}

fn mask_u64(w: u32) -> u128 {
    if w >= 128 {
        u128::MAX
    } else {
        (1u128 << w) - 1
    }
}

// per-instruction lifting
pub fn lift(ins: &Insn, fstarts: &HashSet<u64>, calls: &mut HashSet<u64>) -> String {
    let m = ins.mnemonic.as_str();
    let base_m = m.split('.').next().unwrap_or(m);
    let ops = &ins.operands;
    let r = |i: usize| -> (&'static str, u32, u32) {
        reg_parts(ins.reg_name(ops[i].reg))
    };
    if m == "stg" && !ins.writeback {
        return ";".to_string();
    }
    if matches!(
        m,
        "nop"
            | "hint"
            | "yield"
            | "prfm"
            | "prfum"
            | "pacibsp"
            | "autibsp"
            | "isb"
            | "pfm"
            | "autia1716"
            | "autib1716"
            | "pacia1716"
            | "pacib1716"
    ) {
        return ";".to_string();
    }
    if m == "xpaci" {
        let (k, i, _) = r(0);
        let v = rd(k, i, 64);
        return wr(
            k,
            i,
            64,
            &format!(
                "(({} & 0x0000ffffffffffffULL) | ((({} >> 55) & 1) ? 0xffff000000000000ULL : 0))",
                v, v
            ),
        );
    }
    if m == "udf" {
        return "__builtin_trap();".to_string();
    }
    if trap_kind(ins) == "sve" {
        return format!(
            "gd_die(\"SVE/SME instruction `{} {}` (this x86-64 host has no SVE/SME) at\", 0x{:x}ULL); return;",
            m, ins.op_str, ins.address
        );
    }
    if trap_kind(ins) == "sysreg" {
        return format!(
            "gd_die(\"EL1 system register read `{} {}` (no EL0 value to give) at\", 0x{:x}ULL); return;",
            m, ins.op_str, ins.address
        );
    }
    if m == "dmb" || m == "dsb" {
        return "__atomic_thread_fence(__ATOMIC_SEQ_CST);".to_string();
    }
    if lift_neon::is_mnemonic(base_m) && (has_vector(ins) || lift_neon::scalar_form(ins, base_m)) {
        return lift_neon::lift_neon(ins, base_m, ops);
    }
    if !has_vector(ins) && lift_scalar::mnemonics().contains(base_m) {
        return lift_scalar::lift_scalar(ins, base_m, ops);
    }
    if base_m == "mov" && ops.len() == 2 && ops[1].ty == OP_REG {
        let (dk, di, dw) = r(0);
        let (sk, si, _sw) = r(1);
        return wr(dk, di, dw, &rd(sk, si, dw));
    }
    if (base_m == "mov" || base_m == "movz") && ops.len() >= 2 && ops[1].ty == OP_IMM {
        let (dk, di, dw) = r(0);
        let sh = if ops[1].shift_type != 0 {
            ops[1].shift_value
        } else {
            0
        };
        let v = (ops[1].imm as i128) << sh;
        return wr(
            dk,
            di,
            dw,
            &format!("0x{:x}ULL", (v as u128) & mask_u64(dw)),
        );
    }
    if base_m == "movn" && ops.len() >= 2 && ops[1].ty == OP_IMM {
        let (dk, di, dw) = r(0);
        let sh = if ops[1].shift_type != 0 {
            ops[1].shift_value
        } else {
            0
        };
        let v = !((ops[1].imm as i128) << sh);
        return wr(
            dk,
            di,
            dw,
            &format!("0x{:x}ULL", (v as u128) & mask_u64(dw)),
        );
    }
    if base_m == "movk" && ops.len() >= 2 && ops[1].ty == OP_IMM {
        let (dk, di, dw) = r(0);
        let sh = if ops[1].shift_type != 0 {
            ops[1].shift_value
        } else {
            0
        };
        let mask = (!(0xFFFFu128 << sh)) & mask_u64(dw);
        let cur = rd(dk, di, dw);
        return wr(
            dk,
            di,
            dw,
            &format!(
                "(({} & 0x{:x}ULL) | 0x{:x}ULL)",
                cur,
                mask,
                (ops[1].imm as u128) << sh
            ),
        );
    }
    if has_vector(ins) && SCALAR_FAMILIES.contains(&base_m) {
        notimpl(format!("vector form of {}", base_m));
    }
    if matches!(
        base_m,
        "add" | "sub" | "adds" | "subs" | "cmp" | "cmn" | "adc" | "sbc" | "adcs" | "sbcs" | "neg"
            | "negs"
    ) {
        return lift_addsub(ins, base_m, ops);
    }
    if matches!(
        base_m,
        "and" | "orr" | "eor" | "ands" | "tst" | "bic" | "orn" | "eon" | "mvn" | "bics"
    ) {
        return lift_logic(ins, base_m, ops);
    }
    if matches!(
        base_m,
        "lsl" | "lsr" | "asr" | "ror" | "lslv" | "lsrv" | "asrv" | "rorv"
    ) {
        return lift_shift(ins, base_m, ops);
    }
    if matches!(
        base_m,
        "sbfm" | "ubfm" | "bfm" | "sbfiz" | "sbfx" | "ubfiz" | "ubfx" | "bfi" | "bfxil" | "bfc"
            | "sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" | "extr"
    ) {
        return lift_bitfield(ins, base_m, ops);
    }
    if matches!(
        base_m,
        "mul" | "madd" | "msub" | "mneg" | "smull" | "umull" | "smulh" | "umulh" | "smaddl"
            | "umaddl" | "smsubl" | "umsubl" | "udiv" | "sdiv"
    ) {
        return lift_muldiv(ins, base_m, ops);
    }
    if matches!(
        base_m,
        "csel" | "csinc" | "csinv" | "csneg" | "cset" | "csetm" | "cinc" | "cinv" | "cneg"
    ) {
        return lift_csel(ins, base_m, ops);
    }
    if matches!(base_m, "clz" | "rbit" | "rev" | "rev16" | "rev32" | "cls") {
        return lift_bitops(ins, base_m, ops);
    }
    if loads(base_m).is_some() {
        return lift_load(ins, base_m, ops);
    }
    if stores(base_m).is_some() {
        return lift_store(ins, base_m, ops);
    }
    if matches!(base_m, "ldp" | "ldpsw" | "stp" | "ldnp" | "stnp") {
        let bm = match base_m {
            "ldnp" => "ldp",
            "stnp" => "stp",
            other => other,
        };
        return lift_pair(ins, bm, ops);
    }
    if base_m == "adrp" {
        let (dk, di, _dw) = r(0);
        return wr(dk, di, 64, &format!("(0x{:x}ULL + GUEST_BASE)", ops[1].imm));
    }
    if base_m == "adr" {
        let (dk, di, _dw) = r(0);
        return wr(dk, di, 64, &format!("(0x{:x}ULL + GUEST_BASE)", ops[1].imm));
    }
    if matches!(
        base_m,
        "fmov" | "fcmp" | "fcmpe" | "scvtf" | "ucvtf" | "cnt" | "uaddlv" | "addv" | "movi"
    ) {
        return lift_fp(ins, base_m, ops);
    }
    let _ = fstarts;
    let _ = calls;
    notimpl(base_m)
}

fn lift_addsub(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let setf = matches!(m, "adds" | "subs" | "cmp" | "cmn" | "adcs" | "sbcs" | "negs");
    let is_sub = matches!(m, "sub" | "subs" | "cmp" | "neg" | "negs" | "sbc" | "sbcs");
    let cmp = m == "cmp" || m == "cmn";
    let (dk, di, dw, ai, bi);
    if cmp {
        dw = reg_parts(ins.reg_name(ops[0].reg)).2;
        dk = "zr";
        di = 31;
        ai = 0usize;
        bi = 1usize;
    } else {
        let x = reg_parts(ins.reg_name(ops[0].reg));
        dk = x.0;
        di = x.1;
        dw = x.2;
        ai = 1;
        bi = 2;
    }
    let (a, b);
    if m == "neg" || m == "negs" {
        a = "0".to_string();
        b = operand_val(ins, &ops[1], dw);
    } else {
        a = if ops[ai].ty == OP_REG {
            let (ka, ia, _) = reg_parts(ins.reg_name(ops[ai].reg));
            rd(ka, ia, dw)
        } else {
            "0".to_string()
        };
        b = operand_val(ins, &ops[bi], dw);
    }
    let mut cin = if matches!(m, "adc" | "sbc" | "adcs" | "sbcs") {
        "c->CF".to_string()
    } else {
        "0".to_string()
    };
    let bb;
    if is_sub {
        bb = format!("(~(uint64_t)({}))", b);
        if matches!(m, "sub" | "subs" | "cmp" | "neg" | "negs") {
            cin = "1".to_string();
        }
    } else {
        bb = format!("(uint64_t)({})", b);
    }
    let mask = mask_u64(dw);
    let mut out = Vec::new();
    out.push(format!(
        "{{ uint64_t _a=(uint64_t)({}), _b={}, _ci={};",
        a, bb, cin
    ));
    out.push(format!(
        "  uint64_t _r=(_a + _b + _ci) & 0x{:x}ULL;",
        mask
    ));
    if setf {
        out.push(format!(
            "  flags_add(c, {}, _a & 0x{:x}ULL, _b & 0x{:x}ULL, _ci);",
            dw, mask, mask
        ));
    }
    if !cmp {
        let rise = dw == 64
            && dk == "sp"
            && m == "add"
            && ops[ai].ty == OP_REG
            && reg_parts(ins.reg_name(ops[ai].reg)).0 == "sp"
            && ops[bi].ty == OP_IMM;
        let mut w = wr(dk, di, dw, "_r");
        if rise {
            w = w.replace(" GD_SPW;", "");
        }
        out.push(format!("  {}", w));
    }
    out.push("}".to_string());
    out.join("\n")
}

fn operand_val(ins: &Insn, o: &Operand, w: u32) -> String {
    if o.ty == OP_IMM {
        let mut v = o.imm as i128;
        if o.shift_type == SFT_LSL && o.shift_value != 0 {
            v <<= o.shift_value;
        }
        return format!("0x{:x}ULL", (v as u128) & mask_u64(w));
    }
    if o.ext != 0 {
        let (k, i, _rw) = reg_parts(ins.reg_name(o.reg));
        let ew: u32 = match o.ext {
            1 | 5 => 8,
            2 | 6 => 16,
            3 | 7 => 32,
            4 | 8 => 64,
            _ => w,
        };
        let signed = matches!(o.ext, 5 | 6 | 7 | 8);
        let raw = if k == "x" {
            format!("c->X[{}]", i)
        } else if k == "sp" {
            "c->SP".to_string()
        } else {
            "0".to_string()
        };
        let ct = if signed {
            format!("int{}_t", ew)
        } else {
            format!("uint{}_t", ew)
        };
        let mut v = format!("((uint64_t)({})({}))", ct, raw);
        if o.shift_value != 0 {
            v = format!("({} << {})", v, o.shift_value);
        }
        return v;
    }
    shifted_reg(ins, o, w)
}

fn lift_logic(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let setf = matches!(m, "ands" | "tst" | "bics");
    let tst = m == "tst";
    let (dk, di, dw, ai, bi);
    if tst {
        dw = reg_parts(ins.reg_name(ops[0].reg)).2;
        ai = 0usize;
        bi = 1usize;
        dk = "zr";
        di = 31;
    } else {
        let x = reg_parts(ins.reg_name(ops[0].reg));
        dk = x.0;
        di = x.1;
        dw = x.2;
        ai = 1;
        bi = 2;
    }
    if m == "mvn" {
        let expr = format!("(~({}))", operand_val(ins, &ops[1], dw));
        return wr(dk, di, dw, &expr);
    }
    let (ka, ia, _) = reg_parts(ins.reg_name(ops[ai].reg));
    let a = rd(ka, ia, dw);
    let mut b = operand_val(ins, &ops[bi], dw);
    if matches!(m, "bic" | "bics" | "orn" | "eon") {
        b = format!("(~({}))", b);
    }
    let op = match m {
        "and" | "ands" | "tst" | "bic" | "bics" => "&",
        "orr" | "orn" => "|",
        "eor" | "eon" => "^",
        _ => panic!("logic {}", m),
    };
    let mask = mask_u64(dw);
    let expr = format!(
        "(((uint64_t)({}) {} (uint64_t)({})) & 0x{:x}ULL)",
        a, op, b, mask
    );
    let mut out = vec![format!("{{ uint64_t _r={};", expr)];
    if setf {
        out.push(format!(
            "  c->NF=(_r>>{})&1; c->ZF=(_r==0); c->CF=0; c->VF=0;",
            dw - 1
        ));
    }
    if !tst {
        out.push(format!("  {}", wr(dk, di, dw, "_r")));
    }
    out.push("}".to_string());
    out.join("\n")
}

fn lift_shift(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (dk, di, dw) = reg_parts(ins.reg_name(ops[0].reg));
    let (ka, ia, _) = reg_parts(ins.reg_name(ops[1].reg));
    let a = rd(ka, ia, dw);
    let base = m.trim_end_matches('v');
    let amt = if ops[2].ty == OP_IMM {
        format!("{}", ops[2].imm.rem_euclid(dw as i64))
    } else {
        let (kc, ic, _) = reg_parts(ins.reg_name(ops[2].reg));
        format!("(({}) % {})", rd(kc, ic, dw), dw)
    };
    let expr = match base {
        "lsl" => format!("((uint{}_t)({}) << {})", dw, a, amt),
        "lsr" => format!("((uint{}_t)({}) >> {})", dw, a, amt),
        "asr" => format!("((int{}_t)({}) >> {})", dw, a, amt),
        "ror" => format!("ror{}({}, {})", dw, a, amt),
        _ => notimpl(m),
    };
    wr(dk, di, dw, &expr)
}

fn lift_bfm(
    ins: &Insn,
    m: &str,
    ops: &[Operand],
    dk: &str,
    di: u32,
    dw: u32,
    a: &str,
) -> String {
    let cur = rd(dk, di, dw);
    if m == "bfi" {
        let lsb = ops[2].imm;
        let width = ops[3].imm;
        let field = format!(
            "(((uint{}_t)({}) & 0x{:x}ULL) << {})",
            dw,
            a,
            (1u128 << width) - 1,
            lsb
        );
        let keep = (!(((1u128 << width) - 1) << lsb)) & mask_u64(dw);
        return wr(
            dk,
            di,
            dw,
            &format!("(({} & 0x{:x}ULL) | {})", cur, keep, field),
        );
    }
    if m == "bfxil" {
        let lsb = ops[2].imm;
        let width = ops[3].imm;
        let field = format!(
            "(((uint{}_t)({}) >> {}) & 0x{:x}ULL)",
            dw,
            a,
            lsb,
            (1u128 << width) - 1
        );
        let keep = (!((1u128 << width) - 1)) & mask_u64(dw);
        return wr(
            dk,
            di,
            dw,
            &format!("(({} & 0x{:x}ULL) | {})", cur, keep, field),
        );
    }
    notimpl(m)
}

fn lift_bitfield(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (dk, di, dw) = reg_parts(ins.reg_name(ops[0].reg));
    if m == "bfc" {
        let lsb = ops[1].imm;
        let width = ops[2].imm;
        let keep = (!(((1u128 << width) - 1) << lsb)) & mask_u64(dw);
        return wr(
            dk,
            di,
            dw,
            &format!("({} & 0x{:x}ULL)", rd(dk, di, dw), keep),
        );
    }
    let (ka, ia, _) = reg_parts(ins.reg_name(ops[1].reg));
    let a = rd(ka, ia, dw);
    if matches!(m, "sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth") {
        let sw = match m {
            "sxtb" | "uxtb" => 8,
            "sxth" | "uxth" => 16,
            "sxtw" => 32,
            _ => 0,
        };
        let ct = if m.starts_with('s') {
            format!("int{}_t", sw)
        } else {
            format!("uint{}_t", sw)
        };
        return wr(dk, di, dw, &format!("({})({})", ct, a));
    }
    if m == "extr" {
        let (kb, ib, _) = reg_parts(ins.reg_name(ops[2].reg));
        let b = rd(kb, ib, dw);
        let lsb = ops[3].imm;
        if lsb != 0 {
            return wr(
                dk,
                di,
                dw,
                &format!(
                    "(((uint{}_t)({})<<{}) | ((uint{}_t)({})>>{}))",
                    dw,
                    a,
                    dw as i64 - lsb,
                    dw,
                    b,
                    lsb
                ),
            );
        }
        return wr(dk, di, dw, &format!("({})", b));
    }
    if m == "ubfx" || m == "sbfx" {
        let lsb = ops[2].imm;
        let width = ops[3].imm;
        let sh = format!(
            "(((uint{}_t)({})>>{}) & 0x{:x}ULL)",
            dw,
            a,
            lsb,
            (1u128 << width) - 1
        );
        if m == "sbfx" {
            return wr(
                dk,
                di,
                dw,
                &format!("((int{}_t)({}<<{})>>{})", dw, sh, dw as i64 - width, dw as i64 - width),
            );
        }
        return wr(dk, di, dw, &sh);
    }
    if m == "ubfiz" || m == "sbfiz" {
        let lsb = ops[2].imm;
        let width = ops[3].imm;
        let field = format!(
            "((uint{}_t)({}) & 0x{:x}ULL)",
            dw,
            a,
            (1u128 << width) - 1
        );
        let val = format!("((uint{}_t){} << {})", dw, field, lsb);
        if m == "sbfiz" {
            let sh: i64 = dw as i64 - width - lsb;
            return wr(
                dk,
                di,
                dw,
                &format!("((int{}_t)({} << {}) >> {})", dw, val, sh, sh),
            );
        }
        return wr(dk, di, dw, &val);
    }
    if matches!(m, "bfi" | "bfxil" | "bfm") {
        return lift_bfm(ins, m, ops, dk, di, dw, &a);
    }
    notimpl(m)
}

fn lift_muldiv(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (dk, di, dw) = reg_parts(ins.reg_name(ops[0].reg));
    if m == "mul" || m == "mneg" {
        let (ka, ia, _) = reg_parts(ins.reg_name(ops[1].reg));
        let (kb, ib, _) = reg_parts(ins.reg_name(ops[2].reg));
        let e = format!(
            "((uint{}_t)({}) * (uint{}_t)({}))",
            dw,
            rd(ka, ia, dw),
            dw,
            rd(kb, ib, dw)
        );
        return wr(dk, di, dw, &(if m == "mneg" { "-".to_string() } else { String::new() } + &e));
    }
    if m == "madd" || m == "msub" {
        let (ka, ia, _) = reg_parts(ins.reg_name(ops[1].reg));
        let (kb, ib, _) = reg_parts(ins.reg_name(ops[2].reg));
        let (kc, ic, _) = reg_parts(ins.reg_name(ops[3].reg));
        let mul = format!(
            "((uint{}_t)({}) * (uint{}_t)({}))",
            dw,
            rd(ka, ia, dw),
            dw,
            rd(kb, ib, dw)
        );
        let op = if m == "msub" { "-" } else { "+" };
        return wr(
            dk,
            di,
            dw,
            &format!("((uint{}_t)({}) {} {})", dw, rd(kc, ic, dw), op, mul),
        );
    }
    if m == "smulh" || m == "umulh" {
        let (ka, ia, _) = reg_parts(ins.reg_name(ops[1].reg));
        let (kb, ib, _) = reg_parts(ins.reg_name(ops[2].reg));
        let ct = if m == "smulh" {
            "__int128"
        } else {
            "unsigned __int128"
        };
        let cc = if m == "smulh" { "int64_t" } else { "uint64_t" };
        return wr(
            dk,
            di,
            64,
            &format!(
                "(uint64_t)((({})({}){} * ({})({}){}) >> 64)",
                ct,
                cc,
                rd(ka, ia, 64),
                ct,
                cc,
                rd(kb, ib, 64)
            ),
        );
    }
    if matches!(
        m,
        "smull" | "umull" | "smaddl" | "umaddl" | "smsubl" | "umsubl"
    ) {
        let (ka, ia, _) = reg_parts(ins.reg_name(ops[1].reg));
        let (kb, ib, _) = reg_parts(ins.reg_name(ops[2].reg));
        let ct = if m.starts_with('s') {
            "int64_t"
        } else {
            "uint64_t"
        };
        let st = if m.starts_with('s') {
            "int32_t"
        } else {
            "uint32_t"
        };
        let mul = format!(
            "(({})({})({}) * ({})({})({}))",
            ct,
            st,
            rd(ka, ia, 32),
            ct,
            st,
            rd(kb, ib, 32)
        );
        if m == "smull" || m == "umull" {
            return wr(dk, di, 64, &mul);
        }
        let (kc, ic, _) = reg_parts(ins.reg_name(ops[3].reg));
        let op = if m.contains("msub") { "-" } else { "+" };
        return wr(
            dk,
            di,
            64,
            &format!("(({}){} {} {})", ct, rd(kc, ic, 64), op, mul),
        );
    }
    if m == "udiv" || m == "sdiv" {
        let (ka, ia, _) = reg_parts(ins.reg_name(ops[1].reg));
        let (kb, ib, _) = reg_parts(ins.reg_name(ops[2].reg));
        let a = rd(ka, ia, dw);
        let b = rd(kb, ib, dw);
        if m == "udiv" {
            return wr(
                dk,
                di,
                dw,
                &format!(
                    "((uint{}_t)({})==0 ? 0 : (uint{}_t)({}) / (uint{}_t)({}))",
                    dw, b, dw, a, dw, b
                ),
            );
        }
        return wr(
            dk,
            di,
            dw,
            &format!(
                "((int{}_t)({})==0 ? 0 : div_s{}((int{}_t)({}),(int{}_t)({})))",
                dw, b, dw, dw, a, dw, b
            ),
        );
    }
    notimpl(m)
}

fn lift_csel(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (dk, di, dw) = reg_parts(ins.reg_name(ops[0].reg));
    let cc = cc_expr(ins.cc);
    if m == "cset" || m == "csetm" {
        let val = if m == "cset" {
            "1"
        } else if dw == 32 {
            "0xffffffffULL"
        } else {
            "0xffffffffffffffffULL"
        };
        return wr(dk, di, dw, &format!("({} ? {} : 0)", cc, val));
    }
    let (ka, ia, _) = reg_parts(ins.reg_name(ops[1].reg));
    let a = rd(ka, ia, dw);
    if matches!(m, "cinc" | "cinv" | "cneg") {
        let t = match m {
            "cinc" => format!("(({})+1)", a),
            "cinv" => format!("(~({}))", a),
            _ => format!("(-({}))", a),
        };
        return wr(dk, di, dw, &format!("({} ? {} : {})", cc, t, a));
    }
    let (kb, ib, _) = reg_parts(ins.reg_name(ops[2].reg));
    let b = rd(kb, ib, dw);
    let tb = match m {
        "csel" => b,
        "csinc" => format!("(({})+1)", b),
        "csinv" => format!("(~({}))", b),
        "csneg" => format!("(-({}))", b),
        _ => notimpl(m),
    };
    wr(dk, di, dw, &format!("({} ? ({}) : ({}))", cc, a, tb))
}

fn lift_bitops(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (dk, di, dw) = reg_parts(ins.reg_name(ops[0].reg));
    let (ka, ia, _) = reg_parts(ins.reg_name(ops[1].reg));
    let a = rd(ka, ia, dw);
    let expr = match m {
        "clz" => format!("clz{}({})", dw, a),
        "rbit" => format!("rbit{}({})", dw, a),
        "rev" => format!("rev{}({})", dw, a),
        "rev16" => format!("rev16_{}({})", dw, a),
        "rev32" => format!("rev32_64({})", a),
        "cls" => format!("cls{}({})", dw, a),
        _ => notimpl(m),
    };
    wr(dk, di, dw, &expr)
}

fn lift_load(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (cty0, sign) = loads(m).unwrap();
    let (dk, di, dw) = reg_parts(ins.reg_name(ops[0].reg));
    let post = if ops.len() > 2 && ops[2].ty == OP_IMM {
        Some(ops[2].imm)
    } else {
        None
    };
    let (addr, pre, postwb) = if ops[1].ty == OP_IMM {
        (
            format!("(0x{:x}ULL + GUEST_BASE)", ops[1].imm),
            String::new(),
            String::new(),
        )
    } else {
        mem_addr(ins, &ops[1], post)
    };
    let mut out: Vec<String> = Vec::new();
    if !pre.is_empty() {
        out.push(pre);
    }
    if dk.len() == 1 && SIMD.contains(dk) {
        out.push(simd_load(di, dw, &addr));
    } else {
        let cty = if cty0 == "uint" {
            format!("uint{}_t", dw)
        } else {
            cty0.to_string()
        };
        let load = format!("(*({}*)({}))", cty, addr);
        let val = if sign == Some("s") {
            if dw == 64 {
                format!("(uint64_t)(int64_t)({})", load)
            } else {
                format!("(uint32_t)(int32_t)({})", load)
            }
        } else {
            load
        };
        out.push(wr(dk, di, dw, &val));
    }
    if !postwb.is_empty() {
        out.push(postwb);
    }
    out.join(" ")
}

fn lift_store(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let cty0 = stores(m).unwrap();
    let (sk, si, sw) = reg_parts(ins.reg_name(ops[0].reg));
    let post = if ops.len() > 2 && ops[2].ty == OP_IMM {
        Some(ops[2].imm)
    } else {
        None
    };
    let (addr, pre, postwb) = mem_addr(ins, &ops[1], post);
    let mut out: Vec<String> = Vec::new();
    if !pre.is_empty() {
        out.push(pre);
    }
    if sk.len() == 1 && SIMD.contains(sk) {
        out.push(simd_store(si, sw, &addr));
    } else {
        let cty = if cty0 == "uint" {
            format!("uint{}_t", sw)
        } else {
            cty0.to_string()
        };
        out.push(format!(
            "*({}*)({}) = ({})({});",
            cty,
            addr,
            cty,
            rd(sk, si, sw)
        ));
    }
    if !postwb.is_empty() {
        out.push(postwb);
    }
    out.join(" ")
}

fn lift_pair(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (r1k, r1i, w) = reg_parts(ins.reg_name(ops[0].reg));
    let (r2k, r2i, _) = reg_parts(ins.reg_name(ops[1].reg));
    let memop = &ops[2];
    let post = if ops.len() > 3 && ops[3].ty == OP_IMM {
        Some(ops[3].imm)
    } else {
        None
    };
    let (addr, pre, postwb) = mem_addr(ins, memop, post);
    let sz = w / 8;
    let mut out: Vec<String> = Vec::new();
    if !pre.is_empty() {
        out.push(pre);
    }
    out.push(format!("{{ uint64_t _ad = {};", addr));
    let ad = "_ad";
    if r1k.len() == 1 && SIMD.contains(r1k) {
        if m == "stp" {
            out.push(simd_store(r1i, w, ad));
            out.push(simd_store(r2i, w, &format!("({} + {})", ad, sz)));
        } else {
            out.push(simd_load(r1i, w, ad));
            out.push(simd_load(r2i, w, &format!("({} + {})", ad, sz)));
        }
    } else if m == "stp" {
        let cty = format!("uint{}_t", w);
        out.push(format!(
            "*({}*)({}) = ({})({});",
            cty,
            ad,
            cty,
            rd(r1k, r1i, w)
        ));
        out.push(format!(
            "*({}*)({} + {}) = ({})({});",
            cty,
            ad,
            sz,
            cty,
            rd(r2k, r2i, w)
        ));
    } else if m == "ldpsw" {
        let v1 = format!("(*(uint32_t*)({}))", ad);
        let v2 = format!("(*(uint32_t*)({} + 4))", ad);
        out.push(wr(r1k, r1i, 64, &format!("(uint64_t)(int64_t)(int32_t){}", v1)));
        out.push(wr(r2k, r2i, 64, &format!("(uint64_t)(int64_t)(int32_t){}", v2)));
    } else {
        let cty = format!("uint{}_t", w);
        let v1 = format!("(*({}*)({}))", cty, ad);
        let v2 = format!("(*({}*)({} + {}))", cty, ad, sz);
        out.push(wr(r1k, r1i, w, &v1));
        out.push(wr(r2k, r2i, w, &v2));
    }
    if !postwb.is_empty() {
        out.push(postwb);
    }
    out.push("}".to_string());
    out.join(" ")
}

fn lift_fp(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    if m == "movi" {
        let (_, i, _w) = reg_parts(ins.reg_name(ops[0].reg));
        return format!(
            "c->V[{}].u64[0]=0x{:x}ULL; c->V[{}].u64[1]=0;",
            i,
            (ops[1].imm as u64),
            i
        );
    }
    if m == "cnt" {
        let (_, i, _w) = reg_parts(ins.reg_name(ops[0].reg));
        let (_, isrc, _) = reg_parts(ins.reg_name(ops[1].reg));
        return format!(
            "for(int _j=0;_j<8;_j++) c->V[{}].u8[_j]=__builtin_popcount(c->V[{}].u8[_j]);",
            i, isrc
        );
    }
    if m == "uaddlv" || m == "addv" {
        let (_, idv, _) = reg_parts(ins.reg_name(ops[0].reg));
        let (_, isrc, _) = reg_parts(ins.reg_name(ops[1].reg));
        return format!(
            "{{ uint32_t _s=0; for(int _j=0;_j<8;_j++) _s+=c->V[{}].u8[_j]; c->V[{}].u64[0]=_s; c->V[{}].u64[1]=0; }}",
            isrc, idv, idv
        );
    }
    if m == "fmov" {
        let (kd, idv, _wd) = reg_parts(ins.reg_name(ops[0].reg));
        if ops[1].ty == OP_FP {
            let f = py_repr_float(ops[1].fp);
            return if kd == "d" {
                format!("c->V[{}].f64[0]={}; c->V[{}].u64[1]=0;", idv, f, idv)
            } else {
                format!(
                    "c->V[{}].f32[0]={}; c->V[{}].u32[1]=0; c->V[{}].u64[1]=0;",
                    idv, f, idv, idv
                )
            };
        }
        let (ks, isrc, _ws) = reg_parts(ins.reg_name(ops[1].reg));
        if "dsq".contains(kd) && ks == "x" {
            let fld = if kd == "d" { "u64[0]" } else { "u32[0]" };
            let ww = if kd == "d" { 64 } else { 32 };
            let mut s = format!(
                "c->V[{}].{} = (uint{}_t){}; c->V[{}].u64[1]=0;",
                idv,
                fld,
                ww,
                rd(ks, isrc, ww),
                idv
            );
            if kd == "s" {
                s.push_str(&format!(" c->V[{}].u32[1]=0;", idv));
            }
            return s;
        }
        if kd == "x" && "dsq".contains(ks) {
            let fld = if ks == "d" { "u64[0]" } else { "u32[0]" };
            return wr(kd, idv, 64, &format!("c->V[{}].{}", isrc, fld));
        }
        if "dsq".contains(kd) && "dsq".contains(ks) {
            return format!("c->V[{}]=c->V[{}];", idv, isrc);
        }
    }
    if m == "scvtf" || m == "ucvtf" {
        let (kd, idv, _) = reg_parts(ins.reg_name(ops[0].reg));
        let (ks, isrc, ws) = reg_parts(ins.reg_name(ops[1].reg));
        let src = if matches!(ks, "x" | "sp" | "zr") {
            rd(ks, isrc, ws)
        } else {
            let fld = match ws {
                16 => "u16[0]",
                32 => "u32[0]",
                _ => "u64[0]",
            };
            format!("c->V[{}].{}", isrc, fld)
        };
        if kd == "h" {
            let fb = if ops.len() == 3 { ops[2].imm } else { 0 };
            return format!(
                "c->V[{}].u64[0]=(uint64_t)s_i2h((uint64_t)({}), {}, {}, {}); c->V[{}].u64[1]=0;",
                idv,
                src,
                ws,
                if m == "ucvtf" { 1 } else { 0 },
                fb,
                idv
            );
        }
        if ks == "h" {
            notimpl(format!("fp16 src {}", m));
        }
        let fld = if kd == "d" { "f64[0]" } else { "f32[0]" };
        let ct = if m == "scvtf" {
            format!("int{}_t", ws)
        } else {
            format!("uint{}_t", ws)
        };
        let clr = if kd == "s" {
            format!(" c->V[{}].u32[1]=0; c->V[{}].u64[1]=0;", idv, idv)
        } else {
            format!(" c->V[{}].u64[1]=0;", idv)
        };
        let fbits = if ops.len() == 3 {
            format!(" / {}", py_repr_float(2f64.powi(ops[2].imm as i32)))
        } else {
            String::new()
        };
        return format!(
            "c->V[{}].{} = ({})({})({}){};{}",
            idv,
            fld,
            if kd == "d" { "double" } else { "float" },
            ct,
            src,
            fbits,
            clr
        );
    }
    if m == "fcmp" || m == "fcmpe" {
        let (ka, ia, _) = reg_parts(ins.reg_name(ops[0].reg));
        if ka == "h" {
            let a = format!("s_tf16(c->V[{}].u16[0])", ia);
            let b = if ops[1].ty == OP_FP {
                "0.0".to_string()
            } else {
                let (_, ib, _) = reg_parts(ins.reg_name(ops[1].reg));
                format!("s_tf16(c->V[{}].u16[0])", ib)
            };
            return format!(
                "{{ double _x={},_y={}; c->NF=(_x<_y); c->ZF=(_x==_y); c->CF=(_x>=_y||_x!=_x||_y!=_y); c->VF=(_x!=_x||_y!=_y); }}",
                a, b
            );
        }
        let fld = if ka == "d" { "f64[0]" } else { "f32[0]" };
        let b = if ops[1].ty == OP_FP {
            "0.0".to_string()
        } else {
            let (_, ib, _) = reg_parts(ins.reg_name(ops[1].reg));
            format!("c->V[{}].{}", ib, fld)
        };
        let a = format!("c->V[{}].{}", ia, fld);
        return format!(
            "{{ double _x={},_y={}; c->NF=(_x<_y); c->ZF=(_x==_y); c->CF=(_x>=_y||_x!=_x||_y!=_y); c->VF=(_x!=_x||_y!=_y); }}",
            a, b
        );
    }
    notimpl(format!("fp:{}", m))
}

// flag fusion
fn flag_capture(ins: &Insn) -> Option<(String, u32, String)> {
    let (kind, i) = fuse_setter(&ins.mnemonic)?;
    if has_vector(ins) {
        return None;
    }
    let ops = &ins.operands;
    if kind == "fp" {
        let (ka, ia, _wa) = reg_parts(ins.reg_name(ops[0].reg));
        if ka != "d" && ka != "s" {
            return None;
        }
        let fld = if ka == "d" { "f64[0]" } else { "f32[0]" };
        let b = if ops[1].ty == OP_FP {
            "0.0".to_string()
        } else {
            let (_, ib, _) = reg_parts(ins.reg_name(ops[1].reg));
            format!("c->V[{}].{}", ib, fld)
        };
        return Some((
            "fp".to_string(),
            64,
            format!("gf_fa=(double)c->V[{}].{}; gf_fb=(double)({});", ia, fld, b),
        ));
    }
    let w = reg_parts(ins.reg_name(ops[0].reg)).2;
    if i >= 0 && ops[i as usize].ty != OP_REG {
        return None;
    }
    let a = if i < 0 {
        "0".to_string()
    } else {
        let (k, idx, _) = reg_parts(ins.reg_name(ops[i as usize].reg));
        rd(k, idx, w)
    };
    let b = operand_val(ins, &ops[if i >= 0 { (i + 1) as usize } else { 1 }], w);
    Some((
        kind.to_string(),
        w,
        format!("gf_a=(uint64_t)({}); gf_b=(uint64_t)({});", a, b),
    ))
}

fn fuse_reader(text: &str, cc: u32, state: Option<(&str, u32)>) -> String {
    let (kind, width) = match state {
        Some(s) => s,
        None => return text.to_string(),
    };
    let expr0 = match fused_cc(kind, cc) {
        Some(e) => e,
        None => return text.to_string(),
    };
    let cc_s = match (1..=16).contains(&cc) {
        true => cc_expr(cc),
        false => return text.to_string(),
    };
    if !text.contains(cc_s) {
        return text.to_string();
    }
    let expr = expr0
        .replace("(U)", &format!("(uint{}_t)", width))
        .replace("(S)", &format!("(int{}_t)", width));
    text.replace(cc_s, &format!("({})", expr))
}

pub fn loop_heads(
    edges: &[(Vec<usize>, bool)],
    insns: &[Insn],
    addrs: &HashSet<u64>,
    fstarts: &HashSet<u64>,
) -> HashSet<usize> {
    let mut out: HashSet<usize> = HashSet::new();
    for (n, (succ, _)) in edges.iter().enumerate() {
        for &s in succ {
            if s <= n {
                out.insert(s);
            }
        }
    }
    let tails = insns.iter().any(|i| {
        let m = i.mnemonic.as_str();
        (is_branch_imm(m) || m.starts_with("b.") || m.starts_with("bc."))
            && !i.operands.is_empty()
            && i.operands.last().unwrap().ty == OP_IMM
            && {
                let t = i.operands.last().unwrap().imm as u64;
                !addrs.contains(&t) && fstarts.contains(&t)
            }
    });
    if tails {
        out.insert(0);
    }
    out
}

fn exit_to(tgt: u64, addrs: &HashSet<u64>, fstarts: &HashSet<u64>) -> String {
    if addrs.contains(&tgt) {
        return format!("goto L_{:x};", tgt);
    }
    if fstarts.contains(&tgt) {
        return format!("GD_SPILLD{:x} func_{:x}(c); {}", tgt, tgt, TAIL);
    }
    format!("{}extern_stub(c, 0x{:x}ULL); {}", SPILL, tgt, TAIL)
}

fn icall_of(msgk: Option<usize>) -> String {
    match msgk {
        None => "GD_ICALL(_t);".to_string(),
        Some(k) => format!("GD_MSGSEND(_t, {}, GD_MSG_SLOT{});", k, k),
    }
}

fn got_call(got: u64, ret: Option<u64>, msgk: Option<usize>) -> String {
    let lr = match ret {
        Some(r) => format!("c->X[30] = 0x{:x}ULL + GUEST_BASE; ", r),
        None => String::new(),
    };
    let leaf = if msgk.is_none() {
        format!("\n#ifdef GDL_{:x}\nGDL_{:x}\n#endif\n", got, got)
    } else {
        String::new()
    };
    let head = format!(
        "{{ uint64_t _t = *(volatile uint64_t*)(0x{:x}ULL + GUEST_BASE); c->X[16] = _t; {}{}{}{}",
        got,
        lr,
        SPILL,
        leaf,
        icall_of(msgk)
    );
    match ret {
        Some(r) => format!("{} }} GD_RC(0x{:x}ULL){}", head, r, RELOAD),
        None => format!("{} {} }}", head, TAIL),
    }
}

fn got_load(insns: &[Insn], k: usize, reg: &str, joins: &HashSet<u64>) -> Option<u64> {
    let j = find_def(insns, k, reg, joins)?;
    let ins = &insns[j];
    if ins.mnemonic != "ldr"
        || ins.operands.len() != 2
        || ins.operands[1].ty != OP_MEM
        || !ins.reg_name(ins.operands[0].reg).starts_with('x')
    {
        return None;
    }
    let m = &ins.operands[1].mem;
    if m.index != 0 || ins.writeback {
        return None;
    }
    let base = const_val(insns, j, &xname(ins.reg_name(m.base)), joins, 0)?;
    Some(base.wrapping_add(m.disp as u64))
}

fn nan_groups(
    body: &[(i64, String)],
    insns: &[Insn],
    joins: &HashSet<u64>,
) -> (Vec<(i64, String)>, HashSet<u32>) {
    let mut code: HashMap<usize, usize> = HashMap::new();
    for (k, (n, t)) in body.iter().enumerate() {
        if *n >= 0 {
            let st = t.trim();
            if nan_op().is_match(st) && nan_chk().find_iter(t).count() == 1 {
                code.insert(*n as usize, k);
            }
        }
    }
    let mut wid: HashMap<usize, u32> = HashMap::new();
    for (n, k) in code.iter() {
        wid.insert(
            *n,
            if body[*k].1.contains("_m=_r.vf64") {
                64
            } else {
                32
            },
        );
    }
    let mut runs: Vec<Vec<usize>> = Vec::new();
    let mut cur: Vec<usize> = Vec::new();
    let mut ns: Vec<usize> = code.keys().copied().collect();
    ns.sort();
    for n in ns {
        if !cur.is_empty()
            && n == cur.last().unwrap() + 1
            && code[&n] == code[cur.last().unwrap()] + 2
            && wid[&n] == wid[cur.last().unwrap()]
            && !joins.contains(&insns[n].address)
        {
            cur.push(n);
        } else {
            if !cur.is_empty() {
                runs.push(cur);
            }
            cur = vec![n];
        }
    }
    runs.push(cur);
    let mut out = body.to_vec();
    let mut saved: HashSet<u32> = HashSet::new();
    for run in runs.iter().filter(|r| r.len() > 1) {
        let texts: Vec<String> = run
            .iter()
            .map(|n| body[code[n]].1.trim().to_string())
            .collect();
        let mut dst: Vec<u32> = Vec::new();
        for t in &texts {
            if let Some(c) = nan_op().captures(t) {
                let r: u32 = c[1].parse().unwrap();
                if !dst.contains(&r) {
                    dst.push(r);
                }
            }
        }
        dst.sort();
        for r in &dst {
            saved.insert(*r);
        }
        let mut fast: Vec<String> = texts
            .iter()
            .map(|t| nan_chk().replace_all(t, "").into_owned())
            .collect();
        let (vi, vf, vt, mm) = if wid[&run[0]] == 32 {
            ("gv4i", "gv4f", "vf32", "ps")
        } else {
            ("gv2l", "gv2d", "vf64", "pd")
        };
        let test = dst
            .iter()
            .map(|r| format!("({})(c->V[{}].{}!=c->V[{}].{})", vi, r, vt, r, vt))
            .collect::<Vec<_>>()
            .join("|");
        let mut pre = String::new();
        for r in &dst {
            pre.push_str(&format!("gs_{}=c->V[{}]; ", r, r));
        }
        fast[0] = pre + &fast[0];
        let mut restore = String::new();
        for r in &dst {
            restore.push_str(&format!("c->V[{}]=gs_{}; ", r, r));
        }
        let last = fast.len() - 1;
        fast[last] += &format!(
            " {{ {} _gm={}; if (__builtin_expect(__builtin_ia32_movmsk{}(({})_gm)!=0, 0)) {{ {}{} }} }}",
            vi,
            test,
            mm,
            vf,
            restore,
            texts.join(" ")
        );
        for (idx, n) in run.iter().enumerate() {
            let k = code[n];
            out[k] = (*n as i64, format!("  {}", fast[idx]));
        }
    }
    (out, saved)
}

pub type Unsupported = (u64, String, String);

#[allow(clippy::too_many_arguments)]
pub fn lift_function(
    insns: &[Insn],
    fstarts: &HashSet<u64>,
    cname: &str,
    resume: Option<&[u64]>,
    read: Option<&dyn Reader>,
    inside: bool,
    regs: bool,
    stubs: Option<&HashMap<u64, u64>>,
    ic: bool,
    msg: Option<&HashMap<u64, usize>>,
    abi: bool,
    noret: &HashSet<u64>,
) -> (String, Vec<Unsupported>, HashSet<u64>, &'static str) {
    let (src, uns, calls, kind, _facts) = lift_function_x_lift(
        insns, fstarts, cname, resume, read, inside, regs, stubs, ic, msg, abi, noret, None,
        &HashSet::new(),
    );
    (src, uns, calls, kind)
}

#[allow(clippy::too_many_arguments)]
pub fn lift_function_x_lift(
    insns: &[Insn],
    fstarts: &HashSet<u64>,
    cname: &str,
    resume: Option<&[u64]>,
    read: Option<&dyn Reader>,
    inside: bool,
    regs: bool,
    stubs: Option<&HashMap<u64, u64>>,
    ic: bool,
    msg: Option<&HashMap<u64, usize>>,
    abi: bool,
    noret: &HashSet<u64>,
    refs: Option<&[(u64, u64)]>,
    rejoin: &HashSet<u64>,
) -> (
    String,
    Vec<Unsupported>,
    HashSet<u64>,
    &'static str,
    Option<LiftFacts>,
) {
    let empty_msg: HashMap<u64, usize> = HashMap::new();
    let msg = if ic {
        msg.unwrap_or(&empty_msg)
    } else {
        &empty_msg
    };
    let empty_gots: HashMap<u64, u64> = HashMap::new();
    let gots = if ic {
        stubs.unwrap_or(&empty_gots)
    } else {
        &empty_gots
    };
    let mut body: Vec<(i64, String)> = Vec::new();
    let mut unsupported: Vec<Unsupported> = Vec::new();
    let mut calls: HashSet<u64> = HashSet::new();
    let mut has_extern = false;
    let mut has_indirect = false;
    let mut ijump = false;
    let addrs: HashSet<u64> = insns.iter().map(|i| i.address).collect();
    let mut sites: BTreeMap<usize, Site> = BTreeMap::new();
    let icall = if ic {
        "GD_ICALL(_t);"
    } else {
        "dispatch(c, _t);"
    };
    let mut roots: Vec<u64> = vec![insns[0].address];
    if let Some(r) = resume {
        roots.extend(r.iter().copied());
    }
    let (reached, brs, fallback) = recompile_cf::reach(insns, &roots, read, inside, refs);
    let mut joins = jump_edges(insns);
    if let Some(r) = resume {
        joins.extend(r.iter().copied());
    }
    for (_k, (_kd, ts)) in brs.iter() {
        joins.extend(ts.iter().copied());
    }
    let mut call_joins = joins.clone();
    for i in insns {
        if i.mnemonic == "bl" || i.mnemonic == "blr" {
            call_joins.insert(i.address + 4);
        }
    }
    let mut fz: Option<(String, u32)> = None;
    let mut fused = false;
    let pos: HashMap<u64, usize> = insns
        .iter()
        .enumerate()
        .map(|(n, i)| (i.address, n))
        .collect();
    let mut jtab: HashMap<usize, (usize, Vec<u64>)> = HashMap::new();
    if !fallback {
        for (a, (kd, tg)) in brs.iter() {
            if kd == "table" || kd == "label" {
                if let Some(&ka) = pos.get(a) {
                    if let Some(jl) = table_load(insns, ka, &joins) {
                        jtab.insert(jl, (ka, tg.clone()));
                    }
                }
            }
        }
    }
    let jbr: HashMap<usize, Vec<u64>> = jtab
        .values()
        .map(|(kb, tg)| (*kb, tg.clone()))
        .collect();
    let mut first: HashMap<(Vec<u64>, String), usize> = HashMap::new();
    let mut jbr_keys: Vec<usize> = jbr.keys().copied().collect();
    jbr_keys.sort();
    for kb in &jbr_keys {
        first
            .entry((jbr[kb].clone(), insns[*kb].op_str.clone()))
            .or_insert(*kb);
    }
    let mut shared: HashMap<usize, usize> = HashMap::new();
    for kb in &jbr_keys {
        let key = (jbr[kb].clone(), insns[*kb].op_str.clone());
        if first[&key] != *kb {
            shared.insert(*kb, first[&key]);
        }
    }
    for (n, ins) in insns.iter().enumerate() {
        if !reached.contains(&ins.address) {
            if n == 0 || reached.contains(&insns[n - 1].address) {
                body.push((
                    -1,
                    format!(
                        "/* 0x{:x}: not reached from the entry: data */",
                        ins.address
                    ),
                ));
            }
            fz = None;
            continue;
        }
        body.push((n as i64, format!("L_{:x}:", ins.address)));
        if ins.mnemonic == DATA_MNEMONIC {
            body.push((
                n as i64,
                format!(
                    "  unsupported(c, 0x{:x}ULL); return; /* data {} */",
                    ins.address, ins.op_str
                ),
            ));
            fz = None;
            continue;
        }
        let bm = ins.mnemonic.split('.').next().unwrap_or(&ins.mnemonic).to_string();
        if fallback || joins.contains(&ins.address) {
            fz = None;
        }
        let k0 = body.len();
        let mut cap = if fallback { None } else { flag_capture(ins) };
        if let Some(c) = &cap {
            body.push((n as i64, format!("  {}", c.2)));
            fused = true;
        }
        if jtab.contains_key(&n) {
            let (k, i, w) = reg_parts(ins.reg_name(ins.operands[1].mem.index));
            body.push((n as i64, format!("  gd_jx = {};", rd(k, i, w))));
        }
        let lifted: Result<Vec<(i64, String)>, LiftError> = catch_lift(|| -> Vec<(i64, String)> {
            let mut ents: Vec<(i64, String)> = Vec::new();
            if bm == "ret" {
                ents.push((n as i64, "  return;".to_string()));
            } else if ins.mnemonic == "b"
                && !ins.operands.is_empty()
                && ins.operands[0].ty == OP_IMM
            {
                let tgt = ins.operands[0].imm as u64;
                if fstarts.contains(&tgt) && !addrs.contains(&tgt) {
                    calls.insert(tgt);
                    sites.insert(n, Site { kind: 'd', val: tgt });
                }
                if !addrs.contains(&tgt) && !fstarts.contains(&tgt) {
                    has_extern = true;
                }
                if gots.contains_key(&tgt) && !addrs.contains(&tgt) && !fstarts.contains(&tgt) {
                    sites.insert(n, Site { kind: 'g', val: gots[&tgt] });
                }
                let s = if gots.contains_key(&tgt)
                    && !addrs.contains(&tgt)
                    && !fstarts.contains(&tgt)
                {
                    got_call(gots[&tgt], None, msg.get(&gots[&tgt]).copied())
                } else {
                    exit_to(tgt, &addrs, fstarts)
                };
                ents.push((n as i64, format!("  {}", s)));
            } else if (ins.mnemonic.starts_with("b.") || ins.mnemonic.starts_with("bc."))
                && !ins.operands.is_empty()
            {
                let tgt = ins.operands[0].imm as u64;
                if fstarts.contains(&tgt) && !addrs.contains(&tgt) {
                    calls.insert(tgt);
                    sites.insert(n, Site { kind: 'd', val: tgt });
                }
                if !addrs.contains(&tgt) && !fstarts.contains(&tgt) {
                    has_extern = true;
                }
                ents.push((
                    n as i64,
                    format!(
                        "  if ({}) {{ {} }}",
                        cc_expr(ins.cc),
                        exit_to(tgt, &addrs, fstarts)
                    ),
                ));
            } else if bm == "cbz" || bm == "cbnz" {
                let (k, i, w) = reg_parts(ins.reg_name(ins.operands[0].reg));
                let tgt = ins.operands[1].imm as u64;
                let test = if bm == "cbz" { "==0" } else { "!=0" };
                if fstarts.contains(&tgt) && !addrs.contains(&tgt) {
                    calls.insert(tgt);
                    sites.insert(n, Site { kind: 'd', val: tgt });
                }
                ents.push((
                    n as i64,
                    format!(
                        "  if (({}) {}) {{ {} }}",
                        rd(k, i, w),
                        test,
                        exit_to(tgt, &addrs, fstarts)
                    ),
                ));
            } else if bm == "tbz" || bm == "tbnz" {
                let (k, i, w) = reg_parts(ins.reg_name(ins.operands[0].reg));
                let bit = ins.operands[1].imm;
                let tgt = ins.operands[2].imm as u64;
                let test = if bm == "tbz" { "==0" } else { "!=0" };
                if fstarts.contains(&tgt) && !addrs.contains(&tgt) {
                    calls.insert(tgt);
                    sites.insert(n, Site { kind: 'd', val: tgt });
                }
                ents.push((
                    n as i64,
                    format!(
                        "  if ((({} >> {}) & 1) {}) {{ {} }}",
                        rd(k, i, 64),
                        bit,
                        test,
                        exit_to(tgt, &addrs, fstarts)
                    ),
                ));
            } else if bm == "bl" {
                let tgt = ins.operands[0].imm as u64;
                let lr = format!("c->X[30] = 0x{:x}ULL + GUEST_BASE; ", ins.address + 4);
                let rc = format!(" GD_RC(0x{:x}ULL){}", ins.address + 4, RELOAD);
                if fstarts.contains(&tgt) {
                    calls.insert(tgt);
                    sites.insert(n, Site { kind: 'd', val: tgt });
                    ents.push((
                        n as i64,
                        format!("  {}GD_SPILLD{:x} func_{:x}(c);{}", lr, tgt, tgt, rc),
                    ));
                } else if gots.contains_key(&tgt) {
                    has_extern = true;
                    sites.insert(n, Site { kind: 'g', val: gots[&tgt] });
                    ents.push((
                        n as i64,
                        "  ".to_string()
                            + &got_call(
                                gots[&tgt],
                                Some(ins.address + 4),
                                msg.get(&gots[&tgt]).copied(),
                            ),
                    ));
                } else {
                    has_extern = true;
                    ents.push((
                        n as i64,
                        format!("  {}{}extern_stub(c, 0x{:x}ULL);{}", lr, SPILL, tgt, rc),
                    ));
                }
            } else if bm == "blr" {
                has_indirect = true;
                let (k, i, w) = reg_parts(ins.reg_name(ins.operands[0].reg));
                let g = got_load(
                    insns,
                    n,
                    &xname(ins.reg_name(ins.operands[0].reg)),
                    &joins,
                );
                let mk = if !msg.is_empty() {
                    g.and_then(|gg| msg.get(&gg).copied())
                } else {
                    None
                };
                let target = const_val(
                    insns,
                    n,
                    &xname(ins.reg_name(ins.operands[0].reg)),
                    &call_joins,
                    0,
                );
                sites.insert(
                    n,
                    if target.map(|t| fstarts.contains(&t)).unwrap_or(false) {
                        Site { kind: 'd', val: target.unwrap() }
                    } else if let Some(gg) = g {
                        Site { kind: 'g', val: gg }
                    } else {
                        Site { kind: 'i', val: 0 }
                    },
                );
                ents.push((
                    n as i64,
                    format!(
                        "  {{ uint64_t _t = {}; c->X[30] = 0x{:x}ULL + GUEST_BASE; {}{} }} GD_RC(0x{:x}ULL){}",
                        rd(k, i, 64),
                        ins.address + 4,
                        SPILL,
                        if mk.is_none() { icall.to_string() } else { icall_of(mk) },
                        ins.address + 4,
                        RELOAD
                    ),
                ));
            } else if shared.contains_key(&n) {
                ents.push((
                    n as i64,
                    format!("  goto L_{:x};", insns[shared[&n]].address),
                ));
            } else if bm == "br" {
                has_indirect = true;
                ijump = true;
                let (k, i, w) = reg_parts(ins.reg_name(ins.operands[0].reg));
                let g = got_load(
                    insns,
                    n,
                    &xname(ins.reg_name(ins.operands[0].reg)),
                    &joins,
                );
                let mk = if !msg.is_empty() {
                    g.and_then(|gg| msg.get(&gg).copied())
                } else {
                    None
                };
                if let Some(gg) = g {
                    sites.insert(n, Site { kind: 'g', val: gg });
                } else {
                    let kd = brs
                        .get(&ins.address)
                        .map(|(k, _)| k.as_str())
                        .unwrap_or("undecoded");
                    if kd != "table" && kd != "const" {
                        let target = const_val(
                            insns,
                            n,
                            &xname(ins.reg_name(ins.operands[0].reg)),
                            &call_joins,
                            0,
                        );
                        sites.insert(
                            n,
                            if target.map(|t| fstarts.contains(&t)).unwrap_or(false) {
                                Site { kind: 'd', val: target.unwrap() }
                            } else {
                                Site { kind: 'i', val: 0 }
                            },
                        );
                    }
                }
                let chk = jbr.contains_key(&n)
                    && brs.get(&ins.address).map(|(k, _)| k == "label").unwrap_or(false);
                let dense = if let Some(ts) = jbr.get(&n) {
                    let arms: Vec<String> = ts
                        .iter()
                        .enumerate()
                        .map(|(j, t)| {
                            if chk {
                                format!(
                                    "case {}: if (_t == 0x{:x}ULL + GUEST_BASE) goto L_{:x} ; break;",
                                    j, t, t
                                )
                            } else {
                                format!("case {}: goto L_{:x} ;", j, t)
                            }
                        })
                        .collect();
                    format!(" switch (gd_jx) {{ {} default: break; }}", arms.join(" "))
                } else {
                    String::new()
                };
                ents.push((
                    n as i64,
                    format!(
                        "  {{ uint64_t _t = {};{} if (_t - (0x{:x}ULL + GUEST_BASE) < 0x{:x}ULL) {{ gd_t = _t - GUEST_BASE; goto gd_ijump; }} {}{} {} }}",
                        rd(k, i, 64),
                        dense,
                        insns[0].address,
                        insns.last().unwrap().address + 4 - insns[0].address,
                        SPILL,
                        if mk.is_none() { icall.to_string() } else { icall_of(mk) },
                        TAIL
                    ),
                ));
            } else {
                let t = lift(ins, fstarts, &mut calls).replace('\n', "\n  ");
                ents.push((n as i64, format!("  {}", t)));
            }
            ents
        });
        match lifted {
            Ok(ents) => body.extend(ents),
            Err(e) => {
                let msg = if e.kind == "notimpl" {
                    e.msg.clone()
                } else {
                    format!("shape:{}:{}", "LiftError", e.msg)
                };
                unsupported.push((ins.address, ins.mnemonic.clone(), msg));
                body.push((
                    n as i64,
                    format!(
                        "  unsupported(c, 0x{:x}ULL); /* {} {} */",
                        ins.address, ins.mnemonic, ins.op_str
                    ),
                ));
                cap = None;
                fz = None;
            }
        }
        if fz.is_some() && ins.cc != 0 && cap.is_none() {
            let st = fz.clone();
            for (_, t) in body[k0..].iter_mut() {
                *t = fuse_reader(t, ins.cc, Some((st.as_ref().unwrap().0.as_str(), st.as_ref().unwrap().1)));
            }
        }
        let joined: String = body[k0..].iter().map(|(_, t)| t.as_str()).collect();
        let written = bm == "bl" || bm == "blr" || flag_write_search(&joined);
        fz = if let Some(c) = cap {
            Some((c.0, c.1))
        } else if written {
            None
        } else {
            fz
        };
    }
    let (body, gsv) = if fallback {
        (body, HashSet::new())
    } else {
        nan_groups(&body, insns, &joins)
    };
    let mut pre = String::new();
    if ijump {
        pre.push_str("  uint64_t gd_t = 0;\n");
    }
    if !jtab.is_empty() {
        pre.push_str("  uint64_t gd_jx = 0;\n");
    }
    if fused {
        pre.push_str("  uint64_t gf_a = 0, gf_b = 0; double gf_fa = 0, gf_fb = 0;\n");
    }
    let mut gsv_sorted: Vec<u32> = gsv.iter().copied().collect();
    gsv_sorted.sort();
    for r in gsv_sorted {
        pre.push_str(&format!("  V128 gs_{};\n", r));
    }
    let mut body = body;
    body.push((-1, "  return;".to_string()));
    let mut cases: HashSet<u64> = HashSet::new();
    if ijump {
        if fallback {
            cases = reached.clone();
        } else {
            cases.insert(insns[0].address);
            for (_k, (_kd, ts)) in brs.iter() {
                for t in ts {
                    cases.insert(*t);
                }
            }
        }
    }
    if ijump {
        let mut cs: Vec<u64> = cases.iter().copied().collect();
        cs.sort();
        let lines: Vec<String> = cs
            .iter()
            .map(|a| format!("  case 0x{:x}ULL: goto L_{:x};", a, a))
            .collect();
        body.push((
            -1,
            format!(
                "gd_ijump: switch (gd_t) {{\n{}\n  default: {}dispatch(c, gd_t + GUEST_BASE); {} }}",
                lines.join("\n"),
                SPILL,
                TAIL
            ),
        ));
    }
    let at: HashMap<u64, usize> = insns
        .iter()
        .enumerate()
        .map(|(n, i)| (i.address, n))
        .collect();
    let edges = flow_edges(
        insns,
        &reached,
        &cases,
        if fallback { None } else { Some(&shared) },
    );
    let heads = loop_heads(&edges, insns, &addrs, fstarts);
    let body: Vec<(i64, String)> = body
        .into_iter()
        .map(|(n, t)| {
            if n >= 0
                && heads.contains(&(n as usize))
                && t == format!("L_{:x}:", insns[n as usize].address)
            {
                (n, t + " GD_LOOP;")
            } else {
                (n, t)
            }
        })
        .collect();
    let blind: HashSet<usize> = if fallback {
        insns
            .iter()
            .enumerate()
            .filter(|(_, i)| i.mnemonic == "br")
            .map(|(n, _)| n)
            .collect()
    } else {
        HashSet::new()
    };
    let regs = regs && cases.len() <= HUGE_SWITCH;
    let mut brt: Option<HashMap<usize, Vec<usize>>> = None;
    if !fallback {
        let mut m: HashMap<usize, Vec<usize>> = HashMap::new();
        for (a, (_k, ts)) in brs.iter() {
            if let Some(&aidx) = at.get(a) {
                let v = if let Some(&sh) = shared.get(&aidx) {
                    vec![sh]
                } else {
                    ts.iter().filter_map(|t| at.get(t).copied()).collect()
                };
                m.insert(aidx, v);
            }
        }
        brt = Some(m);
    }
    let mut entries_idx: Vec<usize> = vec![0];
    if let Some(r) = resume {
        for a in r {
            if let Some(&idx) = at.get(a) {
                entries_idx.push(idx);
            }
        }
    }
    let rejoin_idx: HashSet<usize> = rejoin.iter().filter_map(|a| at.get(a).copied()).collect();
    let (text, decl, facts) = localize(
        &body,
        &edges,
        &entries_idx,
        regs,
        insns,
        fstarts,
        &blind,
        abi,
        noret,
        brt.as_ref(),
        Some(&sites),
        &rejoin_idx,
    );
    let mark = if fallback {
        format!("  {}\n", UNDECODED_MARK)
    } else {
        String::new()
    };
    let has_resume = resume.map(|r| !r.is_empty()).unwrap_or(false);
    let src = if has_resume {
        let r = resume.unwrap();
        let bad: Vec<u64> = r.iter().copied().filter(|a| !addrs.contains(a)).collect();
        if !bad.is_empty() {
            let bs: Vec<String> = bad.iter().map(|a| format!("0x{:x}", a)).collect();
            panic!("{}: resume points outside the function: [{}]", cname, bs.join(", "));
        }
        let jumps: Vec<String> = r
            .iter()
            .enumerate()
            .map(|(j, a)| format!("case {}: goto L_{:x};", j, a))
            .collect();
        format!(
            "void {}(CPU *restrict c, int gd_entry) {{\n{}{}{}  switch (gd_entry) {{ {} default: break; }}\n{}\n}}\n",
            cname,
            mark,
            decl,
            pre,
            jumps.join(" "),
            text
        )
    } else {
        format!(
            "void {}(CPU *restrict c) {{\n{}{}{}{}\n}}\n",
            cname, mark, decl, pre, text
        )
    };
    let kind = if has_extern {
        "extern"
    } else if has_indirect {
        "indirect"
    } else if !calls.is_empty() {
        "intra"
    } else {
        "leaf"
    };
    (src, unsupported, calls, kind, facts)
}
