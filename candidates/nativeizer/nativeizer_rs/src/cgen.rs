// C-expression helpers shared by every AArch64 lifter module — Rust port of sbt/cgen.py.

use crate::a64::*;
use crate::err::notimpl;

pub fn cc_expr(cc: u32) -> &'static str {
    match cc {
        1 => "(c->ZF)",
        2 => "(!c->ZF)",
        3 => "(c->CF)",
        4 => "(!c->CF)",
        5 => "(c->NF)",
        6 => "(!c->NF)",
        7 => "(c->VF)",
        8 => "(!c->VF)",
        9 => "(c->CF&&!c->ZF)",
        10 => "(!(c->CF&&!c->ZF))",
        11 => "(c->NF==c->VF)",
        12 => "(c->NF!=c->VF)",
        13 => "(!c->ZF&&c->NF==c->VF)",
        14 => "(!(!c->ZF&&c->NF==c->VF))",
        15 => "(1)",
        16 => "(1)",
        _ => notimpl(format!("cc {}", cc)),
    }
}

// Python cgen.SFT: map shift type to operator; only consulted by callers that check specific shifts.
pub fn sft_op(ty: u32) -> &'static str {
    match ty {
        SFT_LSL => "<<",
        SFT_LSR => ">>",
        SFT_ASR => "asr",
        SFT_ROR => "ror",
        _ => notimpl(format!("shift {}", ty)),
    }
}

pub const SIMD: &str = "vdsqhb";

pub fn is_simd_register(kind: &str) -> bool {
    kind.len() == 1 && SIMD.contains(kind)
}

/// (kind, index, width_bits); kind in x/sp/zr/v/d/s/h/b/q.
pub fn reg_parts(name: &str) -> (&'static str, u32, u32) {
    let n = match name {
        "fp" => "x29",
        "lr" => "x30",
        other => other,
    };
    if name == "wsp" {
        return ("sp", 31, 32);
    }
    if n == "sp" {
        return ("sp", 31, 64);
    }
    if n == "xzr" || n == "wzr" {
        return ("zr", 31, if name == "wzr" { 32 } else { 64 });
    }
    let b = n.as_bytes();
    if b.len() >= 2 {
        let c = b[0] as char;
        if (c == 'x' || c == 'w') && b[1..].iter().all(|x| x.is_ascii_digit()) {
            let idx: u32 = n[1..].parse().unwrap();
            return ("x", idx, if c == 'w' { 32 } else { 64 });
        }
        if "vdshbq".contains(c) && b[1..].iter().all(|x| x.is_ascii_digit()) {
            let idx: u32 = n[1..].parse().unwrap();
            let width = match c {
                'q' => 128,
                'd' => 64,
                's' => 32,
                'h' => 16,
                'b' => 8,
                'v' => 128,
                _ => unreachable!(),
            };
            let kind: &'static str = match c {
                'v' => "v",
                'd' => "d",
                's' => "s",
                'h' => "h",
                'b' => "b",
                'q' => "q",
                _ => unreachable!(),
            };
            return (kind, idx, width);
        }
    }
    notimpl(format!("reg {}", name))
}

/// C expression reading an integer register at width w.
pub fn rd(kind: &str, idx: u32, w: u32) -> String {
    if kind == "zr" {
        return if w == 32 {
            "(uint32_t)0".to_string()
        } else {
            "(uint64_t)0".to_string()
        };
    }
    let base = if kind == "sp" {
        "c->SP".to_string()
    } else {
        format!("c->X[{}]", idx)
    };
    if w == 32 {
        format!("(uint32_t){}", base)
    } else {
        base
    }
}

/// Marker after a write of sp.
pub fn publish(kind: &str, _idx: u32) -> &'static str {
    if kind == "sp" {
        " GD_SPW;"
    } else {
        ""
    }
}

/// C statement writing an integer register; 32-bit writes zero the top half.
pub fn wr(kind: &str, idx: u32, w: u32, val: &str) -> String {
    if kind == "zr" {
        return format!("(void)({});", val);
    }
    let base = if kind == "sp" {
        "c->SP".to_string()
    } else {
        format!("c->X[{}]", idx)
    };
    let stmt = if w == 32 {
        format!("{} = (uint64_t)(uint32_t)({});", base, val)
    } else {
        format!("{} = (uint64_t)({});", base, val)
    };
    format!("{}{}", stmt, publish(kind, idx))
}

pub fn op_imm(o: &Operand) -> i64 {
    o.imm
}

/// Value of a (possibly shifted/extended) register operand, as an unsigned C expr of width w.
pub fn shifted_reg(ins: &Insn, o: &Operand, w: u32) -> String {
    let (kind, idx, _rw) = reg_parts(ins.reg_name(o.reg));
    let v = rd(kind, idx, w);
    if o.shift_type == 0 && o.ext == 0 {
        return format!("({})", v);
    }
    let amt = o.shift_value;
    match o.shift_type {
        SFT_LSL => format!("(({}) << {})", v, amt),
        SFT_LSR => format!("(({}) >> {})", v, amt),
        SFT_ASR => {
            let st = if w == 32 { "int32_t" } else { "int64_t" };
            format!("((uint{}_t)(({})({}) >> {}))", w, st, v, amt)
        }
        SFT_ROR => format!("ror{}({}, {})", w, v, amt),
        _ => notimpl(format!("shift {}", o.shift_type)),
    }
}

/// True when any register operand carries a vector arrangement (v0.4s) or a lane index (v1.h[0]).
pub fn has_vector(ins: &Insn) -> bool {
    ins.operands
        .iter()
        .any(|o| o.ty == OP_REG && (o.vas != 0 || o.vector_index >= 0))
}

/// Return (addr_expr, writeback_stmt_pre, writeback_stmt_post) for a MEM operand.
pub fn mem_addr(ins: &Insn, o: &Operand, insns_imm: Option<i64>) -> (String, String, String) {
    if o.ty != OP_MEM {
        notimpl("operand is not memory");
    }
    let m = &o.mem;
    let (bk, bi, _bw) = reg_parts(ins.reg_name(m.base));
    let base = if bk == "sp" {
        "c->SP".to_string()
    } else {
        format!("c->X[{}]", bi)
    };
    if m.index != 0 {
        let (ik, ii, _iw) = reg_parts(ins.reg_name(m.index));
        let ew: u32 = match o.ext {
            1 => 8,
            2 => 16,
            3 => 32,
            4 => 64,
            5 => 8,
            6 => 16,
            7 => 32,
            8 => 64,
            _ => 64,
        };
        let signed = matches!(o.ext, 5 | 6 | 7 | 8);
        let src = rd(ik, ii, if ew <= 32 && o.ext != 0 { 32 } else { 64 });
        let mut iexpr = if signed {
            format!("((uint64_t)(int64_t)(int{}_t)({}))", ew, src)
        } else if o.ext != 0 {
            format!("((uint64_t)(uint{}_t)({}))", ew, src)
        } else {
            format!("(uint64_t)({})", src)
        };
        if o.shift_type == SFT_LSL && o.shift_value != 0 {
            iexpr = format!("({} << {})", iexpr, o.shift_value);
        }
        return (format!("({} + {})", base, iexpr), String::new(), String::new());
    }
    let disp = m.disp;
    if ins.writeback && insns_imm.is_some() {
        let imm = insns_imm.unwrap();
        let postpub = if imm < 0 { publish(bk, bi) } else { "" };
        return (
            format!("({})", base),
            String::new(),
            format!("{} += {};{}", base, imm, postpub),
        );
    }
    if ins.writeback && bk == "sp" && disp < 0 {
        return (
            format!("({})", base),
            format!("{} += {};{}", base, disp, publish(bk, bi)),
            String::new(),
        );
    }
    if ins.writeback {
        return (
            format!("({} + {})", base, disp),
            String::new(),
            format!("{} += {};", base, disp),
        );
    }
    (format!("({} + {})", base, disp), String::new(), String::new())
}

/// Load w bits from addr into V[idx], zeroing the rest of the 128-bit register.
pub fn simd_load(idx: u32, w: u32, addr: &str) -> String {
    if w == 128 {
        return format!(
            "{{ V128 _l; memcpy(&_l, (const void*)({}), 16); c->V[{}]=_l; }}",
            addr, idx
        );
    }
    let (fld, ct) = match w {
        64 => ("u64[0]", "uint64_t"),
        32 => ("u32[0]", "uint32_t"),
        16 => ("u16[0]", "uint16_t"),
        8 => ("u8[0]", "uint8_t"),
        _ => panic!("invalid SIMD width {}", w),
    };
    format!(
        "{{ V128 _l={{0}}; _l.{}=*({}*)({}); c->V[{}]=_l; }}",
        fld, ct, addr, idx
    )
}

/// Store the low w bits of V[idx] to addr, reading V[idx] as one whole value.
pub fn simd_store(idx: u32, w: u32, addr: &str) -> String {
    if w == 128 {
        return format!(
            "{{ V128 _s=c->V[{}]; memcpy((void*)({}), &_s, 16); }}",
            idx, addr
        );
    }
    let (fld, ct) = match w {
        64 => ("u64[0]", "uint64_t"),
        32 => ("u32[0]", "uint32_t"),
        16 => ("u16[0]", "uint16_t"),
        8 => ("u8[0]", "uint8_t"),
        _ => panic!("invalid SIMD width {}", w),
    };
    format!(
        "{{ V128 _s=c->V[{}]; *({}*)({})=_s.{}; }}",
        idx, ct, addr, fld
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cc_expr() {
        assert_eq!(cc_expr(1), "(c->ZF)");
        assert_eq!(cc_expr(2), "(!c->ZF)");
        assert_eq!(cc_expr(15), "(1)");
    }

    #[test]
    fn test_reg_parts() {
        assert_eq!(reg_parts("x0"), ("x", 0, 64));
        assert_eq!(reg_parts("w1"), ("x", 1, 32));
        assert_eq!(reg_parts("sp"), ("sp", 31, 64));
        assert_eq!(reg_parts("wsp"), ("sp", 31, 32));
        assert_eq!(reg_parts("xzr"), ("zr", 31, 64));
        assert_eq!(reg_parts("wzr"), ("zr", 31, 32));
        assert_eq!(reg_parts("fp"), ("x", 29, 64));
        assert_eq!(reg_parts("lr"), ("x", 30, 64));
        assert_eq!(reg_parts("v0"), ("v", 0, 128));
        assert_eq!(reg_parts("d1"), ("d", 1, 64));
        assert_eq!(reg_parts("s2"), ("s", 2, 32));
    }

    #[test]
    fn test_rd_wr() {
        assert_eq!(rd("x", 0, 64), "c->X[0]");
        assert_eq!(rd("x", 1, 32), "(uint32_t)c->X[1]");
        assert_eq!(rd("sp", 31, 64), "c->SP");
        assert_eq!(rd("zr", 31, 32), "(uint32_t)0");
        assert_eq!(rd("zr", 31, 64), "(uint64_t)0");
        assert_eq!(wr("x", 0, 64, "val"), "c->X[0] = (uint64_t)(val);");
        assert_eq!(
            wr("x", 1, 32, "val"),
            "c->X[1] = (uint64_t)(uint32_t)(val);"
        );
        assert_eq!(wr("sp", 31, 64, "val"), "c->SP = (uint64_t)(val); GD_SPW;");
        assert_eq!(wr("zr", 31, 32, "val"), "(void)(val);");
    }

    #[test]
    fn test_simd() {
        assert_eq!(
            simd_load(0, 128, "addr"),
            "{ V128 _l; memcpy(&_l, (const void*)(addr), 16); c->V[0]=_l; }"
        );
        assert_eq!(
            simd_load(1, 64, "addr"),
            "{ V128 _l={0}; _l.u64[0]=*(uint64_t*)(addr); c->V[1]=_l; }"
        );
        assert_eq!(
            simd_store(0, 128, "addr"),
            "{ V128 _s=c->V[0]; memcpy((void*)(addr), &_s, 16); }"
        );
        assert_eq!(
            simd_store(1, 64, "addr"),
            "{ V128 _s=c->V[1]; *(uint64_t*)(addr)=_s.u64[0]; }"
        );
    }
}
