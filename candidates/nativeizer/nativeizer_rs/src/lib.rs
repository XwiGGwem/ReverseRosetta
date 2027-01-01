// nativeizer_rs — Rust port of the nativeizer Python translation engine.
// Ported bottom-up along the dependency graph: leaf modules first (macho, cgen,
// gswift_ir, gdyld_hdr, recompile_cf, gate), then gdyld_load, lift_*, recompile*,
// gswift*, and finally gdyld (the translate driver).

pub mod a64;
pub mod cgen;
pub mod err;
pub mod gate;
pub mod gdyld;
pub mod gdyld_hdr;
pub mod gdyld_load;
pub mod gswift;
pub mod gswift_iface;
pub mod gswift_ir;
pub mod lift_neon;
pub mod lift_scalar;
pub mod macho;
pub mod paths;
pub mod proc;
pub mod pyjson;
pub mod recompile;
pub mod tool_cli;
pub mod recompile_abi;
pub mod recompile_cf;
