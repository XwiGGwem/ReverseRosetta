// Python-style "raise NotImplementedError / operand shape error" support for the lifter.
// The lifter is a direct port of Python code that raises exceptions; we mirror that with
// panic payloads caught at the per-instruction boundary in recompile::lift_function.

#[derive(Debug, Clone)]
pub struct LiftError {
    pub kind: &'static str, // "notimpl" | "shape"
    pub msg: String,
}

pub fn notimpl(msg: impl Into<String>) -> ! {
    std::panic::panic_any(LiftError {
        kind: "notimpl",
        msg: msg.into(),
    })
}

pub fn shape(msg: impl Into<String>) -> ! {
    std::panic::panic_any(LiftError {
        kind: "shape",
        msg: msg.into(),
    })
}

pub fn raise(err: LiftError) -> ! {
    std::panic::panic_any(err)
}

/// Run f, converting a LiftError panic (or an indexing/shape panic) into Err.
pub fn catch_lift<T>(f: impl FnOnce() -> T) -> Result<T, LiftError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(v) => Ok(v),
        Err(p) => {
            if let Some(e) = p.downcast_ref::<LiftError>() {
                Err(e.clone())
            } else if let Some(s) = p.downcast_ref::<&str>() {
                Err(LiftError {
                    kind: "shape",
                    msg: (*s).to_string(),
                })
            } else if let Some(s) = p.downcast_ref::<String>() {
                Err(LiftError {
                    kind: "shape",
                    msg: s.clone(),
                })
            } else {
                Err(LiftError {
                    kind: "shape",
                    msg: "panic".to_string(),
                })
            }
        }
    }
}

/// Install a quiet panic hook so expected lifter panics do not print during translation.
pub fn install_quiet_panic_hook() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let expected = info
                .payload()
                .downcast_ref::<LiftError>()
                .is_some();
            if expected {
                return;
            }
            let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "panic".to_string()
            };
            if std::env::var("GDYLD_RUST_PANIC").ok().as_deref() == Some("1") {
                eprintln!("rust panic: {}", msg);
            }
        }));
    });
}
