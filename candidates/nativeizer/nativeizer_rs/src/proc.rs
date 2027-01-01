// Subprocess execution with optional timeout and captured streams.
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct ProcOut {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

pub fn run(cmd: &[String], input: Option<&[u8]>, timeout: Option<Duration>, env: Option<&[(String, String)]>) -> ProcOut {
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..]);
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        c.stdin(Stdio::piped());
    } else {
        c.stdin(Stdio::null());
    }
    if let Some(env) = env {
        for (k, v) in env {
            c.env(k, v);
        }
    }
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => {
            return ProcOut {
                code: -1,
                stdout: String::new(),
                stderr: e.to_string(),
                timed_out: false,
            }
        }
    };
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    if let Some(inp) = input {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(inp);
        }
    }
    let mut timed_out = false;
    let status = match timeout {
        None => child.wait(),
        Some(dur) => {
            let start = Instant::now();
            loop {
                match child.try_wait() {
                    Ok(Some(st)) => break Ok(st),
                    Ok(None) => {
                        if start.elapsed() >= dur {
                            let _ = child.kill();
                            timed_out = true;
                            break child.wait();
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => break Err(e),
                }
            }
        }
    };
    let out = out_handle.join().unwrap_or_default();
    let err = err_handle.join().unwrap_or_default();
    let code = match status {
        Ok(st) => st.code().unwrap_or(-1),
        Err(_) => -1,
    };
    ProcOut {
        code,
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
        timed_out,
    }
}
