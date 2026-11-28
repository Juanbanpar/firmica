//! Native process-control regression fixture. Select a mode through the executable's
//! file name; no production worker or credential flow uses it.
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn main() {}

#[cfg(windows)]
fn main() {
    use std::{
        io::{self, Write},
        os::windows::process::CommandExt,
        process::Command,
        thread,
        time::Duration,
    };
    use windows_sys::Win32::System::Threading::CREATE_BREAKAWAY_FROM_JOB;
    use windows_sys::Win32::System::{JobObjects::*, Memory::*};
    fn frame(bytes: &[u8]) {
        let mut output = io::stdout().lock();
        output
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .unwrap();
        output.write_all(bytes).unwrap();
        output.flush().unwrap();
    }
    if std::env::args().any(|arg| arg == "--child") {
        return;
    }
    let executable = std::env::current_exe().unwrap();
    match executable.file_stem().unwrap().to_str().unwrap() {
        "silent" => thread::sleep(Duration::from_secs(60)),
        "blocked" => {
            frame(b"FRMKEY\x01");
            thread::sleep(Duration::from_secs(60));
        }
        "malformed" => {
            io::stdout().write_all(&u32::MAX.to_be_bytes()).unwrap();
            io::stdout().flush().unwrap();
            thread::sleep(Duration::from_secs(60));
        }
        "nonzero" => {
            frame(b"FRMKEY\x01");
            std::process::exit(1);
        }
        "cpu" => loop {
            std::hint::black_box(2u64.wrapping_mul(std::hint::black_box(7)));
        },
        "memory" => {
            // SAFETY: reserve+commit one inaccessible-to-Rust test allocation;
            // never dereference it, and release it if the OS unexpectedly allows it.
            let allocation = unsafe {
                VirtualAlloc(
                    std::ptr::null(),
                    300 * 1024 * 1024,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            if allocation.is_null() {
                frame(b"memory-denied");
            } else {
                unsafe {
                    VirtualFree(allocation, 0, MEM_RELEASE);
                }
                frame(b"memory-allowed");
            }
        }
        "descendant" => {
            for flags in [0, CREATE_BREAKAWAY_FROM_JOB] {
                if let Ok(mut child) = Command::new(&executable)
                    .arg("--child")
                    .creation_flags(flags)
                    .spawn()
                {
                    let _ = child.wait();
                    frame(b"descendant-allowed");
                    return;
                }
            }
            frame(b"descendant-denied");
        }
        "limits" => {
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            // SAFETY: query our innermost job into a correctly sized output.
            assert_ne!(
                unsafe {
                    QueryInformationJobObject(
                        std::ptr::null_mut(),
                        JobObjectExtendedLimitInformation,
                        (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                        std::mem::size_of_val(&limits) as u32,
                        std::ptr::null_mut(),
                    )
                },
                0
            );
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&(limits.ProcessMemoryLimit as u64).to_be_bytes());
            bytes.extend_from_slice(
                &limits
                    .BasicLimitInformation
                    .PerProcessUserTimeLimit
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(
                &limits
                    .BasicLimitInformation
                    .ActiveProcessLimit
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(&limits.BasicLimitInformation.LimitFlags.to_be_bytes());
            frame(&bytes);
        }
        _ => panic!("unknown Windows worker fixture"),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn main() {
    use std::{
        io::{self, Write},
        time::Duration,
    };
    let executable = std::env::current_exe().unwrap();
    std::fs::write(
        executable.with_extension("pid"),
        std::process::id().to_string(),
    )
    .unwrap();
    match executable.file_stem().unwrap().to_str().unwrap() {
        "silent" => {}
        "blocked" => {
            io::stdout().write_all(b"\0\0\0\x07FRMKEY\x01").unwrap();
        }
        "malformed" => {
            io::stdout().write_all(&u32::MAX.to_be_bytes()).unwrap();
        }
        "nonzero" => {
            std::process::exit(1);
        }
        mode if mode.starts_with("token-") => {
            return token_fixture(mode, &executable);
        }
        "forward" => {
            use std::{ffi::OsString, os::unix::ffi::OsStringExt, os::unix::process::CommandExt};
            let target =
                OsString::from_vec(std::fs::read(executable.with_extension("target")).unwrap());
            let error = std::process::Command::new(target).arg("--stdio").exec();
            panic!("cannot exec the fixture's worker: {error}");
        }
        _ => panic!("unknown Unix pipe fixture"),
    }
    io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn token_fixture(mode: &str, executable: &std::path::Path) {
    use std::io::{self, Read, Write};
    use std::time::Duration;

    fn read_command() -> u8 {
        let mut input = io::stdin().lock();
        let mut length = [0; 4];
        input.read_exact(&mut length).unwrap();
        let mut bytes = vec![0; u32::from_be_bytes(length) as usize];
        input.read_exact(&mut bytes).unwrap();
        bytes[0]
    }

    fn reply(frame: &[u8]) {
        let mut output = io::stdout().lock();
        output
            .write_all(&(frame.len() as u32).to_be_bytes())
            .unwrap();
        output.write_all(frame).unwrap();
        output.flush().unwrap();
    }

    let stall = || {
        std::fs::write(executable.with_extension("waiting"), b"").unwrap();
        std::thread::sleep(Duration::from_secs(60));
    };
    reply(b"FRMKEY\x01");
    if mode == "token-discovery" {
        assert_eq!(read_command(), 9);
        stall();
        return;
    }
    assert_eq!(read_command(), 12);
    match mode {
        "token-open" => stall(),
        "token-slow" => std::thread::sleep(Duration::from_secs(11)),
        _ => {}
    }
    // Synthetic metadata and bytes for transport tests only.
    reply(&[5, 1, 0, 0, 0, 1, 7, 1, 1, 1]);
    let mut command = read_command();
    if command == 2 {
        if mode == "token-sign" {
            stall();
        }
        reply(&[6, 1, 0, 0, 0, 1, 7]);
        command = read_command();
    }
    assert_eq!(command, 3);
    if mode == "token-close" {
        stall();
    }
    reply(&[4]);
}
