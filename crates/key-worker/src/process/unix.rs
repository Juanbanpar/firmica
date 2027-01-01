#[cfg(target_os = "macos")]
use super::macos::SupervisedChild as Child;
use crate::{deadline::Deadline, wire, WorkerError};
use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    fs::{fcntl_getfl, fcntl_setfl, OFlags},
};
use secrecy::{ExposeSecret, SecretBox};
#[cfg(target_os = "linux")]
use std::process::Child;
use std::{
    io::{Read, Write},
    os::fd::AsFd,
    path::Path,
    process::{ChildStdin, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};

pub(crate) struct Process {
    child: Option<Child>,
    input: Option<ChildStdin>,
    output: Option<ChildStdout>,
}

impl Process {
    #[cfg(any(feature = "keystore", feature = "pkcs11", feature = "dnie"))]
    pub(crate) fn spawn(executable: &Path) -> Result<Self, WorkerError> {
        let mut command = Command::new(executable);
        Self::sanitize_env(&mut command, false);
        Self::start(&mut command)
    }

    #[cfg(feature = "nss")]
    pub(crate) fn spawn_nss(executable: &Path) -> Result<Self, WorkerError> {
        let mut command = Command::new(executable);
        // NSS loads companion libraries itself, after the worker starts.
        Self::sanitize_env(&mut command, true);
        Self::start(&mut command)
    }

    fn sanitize_env(command: &mut Command, nss_fallback_path: bool) {
        command.current_dir("/");
        #[cfg(target_os = "linux")]
        {
            let _ = nss_fallback_path;
            for name in ["LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"] {
                command.env_remove(name);
            }
        }
        #[cfg(target_os = "macos")]
        {
            for (name, _) in std::env::vars_os() {
                if name.as_encoded_bytes().starts_with(b"DYLD_") {
                    command.env_remove(name);
                }
            }
            if nss_fallback_path {
                command.env("DYLD_FALLBACK_LIBRARY_PATH", "/usr/lib");
            }
        }
    }

    fn start(command: &mut Command) -> Result<Self, WorkerError> {
        let mut child = command
            .arg("--stdio")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| WorkerError::Unavailable)?;
        let input = child.stdin.take();
        let output = child.stdout.take();
        #[cfg(target_os = "macos")]
        let child = Child::new(child)?;
        let process = Self {
            child: Some(child),
            input,
            output,
        };
        let result = (|| {
            nonblocking(process.input.as_ref().ok_or(WorkerError::Unavailable)?)?;
            nonblocking(process.output.as_ref().ok_or(WorkerError::Unavailable)?)
        })();
        match result {
            Ok(()) => Ok(process),
            Err(error) => Err(process.abort(error)),
        }
    }

    pub(crate) fn send(
        &mut self,
        frame: &SecretBox<Vec<u8>>,
        deadline: Deadline<'_>,
    ) -> Result<(), WorkerError> {
        deadline.remaining()?;
        self.check_controls()?;
        let input = self.input.as_mut().ok_or(WorkerError::Unavailable)?;
        let payload = frame.expose_secret();
        let length = u32::try_from(payload.len()).map_err(|_| WorkerError::InvalidInput)?;
        write_all(input, &length.to_be_bytes(), deadline)?;
        write_all(input, payload, deadline)?;
        self.check_controls()
    }

    pub(crate) fn receive(
        &mut self,
        deadline: Deadline<'_>,
    ) -> Result<SecretBox<Vec<u8>>, WorkerError> {
        deadline.remaining()?;
        self.check_controls()?;
        let output = self.output.as_mut().ok_or(WorkerError::Unavailable)?;
        let mut length = [0; 4];
        read_exact(output, &mut length, deadline)?;
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > wire::MAX_REPLY_BYTES {
            return Err(WorkerError::Protocol);
        }
        let mut payload = SecretBox::new(Box::new(vec![0; length]));
        read_exact(
            output,
            secrecy::ExposeSecretMut::expose_secret_mut(&mut payload),
            deadline,
        )?;
        self.check_controls()?;
        deadline.remaining()?;
        Ok(payload)
    }

    pub(crate) fn finish(&mut self, deadline: Deadline<'_>) -> Result<(), WorkerError> {
        self.input.take();
        self.output.take();
        loop {
            let interval = deadline.poll_interval()?;
            self.check_controls()?;
            let child = self.child.as_mut().ok_or(WorkerError::Unavailable)?;
            if let Some(status) = child.try_wait().map_err(|_| WorkerError::CleanupFailed)? {
                self.check_controls()?;
                self.child.take();
                return if status.success() {
                    Ok(())
                } else {
                    Err(WorkerError::Unavailable)
                };
            }
            std::thread::sleep(interval);
        }
    }

    fn check_controls(&self) -> Result<(), WorkerError> {
        #[cfg(target_os = "macos")]
        self.child
            .as_ref()
            .ok_or(WorkerError::Unavailable)?
            .check()?;
        Ok(())
    }

    pub(crate) fn abort(mut self, original: WorkerError) -> WorkerError {
        if self.terminate().is_err() {
            WorkerError::CleanupFailed
        } else {
            original
        }
    }

    fn terminate(&mut self) -> Result<(), WorkerError> {
        self.input.take();
        self.output.take();
        if let Some(child) = self.child.as_mut() {
            if child
                .try_wait()
                .map_err(|_| WorkerError::CleanupFailed)?
                .is_none()
            {
                // kill alone does not reap the child. Do not wait indefinitely if kill failed.
                if child.kill().is_err() && child.try_wait().ok().flatten().is_none() {
                    return Err(WorkerError::CleanupFailed);
                }
                let deadline = Instant::now() + crate::limits::TERMINATION_TIMEOUT;
                while child
                    .try_wait()
                    .map_err(|_| WorkerError::CleanupFailed)?
                    .is_none()
                {
                    if Instant::now() >= deadline {
                        return Err(WorkerError::CleanupFailed);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            self.child.take();
        }
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

fn nonblocking(fd: &impl AsFd) -> Result<(), WorkerError> {
    let flags = fcntl_getfl(fd).map_err(|_| WorkerError::Unavailable)?;
    fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(|_| WorkerError::Unavailable)
}

fn wait(fd: &impl AsFd, events: PollFlags, deadline: Deadline<'_>) -> Result<(), WorkerError> {
    loop {
        let remaining = deadline.poll_interval()?;
        let timeout = Timespec::try_from(remaining).map_err(|_| WorkerError::Unavailable)?;
        let mut descriptors = [PollFd::new(fd, events)];
        match poll(&mut descriptors, Some(&timeout)) {
            Ok(0) => continue,
            Ok(_) => return Ok(()), // The next read/write diagnoses EOF, HUP or pipe errors.
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return Err(WorkerError::Unavailable),
        }
    }
}

fn read_exact(
    input: &mut (impl Read + AsFd),
    mut buffer: &mut [u8],
    deadline: Deadline<'_>,
) -> Result<(), WorkerError> {
    while !buffer.is_empty() {
        deadline.remaining()?;
        match input.read(buffer) {
            Ok(0) => return Err(WorkerError::Unavailable),
            Ok(count) => buffer = &mut buffer[count..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                wait(input, PollFlags::IN, deadline)?
            }
            Err(_) => return Err(WorkerError::Unavailable),
        }
    }
    Ok(())
}

fn write_all(
    output: &mut (impl Write + AsFd),
    mut buffer: &[u8],
    deadline: Deadline<'_>,
) -> Result<(), WorkerError> {
    while !buffer.is_empty() {
        deadline.remaining()?;
        match output.write(buffer) {
            Ok(0) => return Err(WorkerError::Unavailable),
            Ok(count) => buffer = &buffer[count..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                wait(output, PollFlags::OUT, deadline)?
            }
            Err(_) => return Err(WorkerError::Unavailable),
        }
    }
    Ok(())
}
