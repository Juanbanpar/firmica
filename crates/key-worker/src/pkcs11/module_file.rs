use crate::WorkerError;
use openssl::sha::Sha256;
use std::{fs, io::Read, path::Path};

/// Hash a bounded regular PKCS#11 module file without loading it.
///
/// # Errors
/// Rejects missing files, nonregular files, symlinks, and oversized input.
pub fn fingerprint_pkcs11_module(path: &Path) -> Result<[u8; 32], WorkerError> {
    const MAX_LIBRARY_BYTES: u64 = 256 * 1024 * 1024;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        options.custom_flags(flags.bits() as i32);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(|_| WorkerError::Unavailable)?;
    let metadata = file.metadata().map_err(|_| WorkerError::Unavailable)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(WorkerError::TokenModuleChanged);
        }
    }
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_LIBRARY_BYTES {
        return Err(WorkerError::Unavailable);
    }
    let mut reader = file.take(MAX_LIBRARY_BYTES + 1);
    let mut hash = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let size = reader
            .read(&mut buffer)
            .map_err(|_| WorkerError::Unavailable)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    if reader.limit() == 0 {
        return Err(WorkerError::Unavailable);
    }
    Ok(hash.finish())
}
