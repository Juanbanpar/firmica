use crate::WorkerError;
use openssl::sha::Sha256;
use std::{
    ffi::CString,
    fs::File,
    path::{Path, PathBuf},
};

/// Keep the directory and both database files open for the worker's lifetime.
/// A locator binds the file identities rather than their contents so normal
/// SQLite writes by Firefox do not invalidate the selection.
pub(super) struct Profile {
    path: PathBuf,
    _files: Files,
    id: [u8; 16],
}

impl Profile {
    pub(super) fn open(path: &Path) -> Result<Self, WorkerError> {
        let files = Files::open(path)?;
        let id = files.id()?;
        Ok(Self {
            path: path.to_owned(),
            _files: files,
            id,
        })
    }

    pub(super) fn id(&self) -> [u8; 16] {
        self.id
    }

    pub(super) fn check(&self) -> Result<(), WorkerError> {
        let current = Files::open(&self.path).and_then(|files| files.id());
        if current.is_ok_and(|id| id == self.id) {
            Ok(())
        } else {
            Err(WorkerError::NssIdentity)
        }
    }

    pub(super) fn spec(&self) -> Result<CString, WorkerError> {
        #[cfg(target_os = "linux")]
        let directory = {
            use std::os::fd::AsRawFd;
            format!("/proc/self/fd/{}", self._files.directory.as_raw_fd())
        };
        #[cfg(any(target_os = "macos", windows))]
        let directory = {
            let path = self.path.to_str().ok_or(WorkerError::InvalidInput)?;
            // NSS escapes the outer slot parameters itself. Escape the
            // configDir value for NSSUTIL_ArgFetchValue's inner quote pair.
            path.replace('\\', "\\\\").replace('\'', "\\'")
        };
        CString::new(format!("configDir='sql:{directory}' flags=readOnly"))
            .map_err(|_| WorkerError::Unavailable)
    }
}

struct Files {
    directory: File,
    cert: File,
    key: File,
}

impl Files {
    #[cfg(unix)]
    fn open(path: &Path) -> Result<Self, WorkerError> {
        use rustix::fs::{open, openat, Mode, OFlags};

        let directory = File::from(
            open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| WorkerError::Unavailable)?,
        );
        let open_file = |name| {
            let file = File::from(
                openat(
                    &directory,
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| WorkerError::Unavailable)?,
            );
            if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
                return Err(WorkerError::Unavailable);
            }
            Ok(file)
        };
        let cert = open_file("cert9.db")?;
        let key = open_file("key4.db")?;
        Ok(Self {
            directory,
            cert,
            key,
        })
    }

    #[cfg(windows)]
    fn open(path: &Path) -> Result<Self, WorkerError> {
        Ok(Self {
            directory: windows::open(path, true)?,
            cert: windows::open(&path.join("cert9.db"), false)?,
            key: windows::open(&path.join("key4.db"), false)?,
        })
    }

    fn id(&self) -> Result<[u8; 16], WorkerError> {
        let mut fingerprint = Sha256::new();
        for file in [&self.directory, &self.cert, &self.key] {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let metadata = file.metadata().map_err(|_| WorkerError::Unavailable)?;
                fingerprint.update(&metadata.dev().to_be_bytes());
                fingerprint.update(&metadata.ino().to_be_bytes());
            }
            #[cfg(windows)]
            {
                let (volume, file_id) = windows::id(file)?;
                fingerprint.update(&volume.to_be_bytes());
                fingerprint.update(&file_id);
            }
        }
        let digest = fingerprint.finish();
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(id)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use super::*;
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FileIdInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    pub(super) fn open(path: &Path, directory: bool) -> Result<File, WorkerError> {
        let file = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|_| WorkerError::Unavailable)?;
        let metadata = file.metadata().map_err(|_| WorkerError::Unavailable)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (directory && !metadata.is_dir())
            || (!directory && !metadata.is_file())
        {
            return Err(WorkerError::Unavailable);
        }
        Ok(file)
    }

    pub(super) fn id(file: &File) -> Result<(u64, [u8; 16]), WorkerError> {
        let mut id = FILE_ID_INFO::default();
        // SAFETY: FileIdInfo writes exactly one FILE_ID_INFO to the output.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                (&mut id as *mut FILE_ID_INFO).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(WorkerError::Unavailable);
        }
        Ok((id.VolumeSerialNumber, id.FileId.Identifier))
    }
}
