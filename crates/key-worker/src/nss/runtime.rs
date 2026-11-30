//! Resolve NSS from known installation locations within the controlled worker.

use libloading::Library;
use std::path::{Path, PathBuf};

pub(super) struct Runtime {
    pub(super) library: Library,
    #[cfg(windows)]
    _search: DllDirectory,
}

pub(super) fn libraries() -> impl Iterator<Item = Runtime> {
    candidates().into_iter().filter_map(|path| load(&path))
}

#[cfg(target_os = "linux")]
fn candidates() -> Vec<PathBuf> {
    #[cfg(target_arch = "x86_64")]
    let multiarch = "/usr/lib/x86_64-linux-gnu";
    #[cfg(target_arch = "aarch64")]
    let multiarch = "/usr/lib/aarch64-linux-gnu";
    #[cfg(target_arch = "x86")]
    let multiarch = "/usr/lib/i386-linux-gnu";
    #[cfg(target_arch = "arm")]
    let multiarch = "/usr/lib/arm-linux-gnueabihf";
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "arm"
    )))]
    let multiarch = "/usr/lib";

    [multiarch, "/usr/lib64", "/usr/lib", "/lib64", "/lib"]
        .map(|directory| Path::new(directory).join("libnss3.so"))
        .to_vec()
}

#[cfg(target_os = "macos")]
fn candidates() -> Vec<PathBuf> {
    #[cfg(target_arch = "aarch64")]
    let homebrew = "/opt/homebrew/opt/nss/lib/libnss3.dylib";
    #[cfg(not(target_arch = "aarch64"))]
    let homebrew = "/usr/local/opt/nss/lib/libnss3.dylib";

    [
        "/Applications/Firefox.app/Contents/MacOS/libnss3.dylib",
        homebrew,
    ]
    .map(PathBuf::from)
    .to_vec()
}

#[cfg(unix)]
fn load(path: &Path) -> Option<Runtime> {
    use libloading::os::unix::{Library as UnixLibrary, RTLD_LOCAL, RTLD_NOW};

    if !path.is_absolute() || !path.is_file() {
        return None;
    }
    // SAFETY: only known installation paths reach this call. Each installation
    // and its loader metadata are trusted to provide the NSS ABI and dependencies.
    unsafe { UnixLibrary::open(Some(path), RTLD_NOW | RTLD_LOCAL) }
        .ok()
        .map(|library| Runtime {
            library: Library::from(library),
        })
}

#[cfg(windows)]
fn candidates() -> Vec<PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, ptr};
    use windows_sys::Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath},
    };

    let mut path = ptr::null_mut();
    // SAFETY: the API returns a COM-allocated, NUL-terminated UTF-16 path.
    let result =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut path) };
    let root = if result >= 0 && !path.is_null() {
        let mut len = 0;
        while unsafe { *path.add(len) } != 0 {
            len += 1;
        }
        Some(PathBuf::from(OsString::from_wide(unsafe {
            std::slice::from_raw_parts(path, len)
        })))
    } else {
        None
    };
    unsafe { CoTaskMemFree(path.cast()) };

    root.into_iter()
        .flat_map(|root| {
            [
                root.join("Mozilla Firefox").join("nss3.dll"),
                root.join("NSS").join("bin").join("nss3.dll"),
            ]
        })
        .collect()
}

#[cfg(windows)]
struct DllDirectory(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for DllDirectory {
    fn drop(&mut self) {
        use windows_sys::Win32::System::LibraryLoader::RemoveDllDirectory;
        // SAFETY: the cookie belongs to a successful AddDllDirectory call.
        unsafe { RemoveDllDirectory(self.0.cast_const()) };
    }
}

#[cfg(windows)]
fn load(path: &Path) -> Option<Runtime> {
    use libloading::os::windows::Library as WindowsLibrary;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::LibraryLoader::{
        AddDllDirectory, SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
        LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_LIBRARY_SEARCH_USER_DIRS,
    };

    if !path.is_absolute() || !path.is_file() {
        return None;
    }
    let mut directory: Vec<u16> = path.parent()?.as_os_str().encode_wide().collect();
    directory.push(0);

    // SAFETY: the worker is dedicated to this request. Keep the explicit
    // installation directory registered for late loading of softoken/freebl
    // and their dependencies after the top-level library has been opened.
    if unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_USER_DIRS)
    } == 0
    {
        return None;
    }
    // SAFETY: directory is an absolute, NUL-terminated UTF-16 path.
    let cookie = unsafe { AddDllDirectory(directory.as_ptr()) };
    if cookie.is_null() {
        return None;
    }
    let search = DllDirectory(cookie);
    // SAFETY: the installed runtime and its own dependencies are trusted.
    let library = unsafe {
        WindowsLibrary::load_with_flags(
            path,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .ok()?;
    Some(Runtime {
        library: Library::from(library),
        _search: search,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_runtime_is_not_resolved_from_the_working_directory() {
        let directory = tempfile::tempdir().unwrap();
        assert!(load(&directory.path().join("missing-nss")).is_none());
        assert!(load(Path::new("nss3.dll")).is_none());
        assert!(load(Path::new("libnss3.so")).is_none());
        assert!(load(Path::new("libnss3.dylib")).is_none());
    }
}
