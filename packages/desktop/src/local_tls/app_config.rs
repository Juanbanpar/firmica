//! Reuses the private per-user directory and file operations used by browser setup.

use super::{storage, Error, MAX_FILE_BYTES, PROFILE_PARENT};
use secrecy::SecretBox;
use std::{
    io,
    path::{Path, PathBuf},
};

pub(crate) fn path(name: &str) -> Result<PathBuf, Error> {
    Ok(storage::config_base()?.join(PROFILE_PARENT).join(name))
}

pub(crate) fn read(name: &str) -> Result<Option<SecretBox<Vec<u8>>>, Error> {
    let base = storage::config_base()?;
    let directory = base.join(PROFILE_PARENT);
    match storage::check_directory(&directory, true) {
        Ok(()) => {
            storage::check_directory(&base, false)?;
            read_optional(&directory, name)
        }
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn update<E: From<Error>>(
    name: &str,
    lock_name: &str,
    edit: impl FnOnce(Option<SecretBox<Vec<u8>>>) -> Result<Vec<u8>, E>,
) -> Result<(), E> {
    let directory = storage::prepare(&storage::config_base()?)?;
    let _lock = storage::lock(&directory.join(lock_name))?;
    let bytes = edit(read_optional(&directory, name)?)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(Error::Invalid.into());
    }
    let stage = storage::staging(&directory)?;
    let staged = stage.path().join(name);
    storage::write_private(&staged, &bytes)?;
    storage::replace(&staged, &directory.join(name))?;
    Ok(())
}

fn read_optional(directory: &Path, name: &str) -> Result<Option<SecretBox<Vec<u8>>>, Error> {
    match storage::read_private(&directory.join(name)) {
        Ok(value) => Ok(Some(value)),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}
