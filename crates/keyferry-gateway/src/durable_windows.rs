//! Durable, same-volume publication of credential and retirement files.

use std::{io, os::windows::ffi::OsStrExt, path::Path};
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};

pub fn rename_write_through(source: &Path, destination: &Path) -> io::Result<()> {
    move_file(source, destination, false)
}

pub fn replace_write_through(source: &Path, destination: &Path) -> io::Result<()> {
    move_file(source, destination, true)
}

fn move_file(source: &Path, destination: &Path, replace: bool) -> io::Result<()> {
    let wide = |path: &Path| {
        path.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<u16>>()
    };
    let source = wide(source);
    let destination = wide(destination);
    if source[..source.len() - 1].contains(&0) || destination[..destination.len() - 1].contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid publication path",
        ));
    }
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    // SAFETY: both owned, NUL-terminated UTF-16 buffers outlive this synchronous call.
    if unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), flags) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
