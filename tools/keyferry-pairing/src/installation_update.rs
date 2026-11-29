use super::{
    create_private_dir, grant_preserved, owner_kit, parse_uuid, publish_new_installation,
    random_array, replace_private_durable, validate_installation_expansion, validate_revocation,
    write_expanded_installation, write_new_owner_only, InstallationCredentialSet,
};
use keyferry_gateway::{InstallationSelection, INSTALLATION_MARKER};
use std::{fs, io, io::Read, path::Path};
use zeroize::Zeroizing;

const ROOT_FILES: &[&str] = &[
    INSTALLATION_MARKER,
    "installation.json",
    "owner-id.bin",
    "installation-id.bin",
    "owner-ca.der",
    "installation-spki.der",
    "installation-key.der",
    "desktop-server-cert.der",
    "desktop-client-cert.der",
    "device-id.bin",
    "device-server-cert.der",
    "device-link-secret.bin",
    "route-proof-secret.bin",
];
const DEVICE_FILES: &[&str] = &[
    "device-id.bin",
    "device-server-cert.der",
    "device-link-secret.bin",
    "route-proof-secret.bin",
    "grant.json",
];

pub(super) fn load(path: &Path) -> Result<InstallationCredentialSet, &'static str> {
    InstallationCredentialSet::load(path)
        .map_err(|_| "installation credential directory is invalid")
}

pub(super) fn apply(existing: &Path, arguments: &[String]) -> Result<(), &'static str> {
    let options = match arguments {
        [option, candidate] if option == "--candidate" => (Some(Path::new(candidate)), None),
        [option, device] if option == "--device" => (None, Some(parse_uuid(device)?)),
        [source, candidate, option, device] if source == "--candidate" && option == "--device" => {
            (Some(Path::new(candidate)), Some(parse_uuid(device)?))
        }
        _ => return Err("invalid installation update options"),
    };
    publish(existing, options.0, options.1, |_| Ok(()))
}

pub(super) fn publish(
    existing: &Path,
    candidate: Option<&Path>,
    device: Option<[u8; 16]>,
    before_commit: impl FnOnce(&Path) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let parent = existing
        .parent()
        .ok_or("installation has no state directory")?;
    let _lock = open_lock(&parent.join(".credential-update.lock"))?;
    let current = match fs::symlink_metadata(existing) {
        Ok(_) => Some(load(existing)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err("could not inspect installed credentials"),
    };
    if current.is_none() && device.is_some() {
        return Err("there is no installation to retire a device from");
    }
    if let (Some(current), Some(device), None) = (&current, device, candidate) {
        if current.retired_devices().contains(&device) {
            return Ok(());
        }
    }
    let generation_id = random_array()?;
    let selection = InstallationSelection::new(generation_id);
    let stage = parent.join(format!(".credential-stage-{}", super::hex(&generation_id)));
    let generation = selection.directory(existing);
    fs::create_dir(&stage).map_err(|_| "could not allocate private credential staging")?;
    let result = (|| {
        create_private_dir(&stage)?;
        if let Some(candidate) = candidate {
            let source = InstallationCredentialSet::generation_directory(candidate)
                .map_err(|_| "candidate installation credential directory is invalid")?;
            snapshot(&source, &stage, 0, &mut (256 * 1024))?;
        } else {
            let current = current.as_ref().ok_or("missing installed credentials")?;
            let reduced = owner_kit::without_device(current, device.ok_or("missing device ID")?)
                .map_err(|_| "could not retire this device on the installation")?;
            write_expanded_installation(&stage, &reduced)?;
        }
        let staged = load(&stage)?;
        let authority = staged.identity();
        let retired = keyferry_gateway::retirement::read_local(
            existing,
            authority.owner_id(),
            authority.owner_ca_der(),
        )
        .map_err(|_| "the installed retirement journal is unavailable")?;
        if staged.iter().any(|grant| {
            retired.contains_key(&grant.device_id())
                && current
                    .as_ref()
                    .is_none_or(|set| set.get(grant.device_id()).is_none())
        }) {
            return Err("candidate includes a retired device grant");
        }
        if let Some(current) = &current {
            if let Some(device) = device {
                validate_revocation(current, &staged, device)?;
            } else if equivalent(current, &staged) {
                return Ok(());
            } else {
                validate_installation_expansion(current, &staged)?;
            }
        }
        sync_tree(&stage)?;
        if current.is_none() {
            before_commit(&stage)?;
            publish_new_installation(&stage, existing)
                .map_err(|_| "could not publish first installation")?;
            #[cfg(unix)]
            super::sync_private_directory(parent)?;
        } else {
            // The immutable generation becomes durable before the selector can name it.
            publish_new_installation(&stage, &generation)
                .map_err(|_| "could not publish staged credential generation")?;
            // The directory entry must be durable before the selector references it.
            #[cfg(unix)]
            super::sync_private_directory(existing)?;
            before_commit(&generation)?;
            if let Some(device) = device {
                InstallationCredentialSet::anchor_local_retirement(existing, device)
                    .map_err(|_| "could not retain the local device retirement")?;
            }
            let marker =
                serde_json::to_vec(&selection).map_err(|_| "could not encode generation")?;
            // A failure can be ambiguous after rename. Never remove a generation
            // that the selector might already name.
            let selector = InstallationSelection::marker_for(existing)
                .map_err(|_| "could not select credential publication path")?;
            replace_private_durable(&selector, &marker)?;
        }
        Ok(())
    })();
    if stage.is_dir() {
        let _ = fs::remove_dir_all(&stage);
    }
    result
}

fn equivalent(left: &InstallationCredentialSet, right: &InstallationCredentialSet) -> bool {
    left.same_identity(right)
        && left.retired_devices() == right.retired_devices()
        && left.len() == right.len()
        && left.iter().zip(right.iter()).all(|(before, after)| {
            before.device_id() == after.device_id()
                && grant_preserved(before, after)
                && grant_preserved(after, before)
        })
}

fn snapshot(
    source: &Path,
    destination: &Path,
    depth: usize,
    budget: &mut usize,
) -> Result<(), &'static str> {
    if !real_directory(source) {
        return Err("credential staging source must be a real directory");
    }
    let entries = fs::read_dir(source).map_err(|_| "could not read credential staging source")?;
    for entry in entries {
        let entry = entry.map_err(|_| "could not read credential entry")?;
        // Bound metadata work too, including empty files.
        *budget = budget
            .checked_sub(256)
            .ok_or("credentials exceed their staging bound")?;
        let path = entry.path();
        let name = entry.file_name();
        let target = destination.join(&name);
        if real_directory(&path) {
            let allowed = match depth {
                0 => name == "devices",
                1 => name.to_str().is_some_and(|name| {
                    name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
                }),
                _ => false,
            };
            if !allowed {
                return Err("unexpected credential directory");
            }
            // Each parent already grants access only to the current user.
            create_private_dir(&target)?;
            snapshot(&path, &target, depth + 1, budget)?;
        } else {
            let allowed = match depth {
                0 => ROOT_FILES,
                2 => DEVICE_FILES,
                _ => &[],
            };
            if !name.to_str().is_some_and(|name| allowed.contains(&name)) {
                return Err("unexpected credential file");
            }
            let mut bytes = Zeroizing::new(Vec::new());
            open_snapshot_file(&path)
                .and_then(|file| file.take(*budget as u64 + 1).read_to_end(&mut bytes))
                .map_err(|_| "could not read credential file")?;
            *budget = budget
                .checked_sub(bytes.len())
                .ok_or("credentials exceed their staging bound")?;
            write_new_owner_only(&target, &bytes)?;
        }
    }
    Ok(())
}

fn open_snapshot_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_reparse_point(&metadata) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected regular credential file",
        ));
    }
    Ok(file)
}

fn real_directory(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_dir() && !is_reparse_point(&metadata))
}

fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

fn sync_tree(path: &Path) -> Result<(), &'static str> {
    #[cfg(unix)]
    for entry in fs::read_dir(path).map_err(|_| "could not read staged credentials")? {
        let entry = entry.map_err(|_| "could not read staged credential entry")?;
        if entry.path().is_dir() {
            sync_tree(&entry.path())?;
        } else {
            fs::File::open(entry.path())
                .and_then(|file| file.sync_all())
                .map_err(|_| "could not flush staged credential file")?;
        }
    }
    #[cfg(unix)]
    super::sync_private_directory(path)?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(super) fn open_lock(path: &Path) -> Result<fs::File, &'static str> {
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|_| "could not open installation lock")?;
    lock.try_lock()
        .map_err(|_| "another Keyferry installation update is running")?;
    Ok(lock)
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub(super) fn with_install_lock(path: &Path, command: &[String]) -> Result<(), &'static str> {
    use std::{os::fd::AsRawFd, os::unix::process::CommandExt};
    let lock = open_lock(path)?;
    // The installer replaces this process and owns the lock until exit, even if killed.
    // SAFETY: lock owns a valid file descriptor for the duration of fcntl and exec.
    if unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_SETFD, 0) } == -1 {
        return Err("could not pass installation lock to installer");
    }
    let _error = keyferry_core::process::command(&command[0])
        .args(&command[1..])
        .env("KEYFERRY_INSTALL_LOCK_PID", std::process::id().to_string())
        .exec();
    Err("could not start the locked installer")
}
