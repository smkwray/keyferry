//! One command that turns a blank board into this computer's Keyferry.
//!
//! The board gets a generic image plus its own identity partitions. A record beside the owner
//! kit makes every interruption resumable: an identity is minted once and never shared by two
//! boards, and a board that was written but not yet authorized is finished without rewriting it.
use keyferry_gateway::MAX_INSTALLATION_DEVICES;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    board_flash::{Board, BoardFacts, Firmware, OpenError, Port, Ports, SerialPorts},
    format_uuid, grant_device_to_installation, hex, insert_owner_device, installation_update,
    issue_installation_for_device, owner_kit, parse_uuid, provisioning_host, publish_new_private,
    random_array, random_identity, read_bounded, remove_private_durable, replace_private_durable,
    write_recovery_line, OWNER_KIT_MAX_BYTES,
};

const ALREADY_KEYFERRY: &str = "this board is already a Keyferry; choose to replace it";
const SCHEMA: &str = "keyferry.board-setup.v1";
const MAX_REQUEST_BYTES: u64 = 4096;
const MAX_POLICY_BYTES: u64 = 32 * 1024;
const WAIT_FOR_BOARD: Duration = Duration::from_secs(300);
/// One listing can miss a connected board, so the first picture is what several of them show.
const FIRST_LOOKS: usize = 3;
const OPEN_ATTEMPTS: usize = 3;
const NVS_PAGE: usize = 4096;
const NVS_ENTRY: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    password: String,
    #[serde(default)]
    wifi: Option<Network>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    ssid: String,
    password: String,
}

impl Drop for Request {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

struct Options {
    /// Always the built-in package outside tests.
    firmware: Option<PathBuf>,
    owner_kit: PathBuf,
    installation: PathBuf,
    board: Option<String>,
    port: Option<String>,
    /// The hardware address of the one board whose Keyferry may be replaced.
    replace: Option<String>,
}

/// Boards whose setup has begun and not finished.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Unfinished {
    schema: String,
    boards: Vec<Pending>,
}

/// The identity being given to a board. It names no secret.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    device_id: String,
    mac: String,
    /// The first write may have reached this board, so no other board may take the identity.
    writing: bool,
    /// Every image was written and verified. Only this computer's grant can be missing.
    written: bool,
}

pub(super) fn command(
    args: &[String],
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(), &'static str> {
    let options = parse_options(args)?;
    let mut ports = SerialPorts::new(WAIT_FOR_BOARD);
    setup(&options, &mut ports, input, output)
}

fn parse_options(args: &[String]) -> Result<Options, &'static str> {
    const USAGE: &str = "setup-board requires --owner-kit and --installation";
    let (mut kit, mut installation) = (None, None);
    let (mut board, mut port, mut replace) = (None, None, None);
    let mut args = args.iter();
    while let Some(name) = args.next() {
        let slot = match name.as_str() {
            "--owner-kit" => &mut kit,
            "--installation" => &mut installation,
            "--board" => &mut board,
            "--port" => &mut port,
            "--replace" => &mut replace,
            _ => return Err(USAGE),
        };
        let value = args.next().filter(|value| !value.is_empty()).ok_or(USAGE)?;
        if slot.replace(value.clone()).is_some() {
            return Err(USAGE);
        }
    }
    // Naming a port skips the wait for a new board, so it also has to name the board.
    if port.is_some() != replace.is_some() {
        return Err("setup-board takes --replace and --port together");
    }
    Ok(Options {
        firmware: None,
        owner_kit: kit.ok_or(USAGE)?.into(),
        installation: installation.ok_or(USAGE)?.into(),
        board,
        port,
        replace,
    })
}

fn read_request(input: &mut dyn Read) -> Result<Request, &'static str> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read the setup request")?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("the setup request is too large");
    }
    let request: Request =
        serde_json::from_slice(&bytes).map_err(|_| "the setup request is invalid")?;
    if request.password.is_empty()
        || request.password.len() > 1024
        || request.password.contains(['\0', '\r', '\n'])
    {
        return Err("choose an owner password of 1 to 1024 characters on one line");
    }
    Ok(request)
}

fn setup(
    options: &Options,
    ports: &mut dyn Ports,
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(), &'static str> {
    let request = read_request(input)?;
    let firmware = Firmware::load(options.firmware.as_deref(), options.board.as_deref())?;
    wifi_policy(options, &request)?;

    if let Some(parent) = options.owner_kit.parent() {
        fs::create_dir_all(parent).map_err(|_| "could not create the owner-kit folder")?;
    }
    let _running = installation_update::open_lock(&options.owner_kit.with_extension("setup.lock"))
        .map_err(|_| "another board setup is already running")?;
    let password = request.password.as_bytes();
    let mut unfinished = Unfinished::load(&options.owner_kit)?;
    // Everything that can refuse is asked before a board is touched.
    let devices = known_devices(options, password)?;
    for board in unfinished.boards.iter().filter(|board| board.written) {
        let device = parse_uuid(&board.device_id)?;
        if devices.contains(&device) {
            let first = authorize_this_computer(options, password, device)?;
            return finish(options, unfinished, device, first, output);
        }
    }

    let (mut board, port) = wait_for_board(ports, options.port.as_deref(), output)?;
    let facts = board.facts()?;
    let firmware = choose_firmware(&firmware, &facts)?;
    if options
        .replace
        .as_ref()
        .is_some_and(|mac| *mac != facts.mac)
    {
        return Err("a different board is connected now; start again");
    }
    let contents = check_contents(&mut *board, &facts, &unfinished, options.replace.is_some());
    if contents == Err(ALREADY_KEYFERRY) {
        // The board stays in its loader, so a second run can name exactly this one to replace it.
        event(
            output,
            serde_json::json!({"event": "already-keyferry", "port": port.name, "mac": facts.mac}),
        )?;
    }
    contents?;
    event(
        output,
        serde_json::json!({"event": "found", "board": firmware.id, "name": firmware.name,
            "version": firmware.version, "port": port.name}),
    )?;

    let (index, device) = reserve_identity(options, password, &mut unfinished, &devices, &facts)?;
    // Read again: the list may have changed while this waited for the board.
    let policy = wifi_policy(options, &request)?;
    let kit = read_bounded(&options.owner_kit, OWNER_KIT_MAX_BYTES)
        .map_err(|_| "owner-kit file is absent or invalid")?;
    let (slot, anchor) = provisioning_host::board_storage(&kit, password, device, &policy)?;
    let nvs = nvs_with_blob("kf_recovery", "anchor", &anchor, firmware.nvs.1 as usize)?;
    unfinished.boards[index].writing = true;
    unfinished.save(&options.owner_kit)?;
    let mut shown = None;
    let mut progress = |percent: u8| {
        if shown != Some(percent) {
            shown = Some(percent);
            // A closed progress pipe must not stop a write that is under way.
            let _ = event(
                output,
                serde_json::json!({"event": "writing", "percent": percent}),
            );
        }
    };
    firmware.install(&mut *board, &slot, &nvs, &mut progress)?;
    // Later Wi-Fi changes start from this list, so a new owner gets one even without a network. It
    // is saved while the board still counts as unwritten, so an interruption repeats both.
    if request.wifi.is_some() || !exists(&policy_path(options))? {
        replace_private_durable(&policy_path(options), &wifi_policy(options, &request)?)?;
    }
    unfinished.boards[index].written = true;
    unfinished.save(&options.owner_kit)?;
    let restarted = board.restart().is_ok();
    drop(board);
    if !restarted {
        event(output, serde_json::json!({"event": "replug"}))?;
    }
    let first = authorize_this_computer(options, password, device)?;
    finish(options, unfinished, device, first, output)
}

/// Whether a file is there. A folder that cannot be read is an error, never an absent file.
fn exists(path: &Path) -> Result<bool, &'static str> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(false)
        }
        Err(_) => Err("could not read Keyferry's saved files"),
    }
}

fn policy_path(options: &Options) -> PathBuf {
    options.owner_kit.with_file_name("roaming-policy.json")
}

/// The saved Wi-Fi list as it is now, with the requested network added.
fn wifi_policy(options: &Options, request: &Request) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let path = policy_path(options);
    let saved = if exists(&path)? {
        Some(Zeroizing::new(
            read_bounded(&path, MAX_POLICY_BYTES).map_err(|_| "the saved Wi-Fi list is damaged")?,
        ))
    } else {
        None
    };
    provisioning_host::with_wifi_network(
        saved.as_ref().map(|bytes| bytes.as_slice()),
        request
            .wifi
            .as_ref()
            .map(|wifi| (wifi.ssid.as_str(), wifi.password.as_str())),
    )
}

fn finish(
    options: &Options,
    mut unfinished: Unfinished,
    device: [u8; 16],
    first: bool,
    output: &mut dyn Write,
) -> Result<(), &'static str> {
    let id = format_uuid(&device);
    unfinished.boards.retain(|board| board.device_id != id);
    if unfinished.boards.is_empty() {
        remove_private_durable(&Unfinished::path(&options.owner_kit))?;
    } else {
        unfinished.save(&options.owner_kit)?;
    }
    // A waiting service picks up its first credentials by itself; later ones need a restart.
    event(
        output,
        serde_json::json!({"event": "done", "device_id": id,
            "restart_service": !first}),
    )
}

fn event(output: &mut dyn Write, value: serde_json::Value) -> Result<(), &'static str> {
    write_recovery_line(output, &value)
}

impl Unfinished {
    fn path(owner_kit: &Path) -> PathBuf {
        owner_kit.with_extension("setup.json")
    }

    fn load(owner_kit: &Path) -> Result<Self, &'static str> {
        const DAMAGED: &str = "the record of an unfinished board setup is damaged";
        let path = Self::path(owner_kit);
        if !exists(&path)? {
            return Ok(Self {
                schema: SCHEMA.to_owned(),
                boards: Vec::new(),
            });
        }
        let unfinished: Self =
            serde_json::from_slice(&read_bounded(&path, 4096).map_err(|_| DAMAGED)?)
                .map_err(|_| DAMAGED)?;
        let ids = || unfinished.boards.iter().map(|board| &board.device_id);
        if unfinished.schema != SCHEMA || ids().any(|id| parse_uuid(id).is_err()) {
            return Err(DAMAGED);
        }
        Ok(unfinished)
    }

    fn save(&self, owner_kit: &Path) -> Result<(), &'static str> {
        let bytes = serde_json::to_vec(self).map_err(|_| "could not record the board setup")?;
        replace_private_durable(&Self::path(owner_kit), &bytes)
    }
}

/// The boards this owner already has, after checking that this computer can take another.
fn known_devices(options: &Options, password: &[u8]) -> Result<Vec<[u8; 16]>, &'static str> {
    let installed = if exists(&options.installation)? {
        Some(installation_update::load(&options.installation)?)
    } else {
        None
    };
    if !exists(&options.owner_kit)? {
        return match installed {
            Some(_) => Err("this computer already has an owner; choose that owner-kit file"),
            None => Ok(Vec::new()),
        };
    }
    let kit = read_bounded(&options.owner_kit, OWNER_KIT_MAX_BYTES)
        .map_err(|_| "owner-kit file is absent or invalid")?;
    let devices = owner_kit::device_ids(&kit, password)
        .map_err(|_| "the owner password is wrong or the owner kit is damaged")?;
    if let (Some(installed), Some(any)) = (installed, devices.first()) {
        if installed.identity().owner_id() != provisioning_host::owner_id(&kit, password, *any)? {
            return Err("this computer already has another owner; choose that owner-kit file");
        }
        if installed.len() >= MAX_INSTALLATION_DEVICES {
            return Err("this computer already controls eight boards; remove one first");
        }
    }
    Ok(devices)
}

/// Takes the board that is plugged in after this starts. One that was already connected is
/// never chosen by itself: it may be another device entirely.
fn wait_for_board(
    ports: &mut dyn Ports,
    wanted: Option<&str>,
    output: &mut dyn Write,
) -> Result<(Box<dyn Board>, Port), &'static str> {
    const NOT_FOUND: &str = "no board was found; plug it in, or hold its BOOT button while you do";
    // Each board to leave alone, with how many looks in a row have missed it.
    let mut ignored = Vec::<(Port, u32)>::new();
    let mut looks = 0;
    while wanted.is_none() {
        if let Some(connected) = ports.list() {
            for port in connected {
                if !ignored.iter().any(|(known, _)| *known == port) {
                    ignored.push((port, 0));
                }
            }
            looks += 1;
            if looks == FIRST_LOOKS {
                break;
            }
        }
        if !ports.pause() {
            return Err("could not list the devices connected to this computer");
        }
    }
    event(
        output,
        serde_json::json!({"event": "plug-in", "already_connected": ignored.len()}),
    )?;
    let mut failures = 0;
    let mut several = false;
    loop {
        // A failed look says nothing about which boards were unplugged.
        let Some(present) = ports.list() else {
            if ports.pause() {
                continue;
            }
            return Err(NOT_FOUND);
        };
        // One look can miss a connected board. Two in a row mean it was unplugged.
        ignored.retain_mut(|(port, missed)| {
            *missed = if present.contains(port) {
                0
            } else {
                *missed + 1
            };
            *missed < 2
        });
        let fresh = present
            .into_iter()
            .filter(|port| {
                !ignored.iter().any(|(known, _)| known == port)
                    && wanted.is_none_or(|wanted| wanted == port.name)
            })
            .collect::<Vec<_>>();
        match fresh.as_slice() {
            [] => {}
            [port] => match ports.open(port) {
                Ok(board) => return Ok((board, port.clone())),
                Err(OpenError::Unsupported(message)) => return Err(message),
                Err(OpenError::NoAnswer) => {
                    failures += 1;
                    if failures == OPEN_ATTEMPTS {
                        failures = 0;
                        ignored.push((port.clone(), 0));
                        event(output, serde_json::json!({"event": "hold-boot"}))?;
                    }
                }
            },
            _ if !several => {
                several = true;
                event(output, serde_json::json!({"event": "several-boards"}))?;
            }
            _ => {}
        }
        if !ports.pause() {
            return Err(NOT_FOUND);
        }
    }
}

fn choose_firmware<'a>(
    firmware: &'a [Firmware],
    facts: &BoardFacts,
) -> Result<&'a Firmware, &'static str> {
    if facts.locked {
        return Err("this board's security settings are locked, so it cannot run Keyferry");
    }
    let mut fitting = firmware.iter().filter(|entry| entry.fits(facts));
    match (fitting.next(), fitting.next()) {
        (Some(only), None) => Ok(only),
        (Some(_), Some(_)) => Err("more than one kind of board matches; choose which one it is"),
        (None, _) => Err("this is a different kind of board; its memory does not match"),
    }
}

/// Refuses boards whose contents someone may still want, unless asked to replace them.
fn check_contents(
    board: &mut dyn Board,
    facts: &BoardFacts,
    unfinished: &Unfinished,
    replace: bool,
) -> Result<(), &'static str> {
    // Searching the raw table also finds the names in a damaged one.
    let table = board.partition_table()?;
    let names = |name: &[u8]| table.windows(name.len()).any(|bytes| bytes == name);
    if names(b"keyferry\0") || names(b"kf_nvs") {
        return Err("this device shares its firmware with Keyferry and has its own installer");
    }
    let mut known = unfinished.boards.iter();
    let interrupted = known.any(|board| board.writing && board.mac == facts.mac);
    if names(b"kf_cfg_") && !replace && !interrupted {
        return Err(ALREADY_KEYFERRY);
    }
    Ok(())
}

/// Records which identity this board gets before the owner kit can contain it.
fn reserve_identity(
    options: &Options,
    password: &[u8],
    unfinished: &mut Unfinished,
    devices: &[[u8; 16]],
    facts: &BoardFacts,
) -> Result<(usize, [u8; 16]), &'static str> {
    // An identity the owner kit never received was never written anywhere.
    unfinished
        .boards
        .retain(|board| parse_uuid(&board.device_id).is_ok_and(|id| devices.contains(&id)));
    let known = &mut unfinished.boards;
    let same = known.iter().position(|board| board.mac == facts.mac);
    if let Some(index) = same.or_else(|| known.iter().position(|board| !board.writing)) {
        known[index].mac.clone_from(&facts.mac);
        let device = parse_uuid(&known[index].device_id)?;
        unfinished.save(&options.owner_kit)?;
        return Ok((index, device));
    }
    if devices.len() >= MAX_INSTALLATION_DEVICES {
        return Err("this owner kit already holds eight boards; retire one first");
    }
    let device = random_identity::<16>()?;
    unfinished.boards.push(Pending {
        device_id: format_uuid(&device),
        mac: facts.mac.clone(),
        writing: false,
        written: false,
    });
    unfinished.save(&options.owner_kit)?;
    if exists(&options.owner_kit)? {
        insert_owner_device(&options.owner_kit, &options.owner_kit, device, password)?;
    } else {
        let mut recovery = random_identity::<32>()?;
        let kit = owner_kit::create(
            device,
            recovery,
            password,
            random_array()?,
            random_array()?,
            random_identity()?,
        )
        .map_err(|_| "could not create the owner kit");
        recovery.zeroize();
        // In one step, so an interruption never leaves half a kit.
        publish_new_private(&options.owner_kit, &kit?)?;
    }
    Ok((unfinished.boards.len() - 1, device))
}

/// Gives this computer its grant for one board. True when it is this computer's first.
fn authorize_this_computer(
    options: &Options,
    password: &[u8],
    device: [u8; 16],
) -> Result<bool, &'static str> {
    let line = Zeroizing::new([password, b"\n"].concat());
    if !exists(&options.installation)? {
        issue_installation_for_device(
            &options.owner_kit,
            device,
            &options.installation,
            &mut line.as_slice(),
        )?;
        return Ok(true);
    }
    if installation_update::load(&options.installation)?
        .get(device)
        .is_some()
    {
        return Ok(false);
    }
    let candidate = options
        .installation
        .with_file_name(format!(".board-setup-{}", hex(&random_array::<8>()?)));
    let result = grant_device_to_installation(
        &options.owner_kit,
        device,
        &options.installation,
        &candidate,
        &mut line.as_slice(),
    )
    .and_then(|()| {
        installation_update::publish(&options.installation, Some(&candidate), None, |_| Ok(()))
    });
    if candidate.is_dir() {
        let _ = fs::remove_dir_all(&candidate);
    }
    result.map(|()| false)
}

/// An ESP-IDF NVS (version 2) partition holding exactly one blob in one namespace.
fn nvs_with_blob(
    namespace: &str,
    key: &str,
    value: &[u8],
    size: usize,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    const NAMESPACE_INDEX: u8 = 1;
    const ANY_CHUNK: u8 = 0xFF;
    let data_entries = value.len().div_ceil(NVS_ENTRY);
    // One page: its header, its bitmap, a namespace, the blob's header and data, and its index.
    if value.is_empty()
        || namespace.len() > 15
        || key.len() > 15
        || size < 3 * NVS_PAGE
        || !size.is_multiple_of(NVS_PAGE)
        || (data_entries + 5) * NVS_ENTRY > NVS_PAGE
    {
        return Err("the board's identity does not fit its storage");
    }
    let crc = |bytes: &[&[u8]]| {
        let mut hasher = crc32fast::Hasher::new_with_initial(u32::MAX);
        bytes.iter().for_each(|part| hasher.update(part));
        hasher.finalize().to_le_bytes()
    };
    let entry = |space: u8, kind: u8, span: u8, chunk: u8, name: &str, data: [u8; 8]| {
        let mut item = [0_u8; NVS_ENTRY];
        item[..4].copy_from_slice(&[space, kind, span, chunk]);
        item[8..8 + name.len()].copy_from_slice(name.as_bytes());
        item[24..].copy_from_slice(&data);
        let sum = crc(&[&item[..4], &item[8..]]);
        item[4..8].copy_from_slice(&sum);
        item
    };
    let length = u16::try_from(value.len()).map_err(|_| "the board's identity is too large")?;
    let span = 1 + data_entries as u8;

    let mut nvs = Zeroizing::new(vec![0xFF; size]);
    let page = &mut nvs[..NVS_PAGE];
    page[..4].copy_from_slice(&0xFFFF_FFFE_u32.to_le_bytes()); // Active page.
    page[4..8].copy_from_slice(&0_u32.to_le_bytes());
    page[8] = 0xFE; // Format version 2.
    let sum = crc(&[&page[4..28]]);
    page[28..32].copy_from_slice(&sum);
    for used in 0..data_entries + 3 {
        page[32 + used / 4] &= !(1 << (used % 4 * 2)); // 0b10: written.
    }
    let mut put = |index: usize, bytes: &[u8]| {
        let start = (2 + index) * NVS_ENTRY;
        page[start..start + bytes.len()].copy_from_slice(bytes);
    };
    let mut first = [0xFF; 8];
    first[0] = NAMESPACE_INDEX;
    put(0, &entry(0, 0x01, 1, ANY_CHUNK, namespace, first));
    let mut data = [0xFF; 8];
    data[..2].copy_from_slice(&length.to_le_bytes());
    data[4..].copy_from_slice(&crc(&[value]));
    put(1, &entry(NAMESPACE_INDEX, 0x42, span, 0, key, data));
    put(2, value);
    let mut index = [0xFF; 8];
    index[..4].copy_from_slice(&u32::from(length).to_le_bytes());
    index[4..6].copy_from_slice(&[1, 0]); // One chunk, first version.
    put(
        2 + data_entries,
        &entry(NAMESPACE_INDEX, 0x48, 1, ANY_CHUNK, key, index),
    );
    Ok(nvs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{cell::RefCell, rc::Rc};

    const PASSWORD: &str = "synthetic owner password";
    const WIFI: &str = r#"{"password":"synthetic owner password","wifi":{"ssid":"example-net","password":"synthetic-wifi"}}"#;
    const NO_WIFI: &str = r#"{"password":"synthetic owner password"}"#;
    const CONFIG_A: usize = 0x11_0000;
    const NVS: usize = 0x11_8000;

    struct Root(PathBuf);

    impl Root {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "keyferry-board-setup-{}",
                hex(&random_array::<12>().unwrap())
            ));
            fs::create_dir(&path).unwrap();
            write_package(&path.join("firmware"));
            Self(path)
        }

        fn options(&self) -> Options {
            Options {
                firmware: Some(self.0.join("firmware")),
                owner_kit: self.0.join("owner").join("owner-kit.json"),
                installation: self.0.join("state").join("installation"),
                board: None,
                port: None,
                replace: None,
            }
        }

        fn devices(&self) -> Vec<[u8; 16]> {
            let kit = fs::read(self.options().owner_kit).unwrap();
            owner_kit::device_ids(&kit, PASSWORD.as_bytes()).unwrap()
        }

        fn installed(&self) -> usize {
            installation_update::load(&self.options().installation)
                .unwrap()
                .len()
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn table() -> Vec<u8> {
        partition_bytes(&[
            ("factory", 0_u8, 0_u8, 0x1_0000_u32, 0x10_0000_u32),
            ("kf_cfg_a", 1, 0x40, CONFIG_A as u32, 0x4000),
            ("kf_cfg_b", 1, 0x41, 0x11_4000, 0x4000),
            ("nvs", 1, 2, NVS as u32, 0x3000),
        ])
    }

    fn partition_bytes(rows: &[(&str, u8, u8, u32, u32)]) -> Vec<u8> {
        let mut table = Vec::new();
        for &(label, kind, subtype, offset, size) in rows {
            let mut row = [0_u8; 32];
            row[..4].copy_from_slice(&[0xAA, 0x50, kind, subtype]);
            row[4..8].copy_from_slice(&offset.to_le_bytes());
            row[8..12].copy_from_slice(&size.to_le_bytes());
            row[12..12 + label.len()].copy_from_slice(label.as_bytes());
            table.extend_from_slice(&row);
        }
        table.resize(0xC00, 0xFF);
        table
    }

    fn image(project: &[u8]) -> Vec<u8> {
        let mut image = vec![0_u8; 0x2000];
        image[0] = 0xE9;
        image[12] = 9;
        image[80..80 + project.len()].copy_from_slice(project);
        image
    }

    #[test]
    fn note4_install_resets_boot_selection() {
        let root = Root::new();
        let path = root.0.join("ota");
        let layout = partition_bytes(&[
            ("ota_0", 0, 0x10, 0x1_0000, 0x40_0000),
            ("kf_cfg_a", 1, 0x40, 0x41_0000, 0x4000),
            ("kf_cfg_b", 1, 0x41, 0x41_4000, 0x4000),
            ("nvs", 1, 2, 0x41_8000, 0x1_0000),
            ("otadata", 1, 0, 0x42_8000, 0x2000),
            ("ota_1", 0, 0x11, 0x43_0000, 0x40_0000),
        ]);
        package(&path, &[("zectrix_note4", 8)], &layout);
        let fw = Firmware::load(Some(&path), None).unwrap();
        let mut board = FakeBoard::new("example");
        board.0.borrow_mut().flash.resize(0x43_0000, 0);
        fw[0]
            .install(&mut board, &[], &vec![0; 0x1_0000], &mut |_| {})
            .unwrap();
        let chip = board.0.borrow();
        assert_eq!(chip.flash[0x1_0000], 0xE9);
        assert_eq!(chip.flash[0x42_8000..0x42_A000], [0xFF; 0x2000]);
        assert_eq!(chip.flash[0x42_A000], 0);
        let wrong = root.0.join("wrong");
        package(&wrong, &[("example_board", 8)], &layout);
        assert!(Firmware::load(Some(&wrong), None).is_err());
    }

    fn write_package(directory: &Path) {
        package(
            directory,
            &[("example_board", 0), ("other_board", 2)],
            &table(),
        );
    }

    fn package(directory: &Path, entries: &[(&str, u32)], layout: &[u8]) {
        let mut boards = Vec::new();
        for &(id, psram_mb) in entries {
            let files = [
                ("bootloader.bin", image(b"bootloader")),
                ("partition-table.bin", layout.to_vec()),
                ("application.bin", image(b"keyferry_hil_endpoint")),
            ];
            fs::create_dir_all(directory.join(id)).unwrap();
            let digests = files
                .iter()
                .map(|(name, bytes)| {
                    fs::write(directory.join(id).join(name), bytes).unwrap();
                    hex(&Sha256::digest(bytes))
                })
                .collect::<Vec<_>>();
            boards.push(serde_json::json!({
                "id": id, "name": "Example board", "version": "1.2.3",
                "flash_mb": 16, "psram_mb": psram_mb,
                "bootloader_sha256": digests[0], "partition_table_sha256": digests[1],
                "application_sha256": digests[2],
            }));
        }
        fs::write(
            directory.join("manifest.json"),
            serde_json::json!({"schema": "keyferry.board-firmware.v1", "boards": boards})
                .to_string(),
        )
        .unwrap();
    }

    struct Chip {
        flash: Vec<u8>,
        facts: BoardFacts,
        /// How many images are written before the board disappears.
        dies_after: Option<usize>,
        restarts: usize,
        writes: usize,
    }

    #[derive(Clone)]
    struct FakeBoard(Rc<RefCell<Chip>>);

    impl FakeBoard {
        fn new(mac: &str) -> Self {
            Self(Rc::new(RefCell::new(Chip {
                flash: vec![0xFF; 0x12_0000],
                facts: BoardFacts {
                    mac: mac.to_owned(),
                    flash_mb: 16,
                    psram_mb: 0,
                    locked: false,
                },
                dies_after: None,
                restarts: 0,
                writes: 0,
            })))
        }

        fn put(&self, offset: usize, bytes: &[u8]) {
            self.0.borrow_mut().flash[offset..offset + bytes.len()].copy_from_slice(bytes);
        }

        /// The identity a board boots with, checked the way the firmware's own storage is.
        fn identity(&self, installation: &Path) -> [u8; 16] {
            let chip = self.0.borrow();
            let anchor = &chip.flash[NVS + 128..NVS + 128 + 180];
            let slot = &chip.flash[CONFIG_A..CONFIG_A + 0x4000];
            assert_eq!(slot, &chip.flash[CONFIG_A + 0x4000..CONFIG_A + 0x8000]);
            let length = u32::from_be_bytes(slot[16..20].try_into().unwrap()) as usize;
            let policy = &slot[28..28 + length];
            let field =
                |start: usize| -> [u8; 16] { anchor[start..start + 16].try_into().unwrap() };
            let (device, owner) = (field(32), field(48));
            let epoch = u64::from_be_bytes(anchor[16..24].try_into().unwrap());
            let secret: &[u8; 32] = anchor[96..128].try_into().unwrap();
            provisioning_host::verify_serialized_policy(policy.try_into().unwrap(), secret)
                .unwrap();
            assert_eq!(policy[..64], anchor[32..96]);
            assert_eq!(policy[64..80], anchor[16..32]);
            assert_eq!(policy[88..120], anchor[128..160]);
            assert_eq!(crc32fast::hash(&anchor[..176]).to_be_bytes(), anchor[176..]);
            // This computer can prove itself to the board with exactly these secrets.
            let credentials = installation_update::load(installation).unwrap();
            let grant = credentials.get(device).unwrap();
            assert_eq!(grant.owner_id(), owner);
            assert_eq!(
                grant.device_link_secret(),
                keyferry_gateway::derive_device_link_secret(
                    secret,
                    &owner,
                    &device,
                    epoch,
                    grant.installation_spki_der(),
                )
                .unwrap()
            );
            device
        }

        fn wifi_count(&self) -> u8 {
            self.0.borrow().flash[CONFIG_A + 28 + 186]
        }
    }

    impl Board for FakeBoard {
        fn facts(&mut self) -> Result<BoardFacts, &'static str> {
            Ok(self.0.borrow().facts.clone())
        }

        fn partition_table(&mut self) -> Result<Vec<u8>, &'static str> {
            Ok(self.0.borrow().flash[0x8000..0x9000].to_vec())
        }

        fn erase(&mut self, offset: u32, size: u32) -> Result<(), &'static str> {
            self.0.borrow_mut().flash[offset as usize..(offset + size) as usize].fill(0xFF);
            Ok(())
        }

        fn write(
            &mut self,
            images: &[(u32, &[u8])],
            progress: &mut dyn FnMut(usize),
        ) -> Result<(), &'static str> {
            let mut written = 0;
            for (index, (offset, bytes)) in images.iter().enumerate() {
                if self.0.borrow().dies_after == Some(index) {
                    return Err("the board stopped responding");
                }
                self.put(*offset as usize, bytes);
                self.0.borrow_mut().writes += 1;
                written += bytes.len();
                progress(written);
            }
            Ok(())
        }

        fn restart(&mut self) -> Result<(), &'static str> {
            self.0.borrow_mut().restarts += 1;
            Ok(())
        }
    }

    /// `script[0]` is what is connected at first, then `script[n]` at the n-th look; the last entry
    /// repeats.
    struct FakePorts {
        script: Vec<Vec<(&'static str, FakeBoard)>>,
        looks: usize,
        opened: Vec<String>,
        /// Looks at which the system fails to list anything.
        blind: Vec<usize>,
    }

    impl FakePorts {
        fn plugged_in(board: &FakeBoard) -> Self {
            Self::script(vec![vec![], vec![("PORT1", board.clone())]])
        }

        fn script(mut script: Vec<Vec<(&'static str, FakeBoard)>>) -> Self {
            for _ in 1..FIRST_LOOKS {
                script.insert(0, script[0].clone());
            }
            Self {
                script,
                looks: 0,
                opened: Vec::new(),
                blind: Vec::new(),
            }
        }

        fn present(&self, look: usize) -> &[(&'static str, FakeBoard)] {
            &self.script[look.min(self.script.len() - 1)]
        }
    }

    impl Ports for FakePorts {
        fn list(&mut self) -> Option<Vec<Port>> {
            self.looks += 1;
            if self.blind.contains(&(self.looks - 1)) {
                return None;
            }
            let ports = self.present(self.looks - 1).iter();
            let ports = ports.map(|(name, _)| Port {
                name: (*name).to_owned(),
                serial: None,
            });
            Some(ports.collect())
        }

        fn open(&mut self, port: &Port) -> Result<Box<dyn Board>, OpenError> {
            self.opened.push(port.name.clone());
            let board = self
                .present(self.looks - 1)
                .iter()
                .find(|(name, _)| *name == port.name)
                .unwrap()
                .1
                .clone();
            Ok(Box::new(board))
        }

        fn pause(&mut self) -> bool {
            self.looks < 20
        }
    }

    fn run(
        options: &Options,
        ports: &mut dyn Ports,
        request: &str,
    ) -> Result<Vec<serde_json::Value>, &'static str> {
        let mut output = Vec::new();
        let result = setup(options, ports, &mut request.as_bytes(), &mut output);
        let text = String::from_utf8(output).unwrap();
        for secret in [PASSWORD, "synthetic-wifi", "example-net"] {
            assert!(!text.contains(secret));
        }
        result.map(|()| {
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        })
    }

    fn pending(options: &Options) -> Option<Pending> {
        let unfinished = Unfinished::load(&options.owner_kit).unwrap();
        assert!(unfinished.boards.len() < 2);
        unfinished.boards.into_iter().next()
    }

    #[test]
    fn nvs_image_matches_the_esp_idf_generator() {
        // esp_idf_nvs_partition_gen output for the same namespace, key and 180 counting bytes.
        let value = (0..180).collect::<Vec<u8>>();
        for (size, expected) in [
            (
                0x3000,
                "ea8cf4a509d05e2239d5703254f21e70715dafec6991b932459f38d3bc1a5010",
            ),
            (
                0x6000,
                "77efd7566d0115b53b545acd44b25b28cf102c7a3b7520799e67fc3915890f5f",
            ),
        ] {
            let nvs = nvs_with_blob("kf_recovery", "anchor", &value, size).unwrap();
            assert_eq!(hex(&Sha256::digest(&nvs)), expected);
        }
        assert!(nvs_with_blob("kf_recovery", "anchor", &[], 0x3000).is_err());
        assert!(nvs_with_blob("kf_recovery", "anchor", &value, 0x2800).is_err());
        assert!(nvs_with_blob("kf_recovery", "anchor", &[0; 4000], 0x3000).is_err());
    }

    #[test]
    fn blank_boards_become_this_computers_keyferries() {
        let root = Root::new();
        let options = root.options();
        let first = FakeBoard::new("02:00:00:00:00:01");
        let events = run(&options, &mut FakePorts::plugged_in(&first), WIFI).unwrap();
        assert_eq!(events[0]["event"], "plug-in");
        assert_eq!(events[1]["event"], "found");
        assert_eq!(events[1]["board"], "example_board");
        assert_eq!(events[events.len() - 2]["percent"], 100);
        let done = events.last().unwrap();
        assert_eq!(done["event"], "done");
        // The waiting service finds its first credentials by itself.
        assert_eq!(done["restart_service"], false);
        let one = first.identity(&options.installation);
        assert_eq!(done["device_id"], format_uuid(&one));
        assert_eq!(first.0.borrow().flash[0], 0xE9);
        assert_eq!(first.0.borrow().restarts, 1);
        assert_eq!(first.wifi_count(), 1);
        assert!(pending(&options).is_none());

        // A second board needs only the password: the saved networks are reused.
        let second = FakeBoard::new("02:00:00:00:00:02");
        let events = run(&options, &mut FakePorts::plugged_in(&second), NO_WIFI).unwrap();
        assert_eq!(events.last().unwrap()["restart_service"], true);
        let two = second.identity(&options.installation);
        assert_ne!(one, two);
        assert_eq!(second.wifi_count(), 1);
        assert_eq!(root.devices().len(), 2);
        assert!(root.devices().contains(&one) && root.devices().contains(&two));
        assert_eq!(root.installed(), 2);
        first.identity(&options.installation);
        assert!(!fs::read_dir(options.installation.parent().unwrap())
            .unwrap()
            .any(|entry| entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".board-setup-")));
    }

    #[test]
    fn wifi_is_optional() {
        let root = Root::new();
        let board = FakeBoard::new("02:00:00:00:00:01");
        run(&root.options(), &mut FakePorts::plugged_in(&board), NO_WIFI).unwrap();
        board.identity(&root.options().installation);
        assert_eq!(board.wifi_count(), 0);
        let saved = fs::read_to_string(root.0.join("owner").join("roaming-policy.json")).unwrap();
        assert!(saved.contains(r#""wifi_profiles": []"#), "{saved}");
    }

    #[test]
    fn an_interrupted_write_is_retried_with_the_same_identity() {
        let root = Root::new();
        let options = root.options();
        for images in 0..6 {
            let board = FakeBoard::new("02:00:00:00:00:01");
            board.put(0, &[0xE9; 64]);
            board.0.borrow_mut().dies_after = Some(images);
            assert!(run(&options, &mut FakePorts::plugged_in(&board), WIFI).is_err());
            // Without a bootloader the chip waits in its loader, reachable without a button.
            assert!(board.0.borrow().flash[..0x1000]
                .iter()
                .all(|byte| *byte == 0xFF));
            assert_eq!(root.devices().len(), 1);
            assert!(!options.installation.exists());
            if images == 5 {
                board.0.borrow_mut().dies_after = None;
                run(&options, &mut FakePorts::plugged_in(&board), WIFI).unwrap();
                assert_eq!(root.devices(), vec![board.identity(&options.installation)]);
            }
        }
    }

    #[test]
    fn an_identity_that_reached_one_board_never_goes_to_another() {
        let root = Root::new();
        let options = root.options();
        let first = FakeBoard::new("02:00:00:00:00:01");
        first.0.borrow_mut().dies_after = Some(5);
        assert!(run(&options, &mut FakePorts::plugged_in(&first), WIFI).is_err());
        let reserved = root.devices()[0];
        let second = FakeBoard::new("02:00:00:00:00:02");
        run(&options, &mut FakePorts::plugged_in(&second), WIFI).unwrap();
        assert_ne!(second.identity(&options.installation), reserved);
        // The first board still finishes with the identity it may already hold.
        first.0.borrow_mut().dies_after = None;
        run(&options, &mut FakePorts::plugged_in(&first), WIFI).unwrap();
        assert_eq!(first.identity(&options.installation), reserved);
        assert_eq!(root.devices().len(), 2);
        assert!(pending(&options).is_none());
    }

    #[test]
    fn an_identity_the_owner_kit_never_received_is_replaced() {
        let root = Root::new();
        let options = root.options();
        fs::create_dir(root.0.join("owner")).unwrap();
        let mac = "02:00:00:00:00:01";
        for boards in 1..3 {
            // What an interruption between the record and the owner kit leaves behind.
            let lost = Unfinished {
                schema: SCHEMA.to_owned(),
                boards: vec![Pending {
                    device_id: format_uuid(&[7; 16]),
                    mac: mac.to_owned(),
                    writing: false,
                    written: false,
                }],
            };
            lost.save(&options.owner_kit).unwrap();
            let board = FakeBoard::new(mac);
            run(&options, &mut FakePorts::plugged_in(&board), WIFI).unwrap();
            assert_ne!(board.identity(&options.installation), [7; 16]);
            assert_eq!(root.devices().len(), boards);
            assert!(pending(&options).is_none());
        }
    }

    #[test]
    fn a_wifi_change_made_while_waiting_for_the_board_is_kept() {
        struct Changing<'a>(FakePorts, &'a Path);
        impl Ports for Changing<'_> {
            fn list(&mut self) -> Option<Vec<Port>> {
                self.0.list()
            }
            fn open(&mut self, port: &Port) -> Result<Box<dyn Board>, OpenError> {
                let changed = provisioning_host::with_wifi_network(
                    Some(&fs::read(self.1).unwrap()),
                    Some(("added-elsewhere", "synthetic-other")),
                );
                fs::write(self.1, changed.unwrap()).unwrap();
                self.0.open(port)
            }
            fn pause(&mut self) -> bool {
                self.0.pause()
            }
        }
        let root = Root::new();
        let options = root.options();
        let first = FakeBoard::new("02:00:00:00:00:01");
        run(&options, &mut FakePorts::plugged_in(&first), NO_WIFI).unwrap();
        let second = FakeBoard::new("02:00:00:00:00:02");
        let saved = root.0.join("owner").join("roaming-policy.json");
        let mut ports = Changing(FakePorts::plugged_in(&second), &saved);
        run(&options, &mut ports, WIFI).unwrap();
        assert_eq!(second.wifi_count(), 2);
        let saved = fs::read_to_string(saved).unwrap();
        assert!(saved.contains("added-elsewhere") && saved.contains("example-net"));
    }

    #[test]
    fn a_written_board_is_authorized_later_without_touching_it_again() {
        let root = Root::new();
        let options = root.options();
        let board = FakeBoard::new("02:00:00:00:00:01");
        fs::write(root.0.join("state"), b"in the way").unwrap();
        assert!(run(&options, &mut FakePorts::plugged_in(&board), WIFI).is_err());
        assert!(pending(&options).unwrap().written);
        fs::remove_file(root.0.join("state")).unwrap();
        let writes = board.0.borrow().writes;
        let mut nothing = FakePorts::script(vec![vec![]]);
        let events = run(&options, &mut nothing, NO_WIFI).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(nothing.looks, 0);
        assert_eq!(board.0.borrow().writes, writes);
        board.identity(&options.installation);
        assert!(pending(&options).is_none());
    }

    #[test]
    fn boards_someone_may_still_want_are_left_alone() {
        let root = Root::new();
        let mut options = root.options();
        let refuse = |options: &Options, board: &FakeBoard| {
            let before = board.0.borrow().flash.clone();
            let error = run(options, &mut FakePorts::plugged_in(board), WIFI).unwrap_err();
            assert!(board.0.borrow().flash == before && board.0.borrow().writes == 0);
            assert!(!options.owner_kit.exists() && pending(options).is_none());
            error
        };
        let locked = FakeBoard::new("02:00:00:00:00:01");
        locked.0.borrow_mut().facts.locked = true;
        assert!(refuse(&options, &locked).contains("locked"));
        // An e-reader or any other device with this chip has different memory.
        let other = FakeBoard::new("02:00:00:00:00:02");
        other.0.borrow_mut().facts.psram_mb = 8;
        assert!(refuse(&options, &other).contains("different kind"));
        options.board = Some("other_board".to_owned());
        assert!(refuse(&options, &FakeBoard::new("02:00:00:00:00:03")).contains("different kind"));
        options.board = None;
        let shared = FakeBoard::new("02:00:00:00:00:04");
        let mut layout = table();
        layout[12..24].copy_from_slice(b"keyferry\0\0\0\0");
        shared.put(0x8000, &layout);
        options.replace = Some("02:00:00:00:00:04".to_owned());
        assert!(refuse(&options, &shared).contains("its own installer"));
        options.replace = None;
        // Blank configuration slots: a board built with its own credentials can run that way.
        let used = FakeBoard::new("02:00:00:00:00:05");
        used.put(0x8000, &table());
        assert!(refuse(&options, &used).contains("already a Keyferry"));
        used.put(0x8000, &[0; 4]);
        assert!(refuse(&options, &used).contains("already a Keyferry"));
        // Agreeing to replace one board says nothing about another at the same port.
        options.replace = Some("02:00:00:00:00:06".to_owned());
        assert!(refuse(&options, &used).contains("different board"));
        options.replace = Some("02:00:00:00:00:05".to_owned());
        run(&options, &mut FakePorts::plugged_in(&used), WIFI).unwrap();
        used.identity(&options.installation);
    }

    #[test]
    fn only_a_newly_connected_board_is_chosen() {
        let root = Root::new();
        let options = root.options();
        let old = FakeBoard::new("02:00:00:00:00:01");
        let new = FakeBoard::new("02:00:00:00:00:02");
        let mut idle = FakePorts::script(vec![vec![("PORT1", old.clone())]]);
        assert!(run(&options, &mut idle, WIFI).is_err());
        assert!(idle.opened.is_empty());
        let mut both = FakePorts::script(vec![
            vec![],
            vec![("PORT1", old.clone()), ("PORT2", new.clone())],
        ]);
        assert!(run(&options, &mut both, WIFI).is_err());
        assert!(both.opened.is_empty());
        let mut added = FakePorts::script(vec![
            vec![("PORT1", old.clone())],
            vec![("PORT1", old.clone()), ("PORT2", new.clone())],
        ]);
        run(&options, &mut added, WIFI).unwrap();
        assert_eq!(added.opened, ["PORT2"]);
        assert_eq!(old.0.borrow().writes, 0);
        // Failing to list the ports once does not make a connected board new.
        for blind in [0, FIRST_LOOKS] {
            let mut blinking = FakePorts::script(vec![vec![("PORT1", old.clone())]]);
            blinking.blind = vec![blind];
            assert!(run(&options, &mut blinking, WIFI).is_err());
            assert!(blinking.opened.is_empty());
        }
        // Unplugging a connected board and plugging it back in counts as choosing it.
        let connected = || vec![("PORT1", old.clone())];
        let mut late = FakePorts::script(vec![connected()]);
        late.script[0].clear();
        assert!(run(&options, &mut late, WIFI).is_err());
        assert!(late.opened.is_empty());
        let mut missed = FakePorts::script(vec![connected(), vec![], connected()]);
        assert!(run(&options, &mut missed, WIFI).is_err());
        assert!(missed.opened.is_empty());
        let mut again = FakePorts::script(vec![connected(), vec![], vec![], connected()]);
        run(&options, &mut again, WIFI).unwrap();
        assert_eq!(again.opened, ["PORT1"]);
    }

    #[test]
    fn wrong_owners_are_refused_before_looking_for_a_board() {
        let root = Root::new();
        let options = root.options();
        let board = FakeBoard::new("02:00:00:00:00:01");
        run(&options, &mut FakePorts::plugged_in(&board), WIFI).unwrap();
        let mut ports = FakePorts::script(vec![vec![]]);
        let wrong = r#"{"password":"another password"}"#;
        assert!(run(&options, &mut ports, wrong)
            .unwrap_err()
            .contains("password is wrong"));
        let mut elsewhere = root.options();
        elsewhere.owner_kit = root.0.join("elsewhere").join("owner-kit.json");
        assert!(run(&elsewhere, &mut ports, WIFI)
            .unwrap_err()
            .contains("already has an owner"));
        let other = Root::new();
        let theirs = FakeBoard::new("02:00:00:00:00:02");
        run(&other.options(), &mut FakePorts::plugged_in(&theirs), WIFI).unwrap();
        elsewhere.owner_kit = other.options().owner_kit;
        assert!(run(&elsewhere, &mut ports, WIFI)
            .unwrap_err()
            .contains("another owner"));
        assert_eq!(ports.looks, 0);
        assert_eq!(root.installed(), 1);
    }

    #[test]
    fn damaged_firmware_files_never_reach_a_board() {
        let root = Root::new();
        let options = root.options();
        let application = root.0.join("firmware/example_board/application.bin");
        let mut bytes = fs::read(&application).unwrap();
        bytes[100] ^= 1;
        fs::write(&application, bytes).unwrap();
        let mut ports = FakePorts::script(vec![vec![]]);
        assert!(run(&options, &mut ports, WIFI)
            .unwrap_err()
            .contains("damaged"));
        assert_eq!(ports.looks, 0);
    }

    #[test]
    fn setup_options_are_strict() {
        let parse = |line: &str| {
            parse_options(&line.split(' ').map(str::to_owned).collect::<Vec<_>>()).is_ok()
        };
        let required = "--owner-kit k --installation i";
        assert!(parse(required));
        assert!(parse(&format!("{required} --board b --port p --replace m")));
        assert!(parse(&format!("{required} --board b")));
        for bad in [
            "--owner-kit k".to_owned(),
            format!("{required} --board"),
            format!("{required} --board a --board b"),
            format!("{required} --replace"),
            format!("{required} --replace m"),
            format!("{required} --port p"),
            format!("{required} --firmware f"),
            format!("{required} --password p"),
        ] {
            assert!(!parse(&bad), "{bad}");
        }
    }
}
