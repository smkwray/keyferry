//! Generic board firmware packages, and writing one to a board over its own USB port.
use espflash::{
    connection::{Connection, ResetAfterOperation, ResetBeforeOperation},
    flasher::{FlashSize, Flasher},
    image_format::Segment,
    target::{
        efuse::{esp32s3 as fuse, EfuseField},
        Chip, ProgressCallbacks,
    },
    Error as FlashError,
};
use serde::Deserialize;
use serialport::{FlowControl, SerialPortType};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    fs,
    path::Path,
    time::{Duration, Instant},
};

use super::{hex, random_array, read_bounded};

const SECTOR: u32 = 0x1000;
const TABLE_OFFSET: u32 = 0x8000;
const TABLE_BYTES: usize = 0xC00;
const CONFIG_BYTES: u32 = 0x4000;
const MAX_IMAGE_BYTES: u64 = 4 * 1024 * 1024;
const ESPRESSIF_USB_VENDOR: u16 = 0x303A;
/// Firmware built into this copy of Keyferry; empty in a build without any.
static EMBEDDED: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/board_firmware.rs"));
const DAMAGED: &str = "the board firmware files are missing or damaged; reinstall Keyferry";
const LOST: &str = "the board stopped responding; unplug it, plug it back in and try again";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    boards: Vec<BoardManifest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardManifest {
    id: String,
    name: String,
    version: String,
    flash_mb: u32,
    psram_mb: u32,
    bootloader_sha256: String,
    partition_table_sha256: String,
    application_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Partition {
    pub kind: u8,
    pub subtype: u8,
    pub offset: u32,
    pub size: u32,
    pub label: String,
}

/// Verified firmware for one board model. It holds no device identity.
#[derive(Clone, Debug)]
pub(super) struct Firmware {
    pub id: String,
    pub name: String,
    pub version: String,
    flash_mb: u32,
    psram_mb: u32,
    bootloader: Vec<u8>,
    table: Vec<u8>,
    application: Vec<u8>,
    application_offset: u32,
    pub config: [u32; 2],
    pub nvs: (u32, u32),
}

/// What the board's ROM reports before anything is written.
#[derive(Clone, Debug)]
pub(super) struct BoardFacts {
    pub mac: String,
    pub flash_mb: u32,
    pub psram_mb: u32,
    pub locked: bool,
}

pub(super) trait Board {
    fn facts(&mut self) -> Result<BoardFacts, &'static str>;
    fn partition_table(&mut self) -> Result<Vec<u8>, &'static str>;
    fn erase(&mut self, offset: u32, size: u32) -> Result<(), &'static str>;
    /// Writes each image in order and checks it by reading back its digest.
    fn write(
        &mut self,
        images: &[(u32, &[u8])],
        progress: &mut dyn FnMut(usize),
    ) -> Result<(), &'static str>;
    fn restart(&mut self) -> Result<(), &'static str>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Port {
    pub name: String,
    pub serial: Option<String>,
}

pub(super) enum OpenError {
    /// The board did not enter its loader. Its BOOT button may be needed.
    NoAnswer,
    Unsupported(&'static str),
}

pub(super) trait Ports {
    /// The connected boards, or nothing when the system could not list them this time.
    fn list(&mut self) -> Option<Vec<Port>>;
    fn open(&mut self, port: &Port) -> Result<Box<dyn Board>, OpenError>;
    /// Waits briefly. False once the whole wait has run out.
    fn pause(&mut self) -> bool;
}

pub(super) fn partitions(table: &[u8]) -> Vec<Partition> {
    table
        .chunks_exact(32)
        .take_while(|entry| entry[..2] == [0xAA, 0x50])
        .map(|entry| Partition {
            kind: entry[2],
            subtype: entry[3],
            offset: u32::from_le_bytes(entry[4..8].try_into().expect("offset size")),
            size: u32::from_le_bytes(entry[8..12].try_into().expect("size size")),
            label: entry[12..28]
                .iter()
                .take_while(|byte| **byte != 0)
                .map(|byte| char::from(*byte))
                .collect(),
        })
        .collect()
}

impl Firmware {
    /// Every board model in the package, or only `board`. The package is the one built into this
    /// program; only tests name a folder.
    pub(super) fn load(
        directory: Option<&Path>,
        board: Option<&str>,
    ) -> Result<Vec<Self>, &'static str> {
        if directory.is_none() && EMBEDDED.is_empty() {
            return Err("this copy of Keyferry was built without board firmware");
        }
        let read = |name: &str| -> Result<Vec<u8>, &'static str> {
            match directory {
                Some(directory) => {
                    read_bounded(&directory.join(name), MAX_IMAGE_BYTES).map_err(|_| DAMAGED)
                }
                None => EMBEDDED
                    .iter()
                    .find(|(embedded, _)| *embedded == name)
                    .map(|(_, bytes)| bytes.to_vec())
                    .ok_or(DAMAGED),
            }
        };
        let manifest: Manifest =
            serde_json::from_slice(&read("manifest.json")?).map_err(|_| DAMAGED)?;
        if manifest.schema != "keyferry.board-firmware.v1" {
            return Err(DAMAGED);
        }
        let boards = manifest
            .boards
            .into_iter()
            .filter(|entry| board.is_none_or(|wanted| wanted == entry.id))
            .map(|entry| Self::load_board(&read, entry))
            .collect::<Result<Vec<_>, _>>()?;
        if boards.is_empty() {
            return Err("there is no ready-made firmware for that board");
        }
        Ok(boards)
    }

    fn load_board(
        read: &dyn Fn(&str) -> Result<Vec<u8>, &'static str>,
        entry: BoardManifest,
    ) -> Result<Self, &'static str> {
        if entry.id.is_empty()
            || !entry
                .id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            return Err(DAMAGED);
        }
        let read = |name: &str, digest: &str| {
            let bytes = read(&format!("{}/{name}", entry.id))?;
            if hex(&Sha256::digest(&bytes)) != digest {
                return Err(DAMAGED);
            }
            Ok(bytes)
        };
        let bootloader = read("bootloader.bin", &entry.bootloader_sha256)?;
        let table = read("partition-table.bin", &entry.partition_table_sha256)?;
        let application = read("application.bin", &entry.application_sha256)?;
        let rows = partitions(&table);
        let find = |label: &str, kind: u8| {
            rows.iter()
                .find(|row| row.label == label && row.kind == kind)
                .ok_or(DAMAGED)
        };
        let note4 = entry.id == "zectrix_note4";
        let app = find(if note4 { "ota_0" } else { "factory" }, 0)?;
        let config = [find("kf_cfg_a", 1)?, find("kf_cfg_b", 1)?];
        let nvs = find("nvs", 1)?;
        let first_free = TABLE_OFFSET + SECTOR;
        let mut previous_end = first_free;
        let mut ordered = rows.iter().collect::<Vec<_>>();
        ordered.sort_by_key(|row| row.offset);
        for row in ordered {
            let end = row.offset.checked_add(row.size).ok_or(DAMAGED)?;
            if row.offset < previous_end || row.offset % SECTOR != 0 || row.size % SECTOR != 0 {
                return Err(DAMAGED);
            }
            previous_end = end;
        }
        // Byte 12 of an ESP image is the chip; the application descriptor follows its headers.
        let project = |name: &[u8]| {
            application
                .get(80..112)
                .is_some_and(|field| field.starts_with(name) && field[name.len()] == 0)
        };
        if note4 {
            let other = find("ota_1", 0)?;
            let selection = find("otadata", 1)?;
            if (app.subtype, app.offset, app.size) != (0x10, 0x1_0000, 0x40_0000)
                || (other.subtype, other.offset, other.size) != (0x11, 0x43_0000, app.size)
                || (selection.subtype, selection.offset, selection.size) != (0, 0x42_8000, 0x2000)
                || (config[0].offset, config[1].offset) != (0x41_0000, 0x41_4000)
                || (nvs.subtype, nvs.offset, nvs.size) != (2, 0x41_8000, 0x1_0000)
                || (entry.flash_mb, entry.psram_mb) != (16, 8)
            {
                return Err(DAMAGED);
            }
        }
        if rows.len() != if note4 { 6 } else { 4 }
            || previous_end > entry.flash_mb.checked_mul(1024 * 1024).ok_or(DAMAGED)?
            || config.iter().any(|slot| slot.size != CONFIG_BYTES)
            || table.len() != TABLE_BYTES
            || bootloader.len() > TABLE_OFFSET as usize
            || application.len() > app.size as usize
            || !application.len().is_multiple_of(4)
            || !bootloader.len().is_multiple_of(4)
            || [&bootloader, &application]
                .iter()
                .any(|image| image.first() != Some(&0xE9) || image.get(12..14) != Some(&[9, 0]))
            || !project(b"keyferry_hil_endpoint")
        {
            return Err(DAMAGED);
        }
        Ok(Self {
            application_offset: app.offset,
            config: [config[0].offset, config[1].offset],
            nvs: (nvs.offset, nvs.size),
            id: entry.id,
            name: entry.name,
            version: entry.version,
            flash_mb: entry.flash_mb,
            psram_mb: entry.psram_mb,
            bootloader,
            table,
            application,
        })
    }

    pub(super) fn fits(&self, facts: &BoardFacts) -> bool {
        self.flash_mb == facts.flash_mb && self.psram_mb == facts.psram_mb
    }

    /// Erases the old bootloader first and writes the new one last, so an interrupted write
    /// leaves the board in its ROM loader, ready for another try without any button.
    pub(super) fn install(
        &self,
        board: &mut dyn Board,
        slot: &[u8],
        nvs: &[u8],
        progress: &mut dyn FnMut(u8),
    ) -> Result<(), &'static str> {
        if slot.len() > CONFIG_BYTES as usize || nvs.len() != self.nvs.1 as usize {
            return Err("the board's identity does not fit its firmware");
        }
        let mut config = zeroize::Zeroizing::new(slot.to_vec());
        config.resize(CONFIG_BYTES as usize, 0xFF);
        let mut images: Vec<(u32, &[u8])> = vec![
            (self.application_offset, &self.application),
            (self.config[0], &config),
            (self.config[1], &config),
            (self.nvs.0, nvs),
            (TABLE_OFFSET, &self.table),
            (0, &self.bootloader),
        ];
        if self.id == "zectrix_note4" {
            // A blank selection boots ota_0, even after a previous install ran from ota_1.
            images.insert(1, (0x42_8000, &[0xFF; 0x2000]));
        }
        let total = images.iter().map(|(_, image)| image.len()).sum::<usize>();
        board.erase(0, SECTOR)?;
        board.write(&images, &mut |written| {
            progress((written.min(total) * 100 / total) as u8);
        })
    }
}

pub(super) struct SerialPorts {
    deadline: Instant,
}

impl SerialPorts {
    pub(super) fn new(wait: Duration) -> Self {
        Self {
            deadline: Instant::now() + wait,
        }
    }
}

impl Ports for SerialPorts {
    fn list(&mut self) -> Option<Vec<Port>> {
        let ports = serialport::available_ports().ok()?;
        let boards = ports
            .into_iter()
            // macOS lists each port twice; the call-in name blocks until carrier detect.
            .filter(|port| !port.port_name.starts_with("/dev/tty."))
            .filter_map(|port| match port.port_type {
                SerialPortType::UsbPort(usb) if usb.vid == ESPRESSIF_USB_VENDOR => Some(Port {
                    name: port.port_name,
                    serial: usb.serial_number,
                }),
                _ => None,
            })
            .collect();
        Some(boards)
    }

    fn open(&mut self, port: &Port) -> Result<Box<dyn Board>, OpenError> {
        let usb = serialport::available_ports()
            .unwrap_or_default()
            .into_iter()
            .find_map(|found| match found.port_type {
                // The name alone could have passed to another device since it was listed.
                SerialPortType::UsbPort(usb)
                    if found.port_name == port.name
                        && usb.vid == ESPRESSIF_USB_VENDOR
                        && usb.serial_number == port.serial =>
                {
                    Some(usb)
                }
                _ => None,
            })
            .ok_or(OpenError::NoAnswer)?;
        let serial = serialport::new(&port.name, 115_200)
            .flow_control(FlowControl::None)
            .open_native()
            .map_err(|_| OpenError::NoAnswer)?;
        let connection = Connection::new(
            serial,
            usb,
            ResetAfterOperation::NoResetNoStub,
            ResetBeforeOperation::DefaultReset,
            115_200,
        );
        Flasher::connect(connection, true, true, false, Some(Chip::Esp32s3), None)
            .map(|flasher| Box::new(SerialBoard(flasher)) as Box<dyn Board>)
            .map_err(|error| match error {
                FlashError::ChipMismatch(..) => {
                    OpenError::Unsupported("this is not an ESP32-S3 board")
                }
                _ => OpenError::NoAnswer,
            })
    }

    fn pause(&mut self) -> bool {
        std::thread::sleep(Duration::from_millis(500));
        Instant::now() < self.deadline
    }
}

struct SerialBoard(Flasher);

impl SerialBoard {
    fn fuse(&mut self, field: EfuseField) -> Result<u32, &'static str> {
        let chip = self.0.chip();
        chip.read_efuse_le::<u32>(self.0.connection(), field)
            .map_err(|_| LOST)
    }
}

impl Board for SerialBoard {
    fn facts(&mut self) -> Result<BoardFacts, &'static str> {
        // Reading fuses is impossible in secure download mode, which is itself a lock.
        if self.0.secure_download_mode() {
            return Ok(BoardFacts {
                mac: String::new(),
                flash_mb: 0,
                psram_mb: 0,
                locked: true,
            });
        }
        let mut locked = false;
        for field in [
            fuse::SECURE_BOOT_EN,
            fuse::SPI_BOOT_CRYPT_CNT,
            fuse::DIS_DOWNLOAD_MODE,
            fuse::DIS_FORCE_DOWNLOAD,
            fuse::ENABLE_SECURITY_DOWNLOAD,
            fuse::DIS_USB_SERIAL_JTAG,
            fuse::DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE,
            fuse::DIS_USB_OTG,
            fuse::DIS_USB_OTG_DOWNLOAD_MODE,
            fuse::USB_PHY_SEL,
        ] {
            locked |= self.fuse(field)? != 0;
        }
        let psram_mb = match self.fuse(fuse::PSRAM_CAP)? | self.fuse(fuse::PSRAM_CAP_3)? << 2 {
            0 => 0,
            1 => 8,
            2 => 2,
            3 => 16,
            4 => 4,
            _ => u32::MAX,
        };
        let flash = self
            .0
            .flash_detect()
            .map_err(|_| LOST)?
            .map_or(0, FlashSize::size);
        let chip = self.0.chip();
        Ok(BoardFacts {
            mac: chip
                .mac_address(self.0.connection())
                .map_err(|_| LOST)?
                .to_lowercase(),
            flash_mb: flash / (1024 * 1024),
            psram_mb,
            locked,
        })
    }

    fn partition_table(&mut self) -> Result<Vec<u8>, &'static str> {
        // The library can only read flash into a file. The table names regions, not secrets.
        let path = std::env::temp_dir().join(format!("keyferry-{}", hex(&random_array::<16>()?)));
        let read = self
            .0
            .read_flash(TABLE_OFFSET, SECTOR, SECTOR, 64, path.clone())
            .map_err(|_| LOST)
            .and_then(|()| fs::read(&path).map_err(|_| "could not read the board's layout"));
        let _ = fs::remove_file(path);
        read
    }

    fn erase(&mut self, offset: u32, size: u32) -> Result<(), &'static str> {
        self.0.erase_region(offset, size).map_err(|_| LOST)
    }

    fn write(
        &mut self,
        images: &[(u32, &[u8])],
        progress: &mut dyn FnMut(usize),
    ) -> Result<(), &'static str> {
        let segments = images
            .iter()
            .map(|(addr, data)| Segment {
                addr: *addr,
                data: Cow::Borrowed(data),
            })
            .collect::<Vec<_>>();
        let sizes = images.iter().map(|(_, data)| data.len()).collect();
        let mut callback = Progress {
            sizes,
            index: 0,
            before: 0,
            chunks: 1,
            report: progress,
        };
        self.0
            .write_bins_to_flash(&segments, &mut callback)
            .map_err(|error| match error {
                FlashError::VerifyFailed => {
                    "the board did not keep what was written to it; try again"
                }
                _ => LOST,
            })
    }

    fn restart(&mut self) -> Result<(), &'static str> {
        self.0.connection().reset().map_err(|_| LOST)
    }
}

struct Progress<'a> {
    sizes: Vec<usize>,
    index: usize,
    before: usize,
    chunks: usize,
    report: &'a mut dyn FnMut(usize),
}

impl ProgressCallbacks for Progress<'_> {
    fn init(&mut self, _addr: u32, total: usize) {
        self.chunks = total.max(1);
    }

    fn update(&mut self, current: usize) {
        let size = self.sizes.get(self.index).copied().unwrap_or(0);
        (self.report)(self.before + size * current / self.chunks);
    }

    fn verifying(&mut self) {}

    fn finish(&mut self, _skipped: bool) {
        self.before += self.sizes.get(self.index).copied().unwrap_or(0);
        self.index += 1;
    }
}
