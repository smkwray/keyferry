//! Permanent owner-signed device retirements. Merge by device and maximum sequence.

use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
    signature,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use x509_parser::parse_x509_certificate;

const DOMAIN: &[u8] = b"keyferry-device-retirement-v1\0";
const MAX_RECORD_BYTES: u64 = 1024;
const MAX_RECORDS: usize = 256;
pub const DIRECTORY: &str = "retirements";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    owner_id: [u8; 16],
    device_id: [u8; 16],
    sequence: u64,
    signature: Vec<u8>,
}

impl Record {
    pub fn sign(
        key: &[u8],
        owner_id: [u8; 16],
        ca: &[u8],
        device_id: [u8; 16],
        sequence: u64,
    ) -> io::Result<Self> {
        let rng = SystemRandom::new();
        let key = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            key,
            &rng,
        )
        .map_err(|_| invalid("invalid retirement signing key"))?;
        let mut record = Self {
            owner_id,
            device_id,
            sequence,
            signature: Vec::new(),
        };
        record.signature = key
            .sign(&rng, &record.signing_bytes(ca))
            .map_err(|_| invalid("could not sign retirement"))?
            .as_ref()
            .to_vec();
        record.verify(owner_id, ca)?;
        Ok(record)
    }

    pub fn device_id(&self) -> [u8; 16] {
        self.device_id
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn verify(&self, owner_id: [u8; 16], ca: &[u8]) -> io::Result<()> {
        if owner_id != self.owner_id
            || owner_id == [0; 16]
            || self.device_id == [0; 16]
            || self.sequence == 0
            || self.signature.len() > 72
        {
            return Err(invalid("invalid device retirement fields"));
        }
        let (remaining, certificate) =
            parse_x509_certificate(ca).map_err(|_| invalid("invalid retirement owner CA"))?;
        if !remaining.is_empty() {
            return Err(invalid("invalid retirement owner CA"));
        }
        let spki = certificate.public_key();
        super::installation_id_for_spki(spki.raw)
            .map_err(|_| invalid("invalid retirement owner key"))?;
        signature::UnparsedPublicKey::new(
            &signature::ECDSA_P256_SHA256_ASN1,
            spki.subject_public_key.data.as_ref(),
        )
        .verify(&self.signing_bytes(ca), &self.signature)
        .map_err(|_| invalid("invalid device retirement signature"))
    }

    fn signing_bytes(&self, ca: &[u8]) -> Vec<u8> {
        [
            DOMAIN,
            &self.owner_id,
            digest::digest(&digest::SHA256, ca).as_ref(),
            &self.device_id,
            &self.sequence.to_be_bytes(),
        ]
        .concat()
    }

    fn filename(&self) -> String {
        format!(
            "{}-{}-{:016x}.retirement.json",
            super::installation::hex(&self.owner_id),
            super::installation::hex(&self.device_id),
            self.sequence
        )
    }
}

pub fn local_directory(installation: &Path) -> PathBuf {
    installation.with_file_name("device-retirements")
}

/// A missing local journal is valid for a fresh install. A configured source must be readable.
pub fn read(
    directory: &Path,
    owner_id: [u8; 16],
    ca: &[u8],
    allow_missing: bool,
) -> io::Result<BTreeMap<[u8; 16], Record>> {
    let entries = match fs::read_dir(directory) {
        Err(error) if allow_missing && error.kind() == io::ErrorKind::NotFound => {
            return Ok(BTreeMap::new())
        }
        result => result?,
    };
    let prefix = format!("{}-", super::installation::hex(&owner_id));
    let mut result = BTreeMap::<_, Record>::new();
    let mut count = 0;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(&prefix) || !name.ends_with(".retirement.json") {
            continue;
        }
        count += 1;
        if count > MAX_RECORDS || !entry.file_type()?.is_file() {
            return Err(invalid("invalid retirement journal entries"));
        }
        let mut bytes = Vec::new();
        fs::File::open(entry.path())?
            .take(MAX_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(invalid("retirement record exceeds its bound"));
        }
        let record: Record = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("invalid retirement record encoding"))?;
        record.verify(owner_id, ca)?;
        if record.filename() != name {
            return Err(invalid("retirement filename does not match its record"));
        }
        if result
            .get(&record.device_id)
            .is_none_or(|prior| prior.sequence < record.sequence)
        {
            result.insert(record.device_id, record);
        }
    }
    Ok(result)
}

/// Publish an immutable record only after its bytes have been flushed.
pub fn publish(directory: &Path, record: &Record) -> io::Result<()> {
    fs::create_dir_all(directory)?;
    let file = directory.join(record.filename());
    let bytes = serde_json::to_vec(record)?;
    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| io::Error::other("could not stage retirement"))?;
    let temporary = directory.join(format!(
        ".retirement-{}.pending",
        super::installation::hex(&nonce)
    ));
    let mut stage = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)?;
    let result = (|| {
        stage.write_all(&bytes)?;
        stage.sync_all()?;
        drop(stage);
        #[cfg(windows)]
        let published = super::durable_windows::rename_write_through(&temporary, &file);
        // A same-directory link with the following directory flush is atomic and exclusive.
        #[cfg(not(windows))]
        let published = fs::hard_link(&temporary, &file);
        if let Err(error) = published {
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
            let mut existing = Vec::new();
            fs::File::open(file)?
                .take(MAX_RECORD_BYTES + 1)
                .read_to_end(&mut existing)?;
            if existing != bytes {
                return Err(invalid("conflicting retirement record"));
            }
        }
        #[cfg(unix)]
        {
            fs::File::open(directory)?.sync_all()?;
            if let Some(parent) = directory
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
            {
                fs::File::open(parent)?.sync_all()?;
            }
        }
        Ok(())
    })();
    let _ = fs::remove_file(temporary);
    result
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
