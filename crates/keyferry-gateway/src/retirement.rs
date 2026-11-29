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
const ACK_DOMAIN: &[u8] = b"keyferry-device-retirement-ack-v1\0";
const MAX_RECORD_BYTES: u64 = 1024;
const MAX_NOTICE_BYTES: u64 = 8192;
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

/// The owner-issued client certificate authenticates roster entries. An acknowledgment also
/// proves possession of that holder's private key and binds the exact applied floor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HolderNotice {
    holder: [u8; 16],
    certificate: Vec<u8>,
    ack: Option<Acknowledgment>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgment {
    pub device: [u8; 16],
    pub sequence: u64,
    pub time: u64,
    signature: Vec<u8>,
}

impl HolderNotice {
    pub fn registration(holder: [u8; 16], certificate: &[u8]) -> Self {
        Self {
            holder,
            certificate: certificate.to_vec(),
            ack: None,
        }
    }

    pub fn holder(&self) -> [u8; 16] {
        self.holder
    }

    pub fn roster_entry(&self) -> Self {
        Self::registration(self.holder, &self.certificate)
    }

    pub fn ack(&self) -> Option<&Acknowledgment> {
        self.ack.as_ref()
    }

    pub fn acknowledge(&self, record: &Record, ca: &[u8], key: &[u8]) -> io::Result<Self> {
        use rustls::pki_types::UnixTime;
        let rng = SystemRandom::new();
        let key = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            key,
            &rng,
        )
        .map_err(|_| invalid("invalid holder signing key"))?;
        let mut ack = Acknowledgment {
            device: record.device_id(),
            sequence: record.sequence(),
            time: UnixTime::now().as_secs(),
            signature: Vec::new(),
        };
        ack.signature = key
            .sign(&rng, &ack.signing_bytes(record.owner_id, ca, self.holder))
            .map_err(|_| invalid("could not sign retirement acknowledgment"))?
            .as_ref()
            .to_vec();
        Ok(Self {
            ack: Some(ack),
            ..self.clone()
        })
    }

    pub fn verify(&self, owner_id: [u8; 16], ca: &[u8]) -> io::Result<()> {
        use rustls::{
            pki_types::{CertificateDer, UnixTime},
            server::WebPkiClientVerifier,
            RootCertStore,
        };
        if self.certificate.len() > 2048 || self.holder == [0; 16] {
            return Err(invalid("invalid holder fields"));
        }
        let (remaining, cert) = parse_x509_certificate(&self.certificate)
            .map_err(|_| invalid("invalid holder certificate"))?;
        let spki = cert.public_key();
        if !remaining.is_empty()
            || cert
                .extended_key_usage()
                .ok()
                .flatten()
                .is_none_or(|role| !role.value.client_auth)
            || super::installation_id_for_spki(spki.raw).ok() != Some(self.holder)
        {
            return Err(invalid("invalid holder identity"));
        }
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca))
            .map_err(|_| invalid("invalid holder CA"))?;
        let verifier = WebPkiClientVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            std::sync::Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| invalid("invalid holder verifier"))?;
        verifier
            .verify_client_cert(
                &CertificateDer::from(self.certificate.as_slice()),
                &[],
                UnixTime::now(),
            )
            .map_err(|_| invalid("holder is not authorized by this owner CA"))?;
        if let Some(ack) = &self.ack {
            if ack.device == [0; 16]
                || ack.sequence == 0
                || ack.time == 0
                || ack.signature.len() > 72
            {
                return Err(invalid("invalid retirement acknowledgment fields"));
            }
            signature::UnparsedPublicKey::new(
                &signature::ECDSA_P256_SHA256_ASN1,
                spki.subject_public_key.data.as_ref(),
            )
            .verify(
                &ack.signing_bytes(owner_id, ca, self.holder),
                &ack.signature,
            )
            .map_err(|_| invalid("invalid retirement acknowledgment signature"))?;
        }
        Ok(())
    }

    fn filename(&self, owner_id: [u8; 16]) -> String {
        use super::installation::hex;
        let prefix = format!("{}-{}", hex(&owner_id), hex(&self.holder));
        match &self.ack {
            Some(ack) => format!(
                "{prefix}-{}-{:016x}.holder.json",
                hex(&ack.device),
                ack.sequence
            ),
            None => format!("{prefix}.holder.json"),
        }
    }

    pub fn publish(&self, directory: &Path, owner_id: [u8; 16]) -> io::Result<()> {
        publish_bytes(
            directory,
            &self.filename(owner_id),
            &serde_json::to_vec(self)?,
            true,
        )
    }

    pub fn publish_if_changed(&self, directory: &Path, owner_id: [u8; 16]) -> io::Result<()> {
        let name = self.filename(owner_id);
        let bytes = serde_json::to_vec(self)?;
        if fs::File::open(directory.join(&name))
            .and_then(|file| {
                let mut current = Vec::new();
                file.take(bytes.len() as u64 + 1)
                    .read_to_end(&mut current)?;
                Ok(current == bytes)
            })
            .is_ok_and(|matches| matches)
        {
            return Ok(());
        }
        publish_bytes(directory, &name, &bytes, true)
    }
}

impl Acknowledgment {
    fn signing_bytes(&self, owner_id: [u8; 16], ca: &[u8], holder: [u8; 16]) -> Vec<u8> {
        [
            ACK_DOMAIN,
            &owner_id,
            digest::digest(&digest::SHA256, ca).as_ref(),
            &holder,
            &self.device,
            &self.sequence.to_be_bytes(),
            &self.time.to_be_bytes(),
        ]
        .concat()
    }
}

pub fn read_holders(
    directory: &Path,
    owner_id: [u8; 16],
    ca: &[u8],
    allow_missing: bool,
) -> io::Result<Vec<HolderNotice>> {
    let mut holders = Vec::new();
    scan(
        directory,
        owner_id,
        ".holder.json",
        allow_missing,
        MAX_NOTICE_BYTES,
        |name, bytes| {
            let notice: HolderNotice = serde_json::from_slice(bytes)?;
            notice.verify(owner_id, ca)?;
            if notice.filename(owner_id) != name {
                return Err(invalid("holder filename does not match its notice"));
            }
            holders.push(notice);
            Ok(())
        },
    )?;
    Ok(holders)
}

pub fn local_directory(installation: &Path) -> PathBuf {
    installation.with_file_name("device-retirements")
}

pub fn credential_floor(installation: &Path) -> PathBuf {
    installation.join(".retirement-floor")
}

pub fn read_local(
    installation: &Path,
    owner_id: [u8; 16],
    ca: &[u8],
) -> io::Result<BTreeMap<[u8; 16], Record>> {
    let mut records = read(&local_directory(installation), owner_id, ca, true)?;
    for record in read(&credential_floor(installation), owner_id, ca, true)?.into_values() {
        merge(&mut records, record);
    }
    Ok(records)
}

/// A missing local journal is valid for a fresh install. A configured source must be readable.
pub fn read(
    directory: &Path,
    owner_id: [u8; 16],
    ca: &[u8],
    allow_missing: bool,
) -> io::Result<BTreeMap<[u8; 16], Record>> {
    let mut records = BTreeMap::new();
    scan(
        directory,
        owner_id,
        ".retirement.json",
        allow_missing,
        MAX_RECORD_BYTES,
        |name, bytes| {
            let record: Record = serde_json::from_slice(bytes)?;
            record.verify(owner_id, ca)?;
            if record.filename() != name {
                return Err(invalid("retirement filename does not match its record"));
            }
            merge(&mut records, record);
            Ok(())
        },
    )?;
    Ok(records)
}

pub fn merge(records: &mut BTreeMap<[u8; 16], Record>, record: Record) {
    if records
        .get(&record.device_id)
        .is_none_or(|prior| prior.sequence < record.sequence)
    {
        records.insert(record.device_id, record);
    }
}

fn scan(
    directory: &Path,
    owner_id: [u8; 16],
    suffix: &str,
    allow_missing: bool,
    limit: u64,
    mut accept: impl FnMut(&str, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let entries = match fs::read_dir(directory) {
        Err(error) if allow_missing && error.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    let prefix = format!("{}-", super::installation::hex(&owner_id));
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                eprintln!("retirement directory entry rejected ({:?})", error.kind());
                continue;
            }
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(&prefix) || !name.ends_with(suffix) {
            continue;
        }
        let accepted = (|| {
            if !entry.file_type()?.is_file() {
                return Err(invalid("retirement entry must be a regular file"));
            }
            let mut bytes = Vec::new();
            fs::File::open(entry.path())?
                .take(limit + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > limit {
                return Err(invalid("retirement entry exceeds its bound"));
            }
            accept(&name, &bytes)
        })();
        if let Err(error) = accepted {
            eprintln!("retirement entry {name:?} rejected ({:?})", error.kind());
        }
    }
    Ok(())
}

/// Publish an immutable record only after its bytes have been flushed.
pub fn publish(directory: &Path, record: &Record) -> io::Result<()> {
    publish_bytes(
        directory,
        &record.filename(),
        &serde_json::to_vec(record)?,
        false,
    )
}

/// Persist an already verified record. A corrupt file at its exact name cannot pin the journal.
pub fn anchor(directory: &Path, record: &Record) -> io::Result<()> {
    publish_bytes(
        directory,
        &record.filename(),
        &serde_json::to_vec(record)?,
        true,
    )
}

pub(super) fn publish_bytes(
    directory: &Path,
    name: &str,
    bytes: &[u8],
    replace: bool,
) -> io::Result<()> {
    fs::create_dir_all(directory)?;
    let file = directory.join(name);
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
        stage.write_all(bytes)?;
        stage.sync_all()?;
        drop(stage);
        #[cfg(windows)]
        let published = if replace {
            super::durable_windows::replace_write_through(&temporary, &file)
        } else {
            super::durable_windows::rename_write_through(&temporary, &file)
        };
        // A same-directory link with the following directory flush is atomic and exclusive.
        #[cfg(not(windows))]
        let published = if replace {
            fs::rename(&temporary, &file)
        } else {
            fs::hard_link(&temporary, &file)
        };
        if let Err(error) = published {
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
            let mut existing = Vec::new();
            fs::File::open(file)?
                .take(bytes.len() as u64 + 1)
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
