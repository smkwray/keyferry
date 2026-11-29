use super::{device_gateway_name, installation_gateway_name, installation_id_for_spki};
use ring::{
    digest::{digest, SHA256},
    rand::SystemRandom,
    signature::{
        EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1,
        ECDSA_P256_SHA256_ASN1_SIGNING,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fmt, fs, io,
    io::Read as _,
    path::{Path, PathBuf},
    sync::Arc,
};
use x509_parser::parse_x509_certificate;

const MAX_KEY_BYTES: usize = 512;
const MAX_SPKI_BYTES: usize = 256;
const MAX_CERTIFICATE_BYTES: usize = 2048;
const MAX_INSTALLATION_MANIFEST_BYTES: usize = 16 * 1024;
const MAX_GRANT_BYTES: usize = 8 * 1024;
pub const MAX_INSTALLATION_DEVICES: usize = 8;
const INSTALLATION_SCHEMA_V3: u8 = 3;
const INSTALLATION_SELECTOR_SCHEMA: u8 = 4;
const INSTALLATION_SELECTOR_SCHEMA_V5: u8 = 5;
const DEVICE_GRANT_SCHEMA_V1: u8 = 1;
const DEVICE_GRANT_DOMAIN: &str = "keyferry-device-installation-grant-v1";

#[derive(Clone, Debug)]
pub struct InstallationCredentialSet {
    credentials: Vec<InstallationCredentials>,
    retired: Vec<[u8; 16]>,
    identity: Arc<InstallationIdentity>,
}

pub const INSTALLATION_MARKER: &str = "installation-v3.json";
const LEGACY_DEVICE_ID: &str = "device-id.bin";
const LOCAL_RETIREMENT_PREFIX: &str = ".local-retirement-";

/// The stable installed directory selects one immutable credential generation.
/// Older versions reject this marker instead of reopening the original grants.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationSelection {
    schema_version: u8,
    generation: String,
}

impl InstallationSelection {
    pub fn new(generation: [u8; 16]) -> Self {
        Self {
            schema_version: INSTALLATION_SELECTOR_SCHEMA_V5,
            generation: hex(&generation),
        }
    }

    pub fn directory(&self, root: &Path) -> PathBuf {
        let prefix = if self.schema_version == INSTALLATION_SELECTOR_SCHEMA {
            ".generation-"
        } else {
            ".credentials-"
        };
        root.join(format!("{prefix}{}", self.generation))
    }

    /// A legacy installation activates a generation by replacing a file that its
    /// old reader requires. Losing the selection cannot restore that credential.
    pub fn marker_for(root: &Path) -> io::Result<PathBuf> {
        Ok(if read_installation_marker(root)?.is_some() {
            root.join(INSTALLATION_MARKER)
        } else {
            root.join(LEGACY_DEVICE_ID)
        })
    }
}

#[derive(Debug, Deserialize)]
struct InstallationManifestVersion {
    schema_version: u8,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationManifestV3 {
    pub schema_version: u8,
    pub owner_id_hex: String,
    pub installation_id_hex: String,
    pub devices: Vec<InstallationDeviceV3>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_device_ids: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationDeviceV3 {
    pub device_id_hex: String,
    pub authority_epoch: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceGrantV1 {
    pub schema_version: u8,
    pub domain: String,
    pub owner_id_hex: String,
    pub owner_ca_sha256_hex: String,
    pub device_id_hex: String,
    pub authority_epoch: u64,
    pub installation_id_hex: String,
    pub installation_spki_sha256_hex: String,
    pub device_server_certificate_sha256_hex: String,
    pub device_link_secret_sha256_hex: String,
    pub route_proof_secret_sha256_hex: String,
    pub signature_der_hex: String,
}

impl DeviceGrantV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        owner_key_der: &[u8],
        owner_id: [u8; 16],
        owner_ca_der: &[u8],
        device_id: [u8; 16],
        authority_epoch: u64,
        installation_id: [u8; 16],
        installation_spki_der: &[u8],
        device_server_certificate_der: &[u8],
        device_link_secret: &[u8; 32],
        route_proof_secret: &[u8; 32],
    ) -> io::Result<Self> {
        if authority_epoch == 0 {
            return invalid("device grant authority epoch is zero");
        }
        let fields = DeviceGrantFields {
            owner_id,
            owner_ca_sha256: sha256(owner_ca_der),
            device_id,
            authority_epoch,
            installation_id,
            installation_spki_sha256: sha256(installation_spki_der),
            device_server_certificate_sha256: sha256(device_server_certificate_der),
            device_link_secret_sha256: sha256(device_link_secret),
            route_proof_secret_sha256: sha256(route_proof_secret),
        };
        let owner_key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            owner_key_der,
            &SystemRandom::new(),
        )
        .map_err(|_| invalid_error("owner signing key is invalid"))?;
        let signature = owner_key
            .sign(&SystemRandom::new(), &grant_signing_bytes(&fields))
            .map_err(|_| invalid_error("device grant signing failed"))?;
        Ok(Self {
            schema_version: DEVICE_GRANT_SCHEMA_V1,
            domain: DEVICE_GRANT_DOMAIN.to_owned(),
            owner_id_hex: hex(&fields.owner_id),
            owner_ca_sha256_hex: hex(&fields.owner_ca_sha256),
            device_id_hex: hex(&fields.device_id),
            authority_epoch: fields.authority_epoch,
            installation_id_hex: hex(&fields.installation_id),
            installation_spki_sha256_hex: hex(&fields.installation_spki_sha256),
            device_server_certificate_sha256_hex: hex(&fields.device_server_certificate_sha256),
            device_link_secret_sha256_hex: hex(&fields.device_link_secret_sha256),
            route_proof_secret_sha256_hex: hex(&fields.route_proof_secret_sha256),
            signature_der_hex: hex(signature.as_ref()),
        })
    }
}

impl InstallationCredentialSet {
    /// Loads the unchanged singleton layout or an explicitly activated schema-3 generation.
    ///
    /// `installation-v3.json` is the activation marker. Once it exists, any malformed schema-3
    /// material is an error and the loader never falls back to singleton credentials.
    pub fn load(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        let marker = read_installation_marker(root)?;
        let mut selected = match marker.as_deref() {
            None => match legacy_selection(root)? {
                Some(generation) => Self::load_generation(&generation),
                None => Self::load_singleton(root),
            },
            Some(bytes) => match selected_generation(root, bytes)? {
                Some(generation) => Self::load_generation(&generation),
                None => load_v3(root, bytes),
            },
        }?;
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|name| name.strip_prefix(LOCAL_RETIREMENT_PREFIX))
            else {
                continue;
            };
            if let Ok(device) = parse_hex_array::<16>(id, "local retirement marker") {
                if read_bounded_nosymlink(&entry.path(), 16).is_ok_and(|data| data == device) {
                    selected.retired.push(device);
                    continue;
                }
            }
            eprintln!("invalid local retirement marker {name:?}");
        }
        selected.retired.sort_unstable();
        selected.retired.dedup();
        selected
            .credentials
            .retain(|grant| selected.retired.binary_search(&grant.device_id()).is_err());
        Ok(selected)
    }

    pub fn anchor_local_retirement(root: &Path, device: [u8; 16]) -> io::Result<()> {
        let name = format!("{LOCAL_RETIREMENT_PREFIX}{}", hex(&device));
        let marker = root.join(&name);
        if read_bounded_nosymlink(&marker, 16).is_ok_and(|data| data == device) {
            return Ok(());
        }
        super::retirement::publish_bytes(root, &name, &device, true)
    }

    fn load_generation(generation: &Path) -> io::Result<Self> {
        let bytes = read_bounded_nosymlink(
            &generation.join(INSTALLATION_MARKER),
            MAX_INSTALLATION_MANIFEST_BYTES,
        )?;
        load_v3(generation, &bytes)
    }

    fn load_singleton(root: &Path) -> io::Result<Self> {
        let grant = InstallationCredentials::load_legacy(root)?;
        let identity = Arc::clone(&grant.identity);
        Ok(Self {
            credentials: vec![grant],
            retired: Vec::new(),
            identity,
        })
    }

    pub fn generation_directory(root: &Path) -> io::Result<PathBuf> {
        if let Some(bytes) = read_installation_marker(root)? {
            if let Some(generation) = selected_generation(root, &bytes)? {
                return Ok(generation);
            }
        } else if let Some(generation) = legacy_selection(root)? {
            return Ok(generation);
        }
        Ok(root.to_owned())
    }

    pub fn retired_devices(&self) -> &[[u8; 16]] {
        &self.retired
    }

    pub fn identity(&self) -> &InstallationIdentity {
        &self.identity
    }

    pub fn shared_identity(&self) -> Arc<InstallationIdentity> {
        Arc::clone(&self.identity)
    }

    pub fn same_identity(&self, other: &Self) -> bool {
        self.identity == other.identity
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.credentials.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.credentials.is_empty()
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &InstallationCredentials> {
        self.credentials.iter()
    }

    #[must_use]
    pub fn get(&self, device_id: [u8; 16]) -> Option<&InstallationCredentials> {
        self.credentials
            .binary_search_by_key(&device_id, InstallationCredentials::device_id)
            .ok()
            .map(|index| &self.credentials[index])
    }
}

fn legacy_selection(root: &Path) -> io::Result<Option<PathBuf>> {
    let bytes = read_bounded_nosymlink(
        &root.join(LEGACY_DEVICE_ID),
        MAX_INSTALLATION_MANIFEST_BYTES,
    )?;
    if bytes.len() != 16 {
        return selected_generation(root, &bytes)?
            .map(Some)
            .ok_or_else(|| invalid_error("legacy generation selector is invalid"));
    }
    // Earlier publishers left the old grant in place. Its presence cannot
    // distinguish an interrupted update from a lost selector for a retirement.
    for entry in fs::read_dir(root)? {
        if entry?
            .file_name()
            .to_string_lossy()
            .starts_with(".generation-")
        {
            return invalid("installation generation selector is missing");
        }
    }
    Ok(None)
}

fn read_installation_marker(root: &Path) -> io::Result<Option<Vec<u8>>> {
    require_real_directory(root)?;
    let path = root.join(INSTALLATION_MARKER);
    match fs::symlink_metadata(&path) {
        Ok(_) => read_bounded_nosymlink(&path, MAX_INSTALLATION_MANIFEST_BYTES).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn selected_generation(root: &Path, bytes: &[u8]) -> io::Result<Option<PathBuf>> {
    let version: InstallationManifestVersion = serde_json::from_slice(bytes)
        .map_err(|_| invalid_error("installation activation marker is invalid"))?;
    if !matches!(
        version.schema_version,
        INSTALLATION_SELECTOR_SCHEMA | INSTALLATION_SELECTOR_SCHEMA_V5
    ) {
        return Ok(None);
    }
    let selection: InstallationSelection = serde_json::from_slice(bytes)
        .map_err(|_| invalid_error("installation generation selection is invalid"))?;
    let id = parse_hex_array::<16>(&selection.generation, "generation ID")?;
    if selection.generation != hex(&id) {
        return invalid("installation generation ID is not canonical");
    }
    let directory = selection.directory(root);
    require_real_directory(&directory)?;
    Ok(Some(directory))
}

#[derive(Eq, PartialEq)]
pub struct InstallationIdentity {
    owner_id: [u8; 16],
    installation_id: [u8; 16],
    owner_ca_der: Vec<u8>,
    installation_spki_der: Vec<u8>,
    installation_key_der: Vec<u8>,
    desktop_server_certificate_der: Vec<u8>,
    desktop_client_certificate_der: Vec<u8>,
    desktop_server_name: String,
}

impl fmt::Debug for InstallationIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InstallationIdentity")
            .field("owner_id", &self.owner_id)
            .field("installation_id", &self.installation_id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct InstallationCredentials {
    identity: Arc<InstallationIdentity>,
    device_id: [u8; 16],
    authority_epoch: Option<u64>,
    device_server_certificate_der: Vec<u8>,
    device_link_secret: [u8; 32],
    route_proof_secret: [u8; 32],
    device_grant_json: Option<Vec<u8>>,
    device_server_name: String,
}

impl fmt::Debug for InstallationCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InstallationCredentials")
            .field("owner_id", &self.owner_id())
            .field("device_id", &self.device_id)
            .field("installation_id", &self.installation_id())
            .field("installation_key_der", &"[secret key elided]")
            .field("device_link_secret", &"[secret elided]")
            .field("route_proof_secret", &"[secret elided]")
            .finish_non_exhaustive()
    }
}

impl InstallationCredentials {
    pub fn identity(&self) -> &InstallationIdentity {
        &self.identity
    }

    pub fn load(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        let mut set = InstallationCredentialSet::load(root)?;
        if set.len() != 1 {
            return invalid("installation does not contain exactly one device");
        }
        Ok(set.credentials.remove(0))
    }

    fn load_legacy(root: &Path) -> io::Result<Self> {
        let owner_id = read_fixed::<16>(&root.join("owner-id.bin"))?;
        let device_id = read_fixed::<16>(&root.join("device-id.bin"))?;
        let installation_id = read_fixed::<16>(&root.join("installation-id.bin"))?;
        if owner_id.iter().all(|byte| *byte == 0)
            || device_id.iter().all(|byte| *byte == 0)
            || installation_id.iter().all(|byte| *byte == 0)
        {
            return invalid("installation identity contains an all-zero identifier");
        }

        let installation_spki_der =
            read_bounded(&root.join("installation-spki.der"), MAX_SPKI_BYTES)?;
        let derived_id = installation_id_for_spki(&installation_spki_der)
            .map_err(|_| invalid_error("installation SPKI is not canonical P-256 DER"))?;
        if derived_id != installation_id {
            return invalid("installation ID does not match installation SPKI");
        }

        let installation_key_der = read_bounded(&root.join("installation-key.der"), MAX_KEY_BYTES)?;
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &installation_key_der,
            &SystemRandom::new(),
        )
        .map_err(|_| invalid_error("installation private key is invalid"))?;
        if installation_spki_der.get(26..) != Some(key.public_key().as_ref()) {
            return invalid("installation private key does not match installation SPKI");
        }

        let owner_ca_der = read_bounded(&root.join("owner-ca.der"), MAX_CERTIFICATE_BYTES)?;
        let device_server_certificate_der =
            read_bounded(&root.join("device-server-cert.der"), MAX_CERTIFICATE_BYTES)?;
        let desktop_server_certificate_der =
            read_bounded(&root.join("desktop-server-cert.der"), MAX_CERTIFICATE_BYTES)?;
        let desktop_client_certificate_der =
            read_bounded(&root.join("desktop-client-cert.der"), MAX_CERTIFICATE_BYTES)?;
        let device_link_secret = read_fixed::<32>(&root.join("device-link-secret.bin"))?;
        let route_proof_secret = read_fixed::<32>(&root.join("route-proof-secret.bin"))?;
        if device_link_secret.iter().all(|byte| *byte == 0)
            || route_proof_secret.iter().all(|byte| *byte == 0)
        {
            return invalid("installation secret is all zero");
        }

        Ok(Self {
            identity: Arc::new(InstallationIdentity {
                owner_id,
                installation_id,
                owner_ca_der,
                installation_spki_der,
                installation_key_der,
                desktop_server_certificate_der,
                desktop_client_certificate_der,
                desktop_server_name: installation_gateway_name(&installation_id)
                    .map_err(|_| invalid_error("installation identity is invalid"))?,
            }),
            device_id,
            authority_epoch: None,
            device_server_certificate_der,
            device_link_secret,
            route_proof_secret,
            device_grant_json: None,
            device_server_name: device_gateway_name(&device_id)
                .map_err(|_| invalid_error("device identity is invalid"))?,
        })
    }

    pub fn owner_id(&self) -> [u8; 16] {
        self.identity.owner_id()
    }
    pub fn device_id(&self) -> [u8; 16] {
        self.device_id
    }
    pub fn authority_epoch(&self) -> Option<u64> {
        self.authority_epoch
    }
    pub fn installation_id(&self) -> [u8; 16] {
        self.identity.installation_id()
    }
    pub fn owner_ca_der(&self) -> &[u8] {
        self.identity.owner_ca_der()
    }
    pub fn installation_spki_der(&self) -> &[u8] {
        self.identity.installation_spki_der()
    }
    pub fn installation_key_der(&self) -> &[u8] {
        self.identity.installation_key_der()
    }
    pub fn device_server_certificate_der(&self) -> &[u8] {
        &self.device_server_certificate_der
    }
    pub fn desktop_server_certificate_der(&self) -> &[u8] {
        self.identity.desktop_server_certificate_der()
    }
    pub fn desktop_client_certificate_der(&self) -> &[u8] {
        self.identity.desktop_client_certificate_der()
    }
    pub fn device_link_secret(&self) -> [u8; 32] {
        self.device_link_secret
    }
    pub fn route_proof_secret(&self) -> [u8; 32] {
        self.route_proof_secret
    }
    /// Original authenticated schema-3 grant bytes; absent for the singleton layout.
    pub fn device_grant_json(&self) -> Option<&[u8]> {
        self.device_grant_json.as_deref()
    }

    pub fn device_server_name(&self) -> &str {
        &self.device_server_name
    }
    pub fn desktop_server_name(&self) -> &str {
        self.identity.desktop_server_name()
    }
}

impl InstallationIdentity {
    pub fn owner_id(&self) -> [u8; 16] {
        self.owner_id
    }
    pub fn installation_id(&self) -> [u8; 16] {
        self.installation_id
    }
    pub fn owner_ca_der(&self) -> &[u8] {
        &self.owner_ca_der
    }
    pub fn installation_spki_der(&self) -> &[u8] {
        &self.installation_spki_der
    }
    pub fn installation_key_der(&self) -> &[u8] {
        &self.installation_key_der
    }
    pub fn desktop_server_certificate_der(&self) -> &[u8] {
        &self.desktop_server_certificate_der
    }
    pub fn desktop_client_certificate_der(&self) -> &[u8] {
        &self.desktop_client_certificate_der
    }
    pub fn desktop_server_name(&self) -> &str {
        &self.desktop_server_name
    }
}

fn load_v3(root: &Path, marker_bytes: &[u8]) -> io::Result<InstallationCredentialSet> {
    let manifest: InstallationManifestV3 = serde_json::from_slice(marker_bytes)
        .map_err(|_| invalid_error("schema-3 installation manifest is invalid"))?;
    if manifest.schema_version != INSTALLATION_SCHEMA_V3
        || (manifest.devices.is_empty() && manifest.retired_device_ids.is_empty())
        || manifest.devices.len() > MAX_INSTALLATION_DEVICES
    {
        return invalid("schema-3 installation manifest has an invalid device count");
    }
    let mut retired = Vec::with_capacity(manifest.retired_device_ids.len());
    for name in &manifest.retired_device_ids {
        let id = parse_hex_array::<16>(name, "retired device ID")?;
        if id == [0; 16] || *name != hex(&id) || retired.last().is_some_and(|last| *last >= id) {
            return invalid("retired device IDs must be nonzero, canonical and sorted");
        }
        retired.push(id);
    }

    let owner_id = parse_hex_array::<16>(&manifest.owner_id_hex, "owner ID")?;
    let installation_id = parse_hex_array::<16>(&manifest.installation_id_hex, "installation ID")?;
    if owner_id.iter().all(|byte| *byte == 0) || installation_id.iter().all(|byte| *byte == 0) {
        return invalid("schema-3 installation contains an all-zero identifier");
    }
    if read_fixed_nosymlink::<16>(&root.join("owner-id.bin"))? != owner_id
        || read_fixed_nosymlink::<16>(&root.join("installation-id.bin"))? != installation_id
    {
        return invalid("schema-3 manifest does not match root identity files");
    }

    let installation_spki_der =
        read_bounded_nosymlink(&root.join("installation-spki.der"), MAX_SPKI_BYTES)?;
    let derived_id = installation_id_for_spki(&installation_spki_der)
        .map_err(|_| invalid_error("installation SPKI is not canonical P-256 DER"))?;
    if derived_id != installation_id {
        return invalid("installation ID does not match installation SPKI");
    }
    let installation_key_der =
        read_bounded_nosymlink(&root.join("installation-key.der"), MAX_KEY_BYTES)?;
    let key = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &installation_key_der,
        &SystemRandom::new(),
    )
    .map_err(|_| invalid_error("installation private key is invalid"))?;
    if installation_spki_der.get(26..) != Some(key.public_key().as_ref()) {
        return invalid("installation private key does not match installation SPKI");
    }

    let owner_ca_der = read_bounded_nosymlink(&root.join("owner-ca.der"), MAX_CERTIFICATE_BYTES)?;
    let (_, owner_ca) = parse_x509_certificate(&owner_ca_der)
        .map_err(|_| invalid_error("owner CA certificate is invalid"))?;
    let owner_public_key = owner_ca.public_key().subject_public_key.data.as_ref();
    if owner_public_key.len() != 65 {
        return invalid("owner CA public key is not canonical P-256");
    }
    let desktop_server_certificate_der =
        read_bounded_nosymlink(&root.join("desktop-server-cert.der"), MAX_CERTIFICATE_BYTES)?;
    let desktop_client_certificate_der =
        read_bounded_nosymlink(&root.join("desktop-client-cert.der"), MAX_CERTIFICATE_BYTES)?;
    let identity = Arc::new(InstallationIdentity {
        owner_id,
        installation_id,
        owner_ca_der: owner_ca_der.clone(),
        installation_spki_der,
        installation_key_der,
        desktop_server_certificate_der,
        desktop_client_certificate_der,
        desktop_server_name: installation_gateway_name(&installation_id)
            .map_err(|_| invalid_error("installation identity is invalid"))?,
    });

    let devices_root = root.join("devices");
    require_real_directory(&devices_root)?;
    let mut expected_names = HashSet::with_capacity(manifest.devices.len());
    let mut credentials = Vec::with_capacity(manifest.devices.len());
    for entry in manifest.devices {
        let device_id = parse_hex_array::<16>(&entry.device_id_hex, "device ID")?;
        if device_id.iter().all(|byte| *byte == 0) || entry.authority_epoch == 0 {
            return invalid("schema-3 device authority is invalid");
        }
        if retired.binary_search(&device_id).is_ok() {
            return invalid("installation grants authority to a retired device");
        }
        let canonical_name = hex(&device_id);
        if entry.device_id_hex != canonical_name || !expected_names.insert(canonical_name.clone()) {
            return invalid("schema-3 device IDs are duplicate or non-canonical");
        }
        let device_root = devices_root.join(&canonical_name);
        require_real_directory(&device_root)?;
        if read_fixed_nosymlink::<16>(&device_root.join("device-id.bin"))? != device_id {
            return invalid("schema-3 device directory has a mismatched device ID");
        }
        let device_server_certificate_der = read_bounded_nosymlink(
            &device_root.join("device-server-cert.der"),
            MAX_CERTIFICATE_BYTES,
        )?;
        let device_link_secret =
            read_fixed_nosymlink::<32>(&device_root.join("device-link-secret.bin"))?;
        let route_proof_secret =
            read_fixed_nosymlink::<32>(&device_root.join("route-proof-secret.bin"))?;
        if device_link_secret.iter().all(|byte| *byte == 0)
            || route_proof_secret.iter().all(|byte| *byte == 0)
        {
            return invalid("schema-3 installation secret is all zero");
        }

        let grant_bytes = read_bounded_nosymlink(&device_root.join("grant.json"), MAX_GRANT_BYTES)?;
        let grant: DeviceGrantV1 = serde_json::from_slice(&grant_bytes)
            .map_err(|_| invalid_error("schema-3 device grant is invalid"))?;
        verify_grant(
            &grant,
            owner_id,
            &owner_ca_der,
            owner_public_key,
            device_id,
            entry.authority_epoch,
            installation_id,
            identity.installation_spki_der(),
            &device_server_certificate_der,
            &device_link_secret,
            &route_proof_secret,
        )?;

        credentials.push(InstallationCredentials {
            identity: Arc::clone(&identity),
            device_id,
            authority_epoch: Some(entry.authority_epoch),
            device_server_certificate_der,
            device_link_secret,
            route_proof_secret,
            device_grant_json: Some(grant_bytes),
            device_server_name: device_gateway_name(&device_id)
                .map_err(|_| invalid_error("device identity is invalid"))?,
        });
    }

    for entry in fs::read_dir(&devices_root)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| invalid_error("schema-3 device directory name is not UTF-8"))?;
        if !expected_names.contains(&name) {
            return invalid("schema-3 devices directory contains an unmanifested entry");
        }
    }
    credentials.sort_unstable_by_key(InstallationCredentials::device_id);
    Ok(InstallationCredentialSet {
        credentials,
        retired,
        identity,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_grant(
    grant: &DeviceGrantV1,
    owner_id: [u8; 16],
    owner_ca_der: &[u8],
    owner_public_key: &[u8],
    device_id: [u8; 16],
    authority_epoch: u64,
    installation_id: [u8; 16],
    installation_spki_der: &[u8],
    device_server_certificate_der: &[u8],
    device_link_secret: &[u8; 32],
    route_proof_secret: &[u8; 32],
) -> io::Result<()> {
    let expected = DeviceGrantFields {
        owner_id,
        owner_ca_sha256: sha256(owner_ca_der),
        device_id,
        authority_epoch,
        installation_id,
        installation_spki_sha256: sha256(installation_spki_der),
        device_server_certificate_sha256: sha256(device_server_certificate_der),
        device_link_secret_sha256: sha256(device_link_secret),
        route_proof_secret_sha256: sha256(route_proof_secret),
    };
    if grant.schema_version != DEVICE_GRANT_SCHEMA_V1
        || grant.domain != DEVICE_GRANT_DOMAIN
        || parse_hex_array::<16>(&grant.owner_id_hex, "grant owner ID")? != expected.owner_id
        || parse_hex_array::<32>(&grant.owner_ca_sha256_hex, "grant owner CA digest")?
            != expected.owner_ca_sha256
        || parse_hex_array::<16>(&grant.device_id_hex, "grant device ID")? != expected.device_id
        || grant.authority_epoch != expected.authority_epoch
        || parse_hex_array::<16>(&grant.installation_id_hex, "grant installation ID")?
            != expected.installation_id
        || parse_hex_array::<32>(
            &grant.installation_spki_sha256_hex,
            "grant installation SPKI digest",
        )? != expected.installation_spki_sha256
        || parse_hex_array::<32>(
            &grant.device_server_certificate_sha256_hex,
            "grant device certificate digest",
        )? != expected.device_server_certificate_sha256
        || parse_hex_array::<32>(
            &grant.device_link_secret_sha256_hex,
            "grant link-secret digest",
        )? != expected.device_link_secret_sha256
        || parse_hex_array::<32>(
            &grant.route_proof_secret_sha256_hex,
            "grant route-proof digest",
        )? != expected.route_proof_secret_sha256
    {
        return invalid("schema-3 device grant does not match credential material");
    }
    let signature = parse_hex_bounded(&grant.signature_der_hex, 72, "grant signature")?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, owner_public_key)
        .verify(&grant_signing_bytes(&expected), &signature)
        .map_err(|_| invalid_error("schema-3 device grant signature is invalid"))
}

struct DeviceGrantFields {
    owner_id: [u8; 16],
    owner_ca_sha256: [u8; 32],
    device_id: [u8; 16],
    authority_epoch: u64,
    installation_id: [u8; 16],
    installation_spki_sha256: [u8; 32],
    device_server_certificate_sha256: [u8; 32],
    device_link_secret_sha256: [u8; 32],
    route_proof_secret_sha256: [u8; 32],
}

fn grant_signing_bytes(fields: &DeviceGrantFields) -> Vec<u8> {
    let mut output = Vec::with_capacity(249);
    output.extend_from_slice(DEVICE_GRANT_DOMAIN.as_bytes());
    output.push(0);
    output.extend_from_slice(&fields.owner_id);
    output.extend_from_slice(&fields.owner_ca_sha256);
    output.extend_from_slice(&fields.device_id);
    output.extend_from_slice(&fields.authority_epoch.to_le_bytes());
    output.extend_from_slice(&fields.installation_id);
    output.extend_from_slice(&fields.installation_spki_sha256);
    output.extend_from_slice(&fields.device_server_certificate_sha256);
    output.extend_from_slice(&fields.device_link_secret_sha256);
    output.extend_from_slice(&fields.route_proof_secret_sha256);
    output
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    digest(&SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 output has 32 bytes")
}

pub(super) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

fn parse_hex_array<const N: usize>(value: &str, label: &str) -> io::Result<[u8; N]> {
    parse_hex_bounded(value, N, label)?
        .try_into()
        .map_err(|_| invalid_error(&format!("{label} has an invalid length")))
}

fn parse_hex_bounded(value: &str, maximum_bytes: usize, label: &str) -> io::Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) || value.len() > maximum_bytes * 2 || value.is_empty() {
        return invalid(&format!("{label} has an invalid length"));
    }
    let mut output = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let high =
            hex_nibble(pair[0]).ok_or_else(|| invalid_error(&format!("{label} is invalid")))?;
        let low =
            hex_nibble(pair[1]).ok_or_else(|| invalid_error(&format!("{label} is invalid")))?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

fn require_real_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return invalid(&format!("{} is not a real directory", path.display()));
    }
    Ok(())
}

fn read_fixed_nosymlink<const N: usize>(path: &Path) -> io::Result<[u8; N]> {
    read_bounded_nosymlink(path, N)?
        .try_into()
        .map_err(|bytes: Vec<u8>| {
            invalid_error(&format!(
                "{} has {} bytes, expected {N}",
                path.display(),
                bytes.len()
            ))
        })
}

fn read_bounded_nosymlink(path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return invalid(&format!("{} is not a real file", path.display()));
    }
    read_bounded(path, maximum)
}

fn read_fixed<const N: usize>(path: &Path) -> io::Result<[u8; N]> {
    let bytes = fs::read(path)?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        invalid_error(&format!(
            "{} has {} bytes, expected {N}",
            path.display(),
            bytes.len()
        ))
    })
}

fn read_bounded(path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take((maximum + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > maximum {
        return invalid(&format!("{} has an invalid size", path.display()));
    }
    Ok(bytes)
}

fn invalid<T>(message: &str) -> io::Result<T> {
    Err(invalid_error(message))
}

fn invalid_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        date_time_ymd, BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName,
        DnType, IsCa, KeyPair as RcgenKeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    };
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "keyferry-installation-test-{}-{}",
                std::process::id(),
                NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).expect("create test root");
            Self(path)
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Fixture {
        root: TestRoot,
        owner_id: [u8; 16],
        installation_id: [u8; 16],
        owner_ca_der: Vec<u8>,
        owner_key_der: Vec<u8>,
        installation_spki_der: Vec<u8>,
    }

    impl Fixture {
        fn new() -> Self {
            let root = TestRoot::new();
            let owner_id = [0x11; 16];
            let owner_key = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let owner_key_der = owner_key.serialize_der();
            let mut name = DistinguishedName::new();
            name.push(DnType::CommonName, "Keyferry test owner");
            let mut parameters = CertificateParams::new(Vec::<String>::new()).unwrap();
            parameters.distinguished_name = name;
            parameters.not_before = date_time_ymd(2020, 1, 1);
            parameters.not_after = date_time_ymd(4096, 1, 1);
            parameters.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            parameters.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let owner_ca_der = CertifiedIssuer::self_signed(parameters, owner_key)
                .unwrap()
                .der()
                .to_vec();

            let installation_key_der =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                    .unwrap();
            let installation_key = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                installation_key_der.as_ref(),
                &SystemRandom::new(),
            )
            .unwrap();
            let mut installation_spki_der = vec![
                0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
            ];
            installation_spki_der.extend_from_slice(installation_key.public_key().as_ref());
            let installation_id = installation_id_for_spki(&installation_spki_der).unwrap();

            for (name, bytes) in [
                ("owner-id.bin", owner_id.as_slice()),
                ("installation-id.bin", installation_id.as_slice()),
                ("owner-ca.der", owner_ca_der.as_slice()),
                ("installation-spki.der", installation_spki_der.as_slice()),
                ("installation-key.der", installation_key_der.as_ref()),
                ("desktop-server-cert.der", b"desktop-server".as_slice()),
                ("desktop-client-cert.der", b"desktop-client".as_slice()),
            ] {
                fs::write(root.0.join(name), bytes).unwrap();
            }
            Self {
                root,
                owner_id,
                installation_id,
                owner_ca_der,
                owner_key_der,
                installation_spki_der,
            }
        }

        fn add_v2_device(&self, device_id: [u8; 16]) {
            for (name, bytes) in [
                ("device-id.bin", device_id.as_slice()),
                ("device-server-cert.der", b"v2-device-cert".as_slice()),
                ("device-link-secret.bin", [0x61; 32].as_slice()),
                ("route-proof-secret.bin", [0x62; 32].as_slice()),
            ] {
                fs::write(self.root.0.join(name), bytes).unwrap();
            }
        }

        fn add_v3_device(&self, device_id: [u8; 16], epoch: u64, secret_byte: u8) {
            let device_root = self.root.0.join("devices").join(hex(&device_id));
            fs::create_dir_all(&device_root).unwrap();
            let certificate = format!("device-certificate-{secret_byte}").into_bytes();
            let link_secret = [secret_byte; 32];
            let route_secret = [secret_byte.wrapping_add(1); 32];
            fs::write(device_root.join("device-id.bin"), device_id).unwrap();
            fs::write(device_root.join("device-server-cert.der"), &certificate).unwrap();
            fs::write(device_root.join("device-link-secret.bin"), link_secret).unwrap();
            fs::write(device_root.join("route-proof-secret.bin"), route_secret).unwrap();

            let fields = DeviceGrantFields {
                owner_id: self.owner_id,
                owner_ca_sha256: sha256(&self.owner_ca_der),
                device_id,
                authority_epoch: epoch,
                installation_id: self.installation_id,
                installation_spki_sha256: sha256(&self.installation_spki_der),
                device_server_certificate_sha256: sha256(&certificate),
                device_link_secret_sha256: sha256(&link_secret),
                route_proof_secret_sha256: sha256(&route_secret),
            };
            let owner_key = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                &self.owner_key_der,
                &SystemRandom::new(),
            )
            .unwrap();
            let signature = owner_key
                .sign(&SystemRandom::new(), &grant_signing_bytes(&fields))
                .unwrap();
            let grant = DeviceGrantV1 {
                schema_version: DEVICE_GRANT_SCHEMA_V1,
                domain: DEVICE_GRANT_DOMAIN.to_owned(),
                owner_id_hex: hex(&fields.owner_id),
                owner_ca_sha256_hex: hex(&fields.owner_ca_sha256),
                device_id_hex: hex(&fields.device_id),
                authority_epoch: fields.authority_epoch,
                installation_id_hex: hex(&fields.installation_id),
                installation_spki_sha256_hex: hex(&fields.installation_spki_sha256),
                device_server_certificate_sha256_hex: hex(&fields.device_server_certificate_sha256),
                device_link_secret_sha256_hex: hex(&fields.device_link_secret_sha256),
                route_proof_secret_sha256_hex: hex(&fields.route_proof_secret_sha256),
                signature_der_hex: hex(signature.as_ref()),
            };
            fs::write(
                device_root.join("grant.json"),
                serde_json::to_vec_pretty(&grant).unwrap(),
            )
            .unwrap();
        }

        fn activate_v3(&self, devices: Vec<InstallationDeviceV3>) {
            let manifest = InstallationManifestV3 {
                schema_version: INSTALLATION_SCHEMA_V3,
                owner_id_hex: hex(&self.owner_id),
                installation_id_hex: hex(&self.installation_id),
                devices,
                retired_device_ids: Vec::new(),
            };
            fs::write(
                self.root.0.join("installation-v3.json"),
                serde_json::to_vec_pretty(&manifest).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn multi_device_v2_layout_loads_unchanged_as_one_device() {
        let fixture = Fixture::new();
        let device_id = [0x22; 16];
        fixture.add_v2_device(device_id);
        let set = InstallationCredentialSet::load(&fixture.root.0).unwrap();
        assert_eq!(set.len(), 1);
        assert_eq!(set.iter().next().unwrap().device_id(), device_id);
        assert_eq!(
            set.iter().next().unwrap().installation_id(),
            fixture.installation_id
        );
    }

    #[test]
    fn multi_device_v3_loads_two_exact_grants_under_one_installation() {
        let fixture = Fixture::new();
        let first = [0x22; 16];
        let second = [0x33; 16];
        fs::create_dir(fixture.root.0.join("devices")).unwrap();
        fixture.add_v3_device(second, 7, 0x70);
        fixture.add_v3_device(first, 3, 0x50);
        fixture.activate_v3(vec![
            InstallationDeviceV3 {
                device_id_hex: hex(&second),
                authority_epoch: 7,
            },
            InstallationDeviceV3 {
                device_id_hex: hex(&first),
                authority_epoch: 3,
            },
        ]);

        let set = InstallationCredentialSet::load(&fixture.root.0).unwrap();
        assert_eq!(set.len(), 2);
        assert_eq!(
            set.iter()
                .map(InstallationCredentials::device_id)
                .collect::<Vec<_>>(),
            vec![first, second]
        );
        assert_eq!(
            set.get(first).unwrap().installation_id(),
            fixture.installation_id
        );
        assert_eq!(
            set.get(second).unwrap().installation_id(),
            fixture.installation_id
        );
    }

    #[test]
    fn multi_device_v3_tamper_fails_without_v2_fallback() {
        let fixture = Fixture::new();
        let v2 = [0x22; 16];
        let v3 = [0x33; 16];
        fixture.add_v2_device(v2);
        fs::create_dir(fixture.root.0.join("devices")).unwrap();
        fixture.add_v3_device(v3, 1, 0x50);
        fixture.activate_v3(vec![InstallationDeviceV3 {
            device_id_hex: hex(&v3),
            authority_epoch: 1,
        }]);
        fs::write(
            fixture
                .root
                .0
                .join("devices")
                .join(hex(&v3))
                .join("device-link-secret.bin"),
            [0x99; 32],
        )
        .unwrap();

        let error = InstallationCredentialSet::load(&fixture.root.0).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("grant"));
    }
}
