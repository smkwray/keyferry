use crate::{Daemon, DaemonError};
use keyferry_gateway::{retirement, InstallationIdentity};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

/// The shared directory is an inbox. The installation-local journal is the permanent floor.
pub struct RetirementSync {
    source: Option<PathBuf>,
    journal: PathBuf,
    owner_id: [u8; 16],
    ca: Vec<u8>,
    known: BTreeMap<[u8; 16], retirement::Record>,
}

impl RetirementSync {
    pub fn new(
        installation: &Path,
        source: Option<PathBuf>,
        identity: &InstallationIdentity,
    ) -> Self {
        Self {
            source,
            journal: retirement::local_directory(installation),
            owner_id: identity.owner_id(),
            ca: identity.owner_ca_der().to_vec(),
            known: BTreeMap::new(),
        }
    }

    /// Must run before opening any listeners. A configured inbox must be readable.
    pub fn start(&mut self, daemon: &Daemon) -> Result<(), DaemonError> {
        self.known = retirement::read(&self.journal, self.owner_id, &self.ca, true)?;
        for record in self.known.values() {
            daemon.apply_retirement(record);
        }
        self.refresh(daemon)
    }

    fn refresh(&mut self, daemon: &Daemon) -> Result<(), DaemonError> {
        let Some(source) = &self.source else {
            return Ok(());
        };
        for (device, record) in retirement::read(source, self.owner_id, &self.ca, false)? {
            if self
                .known
                .get(&device)
                .is_none_or(|prior| prior.sequence() < record.sequence())
            {
                if let Err(error) = retirement::publish(&self.journal, &record) {
                    daemon.inhibit_retired_device(&uuid::Uuid::from_bytes(device).to_string());
                    return Err(error.into());
                }
                daemon.apply_retirement(&record);
                self.known.insert(device, record);
            }
        }
        Ok(())
    }

    pub async fn watch(mut self, daemon: Daemon) -> Result<(), DaemonError> {
        if self.source.is_none() {
            return std::future::pending().await;
        }
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            self.refresh(&daemon)?;
        }
    }
}
