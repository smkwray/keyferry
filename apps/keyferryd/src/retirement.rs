use crate::{ApiError, Daemon, DaemonError};
use axum::{
    extract::{Path as RoutePath, State},
    Json,
};
use keyferry_gateway::{
    retirement::{self, HolderNotice, Record},
    InstallationIdentity,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

pub(crate) const PEER_PATH: &str = "/v2/retirements";
pub(crate) const PEER_LIMIT: usize = 2 * 1024 * 1024;
const PAGE_ENTRIES: usize = 128;

/// The installation root and the journal independently retain verified records.
#[derive(Clone)]
pub struct RetirementSync {
    state: Arc<Mutex<RetirementState>>,
    source: Option<PathBuf>,
}

struct RetirementState {
    installation: PathBuf,
    identity: Arc<InstallationIdentity>,
    known: BTreeMap<[u8; 16], Record>,
    holders: BTreeMap<[u8; 16], HolderNotice>,
    acks: BTreeMap<([u8; 16], [u8; 16]), HolderNotice>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeerRetirements {
    records: Vec<Record>,
    holders: Vec<HolderNotice>,
    pub(crate) more: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HolderView {
    pub(crate) holder_id: uuid::Uuid,
    pub(crate) local: bool,
    pub(crate) status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) acknowledged_at_unix: Option<u64>,
}

impl RetirementSync {
    pub fn new(
        installation: &Path,
        source: Option<PathBuf>,
        identity: Arc<InstallationIdentity>,
    ) -> Self {
        Self {
            source,
            state: Arc::new(Mutex::new(RetirementState {
                installation: installation.to_owned(),
                identity,
                known: BTreeMap::new(),
                holders: BTreeMap::new(),
                acks: BTreeMap::new(),
            })),
        }
    }

    fn state(&self) -> MutexGuard<'_, RetirementState> {
        self.state.lock().expect("retirement sync lock")
    }

    /// Load durable floors and publish local status before opening listeners.
    pub async fn start(&self, daemon: &Daemon) -> Result<(), DaemonError> {
        self.state().refresh_local(daemon)?;
        if self.source.is_some() {
            let first_scan = self.scan_inbox(daemon.clone());
            if tokio::time::timeout(Duration::from_secs(2), first_scan)
                .await
                .is_err()
            {
                crate::daemon_log!("retirement inbox did not respond during startup");
            }
        }
        daemon
            .0
            .retirement_sync
            .set(self.clone())
            .map_err(|_| DaemonError::Tls("retirement sync already started".to_owned()))?;
        if let Some(forwarder) = daemon.retirement_forwarder() {
            forwarder.attach_retirement_sync(daemon);
        }
        Ok(())
    }

    fn scan_inbox(&self, daemon: Daemon) -> tokio::task::JoinHandle<()> {
        let sync = self.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(error) = sync.refresh_inbox(&daemon) {
                crate::daemon_log!("retirement inbox temporarily unavailable: {error}");
            }
        })
    }

    fn refresh_inbox(&self, daemon: &Daemon) -> std::io::Result<()> {
        let Some(source) = &self.source else {
            return Ok(());
        };
        let identity = Arc::clone(&self.state().identity);
        let owner = identity.owner_id();
        let ca = identity.owner_ca_der();
        // The sync filesystem can stall. Keep its reads and writes outside the state lock
        // so a live authenticated peer can still deliver a retirement and retrieve its ack.
        let records = retirement::read(source, owner, ca, false)?;
        let notices = retirement::read_holders(source, owner, ca, false)?;
        let publish = {
            let mut state = self.state();
            for record in records.into_values() {
                state.apply(daemon, record);
            }
            for notice in notices {
                state.remember_holder(notice, true);
            }
            state.acknowledge();
            state.local_notices()
        };
        for notice in publish {
            if let Err(error) = notice.publish_if_changed(source, owner) {
                crate::daemon_log!("could not publish retirement holder notice: {error}");
            }
        }
        Ok(())
    }

    pub(crate) fn holders(&self, device: [u8; 16], sequence: u64) -> Vec<HolderView> {
        let state = self.state();
        state
            .holders
            .keys()
            .map(|holder| {
                let ack = state
                    .acks
                    .get(&(*holder, device))
                    .and_then(HolderNotice::ack)
                    .filter(|ack| ack.sequence >= sequence);
                HolderView {
                    holder_id: uuid::Uuid::from_bytes(*holder),
                    local: *holder == state.identity.installation_id(),
                    status: if ack.is_some() {
                        "confirmed"
                    } else {
                        "pending"
                    },
                    sequence: ack.map(|ack| ack.sequence),
                    acknowledged_at_unix: ack.map(|ack| ack.time),
                }
            })
            .collect()
    }

    pub(crate) fn snapshot(&self, page: usize) -> PeerRetirements {
        let state = self.state();
        let offset = page.saturating_mul(PAGE_ENTRIES);
        let next = offset.saturating_add(PAGE_ENTRIES);
        PeerRetirements {
            records: state
                .known
                .values()
                .skip(offset)
                .take(PAGE_ENTRIES)
                .cloned()
                .collect(),
            holders: state
                .holders
                .values()
                .chain(state.acks.values())
                .skip(offset)
                .take(PAGE_ENTRIES)
                .cloned()
                .collect(),
            more: state.known.len() > next || state.holders.len() + state.acks.len() > next,
        }
    }

    pub(crate) fn receive(&self, daemon: &Daemon, updates: PeerRetirements) {
        let mut state = self.state();
        for record in updates.records {
            if record
                .verify(state.identity.owner_id(), state.identity.owner_ca_der())
                .is_ok()
            {
                state.apply(daemon, record);
            } else {
                crate::daemon_log!("owner channel retirement record rejected");
            }
        }
        for notice in updates.holders {
            if notice
                .verify(state.identity.owner_id(), state.identity.owner_ca_der())
                .is_ok()
            {
                state.remember_holder(notice, true);
            } else {
                crate::daemon_log!("owner channel retirement holder notice rejected");
            }
        }
        state.acknowledge();
    }

    pub async fn watch(self, daemon: Daemon) -> Result<(), DaemonError> {
        tokio::join!(
            async {
                let mut inbox = tokio::time::interval(Duration::from_secs(2));
                loop {
                    inbox.tick().await;
                    if let Err(error) = self.state().refresh_local(&daemon) {
                        crate::daemon_log!("retirement refresh failed: {error}");
                    }
                    if self.source.is_some() {
                        if let Err(error) = self.scan_inbox(daemon.clone()).await {
                            crate::daemon_log!("retirement inbox scan failed: {error}");
                        }
                    }
                }
            },
            async {
                let Some(forwarder) = daemon.retirement_forwarder() else {
                    return std::future::pending::<()>().await;
                };
                let mut peers = tokio::time::interval(Duration::from_secs(10));
                peers.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    peers.tick().await;
                    forwarder.sync_retirements().await;
                }
            }
        );
        Ok(())
    }
}

impl RetirementState {
    fn refresh_local(&mut self, daemon: &Daemon) -> Result<(), DaemonError> {
        let owner = self.identity.owner_id();
        let journal = retirement::local_directory(&self.installation);
        let local =
            retirement::read_local(&self.installation, owner, self.identity.owner_ca_der())?;
        for record in local.into_values() {
            self.apply(daemon, record);
        }
        for notice in retirement::read_holders(&journal, owner, self.identity.owner_ca_der(), true)?
        {
            self.remember_holder(notice, false);
        }
        let registration = HolderNotice::registration(
            self.identity.installation_id(),
            self.identity.desktop_client_certificate_der(),
        );
        self.remember_holder(registration, true);
        self.acknowledge();
        Ok(())
    }

    fn apply(&mut self, daemon: &Daemon, record: Record) {
        let device = record.device_id();
        if self
            .known
            .get(&device)
            .is_some_and(|prior| prior.sequence() >= record.sequence())
        {
            return;
        }
        // Stop device admission even if only one store can be written. Publish a sequence
        // and sign an acknowledgment only when both copies are durable.
        daemon.block_retired_device(device);
        let journal = retirement::anchor(&retirement::local_directory(&self.installation), &record);
        let floor = retirement::anchor(&retirement::credential_floor(&self.installation), &record);
        if let Err(error) = journal.and(floor) {
            crate::daemon_log!(
                "could not anchor retirement for {}: {error}",
                uuid::Uuid::from_bytes(device)
            );
            return;
        }
        daemon.apply_retirement(&record);
        self.known.insert(device, record);
    }

    fn remember_holder(&mut self, notice: HolderNotice, persist: bool) {
        let holder = notice.holder();
        self.holders
            .entry(holder)
            .or_insert_with(|| notice.roster_entry());
        if let Some(ack) = notice.ack() {
            let key = (holder, ack.device);
            if self
                .acks
                .get(&key)
                .and_then(HolderNotice::ack)
                .is_some_and(|prior| prior.sequence >= ack.sequence)
            {
                return;
            }
            self.acks.insert(key, notice.clone());
        }
        if persist {
            let journal = retirement::local_directory(&self.installation);
            if let Err(error) = notice.publish_if_changed(&journal, self.identity.owner_id()) {
                crate::daemon_log!("could not retain retirement holder notice: {error}");
            }
        }
    }

    fn acknowledge(&mut self) {
        let local = self.identity.installation_id();
        let Some(registration) = self.holders.get(&local).cloned() else {
            return;
        };
        let records = self.known.values().cloned().collect::<Vec<_>>();
        for record in records {
            let key = (local, record.device_id());
            if self
                .acks
                .get(&key)
                .and_then(HolderNotice::ack)
                .is_none_or(|ack| ack.sequence < record.sequence())
            {
                match registration.acknowledge(
                    &record,
                    self.identity.owner_ca_der(),
                    self.identity.installation_key_der(),
                ) {
                    Ok(ack) => self.remember_holder(ack, true),
                    Err(error) => {
                        crate::daemon_log!("could not sign retirement acknowledgment: {error}")
                    }
                }
            }
        }
    }

    fn local_notices(&self) -> Vec<HolderNotice> {
        let local = self.identity.installation_id();
        self.holders
            .get(&local)
            .into_iter()
            .chain(
                self.acks
                    .iter()
                    .filter(|((holder, _), _)| *holder == local)
                    .map(|(_, ack)| ack),
            )
            .cloned()
            .collect()
    }
}

pub(crate) async fn exchange(
    State(daemon): State<Daemon>,
    RoutePath(page): RoutePath<usize>,
    Json(updates): Json<PeerRetirements>,
) -> Result<Json<PeerRetirements>, ApiError> {
    let sync = daemon
        .0
        .retirement_sync
        .get()
        .ok_or_else(|| ApiError::not_found("retirement sync is unavailable"))?;
    sync.receive(&daemon, updates);
    Ok(Json(sync.snapshot(page)))
}
