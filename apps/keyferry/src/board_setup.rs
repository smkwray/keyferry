//! The app's side of setting up a new board: one helper process, its progress, and the service.
use crate::{
    adopt_local_daemon_if_unavailable, provisioning,
    service::{self, ServiceOutcome},
    ui, SharedApiClient,
};
use keyferry::api::ApiClient;
use serde::{Deserialize, Serialize};
use slint::ComponentHandle;
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_ERROR_BYTES: u64 = 4096;
const RESTART_WAIT: Duration = Duration::from_secs(600);
const SERVICE_WAIT: Duration = Duration::from_secs(30);
const IDLE_LOOKS: u32 = 5;

#[derive(Debug, Deserialize, PartialEq)]
#[serde(tag = "event", rename_all = "kebab-case")]
enum Event {
    PlugIn {},
    HoldBoot {},
    SeveralBoards {},
    Found {
        name: String,
    },
    AlreadyKeyferry {
        port: String,
        mac: String,
    },
    Writing {
        percent: u8,
    },
    Replug {},
    Done {
        device_id: String,
        restart_service: bool,
    },
}

impl Event {
    fn message(&self) -> String {
        match self {
            Self::PlugIn {} => "Plug the board into this computer now. If it is already plugged in, unplug it and plug it back in.".to_owned(),
            Self::HoldBoot {} => "The board didn't answer. Unplug it, then hold its BOOT button while you plug it back in.".to_owned(),
            Self::SeveralBoards {} => "More than one new board is connected. Leave only the one you want to set up.".to_owned(),
            Self::Found { name } => format!("Found {name}."),
            Self::AlreadyKeyferry { .. } => "This board already runs Keyferry. Setting it up again gives it a new identity, so computers that control it now lose access.".to_owned(),
            Self::Writing { percent } => format!("Installing Keyferry… {percent}%. Keep the board plugged in."),
            Self::Replug {} => "Installed. Unplug the board to restart it.".to_owned(),
            Self::Done { .. } => "Your board is ready. Plug it into the computer you want to control; it connects here by itself.".to_owned(),
        }
    }
}

#[derive(Serialize)]
struct Request<'a> {
    password: &'a str,
    wifi: Option<Network<'a>>,
}

#[derive(Serialize)]
struct Network<'a> {
    ssid: &'a str,
    password: &'a str,
}

/// What the owner entered. The helper reads it on stdin, never as arguments.
fn request(password: &str, ssid: &str, wifi_password: &str) -> Zeroizing<Vec<u8>> {
    let wifi = (!ssid.is_empty()).then_some(Network {
        ssid,
        password: wifi_password,
    });
    // Large enough that writing it never moves the secrets to a new allocation.
    let mut input = Zeroizing::new(Vec::with_capacity(8192));
    serde_json::to_writer(&mut *input, &Request { password, wifi })
        .expect("strings always serialize");
    input
}

/// A board that already runs Keyferry, as the helper named it.
struct Existing {
    port: String,
    mac: String,
}

fn arguments(owner_kit: &Path, installation: &Path, replace: Option<&Existing>) -> Vec<PathBuf> {
    let mut arguments = vec![
        "setup-board".into(),
        "--owner-kit".into(),
        owner_kit.to_owned(),
        "--installation".into(),
        installation.to_owned(),
    ];
    if let Some(Existing { port, mac }) = replace {
        arguments.extend(["--replace".into(), mac.into(), "--port".into(), port.into()]);
    }
    arguments
}

/// The helper process, and whether the owner has cancelled, which may come before it has started.
#[derive(Default)]
struct Helper {
    child: Option<Child>,
    cancelled: bool,
    /// It has found its board and is about to write, which must not be cut short.
    writing: bool,
}

type RunningHelper = Arc<Mutex<Helper>>;

impl Helper {
    fn cancel(&mut self) {
        if self.writing {
            return;
        }
        self.cancelled = true;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run_helper(
    arguments: &[PathBuf],
    input: &[u8],
    running: &RunningHelper,
    mut on_event: impl FnMut(&Event),
) -> Result<(), String> {
    const STOPPED: &str = "Board setup stopped unexpectedly. Start it again to continue.";
    let mut child = keyferry_core::process::command(provisioning::helper_path()?)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "Could not start Keyferry's setup helper.".to_owned())?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    {
        // The helper does nothing before it has read its request, so this is early enough.
        let mut helper = running.lock().expect("board setup lock");
        helper.child = Some(child);
        if helper.cancelled {
            helper.cancel();
            return Err(String::new());
        }
    }
    // A helper that refuses early closes its input; its message says why.
    let _ = stdin.write_all(input);
    drop(stdin);
    for line in BufReader::new(stdout).lines() {
        let Ok(line) = line else { break };
        if let Ok(event) = serde_json::from_str(&line) {
            if matches!(event, Event::Found { .. }) {
                running.lock().expect("board setup lock").writing = true;
            }
            on_event(&event);
        }
    }
    let mut message = String::new();
    let _ = stderr.take(MAX_ERROR_BYTES).read_to_string(&mut message);
    let child = running.lock().expect("board setup lock").child.take();
    // Cancelling takes the process away and leaves nothing to report.
    let Some(mut child) = child else {
        return Err(String::new());
    };
    if child.wait().is_ok_and(|status| status.success()) {
        return Ok(());
    }
    let message = message.trim().trim_start_matches("keyferry helper error: ");
    Err(if message.is_empty() {
        STOPPED.to_owned()
    } else {
        let mut letters = message.chars();
        let first = letters.next().expect("nonempty message").to_uppercase();
        format!("{first}{}.", letters.as_str())
    })
}

/// Restarts the background service once nothing is being typed, so it learns about a new board,
/// and checks that it did.
fn restart_service_when_idle(device_id: &str) -> Result<(), String> {
    const RESTART: &str = "Restart this computer to use the new board.";
    let devices = || {
        ApiClient::from_environment()
            .and_then(|client| client.devices())
            .ok()
    };
    let deadline = Instant::now() + RESTART_WAIT;
    let mut silent_since = None;
    // Long text goes out in parts, with short gaps that look idle.
    let mut idle_looks = 0;
    let answering = loop {
        let busy = devices().map(|all| {
            all.iter().any(|device| {
                device.active_command_id.is_some() || device.maintenance || device.armed
            })
        });
        idle_looks = if busy == Some(false) {
            idle_looks + 1
        } else {
            0
        };
        match busy {
            Some(false) if idle_looks == IDLE_LOOKS => break true,
            Some(_) => silent_since = None,
            // No answer is not proof that nothing is being typed, so such a service is not stopped.
            None if silent_since.get_or_insert_with(Instant::now).elapsed() > SERVICE_WAIT => {
                break false;
            }
            None => {}
        }
        if Instant::now() >= deadline {
            return Err(format!("Keyferry is still busy. {RESTART}"));
        }
        thread::sleep(Duration::from_secs(1));
    };
    let run: &mut service::Runner<'_> = &mut service::run_command;
    let manager = service::ServiceManager::for_this_computer(run)?;
    if answering {
        match manager.stop(run) {
            ServiceOutcome::Stopped | ServiceOutcome::NotRunning => {}
            _ => return Err(RESTART.to_owned()),
        }
    }
    if manager.start(run) != ServiceOutcome::Started {
        return Err(RESTART.to_owned());
    }
    let deadline = Instant::now() + SERVICE_WAIT;
    while !devices().is_some_and(|all| all.iter().any(|device| same_device(&device.id, device_id)))
    {
        if Instant::now() >= deadline {
            return Err(RESTART.to_owned());
        }
        thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}

fn same_device(left: &str, right: &str) -> bool {
    left.replace('-', "")
        .eq_ignore_ascii_case(&right.replace('-', ""))
}

pub fn install(window: &ui::MainWindow, client: SharedApiClient) {
    let running: RunningHelper = Arc::default();
    // A board that already runs Keyferry, while the owner decides whether to replace it.
    let replaceable = Arc::new(Mutex::new(None::<Existing>));
    // The helper is built with the same setting and carries the firmware itself.
    let firmware = option_env!("KEYFERRY_BOARD_FIRMWARE").unwrap_or_default();
    window.set_board_setup(!firmware.is_empty());
    window.on_owner_kit_exists(|path| Path::new(path.trim()).is_file());

    let weak = window.as_weak();
    let cancel_running = Arc::clone(&running);
    let cancel_replaceable = Arc::clone(&replaceable);
    window.on_cancel_board_setup(move || {
        let Some(window) = weak.upgrade() else { return };
        if window.get_setup_can_cancel() {
            cancel_running.lock().expect("board setup lock").cancel();
        }
        cancel_replaceable.lock().expect("board setup lock").take();
        window.set_setup_confirm_replace(false);
        window.set_setup_status("".into());
    });

    let weak = window.as_weak();
    window.on_set_up_board(move |replace| {
        let Some(window) = weak.upgrade() else { return };
        if window.get_setup_busy() {
            return;
        }
        let existing = replaceable.lock().expect("board setup lock").take();
        if replace && existing.is_none() {
            window.set_setup_confirm_replace(false);
            return;
        }
        let chosen = window.get_owner_kit_path().trim().to_owned();
        let owner_kit = if chosen.is_empty() {
            provisioning::new_owner_kit_path()
        } else {
            PathBuf::from(chosen)
        };
        let input = request(
            &window.get_setup_password(),
            &window.get_setup_wifi_ssid(),
            &window.get_setup_wifi_password(),
        );
        let arguments = arguments(
            &owner_kit,
            &keyferry::api::default_installation_path(),
            existing.as_ref().filter(|_| replace),
        );
        *running.lock().expect("board setup lock") = Helper::default();
        window.set_setup_busy(true);
        window.set_setup_can_cancel(true);
        window.set_setup_confirm_replace(false);
        window.set_setup_failed(false);
        window.set_setup_percent(-1);
        window.set_setup_status("Getting ready…".into());
        let weak = weak.clone();
        let running = Arc::clone(&running);
        let replaceable = Arc::clone(&replaceable);
        let client = Arc::clone(&client);
        thread::spawn(move || {
            let mut existing = false;
            let mut restart = None;
            let mut installed = false;
            let mut result = run_helper(&arguments, &input, &running, |event| {
                installed |= matches!(event, Event::Done { .. });
                match event {
                    Event::AlreadyKeyferry { port, mac } => {
                        existing = true;
                        *replaceable.lock().expect("board setup lock") = Some(Existing {
                            port: port.clone(),
                            mac: mac.clone(),
                        });
                    }
                    Event::Done {
                        device_id,
                        restart_service: true,
                    } => restart = Some(device_id.clone()),
                    _ => {}
                }
                let message = event.message();
                let percent = match event {
                    Event::Writing { percent } => i32::from(*percent),
                    _ => -1,
                };
                // A board being written must not be interrupted.
                let waiting = matches!(
                    event,
                    Event::PlugIn {} | Event::HoldBoot {} | Event::SeveralBoards {}
                );
                let _ = weak.upgrade_in_event_loop(move |window| {
                    window.set_setup_status(message.into());
                    window.set_setup_percent(percent);
                    window.set_setup_can_cancel(waiting);
                });
            });
            if let (Ok(()), Some(device_id)) = (&result, restart) {
                result = restart_service_when_idle(&device_id)
                    .map_err(|error| format!("Your board is ready. {error}"));
            }
            let _ = weak.upgrade_in_event_loop(move |window| {
                window.set_setup_busy(false);
                window.set_setup_can_cancel(false);
                window.set_setup_percent(-1);
                if installed {
                    // Setup changed the saved list, so a copy loaded before is out of date.
                    window.set_wifi_policy_loaded(false);
                    window.set_wifi_policy_dirty(false);
                }
                match result {
                    Ok(()) => {
                        window.set_setup_password("".into());
                        window.set_setup_wifi_ssid("".into());
                        window.set_setup_wifi_password("".into());
                        // Clearing the path first makes the form notice a kit that is new on disk.
                        window.set_owner_kit_path("".into());
                        window.set_owner_kit_path(owner_kit.to_string_lossy().as_ref().into());
                        window.set_wifi_policy_path(
                            provisioning::default_wifi_policy_path(&owner_kit).into(),
                        );
                        window.set_computer_authorized(true);
                        adopt_local_daemon_if_unavailable(&window, &client);
                        crate::refresh_when_local_daemon_starts(window.as_weak());
                    }
                    Err(_) if existing => window.set_setup_confirm_replace(true),
                    Err(error) => {
                        window.set_setup_failed(!error.is_empty());
                        window.set_setup_status(error.into());
                    }
                }
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_helper_event_is_understood() {
        for (line, expected) in [
            (
                r#"{"event":"plug-in","already_connected":1}"#,
                Event::PlugIn {},
            ),
            (r#"{"event":"hold-boot"}"#, Event::HoldBoot {}),
            (r#"{"event":"several-boards"}"#, Event::SeveralBoards {}),
            (
                r#"{"event":"found","board":"b","name":"Example Board","version":"1","port":"P"}"#,
                Event::Found {
                    name: "Example Board".to_owned(),
                },
            ),
            (
                r#"{"event":"already-keyferry","port":"P","mac":"M"}"#,
                Event::AlreadyKeyferry {
                    port: "P".to_owned(),
                    mac: "M".to_owned(),
                },
            ),
            (
                r#"{"event":"writing","percent":40}"#,
                Event::Writing { percent: 40 },
            ),
            (r#"{"event":"replug"}"#, Event::Replug {}),
            (
                r#"{"event":"done","device_id":"d","restart_service":true}"#,
                Event::Done {
                    device_id: "d".to_owned(),
                    restart_service: true,
                },
            ),
        ] {
            assert_eq!(serde_json::from_str::<Event>(line).unwrap(), expected);
            assert!(!expected.message().is_empty());
        }
    }

    #[test]
    fn secrets_reach_the_helper_only_on_stdin() {
        let input = request("owner-secret", "net \"5\"", "wifi-secret");
        let value: serde_json::Value = serde_json::from_slice(&input).unwrap();
        assert_eq!(value["password"], "owner-secret");
        assert_eq!(value["wifi"]["ssid"], "net \"5\"");
        let without: serde_json::Value =
            serde_json::from_slice(&request("owner-secret", "", "")).unwrap();
        assert!(without["wifi"].is_null());
        let line = |replace: Option<&Existing>| {
            arguments(Path::new("K"), Path::new("I"), replace)
                .iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(line(None), "setup-board --owner-kit K --installation I");
        assert_eq!(
            line(Some(&Existing {
                port: "P".to_owned(),
                mac: "M".to_owned()
            })),
            "setup-board --owner-kit K --installation I --replace M --port P"
        );
    }

    #[test]
    fn cancelling_before_the_helper_starts_still_stops_it() {
        let mut helper = Helper::default();
        helper.cancel();
        assert!(helper.cancelled);
        let mut writing = Helper {
            writing: true,
            ..Helper::default()
        };
        writing.cancel();
        assert!(!writing.cancelled);
        assert!(same_device(
            "00112233-4455-6677-8899-AABBCCDDEEFF",
            "00112233445566778899aabbccddeeff"
        ));
    }
}
