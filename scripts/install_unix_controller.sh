#!/bin/sh
set -eu

usage() {
    echo "usage: install_unix_controller.sh --controller Keyferry.app [--installation DIRECTORY] [--revoke-device UUID] [--retirement-directory DIRECTORY] [--lan-interface NAME|auto]... [--bluetooth off|auto] --mode Plan|Apply|Verify" >&2
    exit 2
}

controller=
installation=
revoke_device=
retirement_directory=
mode=Plan
lan_interfaces=
lan_arguments=
# Bluetooth is on by default; --bluetooth off makes a controller Wi-Fi/Tailscale-only.
bluetooth=auto
bluetooth_explicit=false
lan_explicit=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --controller) [ "$#" -ge 2 ] || usage; controller=$2; shift 2 ;;
        --installation) [ "$#" -ge 2 ] || usage; installation=$2; shift 2 ;;
        --revoke-device) [ "$#" -ge 2 ] && [ -n "$2" ] || usage; revoke_device=$2; shift 2 ;;
        --retirement-directory) [ "$#" -ge 2 ] && [ -n "$2" ] || usage; retirement_directory=$2; shift 2 ;;
        --lan-interface)
            [ "$#" -ge 2 ] || usage
            lan_explicit=true
            name=$2
            case "$name" in ''|*[!A-Za-z0-9._-]*) usage ;; esac
            case "$name" in [A-Za-z0-9]*) ;; *) usage ;; esac
            case " $lan_interfaces " in
                *" $name "*) echo "LAN interface names must be unique" >&2; exit 2 ;;
            esac
            lan_interfaces="${lan_interfaces}${lan_interfaces:+ }$name"
            lan_arguments="$lan_arguments --lan-interface $name"
            shift 2
            ;;
        --bluetooth)
            [ "$#" -ge 2 ] || usage
            bluetooth_explicit=true
            case "$2" in off|auto) bluetooth=$2 ;; *) usage ;; esac
            shift 2
            ;;
        --mode) [ "$#" -ge 2 ] || usage; mode=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$controller" ] || usage
# Program-only refreshes preserve the existing transport choices unless explicitly changed.
existing_agent="$HOME/Library/LaunchAgents/io.github.smkwray.keyferryd.plist"
if [ -f "$existing_agent" ]; then
    old_lan=
    old_bluetooth=
    old_retirement_directory=
    index=0
    while value=$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:$index" "$existing_agent" 2>/dev/null); do
        index=$((index + 1))
        case "$value" in
            --lan-interface|--bluetooth|--retirement-directory)
                argument=$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:$index" "$existing_agent")
                index=$((index + 1))
                if [ "$value" = --lan-interface ]; then
                    case "$argument" in ''|*[!A-Za-z0-9._-]*) usage ;; esac
                    old_lan="${old_lan}${old_lan:+ }$argument"
                elif [ "$value" = --bluetooth ]; then
                    case "$argument" in off|auto) old_bluetooth=$argument ;; *) usage ;; esac
                else
                    old_retirement_directory=$argument
                fi
                ;;
        esac
    done
    if { [ -z "$installation" ] || [ -n "$revoke_device" ]; } && [ "$lan_explicit" = false ]; then
        [ -n "$old_lan" ] || { echo "installed LAN settings are missing" >&2; exit 1; }
        lan_interfaces=$old_lan
        lan_arguments=
        for name in $lan_interfaces; do lan_arguments="$lan_arguments --lan-interface $name"; done
    fi
    if { [ -z "$installation" ] || [ -n "$revoke_device" ]; } && [ "$bluetooth_explicit" = false ]; then
        [ -n "$old_bluetooth" ] || { echo "installed Bluetooth settings are missing" >&2; exit 1; }
        bluetooth=$old_bluetooth
    fi
    retirement_directory=${retirement_directory:-$old_retirement_directory}
fi
if [ -n "$retirement_directory" ]; then
    case "$retirement_directory" in /*) ;; *) usage ;; esac
    [ -d "$retirement_directory" ] || { echo "retirement directory is unavailable" >&2; exit 1; }
fi
# Default: listen for sticks on every active private home/office network the computer joins.
if [ -z "$lan_interfaces" ]; then
    lan_interfaces=auto
    lan_arguments=" --lan-interface auto"
fi
case " $lan_interfaces " in
    " auto ") ;;
    *" auto "*) echo "LAN interface auto cannot be combined with named interfaces" >&2; exit 2 ;;
esac
case "$mode" in Plan|Apply|Verify) ;; *) usage ;; esac
[ "$(uname -s)" = Darwin ] || {
    echo "this milestone installs only the macOS desktop bundle" >&2
    exit 1
}

source_controller="$controller/Contents/MacOS/keyferry"
source_daemon="$controller/Contents/MacOS/keyferryd"
source_ble_bridge="$controller/Contents/MacOS/keyferry-ble-bridge"
source_pairing="$controller/Contents/MacOS/keyferry-pairing"
source_cli="$controller/Contents/MacOS/keyctl"
installed_app="$HOME/Applications/Keyferry.app"
installed_controller="$installed_app/Contents/MacOS/keyferry"
installed_daemon="$installed_app/Contents/MacOS/keyferryd"
installed_ble_bridge="$installed_app/Contents/MacOS/keyferry-ble-bridge"
installed_pairing="$installed_app/Contents/MacOS/keyferry-pairing"
installed_cli="$installed_app/Contents/MacOS/keyctl"
state_root="$HOME/Library/Application Support/keyferry"
installed_installation="$state_root/installation"
launch_agents="$HOME/Library/LaunchAgents"
launch_agent="$launch_agents/io.github.smkwray.keyferryd.plist"
launch_label=io.github.smkwray.keyferryd
launch_domain="gui/$(id -u)"
log_root="$state_root/logs"
daemon_stdout="$log_root/keyferryd.stdout.log"
daemon_stderr="$log_root/keyferryd.stderr.log"
stage=
transaction_rollback=
launch_agent_backup=
plist_stage=
apply_started=false
new_service_may_have_run=false
credential_commit_attempted=false
generation_before=
apply_succeeded=false
old_app_displaced=false
new_app_published=false
had_installed_app=false
had_launch_agent=false
launch_agent_was_loaded=false
launch_agent_was_disabled=false
launch_agent_disabled_for_update=false

for executable in "$source_controller" "$source_daemon" "$source_ble_bridge" "$source_pairing" "$source_cli"; do
    [ -f "$executable" ] && [ -x "$executable" ] || {
        echo "application bundle is incomplete: $executable" >&2
        exit 1
    }
done
# Without --installation only the programs are installed; the app then authorizes this computer.
if [ -n "$installation" ]; then
    [ -d "$installation" ] && [ ! -L "$installation" ] || {
        echo "installation credentials are missing or linked" >&2
        exit 1
    }
    find "$installation" -type l -print -quit | grep -q . && {
        echo "installation credentials must not contain links" >&2
        exit 1
    }
fi
if [ -n "$revoke_device" ] && [ "$mode" = Plan ]; then
    if [ -n "$installation" ]; then
        "$source_pairing" validate-installation-revocation --existing "$installed_installation" \
            --candidate "$installation" --device "$revoke_device" >/dev/null
    else
        "$source_pairing" plan-installation-revocation --input "$installed_installation" \
            --device "$revoke_device" >/dev/null
    fi
fi

if command -v shasum >/dev/null 2>&1; then
    hash_file() { shasum -a 256 "$1" | awk '{print $1}'; }
else
    echo "shasum is required" >&2
    exit 1
fi

tree_hash() {
    root=$1
    files=$(credential_files "$root" | LC_ALL=C sort)
    [ -n "$files" ] || return 1
    count=$(printf '%s\n' "$files" | wc -l | tr -d ' ')
    [ "$count" -le 64 ] || return 1
    total=$(printf '%s\n' "$files" | while IFS= read -r path; do stat -f '%z' "$path"; done |
        awk '{sum += $1} END {print sum + 0}')
    [ "$total" -le 32768 ] || return 1
    (
        cd "$root"
        credential_files . | LC_ALL=C sort | while IFS= read -r path; do
            shasum -a 256 "$path"
        done
    ) | shasum -a 256 | awk '{print $1}'
}

credential_files() {
    find "$1" -path "$1/.retirement-floor" -prune -o -path "$1/.local-retirement-*" -prune -o -type f -print
}

# launchd unloads a booted-out job asynchronously while the daemon closes its stick sessions.
# Bootstrapping again before the old job is gone fails with "5: Input/output error", so wait
# (bounded, about 10 s) until neither the job nor the installed daemon remains.
stop_installed_service() {
    launchctl bootout "$launch_domain/$launch_label" 2>/dev/null || true
    pkill -TERM -f "$installed_controller" 2>/dev/null || true
    pkill -TERM -f "$installed_daemon" 2>/dev/null || true
    pkill -TERM -f "$installed_ble_bridge" 2>/dev/null || true
    stop_attempts=0
    while [ "$stop_attempts" -lt 50 ] && {
        launchctl print "$launch_domain/$launch_label" >/dev/null 2>&1 ||
            pgrep -f "$installed_daemon" >/dev/null 2>&1
    }; do
        sleep 0.2
        stop_attempts=$((stop_attempts + 1))
    done
    if launchctl print "$launch_domain/$launch_label" >/dev/null 2>&1 ||
       pgrep -f "$installed_daemon" >/dev/null 2>&1; then
        echo "the previous Keyferry service has not stopped" >&2
        return 1
    fi
}

cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    allow_program_rollback=true
    if [ "$new_service_may_have_run" = true ] || [ -e "$installed_installation/.retirement-floor" ] ||
       [ -n "$(find "$state_root/device-retirements" -name '*.retirement.json' -type f -print -quit 2>/dev/null)" ] ||
       [ -n "$(find "$installed_installation" -maxdepth 1 -name '.local-retirement-*' -print -quit 2>/dev/null)" ]; then
        allow_program_rollback=false
    fi
    if [ "$credential_commit_attempted" = true ] && [ -d "$installed_installation" ]; then
        # Keep the programs that understand the committed generation.
        if ! active=$("$installed_pairing" installation-generation --input "$installed_installation") ||
           [ "$active" != "$generation_before" ]; then
            allow_program_rollback=false
        fi
    fi
    if [ "$apply_started" = true ] && [ "$apply_succeeded" != true ] &&
       [ "$allow_program_rollback" = true ]; then
        stop_installed_service
        [ "$installed_app" = "$HOME/Applications/Keyferry.app" ] || exit 90
        if [ "$new_app_published" = true ]; then
            rm -rf -- "$installed_app"
        fi
        if [ "$old_app_displaced" = true ] && [ -d "$transaction_rollback" ]; then
            mv -- "$transaction_rollback" "$installed_app"
        fi
        if [ "$had_launch_agent" = true ] && [ -f "$launch_agent_backup" ]; then
            install -m 600 "$launch_agent_backup" "$launch_agent"
        else
            rm -f -- "$launch_agent"
        fi
        if [ "$launch_agent_disabled_for_update" = true ] && [ "$launch_agent_was_disabled" = false ]; then
            launchctl enable "$launch_domain/$launch_label"
        fi
        if [ "$launch_agent_was_loaded" = true ] && [ -f "$launch_agent" ]; then
            if ! launchctl bootstrap "$launch_domain" "$launch_agent" 2>/dev/null; then
                echo "rollback failed to restore the previous Keyferry launch agent" >&2
                status=91
            fi
        fi
    fi
    if [ -n "$plist_stage" ] && [ -f "$plist_stage" ]; then
        case "$plist_stage" in "$state_root"/.keyferryd.plist.*) rm -f -- "$plist_stage" ;; *) exit 90 ;; esac
    fi
    if [ -n "$stage" ] && [ -d "$stage" ]; then
        case "$stage" in "$install_parent"/.keyferry-install.*) rm -rf -- "$stage" ;; *) exit 90 ;; esac
    fi
    if [ -n "$transaction_rollback" ] && [ -d "$transaction_rollback" ]; then
        case "$transaction_rollback" in "$install_parent"/.Keyferry.app.rollback.*) rm -rf -- "$transaction_rollback" ;; *) exit 90 ;; esac
    fi
    exit "$status"
}

trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

installation_hash='authorize this computer in the Keyferry app'
[ ! -d "$installed_installation" ] || installation_hash='existing credentials unchanged'
if [ -n "$installation" ] && [ "$mode" != Apply ]; then
    "$source_pairing" validate-installation --input "$installation" >/dev/null
    source_generation=$("$source_pairing" installation-generation --input "$installation")
    installation_hash=$(tree_hash "$source_generation")
fi
controller_hash=$(hash_file "$source_controller")
daemon_hash=$(hash_file "$source_daemon")
ble_bridge_hash=$(hash_file "$source_ble_bridge")
pairing_hash=$(hash_file "$source_pairing")
cli_hash=$(hash_file "$source_cli")

if [ "$mode" = Plan ]; then
    printf '%s\n' \
        'role=desktop-and-nearby-gateway' \
        'platform=macos' \
        "controller=$installed_controller" \
        "controller_sha256=$controller_hash" \
        "daemon=$installed_daemon" \
        "daemon_sha256=$daemon_hash" \
        "ble_bridge=$installed_ble_bridge" \
        "ble_bridge_sha256=$ble_bridge_hash" \
        "pairing_helper=$installed_pairing" \
        "pairing_helper_sha256=$pairing_hash" \
        "agent_cli=$installed_cli" \
        "agent_cli_sha256=$cli_hash" \
        "installation=$installed_installation" \
        "installation_tree_sha256=$installation_hash" \
        "lan_interfaces=${lan_interfaces:-none}" \
        "bluetooth=$bluetooth" \
        "retirement_directory=$retirement_directory" \
        "launch_agent=$launch_agent" \
        'daemon_runs=at-user-login-independent-of-desktop-app'
    exit 0
fi

[ ! -L "$installed_app" ] || {
    echo "refusing to replace a linked application" >&2
    exit 1
}
[ ! -L "$installed_installation" ] || {
    echo "installed identity must not be linked" >&2
    exit 1
}
lsof_command=$(command -v lsof || true)
[ -n "$lsof_command" ] || {
    echo "lsof is required to verify daemon listener ownership" >&2
    exit 1
}

if [ "$mode" = Apply ]; then
    install_parent="$HOME/Applications"
    rollback="$install_parent/.Keyferry.app.previous"
    [ "$installed_app" = "$HOME/Applications/Keyferry.app" ] || exit 90
    [ "$rollback" = "$HOME/Applications/.Keyferry.app.previous" ] || exit 90
    mkdir -p "$install_parent" "$state_root" "$launch_agents" "$log_root"
    chmod 700 "$state_root"
    chmod 700 "$log_root"
    if [ "${KEYFERRY_INSTALL_LOCK_PID:-}" != "$$" ]; then
        set -- --controller "$controller" --bluetooth "$bluetooth" --mode Apply
        for name in $lan_interfaces; do set -- "$@" --lan-interface "$name"; done
        [ -z "$installation" ] || set -- "$@" --installation "$installation"
        [ -z "$revoke_device" ] || set -- "$@" --revoke-device "$revoke_device"
        [ -z "$retirement_directory" ] || set -- "$@" --retirement-directory "$retirement_directory"
        exec "$source_pairing" with-install-lock "$state_root/.install-file.lock" /bin/sh "$0" "$@"
    fi
    if [ -d "$installed_installation" ]; then
        generation_before=$("$source_pairing" installation-generation --input "$installed_installation")
    else
        for interrupted in "$state_root"/.installation.previous.*; do
            if [ -e "$interrupted" ]; then
                echo "a previous installer left an incomplete credential update; recover it offline" >&2
                exit 1
            fi
        done
    fi

    stage=$(mktemp -d "$install_parent/.keyferry-install.XXXXXX")
    ditto "$controller" "$stage/Keyferry.app"
    codesign --verify --deep --strict "$stage/Keyferry.app"
    [ "$(hash_file "$stage/Keyferry.app/Contents/MacOS/keyferry")" = "$controller_hash" ]
    [ "$(hash_file "$stage/Keyferry.app/Contents/MacOS/keyferryd")" = "$daemon_hash" ]
    [ "$(hash_file "$stage/Keyferry.app/Contents/MacOS/keyferry-ble-bridge")" = "$ble_bridge_hash" ]
    [ "$(hash_file "$stage/Keyferry.app/Contents/MacOS/keyferry-pairing")" = "$pairing_hash" ]
    [ "$(hash_file "$stage/Keyferry.app/Contents/MacOS/keyctl")" = "$cli_hash" ]

    had_installed_app=false
    had_launch_agent=false
    launch_agent_was_loaded=false
    [ -d "$installed_app" ] && had_installed_app=true
    if [ -f "$launch_agent" ]; then
        had_launch_agent=true
        launch_agent_backup="$stage/launch-agent.previous.plist"
        cp -p -- "$launch_agent" "$launch_agent_backup"
    fi
    if launchctl print "$launch_domain/$launch_label" >/dev/null 2>&1; then
        launch_agent_was_loaded=true
    fi
    if launchctl print-disabled "$launch_domain" |
        awk -v label="\"$launch_label\"" '$1 == label && ($3 == "disabled" || $3 == "true") {found = 1}
                  END {exit !found}'; then
        launch_agent_was_disabled=true
    fi
    if [ "$launch_agent_was_loaded" = true ] && [ "$had_launch_agent" != true ]; then
        echo "the existing loaded Keyferry launch agent has no restorable plist" >&2
        exit 1
    fi
    transaction_rollback="$install_parent/.Keyferry.app.rollback.$$"
    [ ! -e "$transaction_rollback" ] || {
        echo "temporary application rollback path already exists" >&2
        exit 1
    }
    apply_started=true

    # Prevent another local client from starting the previous service before commit.
    launchctl disable "$launch_domain/$launch_label"
    launch_agent_disabled_for_update=true
    stop_installed_service
    if [ -d "$installed_app" ]; then
        mv -- "$installed_app" "$transaction_rollback"
        old_app_displaced=true
    fi
    mv -- "$stage/Keyferry.app" "$installed_app"
    new_app_published=true

    plist_stage="$state_root/.keyferryd.plist.$$"
    plutil -create xml1 "$plist_stage"
    plutil -insert Label -string "$launch_label" "$plist_stage"
    plutil -insert ProgramArguments -json '[]' "$plist_stage"
    /usr/libexec/PlistBuddy -c "Add :ProgramArguments:0 string $installed_daemon" "$plist_stage"
    /usr/libexec/PlistBuddy -c 'Add :ProgramArguments:1 string --installation' "$plist_stage"
    /usr/libexec/PlistBuddy -c "Add :ProgramArguments:2 string $installed_installation" "$plist_stage"
    argument_index=3
    for name in $lan_interfaces; do
        /usr/libexec/PlistBuddy -c "Add :ProgramArguments:$argument_index string --lan-interface" "$plist_stage"
        argument_index=$((argument_index + 1))
        /usr/libexec/PlistBuddy -c "Add :ProgramArguments:$argument_index string $name" "$plist_stage"
        argument_index=$((argument_index + 1))
    done
    /usr/libexec/PlistBuddy -c "Add :ProgramArguments:$argument_index string --bluetooth" "$plist_stage"
    argument_index=$((argument_index + 1))
    /usr/libexec/PlistBuddy -c "Add :ProgramArguments:$argument_index string $bluetooth" "$plist_stage"
    if [ -n "$retirement_directory" ]; then
        argument_index=$((argument_index + 1))
        plutil -insert "ProgramArguments.$argument_index" -string --retirement-directory "$plist_stage"
        argument_index=$((argument_index + 1))
        plutil -insert "ProgramArguments.$argument_index" -string "$retirement_directory" "$plist_stage"
    fi
    # CoreBluetooth/TCC requires the logged-in user session: use a LaunchAgent, not a
    # system LaunchDaemon. The daemon owns its BLE helper; closing the UI changes neither.
    plutil -insert RunAtLoad -bool true "$plist_stage"
    plutil -insert KeepAlive -bool true "$plist_stage"
    plutil -insert ProcessType -string Interactive "$plist_stage"
    plutil -insert ThrottleInterval -integer 5 "$plist_stage"
    plutil -insert StandardOutPath -string "$daemon_stdout" "$plist_stage"
    plutil -insert StandardErrorPath -string "$daemon_stderr" "$plist_stage"
    plutil -lint "$plist_stage"
    install -m 600 "$plist_stage" "$launch_agent"
    rm -f -- "$plist_stage"
    plist_stage=
    if [ -n "$installation" ] || [ -n "$revoke_device" ]; then
        set -- apply-installation-update --existing "$installed_installation"
        [ -z "$installation" ] || set -- "$@" --candidate "$installation"
        [ -z "$revoke_device" ] || set -- "$@" --device "$revoke_device"
        credential_commit_attempted=true
        "$installed_pairing" "$@"
    fi
    new_service_may_have_run=true
    launchctl enable "$launch_domain/$launch_label"
    launchctl bootstrap "$launch_domain" "$launch_agent"
fi

codesign --verify --deep --strict "$installed_app"
[ "$(hash_file "$installed_controller")" = "$controller_hash" ] || exit 1
[ "$(hash_file "$installed_daemon")" = "$daemon_hash" ] || exit 1
[ "$(hash_file "$installed_ble_bridge")" = "$ble_bridge_hash" ] || exit 1
[ "$(hash_file "$installed_pairing")" = "$pairing_hash" ] || exit 1
[ "$(hash_file "$installed_cli")" = "$cli_hash" ] || exit 1
if [ "$mode" = Verify ] && [ -n "$installation" ]; then
    installed_generation=$("$installed_pairing" installation-generation --input "$installed_installation")
    [ "$(tree_hash "$installed_generation")" = "$installation_hash" ] || {
        echo "installed identity does not match the requested installation credentials" >&2
        exit 1
    }
fi
if [ -n "$revoke_device" ]; then
    "$installed_pairing" verify-installation-revoked --input "$installed_installation" --device "$revoke_device"
fi
# An empty installation still serves local retirement status.
authorized=false
has_installation=false
if [ -d "$installed_installation" ]; then
    installation_status=$("$installed_pairing" installation-status --input "$installed_installation")
    [ "$installation_status" != ready ] || authorized=true
    has_installation=true
fi
plutil -lint "$launch_agent" >/dev/null
expected_command="$installed_daemon --installation $installed_installation$lan_arguments --bluetooth $bluetooth"
[ -z "$retirement_directory" ] || expected_command="$expected_command --retirement-directory $retirement_directory"
[ "$(plutil -extract StandardOutPath raw "$launch_agent")" = "$daemon_stdout" ] || exit 1
[ "$(plutil -extract StandardErrorPath raw "$launch_agent")" = "$daemon_stderr" ] || exit 1
[ "$(plutil -extract RunAtLoad raw "$launch_agent")" = true ] &&
[ "$(plutil -extract KeepAlive raw "$launch_agent")" = true ] &&
[ "$(plutil -extract ThrottleInterval raw "$launch_agent")" = 5 ] || {
    echo "the launch agent must run at login and stay alive independently of the UI" >&2
    exit 1
}
# Apply/Verify starts a stopped controller and leaves the independently supervised service running.
launch_state=$(launchctl print "$launch_domain/$launch_label" 2>/dev/null) || {
    echo "the Keyferry launch agent is not loaded" >&2
    exit 1
}
if ! printf '%s\n' "$launch_state" | awk '$1 == "pid" && $2 == "=" {found = 1} END {exit !found}'; then
    launchctl kickstart "$launch_domain/$launch_label"
fi

attempts=0
daemon_ready=false
while [ "$attempts" -lt 40 ]; do
    launch_state=$(launchctl print "$launch_domain/$launch_label" 2>/dev/null || true)
    daemon_pid=$(printf '%s\n' "$launch_state" | awk '$1 == "pid" && $2 == "=" {print $3; exit}')
    case "$daemon_pid" in ''|*[!0-9]*) daemon_pid= ;; esac
    if [ -n "$daemon_pid" ]; then
        daemon_command=$(ps -ww -p "$daemon_pid" -o command= 2>/dev/null || true)
        if [ "$daemon_command" = "$expected_command" ] && {
            [ "$has_installation" = false ] ||
            "$lsof_command" -nP -a -p "$daemon_pid" -iTCP:8042 -sTCP:LISTEN 2>/dev/null |
                grep -q '127\.0\.0\.1:8042 (LISTEN)'
        }; then
            daemon_ready=true
            break
        fi
    fi
    sleep 0.25
    attempts=$((attempts + 1))
done
[ "$daemon_ready" = true ] || {
    echo "the installed launch agent did not run the requested daemon on its loopback listener" >&2
    exit 1
}
if [ -n "$revoke_device" ]; then
    "$installed_cli" verify-retirement "$revoke_device"
fi
if [ "$has_installation" = true ] && [ "$authorized" = false ] &&
   "$lsof_command" -nP -a -p "$daemon_pid" -iTCP -sTCP:LISTEN 2>/dev/null |
   awk '/\(LISTEN\)/ && !/127\.0\.0\.1:8042 \(LISTEN\)/ {found = 1} END {exit !found}'; then
    echo "an installation without device grants still has a device or remote listener" >&2
    exit 1
fi
[ "$authorized" = true ] || lan_interfaces=
for name in $lan_interfaces; do
    if [ "$name" = auto ]; then
        "$lsof_command" -nP -a -p "$daemon_pid" -iTCP:7443 -sTCP:LISTEN 2>/dev/null |
            grep -Eq 'TCP (10|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9.]+:7443 \(LISTEN\)' || {
                echo "automatic LAN selection opened no private-network device listener" >&2
                exit 1
            }
        continue
    fi
    interface_address=$(ipconfig getifaddr "$name" 2>/dev/null || true)
    [ -n "$interface_address" ] || {
        echo "selected LAN interface is not active: $name" >&2
        exit 1
    }
    "$lsof_command" -nP -a -p "$daemon_pid" -iTCP:7443 -sTCP:LISTEN 2>/dev/null |
        grep -Fq "TCP $interface_address:7443 (LISTEN)" || {
            echo "selected LAN interface did not open its exact device listener: $name" >&2
            exit 1
        }
done

tailscale_command=
for candidate in tailscale \
    /Applications/Tailscale.app/Contents/MacOS/Tailscale \
    /usr/local/bin/tailscale \
    /opt/homebrew/bin/tailscale; do
    if command -v "$candidate" >/dev/null 2>&1; then
        tailscale_command=$(command -v "$candidate")
        break
    fi
done
if [ "$authorized" = true ] && [ -n "$tailscale_command" ]; then
    tailnet_addresses=$($tailscale_command ip -4 2>/dev/null || true)
    if [ -n "$tailnet_addresses" ]; then
        tailnet_count=$(printf '%s\n' "$tailnet_addresses" | awk '/^100\./ {count++} END {print count + 0}')
        [ "$tailnet_count" -eq 1 ] || {
            echo "Tailscale is running without one unambiguous local IPv4 address" >&2
            exit 1
        }
        tailnet_address=$(printf '%s\n' "$tailnet_addresses" | awk '/^100\./ {print; exit}')
        attempts=0
        tailnet_ready=false
        while [ "$attempts" -lt 40 ]; do
            probe_ready=false
            control_ready=false
            "$lsof_command" -nP -a -p "$daemon_pid" -iTCP:18043 -sTCP:LISTEN 2>/dev/null |
                grep -Fq "TCP $tailnet_address:18043 (LISTEN)" && probe_ready=true
            "$lsof_command" -nP -a -p "$daemon_pid" -iTCP:18044 -sTCP:LISTEN 2>/dev/null |
                grep -Fq "TCP $tailnet_address:18044 (LISTEN)" && control_ready=true
            if [ "$probe_ready" = true ] && [ "$control_ready" = true ]; then
                tailnet_ready=true
                break
            fi
            sleep 0.25
            attempts=$((attempts + 1))
        done
        [ "$tailnet_ready" = true ] || {
            echo "the installed daemon did not open both owner-authenticated Tailscale listeners" >&2
            exit 1
        }
    fi
fi

if [ "$mode" = Apply ]; then
    if [ "$had_installed_app" = true ] && [ -d "$transaction_rollback" ]; then
        [ "$rollback" = "$HOME/Applications/.Keyferry.app.previous" ] || exit 90
        rm -rf -- "$rollback"
        mv -- "$transaction_rollback" "$rollback"
    fi
    apply_succeeded=true
fi

echo "Verification OK: Keyferry is installed as a controller and nearby gateway; its service is running independently of the desktop app and starts at user login."
