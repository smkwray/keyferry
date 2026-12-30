//! Embeds the board firmware package named by `KEYFERRY_BOARD_FIRMWARE`, when there is one.
use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=KEYFERRY_BOARD_FIRMWARE");
    let mut source = String::from("&[\n");
    if let Some(package) = env::var_os("KEYFERRY_BOARD_FIRMWARE").filter(|value| !value.is_empty())
    {
        let package = fs::canonicalize(package).expect("KEYFERRY_BOARD_FIRMWARE is not a folder");
        assert!(
            package.join("manifest.json").is_file(),
            "KEYFERRY_BOARD_FIRMWARE has no manifest.json"
        );
        println!("cargo:rerun-if-changed={}", package.display());
        embed(&package, "", &mut source);
    }
    source.push(']');
    let output = env::var_os("OUT_DIR").expect("cargo sets OUT_DIR");
    fs::write(Path::new(&output).join("board_firmware.rs"), source).expect("write build output");
}

fn embed(directory: &Path, prefix: &str, source: &mut String) {
    let mut entries = fs::read_dir(directory)
        .expect("read board firmware")
        .map(|entry| entry.expect("read board firmware").path())
        .collect::<Vec<_>>();
    entries.sort();
    for path in entries {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("plain file names");
        let name = format!("{prefix}{name}");
        if path.is_dir() {
            embed(&path, &format!("{name}/"), source);
        } else {
            source.push_str(&format!("({name:?}, include_bytes!({path:?})),\n"));
        }
    }
}
