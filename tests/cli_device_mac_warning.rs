//! `warden device add` and `set` warn on stderr when a write leaves a device
//! with an address and no MAC under `enforce_device_mac`. The write lands
//! either way. The config names a socket that does not exist, so a write's
//! reload reaches no daemon.

use std::path::Path;
use std::process::{Command, Stdio};

const WARNING: &str = "no `mac` set, so `enforce_device_mac` ignores this device's profile, \
                       groups, schedules and `unfiltered`.";

fn tree(server: &str, devices: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        format!(
            "schema_version = 5\n\n[server]\ndefault_profile = \"default\"\n{server}\n\
             [socket]\npath = \"absent.sock\"\n\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\n\
             [profiles.default]\ndisplay_name = \"Default\"\n\n{devices}"
        ),
    )
    .unwrap();
    dir
}

/// Runs one write, requires exit 0, and returns its stderr.
fn stderr_of(root: &Path, args: &[&str]) -> String {
    let run = Command::new(env!("CARGO_BIN_EXE_warden"))
        .arg("--config")
        .arg(root.join("config.toml"))
        .arg("--pid-file")
        .arg(root.join("warden.pid"))
        .args(args)
        .current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&run.stderr).into_owned();
    assert!(run.status.success(), "{args:?}: {stderr}");
    stderr
}

fn warned(stderr: &str, id: &str) -> bool {
    let start = format!("warning: device \"{id}\": {WARNING}");
    stderr.lines().any(|line| line.starts_with(&start))
}

#[test]
fn add_warns_only_when_the_device_has_no_mac() {
    let dir = tree("", "");
    let root = dir.path();
    let stderr = stderr_of(root, &["device", "add", "tv", "--ip", "192.0.2.10"]);
    assert!(warned(&stderr, "tv"), "{stderr}");
    assert!(
        stderr.contains("`warden device set tv mac <mac>`"),
        "{stderr}"
    );
    assert!(stderr.contains("`enforce_device_mac = false`"), "{stderr}");
    assert!(
        std::fs::read_to_string(root.join("config.toml"))
            .unwrap()
            .contains("id = \"tv\""),
        "the warning does not stop the write"
    );

    let args = [
        "device",
        "add",
        "laptop",
        "--ip",
        "192.0.2.11",
        "--mac",
        "AA:BB:CC:DD:EE:01",
    ];
    assert!(!warned(&stderr_of(root, &args), "laptop"));
}

#[test]
fn set_warns_when_the_write_leaves_an_address_with_no_mac() {
    let dir = tree(
        "",
        "[[devices]]\nid = \"laptop\"\ndisplay_name = \"Laptop\"\nip = \"192.0.2.10\"\n\
         mac = \"AA:BB:CC:DD:EE:01\"\n",
    );
    let root = dir.path();
    let set = |field, value| stderr_of(root, &["device", "set", "laptop", field, value]);

    assert!(!warned(&set("ip", "192.0.2.11"), "laptop"), "it has a MAC");
    assert!(warned(&set("mac", "none"), "laptop"));
    assert!(warned(&set("ip", "192.0.2.12"), "laptop"));
    assert!(
        !warned(&set("display_name", "Work laptop"), "laptop"),
        "the write did not touch the address or the MAC"
    );
    assert!(!warned(&set("mac", "AA:BB:CC:DD:EE:02"), "laptop"));
}

#[test]
fn an_alias_or_enforcement_off_keeps_the_writes_silent() {
    let alias = tree(
        "",
        "[[devices]]\nid = \"phone\"\ndisplay_name = \"Phone\"\nip = \"192.0.2.10\"\n\
         mac_aliases = [\"AA:BB:CC:DD:EE:01\"]\n",
    );
    let args = ["device", "set", "phone", "ip", "192.0.2.11"];
    assert!(!warned(&stderr_of(alias.path(), &args), "phone"));

    let off = tree("enforce_device_mac = false\n", "");
    let args = ["device", "add", "tv", "--ip", "192.0.2.10"];
    assert!(!warned(&stderr_of(off.path(), &args), "tv"));
}
