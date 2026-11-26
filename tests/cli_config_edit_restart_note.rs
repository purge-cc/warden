//! `warden config edit` names the restart-only sections an edit changed and
//! says that the daemon refuses every reload until a restart. The edit lands
//! and exits 0 either way. `$EDITOR` is a script that changes the copy.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

const RESTART: &str = "`systemctl restart purge-warden`";

const CONFIG: &str = "schema_version = 5\n\n[server]\ndefault_profile = \"default\"\n\n\
                      [cache]\nmax_entries = 10000\n\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\n\
                      [profiles.default]\ndisplay_name = \"Default\"\n";

const DEVICE: &str =
    "[[devices]]\\nid = \"tv\"\\ndisplay_name = \"TV\"\\nmac = \"AA:BB:CC:DD:EE:01\"\\n";

/// Runs `config edit` with an editor that runs `edit` on the copy, requires
/// exit 0, and returns stdout and stderr.
fn edit(root: &Path, edit: &str) -> (String, String) {
    let editor = root.join("editor.sh");
    std::fs::write(&editor, format!("#!/bin/sh\nset -e\n{edit}\n")).unwrap();
    std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o700)).unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_warden"))
        .arg("--config")
        .arg(root.join("config.toml"))
        .args(["config", "edit"])
        .current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home"))
        .env("EDITOR", &editor)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&run.stderr).into_owned();
    assert!(run.status.success(), "{stdout}{stderr}");
    (stdout, stderr)
}

fn tree(config: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), config).unwrap();
    dir
}

#[test]
fn a_restart_only_edit_names_the_section_and_the_restart() {
    let dir = tree(CONFIG);
    let (stdout, stderr) = edit(
        dir.path(),
        r#"sed -i 's/max_entries = 10000/max_entries = 12000/' "$1""#,
    );
    assert!(stdout.contains("config is valid"), "{stdout}");
    assert!(stderr.contains("restart: cache."), "{stderr}");
    assert!(stderr.contains(RESTART), "{stderr}");
    assert!(stderr.contains("every reload"), "{stderr}");
    assert!(
        std::fs::read_to_string(dir.path().join("config.toml"))
            .unwrap()
            .contains("max_entries = 12000"),
        "the note does not stop the write"
    );
}

#[test]
fn every_changed_section_is_named() {
    let dir = tree(CONFIG);
    let (_, stderr) = edit(
        dir.path(),
        r#"sed -i 's/max_entries = 10000/max_entries = 12000/' "$1"
printf '\n[socket]\npath = "other.sock"\n' >> "$1""#,
    );
    assert!(stderr.contains("restart: cache, socket."), "{stderr}");
}

#[test]
fn a_hot_edit_prints_no_restart_note() {
    let dir = tree(CONFIG);
    let (stdout, stderr) = edit(dir.path(), &format!(r#"printf '\n{DEVICE}' >> "$1""#));
    assert!(stdout.contains("config is valid"), "{stdout}");
    assert!(!stderr.contains(RESTART), "{stderr}");
    assert!(
        std::fs::read_to_string(dir.path().join("config.toml"))
            .unwrap()
            .contains("id = \"tv\""),
        "the hot edit must land, or this test proves nothing"
    );
}

#[test]
fn an_edit_that_repairs_a_broken_config_skips_the_comparison() {
    let broken = CONFIG.replace("[upstream]", "[upstreamm]");
    let dir = tree(&broken);
    let (stdout, stderr) = edit(
        dir.path(),
        r#"sed -i -e 's/\[upstreamm\]/[upstream]/' -e 's/max_entries = 10000/max_entries = 12000/' "$1""#,
    );
    assert!(stdout.contains("config is valid"), "{stdout}");
    assert!(!stderr.contains(RESTART), "{stderr}");
}
