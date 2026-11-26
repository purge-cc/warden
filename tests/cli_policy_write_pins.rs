//! Pins every policy-writing CLI verb: what it prints, the code it exits
//! with, and the lines it changes in the config tree.
//!
//! Each case copies one commented fixture tree into a temp dir and runs the
//! `warden` binary on it, step by step. The transcript of every step (argv,
//! exit code, stdout, stderr, and a diff of each changed file) must match the
//! pinned text byte for byte. A refactor of a writer keeps these green; a
//! deliberate change of output updates the pin in the same commit.
//!
//! To print the current transcripts instead of comparing them:
//! `WARDEN_PIN_PRINT=1 cargo test --test cli_policy_write_pins -- --nocapture`.
//!
//! Every run stays inside the temp dir: the config names a socket that does
//! not exist, and `HOME` and `XDG_CONFIG_HOME` point inside it, so a write's
//! reload reports "daemon not running" and reaches no daemon.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MASTER: &str = r#"# Pin fixture. Comments and key order must survive every write.
schema_version = 5

includes = ["conf.d/*.toml"]

[server]
default_profile = "default"

[socket]
path = "absent.sock"

[upstream]
servers = ["192.0.2.1:53"]

# Profiles live in the master.
[profiles.default]
display_name = "Default"

[profiles.kids]
display_name = "Kids"

[[subnets]]
id = "lan"
display_name = "LAN"
cidrs = ["192.0.2.0/25"]
profile = "default"

[[schedules]]
id = "bedtime"
display_name = "Bedtime"
target_type = "group"
target_id = "family"
profile = "kids"
days = ["all"]
hours = "22:00-06:00"
"#;

const HOME_INCLUDE: &str = r#"# Devices and groups live in this include.
[[devices]]
id = "laptop"
display_name = "Laptop"
ip = "192.0.2.10"
profile = "default"
groups = ["family"]

[[groups]]
id = "family"
display_name = "Family"
profile = "default"
"#;

const PEOPLE_INCLUDE: &str = r#"# A group and a label that live in an include.
[[groups]]
id = "visitors"
display_name = "Visitors"
profile = "kids"

[[labels]]
id = "office"
kind = "department"
display_name = "Office"
"#;

/// Names skipped at any depth: runtime state, not policy.
const IGNORED: &[&str] = &["audit", "home", "warden.pid"];

struct Tree {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

fn tree() -> Tree {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_path_buf();
    std::fs::write(root.join("config.toml"), MASTER).expect("seed master");
    std::fs::create_dir(root.join("conf.d")).expect("mkdir conf.d");
    std::fs::write(root.join("conf.d/home.toml"), HOME_INCLUDE).expect("seed include");
    std::fs::write(root.join("conf.d/people.toml"), PEOPLE_INCLUDE).expect("seed include");
    std::fs::write(root.join("incoming.txt"), "local-ads.example\n").expect("seed import");
    let token = root.join("home/purge-warden/token");
    std::fs::create_dir_all(token.parent().unwrap()).expect("mkdir token dir");
    std::fs::write(&token, "pin-token\n").expect("seed token");
    Tree { _tmp: tmp, root }
}

fn snapshot(root: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || IGNORED.contains(&name.as_str()) {
                continue;
            }
            let path = entry.path();
            let kind = entry.file_type().expect("file type");
            if kind.is_dir() {
                walk(root, &path, out);
            } else if kind.is_file() {
                let rel = path.strip_prefix(root).unwrap().display().to_string();
                let bytes = std::fs::read(&path).expect("read member");
                out.insert(rel, String::from_utf8_lossy(&bytes).into_owned());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn push_lines(out: &mut String, prefix: &str, lines: &[&str]) {
    for line in lines {
        match line.strip_suffix('\n') {
            Some(text) => out.push_str(&format!("{prefix}{text}\n")),
            None => out.push_str(&format!("{prefix}{line} [no newline]\n")),
        }
    }
}

/// A line diff over the longest common subsequence; each hunk names its
/// first line in the new text.
fn diff(out: &mut String, path: &str, before: Option<&String>, after: Option<&String>) {
    if before == after {
        return;
    }
    let old: Vec<&str> = before.map_or(vec![], |t| t.split_inclusive('\n').collect());
    let new: Vec<&str> = after.map_or(vec![], |t| t.split_inclusive('\n').collect());
    let mut common = vec![vec![0usize; new.len() + 1]; old.len() + 1];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            common[i][j] = if old[i] == new[j] {
                common[i + 1][j + 1] + 1
            } else {
                common[i + 1][j].max(common[i][j + 1])
            };
        }
    }
    let state = match (before, after) {
        (None, _) => " new",
        (_, None) => " deleted",
        _ => "",
    };
    out.push_str(&format!("file {path}{state}\n"));
    let (mut i, mut j, mut in_hunk) = (0, 0, false);
    while i < old.len() || j < new.len() {
        if i < old.len() && j < new.len() && old[i] == new[j] {
            (i, j, in_hunk) = (i + 1, j + 1, false);
            continue;
        }
        if !in_hunk {
            out.push_str(&format!("@@ line {}\n", j + 1));
            in_hunk = true;
        }
        if i < old.len() && (j == new.len() || common[i + 1][j] >= common[i][j + 1]) {
            push_lines(out, "-", &[old[i]]);
            i += 1;
        } else {
            push_lines(out, "+", &[new[j]]);
            j += 1;
        }
    }
}

fn shown(args: &[&str]) -> String {
    args.iter()
        .map(|arg| {
            if arg.contains(' ') {
                format!("'{arg}'")
            } else {
                (*arg).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn step(tree: &Tree, args: &[&str], out: &mut String) {
    let before = snapshot(&tree.root);
    let run = Command::new(env!("CARGO_BIN_EXE_warden"))
        .arg("--config")
        .arg(tree.root.join("config.toml"))
        .arg("--pid-file")
        .arg(tree.root.join("warden.pid"))
        .args(args)
        .current_dir(&tree.root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", tree.root.join("home"))
        .env("XDG_CONFIG_HOME", tree.root.join("home"))
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("spawn warden {}: {e}", shown(args)));
    let after = snapshot(&tree.root);
    out.push_str(&format!("$ warden {}\n", shown(args)));
    match run.status.code() {
        Some(code) => out.push_str(&format!("exit {code}\n")),
        None => out.push_str("exit signal\n"),
    }
    for (name, bytes) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
        let text = String::from_utf8_lossy(bytes);
        if !text.is_empty() {
            out.push_str(&format!("{name}:\n"));
            push_lines(out, "| ", &text.split_inclusive('\n').collect::<Vec<_>>());
        }
    }
    let paths: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for path in paths {
        diff(out, path, before.get(path), after.get(path));
    }
}

fn transcript(steps: &[&[&str]]) -> String {
    transcript_seeded(|_| {}, steps)
}

/// As [`transcript`], on the fixture tree after `seed` edits it.
fn transcript_seeded(seed: impl FnOnce(&Path), steps: &[&[&str]]) -> String {
    let tree = tree();
    seed(&tree.root);
    let mut out = String::new();
    for args in steps {
        step(&tree, args, &mut out);
    }
    let mut out = out.replace(&tree.root.display().to_string(), "$ROOT");
    if let Ok(canonical) = tree.root.canonicalize() {
        out = out.replace(&canonical.display().to_string(), "$ROOT");
    }
    out
}

fn check(name: &str, actual: &str, expected: &str) {
    if std::env::var_os("WARDEN_PIN_PRINT").is_some() {
        println!(">>> {name}\n{actual}<<< {name}");
        return;
    }
    assert_eq!(actual, expected, "{name}: the pinned transcript changed");
}

/// Each run of digits becomes `N`, for output that carries the clock.
fn without_digits(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_run = false;
    for c in text.chars() {
        if c.is_ascii_digit() {
            if !in_run {
                out.push('N');
            }
            in_run = true;
        } else {
            out.push(c);
            in_run = false;
        }
    }
    out
}

#[test]
fn group_verbs() {
    let actual = transcript(&[
        &[
            "group",
            "add",
            "study",
            "--profile",
            "kids",
            "--priority",
            "10",
            "--devices",
            "laptop",
        ],
        &["group", "set", "study", "priority", "5"],
        &["group", "add", "bad", "--profile", "nope"],
        &["group", "remove", "family"],
        &["group", "remove", "study"],
    ]);
    check("group_verbs", &actual, GROUP_VERBS);
}

#[test]
fn label_verbs() {
    let actual = transcript(&[
        &[
            "label",
            "add",
            "household",
            "--kind",
            "owner",
            "--display-name",
            "Household",
        ],
        &[
            "label",
            "set",
            "household",
            "description",
            "Everyone at home",
            "--kind",
            "owner",
        ],
        &["label", "add", "other", "--kind", "nope"],
        &["label", "remove", "household", "--kind", "owner"],
    ]);
    check("label_verbs", &actual, LABEL_VERBS);
}

#[test]
fn subnet_verbs() {
    let actual = transcript(&[
        &[
            "subnet",
            "add",
            "guests",
            "--cidrs",
            "192.0.2.128/25",
            "--profile",
            "kids",
        ],
        &["subnet", "set", "guests", "priority", "3"],
        &["subnet", "remove", "guests"],
        &["subnet", "remove", "guests"],
    ]);
    check("subnet_verbs", &actual, SUBNET_VERBS);
}

#[test]
fn subnet_refusals() {
    let actual = transcript(&[
        &[
            "subnet",
            "add",
            "bad",
            "--cidrs",
            "192.0.2.200/29",
            "--profile",
            "nope",
        ],
        &["subnet", "set", "lan", "priority", "high"],
    ]);
    check("subnet_refusals", &actual, SUBNET_REFUSALS);
}

/// Group and label writes into the include that holds the row, and the
/// label kind move with both of its refusals.
#[test]
fn include_member_verbs() {
    let actual = transcript(&[
        &["group", "set", "visitors", "display_name", "Guest room"],
        &["group", "set", "visitors", "profile", "default"],
        &["group", "set", "visitors", "devices", "laptop"],
        &[
            "label",
            "set",
            "office",
            "description",
            "Home office",
            "--kind",
            "department",
        ],
        &["label", "add", "office", "--kind", "owner"],
        &[
            "label",
            "set",
            "office",
            "kind",
            "owner",
            "--kind",
            "department",
        ],
        &[
            "label",
            "set",
            "office",
            "kind",
            "device-type",
            "--kind",
            "department",
        ],
        &["device", "set", "laptop", "device_type", "office"],
        &[
            "label",
            "set",
            "office",
            "kind",
            "department",
            "--kind",
            "device-type",
        ],
    ]);
    check("include_member_verbs", &actual, INCLUDE_MEMBER_VERBS);
}

#[test]
fn schedule_verbs() {
    let actual = transcript(&[
        &["schedule", "remove", "bedtime"],
        &["schedule", "remove", "bedtime"],
    ]);
    check("schedule_verbs", &actual, SCHEDULE_VERBS);
}

#[test]
fn local_dns_verbs() {
    let actual = transcript(&[
        &["local-dns", "add", "nas.home", "A", "192.0.2.5"],
        &[
            "local-dns",
            "add",
            "printer.home",
            "A",
            "192.0.2.6",
            "--profile",
            "kids",
        ],
        &["local-dns", "add", "bad.home", "MX", "x"],
        &["local-dns", "remove", "nas.home"],
        &["local-dns", "remove", "printer.home", "--profile", "kids"],
    ]);
    check("local_dns_verbs", &actual, LOCAL_DNS_VERBS);
}

#[test]
fn rewrite_verbs() {
    let actual = transcript(&[
        &[
            "rewrite",
            "add",
            "old.home.arpa",
            "new.home.arpa",
            "--profile",
            "kids",
        ],
        &[
            "rewrite",
            "add",
            "old.home.arpa",
            "new.home.arpa",
            "--profile",
            "nope",
        ],
        &["rewrite", "remove", "old.home.arpa", "--profile", "kids"],
    ]);
    check("rewrite_verbs", &actual, REWRITE_VERBS);
}

#[test]
fn security_verbs() {
    let actual = transcript(&[
        &["security", "set", "rrl.responses_per_second", "20"],
        &["security", "set", "rrl.responses_per_second", "20"],
        &["security", "set", "no.such.key", "1"],
        &["security", "tunneling", "exempt", "corp.example"],
        &["security", "tunneling", "unexempt", "corp.example"],
    ]);
    check("security_verbs", &actual, SECURITY_VERBS);
}

#[test]
fn lists_verbs() {
    let actual = transcript(&[
        &["lists", "add", "https://lists.example.invalid/ads.txt"],
        &["lists", "set", "max_entries", "6000000"],
        &["lists", "set", "max_entries", "0"],
        &["lists", "remove", "https://lists.example.invalid/ads.txt"],
    ]);
    check("lists_verbs", &actual, LISTS_VERBS);
}

#[test]
fn lists_remove_cascade() {
    // Profile verbs go through the daemon, so the row and the override of
    // it are seeded by hand.
    let seed =
        |root: &Path| {
            let master = root.join("config.toml");
            let kids = "[profiles.kids]\ndisplay_name = \"Kids\"\n";
            let text = std::fs::read_to_string(&master).expect("read master").replace(
            kids,
            &format!("{kids}lists = {{ lists-example-invalid-ads = \"ignore\" }}\n"),
        ) + "\n[[blocklists]]\nbase = \"deny\"\ndisplay_name = \"lists-example-invalid-ads\"\n\
               id = \"lists-example-invalid-ads\"\ntrust = \"remote-unsigned\"\n\
               url = \"https://lists.example.invalid/ads.txt\"\n";
            std::fs::write(&master, text).expect("seed override");
        };
    let actual = transcript_seeded(
        seed,
        &[&["lists", "remove", "https://lists.example.invalid/ads.txt"]],
    );
    check("lists_remove_cascade", &actual, LISTS_REMOVE_CASCADE);
}

#[test]
fn lists_add_unknown_slug() {
    let actual = transcript(&[&["lists", "add", "no/such-list"]]);
    check("lists_add_unknown_slug", &actual, LISTS_ADD_UNKNOWN_SLUG);
}

#[test]
fn blocklist_verbs() {
    let actual = transcript(&[
        &[
            "blocklist",
            "add",
            "extra",
            "--url",
            "https://lists.example.invalid/extra.txt",
            "--skip-head-check",
        ],
        &["blocklist", "set", "extra", "enabled", "false"],
        &["blocklist", "set-kind", "extra", "allow"],
        &["blocklist", "set-trust", "extra", "local"],
        &["blocklist", "remove", "extra"],
        &[
            "blocklist",
            "import-local",
            "incoming.txt",
            "--id",
            "local-ads",
            "--kind",
            "deny",
        ],
    ]);
    check("blocklist_verbs", &actual, BLOCKLIST_VERBS);
}

#[test]
fn device_verbs() {
    let actual = transcript(&[
        &[
            "device",
            "add",
            "tv",
            "--ip",
            "192.0.2.20",
            "--profile",
            "kids",
        ],
        &["device", "add", "tv", "--ip", "192.0.2.21"],
        &["device", "set", "tv", "display_name", "Living room TV"],
        &["device", "block", "tv"],
        &["device", "unblock", "tv", "--profile", "kids"],
        &["device", "set-unfiltered", "tv", "true"],
        &["device", "remove", "tv"],
    ]);
    check("device_verbs", &actual, DEVICE_VERBS);
}

#[test]
fn device_quiet() {
    let actual = without_digits(&transcript(&[&[
        "device", "quiet", "laptop", "--for", "1h",
    ]]));
    check("device_quiet", &actual, DEVICE_QUIET);
}

const GROUP_VERBS: &str = r#"$ warden group add study --profile kids --priority 10 --devices laptop
exit 0
stdout:
| added group study → $ROOT/config.toml
| daemon not running — change will take effect on next start
file config.toml
@@ line 36
+
+[[groups]]
+devices = ["laptop"]
+display_name = "study"
+id = "study"
+priority = 10
+profile = "kids"
$ warden group set study priority 5
exit 0
stdout:
| set priority = 5 on group study → $ROOT/config.toml
| daemon not running — change will take effect on next start
file config.toml
@@ line 41
-priority = 10
+priority = 5
$ warden group add bad --profile nope
exit 1
stderr:
| Error: profile "nope" is not defined. Create it first.
$ warden group remove family
exit 1
stderr:
| Error: group "family" still appears in the groups field of device(s): laptop. Remove the group from each of those devices first (a device update that leaves it).
$ warden group remove study
exit 0
stdout:
| removed group study
| daemon not running — change will take effect on next start
file config.toml
@@ line 5
+groups= []
@@ line 37
-
-[[groups]]
-devices = ["laptop"]
-display_name = "study"
-id = "study"
-priority = 5
-profile = "kids"
"#;
const LABEL_VERBS: &str = r#"$ warden label add household --kind owner --display-name Household
exit 0
stdout:
| added label household (kind owner) → $ROOT/config.toml
| daemon not running — change will take effect on next start
file config.toml
@@ line 36
+
+[[labels]]
+display_name = "Household"
+id = "household"
+kind = "owner"
$ warden label set household description 'Everyone at home' --kind owner
exit 0
stdout:
| updated household.description = Everyone at home
| daemon not running — change will take effect on next start
file config.toml
@@ line 41
+description = "Everyone at home"
$ warden label add other --kind nope
exit 1
stderr:
| Error: unknown value: unknown label kind "nope" for labels.kind. suggestion: use one of: owner, device-type, department
$ warden label remove household --kind owner
exit 0
stdout:
| removed label household (kind owner)
| daemon not running — change will take effect on next start
file config.toml
@@ line 5
+labels= []
@@ line 37
-
-[[labels]]
-display_name = "Household"
-id = "household"
-kind = "owner"
-description = "Everyone at home"
"#;
const SUBNET_VERBS: &str = r#"$ warden subnet add guests --cidrs 192.0.2.128/25 --profile kids
exit 0
stdout:
| added subnet guests → $ROOT/config.toml
| daemon not running — change will take effect on next start
file config.toml
@@ line 28
+[[subnets]]
+cidrs = ["192.0.2.128/25"]
+display_name = "guests"
+id = "guests"
+profile = "kids"
+
$ warden subnet set guests priority 3
exit 0
stdout:
| updated guests.priority = 3
| daemon not running — change will take effect on next start
file config.toml
@@ line 33
+priority = 3
$ warden subnet remove guests
exit 0
stdout:
| removed subnet guests
| daemon not running — change will take effect on next start
file config.toml
@@ line 28
-[[subnets]]
-cidrs = ["192.0.2.128/25"]
-display_name = "guests"
-id = "guests"
-profile = "kids"
-priority = 3
-
$ warden subnet remove guests
exit 0
stdout:
| subnet "guests" not found — nothing to remove
"#;
const SUBNET_REFUSALS: &str = r#"$ warden subnet add bad --cidrs 192.0.2.200/29 --profile nope
exit 1
stderr:
| Error: profile "nope" is not defined. Create it first with `warden profile add nope ...`.
$ warden subnet set lan priority high
exit 1
stderr:
| Error: priority must be integer, got "high"
"#;
const INCLUDE_MEMBER_VERBS: &str = r#"$ warden group set visitors display_name 'Guest room'
exit 0
stdout:
| set display_name = Guest room on group visitors → $ROOT/conf.d/people.toml
| daemon not running — change will take effect on next start
file conf.d/people.toml
@@ line 4
-display_name = "Visitors"
+display_name = "Guest room"
$ warden group set visitors profile default
exit 0
stdout:
| set profile = default on group visitors → $ROOT/conf.d/people.toml
| daemon not running — change will take effect on next start
file conf.d/people.toml
@@ line 5
-profile = "kids"
+profile = "default"
$ warden group set visitors devices laptop
exit 0
stdout:
| set devices = laptop on group visitors → $ROOT/conf.d/people.toml
| daemon not running — change will take effect on next start
file conf.d/people.toml
@@ line 6
+devices = ["laptop"]
$ warden label set office description 'Home office' --kind department
exit 0
stdout:
| updated office.description = Home office
| daemon not running — change will take effect on next start
file conf.d/people.toml
@@ line 12
+description = "Home office"
$ warden label add office --kind owner
exit 0
stdout:
| added label office (kind owner) → $ROOT/config.toml
| daemon not running — change will take effect on next start
file config.toml
@@ line 36
+
+[[labels]]
+display_name = "office"
+id = "office"
+kind = "owner"
$ warden label set office kind owner --kind department
exit 1
stderr:
| Error: label "office" already exists with kind "owner"
$ warden label set office kind device-type --kind department
exit 0
stdout:
| updated office.kind = device-type
| daemon not running — change will take effect on next start
file conf.d/people.toml
@@ line 10
-kind = "department"
+kind = "device-type"
$ warden device set laptop device_type office
exit 0
stdout:
| updated laptop.device_type = office
| daemon not running — change will take effect on next start
file conf.d/home.toml
@@ line 8
+device_type = "office"
$ warden label set office kind department --kind device-type
exit 1
stderr:
| Error: label "office" (kind device-type) is still used by device laptop.device_type. Change or clear those values first — warden will not rewrite them for you.
"#;
const SCHEDULE_VERBS: &str = r#"$ warden schedule remove bedtime
exit 0
stdout:
| removed schedule bedtime
| daemon not running — change will take effect on next start
file config.toml
@@ line 5
+schedules= []
@@ line 28
-
-[[schedules]]
-id = "bedtime"
-display_name = "Bedtime"
-target_type = "group"
-target_id = "family"
-profile = "kids"
-days = ["all"]
-hours = "22:00-06:00"
$ warden schedule remove bedtime
exit 1
stderr:
| Error: no schedule named "bedtime". Run `warden schedule list` to see configured schedules.
"#;
const LOCAL_DNS_VERBS: &str = r#"$ warden local-dns add nas.home A 192.0.2.5
exit 0
stdout:
| Added global local DNS record 'nas.home' A → 192.0.2.5. To remove: warden local-dns remove 'nas.home'
| daemon not running — change will take effect on next start
file config.toml
@@ line 36
+
+[local_dns]
+
+[[local_dns.records]]
+domain = "nas.home"
+type = "A"
+value = "192.0.2.5"
$ warden local-dns add printer.home A 192.0.2.6 --profile kids
exit 0
stdout:
| Added local DNS record 'printer.home' A → 192.0.2.6 on profile 'kids'. Affects 0 device(s) currently. To remove: warden local-dns remove 'printer.home' --profile 'kids'
| daemon not running — change will take effect on next start
file config.toml
@@ line 22
+[[profiles.kids.local_records]]
+domain = "printer.home"
+type = "A"
+value = "192.0.2.6"
+
$ warden local-dns add bad.home MX x
exit 1
stderr:
| Error: unknown local DNS record type 'MX' — expected A, AAAA, or CNAME
$ warden local-dns remove nas.home
exit 0
stdout:
| Removed local DNS record 'nas.home' from global.
| daemon not running — change will take effect on next start
file config.toml
@@ line 43
-
-[[local_dns.records]]
-domain = "nas.home"
-type = "A"
-value = "192.0.2.5"
+records= []
$ warden local-dns remove printer.home --profile kids
exit 0
stdout:
| Removed local DNS record 'printer.home' from profile 'kids'.
| daemon not running — change will take effect on next start
file config.toml
@@ line 21
-
-[[profiles.kids.local_records]]
-domain = "printer.home"
-type = "A"
-value = "192.0.2.6"
+local_records= []
"#;
const REWRITE_VERBS: &str = r#"$ warden rewrite add old.home.arpa new.home.arpa --profile kids
exit 0
stdout:
| Added rewrite 'old.home.arpa' → 'new.home.arpa' on profile 'kids'. Affects 0 device(s) currently. To remove: warden rewrite remove 'old.home.arpa' --profile 'kids'
| daemon not running — change will take effect on next start
file config.toml
@@ line 22
+[[profiles.kids.rewrite_rules]]
+from = "old.home.arpa"
+to = "new.home.arpa"
+
$ warden rewrite add old.home.arpa new.home.arpa --profile nope
exit 1
stderr:
| Error: rewrite_rules: profile 'nope' referenced by --profile does not exist. Known profiles: default, kids.
$ warden rewrite remove old.home.arpa --profile kids
exit 0
stdout:
| Removed rewrite 'old.home.arpa' from profile 'kids'.
| daemon not running — change will take effect on next start
file config.toml
@@ line 21
-
-[[profiles.kids.rewrite_rules]]
-from = "old.home.arpa"
-to = "new.home.arpa"
+rewrite_rules= []
"#;
const SECURITY_VERBS: &str = r#"$ warden security set rrl.responses_per_second 20
exit 0
stdout:
| security.rrl.responses_per_second = 20 (was unset, using the built-in default)
| daemon not running — change will take effect on next start
file config.toml
@@ line 36
+
+[security]
+
+[security.rrl]
+responses_per_second = 20
$ warden security set rrl.responses_per_second 20
exit 0
stdout:
| security.rrl.responses_per_second is already 20 — no change
$ warden security set no.such.key 1
exit 1
stderr:
| Error: unknown key 'no.such.key'
| valid keys:
|   rrl.enabled                    response rate limiting on/off
|   rrl.responses_per_second       per-bucket response budget rate (budget = this x window_secs)
|   rrl.window_secs                sliding window length in seconds
|   rrl.slip_rate                  1-in-N throttled responses get TC=1 instead of a drop (0 = always drop)
|   rate_limit.enabled             per-client query rate limiting on/off
|   rate_limit.queries_per_second  sustained queries per second per client IP
|   rate_limit.burst               queries allowed instantly before throttling begins
|   tunneling.label_len_threshold  label length that flags a name (longest legitimate seen: 43)
|   tunneling.max_unbroken_run     longest hyphen-free run that flags a name (primary signal)
|   tunneling.entropy_min_len      length below which the entropy heuristic never fires
|   tunneling.entropy_threshold    entropy that flags a name, once past entropy_min_len
|   tunneling.subdomain_rate       cache-missing queries per (client, base domain) per window
|   tunneling.window_secs          window for the subdomain rate counter
$ warden security tunneling exempt corp.example
exit 0
stdout:
| security.tunneling.exempt_domains: added 'corp.example'
|   note: this covers every name under 'corp.example', including ones you have not seen. Narrow it to the specific hostname if you can.
|   note: if the refused name embeds a rotating token, exempt its parent instead — an exact name will stop matching.
| daemon not running — change will take effect on next start
file config.toml
@@ line 41
+
+[security.tunneling]
+exempt_domains = ["corp.example"]
$ warden security tunneling unexempt corp.example
exit 0
stdout:
| security.tunneling.exempt_domains: removed 'corp.example'
| daemon not running — change will take effect on next start
file config.toml
@@ line 43
-exempt_domains = ["corp.example"]
+exempt_domains = []
"#;
const LISTS_VERBS: &str = r#"$ warden lists add https://lists.example.invalid/ads.txt
exit 0
stdout:
| note: cannot project this list's size (daemon not reachable); the first refresh after adding it measures the corpus — check: warden lists show
| added: https://lists.example.invalid/ads.txt (list "lists-example-invalid-ads")
| run `warden blocklist show lists-example-invalid-ads` to check what it filters for
| daemon not running — change will take effect on next start
file config.toml
@@ line 36
+
+[[blocklists]]
+base = "deny"
+display_name = "lists-example-invalid-ads"
+id = "lists-example-invalid-ads"
+trust = "remote-unsigned"
+url = "https://lists.example.invalid/ads.txt"
$ warden lists set max_entries 6000000
exit 0
stdout:
| lists.max_entries = 6000000 (was unset, using the built-in default)
| daemon not running — change will take effect on next start
file config.toml
@@ line 43
+
+[lists]
+max_entries = 6000000
$ warden lists set max_entries 0
exit 1
stderr:
| Error: validation failed: lists: `max_entries` must be >= 1 — 0 truncates every list to zero domains, silently disabling filtering. The default is 20000000; raise the value instead of using 0 for "unlimited". at $ROOT/config.toml:44 for lists.max_entries — nothing written
$ warden lists remove https://lists.example.invalid/ads.txt
exit 0
stdout:
| removed: https://lists.example.invalid/ads.txt (from list "lists-example-invalid-ads")
| daemon not running — change will take effect on next start
file config.toml
@@ line 5
+blocklists= []
@@ line 38
-[[blocklists]]
-base = "deny"
-display_name = "lists-example-invalid-ads"
-id = "lists-example-invalid-ads"
-trust = "remote-unsigned"
-url = "https://lists.example.invalid/ads.txt"
-
"#;
const LISTS_REMOVE_CASCADE: &str = r#"$ warden lists remove https://lists.example.invalid/ads.txt
exit 0
stdout:
|   cascade: removed "lists-example-invalid-ads" from profile "kids" → $ROOT/config.toml
| removed: https://lists.example.invalid/ads.txt (from list "lists-example-invalid-ads")
| daemon not running — change will take effect on next start
file config.toml
@@ line 5
+blocklists= []
@@ line 22
-lists = { lists-example-invalid-ads = "ignore" }
@@ line 23
+[profiles.kids.lists]
+
@@ line 39
-
-[[blocklists]]
-base = "deny"
-display_name = "lists-example-invalid-ads"
-id = "lists-example-invalid-ads"
-trust = "remote-unsigned"
-url = "https://lists.example.invalid/ads.txt"
"#;
const LISTS_ADD_UNKNOWN_SLUG: &str = r#"$ warden lists add no/such-list
exit 1
stderr:
| Error: "no/such-list" is not in this binary's built-in catalog. `warden lists add` resolves slugs offline, so a list published after this build is unknown here even when `warden lists catalog` — which fetches the live index — shows it. Those rows are marked [newer than this build] and print the URL to use; passing a URL directly works for any list.
"#;
const BLOCKLIST_VERBS: &str = r#"$ warden blocklist add extra --url https://lists.example.invalid/extra.txt --skip-head-check
exit 0
stdout:
| added blocklist extra → $ROOT/config.toml
| daemon not running — change will take effect on next start
file config.toml
@@ line 36
+
+[[blocklists]]
+base = "deny"
+display_name = "extra"
+id = "extra"
+trust = "remote-unsigned"
+url = "https://lists.example.invalid/extra.txt"
$ warden blocklist set extra enabled false
exit 0
stdout:
| updated extra.enabled = false
| daemon not running — change will take effect on next start
file config.toml
@@ line 43
+enabled = false
$ warden blocklist set-kind extra allow
exit 1
stderr:
| Error: Blocklist 'extra' has kind=allow but trust='remote-unsigned'. A remote allow-list can unblock any domain it lists, and its content can change at every refresh with no review. Set accept_unsigned_allow = true on the list to accept that risk, or use `warden blocklist import-local` to import a local file.
| On the command line, declare it with --accept-unsigned-allow on this verb.
$ warden blocklist set-trust extra local
exit 0
stdout:
| Blocklist 'extra' trust set to local.
| daemon not running — change will take effect on next start
file config.toml
@@ line 41
-trust = "remote-unsigned"
+trust = "local"
$ warden blocklist remove extra
exit 0
stdout:
| removed blocklist extra
| daemon not running — change will take effect on next start
file config.toml
@@ line 5
+blocklists= []
@@ line 37
-
-[[blocklists]]
-base = "deny"
-display_name = "extra"
-id = "extra"
-trust = "local"
-url = "https://lists.example.invalid/extra.txt"
-enabled = false
$ warden blocklist import-local incoming.txt --id local-ads --kind deny
exit 0
stdout:
| Imported '$ROOT/lists/local-ads.txt' as blocklist 'local-ads' (kind=deny, 1 entries).
| daemon not running — change will take effect on next start
file config.toml
@@ line 5
-blocklists= []
@@ line 6
+[[blocklists]]
+base = "deny"
+display_name = "local-ads"
+format = "domains"
+id = "local-ads"
+trust = "local"
+url = "https://imported.local/local-ads.txt"
+
file lists/local-ads.txt new
@@ line 1
+local-ads.example
"#;
const DEVICE_VERBS: &str = r#"$ warden device add tv --ip 192.0.2.20 --profile kids
exit 0
stdout:
| added device tv → $ROOT/config.toml
| daemon not running — change will take effect on next start
stderr:
| warning: device "tv": no `mac` set, so `enforce_device_mac` ignores this device's profile, groups, schedules and `unfiltered`. Add one with `warden device set tv mac <mac>`, or set `enforce_device_mac = false` under `[server]`
file config.toml
@@ line 36
+
+[[devices]]
+display_name = "tv"
+id = "tv"
+ip = "192.0.2.20"
+profile = "kids"
$ warden device add tv --ip 192.0.2.21
exit 1
stderr:
| Error: device "tv" already exists. Use `warden device set tv <field> <value>` to edit, or pick a different id.
$ warden device set tv display_name 'Living room TV'
exit 0
stdout:
| updated tv.display_name = Living room TV
| daemon not running — change will take effect on next start
file config.toml
@@ line 38
-display_name = "tv"
+display_name = "Living room TV"
$ warden device block tv
exit 0
stdout:
| auto-created profile "blocked" (block_all = true)
| blocked device tv
| to unblock: warden device unblock tv --profile <original>
| daemon not running — change will take effect on next start
file config.toml
@@ line 22
+[profiles.blocked]
+block_all = true
+display_name = "Blocked"
+
@@ line 45
-profile = "kids"
+profile = "blocked"
$ warden device unblock tv --profile kids
exit 0
stdout:
| updated tv.profile = kids
| daemon not running — change will take effect on next start
file config.toml
@@ line 45
-profile = "blocked"
+profile = "kids"
$ warden device set-unfiltered tv true
exit 0
stdout:
| Device 'tv' unfiltered=true.
| device 'tv' not filtered. Monitoring stays active.
| daemon not running — change will take effect on next start
file config.toml
@@ line 46
+unfiltered = true
$ warden device remove tv
exit 0
stdout:
| removed device tv
| daemon not running — change will take effect on next start
file config.toml
@@ line 5
+devices= []
@@ line 41
-
-[[devices]]
-display_name = "Living room TV"
-id = "tv"
-ip = "192.0.2.20"
-profile = "kids"
-unfiltered = true
"#;
const DEVICE_QUIET: &str = r#"$ warden device quiet laptop --for Nh
exit N
stdout:
| auto-created profile "blocked"
| quieted device laptop until N-N-NTN:N:N.NZ
| daemon not running — change will take effect on next start
file config.toml
@@ line N
+[profiles.blocked]
+block_all = true
+display_name = "Blocked"
+
@@ line N
+
+[[schedules]]
+days = ["all"]
+display_name = "Quiet device laptop"
+expires_at = "N-N-NTN:N:N.NZ"
+hours = "N:N-N:N"
+id = "quiet-laptop-N"
+profile = "blocked"
+target_id = "laptop"
+target_type = "device"
"#;
