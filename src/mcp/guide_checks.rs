//! Checks over the agent guide under `docs/agent/` and the catalog texts
//! every client receives. The guide names only tools the catalog has and
//! only `warden` commands the CLI has, names no third-party domain, and pins
//! the bridge to the version the setup output prints. Neither the guide nor
//! a tool's `tools/list` entry holds a hidden or control character.
//!
//! Each check is a function over text, and each test first feeds it planted
//! lines it must report, so a check that can no longer fail fails its test.
#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::LazyLock;

use clap::CommandFactory;
use regex::Regex;
use serde_json::Value;

use super::catalog::ToolSpec;
use super::instructions::INSTRUCTIONS;
use super::tools::{self, cap};
use super::{guide, psl};
use crate::cli::commands::agent::setup::{MCP_PACKAGE, MCP_PACKAGE_VERSION};

/// What an agent reads of the guide: the instructions, the skill head, and
/// every topic and workflow.
fn guide_texts() -> Vec<(&'static str, &'static str)> {
    let mut texts = vec![
        ("instructions", INSTRUCTIONS),
        ("skill", guide::source!("skill.md")),
    ];
    texts.extend(guide::all().map(|entry| (entry.name, entry.body)));
    texts
}

/// The tools of a release build: under `cfg(test)` the catalog also holds
/// the `test_*` tools.
fn catalog() -> impl Iterator<Item = &'static ToolSpec> {
    tools::all().filter(|spec| !tools::testing::TOOLS.iter().any(|t| t.name == spec.name))
}

/// Every key and string of each tool's `tools/list` entry, by tool: its
/// name, description, annotations and input schema, as sent.
fn catalog_texts() -> Vec<(&'static str, String)> {
    fn strings(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    out.push(key.clone());
                    strings(value, out);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
            Value::String(text) => out.push(text.clone()),
            _ => {}
        }
    }
    let mut texts = Vec::new();
    for spec in catalog() {
        let mut found = Vec::new();
        strings(&serde_json::to_value(spec.tool()).unwrap(), &mut found);
        texts.extend(found.into_iter().map(|text| (spec.name, text)));
    }
    texts
}

static BACKTICKS: LazyLock<Regex> = LazyLock::new(|| Regex::new("`+").unwrap());

/// A text cut into pieces of code (`true`: an inline span, or one line of a
/// fenced block) and of prose.
// shortcut: a span ends on its own line and any backtick run opens or closes
// one; use a Markdown parser if a guide span ever wraps.
fn pieces(text: &str) -> Vec<(bool, &str)> {
    let mut out = Vec::new();
    let mut fenced = false;
    for line in text.lines() {
        let start = line.trim_start();
        if start.starts_with("```") || start.starts_with("~~~") {
            fenced = !fenced;
        } else if fenced {
            out.push((true, line));
        } else {
            out.extend(
                BACKTICKS
                    .split(line)
                    .enumerate()
                    .map(|(i, part)| (i % 2 == 1, part)),
            );
        }
    }
    out
}

const SEPARATORS: [&str; 5] = ["|", "||", "&&", ";", "&"];

/// The words after `warden` of every command in a text. In code a command
/// starts a span or a line, or follows a shell separator, a prompt, `sudo`
/// or a variable assignment; anywhere else `warden` is an argument, as the
/// server name of `claude mcp add`, and the words run to the next
/// separator. In prose any lower-case `warden` starts one (the product is
/// Warden), and the words run to the end of the sentence.
fn warden_commands(text: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    for (code, piece) in pieces(text) {
        let mut words = piece.split_whitespace();
        let mut start = true;
        while let Some(word) = words.next() {
            if !code {
                if word.trim_start_matches(['(', '"']) == "warden" {
                    commands.push(sentence(&mut words));
                }
            } else if SEPARATORS.contains(&word) {
                start = true;
            } else if start {
                let assignment = word.contains('=') && !word.starts_with('-');
                if matches!(word, "$" | "#" | "sudo") || assignment {
                    continue;
                }
                start = false;
                if word == "warden" || word.ends_with("/warden") {
                    let mut command = Vec::new();
                    for word in words.by_ref() {
                        if SEPARATORS.contains(&word) {
                            start = true;
                            break;
                        }
                        if let Some(word) = word.strip_suffix(';') {
                            command.push(word.to_owned());
                            start = true;
                            break;
                        }
                        command.push(word.to_owned());
                    }
                    commands.push(command);
                }
            }
        }
    }
    commands
}

/// The words of prose up to the end of the sentence or an opening bracket.
fn sentence<'a>(words: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut command = Vec::new();
    for word in words {
        if word.starts_with(['(', '"']) {
            break;
        }
        let bare = word.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', '"']);
        if !bare.is_empty() {
            command.push(bare.to_owned());
        }
        if bare.len() < word.len() {
            break;
        }
    }
    command
}

/// Why `warden WORDS` is no command of the CLI, or `None` when it is one.
/// A subcommand must exist and not be hidden; every option must belong to
/// the command it follows; a group that needs a subcommand is not a whole
/// command. Positional values are not checked.
fn cli_error(cli: &clap::Command, words: &[String]) -> Option<String> {
    let mut command = cli;
    let mut path = String::from("warden");
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let arg = if word == "--" {
            break;
        } else if let Some(long) = word.strip_prefix("--") {
            let long = long.split('=').next().unwrap_or_default();
            command.get_arguments().find(|arg| {
                arg.get_long_and_visible_aliases()
                    .is_some_and(|names| names.contains(&long))
            })
        } else if let Some(short) = word.strip_prefix('-').and_then(|rest| rest.chars().next()) {
            // shortcut: of `-abc` only `-a` is checked; check each letter
            // if a guide line ever bundles short flags.
            command.get_arguments().find(|arg| {
                arg.get_short_and_visible_aliases()
                    .is_some_and(|names| names.contains(&short))
            })
        } else if let Some(sub) = command.find_subcommand(word) {
            if sub.is_hide_set() {
                return Some(format!("`{path} {word}` is a hidden command"));
            }
            path = format!("{path} {}", sub.get_name());
            command = sub;
            continue;
        } else if command.has_subcommands() && command.get_positionals().next().is_none() {
            return Some(if word.contains(['{', ',']) {
                format!("`{path} {word}`: write each command in full, not a list of verbs")
            } else {
                format!("`{path}` has no subcommand `{word}`")
            });
        } else {
            // The value of a positional argument.
            continue;
        };
        match arg {
            Some(arg) if !arg.is_hide_set() => {
                let joined = word.contains('=') || (!word.starts_with("--") && word.len() > 2);
                if arg.get_action().takes_values() && !joined {
                    words.next();
                }
            }
            _ => return Some(format!("`{path}` has no option `{word}`")),
        }
    }
    command
        .is_subcommand_required_set()
        .then(|| format!("`{path}` needs a subcommand: write the whole command"))
}

static DOMAIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+").unwrap());

/// Purge's own hosts and the reserved example domains of RFC 2606, each
/// with its subdomains. Names under `.example`, `.test`, `.invalid` or
/// `home.arpa`, and `localhost`, need no row: they are no public host.
const OWN: [&str; 4] = ["purge.cc", "example.com", "example.net", "example.org"];

/// File extensions that are also top-level domains, as in `SKILL.md`.
// shortcut: a real domain under one of them passes; narrow the rule to file
// names in code spans if one turns up.
const EXTENSIONS: [&str; 5] = ["md", "rs", "sh", "py", "zip"];

/// Every public host name in `text` that is not Purge's own or a reserved
/// example: a third-party domain.
fn foreign_domains(text: &str) -> Vec<String> {
    let lower = text.to_lowercase();
    DOMAIN
        .find_iter(&lower)
        .filter_map(|found| {
            let found = found.as_str();
            let name = idna::domain_to_ascii(found).unwrap_or_else(|_| found.to_owned());
            let own = OWN
                .iter()
                .any(|own| name == *own || name.ends_with(&format!(".{own}")));
            let file = name
                .rsplit('.')
                .next()
                .is_some_and(|last| EXTENSIONS.contains(&last));
            (psl::public_host(&name) && !own && !file).then_some(name)
        })
        .collect()
}

/// Every version after `@purgecc/warden-mcp@` in `text` that is not the
/// one the setup output pins, placeholders included.
fn wrong_versions(text: &str) -> Vec<String> {
    let package = format!("{MCP_PACKAGE}@");
    text.match_indices(&package)
        .map(|(at, _)| {
            let version: String = text[at + package.len()..]
                .chars()
                .take_while(|c| !c.is_whitespace() && !"`\"'),;]".contains(*c))
                .collect();
            version.trim_end_matches(['.', ':']).to_owned()
        })
        .filter(|version| version != MCP_PACKAGE_VERSION)
        .collect()
}

/// The characters of `text` an agent must never get raw (`cap::hidden`),
/// apart from the line feed and the tab of plain text.
fn hidden_chars(text: &str) -> Vec<char> {
    text.chars()
        .filter(|c| !matches!(c, '\n' | '\t') && cap::hidden(*c))
        .collect()
}

#[test]
fn every_warden_command_in_the_source_resolves_in_the_cli() {
    let mut cli = crate::cli::Cli::command();
    cli.build();
    let errors = |text: &str| -> Vec<String> {
        warden_commands(text)
            .iter()
            .filter_map(|words| cli_error(&cli, words))
            .collect()
    };
    // (line, commands found in it)
    let pass = [
        ("`warden credential replace NAME`", 1),
        ("`warden status` or `warden status --json`", 2),
        (
            "with warden credential replace NAME; warden status shows whether it runs.",
            2,
        ),
        (
            "```sh\n# on the Warden host\nsudo warden agent approve ID\n```",
            1,
        ),
        ("`warden --config /etc/purge-warden/config.toml status`", 1),
        (
            "`warden credential add NAME --level ask-for-approval --logs yes --expires never`",
            1,
        ),
        ("`warden status && warden credential list | head`", 2),
        ("Every `warden` command is for the operator.", 1),
        (
            "`claude mcp add --scope user warden -- npx -y @purgecc/warden-mcp@0.1.0`",
            0,
        ),
        ("Warden is a DNS filtering server, see `purge-warden`.", 0),
    ];
    for (line, count) in pass {
        assert_eq!(warden_commands(line).len(), count, "planted: {line}");
        assert_eq!(errors(line), Vec::<String>::new(), "planted: {line}");
    }
    for line in [
        "`warden credential rotate NAME`",
        "`warden device {set,rm}`",
        "`warden logs -n 5`",
        "`warden status --yes`",
        "`warden credential`",
        "`warden cluster token`",
        "`warden cluster leave --upstream 192.0.2.1`",
        "`warden status && warden credential rotate NAME`",
        "```\n$ sudo warden profile frobnicate\n```",
        "Ask for warden credential rotate NAME.",
    ] {
        assert!(!errors(line).is_empty(), "planted: {line}");
    }

    for (name, text) in guide_texts() {
        let found = errors(text);
        assert!(found.is_empty(), "{name}: {found:?}");
    }
}

#[test]
fn the_source_names_no_domain_outside_the_allowlist() {
    for line in [
        "a list such as tracker-example.net",
        "https://Ads.Tracker-Example.NET/list.txt",
        "write to ops@company-example.com",
        "evilpurge.cc",
        "bücher.de",
    ] {
        assert!(!foreign_domains(line).is_empty(), "planted: {line}");
    }
    for line in [
        "docs.purge.cc and purge.cc",
        "https://warden.example:8443/mcp, ads.example.com, lists.example.org",
        "printer.home.arpa, nas.lan, mcp.test, x.invalid, localhost",
        "SKILL.md, install.sh, `anna-phone`, 2.1.199, privacy/ads, 192.0.2.10, e.g.",
    ] {
        assert_eq!(
            foreign_domains(line),
            Vec::<String>::new(),
            "planted: {line}"
        );
    }

    for (name, text) in guide_texts() {
        let found = foreign_domains(text);
        assert!(found.is_empty(), "{name} names {found:?}");
    }
}

#[test]
fn every_bridge_version_in_the_source_is_the_pinned_one() {
    let pinned = format!("{MCP_PACKAGE}@{MCP_PACKAGE_VERSION}");
    for line in [
        format!("`npx -y {pinned}`"),
        format!("Run npx -y {pinned}."),
        format!("\"args\": [\"-y\", \"{pinned}\"]"),
        format!("the package {MCP_PACKAGE} on its own"),
    ] {
        assert_eq!(
            wrong_versions(&line),
            Vec::<String>::new(),
            "planted: {line}"
        );
    }
    for line in [
        format!("npx -y {MCP_PACKAGE}@X.Y.Z"),
        format!("npx -y {MCP_PACKAGE}@{{MCP_PACKAGE_VERSION}}"),
        format!("npx -y {MCP_PACKAGE}@latest"),
        format!("npx -y {pinned}1"),
        format!("npx -y {pinned}.1"),
        format!("npx -y {pinned}-beta"),
        format!("`{pinned}`, then `{MCP_PACKAGE}@0.0.0`"),
    ] {
        assert_eq!(wrong_versions(&line).len(), 1, "planted: {line}");
    }

    for (name, text) in guide_texts() {
        let wrong = wrong_versions(text);
        assert!(
            wrong.is_empty(),
            "{name} gives the bridge version {wrong:?}; write {MCP_PACKAGE_VERSION}, \
             the value of MCP_PACKAGE_VERSION"
        );
    }
}

/// The instructions, the guide and the tool entries are `&'static str`
/// text or built from it, so none can carry a value from the network; this
/// checks what the fixed text holds.
#[test]
fn no_tool_description_or_instruction_holds_network_text() {
    for planted in ["a\u{202E}b", "a\u{200B}b", "\u{1b}[2J", "a\rb", "a\u{0}b"] {
        assert!(!hidden_chars(planted).is_empty(), "planted: {planted:?}");
    }
    assert!(hidden_chars("line\n\tindented — “quoted”").is_empty());

    let catalog = catalog_texts();
    assert!(catalog.iter().any(|(tool, _)| *tool == "get_guide"));
    let guide = guide_texts();
    let texts = catalog
        .iter()
        .map(|(tool, text)| (*tool, text.as_str()))
        .chain(guide.iter().copied());
    for (name, text) in texts {
        let hidden = hidden_chars(text);
        assert!(hidden.is_empty(), "{name}: {hidden:?} in {text:?}");
        let found = foreign_domains(text);
        assert!(found.is_empty(), "{name} names {found:?}");
    }
}

/// `get_cluster_status` is in the catalog only with the cluster feature,
/// and the guide names it.
#[cfg(feature = "cluster")]
mod tool_names {
    use std::collections::HashSet;
    use std::sync::LazyLock;

    use regex::Regex;
    use serde_json::Value;

    use super::{catalog, catalog_texts, guide_texts};
    use crate::operator_rules::ErrorCode;

    /// Verbs a made-up tool name could start with, besides those of the
    /// catalog.
    const VERBS: [&str; 20] = [
        "submit",
        "approve",
        "reject",
        "revoke",
        "restore",
        "undo",
        "delete",
        "create",
        "update",
        "add",
        "remove",
        "set",
        "enable",
        "disable",
        "replace",
        "subscribe",
        "unsubscribe",
        "mount",
        "unmount",
        "promote",
    ];

    /// Names an agent reads that no catalog text holds: two submit result
    /// fields (`tools/write.rs`), two refusal codes (`tools/write.rs`,
    /// `tools/ops.rs`) and the list problems of `get_status`
    /// (`tools/read.rs`). Check a name against the code before adding it.
    const KNOWN: [&str; 8] = [
        "approve_with",
        "approve_in_tui",
        "plan_limit",
        "refresh_busy",
        "list_corpus_over_limit",
        "list_corpus_frozen",
        "list_generation_degraded",
        "list_sources_incomplete",
    ];

    static WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new("[A-Za-z0-9_]+").unwrap());

    struct Names {
        tools: HashSet<&'static str>,
        /// Every word of the catalog texts: tool names, argument keys,
        /// enum values such as op names, and the names the descriptions use.
        known: HashSet<String>,
        verbs: HashSet<&'static str>,
    }

    impl Names {
        fn of_catalog() -> Self {
            let tools: HashSet<&str> = catalog().map(|spec| spec.name).collect();
            let mut known: HashSet<String> = catalog_texts()
                .iter()
                .flat_map(|(_, text)| WORDS.find_iter(text).map(|w| w.as_str().to_owned()))
                .collect();
            known.extend(KNOWN.map(str::to_owned));
            let verbs = tools
                .iter()
                .filter_map(|name| name.split_once('_').map(|(verb, _)| verb))
                .chain(VERBS)
                .collect();
            Self {
                tools,
                known,
                verbs,
            }
        }

        /// The words of `text` that read as a tool name but are no name of
        /// the catalog: a snake_case word that starts with a verb, or a
        /// Claude Code tool name `mcp__warden__TOOL`.
        fn unknown(&self, text: &str) -> Vec<String> {
            WORDS
                .find_iter(text)
                .map(|word| word.as_str())
                .filter(|word| {
                    if let Some(tool) = word.strip_prefix("mcp__warden__") {
                        return !tool.is_empty() && !self.tools.contains(tool);
                    }
                    word.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                        && word
                            .split_once('_')
                            .is_some_and(|(verb, _)| self.verbs.contains(verb))
                        && !self.known.contains(*word)
                        && serde_json::from_value::<ErrorCode>(Value::from(*word)).is_err()
                })
                .map(str::to_owned)
                .collect()
        }
    }

    #[test]
    fn every_tool_name_in_the_source_is_in_the_catalog() {
        let names = Names::of_catalog();
        for line in [
            "Call `get_guides` first.",
            "then approve_plan",
            "`mcp__warden__get_guides`",
            "submit_plan",
            "`mcp__warden__test_slow`",
            "`list_credentials`",
        ] {
            assert!(!names.unknown(line).is_empty(), "planted: {line}");
        }
        for line in [
            "Call get_guide, then get_capabilities and get_cluster_status.",
            "`apply_confirmed` takes `plan_id`, `plan_hash` and `request_id`",
            "`mcp__warden__apply_confirmed` and `mcp__warden__*`",
            "a plan_conflict or plan_limit refusal, an `approve_with` line",
            "the `approve_in_tui` and `approve_with` lines of a submit answer",
            "the `create_list`, `set_metadata`, `add_domain_rule` and `delete_list` ops",
            "anna_phone, `ANSWER_CODE`, read-only",
        ] {
            assert_eq!(names.unknown(line), Vec::<String>::new(), "planted: {line}");
        }

        for (name, text) in guide_texts() {
            let unknown = names.unknown(text);
            assert!(
                unknown.is_empty(),
                "{name} names {unknown:?}: no tool, argument, op or code of the catalog. \
                 Use the catalog's name; a result field or code the catalog texts do not \
                 hold goes in KNOWN after a check against the code"
            );
        }
    }
}
