//! Test if a domain would be blocked — via IPC (running daemon) or offline (local blocklist).
//!
//! # Exit codes
//!
//! - [`SUCCESS`] — the domain is ALLOWED.
//! - [`NEGATIVE`] — the domain is BLOCKED, or with `--client` the daemon
//!   refuses the client (outside the source list, or with no profile).
//! - [`FAILURE`](crate::cli::exit_codes::FAILURE) — no verdict could be obtained (daemon unreachable, the
//!   offline blocklist could not be read, or a daemon that does not support
//!   `--client`).
//!
//! BLOCKED is not a failure — the command did exactly its job — but a
//! script needs to branch on the answer. Before this the only way to ask
//! "is this domain blocked?" was to grep stdout for the word `BLOCKED`,
//! which made every wording change a breaking change. The distinction
//! that matters is [`NEGATIVE`] vs [`FAILURE`](crate::cli::exit_codes::FAILURE): "the daemon says this is
//! blocked" and "I could not reach the daemon" must never look alike, or
//! a filter-verification script reads an outage as a successful block.

use std::net::IpAddr;
use std::path::Path;

use anyhow::Context;

use crate::cli::exit_codes::{NEGATIVE, SUCCESS};
use crate::filter::engine::{parse_blocklist, FilterEngine};
use crate::filter::verdict::{ClientResolution, Refusal};
use crate::ipc::protocol::{IpcCommand, IpcResponse};
use crate::ipc::socket_client;
use crate::tui::text::terminal_safe;

/// Run query check. If a blocklist file is provided, check offline.
/// Otherwise, try the running daemon via IPC socket.
///
/// Returns the intended process exit code; `main.rs` translates it via
/// [`crate::cli::exit_codes::exit_with`]. Unreachable-daemon and
/// unreadable-file cases stay `Err` so `main` renders them as
/// [`FAILURE`](crate::cli::exit_codes::FAILURE) with the message attached.
pub async fn run_query(
    domain: &str,
    blocklist_path: Option<&str>,
    client: Option<IpAddr>,
    socket_path: &Path,
) -> anyhow::Result<i32> {
    if let Some(path) = blocklist_path {
        return run_offline_query(domain, path);
    }

    // Try IPC to the running daemon
    match socket_client::send_command(
        socket_path,
        &IpcCommand::Query {
            domain: domain.to_string(),
            client_ip: client.map(|ip| ip.to_string()),
        },
    )
    .await
    {
        Ok(IpcResponse::QueryResult {
            domain,
            blocked,
            blocked_by,
            resolution,
        }) => {
            if client.is_some() && resolution.is_none() {
                // An older daemon drops `client_ip` and answers for the
                // default profile, which must never print as this client's.
                anyhow::bail!("--client needs a daemon that supports --client");
            }
            for line in verdict_lines(&domain, blocked, blocked_by.as_deref(), resolution.as_ref())
            {
                println!("{line}");
            }
            Ok(if blocked { NEGATIVE } else { SUCCESS })
        }
        Ok(IpcResponse::Error { message }) => {
            anyhow::bail!("daemon error: {message}");
        }
        Ok(_) => {
            anyhow::bail!("unexpected response from daemon");
        }
        Err(e) => {
            anyhow::bail!(
                "cannot determine block status: {e}\n\
                 hint: is purge-warden running? try `warden status`\n\
                 hint: to check a local blocklist, use --blocklist <path>"
            );
        }
    }
}

/// The lines `warden query` prints for a daemon verdict.
///
/// A client resolution comes first, one line for each part of the chain
/// that matched. The verdict line is last and shows what blocked the
/// domain when the daemon attributed it (`list:<name>`, `rule:<pattern>`,
/// `admin_block`…). A refused client shows the reason and claims no list or
/// rule.
fn verdict_lines(
    domain: &str,
    blocked: bool,
    blocked_by: Option<&str>,
    resolution: Option<&ClientResolution>,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(r) = resolution {
        lines.push(format!("Client:   {}", r.client_ip));
        // As `warden resolve` prints a device: the id, then the display name.
        let named = |id: &str, name: &Option<String>| match name {
            Some(name) => format!("{id} ({})", terminal_safe(name)),
            None => id.to_owned(),
        };
        let profile = r
            .profile
            .as_deref()
            .map_or_else(|| "<none>".to_owned(), |id| named(id, &r.profile_name));
        // Like `warden resolve`: say why a list-blocking profile lets this
        // device through.
        let unfiltered = if r.unfiltered {
            "  (device is unfiltered: blocklists skipped)"
        } else {
            ""
        };
        // A source outside the ACL never reaches profile resolution.
        if r.refused != Some(Refusal::SourceNotAllowed) {
            lines.push(format!("Profile:  {profile}{unfiltered}"));
        }
        let device = r.device.as_deref().map(|id| named(id, &r.device_name));
        for (label, value) in [
            ("Level:", &r.level),
            ("Device:", &device),
            ("Group:", &r.group),
            ("Subnet:", &r.subnet),
            ("Schedule:", &r.schedule),
        ] {
            if let Some(value) = value {
                lines.push(format!("{label:<10}{value}"));
            }
        }
    }
    let cause = match resolution.and_then(|r| r.refused) {
        Some(Refusal::SourceNotAllowed) => Some("refused: source not in server.allow_from"),
        Some(Refusal::NoProfile) => Some("refused: no profile"),
        None => blocked_by,
    };
    lines.push(match (blocked, cause) {
        (true, Some(cause)) => format!("BLOCKED  {domain}  ({cause})"),
        (true, None) => format!("BLOCKED  {domain}"),
        (false, _) => format!("ALLOWED  {domain}"),
    });
    lines
}

/// Offline query check using a local blocklist file.
///
/// Same verdict-to-code mapping as the IPC path — a script must not have
/// to know which one answered.
fn run_offline_query(domain: &str, blocklist_path: &str) -> anyhow::Result<i32> {
    let content = std::fs::read_to_string(Path::new(blocklist_path))
        .with_context(|| format!("reading offline blocklist file '{blocklist_path}'"))?;
    let set = parse_blocklist(&content);
    let engine = FilterEngine::with_domains(set);

    let normalized = domain.to_ascii_lowercase();
    let normalized = normalized.strip_suffix('.').unwrap_or(&normalized);

    if engine.is_blocked(normalized) {
        println!("BLOCKED  {normalized}");
        Ok(NEGATIVE)
    } else {
        println!("ALLOWED  {normalized}");
        Ok(SUCCESS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocklist_with(domains: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deny.txt");
        std::fs::write(&path, domains).unwrap();
        let s = path.display().to_string();
        (dir, s)
    }

    /// The contract's reason for existing: a script asking "is this
    /// blocked?" branches on the code, never on stdout.
    #[test]
    fn offline_query_separates_blocked_from_allowed_by_exit_code() {
        let (_dir, path) = blocklist_with("tracker.example.com\n");

        assert_eq!(
            run_offline_query("tracker.example.com", &path).unwrap(),
            NEGATIVE,
            "a blocked domain must be distinguishable without parsing stdout"
        );
        assert_eq!(
            run_offline_query("example.org", &path).unwrap(),
            SUCCESS,
            "an allowed domain is a plain success"
        );
    }

    /// Case normalisation and the trailing dot are applied before the
    /// lookup, so the code must not depend on how the operator typed it.
    #[test]
    fn offline_query_code_survives_case_and_trailing_dot() {
        let (_dir, path) = blocklist_with("tracker.example.com\n");
        for spelling in [
            "TRACKER.example.com",
            "tracker.example.com.",
            "Tracker.Example.Com.",
        ] {
            assert_eq!(
                run_offline_query(spelling, &path).unwrap(),
                NEGATIVE,
                "{spelling} did not resolve to the same verdict"
            );
        }
    }

    /// Without a client the output is the one line it always was.
    #[test]
    fn verdict_lines_without_a_client_keep_the_single_line() {
        assert_eq!(
            verdict_lines("ads.example", true, Some("list:ads"), None),
            ["BLOCKED  ads.example  (list:ads)"]
        );
        assert_eq!(
            verdict_lines("ads.example", true, None, None),
            ["BLOCKED  ads.example"]
        );
        assert_eq!(
            verdict_lines("ok.example", false, None, None),
            ["ALLOWED  ok.example"]
        );
    }

    #[test]
    fn verdict_lines_show_how_the_client_resolved() {
        let resolution = ClientResolution {
            client_ip: "192.0.2.20".into(),
            profile: Some("kids".into()),
            profile_name: Some("Kids".into()),
            level: Some("group".into()),
            device: Some("tablet".into()),
            device_name: Some("Tablet\u{1b}[2J".into()),
            group: Some("iot".into()),
            subnet: None,
            schedule: None,
            unfiltered: false,
            refused: None,
        };
        assert_eq!(
            verdict_lines("ads.example", true, Some("admin_block"), Some(&resolution)),
            [
                "Client:   192.0.2.20",
                "Profile:  kids (Kids)",
                "Level:    group",
                "Device:   tablet (Tablet\u{FFFD}[2J)",
                "Group:    iot",
                "BLOCKED  ads.example  (admin_block)",
            ]
        );
    }

    #[test]
    fn verdict_lines_for_a_refused_client_give_the_reason_not_a_list_or_rule() {
        let refused = |refusal| ClientResolution {
            client_ip: "203.0.113.9".into(),
            refused: Some(refusal),
            ..ClientResolution::default()
        };
        // Outside the ACL there is no profile to show.
        assert_eq!(
            verdict_lines(
                "ads.example",
                true,
                None,
                Some(&refused(Refusal::SourceNotAllowed))
            ),
            [
                "Client:   203.0.113.9",
                "BLOCKED  ads.example  (refused: source not in server.allow_from)",
            ]
        );
        assert_eq!(
            verdict_lines(
                "ads.example",
                true,
                None,
                Some(&refused(Refusal::NoProfile))
            ),
            [
                "Client:   203.0.113.9",
                "Profile:  <none>",
                "BLOCKED  ads.example  (refused: no profile)",
            ]
        );
    }

    #[test]
    fn verdict_lines_say_why_an_unfiltered_device_is_allowed() {
        let resolution = ClientResolution {
            client_ip: "192.0.2.50".into(),
            profile: Some("strict".into()),
            level: Some("subnet".into()),
            device: Some("cam".into()),
            subnet: Some("lab".into()),
            unfiltered: true,
            ..ClientResolution::default()
        };
        assert_eq!(
            verdict_lines("ads.example", false, None, Some(&resolution)),
            [
                "Client:   192.0.2.50",
                "Profile:  strict  (device is unfiltered: blocklists skipped)",
                "Level:    subnet",
                "Device:   cam",
                "Subnet:   lab",
                "ALLOWED  ads.example",
            ]
        );
    }

    /// A daemon that predates `client_ip` answers for the default profile:
    /// `--client` must fail (exit 1), not print that answer as the client's.
    #[tokio::test]
    async fn client_query_refuses_a_reply_without_a_resolution() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("old-daemon.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut request = String::new();
            BufReader::new(reader)
                .read_line(&mut request)
                .await
                .unwrap();
            writer
                .write_all(
                    b"{\"type\":\"query_result\",\"domain\":\"example.com\",\"blocked\":false}\n",
                )
                .await
                .unwrap();
            request
        });
        let err = run_query(
            "example.com",
            None,
            Some("192.0.2.20".parse().unwrap()),
            &socket,
        )
        .await
        .unwrap_err()
        .to_string();
        assert_eq!(err, "--client needs a daemon that supports --client");
        let request = daemon.await.unwrap();
        assert!(request.contains(r#""client_ip":"192.0.2.20""#), "{request}");
    }

    #[test]
    fn client_flag_takes_an_ip_and_not_a_blocklist() {
        use clap::Parser;
        let parse = |args: &[&str]| {
            crate::cli::Cli::try_parse_from(["warden", "query", "example.com"].iter().chain(args))
        };
        assert!(parse(&["--client", "::ffff:192.0.2.20"]).is_ok());
        assert!(parse(&["--client", "tablet"]).is_err(), "not an IP");
        assert!(
            parse(&["--client", "192.0.2.20", "--blocklist", "deny.txt"]).is_err(),
            "an offline blocklist has no resolver to place a client"
        );
    }

    /// The distinction that actually protects the operator: "I could not
    /// read the blocklist" must NOT look like "the domain is allowed".
    /// It stays an `Err`, which `main` renders as FAILURE.
    #[test]
    fn offline_query_unreadable_blocklist_is_an_error_not_a_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-list.txt").display().to_string();
        assert!(
            run_offline_query("example.com", &missing).is_err(),
            "an unreadable blocklist reported a verdict it could not have"
        );
    }
}
