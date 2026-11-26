//! What an agent reads when the policy engine refuses a call.
//!
//! The engine writes its messages for the operator, and some name file
//! paths, journal phases or internal state. Codes about Warden's own state
//! get a fixed text here, and so does the transport limit, whose engine
//! text sends the caller to REST. Every other code forwards the engine
//! text, which names what in the request to fix, escaped and capped; a plan
//! conflict adds what to do next.
//! Validation and revision texts can name config files, so every absolute
//! path in them is replaced first. A path with a space ends at the space,
//! so its tail shows: `/home/me/My Configs/config.toml` becomes
//! `(path) Configs/config.toml`, and the root stays hidden.
//! A forwarded text names each `[[blocklists]]` list by the list handle an
//! agent reads, never by its config id, which can hold a key.
//!
//! The match below names every `ErrorCode` with no `_` arm, so a new engine
//! code fails to compile until it has a text.

use crate::ipc::errors::strip_source_excerpts;
use crate::mcp::limits::MCP_LIMITS;
use crate::mcp::tools::read::{hide_list_ids, hide_macs};
use crate::operator_rules::{ErrorCode, OperatorRulesError};
use crate::policy_write::MAX_OPERATIONS;

/// The longest forwarded engine text, in characters.
const FORWARD_CAP: usize = 512;

/// Ends each fixed text for a refusal that can come after the engine took
/// a change in, so the agent checks before it sends the change again.
const CHECK_FIRST: &str =
    "If you sent a change, read its state with plan_status before you send it again.";

/// Ends a forwarded plan conflict: the stored plan is gone or no longer
/// matches, so only a new one can apply.
const NEW_PLAN: &str =
    "Make a new plan with the plan tool, or a new restore plan with plan_restore.";

/// The plan conflict of an agent apply whose credential changed in the
/// config.
pub(crate) const CREDENTIAL_CHANGED: &str = "this credential was revoked, expired, replaced or \
                                             changed its level in the config, so nothing changed";

/// The error code and the text for the agent. A forwarded engine text names
/// each list among `list_ids`, the `[[blocklists]]` config ids, by its list
/// handle, and is withheld when the ids could not be read (None).
pub fn tool_error(
    error: &OperatorRulesError,
    list_ids: Option<&[String]>,
) -> (&'static str, String) {
    // A new plan meets the same credential until a reload, so no NEW_PLAN.
    // The check reads the engine text before a list id can rewrite it.
    if error.code == ErrorCode::PlanConflict && error.message == CREDENTIAL_CHANGED {
        return (error.code.as_str(), CREDENTIAL_CHANGED.to_owned());
    }
    // Before the cap, which could cut an id or a MAC into a token that no
    // longer matches it. A validator text can quote another device's MAC;
    // the MACs go first, so a list id cannot split one. The quoted config
    // line of a TOML syntax error goes before both: a list id that is a
    // number would otherwise rewrite the line number of its gutter, and the
    // line would no longer be recognised.
    let message = strip_source_excerpts(&error.message);
    let message = hide_list_ids(&hide_macs(&message), list_ids);
    (error.code.as_str(), text(error.code, &message))
}

/// Whether the text for `code` quotes the engine's message, which can name
/// a list. A fixed text needs no list ids.
pub fn forwards(code: ErrorCode) -> bool {
    text(code, "") != text(code, "-")
}

fn text(code: ErrorCode, message: &str) -> String {
    let (text, check_first) = match code {
        ErrorCode::StorageUnavailable => (
            "Warden could not reach its policy storage or its change queue, so it could not \
             finish this call. Try again in a few minutes, and if this keeps happening ask the \
             operator to check the Warden log.",
            true,
        ),
        ErrorCode::RecoveryRequired => (
            "Warden must recover an interrupted policy change before it takes new ones, and \
             that needs the operator. Ask the operator to check the Warden log.",
            true,
        ),
        ErrorCode::RecoveryConflict => (
            "Warden found an unfinished policy change that it cannot recover on its own, and \
             that needs the operator. Ask the operator to check the Warden log.",
            true,
        ),
        // The undo store frees only as older entries expire, which can take
        // a day, so the text promises no wait time.
        ErrorCode::AdmissionRejected => (
            "Warden did not take this call. Either it is at its limit of open plans or queued \
             changes, or the undo data it keeps for agent changes is full and frees only as \
             older entries expire. Try again later. If it fails again, wait longer or ask the \
             operator.",
            true,
        ),
        ErrorCode::OutcomeUnknown => (
            "The reply to this change was lost, so its outcome is unknown. Read its state with \
             plan_status before you send it again.",
            false,
        ),
        ErrorCode::UnsafePath => (
            "Warden refused a file name in this change or in its own policy files: a policy \
             file must be a plain relative .toml name inside the policy folder. If your change \
             names a file, fix that name; otherwise ask the operator to check the policy files.",
            false,
        ),
        // Only raised pre-commit: validate_closed, guarded_load_error, guarded_load_guard_error.
        ErrorCode::TreeChanged => (
            "The policy files changed while Warden checked this change, so it stopped. Make a \
             new plan from the current policy.",
            false,
        ),
        ErrorCode::BudgetExceeded => (
            "This change would make a custom list or the policy larger than Warden's size \
             limits allow. Make a smaller change, or ask the operator about the size limits.",
            false,
        ),
        // The loader stamps absolute config, member and journal paths into
        // these for the operator.
        ErrorCode::ValidationFailed | ErrorCode::RevisionConflict => {
            return forward(&scrub_paths(message));
        }
        ErrorCode::UnsupportedContract
        | ErrorCode::InvalidRequest
        | ErrorCode::InvalidId
        | ErrorCode::InvalidRule
        | ErrorCode::SchemaUpgradeRequired
        | ErrorCode::PolicyOwnedByPrimary
        | ErrorCode::NotFound
        | ErrorCode::AlreadyExists
        | ErrorCode::ListMounted
        | ErrorCode::RowConflict
        | ErrorCode::IdempotencyConflict
        | ErrorCode::StaleCursor => return forward(message),
        // Once a plan left the store, the edge cannot tell a restore from a
        // policy plan, so the sentence names both tools.
        ErrorCode::PlanConflict => {
            return format!("{}. {NEW_PLAN}", forward(message).trim_end_matches('.'));
        }
        // A write tool gets this for a plan over the operation cap or an
        // entry over the size cap. The engine text can send the caller to
        // REST, which an agent credential has no access to.
        ErrorCode::TransportLimitExceeded => {
            return format!(
                "This plan or one of its entries is over the size limit of one change, which \
                 holds at most {} operations. Split it into smaller plans.",
                MAX_OPERATIONS.min(MCP_LIMITS.max_operations)
            );
        }
    };
    if check_first {
        format!("{text} {CHECK_FIRST}")
    } else {
        text.to_owned()
    }
}

/// `message` with every absolute path replaced by `(path)`. A path starts
/// with `/` at a word start, so the slashes inside a URL stay; its `:line`
/// suffix goes with it.
pub(crate) fn scrub_paths(message: &str) -> String {
    let mut text = String::with_capacity(message.len());
    let mut in_path = false;
    let mut previous = None;
    for c in message.chars() {
        if in_path {
            in_path = !(c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ']' | ',' | ';' | '`'));
        } else if c == '/'
            && previous.is_none_or(|p: char| {
                p.is_whitespace() || matches!(p, '(' | '[' | '\'' | '"' | '=' | '`')
            })
        {
            in_path = true;
            text.push_str("(path)");
        }
        if !in_path {
            text.push(c);
        }
        previous = Some(c);
    }
    text
}

/// The engine text with quotes, backslashes, control characters, bidi marks
/// and invisible or line-breaking characters escaped as in JSON, so a
/// hostile name in it cannot break a line, a quote or the reading order of
/// what the agent reads. The escaped set is the one `cap::clean` replaces in
/// tool results. The cut falls between two characters, never inside an
/// escape.
fn forward(message: &str) -> String {
    let mut text = String::new();
    let mut length = 0;
    for c in message.chars() {
        let escaped = match c {
            '"' => "\\\"".to_owned(),
            '\\' => "\\\\".to_owned(),
            '\n' => "\\n".to_owned(),
            '\r' => "\\r".to_owned(),
            '\t' => "\\t".to_owned(),
            c if crate::mcp::tools::cap::hidden(c) => {
                // JSON writes a character above U+FFFF as a surrogate pair.
                let mut units = [0u16; 2];
                c.encode_utf16(&mut units)
                    .iter()
                    .map(|unit| format!("\\u{unit:04x}"))
                    .collect()
            }
            c => c.to_string(),
        };
        length += escaped.chars().count();
        if length > FORWARD_CAP {
            break;
        }
        text.push_str(&escaped);
    }
    text
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    const FIXED: [ErrorCode; 9] = [
        ErrorCode::StorageUnavailable,
        ErrorCode::RecoveryRequired,
        ErrorCode::RecoveryConflict,
        ErrorCode::AdmissionRejected,
        ErrorCode::OutcomeUnknown,
        ErrorCode::UnsafePath,
        ErrorCode::TreeChanged,
        ErrorCode::BudgetExceeded,
        ErrorCode::TransportLimitExceeded,
    ];

    /// The codes that forward the engine text: with [`FIXED`], every code.
    const FORWARDED: [ErrorCode; 15] = [
        ErrorCode::UnsupportedContract,
        ErrorCode::InvalidRequest,
        ErrorCode::InvalidId,
        ErrorCode::InvalidRule,
        ErrorCode::SchemaUpgradeRequired,
        ErrorCode::PolicyOwnedByPrimary,
        ErrorCode::NotFound,
        ErrorCode::AlreadyExists,
        ErrorCode::ListMounted,
        ErrorCode::RevisionConflict,
        ErrorCode::RowConflict,
        ErrorCode::PlanConflict,
        ErrorCode::IdempotencyConflict,
        ErrorCode::StaleCursor,
        ErrorCode::ValidationFailed,
    ];

    fn text(code: ErrorCode, message: &str) -> String {
        let (sent, text) = tool_error(&OperatorRulesError::new(code, message), Some(&[]));
        assert_eq!(sent, code.as_str());
        text
    }

    /// The forwarded text of a validation refusal, with no list ids.
    fn text_of(message: &str) -> String {
        text(ErrorCode::ValidationFailed, message)
    }

    #[test]
    fn a_forwarded_text_names_a_list_by_its_handle_even_at_the_cap() {
        use crate::mcp::tools::read::{list_handle, LIST_IDS_UNREAD};
        let id = "imported-local-abc123sentinelxyz";
        let handle = list_handle(id);
        let ids = [id.to_owned(), "privacy-ads".to_owned()];
        // The id ends past the cap, so a cut before the hiding would leave
        // its head.
        let message = format!(
            "{} profile \"kids\" sets lists.{id} = \"allow\" but blocklist '{id}' is not \
             signed; privacy-ads stays",
            "a".repeat(FORWARD_CAP - 50)
        );
        for code in FORWARDED {
            let error = OperatorRulesError::new(code, message.clone());
            let (_, text) = tool_error(&error, Some(&ids));
            assert!(!text.contains("sentinel"), "{code:?}: {text}");
            assert!(!text.contains("imported"), "{code:?}: {text}");
            assert!(
                text.contains(&format!("lists.{handle}")),
                "{code:?}: {text}"
            );
            let (_, unread) = tool_error(&error, None);
            assert!(unread.starts_with(LIST_IDS_UNREAD), "{code:?}: {unread}");
        }
        let short = OperatorRulesError::new(ErrorCode::NotFound, format!("{id} privacy-ads"));
        let (_, text) = tool_error(&short, Some(&ids));
        assert_eq!(text, format!("{handle} privacy-ads"));
        // A fixed text needs no ids.
        let fixed = OperatorRulesError::new(ErrorCode::StorageUnavailable, id);
        assert_eq!(tool_error(&fixed, None), tool_error(&fixed, Some(&ids)));
        assert!(FORWARDED.into_iter().all(forwards));
        assert!(!FIXED.into_iter().any(forwards));
    }

    /// A validator text that quotes a device's MAC reaches the agent with
    /// the MAC hidden, in each way it can be written; an IPv6 address and
    /// a shorter run of hex stay.
    #[test]
    fn a_forwarded_text_hides_every_mac() {
        let message = "devices[1].mac \"02:00:5E:00:53:AF\" duplicates devices[0] \"tv\"; \
                       alias 02-00-5e-00-53-b0 and 0200.5e00.53b1. Address fd00:12:34:56:78:9a:bc:de, \
                       list 02:00:00 and id beef";
        let text = text(ErrorCode::ValidationFailed, message);
        for mac in ["02:00:5e:00:53:af", "02-00-5e-00-53-b0", "0200.5e00.53b1"] {
            assert!(!text.to_lowercase().contains(mac), "{mac} in {text}");
        }
        assert_eq!(text.matches("(MAC)").count(), 3, "{text}");
        for kept in [
            "fd00:12:34:56:78:9a:bc:de",
            "02:00:00",
            "beef",
            "devices[0]",
        ] {
            assert!(text.contains(kept), "{kept} hidden: {text}");
        }
    }

    /// A TOML syntax error in the config on disk reaches the agent with its
    /// line number but without the quoted line, which can hold a secret.
    #[test]
    fn a_validation_failure_reaches_the_agent_without_the_quoted_line() {
        let message = "toml parse error: TOML parse error at line 4, column 22\n  |\n\
                       4 | note = \"marker-7f3a\" oops\n  |                      ^\n\
                       expected newline, `#`\n at /etc/purge-warden/config.toml:4";
        for code in [ErrorCode::ValidationFailed, ErrorCode::RevisionConflict] {
            let (_, text) = tool_error(&OperatorRulesError::new(code, message), Some(&[]));
            assert!(!text.contains("marker-7f3a"), "{code:?}: {text}");
            assert!(!text.contains('|'), "{code:?}: {text}");
            assert!(text.contains("line 4"), "{code:?}: {text}");
            assert!(!text.contains("/etc/purge-warden"), "{code:?}: {text}");
        }
    }

    /// A list whose id is a number must not rewrite the line number of the
    /// quoted line's gutter before the strip looks for it.
    #[test]
    fn a_numeric_list_id_does_not_keep_the_quoted_line() {
        let message = "toml parse error: TOML parse error at line 4, column 22\n  |\n\
                       4 | note = \"marker-7f3a\" oops\n  |                      ^\n\
                       expected newline, `#`";
        let ids = ["4".to_owned()];
        let error = OperatorRulesError::new(ErrorCode::ValidationFailed, message);
        let (_, text) = tool_error(&error, Some(&ids));
        assert!(!text.contains("marker-7f3a"), "{text}");
        assert!(!text.contains('|'), "{text}");
    }

    /// The MACs go before the list ids: a list whose id is `ad` would
    /// otherwise turn the last pair of a MAC into its handle and keep the
    /// rest.
    #[test]
    fn a_mac_that_ends_in_a_list_id_is_hidden_whole() {
        let ids = ["ad".to_owned()];
        let error = OperatorRulesError::new(
            ErrorCode::ValidationFailed,
            "devices[1] \"cam\" claims MAC 02:00:5e:00:53:ad already owned by device \"tv\"",
        );
        let (_, text) = tool_error(&error, Some(&ids));
        assert!(text.contains("claims MAC (MAC) already"), "{text}");
        assert!(!text.contains("02:00"), "{text}");
    }

    /// The value the validator quotes as a MAC or an alias is hidden even
    /// when it is not a valid MAC.
    #[test]
    fn a_malformed_mac_the_validator_quotes_is_hidden() {
        let message = "devices[1].mac \"02005E0053AF\" is not a valid MAC (expected \
                       XX:XX:XX:XX:XX:XX); devices[2].mac_aliases[3] \"2:0:5E:0:53:AF\" is not a \
                       valid MAC";
        let text = text(ErrorCode::ValidationFailed, message);
        for raw in ["02005E0053AF", "2:0:5E:0:53:AF"] {
            assert!(!text.contains(raw), "{raw} in {text}");
        }
        assert_eq!(text.matches("(MAC)").count(), 2, "{text}");
        assert!(text.contains("XX:XX:XX:XX:XX:XX"), "{text}");
        // A text cut inside the quoted value hides what is left of it.
        let cut = text_of("devices[1].mac \"02:00:5e:0");
        assert!(!cut.contains("02:00"), "{cut}");
    }

    /// A MAC that a word or a join touches is hidden; a run of more hex
    /// groups with the same join is not a MAC.
    #[test]
    fn a_mac_next_to_a_word_is_hidden_and_a_longer_run_is_not() {
        for (raw, shown) in [
            ("MAC:AA:BB:CC:DD:EE:FF", "MAC:(MAC)"),
            ("02:00:5e:00:53:af-eth0", "(MAC)-eth0"),
            ("02:00:5e:00:53:af.example", "(MAC).example"),
            ("aa:bb:cc:dd:ee:ff:00", "aa:bb:cc:dd:ee:ff:00"),
            ("fd00:12:34:56:78:9a:bc:de", "fd00:12:34:56:78:9a:bc:de"),
            ("list-d427d15f", "list-d427d15f"),
        ] {
            assert_eq!(text_of(raw), shown, "{raw}");
        }
    }

    #[test]
    fn a_fixed_text_code_drops_the_engine_message() {
        let message = "commit failed: /var/lib/warden/policy/.staging-7f3a/members/home.toml; \
                       token wdn_9f8e7d6c5b4a39281706f5e4d3c2b1a0";
        for code in FIXED {
            let text = text(code, message);
            for leak in ["/var", "staging", "home.toml", "wdn_", "9f8e7d"] {
                assert!(!text.contains(leak), "{code:?} leaks {leak}: {text}");
            }
            assert!(!text.contains('/'), "{code:?} names a path: {text}");
            assert!(text.len() > 40, "{code:?} says too little: {text}");
        }
    }

    #[test]
    fn an_admission_refusal_names_both_causes_and_promises_no_time() {
        let text = text(ErrorCode::AdmissionRejected, "agent share full");
        assert!(text.contains("open plans or queued changes"), "{text}");
        assert!(text.contains("undo data"), "{text}");
        assert!(!text.contains("minute"), "{text}");
        assert!(
            text.ends_with(&format!(
                "If it fails again, wait longer or ask the operator. {CHECK_FIRST}"
            )),
            "{text}"
        );
    }

    #[test]
    fn a_tree_change_needs_no_check_before_a_new_plan() {
        let text = text(ErrorCode::TreeChanged, "member set changed");
        assert!(!text.contains("plan_status"), "{text}");
    }

    #[test]
    fn other_codes_forward_the_engine_text() {
        let message = "rule \"ads.example\" is not a valid domain";
        assert_eq!(
            text(ErrorCode::InvalidRule, message),
            r#"rule \"ads.example\" is not a valid domain"#
        );
    }

    #[test]
    fn every_other_code_forwards_the_engine_text_under_its_own_code() {
        let message = "profile kids has no list games";
        for code in FORWARDED {
            assert!(!FIXED.contains(&code), "{code:?}");
            let text = text(code, message);
            if code == ErrorCode::PlanConflict {
                assert_eq!(text, format!("{message}. {NEW_PLAN}"));
            } else {
                assert_eq!(text, message, "{code:?}");
            }
        }
    }

    #[test]
    fn a_changed_credential_gets_no_new_plan_tail() {
        let error = OperatorRulesError::new(ErrorCode::PlanConflict, CREDENTIAL_CHANGED);
        let ids = ["mode".to_owned(), "config".to_owned()];
        let expected = ("plan_conflict", CREDENTIAL_CHANGED.to_owned());
        assert_eq!(tool_error(&error, Some(&ids)), expected);
        let other = OperatorRulesError::new(ErrorCode::PlanConflict, "the plan is gone");
        let (_, text) = tool_error(&other, Some(&ids));
        assert_eq!(text, format!("the plan is gone. {NEW_PLAN}"));
    }

    #[test]
    fn a_plan_conflict_forwards_the_engine_text_and_asks_for_a_new_plan() {
        assert_eq!(
            text(ErrorCode::PlanConflict, "plan is unknown or expired"),
            "plan is unknown or expired. Make a new plan with the plan tool, or a new restore plan with plan_restore."
        );
        // An engine text that ends with a period keeps one.
        assert_eq!(
            text(ErrorCode::PlanConflict, "the stored plan differs."),
            "the stored plan differs. Make a new plan with the plan tool, or a new restore plan with plan_restore."
        );
        // The engine text is escaped and capped before the sentence.
        let text = text(
            ErrorCode::PlanConflict,
            &format!("plan \"x\"\u{1b} {}", "a".repeat(600)),
        );
        assert!(text.starts_with(r#"plan \"x\"\u001b "#), "{text}");
        assert!(text.ends_with(&format!("a. {NEW_PLAN}")), "{text}");
        assert_eq!(text.chars().count(), FORWARD_CAP + 2 + NEW_PLAN.len());
    }

    #[test]
    fn a_plan_over_a_size_limit_is_told_to_split_and_never_sent_to_rest() {
        for message in [
            "a plan holds at most 256 operations",
            "entry or payload exceeds transport limit; use REST",
        ] {
            let text = text(ErrorCode::TransportLimitExceeded, message);
            assert_eq!(
                text,
                "This plan or one of its entries is over the size limit of one change, which \
                 holds at most 256 operations. Split it into smaller plans."
            );
            assert!(!text.contains("REST"), "{text}");
        }
    }

    #[test]
    fn a_long_forward_is_cut_between_characters() {
        // 'é' takes two bytes and starts at byte 511, so a cut at byte 512
        // would split it.
        let message = format!("{}é{}", "a".repeat(511), "b".repeat(88));
        assert_eq!(message.chars().count(), 600);
        let text = text(ErrorCode::ValidationFailed, &message);
        assert_eq!(text.chars().count(), 512);
        assert!(message.starts_with(&text));
        assert!(text.ends_with('é'));
    }

    #[test]
    fn control_characters_come_back_escaped() {
        let message = "a\u{1b}[31mb\u{7}\nc\r\td\\e\u{7f}f\u{9b}g";
        assert_eq!(
            text(ErrorCode::NotFound, message),
            r"a\u001b[31mb\u0007\nc\r\td\\e\u007ff\u009bg"
        );
    }

    #[test]
    fn the_cap_never_splits_an_escape() {
        let message = format!("{}\u{1}", "a".repeat(510));
        let text = text(ErrorCode::InvalidRequest, &message);
        assert_eq!(text, "a".repeat(510));
    }

    #[test]
    fn reordering_and_invisible_characters_come_back_escaped() {
        let message = "a\u{202E}b\u{2066}c\u{200B}d\u{2028}e\u{2029}f\u{FEFF}g\u{2060}h\u{61C}i";
        assert_eq!(
            text(ErrorCode::NotFound, message),
            r"a\u202eb\u2066c\u200bd\u2028e\u2029f\ufeffg\u2060h\u061ci"
        );
    }

    #[test]
    fn unicode_tags_come_back_as_valid_json_escapes() {
        let message = "a\u{E0001}b\u{E0041}c\u{E007F}d";
        let escaped = text(ErrorCode::NotFound, message);
        assert_eq!(escaped, r"a\udb40\udc01b\udb40\udc41c\udb40\udc7fd");
        let decoded: String = serde_json::from_str(&format!("\"{escaped}\"")).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn engine_texts_escape_the_set_tool_results_replace() {
        for c in (0..=0x10FFFF).filter_map(char::from_u32) {
            if matches!(c, '"' | '\\') {
                continue;
            }
            let one = c.to_string();
            assert_eq!(
                forward(&one) != one,
                crate::mcp::tools::cap::clean(&one) != one,
                "U+{:04X}",
                u32::from(c)
            );
        }
    }

    #[test]
    fn validation_and_revision_texts_hide_absolute_paths() {
        assert_eq!(
            text(
                ErrorCode::ValidationFailed,
                "unknown key at /etc/purge-warden/config.toml:12 for profile kids"
            ),
            "unknown key at (path) for profile kids"
        );
        assert_eq!(
            text(
                ErrorCode::ValidationFailed,
                "bad include at /etc/purge-warden/members/a.toml:3; root '/var/lib/warden' moved"
            ),
            "bad include at (path); root '(path)' moved"
        );
        assert_eq!(
            text(
                ErrorCode::RevisionConflict,
                "revision moved (journal=/var/lib/warden/journal) [/srv/x.toml]"
            ),
            "revision moved (journal=(path)) [(path)]"
        );
    }

    #[test]
    fn a_url_or_an_agent_rule_keeps_its_slashes() {
        let url = "list https://lists.purge.cc/ads.txt has no rules";
        assert_eq!(text(ErrorCode::ValidationFailed, url), url);
        // Other codes echo the agent's own rule, and a regex rule starts
        // with a slash.
        let rule = "rule /^ads[0-9]+/ is not valid";
        assert_eq!(text(ErrorCode::InvalidRule, rule), rule);
    }
}
