//! What an agent may do, in words: one row per level. The Level column,
//! the side card, the forms and the token modal all read their words here.
//!
//! The words describe what the daemon does at each level. Under Automatic
//! the agent's client may ask the person first; Warden cannot check that it
//! is asked, so no sentence here says Warden enforces it.

use crate::ipc::protocol::AgentCredentialStatus;
use crate::mcp::credential;

/// One level, in words.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Level {
    pub(crate) level: credential::Level,
    /// The form choice, the Level column, the side card and the token
    /// modal.
    pub(crate) label: &'static str,
    /// What the agent may do.
    pub(crate) sentence: &'static str,
}

/// What a credential that becomes Automatic is told, the same as the CLI
/// prints after "Warning: ".
pub(crate) const WARNING: &str = crate::cli::commands::credential::AUTOMATIC_WARNING;

pub(crate) const LEVELS: [Level; 3] = [
    Level {
        level: credential::Level::ReadOnly,
        label: "Read only",
        sentence: "Reads only: it cannot change anything.",
    },
    Level {
        level: credential::Level::AskForApproval,
        label: "Ask for approval",
        sentence: "Prepares changes, and each one waits for your approval under its Approvals \
                   or with warden agent approve. Warden enforces this: a stolen token cannot \
                   change anything.",
    },
    Level {
        level: credential::Level::Automatic,
        label: "Automatic",
        sentence: WARNING,
    },
];

/// The widest label of the Level column.
pub(crate) const COLUMN_CELLS: usize = 16;

/// The choices a form offers, in [`LEVELS`] order.
pub(crate) const LABELS: [&str; 3] = [LEVELS[0].label, LEVELS[1].label, LEVELS[2].label];

/// The row of `level`.
pub(crate) fn of_level(level: credential::Level) -> &'static Level {
    LEVELS
        .iter()
        .find(|row| row.level == level)
        .unwrap_or(&LEVELS[0])
}

/// The level of form choice `index`.
pub(crate) fn at(index: usize) -> credential::Level {
    LEVELS
        .get(index)
        .map_or(credential::Level::ReadOnly, |row| row.level)
}

/// The form choice of `level`.
pub(crate) fn index_of(level: credential::Level) -> usize {
    LEVELS
        .iter()
        .position(|row| row.level == level)
        .unwrap_or(0)
}

/// What the side card and the level form say: the CLI has no verb that
/// changes the query log of an agent.
pub(crate) const FIXED: &str =
    "Query-log rows are fixed when the agent is created: add a new agent to change them.";

/// What the side card and Enter say of an agent whose level this build
/// does not know: the CLI may still change it.
pub(crate) const UNKNOWN: &str = "Level unknown to this TUI";

/// The level of `credential` as the daemon reports it, or `None` for a
/// level this build does not know.
pub(crate) fn of(credential: &AgentCredentialStatus) -> Option<&'static Level> {
    credential::Level::parse(&credential.level).map(of_level)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every level the daemon knows, so a new one fails to build here.
    fn every_level() -> [credential::Level; 3] {
        use credential::Level::{AskForApproval, Automatic, ReadOnly};
        let level = ReadOnly;
        match level {
            ReadOnly | AskForApproval | Automatic => {}
        }
        [ReadOnly, AskForApproval, Automatic]
    }

    #[test]
    fn every_level_has_exactly_one_row_and_fits_the_column() {
        for level in every_level() {
            let rows: Vec<&Level> = LEVELS.iter().filter(|row| row.level == level).collect();
            assert_eq!(rows.len(), 1, "{level:?}");
            assert_eq!(of_level(level).level, level);
            assert_eq!(at(index_of(level)), level);
        }
        assert_eq!(LABELS, ["Read only", "Ask for approval", "Automatic"]);
        let widest = LABELS.iter().map(|label| label.chars().count()).max();
        assert_eq!(widest, Some(COLUMN_CELLS));
        assert_eq!(of_level(credential::Level::Automatic).sentence, WARNING);
        assert!(WARNING.ends_with(
            "Text the agent reads, such as domain names in the query log, can also steer it."
        ));
    }

    #[test]
    fn the_form_choice_maps_back_to_the_same_level() {
        use super::super::forms::{Form, Id, Value};
        for (index, row) in LEVELS.iter().enumerate() {
            let mut form = Form::credential();
            for field in &mut form.fields {
                match (field.id, &mut field.value) {
                    (Id::Name, Value::Text(text)) => *text = "helper".into(),
                    (Id::Level, Value::Choice { options, at }) => {
                        assert_eq!(options[index], row.label);
                        *at = index;
                    }
                    _ => {}
                }
            }
            let input = form
                .credential_input(time::OffsetDateTime::now_utc())
                .unwrap();
            assert_eq!(input.level, row.level);
        }
    }

    #[test]
    fn a_credential_reads_as_its_level() {
        let mut credential = crate::tui::agent_access::tests::credential("helper");
        assert_eq!(of(&credential), LEVELS.first());
        for level in every_level() {
            credential.level = level.as_str().into();
            assert_eq!(of(&credential).map(|row| row.level), Some(level));
        }
        credential.level = "later".into();
        assert_eq!(of(&credential), None);
    }
}
