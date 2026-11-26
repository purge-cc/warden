//! The MCP prompts: the workflows of the agent guide, served as they are.
//!
//! This module adds no prose. A prompt is one workflow file under
//! `docs/agent/workflows/`, and the framing of the argument lines below
//! lives in those files. The list is the same for every credential.

use rmcp::model::{GetPromptResult, JsonObject, Prompt, PromptArgument, PromptMessage, Role};
use rmcp::ErrorData;

use super::guide::{Entry, WORKFLOWS};
use super::tools::cap;

/// The refusal for an unknown prompt, an argument the prompt does not take
/// and a value that is not a string. It never quotes the request.
pub const BAD_PROMPT_REQUEST: &str =
    "unknown prompt or argument; prompts/list names the prompts and their arguments";

/// The optional arguments of each workflow that takes any, with the hint a
/// client shows for each. Every other workflow takes none.
const ARGUMENTS: &[(&str, &[(&str, &str)])] = &[
    (
        "troubleshoot",
        &[
            ("device", "The device that has the problem."),
            ("domain", "The domain that does not work."),
        ],
    ),
    (
        "audit",
        &[(
            "window",
            "The time window to review, such as the last 7 days.",
        )],
    ),
];

fn arguments_of(name: &str) -> &'static [(&'static str, &'static str)] {
    ARGUMENTS
        .iter()
        .find(|(workflow, _)| *workflow == name)
        .map(|(_, arguments)| *arguments)
        .unwrap_or_default()
}

/// The workflow a prompt name stands for: its file stem.
pub fn find(name: &str) -> Option<&'static Entry> {
    WORKFLOWS.iter().find(|entry| entry.name == name)
}

/// `prompts/list`: one prompt per workflow, in the order of the table.
pub fn list() -> Vec<Prompt> {
    WORKFLOWS
        .iter()
        .map(|entry| {
            let arguments = arguments_of(entry.name);
            let arguments = (!arguments.is_empty()).then(|| {
                arguments
                    .iter()
                    .map(|(name, hint)| {
                        PromptArgument::new(*name)
                            .with_description(*hint)
                            .with_required(false)
                    })
                    .collect()
            });
            Prompt::new(entry.name, Some(entry.summary()), arguments).with_title(entry.title())
        })
        .collect()
}

/// `prompts/get`: the workflow file as one user message. Each argument
/// given follows it as a `name: value` line, in the order of the table, the
/// value cleaned like every client string a tool returns. A refused request
/// is `BAD_PROMPT_REQUEST`, whatever its fault.
pub fn get(name: &str, given: Option<&JsonObject>) -> Result<GetPromptResult, ErrorData> {
    let refused = || ErrorData::invalid_params(BAD_PROMPT_REQUEST, None);
    let entry = find(name).ok_or_else(refused)?;
    let takes = arguments_of(entry.name);
    let given = given.filter(|given| !given.is_empty());
    if let Some(given) = given {
        let all_known = given
            .keys()
            .all(|key| takes.iter().any(|(name, _)| *name == key.as_str()));
        if !all_known || given.values().any(|value| !value.is_string()) {
            return Err(refused());
        }
    }
    let mut text = entry.body.to_owned();
    let lines: Vec<String> = takes
        .iter()
        .filter_map(|(key, _)| {
            let value = given?
                .get(*key)?
                .as_str()
                .filter(|value| !value.is_empty())?;
            Some(format!("{key}: {}\n", cap::clean(value)))
        })
        .collect();
    if !lines.is_empty() {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push('\n');
        text.extend(lines);
    }
    Ok(
        GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
            .with_description(entry.summary()),
    )
}
