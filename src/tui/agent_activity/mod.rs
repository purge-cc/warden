//! Agent activity: the tier-2 plans that wait for the operator, shown per
//! agent in the approvals section of Configuration › Agents, and the
//! approval of one of them.
//!
//! The TUI decides nothing here. It shows the lines the daemon wrote
//! (`approval_view::lines`), sends the hash of the plan it showed, as
//! `warden agent approve` does, and reads the reply as the CLI does. An
//! approval needs the typed word `yes`, and typing counts only once the last
//! line of the plan has been on screen.

#[cfg(test)]
mod hostile_tests;
mod journal;
mod panel;
mod preview;
mod render;
#[cfg(test)]
mod tests;
mod wrap;

pub(crate) use panel::{
    belongs, click_details, detach, detach_request, focus, footer_hint, forget, handle_key,
    journal_missing, journal_read, modal, quits, resume, section_key, select, selected_plan,
    wants_journal, Activity,
};
pub(crate) use render::{render_overlay, render_section, PLAN_ROW};

use std::cell::Cell;

use crossterm::event::KeyCode;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::ipc::protocol::{AgentAccessStatus, IpcCommand, IpcResponse};
use crate::ipc::socket_client::reply_lost;
use crate::mcp::approval_view::span;
use crate::mcp::approval_wire::{AgentReply, PendingPlan, Via};
use crate::operator_rules::PersistenceState;
use crate::tui::text::{fit, pad, terminal_safe, width};

/// The approval of one pending plan. `plan` is the plan as the operator
/// was shown it: no background read replaces it.
#[derive(Debug, Clone)]
pub(crate) struct ApprovalDialog {
    plan: PendingPlan,
    answer: String,
    /// The first wrapped row on screen.
    top: usize,
    /// Set by the frame that drew the last row of the plan.
    seen_end: Cell<bool>,
    /// Why the operator must read the plan again, drawn above it.
    banner: Option<String>,
    /// The wrapped rows and the scroll rows of the last frame.
    view: Cell<View>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct View {
    rows: usize,
    height: usize,
}

/// What a key in the dialog asks for.
#[derive(Debug, PartialEq)]
pub(crate) enum Step {
    Stay,
    Close,
    Send(Box<IpcCommand>),
}

impl ApprovalDialog {
    pub(crate) fn new(plan: PendingPlan) -> Self {
        Self {
            plan,
            answer: String::new(),
            top: 0,
            seen_end: Cell::new(false),
            banner: None,
            view: Cell::new(View::default()),
        }
    }

    pub(crate) fn plan(&self) -> &PendingPlan {
        &self.plan
    }

    pub(crate) fn seen_end(&self) -> bool {
        self.seen_end.get()
    }

    /// Scroll keys move the plan; until its end has been on screen, typed
    /// characters are dropped, not kept for later.
    pub(crate) fn on_key(&mut self, code: KeyCode) -> Step {
        let view = self.view.get();
        let page = view.height.max(1);
        let last = view.rows.saturating_sub(view.height);
        // A taller frame since the last key may have moved the end up.
        self.top = self.top.min(last);
        match code {
            KeyCode::Esc => return Step::Close,
            KeyCode::Enter => {
                return approve_command(self)
                    .map_or(Step::Stay, |command| Step::Send(Box::new(command)));
            }
            KeyCode::Up => self.top = self.top.saturating_sub(1),
            KeyCode::Down => self.top = (self.top + 1).min(last),
            KeyCode::PageUp => self.top = self.top.saturating_sub(page),
            KeyCode::PageDown => self.top = (self.top + page).min(last),
            KeyCode::Home => self.top = 0,
            KeyCode::End => self.top = last,
            KeyCode::Backspace => {
                self.answer.pop();
            }
            // Uncapped: a cap would turn "yes" plus a dropped tail into "yes".
            KeyCode::Char(c) if self.seen_end() => self.answer.push(c),
            _ => {}
        }
        Step::Stay
    }
}

/// The approval of the plan `dialog` shows, as `warden agent approve`
/// sends it: only after its last line has been on screen and the answer is
/// `yes`, with the hash of the plan shown.
pub(crate) fn approve_command(dialog: &ApprovalDialog) -> Option<IpcCommand> {
    (dialog.seen_end() && dialog.answer.trim() == "yes").then(|| IpcCommand::AgentApprove {
        id: dialog.plan.id.clone(),
        plan_hash: dialog.plan.plan_hash.clone(),
        via: Via::Tui,
    })
}

/// How an approve or a reject ended, read as `warden agent approve` and
/// `warden agent reject` read it. The texts are the CLI's.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Applied, or rejected.
    Done(String),
    /// The engine aborted the change: nothing changed.
    NotApplied(String),
    /// The daemon refused it, in its own words.
    Refused(String),
    /// It may or may not have applied. Never sent again by itself.
    Unknown(String),
    /// No answer, and nothing says the daemon read the request.
    Failed(String),
}

impl Outcome {
    /// Only a refusal reads the pending plans again; an unknown outcome
    /// never does, so nothing leads to a second send.
    pub(crate) fn refetch(&self) -> bool {
        matches!(self, Self::Refused(_))
    }

    /// What the CLI prints for it.
    pub(crate) fn text(&self) -> &str {
        match self {
            Self::Done(text)
            | Self::NotApplied(text)
            | Self::Refused(text)
            | Self::Unknown(text)
            | Self::Failed(text) => text,
        }
    }
}

/// The banner over a plan the daemon now holds under another hash.
pub(crate) const CHANGED: &str = "This plan changed. Review it again.";

/// The plan `id` in a fresh `AgentPending` reply, or why there is none, in
/// the words of `warden agent approve`.
pub(crate) fn plan_in(reply: anyhow::Result<IpcResponse>, id: &str) -> Result<PendingPlan, String> {
    let safe = |text: &str| terminal_safe(text).into_owned();
    match reply {
        Ok(IpcResponse::Agent {
            reply: AgentReply::Pending { plans, .. },
        }) => plans.into_iter().find(|plan| plan.id == id).ok_or_else(|| {
            format!(
                "No pending plan has the id {}. It may have expired, or been approved or \
                 rejected.",
                safe(id)
            )
        }),
        Ok(IpcResponse::Error { message }) => Err(format!("error: {}", safe(&message))),
        Ok(_) => Err("error: the daemon sent a reply of another kind".into()),
        Err(error) => Err(format!("error: {}", safe(&format!("{error:#}")))),
    }
}

/// The dialog after the daemon refused its approval with `refusal`, from a
/// fresh read of the plan. A new hash is a new plan: shown from the top,
/// read to its end and answered again. The same hash keeps the view and
/// drops the answer. A plan that is gone gives the lines shown instead.
pub(crate) fn after_refusal(
    dialog: ApprovalDialog,
    refusal: String,
    fresh: Result<PendingPlan, String>,
) -> Result<ApprovalDialog, Vec<String>> {
    match fresh {
        Ok(plan) if plan.plan_hash != dialog.plan.plan_hash => {
            let mut next = ApprovalDialog::new(plan);
            next.banner = Some(format!("{CHANGED} {refusal}"));
            Ok(next)
        }
        Ok(_) => {
            let mut same = dialog;
            same.answer.clear();
            same.banner = Some(refusal);
            Ok(same)
        }
        Err(why) => Err(vec![refusal, why]),
    }
}

/// The request a reply answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verb {
    Approve,
    Reject,
}

/// `reply` to `verb` as the CLI reads it: only a lost reply to a sent
/// request is an unknown outcome; any other transport error is a failure,
/// and a reply meant for the other verb is one too.
pub(crate) fn outcome(verb: Verb, reply: anyhow::Result<IpcResponse>) -> Outcome {
    let safe = |text: &str| terminal_safe(text).into_owned();
    let unknown = |operation: &str, why: String| {
        Outcome::Unknown(format!(
            "The outcome of operation {} is unknown{why}: check the policy journal before you \
             plan this change again.",
            safe(operation)
        ))
    };
    let other_kind = || Outcome::Failed("error: the daemon sent a reply of another kind".into());
    match reply {
        Ok(IpcResponse::Agent { reply }) => match (verb, reply) {
            (Verb::Approve, AgentReply::Approved { receipt }) => match receipt.persistence {
                PersistenceState::Committed => Outcome::Done(format!(
                    "Applied as operation {}; config revision {}, activation {}.",
                    safe(&receipt.operation_id),
                    safe(&receipt.config_revision),
                    safe(&receipt.activation.state)
                )),
                PersistenceState::Aborted => Outcome::NotApplied(format!(
                    "The change of operation {} was aborted. Nothing changed.",
                    safe(&receipt.operation_id)
                )),
                PersistenceState::Prepared | PersistenceState::DurabilityUncertain => {
                    unknown(&receipt.operation_id, String::new())
                }
            },
            (
                Verb::Approve,
                AgentReply::Unknown {
                    operation_id,
                    message,
                },
            ) => unknown(&operation_id, format!(" ({})", safe(&message))),
            (Verb::Reject, AgentReply::Rejected { id }) => Outcome::Done(format!(
                "Rejected plan {}. Nothing changed; the agent sees it as rejected.",
                safe(&id)
            )),
            _ => other_kind(),
        },
        Ok(IpcResponse::Error { message }) => {
            Outcome::Refused(format!("error: {}", safe(&message)))
        }
        Ok(_) => other_kind(),
        Err(error) if reply_lost(&error) => {
            Outcome::Unknown(format!("error: {}", safe(&format!("{error:#}"))))
        }
        Err(error) => Outcome::Failed(format!("error: {}", safe(&format!("{error:#}")))),
    }
}

/// The "Credential now" row: the credential that submitted the plan as the
/// daemon runs it now, matched by id, since a name can come back after a
/// revoke.
pub(crate) fn credential_now(plan: &PendingPlan, access: Option<&AgentAccessStatus>) -> String {
    if plan.credential_id.is_empty() {
        return "Credential now: credential unknown (this daemon sends no credential id)".into();
    }
    let Some(access) = access else {
        return "Credential now: unknown (no agent status from the daemon)".into();
    };
    let found = access
        .credentials
        .iter()
        .find(|c| c.id == plan.credential_id);
    let Some(credential) = found else {
        return format!(
            "Credential now: {} is not in the running credentials",
            plan.credential_id
        );
    };
    let level = crate::tui::agent_access::levels::of(credential)
        .map_or_else(|| credential.level.clone(), |row| row.label.to_owned());
    let mut facts = vec![credential.name.clone(), level];
    facts.push(match (&credential.expires, credential.expired) {
        (_, true) => "EXPIRED".into(),
        (Some(day), false) => format!("expires {day}"),
        (None, false) => "no expiry".into(),
    });
    facts.push(match &credential.last_used {
        Some(at) => format!("last used {}", short_time(at)),
        None => "never used".into(),
    });
    format!("Credential now: {}", facts.join(", "))
}

/// The headings of the list columns.
const HEADINGS: [&str; 4] = ["agent", "submitted", "expires", "change"];

/// The credential, the submit time and the expiry of `plan` as the list
/// columns show them, each at most 20 cells. An older daemon sends no
/// submit time: that column stays empty.
fn column_values(plan: &PendingPlan, now: OffsetDateTime) -> [String; 3] {
    let sent = match plan.submitted.as_str() {
        "" => String::new(),
        at => ago(at, now),
    };
    let expires = expiry(&plan.expires, now);
    [
        plan.credential_name.as_str(),
        sent.as_str(),
        expires.as_str(),
    ]
    .map(|value| fit(&terminal_safe(value), 20))
}

/// The width of the first three list columns over `plans`: the widest
/// value, at least the heading.
pub(crate) fn column_widths<'a>(
    plans: impl IntoIterator<Item = &'a PendingPlan>,
    now: OffsetDateTime,
) -> [usize; 3] {
    let mut widths = [HEADINGS[0], HEADINGS[1], HEADINGS[2]].map(width);
    for plan in plans {
        for (cells, value) in widths.iter_mut().zip(column_values(plan, now)) {
            *cells = (*cells).max(width(&value));
        }
    }
    widths
}

/// `values` padded to `widths`, each followed by two spaces.
fn aligned(values: [&str; 3], widths: [usize; 3]) -> String {
    values
        .iter()
        .zip(widths)
        .map(|(value, cells)| format!("{}  ", pad(value, cells)))
        .collect()
}

/// The heading row of the list, over the columns of [`plan_rows`].
pub(crate) fn heading_row(widths: [usize; 3], cells: usize) -> String {
    let head = aligned([HEADINGS[0], HEADINGS[1], HEADINGS[2]], widths);
    fit(&format!("{head}{}", HEADINGS[3]), cells)
}

/// What the list says of a plan whose daemon sent no summary.
const UNREAD: &str = "open it to read the plan";

/// The two list rows of `plan` in `cells` columns: the credential, when it
/// was submitted and when it expires, in columns `widths` wide, its first
/// operation with the count of the rest, then the ids. The count is never
/// cut.
pub(crate) fn plan_rows(
    plan: &PendingPlan,
    widths: [usize; 3],
    cells: usize,
    now: OffsetDateTime,
) -> [String; 2] {
    let [name, sent, expires] = column_values(plan, now);
    // A narrow column cuts the head, never the count.
    let head = fit(
        &aligned([&name, &sent, &expires], widths),
        cells.saturating_sub(width(&more(plan))),
    );
    let credential = match plan.credential_id.as_str() {
        "" => "credential unknown",
        id => id,
    };
    [
        format!(
            "{head}{}",
            summary_fit(plan, cells.saturating_sub(width(&head)))
        ),
        fit(
            &format!("  plan {}, credential {credential}", plan.id),
            cells,
        ),
    ]
}

/// The first operation of `plan` cut to `cells`, with the count of the
/// rest, which is never cut.
pub(crate) fn summary_fit(plan: &PendingPlan, cells: usize) -> String {
    let more = more(plan);
    let summary = match plan.summary.as_str() {
        "" => UNREAD,
        summary => summary,
    };
    format!("{}{more}", fit(summary, cells.saturating_sub(width(&more))))
}

/// `" +N more"` for the operations after the one in the summary.
fn more(plan: &PendingPlan) -> String {
    match plan.more {
        0 => String::new(),
        n => format!(" +{n} more"),
    }
}

/// When a plan that expires at `expires` (RFC 3339) does, from `now`.
fn expiry(expires: &str, now: OffsetDateTime) -> String {
    let Ok(at) = OffsetDateTime::parse(expires, &Rfc3339) else {
        return expires.to_owned();
    };
    match (at - now).whole_minutes() {
        ..=0 => "now".into(),
        minutes => format!("in {}", span(minutes)),
    }
}

/// How long before `now` the time `at` (RFC 3339) was, or `at` as it came.
fn ago(at: &str, now: OffsetDateTime) -> String {
    let Ok(then) = OffsetDateTime::parse(at, &Rfc3339) else {
        return at.to_owned();
    };
    match (now - then).whole_minutes() {
        ..=0 => "just now".into(),
        minutes => format!("{} ago", span(minutes)),
    }
}

/// `at` (RFC 3339) as `YYYY-MM-DD HH:MM` UTC, or as it came when it does
/// not parse or UTC cannot hold it (`to_offset` would panic past year 9999).
fn short_time(at: &str) -> String {
    OffsetDateTime::parse(at, &Rfc3339)
        .ok()
        .and_then(|at| at.checked_to_offset(time::UtcOffset::UTC))
        .map_or_else(
            || terminal_safe(at).into_owned(),
            |utc| format!("{} UTC", crate::tui::backup_restore_modal::format_date(utc)),
        )
}
