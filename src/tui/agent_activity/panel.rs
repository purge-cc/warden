//! The approvals section of Configuration › Agents, under the selected
//! agent's details: that agent's plans that wait for approval as the last
//! `AgentPending` read gave them, its journal entries, and the requests its
//! keys send, each as `warden agent approve` and `warden agent reject` send
//! it.

use std::path::Path;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::journal::{Journal, FOOTER_LISTED, FOOTER_NONE, FOOTER_OLDER, JOURNAL_FOOTER};
use super::{after_refusal, outcome, plan_in, ApprovalDialog, Outcome, Step, Verb};
use crate::config::journal::JournalEntry;
use crate::config::journal::{JournalCursor, JournalPage};
use crate::ipc::protocol::{AgentCredentialStatus, IpcCommand, IpcResponse};
use crate::ipc::socket_client::send_command;
use crate::mcp::approval_wire::{PendingPlan, Via};
use crate::tui::actions::{self, Surface};
use crate::tui::agent_state;
use crate::tui::app::App;
use crate::tui::jobs::ReadResource;
use crate::tui::reads;
use crate::tui::text::terminal_safe;

pub(crate) const NONE_WAITING: &str = "No plan of this agent waits for your approval.";
const UNAVAILABLE: &str = "Agent status unavailable: the daemon sent no agent access state.";
const READING: &str = "Reading the plans that wait for approval.";
const READING_JOURNAL: &str = "Reading the journal.";
const BUSY: &str = "another change is still running; wait for it";

/// The two lists of the section, shown one at a time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Part {
    #[default]
    Pending,
    Journal,
}

/// What the section remembers between frames.
#[derive(Debug, Clone, Default)]
pub(crate) struct Activity {
    /// The section has the focus: its keys go to its list.
    pub(crate) focus: bool,
    pub(crate) part: Part,
    /// The agent changes read so far.
    pub(crate) journal: Journal,
    /// The id of the highlighted plan: the first plan when it is `None`
    /// or names a plan the list no longer has.
    pub(crate) selected: Option<String>,
    pub(crate) dialog: Option<ApprovalDialog>,
    pub(crate) reject: Option<Reject>,
    /// What the last open, approve or reject said: shown until Enter or
    /// Esc, and not cleared by any other key.
    pub(crate) result: Vec<String>,
    /// The agent whose approvals ← or a click on the details left, and the
    /// plan highlighted: → straight back on the same agent finds them as
    /// they were. The list, another agent or another leaf forget it.
    pub(crate) back_from: Option<(String, Option<String>)>,
}

/// The question before a reject.
#[derive(Debug, Clone)]
pub(crate) struct Reject {
    pub(crate) plan: PendingPlan,
    /// True when the Reject button has focus. The question opens on Cancel.
    pub(crate) primary: bool,
}

/// Whether the section has the focus, on screen.
fn in_front(app: &App) -> bool {
    crate::tui::tabs::agents::approvals_focused(app)
}

/// Whether a dialog, a reject question or a result of the section with the
/// focus is open: it owns every key and click. One the section does not
/// draw owns none.
pub(crate) fn modal(activity: &Activity) -> bool {
    activity.focus
        && (activity.dialog.is_some() || activity.reject.is_some() || !activity.result.is_empty())
}

/// Give the section the focus, on the plans of the selected agent. Coming
/// from elsewhere it reads the newest journal page again.
pub(crate) fn focus(app: &mut App) {
    let activity = &mut app.agents.activity;
    let arriving = !activity.focus;
    activity.focus = true;
    activity.part = Part::Pending;
    activity.selected = None;
    activity.back_from = None;
    crate::tui::detail_panel::focus(app, crate::tui::app::Leaf::Agents);
    if arriving {
        app.agents.activity.journal = Journal::default();
        reads::request_agent_journal(app, None);
    }
}

/// Give the section the focus back from the agent's details. After ← or a
/// click on the details of the same agent, the highlight is on its plan,
/// or on the first when that one is gone, and the part and the journal
/// pages are as they were: the journal is read again only when it has no
/// page. Else as [`focus`].
pub(crate) fn resume(app: &mut App) {
    let here = crate::tui::agent_access::focused(app).map(|agent| agent.id.clone());
    let Some((_, plan)) =
        (app.agents.activity.back_from.take()).filter(|(agent, _)| Some(agent) == here.as_ref())
    else {
        return focus(app);
    };
    let activity = &mut app.agents.activity;
    activity.focus = true;
    activity.selected = plan;
    crate::tui::detail_panel::focus(app, crate::tui::app::Leaf::Agents);
    if wants_journal(app) {
        reads::request_agent_journal(app, None);
    }
}

/// Forget the approvals left for the details: back from the list, another
/// agent or another leaf they start over.
pub(crate) fn forget(app: &mut App) {
    app.agents.activity.back_from = None;
}

/// A click on the agent's details: back to them as ← does, unless a read,
/// approval or reject of the section is still attached, which keeps the
/// focus as the busy gate keeps it from ←.
pub(crate) fn click_details(app: &mut App) {
    let attached = app
        .pending_action
        .as_ref()
        .is_some_and(|pending| pending.surface == Surface::AgentApproval && !pending.detached);
    if app.agents.activity.focus && !attached {
        back_to_details(app);
    }
}

/// Back to the list of agents. A plan still being read opens nothing.
fn leave(app: &mut App) {
    back_to_details(app);
    app.agents.activity.back_from = None;
    app.mouse.blur_detail(crate::tui::app::Leaf::Agents);
}

/// Back to the agent's details, which keep the focus. A plan still being
/// read opens nothing.
fn back_to_details(app: &mut App) {
    detach_request(app);
    let plan = highlighted(app);
    app.agents.activity.back_from =
        crate::tui::agent_access::focused(app).map(|agent| (agent.id.clone(), plan));
    app.agents.activity.focus = false;
}

/// Detach a running read, approval or reject of the section: it goes on,
/// and says what it did on the status line. The selection is about to
/// leave the agent it was sent for.
pub(crate) fn detach_request(app: &mut App) {
    if let Some(pending) = app
        .pending_action
        .as_mut()
        .filter(|pending| pending.surface == Surface::AgentApproval)
    {
        pending.detached = true;
    }
}

/// Whether `plan` may open now: the section is in front and the selected
/// agent sent it, so a plan read for one agent never opens over another.
fn opens_here(app: &App, plan: &PendingPlan) -> bool {
    in_front(app)
        && crate::tui::agent_access::focused(app).is_some_and(|agent| belongs(plan, agent))
}

/// Whether the section with the focus has no journal page yet, so it reads
/// one. A secondary refuses the read, and that refusal is what its journal
/// shows.
pub(crate) fn journal_missing(app: &App) -> bool {
    in_front(app) && app.agents.activity.journal.page.is_none()
}

/// Whether the heartbeat reads the journal again: a mutation drops the read
/// that was running. A secondary keeps the one refusal it got.
pub(crate) fn wants_journal(app: &App) -> bool {
    journal_missing(app) && crate::tui::agent_access::read_only_line(app).is_none()
}

/// Take the reply to a journal read made with `before`.
pub(crate) fn journal_read(app: &mut App, before: Option<&JournalCursor>, page: JournalPage) {
    app.agents.activity.journal.accept(before, page);
}

/// The lines the journal shows instead of a list: no agent status, the
/// refusal of a secondary with the daemon's own text, a read in flight or
/// the text of a failed one. `None` when the list can be drawn.
pub(crate) fn journal_instead(app: &App, journal: &Journal) -> Option<Vec<String>> {
    if agent_state::access(app).is_none() {
        return Some(vec![UNAVAILABLE.into()]);
    }
    let error = journal_error(app);
    if let Some(line) = crate::tui::agent_access::read_only_line(app) {
        return Some(std::iter::once(line).chain(error).collect());
    }
    match (&journal.page, error) {
        (Some(_), _) => None,
        (None, Some(error)) => Some(vec![error]),
        (None, None) => Some(vec![READING_JOURNAL.into()]),
    }
}

/// The journal entries of the selected agent read so far, and whether they
/// are its own: from a daemon whose entries name no agent, every entry,
/// with `false`.
pub(crate) fn journal_entries<'a>(
    app: &App,
    page: &'a JournalPage,
) -> (Vec<&'a JournalEntry>, bool) {
    if page
        .entries
        .iter()
        .all(|entry| entry_agent(entry).is_none())
    {
        return (page.entries.iter().collect(), page.entries.is_empty());
    }
    let id = crate::tui::agent_access::focused(app).map(|agent| agent.id.as_str());
    let own = page
        .entries
        .iter()
        .filter(|entry| entry_agent(entry) == id && id.is_some())
        .collect();
    (own, true)
}

/// The credential id of the agent that made `entry`: the one it carries,
/// else the one its `mcp:` actor names. An entry names no agent by name.
fn entry_agent(entry: &JournalEntry) -> Option<&str> {
    entry
        .credential_id
        .as_deref()
        .or_else(|| entry.actor.strip_prefix("mcp:"))
}

/// The line under the journal list: a read in flight, the text of a failed
/// one, or what the last older page said.
pub(crate) fn journal_status(app: &App, journal: &Journal) -> Option<String> {
    if journal_loading(app) {
        return Some(READING_JOURNAL.into());
    }
    journal_error(app).or_else(|| journal.note(listed(app, journal)).map(str::to_owned))
}

/// Whether the journal lists an entry of the selected agent.
fn listed(app: &App, journal: &Journal) -> bool {
    journal
        .page
        .as_ref()
        .is_some_and(|page| !journal_entries(app, page).0.is_empty())
}

/// The journal keys that work now: lines standing in for the list leave
/// only the switch to the plans, and `n` waits for the read that is running.
fn journal_footer(app: &App, journal: &Journal) -> &'static str {
    if journal_instead(app, journal).is_some() {
        return FOOTER_NONE;
    }
    match journal.footer(listed(app, journal)) {
        JOURNAL_FOOTER if journal_loading(app) => FOOTER_LISTED,
        FOOTER_OLDER if journal_loading(app) => FOOTER_NONE,
        footer => footer,
    }
}

fn journal_loading(app: &App) -> bool {
    app.read_jobs
        .as_ref()
        .is_some_and(|jobs| jobs.is_loading(ReadResource::AgentJournal))
}

/// The text of the last failed journal read, unless a newer one is running.
fn journal_error(app: &App) -> Option<String> {
    let error = app.read_jobs.as_ref()?.error(ReadResource::AgentJournal)?;
    (!journal_loading(app)).then(|| format!("error: {}", terminal_safe(error)))
}

/// Whether `plan` is one of `credential`'s: by id, or by name from a
/// daemon that sends no id.
pub(crate) fn belongs(plan: &PendingPlan, credential: &AgentCredentialStatus) -> bool {
    match plan.credential_id.as_str() {
        "" => plan.credential_name == credential.name,
        id => id == credential.id,
    }
}

/// The plans of the selected agent the list shows, or the line shown
/// instead. Without agent status, on a secondary or after a refused read
/// there is no plan, so no key can approve or reject one.
pub(crate) fn shown(app: &App) -> Result<Vec<&PendingPlan>, String> {
    if agent_state::access(app).is_none() {
        return Err(UNAVAILABLE.into());
    }
    if let Some(line) = crate::tui::agent_access::read_only_line(app) {
        return Err(line);
    }
    if let Some(error) = agent_state::pending_error(app) {
        return Err(format!("error: {}", terminal_safe(error)));
    }
    let page = agent_state::pending(app).ok_or_else(|| READING.to_owned())?;
    let Some(agent) = crate::tui::agent_access::focused(app) else {
        return Ok(Vec::new());
    };
    Ok(page
        .plans
        .iter()
        .filter(|plan| belongs(plan, agent))
        .collect())
}

/// A click on plan `index` of the list gives the section the focus and
/// selects the plan, unless a request of the section runs.
pub(crate) fn select(app: &mut App, index: usize) {
    let Some(id) = shown(app)
        .ok()
        .and_then(|plans| plans.get(index).map(|plan| plan.id.clone()))
    else {
        return;
    };
    // The plan being read keeps the highlight until its dialog opens.
    if app
        .pending_action
        .as_ref()
        .is_some_and(|pending| pending.surface == Surface::AgentApproval && !pending.detached)
    {
        return;
    }
    if !app.agents.activity.focus {
        focus(app);
    }
    let activity = &mut app.agents.activity;
    activity.part = Part::Pending;
    activity.selected = Some(id);
}

/// The id of the plan the list highlights, while the list is on screen.
pub(crate) fn selected_plan(app: &App) -> Option<String> {
    (app.agents.activity.part == Part::Pending).then(|| highlighted(app))?
}

/// The id of the plan the highlight is on, in either part.
fn highlighted(app: &App) -> Option<String> {
    let plans = shown(app).ok()?;
    plans
        .get(at(&app.agents.activity, &plans))
        .map(|plan| plan.id.clone())
}

/// The position of the highlighted plan in `plans`: the first when no plan
/// is highlighted or the list no longer has it.
pub(super) fn at(activity: &Activity, plans: &[&PendingPlan]) -> usize {
    plans
        .iter()
        .position(|plan| activity.selected.as_deref() == Some(plan.id.as_str()))
        .unwrap_or(0)
}

/// Ctrl+C quits from anywhere in the section; `q` only where it is not
/// typed into the answer.
pub(crate) fn quits(app: &App, key: KeyEvent) -> bool {
    let ctrl_c = key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
    ctrl_c || (key.code == KeyCode::Char('q') && app.agents.activity.dialog.is_none())
}

/// Close what an accepted request had on screen: the dialog or the reject
/// question, else the section's focus. The outcome goes to the status
/// line.
pub(crate) fn detach(app: &mut App) {
    let activity = &mut app.agents.activity;
    if activity.dialog.is_some() || activity.reject.is_some() {
        activity.dialog = None;
        activity.reject = None;
    } else {
        leave(app);
    }
}

/// The footer for the section with the focus, or `None` when it has none.
pub(crate) fn footer_hint(app: &App) -> Option<&'static str> {
    if !in_front(app) {
        return None;
    }
    let activity = &app.agents.activity;
    Some(if activity.dialog.is_some() {
        "\u{2191}\u{2193} PgUp/PgDn Home/End scroll"
    } else if activity.reject.is_some() {
        "\u{2190}\u{2192} choose \u{b7} Enter confirm \u{b7} Esc cancel"
    } else if !activity.result.is_empty() {
        "Enter/Esc close"
    } else if activity.part == Part::Journal {
        journal_footer(app, &activity.journal)
    } else if shown(app).is_ok_and(|plans| !plans.is_empty()) {
        "Enter open \u{b7} d reject \u{b7} j journal \u{b7} Esc list"
    } else {
        "\u{2191} details \u{b7} j journal \u{b7} Esc list"
    })
}

/// The dialog, the reject question or a result owns every key while it is
/// open; the keys it does not bind do nothing.
pub(crate) async fn handle_key(app: &mut App, key: KeyEvent, socket: &Path) {
    let activity = &mut app.agents.activity;
    if let Some(dialog) = activity.dialog.as_mut() {
        // A chord is not typing.
        let chord = key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        if chord && matches!(key.code, KeyCode::Char(_)) {
            return;
        }
        match dialog.on_key(key.code) {
            Step::Stay => {}
            Step::Close => activity.dialog = None,
            Step::Send(command) => {
                let id = dialog.plan().id.clone();
                approve(app, id, *command, socket).await;
            }
        }
        return;
    }
    if let Some(reject) = activity.reject.as_mut() {
        match crate::tui::confirmation_key(&mut reject.primary, key.code) {
            // Only Enter on the Reject button rejects; no typed letter does.
            KeyCode::Char('y') if key.code == KeyCode::Enter => {
                let id = reject.plan.id.clone();
                activity.reject = None;
                send_reject(app, id, socket).await;
            }
            KeyCode::Esc => activity.reject = None,
            _ => {}
        }
        return;
    }
    if !activity.result.is_empty() && matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
        activity.result.clear();
    }
}

/// A key of the section with the focus and nothing open over it: its list,
/// `j`, ← back to the details and Esc back to the list of agents. False for
/// a key it does not bind, which goes on to the leaf.
pub(crate) async fn section_key(app: &mut App, key: KeyEvent, socket: &Path) -> bool {
    let activity = &mut app.agents.activity;
    match key.code {
        KeyCode::Esc => {
            leave(app);
            return true;
        }
        KeyCode::Left => {
            back_to_details(app);
            return true;
        }
        KeyCode::Char('j') => {
            activity.part = match activity.part {
                Part::Pending => Part::Journal,
                Part::Journal => Part::Pending,
            };
            return true;
        }
        _ => {}
    }
    if activity.part == Part::Journal {
        return journal_key(app, key.code);
    }
    let (at, ids): (usize, Vec<String>) = match shown(app) {
        Ok(plans) => (
            at(&app.agents.activity, &plans),
            plans.iter().map(|plan| plan.id.clone()).collect(),
        ),
        Err(_) => (0, Vec::new()),
    };
    let last = ids.len().saturating_sub(1);
    let selected = &mut app.agents.activity.selected;
    match key.code {
        // Above the first plan is the agent's details.
        KeyCode::Up if at == 0 => back_to_details(app),
        KeyCode::Up => *selected = ids.get(at - 1).cloned(),
        KeyCode::Down => *selected = ids.get((at + 1).min(last)).cloned(),
        KeyCode::Home => *selected = ids.first().cloned(),
        KeyCode::End => *selected = ids.last().cloned(),
        // Not the agent's level form.
        KeyCode::Char('e') => {}
        // Taken with no plan too: they never act on the agent from here.
        KeyCode::Enter | KeyCode::Char('d') | KeyCode::Delete => {
            let Some(plan) = shown(app)
                .ok()
                .and_then(|plans| plans.get(at).copied())
                .cloned()
            else {
                return true;
            };
            if key.code == KeyCode::Enter {
                open_plan(app, plan.id, socket).await;
            } else {
                app.agents.activity.reject = Some(Reject {
                    plan,
                    primary: false,
                });
            }
        }
        _ => return false,
    }
    true
}

/// The journal's keys: `n` reads the page older than the last one, unless a
/// read is running; ↑ above the first entry is the agent's details. With
/// lines standing in for the list, only ↑ acts.
fn journal_key(app: &mut App, code: KeyCode) -> bool {
    let activity = &mut app.agents.activity;
    match code {
        KeyCode::Up if activity.journal.selected == 0 => {
            back_to_details(app);
            return true;
        }
        // An entry has no action, and these keys never act on the agent
        // from here: no level form, no revoke.
        KeyCode::Enter | KeyCode::Char('e' | 'd') | KeyCode::Delete => return true,
        KeyCode::Up | KeyCode::Down | KeyCode::Home | KeyCode::End | KeyCode::Char('n') => {}
        _ => return false,
    }
    if journal_instead(app, &app.agents.activity.journal).is_some() {
        return true;
    }
    match code {
        KeyCode::Char('n') => {
            if !journal_loading(app) {
                if let Some(before) = app.agents.activity.journal.older() {
                    reads::request_agent_journal(app, Some(before));
                }
            }
        }
        code => {
            let count = app
                .agents
                .activity
                .journal
                .page
                .as_ref()
                .map_or(0, |page| journal_entries(app, page).0.len());
            app.agents.activity.journal.move_to(code, count);
        }
    }
    true
}

/// Read the plans again, as `warden agent approve` does, and open the
/// approval of `id` as that read gives it.
async fn open_plan(app: &mut App, id: String, socket: &Path) {
    let socket = socket.to_owned();
    let work = async move { send_command(&socket, &IpcCommand::AgentPending).await };
    let started = actions::dispatch(
        app,
        Surface::AgentApproval,
        "Reading the plan",
        work,
        move |app, attached, reply| {
            // Nothing opens for an operator who left while it read.
            if !attached {
                return;
            }
            match plan_in(reply, &id) {
                Ok(plan) if opens_here(app, &plan) => {
                    app.agents.activity.dialog = Some(ApprovalDialog::new(plan));
                }
                Ok(plan) => app.status_info(format!(
                    "Plan {} was read for an agent no longer selected: open it from its \
                     approvals",
                    terminal_safe(&plan.id)
                )),
                Err(why) if in_front(app) => app.agents.activity.result = vec![why],
                Err(why) => app.status_err(why),
            }
        },
    )
    .await;
    refused_when_busy(app, started);
}

/// Send the approval; after a refusal, read the plan once more so the
/// dialog shows what the daemon holds now. Nothing is ever sent again.
async fn approve(app: &mut App, id: String, command: IpcCommand, socket: &Path) {
    let socket = socket.to_owned();
    let work = async move {
        let read = outcome(Verb::Approve, send_command(&socket, &command).await);
        let fresh = match read.refetch() {
            true => Some(send_command(&socket, &IpcCommand::AgentPending).await),
            false => None,
        };
        (read, fresh)
    };
    let started = actions::dispatch(
        app,
        Surface::AgentApproval,
        "Approving the plan",
        work,
        move |app, attached, (read, fresh)| approved(app, attached, &id, read, fresh),
    )
    .await;
    refused_when_busy(app, started);
}

fn approved(
    app: &mut App,
    attached: bool,
    id: &str,
    read: Outcome,
    fresh: Option<anyhow::Result<IpcResponse>>,
) {
    // A detached approval has no dialog left to refresh.
    let dialog = app.agents.activity.dialog.take();
    match (read, fresh, dialog) {
        (Outcome::Refused(refusal), Some(fresh), Some(dialog)) => {
            match after_refusal(dialog, refusal, plan_in(fresh, id)) {
                Ok(dialog) => app.agents.activity.dialog = Some(dialog),
                Err(lines) => said(app, attached, lines, false),
            }
        }
        (read, ..) => {
            let done = matches!(read, Outcome::Done(_));
            said(app, attached, vec![read.text().to_owned()], done);
        }
    }
}

async fn send_reject(app: &mut App, id: String, socket: &Path) {
    let socket = socket.to_owned();
    let command = IpcCommand::AgentReject { id, via: Via::Tui };
    let work = async move { outcome(Verb::Reject, send_command(&socket, &command).await) };
    let started = actions::dispatch(
        app,
        Surface::AgentApproval,
        "Rejecting the plan",
        work,
        |app, attached, read| {
            let done = matches!(read, Outcome::Done(_));
            said(app, attached, vec![read.text().to_owned()], done);
        },
    )
    .await;
    refused_when_busy(app, started);
}

/// Show `lines` in the section while it has the focus. An operator who
/// closed the dialog or left the section while the request ran reads them
/// on the status line too; a section without the focus keeps no result,
/// which would take keys nobody sees it take.
fn said(app: &mut App, attached: bool, lines: Vec<String>, done: bool) {
    let front = in_front(app);
    if !attached || !front {
        let text = lines.join(" ");
        if done {
            app.status_ok(text);
        } else {
            app.status_err(text);
        }
    }
    let activity = &mut app.agents.activity;
    if front {
        activity.result = lines;
    }
    // A finished request may have added an entry to the journal.
    if done {
        activity.journal = Journal::default();
        if in_front(app) {
            reads::request_agent_journal(app, None);
        }
    }
}

fn refused_when_busy(app: &mut App, started: bool) {
    if !started {
        app.agents.activity.result = vec![BUSY.into()];
    }
}
