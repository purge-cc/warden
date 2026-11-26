//! What the TUI knows about agent access besides the status block: the plans
//! waiting for the operator and the recent agent notices, read with
//! `AgentPending`, and the lines the dashboard and the header make from them.

use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::ipc::protocol::AgentAccessStatus;
use crate::mcp::approval_wire::{NoticeLine, PendingPlan};
use crate::mcp::notices::NoticeKind;
use crate::tui::app::App;
use crate::tui::jobs::ReadResource;
use crate::tui::text::terminal_safe;

/// Where the header and the dashboard send the operator to answer a waiting
/// plan: Configuration › Agents, where `A` gives the first agent with one
/// the focus. Short, so the notices after it still fit the header at 120
/// columns.
pub(crate) const WAITING_PLANS_HINT: &str = "open Agents";

/// A notice leaves the header after this long.
const RECENT: Duration = Duration::minutes(15);
/// Most notice groups the header names; the rest are counted.
const HEADER_GROUPS: usize = 2;

/// Kinds that mean an agent changed something or hit a limit.
const HEADER_KINDS: [NoticeKind; 3] = [
    NoticeKind::AutonomousApply,
    NoticeKind::LimitHit,
    NoticeKind::FlushLimitHit,
];
/// Kinds that count as an agent action for "last action"; an expired or
/// rejected plan is not one.
const ACTION_KINDS: [NoticeKind; 4] = [
    NoticeKind::AutonomousApply,
    NoticeKind::LimitHit,
    NoticeKind::FlushLimitHit,
    NoticeKind::PendingSubmitted,
];

/// One `AgentPending` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentPendingPage {
    pub(crate) plans: Vec<PendingPlan>,
    pub(crate) notices: Vec<NoticeLine>,
}

/// `page` is `None` until the first read and after a failed one.
#[derive(Debug, Clone, Default)]
pub(crate) struct AgentState {
    pub(crate) page: Option<AgentPendingPage>,
}

/// Where the newest agent activity came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActionSource {
    Notice,
    CredentialUse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LastAction {
    pub(crate) at: OffsetDateTime,
    pub(crate) source: ActionSource,
}

/// The agent-access block of the daemon's status, when the daemon has one.
pub(crate) fn access(app: &App) -> Option<&AgentAccessStatus> {
    app.daemon_status.as_ref()?.agent_access.as_ref()
}

/// The last page read; `None` before the first read and after a failed one.
pub(crate) fn pending(app: &App) -> Option<&AgentPendingPage> {
    app.agent.page.as_ref()
}

/// The text of the last failed `AgentPending` read.
pub(crate) fn pending_error(app: &App) -> Option<&str> {
    app.read_jobs.as_ref()?.error(ReadResource::AgentPending)
}

fn is_kind(notice: &NoticeLine, kinds: &[NoticeKind]) -> bool {
    kinds.iter().any(|kind| kind.text() == notice.text)
}

fn parse(at: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(at, &Rfc3339).ok()
}

/// The newer of the newest agent-action notice and the newest credential use.
/// A tie goes to the notice.
pub(crate) fn last_action(app: &App) -> Option<LastAction> {
    let noticed = pending(app)
        .into_iter()
        .flat_map(|page| &page.notices)
        .filter(|notice| is_kind(notice, &ACTION_KINDS))
        .filter_map(|notice| parse(&notice.at))
        .max();
    let used = access(app)?
        .credentials
        .iter()
        .filter_map(|credential| parse(credential.last_used.as_deref()?))
        .max();
    match (noticed, used) {
        (Some(noticed), Some(used)) if used > noticed => Some(LastAction {
            at: used,
            source: ActionSource::CredentialUse,
        }),
        (Some(at), _) => Some(LastAction {
            at,
            source: ActionSource::Notice,
        }),
        (None, Some(at)) => Some(LastAction {
            at,
            source: ActionSource::CredentialUse,
        }),
        (None, None) => None,
    }
}

/// Recent notices of one credential and kind.
struct NoticeGroup<'a> {
    credential_name: &'a str,
    text: &'a str,
    count: usize,
    newest_seq: u64,
}

/// The header kinds from the last 15 minutes, folded by credential and text,
/// newest group first. A time that does not parse counts as recent, so a
/// notice is never hidden by a bad stamp.
fn recent_groups(notices: &[NoticeLine], now: OffsetDateTime) -> Vec<NoticeGroup<'_>> {
    let mut groups: Vec<NoticeGroup<'_>> = Vec::new();
    for notice in notices {
        if !is_kind(notice, &HEADER_KINDS) || !parse(&notice.at).is_none_or(|at| now - at <= RECENT)
        {
            continue;
        }
        match groups
            .iter_mut()
            .find(|g| g.credential_name == notice.credential_name && g.text == notice.text)
        {
            Some(group) => {
                group.count += 1;
                group.newest_seq = group.newest_seq.max(notice.seq);
            }
            None => groups.push(NoticeGroup {
                credential_name: &notice.credential_name,
                text: &notice.text,
                count: 1,
                newest_seq: notice.seq,
            }),
        }
    }
    groups.sort_by_key(|group| std::cmp::Reverse(group.newest_seq));
    groups
}

/// The plans that wait for the operator, as the header, the dashboard and
/// the Approvals column count them. Plans wait while access is off too. A
/// read-only node never holds plans, so it counts none.
pub(crate) fn waiting(app: &App) -> usize {
    match (access(app), pending(app)) {
        (Some(access), Some(page)) if !access.read_only => page.plans.len(),
        _ => 0,
    }
}

/// Header items for waiting plans and recent agent notices, empty when there
/// is nothing to say.
pub(crate) fn header_items(app: &App, now: OffsetDateTime) -> Vec<String> {
    let (Some(_), Some(page)) = (access(app), pending(app)) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    let waiting = waiting(app);
    if waiting > 0 {
        let lead = if waiting == 1 {
            "1 agent plan waits for approval".to_owned()
        } else {
            format!("{waiting} agent plans wait for approval")
        };
        items.push(format!("{lead}: {WAITING_PLANS_HINT}"));
    }
    let groups = recent_groups(&page.notices, now);
    for group in groups.iter().take(HEADER_GROUPS) {
        let text = group.text.trim_end_matches('.');
        let name = terminal_safe(group.credential_name);
        items.push(if group.count == 1 {
            format!("agent {name}: {text}")
        } else {
            format!("agent {name}: {text} ({} notices)", group.count)
        });
    }
    let hidden: usize = groups.iter().skip(HEADER_GROUPS).map(|g| g.count).sum();
    if hidden > 0 {
        items.push(format!(
            "+{hidden} more agent notice{}",
            if hidden == 1 { "" } else { "s" }
        ));
    }
    items
}

#[cfg(test)]
#[path = "tests/agent_state_tests.rs"]
pub(crate) mod tests;
