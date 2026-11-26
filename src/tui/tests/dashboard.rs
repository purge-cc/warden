use super::*;
use crate::resource_budget::ResourceBudgetSnapshot;
use crate::tui::app::DaemonStatus;
use ratatui::{backend::TestBackend, style::Modifier, Terminal};

fn dump_buffer(buf: &Buffer) -> String {
    (buf.area.y..buf.area.bottom())
        .map(|y| {
            (buf.area.x..buf.area.right())
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn draw(app: &mut App, width: u16, height: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|frame| render(frame, frame.area(), app)).unwrap();
    dump_buffer(term.backend().buffer())
}

fn healthy_app() -> App {
    let mut app = App::new();
    app.connected = true;
    app.last_status_read = Some(Instant::now());
    app.last_tracking_read = Some(Instant::now());
    app.last_lists_read = Some(Instant::now());
    app.daemon_status = Some(DaemonStatus {
        domain_count: 500_000,
        ..Default::default()
    });
    app
}

#[test]
fn every_card_is_reachable_by_scrolling_in_the_full_shell_after_resize() {
    let mut app = healthy_app();
    for (width, height) in [
        (80, 24),
        (80, 50),
        (100, 24),
        (160, 24),
        (120, 40),
        (140, 52),
        (200, 60),
        (240, 80),
        (119, 31),
        (120, 32),
        (121, 33),
        (80, 24),
    ] {
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        let mut seen = [false; 8];
        handle_key(&mut app, KeyCode::Home.into());
        for _ in 0..110 {
            term.draw(|f| crate::tui::ui::render(f, &mut app)).unwrap();
            let rendered = dump_buffer(term.backend().buffer());
            for (index, title) in TITLES.iter().enumerate() {
                seen[index] |= rendered.contains(title);
            }
            assert!(!rendered.contains("Enter details"));
            handle_key(&mut app, KeyCode::Down.into());
        }
        assert!(seen.iter().all(|seen| *seen), "{width}x{height}: {seen:?}");
    }
}

#[test]
fn switching_between_stacked_and_wide_keeps_the_visible_row() {
    let mut app = healthy_app();
    draw(&mut app, 120, 10);
    app.dashboard.scroll = 35;
    assert!(draw(&mut app, 120, 10).contains("DAILY QUERIES"));
    assert!(draw(&mut app, 80, 19).contains("TOP LISTS"));
    assert!(draw(&mut app, 120, 10).contains("DAILY QUERIES"));
}

#[test]
fn page_and_end_keys_scroll_without_selecting_or_opening_cards() {
    let mut app = healthy_app();
    draw(&mut app, 80, 19);
    handle_key(&mut app, KeyCode::PageDown.into());
    assert_eq!(app.dashboard.scroll, 17);
    handle_key(&mut app, KeyCode::End.into());
    assert!(draw(&mut app, 80, 19).contains("DAILY BLOCKED"));
    let scroll = app.dashboard.scroll;
    assert!(!handle_key(&mut app, KeyCode::Enter.into()));
    assert!(!handle_key(&mut app, KeyCode::Char('d').into()));
    assert_eq!(app.dashboard.scroll, scroll);
    handle_key(&mut app, KeyCode::Home.into());
    assert!(draw(&mut app, 80, 19).contains("SYSTEM"));
    assert_eq!(app.dashboard.scroll, 0);
}

#[test]
fn wide_dashboard_keeps_three_logical_rows_when_short() {
    let (rects, height) = panel_rects(120, 19);
    assert_eq!(height, 35);
    assert_eq!(rects[0].y, rects[2].y);
    assert_eq!(rects[3].y, rects[4].y);
    assert_eq!(rects[5].y, rects[7].y);
    assert!(rects[3].width > rects[4].width);
    let mut app = healthy_app();
    draw(&mut app, 120, 19);
    handle_key(&mut app, KeyCode::End.into());
    assert!(draw(&mut app, 120, 19).contains("DAILY BLOCKED"));
}

#[test]
fn zero_and_offset_rectangles_do_not_write_outside_their_viewport() {
    let mut app = App::new();
    for (width, height) in [(0, 0), (1, 1), (3, 2), (80, 24)] {
        let mut term = Terminal::new(TestBackend::new(100, 40)).unwrap();
        term.draw(|f| render(f, Rect::new(7, 5, width, height), &mut app))
            .unwrap();
        assert_eq!(term.backend().buffer()[(0, 0)].symbol(), " ");
    }
}

#[test]
fn query_types_keep_five_two_row_entries_in_dashboard_canvas() {
    let (rects, height) = panel_rects(80, 24);
    assert_eq!(rects[4].height, 14);
    assert_eq!(rects[5].y + 1, rects[4].bottom());
    assert!(height >= rects[7].bottom());
}

#[test]
fn top_list_subtitle_uses_the_full_copy_then_a_truthful_compact_copy() {
    assert_eq!(
        subtitle_text(top_lists_subtitle(Rect::new(0, 0, 44, 6))),
        "Attributed Last 24H Hits (Not Exclusive)"
    );
    assert_eq!(
        subtitle_text(top_lists_subtitle(Rect::new(0, 0, 38, 6))),
        "24H Attributed Hits (Nonexclusive)"
    );
}

#[test]
fn overview_has_no_hour_or_day_inspection_and_fits_the_wide_shell() {
    let mut app = healthy_app();
    app.dashboard.tracking_at = Some(100 * DAY + 12 * HOUR);
    assert!(!handle_key(&mut app, KeyCode::Left.into()));
    assert!(!handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Left, crossterm::event::KeyModifiers::SHIFT)
    ));
    let rendered = draw(&mut app, 164, 46);
    for title in TITLES {
        assert!(rendered.contains(title), "missing {title}");
    }
    assert_eq!(app.dashboard.scroll, 0);
    assert!(app.dashboard.content_height <= app.dashboard.viewport_height);
    let (cards, height) = panel_rects(164, app.dashboard.viewport_height);
    for card in cards {
        assert!(card.bottom() <= height);
        assert!(card.height >= 10);
    }
}

#[test]
fn all_card_titles_use_filled_role_bands_and_page_gutters() {
    let mut app = healthy_app();
    let mut term = Terminal::new(TestBackend::new(160, 47)).unwrap();
    term.draw(|f| render(f, f.area(), &mut app)).unwrap();
    let buffer = term.backend().buffer();
    let rendered = dump_buffer(buffer);
    for text in [
        "SYSTEM",
        "Service Status & DNS Upstreams",
        "RESOURCES",
        "CPU & Memory Usage",
        "BLOCK RATE",
        "Hourly Estimates",
        "●low ●mid ●high",
        "DNS TRAFFIC",
        "24H Queries · Total 0 · Blocked 0",
        "Total",
        "Blocked",
        "QUERY TYPES",
        "TOP LISTS",
        "Attributed Last 24H Hits (Not Exclusive)",
        "DAILY QUERIES",
        "0 Total Rolling Queries (Daily History)",
        "DAILY BLOCKED",
        "0 Total Rolling Blocked (Daily History)",
    ] {
        assert!(
            rendered.contains(text),
            "missing dashboard band text: {text}\n{rendered}"
        );
    }
    let (rects, _) = panel_rects(160, 47);
    for (index, rect) in rects.into_iter().enumerate() {
        assert_eq!(buffer[(rect.x, rect.y)].bg, T.bg_main);
        assert_eq!(buffer[(rect.x + 1, rect.y + 1)].fg, T.text_inverse);
        assert!(buffer[(rect.x + 1, rect.y + 1)]
            .modifier
            .contains(Modifier::BOLD));
        let role = match index {
            0..=2 => crate::tui::theme::CardRole::Summary,
            3 | 4 => crate::tui::theme::CardRole::Analytics,
            _ => crate::tui::theme::CardRole::History,
        };
        assert_eq!(buffer[(rect.x + 1, rect.y + 1)].bg, T.card_title_bg(role));
        assert_eq!(
            buffer[(rect.x + 1, rect.y + 2)].bg,
            T.card_subtitle_bg(role)
        );
    }
    // Stacked at the 80-column floor, the subtitle still closes with the legend.
    let stacked = draw(&mut app, 80, 50);
    assert!(
        stacked
            .lines()
            .any(|line| line.trim_start().starts_with("Hourly Estimates")
                && line.trim_end().ends_with("●low ●mid ●high")),
        "{stacked}"
    );
}

fn resources(app: &App) -> Buffer {
    let area = Rect::new(0, 0, 46, 13);
    let mut buffer = Buffer::empty(area);
    render_resources(&mut buffer, area, app);
    buffer
}

#[test]
fn ram_values_distinguish_missing_zero_and_list_allocations_from_resident_memory() {
    let mut app = healthy_app();
    let status = app.daemon_status.as_mut().unwrap();
    status.lists_memory_bytes = Some(600 * 1_048_576);
    status.resource_budget = Some(ResourceBudgetSnapshot {
        rss_mb: 25,
        swap_mb: Some(0),
        mem_total_mb: Some(8192),
        mem_available_mb: Some(6144),
        sampled_at: Some(now_secs()),
        ..Default::default()
    });
    let buffer = resources(&app);
    let rendered = dump_buffer(&buffer);
    for value in [
        "System RAM:",
        "2.0 GiB / 8.0 GiB",
        "Warden RAM:",
        "25 MiB",
        "Lists RAM:",
        "600.0 MiB",
        "Warden swap:",
        "0 MiB",
    ] {
        assert!(rendered.contains(value), "{rendered}");
    }
    assert!(!rendered.contains("List RAM"));
    assert!(!rendered.contains("part of Warden"));
    assert_eq!(buffer[(2, 4)].fg, T.text_muted);
    assert!(
        (15..30).any(|x| buffer[(x, 4)].fg == T.text_primary),
        "RAM value must retain a distinct primary style"
    );
    for removed in ["Available:", "Peak RSS", "TUI session", "Sample:"] {
        assert!(!rendered.contains(removed));
    }
    app.daemon_status.as_mut().unwrap().resource_budget = None;
    let rendered = dump_buffer(&resources(&app));
    assert!(rendered.contains("600.0 MiB"));
    assert!(rendered.contains("Resource sample unavailable"));
    assert!(rendered
        .lines()
        .any(|line| line.contains("Warden RAM:") && line.contains("—")));
}

#[test]
fn resource_warning_colors_use_the_budget_and_stale_is_exception_only() {
    assert_eq!(rss_color(81, 100), T.warning);
    assert_eq!(rss_color(101, 100), T.error);
    assert_eq!(rss_color(u64::MAX, 0), T.text_primary);
    assert_eq!(rss_color(u64::MAX, u64::MAX), T.warning);
    let mut app = healthy_app();
    app.daemon_status.as_mut().unwrap().resource_budget = Some(ResourceBudgetSnapshot {
        sampled_at: Some(now_secs() - 120),
        ..Default::default()
    });
    assert!(dump_buffer(&resources(&app)).contains("Resource data stale"));
    app.daemon_status
        .as_mut()
        .unwrap()
        .resource_budget
        .as_mut()
        .unwrap()
        .sampled_at = Some(now_secs());
    assert!(!dump_buffer(&resources(&app)).contains("Resource data stale"));
}

fn inject_read_failure(app: &mut App, resource: crate::tui::jobs::ReadRequest) {
    use crate::tui::jobs::{ReadReason, ReadScheduler};
    let poller = std::sync::Arc::new(crate::tui::ipc_poller::IpcPoller::new(
        std::path::Path::new("/tmp/warden-unused-socket"),
    ));
    let mut jobs = ReadScheduler::new(poller);
    jobs.request(resource, ReadReason::Explicit);
    let completion = jobs
        .take_ready()
        .pop()
        .unwrap()
        .complete_for_test(Err("test IPC timeout".into()));
    jobs.finish(completion);
    app.read_jobs = Some(jobs);
}

#[test]
fn normal_header_is_quiet_and_faults_remain_visible_after_scrolling() {
    let mut app = healthy_app();
    assert!(health_notice(&app).is_none());
    assert_eq!(connection_label(&app), "");
    let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
    term.draw(|f| crate::tui::ui::render(f, &mut app)).unwrap();
    let normal = dump_buffer(term.backend().buffer());
    assert!(!normal.contains("Connected"));
    assert!(!normal.contains("List corpus loaded"));
    assert!(
        normal.lines().any(|line| line.contains("SYSTEM")),
        "{normal}"
    );
    app.daemon_status.as_mut().unwrap().lists_cycle = Some(crate::lists::status::CycleMark {
        outcome: Some(crate::lists::status::CycleOutcome::Refused),
        seq: 1,
        source_coverage_incomplete: false,
        generation_degraded: false,
        served_state: Default::default(),
    });
    handle_key(&mut app, KeyCode::End.into());
    term.draw(|f| crate::tui::ui::render(f, &mut app)).unwrap();
    let rendered = dump_buffer(term.backend().buffer());
    assert!(rendered
        .lines()
        .next()
        .unwrap()
        .contains("List update refused"));
    assert!(rendered.contains("DAILY BLOCKED"));
}

#[test]
fn the_last_good_copy_leads_the_notice_on_every_tab() {
    let mut app = healthy_app();
    app.daemon_status = Some(DaemonStatus {
        last_known_good: Some("degraded: the config on disk does not load".into()),
        ..Default::default()
    });
    app.active_leaf = crate::tui::app::Leaf::QueryLog;
    let (notice, color) = health_notice(&app).unwrap();
    assert!(notice.starts_with("degraded: the config on disk does not load"));
    assert_eq!(color, T.error);
}

#[test]
fn failed_read_is_never_rendered_as_zero_and_shows_the_actual_error_without_popup() {
    let mut app = healthy_app();
    inject_read_failure(&mut app, crate::tui::jobs::ReadRequest::Tracking);
    draw(&mut app, 80, 19);
    handle_key(&mut app, KeyCode::End.into());
    let rendered = draw(&mut app, 80, 19);
    assert!(health_notice(&app)
        .unwrap()
        .0
        .contains("Tracking read failed"));
    assert!(rendered.contains("Tracking read failed"));
    assert!(rendered.contains("test IPC timeout"));
    assert!(!rendered.contains("No traffic"));
}

#[test]
fn connecting_disconnected_paused_and_stale_reads_are_distinct() {
    let mut app = App::new();
    assert_eq!(connection_label(&app), "Connecting");
    inject_read_failure(&mut app, crate::tui::jobs::ReadRequest::Status);
    assert_eq!(connection_label(&app), "Disconnected");
    app = healthy_app();
    app.last_tracking_read = Some(Instant::now() - std::time::Duration::from_secs(45));
    let notice = health_notice(&app).unwrap().0;
    assert!(notice.contains("Tracking data stale"));
    assert!(!notice.contains("Status data stale"));
    app.paused = true;
    assert_eq!(connection_label(&app), "Display paused");
    assert!(!health_notice(&app).unwrap().0.contains("stale"));
}

#[test]
fn tracking_disabled_and_empty_attribution_are_distinct() {
    let mut app = healthy_app();
    app.daemon_status.as_mut().unwrap().tracking_enabled = Some(false);
    let rendered = draw(&mut app, 160, 39);
    assert!(rendered.contains("Tracking disabled"));
    app.daemon_status.as_mut().unwrap().tracking_enabled = Some(true);
    let rendered = draw(&mut app, 160, 39);
    assert!(rendered.contains("attribution unavailable"));
    app.daemon_status.as_mut().unwrap().top_lists_24h_supported = true;
    assert!(draw(&mut app, 160, 39).contains("No recorded list blocks"));
}

#[test]
fn list_warnings_preserve_rejection_coverage_served_state_and_missing_corpus() {
    use crate::lists::status::{CycleMark, CycleOutcome, ServedState};
    let mut app = healthy_app();
    app.daemon_status.as_mut().unwrap().lists_cycle = Some(CycleMark {
        outcome: Some(CycleOutcome::ConfigRejected),
        source_coverage_incomplete: true,
        served_state: ServedState::Complete,
        seq: 1,
        generation_degraded: false,
    });
    let (message, color) = protection::issue(&app).unwrap();
    assert!(message.starts_with("List configuration rejected"));
    assert!(message.contains("serving previous corpus"));
    assert_eq!(color, T.error);
    let status = app.daemon_status.as_mut().unwrap();
    status.domain_count = 0;
    status.lists_cycle.as_mut().unwrap().served_state = ServedState::Partial;
    let message = protection::issue(&app).unwrap().0;
    assert!(message.contains("No list corpus"));
    assert!(message.contains("partial corpus"));
    assert!(!message.contains("sources"));
}

#[test]
fn empty_list_states_and_read_failures_remain_explicit() {
    use crate::lists::status::{CycleMark, CycleOutcome, ServedState};
    let mut app = healthy_app();
    app.daemon_status.as_mut().unwrap().domain_count = 0;
    for (state, message) in [
        (ServedState::IntentionalEmpty, "Lists intentionally empty"),
        (ServedState::Cleared, "Lists cleared; no list filtering"),
        (ServedState::Uninitialized, "List protection unavailable"),
    ] {
        app.daemon_status.as_mut().unwrap().lists_cycle = Some(CycleMark {
            seq: 1,
            outcome: Some(CycleOutcome::ConfigRejected),
            source_coverage_incomplete: true,
            generation_degraded: true,
            served_state: state,
        });
        assert!(protection::issue(&app).unwrap().0.contains(message));
    }
    inject_read_failure(&mut app, crate::tui::jobs::ReadRequest::Tracking);
    assert!(health_notice(&app)
        .unwrap()
        .0
        .starts_with("Tracking read failed"));
    let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
    term.draw(|f| crate::tui::ui::render(f, &mut app)).unwrap();
    assert!(dump_buffer(term.backend().buffer())
        .lines()
        .next()
        .unwrap()
        .contains("Tracking read failed"));
}

#[test]
fn failed_list_refresh_cannot_look_healthy_from_a_recent_attempt_timestamp() {
    let mut app = healthy_app();
    app.lists
        .entries
        .push(crate::lists::status::BlocklistStatusDto {
            last_outcome: "failed: HTTP 502".into(),
            fetched_at: Some("2026-09-09T12:00:00Z".into()),
            last_refresh_at: None,
            ..Default::default()
        });
    assert!(protection::issue(&app)
        .unwrap()
        .0
        .contains("List refresh failures"));
}

#[test]
fn hourly_totals_share_timestamp_window_and_high_block_rate_is_not_an_alarm() {
    let mut app = healthy_app();
    app.dashboard.tracking_at = Some(100 * HOUR + 30);
    app.tracking.hourly = [
        (76 * HOUR, 999, 999),
        (77 * HOUR + 12, 2, 2),
        (100 * HOUR + 10, 8, 8),
        (101 * HOUR, 999, 999),
    ]
    .map(
        |(timestamp, queries, blocked)| crate::ipc::protocol::TimeBucketDto {
            timestamp,
            queries,
            blocked,
            cache_hits: 0,
            failed: 0,
            refused: 0,
        },
    )
    .into();
    assert_eq!(hour_totals(&app), (10, 10));
    assert!(protection::issue(&app).is_none());
}

#[test]
fn no_test_module_remains_inline_in_dashboard_rs() {
    crate::tui::cfg_scan::assert_no_inline_test_module(
        "dashboard.rs",
        include_str!("../tabs/dashboard.rs"),
    );
}

mod agents {
    use super::*;
    use crate::ipc::protocol::AgentAccessStatus;
    use crate::mcp::notices::NoticeKind;
    use crate::tui::agent_state::tests::{access_status, ago, app_with, credential, notice, plan};
    use time::OffsetDateTime;

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    /// A healthy dashboard whose daemon reports `access`.
    fn agent_app(
        access: AgentAccessStatus,
        plans: usize,
        notices: Vec<crate::mcp::approval_wire::NoticeLine>,
    ) -> App {
        let mut app = app_with(
            access,
            (0..plans).map(|n| plan(&format!("p{n}"))).collect(),
            notices,
        );
        let status = app.daemon_status.take().unwrap();
        app.connected = true;
        app.last_status_read = Some(Instant::now());
        app.last_tracking_read = Some(Instant::now());
        app.last_lists_read = Some(Instant::now());
        app.daemon_status = Some(DaemonStatus {
            domain_count: 500_000,
            ..status
        });
        app
    }

    fn two_credentials() -> AgentAccessStatus {
        let mut access = access_status();
        access.credentials = vec![credential("helper"), credential("reader")];
        access
    }

    fn row(app: &mut App, width: u16, height: u16) -> Option<String> {
        draw(app, width, height)
            .lines()
            .find(|line| line.contains("Agents:"))
            .map(|line| line.trim().trim_matches('│').trim().to_owned())
    }

    fn shell(app: &mut App, width: u16, height: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| crate::tui::ui::draw_frame(f, app)).unwrap();
        dump_buffer(term.backend().buffer())
    }

    #[test]
    fn no_agents_row_without_agent_access() {
        let mut app = healthy_app();
        assert_eq!(row(&mut app, 80, 24), None);
        assert!(health_notice(&app).is_none());
    }

    #[test]
    fn the_row_says_off_when_access_is_off() {
        let mut access = access_status();
        access.enabled = false;
        let mut app = agent_app(access, 0, Vec::new());
        let line = row(&mut app, 80, 24).unwrap();
        assert!(line.ends_with("off"), "{line}");
        assert!(!line.contains("waiting"));
    }

    #[test]
    fn off_with_a_waiting_plan_says_so_in_warning_colour() {
        let mut access = access_status();
        access.enabled = false;
        let mut app = agent_app(access, 1, Vec::new());
        let line = row(&mut app, 80, 24).unwrap();
        assert!(line.ends_with("off · 1 waiting · open Agents"), "{line}");
        assert_eq!(agent_row(&app, now()).unwrap().1, T.warning);
    }

    #[test]
    fn the_row_shows_waiting_plans_where_to_answer_them_agents_and_the_last_action() {
        let notices = vec![notice(
            NoticeKind::AutonomousApply,
            1,
            &ago(now(), 210),
            "helper",
        )];
        let mut app = agent_app(two_credentials(), 1, notices);
        assert_eq!(
            agent_row(&app, now()).unwrap().0,
            [
                "on",
                "1 waiting",
                "open Agents",
                "2 agents",
                "last action 3m ago"
            ]
        );
        // At 80 columns the whole row fits now that the pointer is short;
        // `fitting_parts` drops a part whole when one does not.
        let line = row(&mut app, 80, 24).unwrap();
        assert!(
            line.ends_with("on · 1 waiting · open Agents · 2 agents · last action 3m ago"),
            "{line}"
        );
        assert!(!line.contains('…'), "{line}");
        assert_eq!(agent_row(&app, now()).unwrap().1, T.warning);
    }

    #[test]
    fn a_newer_credential_use_is_labelled_as_a_use() {
        let mut access = two_credentials();
        access.credentials[1].last_used = Some(ago(now(), 30));
        let notices = vec![notice(
            NoticeKind::AutonomousApply,
            1,
            &ago(now(), 3600),
            "helper",
        )];
        let mut app = agent_app(access, 0, notices);
        let line = row(&mut app, 80, 24).unwrap();
        assert!(
            line.ends_with("on · 0 waiting · 2 agents · last use 30s ago"),
            "{line}"
        );
        assert_eq!(agent_row(&app, now()).unwrap().1, T.text_primary);
    }

    #[test]
    fn expired_credentials_are_not_counted_and_one_is_singular() {
        let mut access = two_credentials();
        access.credentials[1].expired = true;
        let mut app = agent_app(access, 0, Vec::new());
        assert!(row(&mut app, 80, 24).unwrap().ends_with(" · 1 agent"));
        assert!(!row(&mut app, 80, 24).unwrap().contains("agents"));
    }

    #[test]
    fn a_narrow_row_drops_whole_parts_from_the_end() {
        let parts = [
            "on".to_owned(),
            "1 waiting".to_owned(),
            "2 agents".to_owned(),
        ];
        assert_eq!(fitting_parts(&parts, 80), "on · 1 waiting · 2 agents");
        assert_eq!(fitting_parts(&parts, 14), "on · 1 waiting");
        assert_eq!(fitting_parts(&parts, 13), "on");
        assert_eq!(fitting_parts(&parts, 1), "on");
    }

    #[test]
    fn a_listener_that_is_not_served_is_flagged() {
        let mut access = access_status();
        access.serving = Some(false);
        let mut app = agent_app(access, 0, Vec::new());
        assert!(row(&mut app, 80, 24).unwrap().contains("on (not served)"));
        assert_eq!(agent_row(&app, now()).unwrap().1, T.warning);
    }

    #[test]
    fn on_a_secondary_the_row_says_agents_are_read_only_here() {
        let mut access = two_credentials();
        access.read_only = true;
        let mut app = agent_app(access, 0, Vec::new());
        // A secondary refuses the pending read; that is not a fault.
        app.agent.page = None;
        inject_read_failure(&mut app, crate::tui::jobs::ReadRequest::AgentPending);
        let line = row(&mut app, 80, 24).unwrap();
        assert!(
            line.ends_with("on · agents read-only here · 2 agents"),
            "{line}"
        );
        assert!(!line.contains("unreadable"));
        assert_eq!(agent_row(&app, now()).unwrap().1, T.text_primary);
    }

    #[test]
    fn the_row_says_approvals_unreadable_after_a_failed_read() {
        let mut app = agent_app(two_credentials(), 0, Vec::new());
        app.agent.page = None;
        assert!(!row(&mut app, 80, 24).unwrap().contains("unreadable"));
        inject_read_failure(&mut app, crate::tui::jobs::ReadRequest::AgentPending);
        assert!(row(&mut app, 80, 24)
            .unwrap()
            .ends_with("on · approvals unreadable · 2 agents"));
        assert_eq!(agent_row(&app, now()).unwrap().1, T.warning);
    }

    #[test]
    fn a_change_a_limit_and_a_waiting_plan_reach_the_header_on_every_tab() {
        let notices = vec![
            notice(NoticeKind::AutonomousApply, 1, &ago(now(), 30), "helper"),
            notice(NoticeKind::LimitHit, 2, &ago(now(), 20), "reader"),
        ];
        let mut app = agent_app(two_credentials(), 1, notices);
        for leaf in [
            crate::tui::app::Leaf::Dashboard,
            crate::tui::app::Leaf::QueryLog,
        ] {
            app.active_leaf = leaf;
            let (notice, color) = health_notice(&app).unwrap();
            assert!(
                notice.contains("1 agent plan waits for approval"),
                "{notice}"
            );
            assert!(notice.contains("agent helper: Applied a change on its own"));
            assert!(notice.contains("agent reader: Reached its hourly apply limit"));
            assert_eq!(color, T.warning);
        }
        app.active_leaf = crate::tui::app::Leaf::QueryLog;
        let rendered = shell(&mut app, 120, 24);
        assert!(rendered.lines().next().unwrap().contains("agent reader"));
    }

    #[test]
    fn the_header_stays_quiet_with_agent_access_and_nothing_new() {
        let notices = vec![notice(
            NoticeKind::AutonomousApply,
            1,
            &ago(now(), 3600),
            "helper",
        )];
        let app = agent_app(two_credentials(), 0, notices);
        assert!(health_notice(&app).is_none());
    }

    #[test]
    fn a_hostile_credential_name_never_reaches_the_frame() {
        let notices = vec![notice(
            NoticeKind::AutonomousApply,
            1,
            &ago(now(), 30),
            "ev\u{1b}[31mil\u{202e}",
        )];
        let mut app = agent_app(two_credentials(), 0, notices);
        let rendered = shell(&mut app, 120, 24);
        assert!(rendered.contains("agent ev"), "{rendered}");
        assert!(!rendered.contains('\u{1b}') && !rendered.contains('\u{202e}'));
    }

    #[test]
    fn the_protection_issue_stays_in_the_header_when_the_system_card_is_full() {
        let mut app = agent_app(two_credentials(), 1, Vec::new());
        {
            let status = app.daemon_status.as_mut().unwrap();
            status.domain_count = 0;
            status.upstream_servers = (0..5)
                .map(|n| crate::ipc::protocol::UpstreamServerInfo {
                    kind: "plain".into(),
                    address: format!("192.0.2.{n}:53"),
                })
                .collect();
        }
        let rendered = shell(&mut app, 80, 24);
        let header = rendered.lines().next().unwrap();
        assert!(header.contains("No list corpus"), "{header}");
    }

    /// Prints the shell at both sizes between the capture markers.
    fn capture(name: &str, app: &mut App) {
        for (width, height) in [(80, 24), (80, 32)] {
            println!("=== capture {name}-{width}x{height} ===");
            println!("{}", shell(app, width, height));
            println!("=== end ===");
        }
    }

    #[test]
    fn captures_of_the_agents_row_and_header() {
        let notices = vec![notice(
            NoticeKind::AutonomousApply,
            1,
            &ago(now(), 210),
            "helper",
        )];
        let mut on = agent_app(two_credentials(), 1, notices);
        capture("agents-on", &mut on);
        let rendered = shell(&mut on, 80, 24);
        assert!(rendered.contains("on · 1 waiting · open Agents · 2 agents"));
        assert!(rendered.lines().next().unwrap().contains("1 agent plan"));

        let mut off_access = two_credentials();
        off_access.enabled = false;
        let mut off = agent_app(off_access, 1, Vec::new());
        capture("agents-off", &mut off);
        assert!(shell(&mut off, 80, 24).contains("off · 1 waiting"));

        let mut secondary_access = two_credentials();
        secondary_access.read_only = true;
        let mut secondary = agent_app(secondary_access, 0, Vec::new());
        secondary.agent.page = None;
        capture("agents-secondary", &mut secondary);
        assert!(shell(&mut secondary, 80, 24).contains("agents read-only here"));
    }
}
