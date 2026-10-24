use super::*;

/// Minimal current-schema config: one profile and one subnet. Real loading
/// ensures `set_fields_inner` sees the same document shape as production.
fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    std::fs::write(
        &master,
        r#"schema_version = 5

[upstream]
servers = ["192.0.2.1:53"]

[server]
default_profile = "home"

[profiles.home]
display_name = "Home"

[[subnets]]
id = "lan"
display_name = "LAN"
cidrs = ["10.0.0.0/24"]
profile = "home"
"#,
    )
    .unwrap();
    (dir, master)
}

// `plp-s5d` removed `submit_subnet_edit_refuses_a_tags_delta_now` and
// `submit_subnet_edit_refuses_scalar_and_tags_together`.
//
// Both drove `ResolvedForm.tags` into `submit_subnet_edit` and asserted
// it came back `Failed(TAGS_RETIRED)`. `ResolvedForm` no longer HAS a
// `tags` field, so neither test can be written any more — and the
// guarantee they bought is not lost, it is stronger: a tag write from
// this path was refused at runtime, and is now unrepresentable in the
// type. The compiler is the assertion.
//
// What DID leave with them is the atomicity claim they doubled as: a
// Save that touched both a scalar and the tag set failed as a whole.
// There is no longer a second thing to touch, so `submit_subnet_edit`
// is a single `set_fields_inner` write and atomic by construction —
// see its doc-comment.

#[test]
fn submit_subnet_edit_reports_unchanged_when_nothing_diverges() {
    let (_dir, master) = fixture();
    let original = subnet_modal::OriginalSnapshot {
        id: "lan".into(),
        display_name: "LAN".into(),
        cidrs: vec!["10.0.0.0/24".into()],
        profile: "home".into(),
        priority: 0,
    };
    let resolved = subnet_modal::ResolvedForm {
        id: "lan".into(),
        display_name: "LAN".into(),
        cidrs: vec!["10.0.0.0/24".into()],
        profile: "home".into(),
        priority: 0,
    };

    let outcome = submit_subnet_edit(&master, &original, &resolved);
    match outcome {
        subnet_modal::SubmitOutcome::Ok(msg) => assert!(msg.contains("unchanged"), "{msg}"),
        subnet_modal::SubmitOutcome::Failed(e) => panic!("expected Ok, got: {e}"),
    }
}

// ── Id is the only mode-dependent step left in the cycle ──────────

/// `plp-s5d`: this used to be
/// `next_editable_field_skips_tags_in_add_mode_and_id_in_edit_mode`.
/// With the picker gone there is no Add/Edit asymmetry below the
/// action row, so both modes now walk Priority -> Submit; the Id skip
/// on Edit is the one rule that survives, and it is what this pins.
#[test]
fn next_editable_field_skips_id_in_edit_mode_only() {
    use subnet_modal::{FormField, FormMode};
    // Both modes: Priority is the last field before the action row.
    assert_eq!(
        next_editable_field(FormField::Priority, FormMode::Add),
        FormField::Submit
    );
    assert_eq!(
        next_editable_field(FormField::Priority, FormMode::Edit),
        FormField::Submit
    );
    // Edit still skips Id.
    assert_eq!(
        next_editable_field(FormField::Cancel, FormMode::Edit),
        FormField::DisplayName
    );
    // Add does NOT skip Id (it's a normal editable field there).
    assert_eq!(
        next_editable_field(FormField::Cancel, FormMode::Add),
        FormField::Id
    );
}

// ── Inspect panels on an empty tab, and quitting from them ─────────

fn subnets_app() -> App {
    let mut app = App::known_standalone_for_test();
    app.active_leaf = Leaf::Subnets;
    app
}

fn plain(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn assert_i_and_c_open_nothing(app: &mut App) {
    for c in ['i', 'c'] {
        handle_subnets_key(app, plain(KeyCode::Char(c)));
        assert!(app.subnets.inspect.is_none(), "{c} opened a panel");
        assert!(
            app.status_text()
                .is_some_and(|text| text.contains("no subnet selected")),
            "{c}: {:?}",
            app.status_text()
        );
    }
}

async fn assert_inspect_panels_quit(app: &mut App) {
    use crate::tui::app::SubnetInspect;
    let poller = IpcPoller::new(Path::new("/tmp/purge-warden-subnet-inspect-quit-test.sock"));
    let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
    for (inspect, sort_focus) in [
        (SubnetInspect::Details, None),
        (SubnetInspect::Clients, None),
        (SubnetInspect::Clients, Some(0)),
    ] {
        for key in [plain(KeyCode::Char('q')), ctrl_c] {
            app.subnets.inspect = Some(inspect);
            app.subnets.client_sort_focus = sort_focus;
            assert!(
                handle_key(app, key, &poller, Path::new("/dev/null")).await,
                "{key:?} must quit from {inspect:?} (sort focus {sort_focus:?})"
            );
        }
    }
}

fn unmapped(ip: &str) -> crate::ipc::protocol::UnmappedDeviceDto {
    crate::ipc::protocol::UnmappedDeviceDto {
        ip: ip.into(),
        mac: None,
        queries: 0,
        queries_today: 0,
        blocked: 0,
        blocked_24h: 0,
        last_seen: 0,
        online: false,
        vendor: None,
        hourly_queries: Vec::new(),
        hourly_blocked: None,
    }
}

#[test]
fn empty_subnets_i_and_c_open_nothing() {
    assert_i_and_c_open_nothing(&mut subnets_app());

    // Without a config the tab lists no row, even when two unmapped
    // hosts in one /24 would make a discovered candidate.
    let mut app = subnets_app();
    app.device_view = Some(crate::ipc::protocol::DeviceViewDto {
        mapped: Vec::new(),
        unmapped: vec![unmapped("10.0.0.5"), unmapped("10.0.0.6")],
    });
    assert_i_and_c_open_nothing(&mut app);
}

#[test]
fn a_selected_subnet_still_opens_its_details_on_i() {
    let (_dir, master) = fixture();
    let mut app = subnets_app();
    app.loaded_config = Some(
        crate::config::loader::load_current_config(&master, time::OffsetDateTime::now_utc())
            .unwrap(),
    );
    handle_subnets_key(&mut app, plain(KeyCode::Char('i')));
    assert_eq!(
        app.subnets.inspect,
        Some(crate::tui::app::SubnetInspect::Details)
    );
}

#[tokio::test]
async fn subnet_inspect_panels_still_quit_on_q_and_ctrl_c() {
    assert_inspect_panels_quit(&mut subnets_app()).await;
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn read_only_node_keeps_the_empty_tab_guard_and_the_quit_keys() {
    use crate::cluster::lifecycle::{LifecycleStatus, NodeRole};
    let mut app = subnets_app();
    app.nodes_status = Some(LifecycleStatus {
        node_id: Some("node-self".into()),
        node_name: "office".into(),
        saved_role: NodeRole::Secondary,
        active_role: Some(NodeRole::Secondary),
        can_edit_policy: false,
        ..LifecycleStatus::default()
    });
    assert!(!crate::tui::nodes::policy_access(&app).editable);
    assert_i_and_c_open_nothing(&mut app);
    assert_inspect_panels_quit(&mut app).await;
}
