use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::*;
use crate::config::migration_journal::TXN_DIR_NAME;
use crate::config::policy_transaction::{fail_at_for_test, kill_at_for_test, FaultPoint};
use crate::config::schema::LabelKind;
use crate::config::settings::ClientConfig;
use crate::ipc::protocol::{DevicePatch, ProfileUpdatePatch, TrackingPatch};
use crate::operator_rules::{Operation, PageRequest, PersistenceState, RuleAction};

const CONFIG: &str = r#"# operator comment
schema_version = 5
[upstream]
servers = ["192.0.2.1:53"]
[server]
default_profile = "household"
[profiles.household]
display_name = "Whole household"
block_all = true
lists = {}
"#;

fn fixture() -> (tempfile::TempDir, OperatorRulesService) {
    fixture_with(CONFIG)
}

fn fixture_with(config: &str) -> (tempfile::TempDir, OperatorRulesService) {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), config).unwrap();
    let service = OperatorRulesService::new(temp.path().join("config.toml"));
    (temp, service)
}

fn request(service: &OperatorRulesService, operations: Vec<PolicyOp>) -> PolicyRequest {
    PolicyRequest {
        request_id: "plan".into(),
        expected_config_revision: service
            .read(PageRequest::default(), TransportLimits::REST)
            .unwrap()
            .config_revision,
        operations,
    }
}

fn create() -> Operation {
    Operation::CreateList {
        id: "local".into(),
        display_name: "Local".into(),
        description: "test".into(),
        into: None,
    }
}

fn deny(domain: &str) -> Operation {
    Operation::AddDomainRule {
        id: "local".into(),
        domain: domain.into(),
        action: RuleAction::Deny,
    }
}

#[test]
fn every_op_kind_has_a_short_line() {
    let client: ClientConfig =
        toml::from_str("name = \"tv\"\nip = \"192.0.2.20\"\nprofile = \"kids\"\n").unwrap();
    let list = PolicyOp::CustomList;
    let row_ref = |line: usize| format!("ads:{}:{line}:{}", "a".repeat(64), "b".repeat(64));
    let cases = [
        (
            list(Operation::CreateList {
                id: "ads".into(),
                display_name: String::new(),
                description: String::new(),
                into: None,
            }),
            "custom list ads: create",
        ),
        (
            list(Operation::SetMetadata {
                id: "ads".into(),
                display_name: Some("Ads".into()),
                description: None,
            }),
            "custom list ads: set metadata",
        ),
        (
            list(Operation::AddDomainRule {
                id: "ads".into(),
                domain: "ads.example".into(),
                action: RuleAction::Deny,
            }),
            "custom list ads: deny ads.example",
        ),
        (
            list(Operation::AddRawRule {
                id: "ads".into(),
                rule: "@@||ok.example^".into(),
            }),
            "custom list ads: add rule @@||ok.example^",
        ),
        (
            list(Operation::ReplaceRule {
                id: "ads".into(),
                row_ref: row_ref(3),
                rule: "||b.example^".into(),
            }),
            "custom list ads: replace row 3 with ||b.example^",
        ),
        (
            list(Operation::RemoveRule {
                id: "ads".into(),
                row_ref: row_ref(4),
            }),
            "custom list ads: remove row 4",
        ),
        (
            list(Operation::Mount {
                id: "ads".into(),
                profile_id: "kids".into(),
            }),
            "custom list ads: mount on profile kids",
        ),
        (
            list(Operation::Unmount {
                id: "ads".into(),
                profile_id: "kids".into(),
            }),
            "custom list ads: unmount from profile kids",
        ),
        (
            list(Operation::DeleteList {
                id: "ads".into(),
                cascade_unmount: true,
            }),
            "custom list ads: delete and unmount",
        ),
        (
            PolicyOp::Group(GroupOp::Add {
                id: "study".into(),
                display_name: None,
                profile: "kids".into(),
                priority: Some(5),
                devices: vec!["laptop".into()],
            }),
            "group study: add on profile kids",
        ),
        (
            PolicyOp::Group(GroupOp::Set {
                id: "study".into(),
                field: "priority".into(),
                value: "5".into(),
            }),
            "group study: set priority = 5",
        ),
        (
            PolicyOp::Group(GroupOp::Remove { id: "study".into() }),
            "group study: remove",
        ),
        (
            PolicyOp::Label(LabelOp::Add {
                id: "tablet".into(),
                kind: LabelKind::DeviceType,
                display_name: Some("Tablet".into()),
                description: None,
            }),
            "label tablet (device-type): add",
        ),
        (
            PolicyOp::Label(LabelOp::Set {
                id: "home".into(),
                kind: LabelKind::Department,
                field: "description".into(),
                value: "Home".into(),
            }),
            "label home (department): set description = Home",
        ),
        (
            PolicyOp::Label(LabelOp::Remove {
                id: "tablet".into(),
                kind: LabelKind::DeviceType,
            }),
            "label tablet (device-type): remove",
        ),
        (
            PolicyOp::Device(DeviceOp::Add(client.clone())),
            "device tv: add 192.0.2.20 on profile kids",
        ),
        (
            PolicyOp::Device(DeviceOp::Add(ClientConfig {
                mac: Some("02:00:00:00:00:20".into()),
                ..client
            })),
            "device tv: add 192.0.2.20 on profile kids, pinned by MAC",
        ),
        (
            PolicyOp::Device(DeviceOp::Groups {
                name: "tv".into(),
                join: vec!["iot".into(), "kids".into()],
                leave: vec!["guests".into()],
                now: None,
            }),
            "device tv: join iot, kids; leave guests",
        ),
        (
            PolicyOp::Device(DeviceOp::Groups {
                name: "tv".into(),
                join: vec!["iot".into()],
                leave: vec![],
                now: Some(vec!["iot".into(), "study".into()]),
            }),
            "device tv: join iot (groups now: iot, study)",
        ),
        (
            PolicyOp::Device(DeviceOp::Groups {
                name: "tv".into(),
                join: vec![],
                leave: vec!["iot".into()],
                now: Some(vec![]),
            }),
            "device tv: leave iot (groups now: none)",
        ),
        (
            PolicyOp::Device(DeviceOp::Update {
                name: "tv".into(),
                patch: DevicePatch {
                    profile: Some("default".into()),
                    ip: Some("192.0.2.21".parse().unwrap()),
                    ..DevicePatch::default()
                },
            }),
            "device tv: update ip, profile",
        ),
        (
            PolicyOp::Device(DeviceOp::Remove { name: "tv".into() }),
            "device tv: remove",
        ),
        (
            PolicyOp::Profile(ProfileOp::Create {
                id: "kids".into(),
                display_name: "Kids".into(),
            }),
            "profile kids: create",
        ),
        (
            PolicyOp::Profile(ProfileOp::Update {
                id: "kids".into(),
                patch: Box::new(ProfileUpdatePatch {
                    block_all: Some(true),
                    ..ProfileUpdatePatch::default()
                }),
            }),
            "profile kids: update block_all",
        ),
        (
            PolicyOp::Profile(ProfileOp::Delete { id: "kids".into() }),
            "profile kids: delete",
        ),
        (
            PolicyOp::Tracking(TrackingPatch {
                retention_days: Some(7),
                query_log_enabled: Some(false),
                ..TrackingPatch::default()
            }),
            "tracking: update query_log_enabled, retention_days",
        ),
        (
            PolicyOp::LocalDns(LocalDnsOp::Add {
                domain: "nas.home".into(),
                record_type: "A".into(),
                value: "192.0.2.5".into(),
                profile: None,
                match_subdomains: false,
                ttl_secs: None,
            }),
            "local DNS nas.home: add A 192.0.2.5 globally",
        ),
        (
            PolicyOp::LocalDns(LocalDnsOp::Remove {
                domain: "printer.home".into(),
                profile: Some("kids".into()),
                record_type: None,
            }),
            "local DNS printer.home: remove on profile kids",
        ),
        (
            PolicyOp::Rewrite(RewriteOp::Add {
                from: "old.home.arpa".into(),
                to: "new.home.arpa".into(),
                profile: "kids".into(),
                match_subdomains: false,
            }),
            "rewrite old.home.arpa: add to new.home.arpa on profile kids",
        ),
        (
            PolicyOp::Rewrite(RewriteOp::Remove {
                from: "old.home.arpa".into(),
                profile: "kids".into(),
            }),
            "rewrite old.home.arpa: remove from profile kids",
        ),
        (
            PolicyOp::Security(SecurityOp::Set {
                key: "rrl.responses_per_second".into(),
                value: "20".into(),
            }),
            "security rrl.responses_per_second: set 20",
        ),
        (
            PolicyOp::Security(SecurityOp::TunnelingExempt {
                domain: "corp.example".into(),
            }),
            "security tunneling: exempt corp.example",
        ),
        (
            PolicyOp::Security(SecurityOp::TunnelingUnexempt {
                domain: "corp.example".into(),
            }),
            "security tunneling: unexempt corp.example",
        ),
        (
            PolicyOp::Subnet(SubnetOp::Add {
                id: "guests".into(),
                display_name: None,
                cidrs: vec!["192.0.2.128/25".into()],
                profile: "kids".into(),
                priority: None,
            }),
            "subnet guests: add 192.0.2.128/25 on profile kids",
        ),
        (
            PolicyOp::Subnet(SubnetOp::Set {
                id: "guests".into(),
                field: "priority".into(),
                value: "3".into(),
            }),
            "subnet guests: set priority = 3",
        ),
        (
            PolicyOp::Subnet(SubnetOp::Remove {
                id: "guests".into(),
            }),
            "subnet guests: remove",
        ),
        (
            PolicyOp::Schedule(ScheduleOp::Add {
                id: "bedtime".into(),
                display_name: "Bedtime".into(),
                target_type: "group".into(),
                target_id: "family".into(),
                profile: "kids".into(),
                days: vec!["mon".into(), "tue".into()],
                hours: "22:00-06:00".into(),
                expires_at: None,
            }),
            "schedule bedtime: add for group family on profile kids, mon,tue 22:00-06:00",
        ),
        (
            PolicyOp::Schedule(ScheduleOp::Set {
                id: "bedtime".into(),
                field: "hours".into(),
                value: "21:00-06:00".into(),
            }),
            "schedule bedtime: set hours = 21:00-06:00",
        ),
        (
            PolicyOp::Schedule(ScheduleOp::Remove {
                id: "bedtime".into(),
            }),
            "schedule bedtime: remove",
        ),
        (
            PolicyOp::ListSubscription(ListSubscriptionOp::Subscribe {
                source: "https://lists.purge.cc/ads.txt".into(),
            }),
            "list https://lists.purge.cc/ads.txt: subscribe",
        ),
        (
            PolicyOp::ListSubscription(ListSubscriptionOp::Unsubscribe {
                source: "https://lists.purge.cc/ads.txt".into(),
            }),
            "list https://lists.purge.cc/ads.txt: unsubscribe",
        ),
    ];
    let mut kinds = BTreeSet::new();
    for (op, line) in &cases {
        op.validate().unwrap();
        assert_eq!(op.short_line(), *line);
        kinds.insert(op.kind());
    }
    assert_eq!(kinds.len(), 12, "one sample per kind: {kinds:?}");

    let control = PolicyOp::Group(GroupOp::Set {
        id: "study".into(),
        field: "priority".into(),
        value: "5\n6".into(),
    });
    assert_eq!(
        control.validate().unwrap_err().code,
        ErrorCode::InvalidRequest
    );
    let empty = PolicyOp::Tracking(TrackingPatch::default());
    assert_eq!(
        empty.validate().unwrap_err().code,
        ErrorCode::InvalidRequest
    );
}

#[test]
fn custom_list_plan_matches_operator_rules_plan() {
    let (_temp, service) = fixture();
    let operations = vec![
        create(),
        deny("ads.example"),
        Operation::Mount {
            id: "local".into(),
            profile_id: "household".into(),
        },
    ];
    let request = request(
        &service,
        operations
            .iter()
            .cloned()
            .map(PolicyOp::CustomList)
            .collect(),
    );
    let direct = service
        .plan(
            &BatchRequest {
                contract_version: CONTRACT_VERSION,
                request_id: request.request_id.clone(),
                expected_config_revision: request.expected_config_revision.clone(),
                operations,
                expected_plan_hash: None,
            },
            TransportLimits::REST,
        )
        .unwrap();
    let stub = |view: &PlanView<'_>| {
        assert_eq!(view.operations, request.operations);
        assert_eq!(view.rules, &direct);
        Tier::Two
    };
    let plan = PolicyPlan::build(&service, &request, TransportLimits::REST, &stub).unwrap();
    assert_eq!(plan.rules(), &direct);
    assert_eq!(plan.operations(), request.operations);
    assert_eq!(plan.tier(), Tier::Two);
    assert_eq!(
        plan.impact_lines(),
        ["profile:household", "default:unknown-clients"]
    );
    assert_eq!(
        [Tier::Two, Tier::Three, Tier::One].into_iter().max(),
        Some(Tier::Three)
    );
}

#[test]
fn plan_of_257_ops_is_refused() {
    let (_temp, service) = fixture();
    let operations = |count: usize| {
        std::iter::once(create())
            .chain((1..count).map(|n| deny(&format!("d{n}.example"))))
            .map(PolicyOp::CustomList)
            .collect::<Vec<_>>()
    };
    let unreachable = |_: &PlanView<'_>| -> Tier { panic!("a refused plan is never classified") };
    let error = PolicyPlan::build(
        &service,
        &request(&service, operations(257)),
        TransportLimits::REST,
        &unreachable,
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::TransportLimitExceeded);
    let plan = PolicyPlan::build(
        &service,
        &request(&service, operations(256)),
        TransportLimits::REST,
        &|_: &PlanView<'_>| Tier::One,
    )
    .unwrap();
    assert_eq!(plan.operations().len(), 256);
    assert_eq!(plan.tier(), Tier::One);
}

#[test]
fn a_set_with_an_empty_value_clears_the_field() {
    let mut doc: toml::Value = toml::from_str(
        "[[labels]]\nid = \"home\"\nkind = \"department\"\ndisplay_name = \"Home\"\n\
         description = \"Ground floor\"\n\n[[groups]]\nid = \"study\"\n\
         display_name = \"Study\"\nprofile = \"kids\"\ndevices = [\"laptop\"]\n",
    )
    .unwrap();
    let description = |value: &str| LabelOp::Set {
        id: "home".into(),
        kind: LabelKind::Department,
        field: "description".into(),
        value: value.into(),
    };
    let devices = GroupOp::Set {
        id: "study".into(),
        field: "devices".into(),
        value: String::new(),
    };
    PolicyOp::Label(description("")).validate().unwrap();
    PolicyOp::Group(devices.clone()).validate().unwrap();
    assert!(description("").stage(&mut doc).unwrap());
    assert!(devices.stage(&mut doc).unwrap());
    assert_eq!(doc["labels"][0].get("description"), None);
    assert_eq!(doc["groups"][0].get("devices"), None);
    let bell = PolicyOp::Label(description("a\u{7}"));
    assert_eq!(bell.validate().unwrap_err().code, ErrorCode::InvalidRequest);
}

/// Bidi marks that pass the config validator, which refuses controls only.
const BIDI_NAME: &str = "Kids\u{202e}\u{2066}";

/// A profile name that would act on the operator's terminal is refused in
/// a create and in an update.
#[test]
fn a_profile_name_with_a_bidi_mark_is_refused() {
    let ops = [
        ProfileOp::Create {
            id: "kids".into(),
            display_name: BIDI_NAME.into(),
        },
        ProfileOp::Update {
            id: "kids".into(),
            patch: Box::new(ProfileUpdatePatch {
                display_name: Some(BIDI_NAME.into()),
                ..ProfileUpdatePatch::default()
            }),
        },
    ];
    for op in ops {
        let error = PolicyOp::Profile(op).validate().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidRequest);
        assert_eq!(
            error.message,
            "display_name must be non-empty text without control or bidi characters"
        );
    }
}

/// A schedule name that would act on the operator's terminal is refused,
/// and so is an add with no day or a day list with an empty entry, in an
/// add and in a set. The loader refuses only control characters.
#[test]
fn a_schedule_with_a_bidi_name_or_an_empty_day_is_refused() {
    let add = |display_name: &str, days: &[&str]| ScheduleOp::Add {
        id: "night".into(),
        display_name: display_name.into(),
        target_type: "device".into(),
        target_id: "laptop".into(),
        profile: "kids".into(),
        days: days.iter().map(|day| day.to_string()).collect(),
        hours: "21:00-07:00".into(),
        expires_at: None,
    };
    let set = |field: &str, value: &str| ScheduleOp::Set {
        id: "night".into(),
        field: field.into(),
        value: value.into(),
    };
    let day = "day must be non-empty text without control or bidi characters";
    let cases = [
        (
            add(BIDI_NAME, &["all"]),
            "display_name must be non-empty text without control or bidi characters",
        ),
        (
            set("display_name", BIDI_NAME),
            "value must be non-empty text without control or bidi characters",
        ),
        (add("Night", &[]), "days must not be empty"),
        (add("Night", &["mon", ""]), day),
        (set("days", "mon,,tue"), day),
        (set("days", ","), day),
    ];
    for (op, message) in cases {
        let error = PolicyOp::Schedule(op.clone()).validate().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidRequest, "{op:?}");
        assert_eq!(error.message, message, "{op:?}");
    }
    PolicyOp::Schedule(set("days", "mon, tue"))
        .validate()
        .unwrap();
}

/// A group name that would act on the operator's terminal is refused in
/// an add and in a set.
#[test]
fn a_group_name_with_a_bidi_mark_is_refused() {
    let add = GroupOp::Add {
        id: "family".into(),
        display_name: Some(BIDI_NAME.into()),
        profile: "kids".into(),
        priority: None,
        devices: vec![],
    };
    let set = GroupOp::Set {
        id: "family".into(),
        field: "display_name".into(),
        value: BIDI_NAME.into(),
    };
    let texts = [
        "display_name must be non-empty text without control or bidi characters",
        "value must be text without control or bidi characters",
    ];
    for (op, text) in [add, set].into_iter().zip(texts) {
        let error = PolicyOp::Group(op).validate().unwrap_err();
        assert_eq!(
            (error.code, error.message.as_str()),
            (ErrorCode::InvalidRequest, text)
        );
    }
}

/// Every text field a plan opens on a device or a label refuses a
/// character that would act on the operator's terminal, and the check the
/// CLI label verbs run refuses it too.
#[test]
fn device_and_label_text_with_a_bidi_mark_is_refused() {
    let client = |extra: &str| -> ClientConfig {
        let text = format!("ip = \"192.0.2.20\"\nprofile = \"kids\"\n{extra}");
        toml::from_str(&text).unwrap()
    };
    let patch = |patch: DevicePatch| DeviceOp::Update {
        name: "tv".into(),
        patch,
    };
    let bidi = || Some(Some(BIDI_NAME.to_owned()));
    let devices = [
        (
            DeviceOp::Add(client(&format!("name = \"{BIDI_NAME}\"\n"))),
            "name",
        ),
        (
            DeviceOp::Add(client(&format!(
                "name = \"tv\"\ndevice_type = \"{BIDI_NAME}\"\n"
            ))),
            "device_type",
        ),
        (
            DeviceOp::Add(client(&format!(
                "name = \"tv\"\ndepartment = \"{BIDI_NAME}\"\n"
            ))),
            "department",
        ),
        (
            patch(DevicePatch {
                new_name: Some(BIDI_NAME.into()),
                ..DevicePatch::default()
            }),
            "new_name",
        ),
        (
            patch(DevicePatch {
                device_type: bidi(),
                ..DevicePatch::default()
            }),
            "device_type",
        ),
        (
            patch(DevicePatch {
                department: bidi(),
                ..DevicePatch::default()
            }),
            "department",
        ),
        (
            patch(DevicePatch {
                network_name: bidi(),
                ..DevicePatch::default()
            }),
            "network_name",
        ),
        (
            DeviceOp::Groups {
                name: BIDI_NAME.into(),
                join: vec!["iot".into()],
                leave: vec![],
                now: None,
            },
            "name",
        ),
        (
            DeviceOp::Remove {
                name: BIDI_NAME.into(),
            },
            "name",
        ),
    ];
    for (op, field) in devices {
        let error = PolicyOp::Device(op.clone()).validate().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidRequest, "{op:?}");
        let text = format!("{field} must be non-empty text without control or bidi characters");
        assert_eq!(error.message, text, "{op:?}");
    }
    // An empty value or null clears a field, and passes.
    let cleared = patch(DevicePatch {
        device_type: Some(Some(String::new())),
        department: Some(None),
        ..DevicePatch::default()
    });
    PolicyOp::Device(cleared).validate().unwrap();

    let labels = [
        LabelOp::Add {
            id: "tablet".into(),
            kind: LabelKind::DeviceType,
            display_name: Some(BIDI_NAME.into()),
            description: None,
        },
        LabelOp::Add {
            id: "tablet".into(),
            kind: LabelKind::DeviceType,
            display_name: None,
            description: Some(BIDI_NAME.into()),
        },
        LabelOp::Set {
            id: "tablet".into(),
            kind: LabelKind::DeviceType,
            field: "description".into(),
            value: BIDI_NAME.into(),
        },
    ];
    for op in labels {
        let plan = PolicyOp::Label(op.clone()).validate().unwrap_err();
        assert_eq!(plan.code, ErrorCode::InvalidRequest, "{op:?}");
        assert!(plan.message.contains("control or bidi"), "{plan:?}");
        assert_eq!(op.check_text().unwrap_err(), plan, "{op:?}");
    }
}

/// A join and a leave of the same group, or a change that joins and
/// leaves nothing, is refused.
#[test]
fn a_groups_change_names_each_group_once() {
    let groups = |join: &[&str], leave: &[&str]| {
        PolicyOp::Device(DeviceOp::Groups {
            name: "tv".into(),
            join: join.iter().map(|group| (*group).to_owned()).collect(),
            leave: leave.iter().map(|group| (*group).to_owned()).collect(),
            now: None,
        })
    };
    for op in [groups(&[], &[]), groups(&["iot"], &["iot"])] {
        assert_eq!(op.validate().unwrap_err().code, ErrorCode::InvalidRequest);
    }
    let bad = groups(&["Not an id"], &[]);
    assert_eq!(bad.validate().unwrap_err().code, ErrorCode::InvalidId);
}

/// The CLI refuses a move into a kind that holds the same id, and a move
/// away from a kind a device still reads; a plan refuses every move.
#[test]
fn a_label_kind_move_is_refused_before_staging() {
    let moves = [
        (LabelKind::Department, "device-type"),
        (LabelKind::DeviceType, "department"),
    ];
    for (kind, value) in moves {
        let op = PolicyOp::Label(LabelOp::Set {
            id: "sales".into(),
            kind,
            field: "kind".into(),
            value: value.into(),
        });
        let error = op.validate().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidRequest, "{op:?}");
        assert!(error.message.contains("kind move"), "{op:?}: {error:?}");
    }
}

fn agent() -> Actor {
    Actor {
        identity: "mcp:cred-1".into(),
        origin: "mcp".into(),
    }
}

fn tier_one(_: &PlanView<'_>) -> Tier {
    Tier::One
}

fn audit_log(service: &OperatorRulesService) -> std::path::PathBuf {
    crate::cli::commands::audit::audit_log_path_for(&service.master)
}

fn journal(service: &OperatorRulesService) -> Vec<crate::config::journal::JournalLine> {
    let log = audit_log(service);
    if !log.exists() {
        return Vec::new();
    }
    crate::config::audit::tail(&log, usize::MAX)
        .unwrap()
        .into_iter()
        .filter_map(|(_, record)| record.ok()?.policy_journal)
        .collect()
}

#[test]
fn intent_append_failure_refuses_and_changes_nothing() {
    let (temp, service) = fixture();
    let operations = vec![PolicyOp::CustomList(create())];
    let plan = PolicyPlan::build(
        &service,
        &request(&service, operations),
        TransportLimits::REST,
        &tier_one,
    )
    .unwrap();
    // A file where the audit directory goes: no intent can be appended.
    let audit_dir = audit_log(&service).parent().unwrap().to_path_buf();
    std::fs::write(&audit_dir, b"not a directory").unwrap();
    let error = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {
        panic!("an apply without an intent prepares nothing")
    })
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageUnavailable, "{error:?}");
    assert_eq!(
        error.message,
        "could not journal the plan intent; nothing was written"
    );
    let config = std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
    assert_eq!(config, CONFIG);
    assert!(service
        .operation_by_request(&agent(), "plan")
        .unwrap()
        .is_none());
    assert!(service.pending_completions().unwrap().is_empty());
}

#[test]
fn intent_has_no_secret_or_owner_fields() {
    let (_temp, service) = fixture();
    let operations = vec![
        PolicyOp::CustomList(create()),
        PolicyOp::CustomList(deny("ads.example")),
    ];
    let plan = PolicyPlan::build(
        &service,
        &request(&service, operations),
        TransportLimits::REST,
        &tier_one,
    )
    .unwrap();
    let receipt = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap();
    assert_eq!(
        receipt.persistence,
        crate::operator_rules::PersistenceState::Committed
    );
    // A replay journals nothing more.
    apply(&service, &agent(), &plan, TransportLimits::REST, |_| {
        panic!("a replay prepares nothing")
    })
    .unwrap();
    let lines = journal(&service);
    let [crate::config::journal::JournalLine::Intent(intent)] = lines.as_slice() else {
        panic!("one intent line: {lines:?}");
    };
    assert_eq!(intent.actor, "mcp:cred-1");
    assert_eq!(intent.credential_id.as_deref(), Some("cred-1"));
    assert_eq!(intent.request_id, "plan");
    assert_eq!(intent.tier, 1);
    let short: Vec<_> = plan.operations().iter().map(PolicyOp::short_line).collect();
    assert_eq!(intent.operations, short);
    // The receipt binds to the intent by key and payload hash.
    assert_eq!(
        intent.payload_hash,
        hex::encode(Sha256::digest(plan.binding()))
    );

    fn keys(value: &serde_json::Value, out: &mut BTreeSet<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    out.insert(key.clone());
                    keys(value, out);
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|item| keys(item, out)),
            _ => {}
        }
    }
    let log = std::fs::read_to_string(audit_log(&service)).unwrap();
    let mut found = BTreeSet::new();
    for line in log.lines() {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        if !record["policy_journal"].is_null() {
            keys(&record, &mut found);
        }
    }
    assert!(found.contains("payload_hash"), "{found:?}");
    for forbidden in ["token", "token_hash", "credential_hash", "owner", "notes"] {
        assert!(!found.contains(forbidden), "{forbidden} in {found:?}");
    }
}

#[test]
fn a_refusal_before_prepare_is_journaled() {
    let (temp, service) = fixture();
    let operations = vec![PolicyOp::CustomList(create())];
    let plan = PolicyPlan::build(
        &service,
        &request(&service, operations),
        TransportLimits::REST,
        &tier_one,
    )
    .unwrap();
    // A bidi mark in the actor is refused before any intent.
    let spoofed = Actor {
        identity: "mcp:cred\u{202E}1".into(),
        origin: "mcp".into(),
    };
    let error = apply(&service, &spoofed, &plan, TransportLimits::REST, |_| {
        panic!("a refused actor prepares nothing")
    })
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest, "{error:?}");
    assert!(journal(&service).is_empty());

    // A plan already stale is refused before any intent too.
    let config = temp.path().join("config.toml");
    let edited = format!("# edited\n{CONFIG}");
    std::fs::write(&config, &edited).unwrap();
    let error = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {
        panic!("a stale plan prepares nothing")
    })
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::RevisionConflict, "{error:?}");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), edited);
    assert!(journal(&service).is_empty());

    // A full agent share refuses in prepare, after the intent.
    let plan = build(&service, vec![PolicyOp::CustomList(create())]).unwrap();
    crate::config::policy_transaction::set_agent_share_cap_for_test(Some((0, 0)));
    let error = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {
        panic!("a full agent share prepares nothing")
    })
    .unwrap_err();
    crate::config::policy_transaction::set_agent_share_cap_for_test(None);
    assert_eq!(error.code, ErrorCode::AdmissionRejected, "{error:?}");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), edited);
    let lines = journal(&service);
    let [crate::config::journal::JournalLine::Intent(intent), crate::config::journal::JournalLine::Refused(refused)] =
        lines.as_slice()
    else {
        panic!("an intent then a refusal: {lines:?}");
    };
    assert_eq!(refused.payload_hash, intent.payload_hash);
    // An admission refusal journals its code only, never the store path.
    assert_eq!(refused.reason, "admission_rejected");
}

/// Pins what the journal stores for a stripped service error: the refused
/// record keeps the line number of a config syntax error, not the config
/// line it quotes. It does not run `apply_with`: a broken config stops that
/// before any intent is journaled.
#[test]
fn a_syntax_error_in_the_config_is_journaled_without_the_quoted_line() {
    let (temp, service) = fixture();
    std::fs::write(
        temp.path().join("config.toml"),
        "schema_version = 5\n\n[server]\nnote = \"marker-7f3a\" oops\n",
    )
    .unwrap();
    let error = service.metadata().unwrap_err();
    let reason = format!("{}: {}", error.code.as_str(), error.message);
    let intent = JournalIntent {
        actor: "mcp:cred1".into(),
        request_id: "plan".into(),
        credential_id: Some("cred1".into()),
        tier: 1,
        approved_by: None,
        level: None,
        created_unix_seconds: 0,
        operations: Vec::new(),
        inverse: Vec::new(),
        payload_hash: hex::encode(Sha256::digest(b"payload")),
    };
    let writer = AuditWriter::open(audit_log(&service)).unwrap();
    append_journal_intent_with(&writer, &intent, &JournalEntities::default()).unwrap();
    append_journal_refused(&writer, &intent, &reason).unwrap();

    let lines = journal(&service);
    let Some(crate::config::journal::JournalLine::Refused(refused)) = lines.last() else {
        panic!("a refusal was journaled last: {lines:?}");
    };
    assert!(
        !refused.reason.contains("marker-7f3a"),
        "{}",
        refused.reason
    );
    assert!(refused.reason.contains("line 4"), "{}", refused.reason);
}

fn build(service: &OperatorRulesService, operations: Vec<PolicyOp>) -> Result<PolicyPlan, Error> {
    let request = request(service, operations);
    PolicyPlan::build(service, &request, TransportLimits::REST, &tier_one)
}

/// Entity and custom list operations stage in request order on one
/// workspace, and the apply rebuilds that tree from the same operations.
/// The CLI reference checks run on the candidate tree.
#[test]
fn plan_with_group_label_device_profile_ops_stages() {
    let (temp, service) = fixture();
    let tablet: ClientConfig = toml::from_str(
        "name = \"tablet\"\nip = \"192.0.2.10\"\nprofile = \"kids\"\ndepartment = \"sales\"\n",
    )
    .unwrap();
    let kids = PolicyOp::Profile(ProfileOp::Create {
        id: "kids".into(),
        display_name: "Kids".into(),
    });
    let add_tablet = PolicyOp::Device(DeviceOp::Add(tablet));
    let operations = vec![
        kids.clone(),
        add_tablet.clone(),
        PolicyOp::Group(GroupOp::Add {
            id: "children".into(),
            display_name: None,
            profile: "kids".into(),
            priority: None,
            devices: vec!["tablet".into()],
        }),
        PolicyOp::Label(LabelOp::Add {
            id: "sales".into(),
            kind: LabelKind::Department,
            display_name: Some("Sales".into()),
            description: None,
        }),
        PolicyOp::CustomList(create()),
        PolicyOp::CustomList(Operation::Mount {
            id: "local".into(),
            profile_id: "kids".into(),
        }),
    ];
    let error = build(&service, vec![add_tablet, kids]).unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound, "{error:?}");

    let plan = build(&service, operations).unwrap();
    assert_eq!(
        plan.rules().touched_members,
        ["config.toml", "packs/local.txt"]
    );
    assert_eq!(
        plan.impact_lines(),
        ["profile:kids", "device:tablet", "group:children"]
    );
    let receipt = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap();
    assert_eq!(
        receipt.persistence,
        crate::operator_rules::PersistenceState::Committed
    );
    let config = std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
    assert!(config.starts_with("# operator comment\n"), "{config}");
    let doc: toml::Value = toml::from_str(&config).unwrap();
    assert_eq!(
        doc["profiles"]["kids"]["display_name"].as_str(),
        Some("Kids")
    );
    assert_eq!(
        doc["profiles"]["kids"]["custom_lists"][0].as_str(),
        Some("local")
    );
    assert_eq!(doc["devices"][0]["id"].as_str(), Some("tablet"));
    assert_eq!(doc["groups"][0]["devices"][0].as_str(), Some("tablet"));
    assert_eq!(doc["labels"][0]["display_name"].as_str(), Some("Sales"));
    assert_eq!(doc["custom_lists"][0]["id"].as_str(), Some("local"));

    // A label a device still reads is refused with the CLI words, unless
    // the plan clears the value too, in either order.
    let remove_sales = PolicyOp::Label(LabelOp::Remove {
        id: "sales".into(),
        kind: LabelKind::Department,
    });
    let error = build(&service, vec![remove_sales.clone()]).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert_eq!(
        error.message,
        "label \"sales\" (kind department) is still used by device tablet.department. Change or \
         clear those values first — warden will not rewrite them for you."
    );
    let clear = PolicyOp::Device(DeviceOp::Update {
        name: "tablet".into(),
        patch: DevicePatch {
            department: Some(None),
            ..DevicePatch::default()
        },
    });
    build(&service, vec![remove_sales.clone(), clear.clone()]).unwrap();
    build(&service, vec![clear, remove_sales]).unwrap();

    // A group a device joins in the same plan cannot go.
    let join = PolicyOp::Device(DeviceOp::Update {
        name: "tablet".into(),
        patch: DevicePatch {
            groups: Some(vec!["children".into()]),
            ..DevicePatch::default()
        },
    });
    let remove_children = PolicyOp::Group(GroupOp::Remove {
        id: "children".into(),
    });
    let error = build(&service, vec![remove_children, join]).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert!(
        error.message.starts_with(
            "group \"children\" still appears in the groups field of device(s): tablet."
        ),
        "{error:?}"
    );

    // A group may name a profile the plan creates after it.
    let teens = GroupOp::Add {
        id: "teens".into(),
        display_name: None,
        profile: "teens".into(),
        priority: None,
        devices: vec![],
    };
    let error = build(&service, vec![PolicyOp::Group(teens.clone())]).unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound, "{error:?}");
    assert!(
        error
            .message
            .starts_with("profile \"teens\" is not defined."),
        "{error:?}"
    );
    let create_teens = PolicyOp::Profile(ProfileOp::Create {
        id: "teens".into(),
        display_name: "Teens".into(),
    });
    let plan = build(&service, vec![PolicyOp::Group(teens), create_teens]).unwrap();
    assert_eq!(plan.impact_lines(), ["profile:teens", "group:teens"]);
}

/// A group whose own devices array names a device is in use, also when no
/// device names it in its groups field. The schedule check comes first, a
/// member the plan deletes too does not count, and emptying the array in
/// the same plan does not free the group.
#[test]
fn a_group_with_members_only_in_its_devices_array_is_in_use() {
    let config = format!(
        "{CONFIG}\n[profiles.kids]\ndisplay_name = \"Kids\"\n\n\
         [[devices]]\nid = \"tablet\"\ndisplay_name = \"Tablet\"\nip = \"192.0.2.10\"\n\
         profile = \"kids\"\n\n\
         [[devices]]\nid = \"tv\"\ndisplay_name = \"TV\"\nip = \"192.0.2.11\"\n\
         profile = \"kids\"\n\n\
         [[groups]]\nid = \"study\"\ndisplay_name = \"Study\"\nprofile = \"kids\"\n\
         devices = [\"tablet\", \"tv\"]\n\n\
         [[schedules]]\nid = \"bedtime\"\ndisplay_name = \"Bedtime\"\ntarget_type = \"group\"\n\
         target_id = \"study\"\nprofile = \"household\"\ndays = [\"all\"]\n\
         hours = \"22:00-06:00\"\n"
    );
    let (_temp, service) = fixture_with(&config);
    let remove_study = || PolicyOp::Group(GroupOp::Remove { id: "study".into() });
    let unschedule = || {
        PolicyOp::Schedule(ScheduleOp::Remove {
            id: "bedtime".into(),
        })
    };
    let remove_device = |name: &str| PolicyOp::Device(DeviceOp::Remove { name: name.into() });
    let refusal = |operations| {
        let error = build(&service, operations).unwrap_err();
        assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
        error.message
    };

    assert_eq!(
        refusal(vec![remove_study()]),
        "group \"study\" is still the target of schedule(s): bedtime. Those schedules must be \
         removed or retargeted first, which only the operator can do."
    );
    let in_use = "group \"study\" still lists device(s) in its devices field: tablet, tv. Apply \
                  a plan that empties its devices (a group set with no devices) first, then \
                  remove the group in a new plan.";
    assert_eq!(refusal(vec![unschedule(), remove_study()]), in_use);
    let empty = PolicyOp::Group(GroupOp::Set {
        id: "study".into(),
        field: "devices".into(),
        value: String::new(),
    });
    assert_eq!(refusal(vec![unschedule(), empty, remove_study()]), in_use);
    assert!(
        refusal(vec![unschedule(), remove_device("tv"), remove_study()])
            .starts_with("group \"study\" still lists device(s) in its devices field: tablet. ")
    );

    build(
        &service,
        vec![
            unschedule(),
            remove_study(),
            remove_device("tablet"),
            remove_device("tv"),
        ],
    )
    .unwrap();

    // A member the array lists twice is named once.
    let twice = config.replace("[\"tablet\", \"tv\"]", "[\"tablet\", \"tablet\"]");
    let (_twice_temp, twice) = fixture_with(&twice);
    let error = build(&twice, vec![unschedule(), remove_study()]).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert!(
        error
            .message
            .starts_with("group \"study\" still lists device(s) in its devices field: tablet. "),
        "{error:?}"
    );
}

const KIDS: &str = "\n[profiles.kids]\ndisplay_name = \"Kids\"\n";

fn delete_kids() -> PolicyOp {
    PolicyOp::Profile(ProfileOp::Delete { id: "kids".into() })
}

/// Device `id` at 192.0.2.`host` on `profile`.
fn device_row(id: &str, host: u8, profile: &str) -> String {
    format!(
        "\n[[devices]]\nid = \"{id}\"\ndisplay_name = \"{id}\"\nip = \"192.0.2.{host}\"\n\
         profile = \"{profile}\"\n"
    )
}

/// The refusal of a delete of profile kids in `config`.
fn kids_delete_refusal(config: &str) -> String {
    let (_temp, service) = fixture_with(config);
    let error = build(&service, vec![delete_kids()]).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    let next = "Move each of them to another profile in a separate plan first, then delete the \
                profile.";
    assert!(error.message.ends_with(next), "{error:?}");
    error.message
}

#[test]
fn a_profile_devices_use_is_not_deleted_and_the_devices_past_five_are_counted() {
    let two = format!(
        "{CONFIG}{KIDS}{}{}",
        device_row("tv", 11, "kids"),
        device_row("tablet", 10, "kids")
    );
    assert_eq!(
        kids_delete_refusal(&two),
        "profile \"kids\" is in use: device(s) tablet, tv. Move each of them to another profile \
         in a separate plan first, then delete the profile."
    );
    let seven: String = (1..=7)
        .map(|n| device_row(&format!("d{n}"), 20 + n, "kids"))
        .collect();
    let refusal = kids_delete_refusal(&format!("{CONFIG}{KIDS}{seven}"));
    assert!(
        refusal.contains("device(s) d1, d2, d3, d4, d5 and 2 more."),
        "{refusal}"
    );
}

#[test]
fn a_profile_a_group_uses_is_not_deleted() {
    let groups = "\n[[groups]]\nid = \"study\"\ndisplay_name = \"Study\"\nprofile = \"kids\"\n\
                  \n[[groups]]\nid = \"games\"\ndisplay_name = \"Games\"\nprofile = \"kids\"\n";
    let refusal = kids_delete_refusal(&format!("{CONFIG}{KIDS}{groups}"));
    assert!(
        refusal.starts_with("profile \"kids\" is in use: group(s) games, study. "),
        "{refusal}"
    );
}

#[test]
fn a_profile_a_subnet_uses_is_not_deleted() {
    let subnet = "\n[[subnets]]\nid = \"office\"\ndisplay_name = \"Office\"\n\
                  cidrs = [\"10.0.0.0/8\"]\nprofile = \"kids\"\n";
    let refusal = kids_delete_refusal(&format!("{CONFIG}{KIDS}{subnet}"));
    assert!(
        refusal.starts_with("profile \"kids\" is in use: subnet(s) office. "),
        "{refusal}"
    );
}

#[test]
fn a_profile_a_schedule_uses_is_not_deleted() {
    let schedule = "\n[[schedules]]\nid = \"night\"\ndisplay_name = \"Night\"\n\
                    target_type = \"device\"\ntarget_id = \"tablet\"\nprofile = \"kids\"\n\
                    days = [\"mon\"]\nhours = \"22:00-06:00\"\n";
    let tablet = device_row("tablet", 10, "household");
    let refusal = kids_delete_refusal(&format!("{CONFIG}{KIDS}{tablet}{schedule}"));
    assert!(
        refusal.starts_with("profile \"kids\" is in use: schedule(s) night. "),
        "{refusal}"
    );
}

/// No plan operation moves the default profile, so the text leaves that
/// step to the operator and still sends the other uses to a plan.
#[test]
fn the_default_profile_is_not_deleted() {
    let config = CONFIG.replace(
        "default_profile = \"household\"",
        "default_profile = \"kids\"",
    );
    let refusal = |config: &str| {
        let (_temp, service) = fixture_with(config);
        let error = build(&service, vec![delete_kids()]).unwrap_err();
        assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
        error.message
    };
    assert_eq!(
        refusal(&format!("{config}{KIDS}")),
        "profile \"kids\" is in use: it is the default profile ([server].default_profile). Only \
         the operator can change [server].default_profile, by editing the config; once it names \
         another profile, delete this one."
    );
    let tablet = device_row("tablet", 10, "kids");
    assert_eq!(
        refusal(&format!("{config}{KIDS}{tablet}")),
        "profile \"kids\" is in use: device(s) tablet; it is the default profile \
         ([server].default_profile). Move each device, group, subnet or schedule that uses it to \
         another profile in a separate plan first. Only the operator can change \
         [server].default_profile, by editing the config; once it names another profile, delete \
         this one."
    );
}

/// A device that leaves the profile in the plan that deletes it still
/// holds it, so the move is a plan of its own; a device the plan deletes
/// does not.
#[test]
fn a_profile_is_deleted_only_in_a_plan_after_the_one_that_moves_its_device() {
    let config = format!("{CONFIG}{KIDS}{}", device_row("tablet", 10, "kids"));
    let (temp, service) = fixture_with(&config);
    let move_tablet = PolicyOp::Device(DeviceOp::Update {
        name: "tablet".into(),
        patch: DevicePatch {
            profile: Some("household".into()),
            ..DevicePatch::default()
        },
    });
    for operations in [
        vec![move_tablet.clone(), delete_kids()],
        vec![delete_kids(), move_tablet.clone()],
    ] {
        let error = build(&service, operations).unwrap_err();
        assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
        assert!(error.message.contains("device(s) tablet."), "{error:?}");
    }
    let remove_tablet = PolicyOp::Device(DeviceOp::Remove {
        name: "tablet".into(),
    });
    build(&service, vec![remove_tablet, delete_kids()]).unwrap();

    let moved = build(&service, vec![move_tablet]).unwrap();
    let receipt = apply(&service, &agent(), &moved, TransportLimits::REST, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    // A plan of its own, under a request id of its own.
    let mut second = request(&service, vec![delete_kids()]);
    second.request_id = "second".into();
    let deleted = PolicyPlan::build(&service, &second, TransportLimits::REST, &tier_one).unwrap();
    let receipt = apply(&service, &agent(), &deleted, TransportLimits::REST, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    let config = std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
    assert!(!config.contains("[profiles.kids]"), "{config}");
}

/// A delete and a create of the same id replace the profile, so the
/// device on it still holds it; a group the plan removes does not.
#[test]
fn a_profile_deleted_and_created_again_is_still_in_use() {
    let config = format!("{CONFIG}{KIDS}{}", device_row("tablet", 10, "kids"));
    let (_temp, service) = fixture_with(&config);
    let create_kids = PolicyOp::Profile(ProfileOp::Create {
        id: "kids".into(),
        display_name: "Kids".into(),
    });
    let error = build(&service, vec![delete_kids(), create_kids]).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert_eq!(
        error.message,
        "profile \"kids\" is in use: device(s) tablet. Move each of them to another profile in \
         a separate plan first, then delete the profile."
    );

    let study = "\n[[groups]]\nid = \"study\"\ndisplay_name = \"Study\"\nprofile = \"kids\"\n";
    let (_study_temp, service) = fixture_with(&format!("{CONFIG}{KIDS}{study}"));
    let remove_study = PolicyOp::Group(GroupOp::Remove { id: "study".into() });
    build(&service, vec![remove_study, delete_kids()]).unwrap();
}

/// A remove and an add of the same id replace the group, so the device
/// its own devices array names still holds it.
#[test]
fn a_group_removed_and_added_again_is_still_in_use() {
    let config = format!(
        "{CONFIG}{KIDS}{}\n[[groups]]\nid = \"study\"\ndisplay_name = \"Study\"\n\
         profile = \"kids\"\ndevices = [\"tablet\"]\n",
        device_row("tablet", 10, "household")
    );
    let (_temp, service) = fixture_with(&config);
    let add_study = PolicyOp::Group(GroupOp::Add {
        id: "study".into(),
        display_name: None,
        profile: "kids".into(),
        priority: None,
        devices: vec![],
    });
    let remove_study = PolicyOp::Group(GroupOp::Remove { id: "study".into() });
    let error = build(&service, vec![remove_study, add_study]).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert_eq!(
        error.message,
        "group \"study\" still lists device(s) in its devices field: tablet. Apply a plan that \
         empties its devices (a group set with no devices) first, then remove the group in a new \
         plan."
    );
}

/// A remove and an add of the same label replace it, so the device that
/// names it still holds it.
#[test]
fn a_label_removed_and_added_again_is_still_in_use() {
    let config = format!(
        "{CONFIG}\n[[labels]]\nid = \"sales\"\nkind = \"department\"\ndisplay_name = \"Sales\"\n\
         {}department = \"sales\"\n",
        device_row("tablet", 10, "household")
    );
    let (_temp, service) = fixture_with(&config);
    let operations = vec![
        PolicyOp::Label(LabelOp::Remove {
            id: "sales".into(),
            kind: LabelKind::Department,
        }),
        PolicyOp::Label(LabelOp::Add {
            id: "sales".into(),
            kind: LabelKind::Department,
            display_name: Some("Sales".into()),
            description: None,
        }),
    ];
    let error = build(&service, operations).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert_eq!(
        error.message,
        "label \"sales\" (kind department) is still used by device tablet.department. Change or \
         clear those values first — warden will not rewrite them for you."
    );
}

/// A label renamed in the plan that removes it is still in use by a device
/// the plan points at the new name.
#[test]
fn a_label_renamed_on_the_way_to_its_remove_is_still_in_use() {
    let config = format!(
        "{CONFIG}\n[[labels]]\nid = \"sales\"\nkind = \"department\"\ndisplay_name = \"Sales\"\n\
         {}",
        device_row("tablet", 10, "household")
    );
    let (_temp, service) = fixture_with(&config);
    let operations = vec![
        PolicyOp::Label(LabelOp::Set {
            id: "sales".into(),
            kind: LabelKind::Department,
            field: "display_name".into(),
            value: "Revenue".into(),
        }),
        PolicyOp::Device(DeviceOp::Update {
            name: "tablet".into(),
            patch: DevicePatch {
                department: Some(Some("Revenue".into())),
                ..DevicePatch::default()
            },
        }),
        PolicyOp::Label(LabelOp::Remove {
            id: "sales".into(),
            kind: LabelKind::Department,
        }),
    ];
    let error = build(&service, operations).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert!(
        error
            .message
            .contains("is still used by device tablet.department"),
        "{error:?}"
    );
}

/// A commented master with a multi-line array that holds a comment.
const MIXED: &str = r#"# operator comment
schema_version = 5

# Where queries go.
[upstream]
servers = [
    "192.0.2.1:53", # the resolver
]

[server]
default_profile = "household"

# The whole house.
[profiles.household]
display_name = "Whole household" # shown in the TUI
block_all = true

[[devices]]
id = "phone"
display_name = "Phone"
ip = "192.0.2.5"
profile = "household"
"#;

/// Devices, a profile, a schedule and a list, on [`MIXED`].
fn mixed_ops() -> Vec<PolicyOp> {
    let tablet: ClientConfig =
        toml::from_str("name = \"tablet\"\nip = \"192.0.2.10\"\nprofile = \"kids\"\n").unwrap();
    vec![
        PolicyOp::Device(DeviceOp::Update {
            name: "phone".into(),
            patch: DevicePatch {
                ip: Some("192.0.2.6".parse().unwrap()),
                ..DevicePatch::default()
            },
        }),
        PolicyOp::Profile(ProfileOp::Create {
            id: "kids".into(),
            display_name: "Kids".into(),
        }),
        PolicyOp::Device(DeviceOp::Add(tablet)),
        PolicyOp::Schedule(ScheduleOp::Add {
            id: "phone-night".into(),
            display_name: "Phone at night".into(),
            target_type: "device".into(),
            target_id: "phone".into(),
            profile: "kids".into(),
            days: vec!["all".into()],
            hours: "22:00-06:00".into(),
            expires_at: None,
        }),
        PolicyOp::CustomList(create()),
        PolicyOp::CustomList(deny("ads.example")),
        PolicyOp::CustomList(Operation::Mount {
            id: "local".into(),
            profile_id: "kids".into(),
        }),
    ]
}

/// The files under `root` by relative path. `policy_only` leaves out the
/// dot-named state entries and the audit directory.
fn files(root: &Path, policy_only: bool) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, policy_only: bool, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy();
            if policy_only
                && (name.starts_with('.') || name == crate::config::audit::AUDIT_DIR_NAME)
            {
                continue;
            }
            if path.is_dir() {
                walk(root, &path, policy_only, out);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                out.insert(path.strip_prefix(root).unwrap().to_path_buf(), bytes);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, policy_only, &mut out);
    out
}

/// A plan whose last operation fails stages nothing; a plan whose last
/// member fails after its promotion rolls every member back.
#[test]
fn mixed_plan_fails_on_last_op_and_leaves_every_byte() {
    let (temp, service) = fixture_with(MIXED);
    let mut operations = mixed_ops();
    operations.push(PolicyOp::Profile(ProfileOp::Delete { id: "ghost".into() }));
    let request = request(&service, operations);
    let tree = files(temp.path(), false);
    let error =
        PolicyPlan::build(&service, &request, TransportLimits::REST, &tier_one).unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound, "{error:?}");
    assert_eq!(files(temp.path(), false), tree);

    let before = files(temp.path(), true);
    let plan = build(&service, mixed_ops()).unwrap();
    assert_eq!(
        plan.rules().touched_members,
        ["config.toml", "packs/local.txt"]
    );
    fail_at_for_test(FaultPoint::AfterPromotion, 1);
    let receipt = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap();
    assert_eq!(
        receipt.persistence,
        PersistenceState::Aborted,
        "{receipt:?}"
    );
    assert_eq!(files(temp.path(), true), before);
    assert!(!temp.path().join(TXN_DIR_NAME).exists());
}

/// The child of the kill test: it applies the mixed plan with a kill armed
/// at the named fault point, and an ENOSPC at another one when named, on
/// its pass `WARDEN_PLAN_CRASH_FAIL_SKIP + 1`.
#[test]
fn plan_crash_driver() {
    let Some(root) = std::env::var_os("WARDEN_PLAN_CRASH_ROOT") else {
        return;
    };
    let service = OperatorRulesService::new(PathBuf::from(root).join("config.toml"));
    let plan = build(&service, mixed_ops()).unwrap();
    let named = |key: &str| {
        std::env::var(key)
            .ok()
            .map(|name| FaultPoint::named(&name).expect("a fault point"))
    };
    if let Some(failure) = named("WARDEN_PLAN_CRASH_FAIL") {
        let skip = std::env::var("WARDEN_PLAN_CRASH_FAIL_SKIP").unwrap();
        fail_at_for_test(failure, skip.parse().unwrap());
    }
    kill_at_for_test(named("WARDEN_PLAN_CRASH_POINT").unwrap(), 0);
    let _ = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {});
    panic!("the armed fault point was not reached");
}

/// A kill at any fault point, in the apply or in the rollback or setup
/// cleanup a failure starts, recovers to the tree before the plan or the
/// tree after it, as the receipt says.
#[test]
fn kill_at_each_fault_point_recovers_to_before_or_after() {
    use std::os::unix::process::ExitStatusExt;
    let (done, service) = fixture_with(MIXED);
    let before = files(done.path(), true);
    let plan = build(&service, mixed_ops()).unwrap();
    apply(&service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap();
    let after = files(done.path(), true);
    // An ENOSPC after the last of the two promotions starts a rollback; one
    // at the prepared receipt write starts a setup cleanup.
    let failures = [
        None,
        Some((FaultPoint::AfterPromotion, 1)),
        Some((FaultPoint::ReceiptWrite, 0)),
    ];
    let (mut unreached, mut committed) = (vec![], 0);
    for point in FaultPoint::ALL {
        let killed = failures.iter().find_map(|failure| {
            let (temp, service) = fixture_with(MIXED);
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "policy_write::tests::plan_crash_driver",
                    "--nocapture",
                ])
                .env("WARDEN_PLAN_CRASH_ROOT", temp.path())
                .env("WARDEN_PLAN_CRASH_POINT", format!("{point:?}"));
            if let Some((failure, skip)) = failure {
                child
                    .env("WARDEN_PLAN_CRASH_FAIL", format!("{failure:?}"))
                    .env("WARDEN_PLAN_CRASH_FAIL_SKIP", skip.to_string());
            }
            let status = child.output().unwrap().status;
            (status.signal() == Some(libc::SIGKILL)).then_some((temp, service))
        });
        let Some((temp, service)) = killed else {
            unreached.push(*point);
            continue;
        };
        let receipt = service
            .operation_by_request(&agent(), "plan")
            .unwrap_or_else(|error| panic!("{point:?}: {error:?}"))
            .map(|(receipt, ..)| receipt.persistence);
        assert!(
            matches!(
                receipt,
                None | Some(PersistenceState::Committed | PersistenceState::Aborted)
            ),
            "{point:?}: {receipt:?}"
        );
        let expected = if receipt == Some(PersistenceState::Committed) {
            committed += 1;
            &after
        } else {
            &before
        };
        assert!(
            files(temp.path(), true) == *expected,
            "{point:?}: {receipt:?}"
        );
        let stages = std::fs::read_dir(temp.path()).unwrap().filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            let name = name.to_string_lossy();
            name == TXN_DIR_NAME || name.starts_with(crate::config::write_lock::WRITE_STAGE_PREFIX)
        });
        assert_eq!(stages.count(), 0, "{point:?}");
    }
    assert!(unreached.is_empty(), "never killed at {unreached:?}");
    // Both outcomes occur: early kills roll back, late ones roll forward.
    assert!(
        0 < committed && committed < FaultPoint::ALL.len(),
        "{committed}"
    );
}

/// A receipt write that fails after the fence is published removes the
/// setup and leaves policy and the receipt store as they were.
#[test]
fn receipt_write_fails_after_fence_and_policy_unchanged() {
    let (temp, service) = fixture_with(MIXED);
    let before = files(temp.path(), true);
    let plan = build(&service, mixed_ops()).unwrap();
    fail_at_for_test(FaultPoint::ReceiptWrite, 0);
    let error = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {
        panic!("no receipt was written, so none is prepared")
    })
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::RecoveryRequired, "{error:?}");
    assert_eq!(files(temp.path(), true), before);
    assert!(!temp.path().join(TXN_DIR_NAME).exists());
    assert!(service
        .operation_by_request(&agent(), "plan")
        .unwrap()
        .is_none());
    let receipt = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
}

/// The audit record of an agent apply counts every operation of the plan,
/// entity operations included, under the agent's actor and origin.
#[test]
fn audit_counts_every_operation_of_an_agent_plan() {
    use crate::config::audit::{UorAuditOrigin, UorOperationAuditEvent};
    let (_temp, service) = fixture_with(MIXED);
    let audited = |request_id: &str, operations: Vec<PolicyOp>| -> UorOperationAuditEvent {
        let request = PolicyRequest {
            request_id: request_id.into(),
            ..request(&service, operations)
        };
        let plan = PolicyPlan::build(&service, &request, TransportLimits::REST, &tier_one).unwrap();
        let receipt = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap();
        let receipt = service
            .record_receipt_audit(&agent(), request_id, &receipt.operation_id)
            .unwrap();
        assert_eq!(receipt.audit, "recorded");
        crate::config::audit::tail(&audit_log(&service), usize::MAX)
            .unwrap()
            .into_iter()
            .filter_map(|(_, record)| record.ok()?.uor_operation)
            .find(|event| event.identity.request_id == request_id)
            .unwrap()
    };
    let mixed = audited("mixed", mixed_ops());
    assert_eq!(mixed.identity.actor, "mcp:cred-1");
    assert_eq!(mixed.identity.origin, UorAuditOrigin::Mcp);
    assert_eq!(mixed.counts.operations, 7);
    assert_eq!(mixed.entities.list_ids, ["local"]);
    assert_eq!(mixed.entities.profile_ids, ["kids"]);
    let update = PolicyOp::Device(DeviceOp::Update {
        name: "phone".into(),
        patch: DevicePatch {
            ip: Some("192.0.2.7".parse().unwrap()),
            ..DevicePatch::default()
        },
    });
    assert_eq!(audited("entity", vec![update]).counts.operations, 1);

    // The intent names the ids of the entity operations; the outcome record
    // keeps its two lists.
    let intent_entities = |request_id: &str| {
        journal(&service)
            .into_iter()
            .find_map(|line| match line {
                crate::config::journal::JournalLine::Intent(part)
                    if part.request_id == request_id && part.part == 1 =>
                {
                    Some(part.entities.map(|entities| *entities))
                }
                _ => None,
            })
            .unwrap()
    };
    let mixed = intent_entities("mixed").unwrap();
    assert_eq!(mixed.devices, ["phone", "tablet"]);
    assert_eq!(mixed.profiles, ["kids"]);
    assert_eq!(intent_entities("entity").unwrap().devices, ["phone"]);
    let edits = vec![
        PolicyOp::Device(DeviceOp::Update {
            name: "Phone".into(),
            patch: DevicePatch {
                new_name: Some("Kitchen phone".into()),
                ..DevicePatch::default()
            },
        }),
        PolicyOp::Group(GroupOp::Add {
            id: "family".into(),
            display_name: None,
            profile: "household".into(),
            priority: None,
            devices: vec![],
        }),
        PolicyOp::Label(LabelOp::Add {
            id: "office".into(),
            kind: LabelKind::Department,
            display_name: None,
            description: None,
        }),
        PolicyOp::Profile(ProfileOp::Update {
            id: "household".into(),
            patch: Box::new(ProfileUpdatePatch {
                display_name: Some("House".into()),
                ..ProfileUpdatePatch::default()
            }),
        }),
    ];
    let outcome = audited("edits", edits);
    assert_eq!(outcome.counts.operations, 4);
    let crate::config::audit::UorAuditEntities {
        list_ids,
        profile_ids,
    } = &outcome.entities;
    assert!(list_ids.is_empty(), "{list_ids:?}");
    assert!(
        profile_ids.contains(&"household".to_string()),
        "{profile_ids:?}"
    );
    let entities = crate::config::journal::JournalEntities {
        devices: vec!["phone".into()],
        groups: vec!["family".into()],
        labels: vec!["office".into()],
        profiles: vec!["household".into()],
        truncated: false,
    };
    assert_eq!(intent_entities("edits"), Some(entities));
    let plain = audited("plain", vec![PolicyOp::CustomList(deny("plain.example"))]);
    assert_eq!(plain.counts.operations, 1);
    assert_eq!(intent_entities("plain"), None);
}

/// Lines of `before` that `after` drops and lines `after` adds, by a longest
/// common subsequence of lines.
fn line_diff<'a>(before: &'a str, after: &'a str) -> (Vec<&'a str>, Vec<&'a str>) {
    let (a, b): (Vec<_>, Vec<_>) = (before.lines().collect(), after.lines().collect());
    let mut common = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            common[i][j] = if a[i] == b[j] {
                common[i + 1][j + 1] + 1
            } else {
                common[i + 1][j].max(common[i][j + 1])
            };
        }
    }
    let (mut i, mut j, mut dropped, mut added) = (0, 0, vec![], vec![]);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if j < b.len() && (i == a.len() || common[i][j + 1] >= common[i + 1][j]) {
            added.push(b[j]);
            j += 1;
        } else {
            dropped.push(a[i]);
            i += 1;
        }
    }
    (dropped, added)
}

/// A mixed plan on a commented master changes the one line it edits and
/// adds its new rows; every comment and every other key keeps its place.
#[test]
fn formatting_keeps_comments_and_key_order() {
    let tv = "\n# The hall TV.\n[[devices]]\nid = \"tv\"\ndisplay_name = \"TV\"\n\
              ip = \"192.0.2.9\"\nprofile = \"household\"\n";
    let master = format!("{MIXED}{tv}");
    let (temp, service) = fixture_with(&master);
    let plan = build(&service, mixed_ops()).unwrap();
    let receipt = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    let after = std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
    let (dropped, added) = line_diff(&master, &after);
    assert_eq!(dropped, [r#"ip = "192.0.2.5""#], "{after}");
    assert_eq!(
        added,
        [
            "[profiles.kids]",
            r#"custom_lists = ["local"]"#,
            r#"display_name = "Kids""#,
            "",
            r#"ip = "192.0.2.6""#,
            "",
            "[[devices]]",
            r#"display_name = "tablet""#,
            r#"id = "tablet""#,
            r#"ip = "192.0.2.10""#,
            r#"profile = "kids""#,
            "",
            "[[custom_lists]]",
            r#"description = "test""#,
            r#"display_name = "Local""#,
            r#"id = "local""#,
            "",
            "[[schedules]]",
            r#"days = ["all"]"#,
            r#"display_name = "Phone at night""#,
            r#"hours = "22:00-06:00""#,
            r#"id = "phone-night""#,
            r#"profile = "kids""#,
            r#"target_id = "phone""#,
            r#"target_type = "device""#,
        ],
        "{after}"
    );
}

/// Builds and applies `operations` as one agent plan under `request_id`.
pub(super) fn applied(
    service: &OperatorRulesService,
    request_id: &str,
    operations: Vec<PolicyOp>,
) -> PolicyPlan {
    let request = PolicyRequest {
        request_id: request_id.into(),
        ..request(service, operations)
    };
    let plan = PolicyPlan::build(service, &request, TransportLimits::REST, &tier_one).unwrap();
    let receipt = apply(service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap();
    assert_eq!(
        receipt.persistence,
        PersistenceState::Committed,
        "{receipt:?}"
    );
    plan
}

/// The policy members of the pin tree of `tests/cli_policy_write_pins.rs`.
const PIN_TREE: [(&str, &str); 3] = [
    (
        "config.toml",
        r#"# Pin fixture. Comments and key order must survive every write.
schema_version = 5

includes = ["conf.d/*.toml"]

[server]
default_profile = "default"

[socket]
path = "absent.sock"

[upstream]
servers = ["192.0.2.1:53"]

# Profiles live in the master.
[profiles.default]
display_name = "Default"

[profiles.kids]
display_name = "Kids"

[[subnets]]
id = "lan"
display_name = "LAN"
cidrs = ["192.0.2.0/25"]
profile = "default"

[[schedules]]
id = "bedtime"
display_name = "Bedtime"
target_type = "group"
target_id = "family"
profile = "kids"
days = ["all"]
hours = "22:00-06:00"
"#,
    ),
    (
        "conf.d/home.toml",
        r#"# Devices and groups live in this include.
[[devices]]
id = "laptop"
display_name = "Laptop"
ip = "192.0.2.10"
profile = "default"
groups = ["family"]

[[groups]]
id = "family"
display_name = "Family"
profile = "default"
"#,
    ),
    (
        "conf.d/people.toml",
        r#"# A group and a label that live in an include.
[[groups]]
id = "visitors"
display_name = "Visitors"
profile = "kids"

[[labels]]
id = "office"
kind = "department"
display_name = "Office"
"#,
    ),
];

/// The pin tree, with `extra` members written over it.
fn pin_tree(extra: &[(&str, &str)]) -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    for (path, text) in PIN_TREE.iter().chain(extra) {
        let path = temp.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    temp
}

/// The policy files under `root`, as text.
fn policy_text(root: &Path) -> BTreeMap<PathBuf, String> {
    let files = files(root, true).into_iter();
    files
        .map(|(path, bytes)| (path, String::from_utf8(bytes).unwrap()))
        .collect()
}

/// Runs a CLI verb to its end, as the binary does. The master of the pin
/// tree names a socket that does not exist, so no daemon is reached.
fn run_cli<T>(verb: impl std::future::Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(verb)
}

fn socket(master: &Path) -> PathBuf {
    master.with_file_name("absent.sock")
}

/// Runs `setup` on two pin trees, then applies a plan of `op` on one and
/// the CLI verb `cli` on the other: the policy bytes are the same, and
/// differ from the tree after `setup`.
fn plan_matches_cli(setup: impl Fn(&Path), op: PolicyOp, cli: impl FnOnce(&Path)) {
    let (engine, verb) = (pin_tree(&[]), pin_tree(&[]));
    let (master, verb_master) = (
        engine.path().join("config.toml"),
        verb.path().join("config.toml"),
    );
    setup(&master);
    setup(&verb_master);
    let before = policy_text(engine.path());
    applied(&OperatorRulesService::new(master), "plan", vec![op]);
    cli(&verb_master);
    let after = policy_text(engine.path());
    assert_eq!(after, policy_text(verb.path()));
    assert_ne!(after, before);
}

/// A plan of `op` on the pin tree after `setup` applies, shows "no change"
/// and leaves every policy byte, as the CLI verb `cli` does.
fn plan_is_noop(setup: impl Fn(&Path), op: PolicyOp, cli: impl FnOnce(&Path)) {
    let tree = pin_tree(&[]);
    let master = tree.path().join("config.toml");
    setup(&master);
    let before = policy_text(tree.path());
    let plan = applied(&OperatorRulesService::new(master.clone()), "noop", vec![op]);
    assert_eq!(plan.impact_lines(), ["no change"]);
    assert_eq!(policy_text(tree.path()), before);
    cli(&master);
    assert_eq!(policy_text(tree.path()), before);
}

/// A plan of `op` on the pin tree with `extra` members is refused and
/// writes nothing; the CLI verb `cli` refuses it too. Returns both
/// refusals.
fn plan_is_refused(
    extra: &[(&str, &str)],
    op: PolicyOp,
    cli: impl FnOnce(&Path) -> anyhow::Error,
) -> (Error, String) {
    let tree = pin_tree(extra);
    let master = tree.path().join("config.toml");
    let before = policy_text(tree.path());
    let error = build(&OperatorRulesService::new(master.clone()), vec![op]).unwrap_err();
    assert_eq!(policy_text(tree.path()), before);
    let cli = format!("{:#}", cli(&master));
    assert_eq!(policy_text(tree.path()), before);
    (error, cli)
}

/// Local DNS plans write the bytes of `warden local-dns add` and `remove`,
/// global and per profile; a remove of no record changes nothing, and a
/// missing profile is refused with the words of the verb.
#[test]
fn a_local_dns_plan_writes_the_cli_bytes() {
    use crate::cli::commands::local_dns::{run_add, run_remove};

    let add = |profile: Option<&str>, domain: &str, value: &str| LocalDnsOp::Add {
        domain: domain.into(),
        record_type: "A".into(),
        value: value.into(),
        profile: profile.map(Into::into),
        match_subdomains: false,
        ttl_secs: None,
    };
    let remove = |profile: Option<&str>, domain: &str| LocalDnsOp::Remove {
        domain: domain.into(),
        profile: profile.map(Into::into),
        record_type: None,
    };
    let cli_add = |profile, domain: &'static str, value: &'static str| {
        move |master: &Path| {
            run_cli(run_add(
                master,
                &socket(master),
                domain,
                "A",
                value,
                profile,
                false,
                None,
                None,
            ))
            .unwrap();
        }
    };
    let cli_remove = |profile, domain: &'static str| {
        move |master: &Path| {
            run_cli(run_remove(
                master,
                &socket(master),
                domain,
                profile,
                None,
                None,
            ))
            .unwrap();
        }
    };
    let none = |_: &Path| {};
    for profile in [None, Some("kids")] {
        let op = PolicyOp::LocalDns(add(profile, "NAS.home", "192.0.2.5"));
        plan_matches_cli(none, op, cli_add(profile, "NAS.home", "192.0.2.5"));
        let op = PolicyOp::LocalDns(remove(profile, "NAS.home"));
        let setup = cli_add(profile, "nas.home", "192.0.2.5");
        plan_matches_cli(setup, op, cli_remove(profile, "NAS.home"));
        let op = PolicyOp::LocalDns(remove(profile, "nas.home"));
        plan_is_noop(none, op, cli_remove(profile, "nas.home"));
    }

    let op = PolicyOp::LocalDns(add(Some("nope"), "nas.home", "192.0.2.5"));
    let (error, cli) = plan_is_refused(&[], op, |master| {
        run_cli(run_add(
            master,
            &socket(master),
            "nas.home",
            "A",
            "192.0.2.5",
            Some("nope"),
            false,
            None,
            None,
        ))
        .unwrap_err()
    });
    assert_eq!(error.code, ErrorCode::NotFound);
    assert_eq!(error.message, cli);
}

/// Rewrite plans write the bytes of `warden rewrite add` and `remove`; a
/// remove of no rule changes nothing, and a missing profile is refused with
/// the words of the verb.
#[test]
fn a_rewrite_plan_writes_the_cli_bytes() {
    use crate::cli::commands::rewrite::{run_add, run_remove};

    let add = |profile: &str| {
        PolicyOp::Rewrite(RewriteOp::Add {
            from: "OLD.home.arpa".into(),
            to: "New.home.arpa".into(),
            profile: profile.into(),
            match_subdomains: false,
        })
    };
    let remove = PolicyOp::Rewrite(RewriteOp::Remove {
        from: "OLD.home.arpa".into(),
        profile: "kids".into(),
    });
    let cli_add = |profile: &'static str| {
        move |master: &Path| {
            let (from, to, sock) = ("OLD.home.arpa", "New.home.arpa", socket(master));
            run_cli(run_add(master, &sock, from, to, profile, false, None))
        }
    };
    let cli_remove = |master: &Path| {
        let sock = socket(master);
        run_cli(run_remove(master, &sock, "OLD.home.arpa", "kids", None)).unwrap();
    };
    let none = |_: &Path| {};
    plan_matches_cli(none, add("kids"), |master| cli_add("kids")(master).unwrap());
    let setup = |master: &Path| cli_add("kids")(master).unwrap();
    plan_matches_cli(setup, remove.clone(), cli_remove);
    plan_is_noop(none, remove, cli_remove);

    let (error, cli) = plan_is_refused(&[], add("nope"), |master| {
        cli_add("nope")(master).unwrap_err()
    });
    assert_eq!(error.code, ErrorCode::NotFound);
    assert_eq!(error.message, cli);
}

/// Security plans write the bytes of `warden security set` and `tunneling
/// exempt|unexempt`, on the master; a value already set or an exemption
/// already absent changes nothing, and an unknown key is refused with the
/// words of the verb.
#[test]
fn a_security_plan_writes_the_cli_bytes() {
    use crate::cli::commands::security::{run_set, run_tunneling_exempt};

    let key = "rrl.responses_per_second";
    let set = |value: &str| {
        PolicyOp::Security(SecurityOp::Set {
            key: key.into(),
            value: value.into(),
        })
    };
    let cli_set = |master: &Path| run_cli(run_set(master, &socket(master), key, "20")).unwrap();
    let none = |_: &Path| {};
    plan_matches_cli(none, set("20"), cli_set);
    plan_is_noop(cli_set, set("20"), cli_set);

    let exempt = |remove: bool| {
        let domain = "Corp.example".to_string();
        let op = match remove {
            false => SecurityOp::TunnelingExempt { domain },
            true => SecurityOp::TunnelingUnexempt { domain },
        };
        PolicyOp::Security(op)
    };
    let cli_exempt = |remove: bool| {
        move |master: &Path| {
            let sock = socket(master);
            run_cli(run_tunneling_exempt(master, &sock, "Corp.example", remove)).unwrap();
        }
    };
    plan_matches_cli(none, exempt(false), cli_exempt(false));
    plan_matches_cli(cli_exempt(false), exempt(true), cli_exempt(true));
    plan_is_noop(none, exempt(true), cli_exempt(true));

    let op = PolicyOp::Security(SecurityOp::Set {
        key: "no.such.key".into(),
        value: "1".into(),
    });
    let (error, cli) = plan_is_refused(&[], op, |master| {
        run_cli(run_set(master, &socket(master), "no.such.key", "1")).unwrap_err()
    });
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert_eq!(error.message, cli);
}

/// Subnet plans write the bytes of `warden subnet add`, `set` and
/// `remove`; a remove of no subnet changes nothing, and the refusals carry
/// the words of the verbs, but for the paths they leave out.
#[test]
fn a_subnet_plan_writes_the_cli_bytes() {
    use crate::cli::commands::subnets::{run_add, run_remove, run_set};

    let add = |id: &str, profile: &str| {
        PolicyOp::Subnet(SubnetOp::Add {
            id: id.into(),
            display_name: None,
            cidrs: vec!["192.0.2.128/25".into()],
            profile: profile.into(),
            priority: None,
        })
    };
    let set = |id: &str, value: &str| {
        PolicyOp::Subnet(SubnetOp::Set {
            id: id.into(),
            field: "priority".into(),
            value: value.into(),
        })
    };
    let remove = |id: &str| PolicyOp::Subnet(SubnetOp::Remove { id: id.into() });
    let cli_add = |id: &'static str, profile: &'static str| {
        move |master: &Path| {
            let (sock, cidrs) = (socket(master), ["192.0.2.128/25".to_string()]);
            run_cli(run_add(
                master, &sock, id, None, &cidrs, profile, None, None,
            ))
        }
    };
    let cli_set = |id: &'static str, value: &'static str| {
        move |master: &Path| {
            let sock = socket(master);
            run_cli(run_set(master, &sock, id, "priority", value, None))
        }
    };
    let cli_remove = |id: &'static str| {
        move |master: &Path| run_cli(run_remove(master, &socket(master), id, None))
    };
    let guests = |master: &Path| cli_add("guests", "kids")(master).unwrap();
    let none = |_: &Path| {};
    plan_matches_cli(none, add("guests", "kids"), guests);
    let cli = |master: &Path| cli_set("guests", "3")(master).unwrap();
    plan_matches_cli(guests, set("guests", "3"), cli);
    let cli = |master: &Path| cli_remove("guests")(master).unwrap();
    plan_matches_cli(guests, remove("guests"), cli);
    plan_is_noop(none, remove("guests"), cli);

    let refused = |op, verb: &dyn Fn(&Path) -> anyhow::Result<()>| {
        let (error, cli) = plan_is_refused(&[], op, |master| verb(master).unwrap_err());
        assert_eq!(error.message, cli);
        error.code
    };
    let code = refused(add("guests", "nope"), &cli_add("guests", "nope"));
    assert_eq!(code, ErrorCode::NotFound);
    let code = refused(add("lan", "kids"), &cli_add("lan", "kids"));
    assert_eq!(code, ErrorCode::AlreadyExists);
    let code = refused(set("lan", "high"), &cli_set("lan", "high"));
    assert_eq!(code, ErrorCode::InvalidRequest);
    let (error, cli) = plan_is_refused(&[], set("ghost", "3"), |master| {
        cli_set("ghost", "3")(master).unwrap_err()
    });
    assert_eq!(error.code, ErrorCode::NotFound);
    assert_eq!(error.message, "subnet \"ghost\" not found");
    assert!(cli.starts_with("subnet \"ghost\" not found in "), "{cli}");
}

/// Two members under `subnets.d` leave a new subnet no target: a plan is
/// refused as the CLI verb is, and nothing is written. A set or remove of a
/// subnet that is not there falls back to that target and is refused too.
#[test]
fn an_ambiguous_subnet_target_is_refused() {
    use crate::cli::commands::subnets::{run_add, run_remove};

    let master = PIN_TREE[0].1.replace(
        r#"includes = ["conf.d/*.toml"]"#,
        r#"includes = ["conf.d/*.toml", "subnets.d/*.toml"]"#,
    );
    let extra = [
        ("config.toml", master.as_str()),
        ("subnets.d/a.toml", "# Subnets of site a.\n"),
        ("subnets.d/b.toml", "# Subnets of site b.\n"),
    ];
    let op = PolicyOp::Subnet(SubnetOp::Add {
        id: "guests".into(),
        display_name: None,
        cidrs: vec!["192.0.2.128/25".into()],
        profile: "kids".into(),
        priority: None,
    });
    let (error, cli) = plan_is_refused(&extra, op, |master| {
        let (sock, cidrs) = (socket(master), ["192.0.2.128/25".to_string()]);
        run_cli(run_add(
            master, &sock, "guests", None, &cidrs, "kids", None, None,
        ))
        .unwrap_err()
    });
    let (refusal, cli_refusal) = (
        "ambiguous subnet target: 2 files in subnets.d",
        "ambiguous subnet target: 2 files in ",
    );
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert_eq!(error.message, refusal);
    assert!(cli.starts_with(cli_refusal), "{cli}");

    let op = PolicyOp::Subnet(SubnetOp::Remove { id: "ghost".into() });
    let (error, cli) = plan_is_refused(&extra, op, |master| {
        run_cli(run_remove(master, &socket(master), "ghost", None)).unwrap_err()
    });
    assert_eq!(error.message, refusal);
    assert!(cli.starts_with(cli_refusal), "{cli}");
}

/// A schedule plan writes the bytes of `warden schedule remove`; a remove
/// of no schedule is refused, as the verb refuses it, but without the
/// verb's pointer to `warden schedule list`.
#[test]
fn a_schedule_plan_writes_the_cli_bytes() {
    use crate::cli::commands::schedules::run_remove;

    let id = "bedtime".to_string();
    let remove = || PolicyOp::Schedule(ScheduleOp::Remove { id: id.clone() });
    let cli_remove = |master: &Path| run_cli(run_remove(master, &socket(master), "bedtime"));
    let none = |_: &Path| {};
    plan_matches_cli(none, remove(), |master| cli_remove(master).unwrap());

    // The verb points the operator at `warden schedule list`; an agent
    // cannot run it, so the plan's refusal leaves it out.
    let master = PIN_TREE[0].1.split("\n[[schedules]]").next().unwrap();
    let (error, cli) = plan_is_refused(&[("config.toml", master)], remove(), |master| {
        cli_remove(master).unwrap_err()
    });
    assert_eq!(error.code, ErrorCode::NotFound);
    assert_eq!(error.message, "no schedule has the id \"bedtime\"");
    assert!(cli.starts_with("no schedule named \"bedtime\"."), "{cli}");
}

/// A schedule add with the fields of `warden device quiet` writes the
/// bytes the verb writes.
#[test]
fn a_schedule_add_writes_the_row_device_quiet_writes() {
    use crate::cli::commands::devices::run_quiet;

    let until = "2999-01-01T00:00:00Z";
    let kids = "[profiles.kids]\ndisplay_name = \"Kids\"\n";
    let master = PIN_TREE[0].1.replace(
        kids,
        &format!("{kids}\n[profiles.blocked]\ndisplay_name = \"Blocked\"\nblock_all = true\n"),
    );
    let extra = [("config.toml", master.as_str())];
    let (engine, verb) = (pin_tree(&extra), pin_tree(&extra));
    let before = policy_text(engine.path());
    let verb_master = verb.path().join("config.toml");
    let sock = socket(&verb_master);
    run_cli(run_quiet(
        &verb_master,
        &sock,
        "laptop",
        None,
        Some(until),
        None,
    ))
    .unwrap();
    let written = std::fs::read_to_string(&verb_master).unwrap();
    let doc: toml::Value = toml::from_str(&written).unwrap();
    let id = doc["schedules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["id"].as_str())
        .find(|id| id.starts_with("quiet-laptop-"))
        .unwrap_or_else(|| panic!("{written}"));
    let add = PolicyOp::Schedule(ScheduleOp::Add {
        id: id.into(),
        display_name: "Quiet device laptop".into(),
        target_type: "device".into(),
        target_id: "laptop".into(),
        profile: "blocked".into(),
        days: vec!["all".into()],
        hours: "00:00-00:00".into(),
        expires_at: Some(until.into()),
    });
    let service = OperatorRulesService::new(engine.path().join("config.toml"));
    applied(&service, "quiet", vec![add]);
    let after = policy_text(engine.path());
    assert_eq!(after, policy_text(verb.path()));
    assert_ne!(after, before);
}

fn set_bedtime(field: &str, value: &str) -> PolicyOp {
    PolicyOp::Schedule(ScheduleOp::Set {
        id: "bedtime".into(),
        field: field.into(),
        value: value.into(),
    })
}

/// A schedule set changes the one line of its field; `days` takes a list
/// split on commas. A field outside the settable ones is refused and
/// writes nothing: a retarget is a remove and an add.
#[test]
fn a_schedule_set_changes_one_field_and_an_unknown_field_is_refused() {
    let tree = pin_tree(&[]);
    let master = tree.path().join("config.toml");
    let service = OperatorRulesService::new(master.clone());
    applied(&service, "hours", vec![set_bedtime("hours", "21:00-06:00")]);
    let hours = std::fs::read_to_string(&master).unwrap();
    assert_eq!(
        line_diff(PIN_TREE[0].1, &hours),
        (
            vec![r#"hours = "22:00-06:00""#],
            vec![r#"hours = "21:00-06:00""#]
        )
    );
    applied(&service, "days", vec![set_bedtime("days", "mon, tue")]);
    let days = std::fs::read_to_string(&master).unwrap();
    assert_eq!(
        line_diff(&hours, &days),
        (vec![r#"days = ["all"]"#], vec![r#"days = ["mon", "tue"]"#])
    );

    let before = policy_text(tree.path());
    for field in ["target_type", "target_id", "id", "Hours"] {
        let error = build(&service, vec![set_bedtime(field, "laptop")]).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidRequest, "{error:?}");
        let refusal = format!("unknown schedule field: {field}. Valid: ");
        assert!(error.message.starts_with(&refusal), "{error:?}");
    }
    assert_eq!(policy_text(tree.path()), before);
}

/// An add of an id already there is refused, and so is a set or remove of
/// an id that is not; the refusal names no CLI command, which an agent
/// cannot run.
#[test]
fn a_schedule_add_of_an_id_already_there_is_refused() {
    let tree = pin_tree(&[]);
    let service = OperatorRulesService::new(tree.path().join("config.toml"));
    let before = policy_text(tree.path());
    let add = PolicyOp::Schedule(ScheduleOp::Add {
        id: "bedtime".into(),
        display_name: "Bedtime".into(),
        target_type: "device".into(),
        target_id: "laptop".into(),
        profile: "kids".into(),
        days: vec!["all".into()],
        hours: "21:00-07:00".into(),
        expires_at: None,
    });
    let error = build(&service, vec![add]).unwrap_err();
    assert_eq!(error.code, ErrorCode::AlreadyExists, "{error:?}");
    assert_eq!(error.message, "schedule \"bedtime\" already exists");
    let ghost = |op: ScheduleOp| build(&service, vec![PolicyOp::Schedule(op)]).unwrap_err();
    for error in [
        ghost(ScheduleOp::Set {
            id: "ghost".into(),
            field: "hours".into(),
            value: "21:00-06:00".into(),
        }),
        ghost(ScheduleOp::Remove { id: "ghost".into() }),
    ] {
        assert_eq!(error.code, ErrorCode::NotFound, "{error:?}");
        assert_eq!(error.message, "no schedule has the id \"ghost\"");
    }
    assert_eq!(policy_text(tree.path()), before);
}

/// The loader checks the row a plan writes: an unknown profile, target,
/// target type, day, hours or expiry is refused, and nothing is written.
#[test]
fn a_schedule_with_an_unknown_profile_target_day_or_hours_is_refused_by_the_loader() {
    let tree = pin_tree(&[]);
    let service = OperatorRulesService::new(tree.path().join("config.toml"));
    let before = policy_text(tree.path());
    let add = |target_type: &str, target_id: &str, profile: &str, day: &str, hours: &str| {
        PolicyOp::Schedule(ScheduleOp::Add {
            id: "night".into(),
            display_name: "Night".into(),
            target_type: target_type.into(),
            target_id: target_id.into(),
            profile: profile.into(),
            days: vec![day.into()],
            hours: hours.into(),
            expires_at: None,
        })
    };
    build(
        &service,
        vec![add("device", "laptop", "kids", "all", "21:00-07:00")],
    )
    .unwrap();
    for (case, op) in [
        (
            "profile",
            add("device", "laptop", "ghost", "all", "21:00-07:00"),
        ),
        (
            "target",
            add("device", "ghost", "kids", "all", "21:00-07:00"),
        ),
        (
            "target type",
            add("room", "laptop", "kids", "all", "21:00-07:00"),
        ),
        (
            "day",
            add("device", "laptop", "kids", "someday", "21:00-07:00"),
        ),
        (
            "hours",
            add("device", "laptop", "kids", "all", "25:00-26:00"),
        ),
        ("expiry", set_bedtime("expires_at", "tomorrow")),
    ] {
        let error = build(&service, vec![op]).unwrap_err();
        assert_eq!(error.code, ErrorCode::ValidationFailed, "{case}: {error:?}");
    }
    assert_eq!(policy_text(tree.path()), before);
}

/// A retarget is a remove and an add in one plan. The new row goes where
/// any add goes: the one `schedules.d` member, here the file the old row
/// left, and no other file changes.
#[test]
fn a_schedule_retarget_is_a_remove_and_an_add_in_one_plan() {
    let (rest, row) = PIN_TREE[0].1.split_once("\n[[schedules]]").unwrap();
    let master = rest.replace(
        r#"includes = ["conf.d/*.toml"]"#,
        r#"includes = ["conf.d/*.toml", "schedules.d/*.toml"]"#,
    );
    let night = format!("# Night rules.\n[[schedules]]{row}");
    let tree = pin_tree(&[
        ("config.toml", master.as_str()),
        ("schedules.d/night.toml", night.as_str()),
    ]);
    let before = policy_text(tree.path());
    let retarget = vec![
        PolicyOp::Schedule(ScheduleOp::Remove {
            id: "bedtime".into(),
        }),
        PolicyOp::Schedule(ScheduleOp::Add {
            id: "bedtime".into(),
            display_name: "Bedtime".into(),
            target_type: "device".into(),
            target_id: "laptop".into(),
            profile: "kids".into(),
            days: vec!["all".into()],
            hours: "22:00-06:00".into(),
            expires_at: None,
        }),
    ];
    let service = OperatorRulesService::new(tree.path().join("config.toml"));
    applied(&service, "retarget", retarget);
    let after = policy_text(tree.path());
    let changed: Vec<_> = after
        .iter()
        .filter(|(path, text)| before.get(*path) != Some(*text))
        .map(|(path, _)| path.clone())
        .collect();
    assert_eq!(changed, [PathBuf::from("schedules.d/night.toml")]);
    let night = &after[Path::new("schedules.d/night.toml")];
    let doc: toml::Value = toml::from_str(night).unwrap();
    let rows = doc["schedules"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{night}");
    assert_eq!(rows[0]["id"].as_str(), Some("bedtime"), "{night}");
    assert_eq!(rows[0]["target_type"].as_str(), Some("device"), "{night}");
    assert_eq!(rows[0]["target_id"].as_str(), Some("laptop"), "{night}");
}

fn subscribe(source: &str) -> PolicyOp {
    PolicyOp::ListSubscription(ListSubscriptionOp::Subscribe {
        source: source.into(),
    })
}

fn unsubscribe(source: &str) -> PolicyOp {
    PolicyOp::ListSubscription(ListSubscriptionOp::Unsubscribe {
        source: source.into(),
    })
}

/// A subscription plan writes the bytes of `warden lists add`, for a
/// catalog id and a URL; a list subscribed again in the same plan, by its
/// catalog id or its URL, gets one row.
#[test]
fn a_subscription_plan_writes_the_lists_add_bytes() {
    use crate::cli::commands::lists::run_add;

    let none = |_: &Path| {};
    for source in ["privacy/ads", "https://lists.example.invalid/ads.txt"] {
        let cli = |master: &Path| run_cli(run_add(master, &socket(master), source)).unwrap();
        plan_matches_cli(none, subscribe(source), cli);
    }

    let url = crate::lists::catalog::Catalog::fallback()
        .resolve("privacy/ads")
        .unwrap();
    let (engine, verb) = (pin_tree(&[]), pin_tree(&[]));
    let ops = vec![
        subscribe("privacy/ads"),
        subscribe(&url),
        subscribe("privacy/ads"),
    ];
    applied(
        &OperatorRulesService::new(engine.path().join("config.toml")),
        "twice",
        ops,
    );
    let master = verb.path().join("config.toml");
    run_cli(run_add(&master, &socket(&master), "privacy/ads")).unwrap();
    assert_eq!(policy_text(engine.path()), policy_text(verb.path()));
}

/// An unsubscription plan writes the bytes of `warden blocklist remove` and
/// of `warden lists remove`, by row id or URL, with the override of a profile
/// in another member dropped too; one of a list not subscribed changes
/// nothing.
#[test]
fn an_unsubscription_plan_writes_the_blocklist_remove_bytes() {
    use crate::cli::commands::blocklists::run_remove;

    let setup = |master: &Path| {
        let lists = master.parent().unwrap().join("conf.d/lists.toml");
        let row = "# Lists live in this include.\n[[blocklists]]\nid = \"ads\"\n\
                   display_name = \"Ads\"\nurl = \"https://lists.example.invalid/ads.txt\"\n";
        std::fs::write(lists, row).unwrap();
        let kids = "[profiles.kids]\ndisplay_name = \"Kids\"\n";
        let text = std::fs::read_to_string(master)
            .unwrap()
            .replace(kids, &format!("{kids}lists = {{ ads = \"deny\" }}\n"));
        std::fs::write(master, text).unwrap();
    };
    let cli = |master: &Path| run_cli(run_remove(master, &socket(master), "ads", None)).unwrap();
    for source in ["ads", "https://lists.example.invalid/ads.txt"] {
        plan_matches_cli(setup, unsubscribe(source), cli);
        plan_matches_cli(setup, unsubscribe(source), |master| {
            run_cli(crate::cli::commands::lists::run_remove(
                master,
                &socket(master),
                source,
            ))
            .unwrap()
        });
    }
    plan_is_noop(|_| {}, unsubscribe("ads"), cli);
}

/// The pin master with `[lists].sources` holding `sources`.
fn with_sources(master: &str, sources: &str) -> String {
    master.replace(
        "[server]\n",
        &format!("[lists]\nsources = [{sources}]\n\n[server]\n"),
    )
}

/// An unsubscription plan writes the bytes of `warden lists remove` for a
/// list in the older `[lists].sources` form, by its URL with or without a
/// trailing slash, and for one held as a row and in that form at once: no
/// entry and no row is left.
#[test]
fn an_unsubscription_plan_writes_the_lists_remove_bytes() {
    use crate::cli::commands::lists::run_remove;

    let url = "https://lists.example.invalid/old.txt";
    let entry = |master: &Path| {
        let text = std::fs::read_to_string(master).unwrap();
        std::fs::write(master, with_sources(&text, &format!("\"{url}\""))).unwrap();
    };
    let row_and_entry = |master: &Path| {
        entry(master);
        let row =
            format!("\n[[blocklists]]\nid = \"old\"\ndisplay_name = \"Old\"\nurl = \"{url}\"\n");
        let text = std::fs::read_to_string(master).unwrap();
        std::fs::write(master, format!("{text}{row}")).unwrap();
    };
    for source in [url, "https://lists.example.invalid/old.txt/"] {
        let cli = |master: &Path| run_cli(run_remove(master, &socket(master), source)).unwrap();
        plan_matches_cli(entry, unsubscribe(source), cli);
    }
    let cli = |master: &Path| run_cli(run_remove(master, &socket(master), url)).unwrap();
    plan_matches_cli(row_and_entry, unsubscribe(url), cli);

    let tree = pin_tree(&[]);
    let master = tree.path().join("config.toml");
    row_and_entry(&master);
    applied(
        &OperatorRulesService::new(master.clone()),
        "both",
        vec![unsubscribe(url)],
    );
    let text = std::fs::read_to_string(&master).unwrap();
    assert!(
        !text.contains(url) && !text.contains("[[blocklists]]"),
        "{text}"
    );
}

/// An unsubscription is refused, and writes nothing, when a
/// `[lists].sources` entry still names the list after the `lists remove`
/// cleanup: a catalog id when the plan names its URL, and an entry in an
/// include member, which `lists remove` does not edit.
#[test]
fn an_unsubscription_the_sources_form_still_names_is_refused() {
    let url = crate::lists::catalog::Catalog::fallback()
        .resolve("privacy/ads")
        .unwrap();
    let master = with_sources(PIN_TREE[0].1, "\"privacy/ads\"");
    let include = format!("[lists]\nsources = [\"{url}\"]\n");
    let trees = [
        pin_tree(&[("config.toml", &master)]),
        pin_tree(&[("conf.d/lists.toml", &include)]),
    ];
    for tree in trees {
        let before = policy_text(tree.path());
        let service = OperatorRulesService::new(tree.path().join("config.toml"));
        let error = build(&service, vec![unsubscribe(&url)]).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidRequest, "{error:?}");
        let text = format!(
            "\"{url}\" is also in the older `[lists].sources` form, in an entry `warden lists \
             remove` does not clear (another spelling, or a file the config includes). Remove \
             that entry from the file that holds it — nothing written"
        );
        assert_eq!(error.message, text);
        assert_eq!(policy_text(tree.path()), before);
    }
}

/// The source preflight boot and reload run refuses a plan whose candidate
/// it rejects, and the plan writes nothing; a plan or a custom list write
/// that changes nothing the source set reads skips it.
#[test]
fn a_plan_that_changes_the_sources_runs_the_source_preflight() {
    let row = |i: usize| {
        format!(
            "\n[[blocklists]]\nid = \"list-{i}\"\ndisplay_name = \"n\"\n\
             url = \"https://lists.example.invalid/{i}.txt\"\n"
        )
    };
    let rows: String = (0..64).map(row).collect();
    let (temp, service) = fixture_with(&format!("{MIXED}{rows}"));
    let before = files(temp.path(), false);
    let one_more = subscribe("https://lists.example.invalid/64.txt");
    let error = build(&service, vec![one_more]).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert!(
        error.message.contains("source plan preflight failed")
            && error.message.contains("— nothing written"),
        "{}",
        error.message
    );
    assert_eq!(files(temp.path(), false), before);

    // A tree past the cap: a device plan, a profile rename and a custom
    // list mount skip the preflight; a list override of a profile runs it.
    let master = temp.path().join("config.toml");
    std::fs::write(&master, format!("{MIXED}{rows}{}", row(64))).unwrap();
    let device = PolicyOp::Device(DeviceOp::Update {
        name: "phone".into(),
        patch: DevicePatch {
            ip: Some("192.0.2.6".parse().unwrap()),
            ..DevicePatch::default()
        },
    });
    applied(&service, "device", vec![device]);
    let profile = |patch| {
        PolicyOp::Profile(ProfileOp::Update {
            id: "household".into(),
            patch: Box::new(patch),
        })
    };
    let rename = profile(ProfileUpdatePatch {
        display_name: Some("House".into()),
        ..ProfileUpdatePatch::default()
    });
    applied(&service, "rename", vec![rename]);
    let mount = Operation::Mount {
        id: "local".into(),
        profile_id: "household".into(),
    };
    let operator = Actor {
        identity: "uid:123".into(),
        origin: "cli".into(),
    };
    let batch = BatchRequest {
        contract_version: CONTRACT_VERSION,
        request_id: "mount".into(),
        expected_config_revision: request(&service, vec![]).expected_config_revision,
        operations: vec![create(), mount],
        expected_plan_hash: None,
    };
    let receipt = service.apply_with_prepared(&operator, &batch, TransportLimits::REST, |_| {});
    let receipt = receipt.unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    let deny = crate::config::schema::blocklist::ListPolicy::Deny;
    let set = BTreeMap::from([("list-0".to_string(), deny)]);
    let lists = Some(crate::ipc::protocol::ListPolicyPatch { set, clear: vec![] });
    let deny_list = profile(ProfileUpdatePatch {
        lists,
        ..ProfileUpdatePatch::default()
    });
    let error = build(&service, vec![deny_list]).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert!(
        error.message.contains("source plan preflight failed"),
        "{}",
        error.message
    );
}

/// A new list reaches every profile, as none sets a direction for it yet.
#[test]
fn a_subscribe_impacts_every_profile_that_inherits_the_list() {
    let kids = "[profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n";
    let (_temp, service) = fixture_with(&format!("{CONFIG}{kids}"));
    let plan = build(&service, vec![subscribe("privacy/ads")]).unwrap();
    assert_eq!(plan.rules().impacted_profiles, ["household", "kids"]);
}

/// A removed list reaches the profiles that took its own direction, and
/// the one whose override of it goes with the row.
#[test]
fn an_unsubscribe_impacts_the_profiles_that_lose_the_list() {
    let extra = "[profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n\
                 [profiles.guest]\ndisplay_name = \"Guest\"\nlists = { ads = \"ignore\" }\n\
                 [[blocklists]]\nid = \"ads\"\ndisplay_name = \"Ads\"\n\
                 url = \"https://lists.example.invalid/ads.txt\"\n";
    let (_temp, service) = fixture_with(&format!("{CONFIG}{extra}"));
    let plan = build(&service, vec![unsubscribe("ads")]).unwrap();
    assert_eq!(
        plan.rules().impacted_profiles,
        ["guest", "household", "kids"]
    );
}

/// A restore of an agent's subscription gives back every policy byte from
/// before it.
#[test]
fn a_restore_of_a_subscribe_point_gives_back_the_config_before_it() {
    let (temp, service) = fixture();
    let before = files(temp.path(), true);
    agent_write(&service, "p", vec![subscribe("privacy/ads")]);
    assert_ne!(files(temp.path(), true), before);
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    assert!(plan.byte_exact());
    assert_eq!(plan.rules().impacted_profiles, ["household"]);
    let receipt = restore::apply(&service, &agent(), &plan, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    assert_eq!(files(temp.path(), true), before);
}

/// A classify hook reads the URL of a subscription. The stub gives a list
/// of the built-in catalog tier one and any other list tier two.
#[test]
fn a_classify_hook_reads_the_subscription_url() {
    let catalog = crate::lists::catalog::Catalog::fallback();
    let in_catalog = |url: String| catalog.entries().iter().any(|entry| entry.url == url);
    let classify = |view: &PlanView<'_>| {
        let tier = |op: &PolicyOp| match op {
            PolicyOp::ListSubscription(sub @ ListSubscriptionOp::Subscribe { .. })
                if sub.url().is_some_and(in_catalog) =>
            {
                Tier::One
            }
            PolicyOp::ListSubscription(_) => Tier::Two,
            _ => Tier::One,
        };
        view.operations.iter().map(tier).max().unwrap_or(Tier::One)
    };
    let (_temp, service) = fixture();
    let tier = |op: PolicyOp| {
        let request = request(&service, vec![op]);
        let plan = PolicyPlan::build(&service, &request, TransportLimits::REST, &classify);
        plan.unwrap().tier()
    };
    assert_eq!(tier(subscribe("privacy/ads")), Tier::One);
    let url = "https://lists.example.invalid/ads.txt";
    assert_eq!(tier(subscribe(url)), Tier::Two);
    assert_eq!(tier(unsubscribe(url)), Tier::Two);
}

/// A plan whose last operation is a subscription the tree refuses stages
/// nothing.
#[test]
fn a_mixed_plan_failing_on_a_subscription_leaves_every_byte() {
    let (temp, service) = fixture_with(MIXED);
    let mut operations = mixed_ops();
    operations.push(subscribe("no/such-list"));
    let tree = files(temp.path(), false);
    let error = build(&service, operations).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest, "{error:?}");
    assert!(
        error
            .message
            .contains("is not in this binary's built-in catalog"),
        "{}",
        error.message
    );
    assert_eq!(files(temp.path(), false), tree);
}

/// A subscription of a list already subscribed changes nothing, as `lists
/// add` leaves it, on a tree where a new row has no target; a new list
/// there is refused as the verb refuses it.
#[test]
fn a_subscribed_list_changes_nothing_where_a_new_row_has_no_target() {
    use crate::cli::commands::lists::run_add;

    let url = "https://lists.example.invalid/ads.txt";
    let master = PIN_TREE[0].1.replace(
        r#"includes = ["conf.d/*.toml"]"#,
        r#"includes = ["conf.d/*.toml", "blocklists.d/*.toml"]"#,
    );
    let row = format!("[[blocklists]]\nid = \"ads\"\ndisplay_name = \"Ads\"\nurl = \"{url}\"\n");
    let extra = [
        ("config.toml", master.as_str()),
        ("blocklists.d/a.toml", row.as_str()),
        ("blocklists.d/b.toml", "# Lists of site b.\n"),
    ];
    let setup = |config: &Path| {
        for (path, text) in extra {
            let path = config.parent().unwrap().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
    };
    let cli = |master: &Path| run_cli(run_add(master, &socket(master), url)).unwrap();
    plan_is_noop(setup, subscribe(url), cli);

    let new = "https://lists.example.invalid/new.txt";
    let (error, cli) = plan_is_refused(&extra, subscribe(new), |master| {
        run_cli(run_add(master, &socket(master), new)).unwrap_err()
    });
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert_eq!(
        error.message,
        "ambiguous blocklist target: 2 files in blocklists.d"
    );
    let refusal = "ambiguous blocklist target: 2 files in ";
    assert!(cli.starts_with(refusal), "{cli}");
}

/// An apply runs the source preflight again: a `[lists].sources` slug only
/// the persisted catalog knew, gone since the plan was built, is refused
/// with the preflight message, nothing is written, and the refusal is
/// journaled after the intent. A plan built then is refused the same way.
#[test]
fn an_apply_runs_the_source_preflight_again() {
    use crate::config::journal::JournalLine;
    use crate::lists::catalog::{Catalog, CatalogEntry};

    let sources = "[lists]\nsources = [\"only/persisted\"]\n\n[server]\n";
    let row = "\n[[blocklists]]\nid = \"ads\"\ndisplay_name = \"Ads\"\n\
               url = \"https://lists.example.invalid/ads.txt\"\n";
    let config = format!("{}{row}", CONFIG.replace("[server]\n", sources));
    let (temp, service) = fixture_with(&config);
    let cache = temp.path().join("lists");
    let entry = CatalogEntry {
        scope: "only".into(),
        topic: Some("persisted".into()),
        name: "Persisted".into(),
        url: "https://lists.example.invalid/persisted.txt".into(),
        entries: 1,
        updated_at: String::new(),
        format: crate::config::schema::BlocklistFormat::Domains,
    };
    Catalog::from_entries(vec![entry])
        .save_to_disk(&cache)
        .unwrap();
    let plan = build(&service, vec![unsubscribe("ads")]).unwrap();
    std::fs::remove_dir_all(&cache).unwrap();

    let master = temp.path().join("config.toml");
    let before = std::fs::read(&master).unwrap();
    let error = apply(&service, &agent(), &plan, TransportLimits::REST, |_| {
        panic!("a refused candidate prepares nothing")
    })
    .unwrap_err();
    let refusal = "configured list sources resolved to no usable catalog entries";
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert!(
        error.message.contains(refusal) && error.message.contains("— nothing written"),
        "{}",
        error.message
    );
    assert_eq!(std::fs::read(&master).unwrap(), before);
    let lines = journal(&service);
    let [JournalLine::Intent(intent), JournalLine::Refused(refused)] = lines.as_slice() else {
        panic!("an intent then a refusal: {lines:?}");
    };
    assert_eq!(refused.payload_hash, intent.payload_hash);
    assert!(
        refused.reason.starts_with("validation_failed: ") && refused.reason.contains(refusal),
        "{}",
        refused.reason
    );

    let error = build(&service, vec![unsubscribe("ads")]).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert!(error.message.contains(refusal), "{}", error.message);
}

/// The request to restore the agent's point `request_id`.
fn point(request_id: &str) -> restore::RestoreRequest {
    restore::RestoreRequest {
        request_id: format!("restore-{request_id}"),
        point: restore::RestorePoint {
            actor: agent().identity,
            request_id: request_id.into(),
        },
    }
}

/// Applies `operations` as the agent's tier-1 plan `request_id`.
fn agent_write(
    service: &OperatorRulesService,
    request_id: &str,
    operations: Vec<PolicyOp>,
) -> Receipt {
    let request = PolicyRequest {
        request_id: request_id.into(),
        ..request(service, operations)
    };
    let plan = PolicyPlan::build(service, &request, TransportLimits::REST, &tier_one).unwrap();
    let receipt = apply(service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    receipt
}

/// Writes `config` over the master as one transaction of `actor` with no
/// journal intent, as a write outside the policy plans does.
fn raw_write(service: &OperatorRulesService, actor: &Actor, request_id: &str, config: &str) {
    use crate::config::loader::LoadedConfigV5;
    use crate::config::policy_revision::{
        PolicyMemberKind, PolicyRevisionInventory, PolicyRevisionMember, PolicyRevisionSnapshot,
    };
    use crate::config::policy_transaction::ReceiptStore;
    use crate::config::write_lock::MigrationWriteLock;
    let stage =
        |_: &MigrationWriteLock,
         _: &ReceiptStore,
         snapshot: &PolicyRevisionSnapshot,
         _: &LoadedConfigV5|
         -> Result<(PolicyRevisionInventory, BTreeSet<String>, BTreeSet<String>), Error> {
            let members = snapshot.inventory().members().iter().map(|member| {
                if member.kind() == PolicyMemberKind::Master {
                    let path = member.path().to_path_buf();
                    let bytes = config.as_bytes().to_vec();
                    PolicyRevisionMember::present(PolicyMemberKind::Master, path, bytes).unwrap()
                } else {
                    member.clone()
                }
            });
            let inventory = PolicyRevisionInventory::new(members.collect()).unwrap();
            Ok((inventory, BTreeSet::new(), BTreeSet::new()))
        };
    let batch = BatchRequest {
        contract_version: CONTRACT_VERSION,
        request_id: request_id.into(),
        expected_config_revision: String::new(),
        operations: vec![],
        expected_plan_hash: None,
    };
    let (plan, ()) = service.plan_staged(&batch, stage, |_| ()).unwrap();
    let request = BatchRequest {
        expected_plan_hash: Some(plan.plan_hash.clone()),
        ..plan.request
    };
    let receipt = service
        .apply_staged(actor, &request, b"raw", ("none", "none"), stage, |_| {})
        .unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
}

fn move_phone(ip: &str) -> PolicyOp {
    PolicyOp::Device(DeviceOp::Update {
        name: "phone".into(),
        patch: DevicePatch {
            ip: Some(ip.parse().unwrap()),
            ..DevicePatch::default()
        },
    })
}

/// [`MIXED`] with an owner and notes on the phone, a cluster token hash,
/// and an `[api]` table with a token hash and a credential.
fn owned() -> String {
    let (hash, cluster) = ("a".repeat(64), "c".repeat(64));
    format!(
        "{MIXED}owner = \"alice\"\nnotes = \"hall\"\n\n\
         [cluster]\nenabled = false\nrole = \"primary\"\ntoken_hash = \"{cluster}\"\n\
         peer = \"https://192.0.2.1\"\n\n[api]\ntoken_hash = \"{hash}\"\n\n\
         [[api.credentials]]\nid = \"cred-1\"\n"
    )
}

/// Applies the agent point `p` that moves the phone on `config`, then an
/// operator edit of `from` into `to`, then the restore of `p`. Returns the
/// master after the edit and after the restore, and the restore plan.
fn restore_after_edit(
    config: &str,
    from: &str,
    to: &str,
) -> (String, String, restore::RestorePlan) {
    let (temp, service) = fixture_with(config);
    agent_write(&service, "p", vec![move_phone("192.0.2.6")]);
    let master = temp.path().join("config.toml");
    let written = std::fs::read_to_string(&master).unwrap();
    assert_eq!(written.matches(from).count(), 1, "{written}");
    let edited = written.replace(from, to);
    std::fs::write(&master, &edited).unwrap();
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    let receipt = restore::apply(&service, &agent(), &plan, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    (edited, std::fs::read_to_string(&master).unwrap(), plan)
}

/// Fails when the view of `plan` shows an `[api]` section, or a hash, the
/// credential id, an owner or notes of [`owned`] and its edits.
fn assert_masked(plan: &restore::RestorePlan) {
    let view = (plan.diffs(), plan.conflicts(), plan.omitted());
    let view = serde_json::to_string(&view).unwrap();
    let mut sections = plan.diffs().iter().flat_map(|diff| &diff.sections);
    assert!(sections.all(|section| section.name != "api"), "{view}");
    let hashes = ["a", "b", "c", "d"].map(|c| c.repeat(64));
    let values = ["cred-1", "alice", "bob", "hall", "kitchen"];
    for secret in hashes.iter().map(String::as_str).chain(values) {
        assert!(!view.contains(secret), "{secret} in {view}");
    }
}

#[test]
fn restore_tier_table() {
    use Tier::{One, Three, Two};
    let cases = [
        // recorded, forward, conflict, own point, tier
        (Some(One), One, false, true, One),
        (Some(One), Two, false, true, Two),
        (Some(Two), One, false, true, Two),
        (Some(Three), One, false, true, Three),
        (None, One, false, true, Two),
        (Some(One), One, true, true, Two),
        (Some(One), One, false, false, Two),
        (Some(Two), Two, true, false, Two),
    ];
    for (recorded, forward, conflict, own, tier) in cases {
        assert_eq!(
            restore::restore_tier(recorded, forward, conflict, own),
            tier,
            "{recorded:?} {forward:?} {conflict} {own}"
        );
    }

    // A point an approved tier-2 plan wrote restores at tier 2.
    let (_temp, service) = fixture();
    let request = PolicyRequest {
        request_id: "p".into(),
        ..request(&service, vec![PolicyOp::CustomList(create())])
    };
    let plan =
        PolicyPlan::build(&service, &request, TransportLimits::REST, &|_| Tier::Two).unwrap();
    apply(&service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap();
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    assert!(plan.byte_exact());
    assert_eq!(plan.tier(), Tier::Two);

    // A point with no journal entry has an unknown tier: tier 2.
    let (_temp, service) = fixture();
    raw_write(&service, &agent(), "p", &format!("{CONFIG}# raw\n"));
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    assert!(plan.byte_exact());
    assert_eq!(plan.tier(), Tier::Two);
}

/// The touched digest changes with the objects a plan writes and with the
/// default profile, never with other objects.
#[test]
fn touched_digest_follows_only_the_objects_the_plan_writes() {
    let (temp, service) = fixture();
    let config = temp.path().join("config.toml");
    agent_write(&service, "p", vec![PolicyOp::CustomList(create())]);
    let touched = || {
        let request = request(&service, vec![PolicyOp::CustomList(deny("ads.example"))]);
        let plan = PolicyPlan::build(&service, &request, TransportLimits::REST, &tier_one).unwrap();
        (
            plan.touched().to_string(),
            plan.rules().base_config_revision.clone(),
        )
    };
    let (first, revision) = touched();
    let master = std::fs::read_to_string(&config).unwrap();
    let kids = "\n[profiles.kids]\ndisplay_name = \"Kids\"\nblock_all = true\nlists = {}\n";
    std::fs::write(&config, format!("{master}{kids}")).unwrap();
    let (other_object, moved) = touched();
    assert_ne!(moved, revision);
    assert_eq!(other_object, first);
    let default_kids = master.replace(
        "default_profile = \"household\"",
        "default_profile = \"kids\"",
    );
    assert_ne!(default_kids, master);
    std::fs::write(&config, format!("{default_kids}{kids}")).unwrap();
    assert_ne!(touched().0, first);
    std::fs::write(&config, format!("{master}{kids}")).unwrap();
    assert_eq!(touched().0, first);
    agent_write(
        &service,
        "q",
        vec![PolicyOp::CustomList(deny("other.example"))],
    );
    assert_ne!(touched().0, first);
}

/// The classify hook sees the tree before and the tree after, for a plan
/// and for a restore, so a tier can read what the plan changes.
#[test]
fn classify_sees_the_trees_before_and_after() {
    let (_temp, service) = fixture();
    let has_local = |loaded: &LoadedConfigV5| {
        let lists = &loaded.config.custom_lists;
        lists.iter().any(|list| list.id.as_str() == "local")
    };
    let seen = std::cell::Cell::new(0);
    let creates = |view: &PlanView<'_>| {
        assert!(!has_local(view.before) && has_local(view.after));
        seen.set(seen.get() + 1);
        Tier::One
    };
    let create_local = vec![PolicyOp::CustomList(create())];
    PolicyPlan::build(
        &service,
        &request(&service, create_local.clone()),
        TransportLimits::REST,
        &creates,
    )
    .unwrap();
    agent_write(&service, "p", create_local);
    let removes = |view: &PlanView<'_>| {
        assert!(has_local(view.before) && !has_local(view.after));
        seen.set(seen.get() + 1);
        Tier::One
    };
    restore::RestorePlan::build(&service, &agent(), &point("p"), &removes).unwrap();
    assert_eq!(seen.get(), 2);
}

/// The restore of a tier-1 mount of a deny list on the default profile
/// unmounts it: the stub scores that diff as tier 2.
#[test]
fn restore_of_unmount_of_deny_list_in_use_is_tier2() {
    let (_temp, service) = fixture();
    let mount = Operation::Mount {
        id: "local".into(),
        profile_id: "household".into(),
    };
    let operations = [create(), deny("ads.example"), mount];
    agent_write(&service, "p", operations.map(PolicyOp::CustomList).into());
    let stub = |view: &PlanView<'_>| {
        assert!(view.operations.is_empty());
        let removes = view.rules.semantic_diff.rules_removed > 0;
        if removes && !view.rules.impacted_recipients.is_empty() {
            Tier::Two
        } else {
            Tier::One
        }
    };
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &stub).unwrap();
    assert!(plan.byte_exact());
    assert_eq!(plan.rules().impacted_profiles, ["household"]);
    assert_eq!(
        plan.rules().impacted_recipients,
        ["default:unknown-clients"]
    );
    assert_eq!(plan.tier(), Tier::Two);
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    assert_eq!(plan.tier(), Tier::One);
}

/// The agent classifier scores a restore's diff as a forward plan: the restore of a tier-1
/// mount of a deny list on a profile a device uses unmounts it, which is tier 2.
#[test]
fn restore_of_a_deny_mount_on_a_used_profile_is_tier2_under_the_agent_classifier() {
    let config = format!(
        "{CONFIG}[profiles.kids]\ndisplay_name = \"Kids\"\nblock_all = false\nlists = {{}}\n\
         [[devices]]\nid = \"tv\"\ndisplay_name = \"TV\"\nip = \"192.0.2.9\"\nprofile = \"kids\"\n"
    );
    let (_temp, service) = fixture_with(&config);
    let mount = Operation::Mount {
        id: "local".into(),
        profile_id: "kids".into(),
    };
    let operations = [create(), deny("ads.example"), mount];
    agent_write(&service, "p", operations.map(PolicyOp::CustomList).into());
    let (hook, verdict) = crate::mcp::tiers::classifier();
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &hook).unwrap();
    assert_eq!(plan.tier(), Tier::Two);
    assert_eq!(plan.rules().impacted_profiles, ["kids"]);
    let reasons = &verdict.get().expect("the classifier ran").reasons;
    assert!(
        reasons
            .iter()
            .any(|r| r.rule == "a used profile loses deny coverage"),
        "{reasons:?}"
    );
}

/// An operator edit of an object the point touched is a conflict that the
/// restore discards, at tier 2; the operator's other edits stay. A device
/// the point added and the operator removed is back at its before value,
/// so it is no conflict: it stays removed.
#[test]
fn restore_after_operator_edit_lists_conflict_and_is_tier2() {
    let (temp, service) = fixture_with(MIXED);
    agent_write(&service, "p", mixed_ops());
    let master = temp.path().join("config.toml");
    let mut doc: toml::Value = toml::from_str(&std::fs::read_to_string(&master).unwrap()).unwrap();
    let devices = doc["devices"].as_array_mut().unwrap();
    devices.retain(|device| device["id"].as_str() != Some("tablet"));
    devices[0]["ip"] = "192.0.2.7".into();
    doc["profiles"]["household"]["display_name"] = "Everyone".into();
    std::fs::write(&master, toml::to_string(&doc).unwrap()).unwrap();
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    assert!(!plan.byte_exact());
    assert_eq!(plan.conflicts(), ["config.toml: devices phone"]);
    assert_eq!(plan.tier(), Tier::Two);
    let receipt = restore::apply(&service, &agent(), &plan, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    let config = std::fs::read_to_string(&master).unwrap();
    let doc: toml::Value = toml::from_str(&config).unwrap();
    assert_eq!(doc["devices"].as_array().unwrap().len(), 1, "{config}");
    assert_eq!(doc["devices"][0]["ip"].as_str(), Some("192.0.2.5"));
    let profiles = doc["profiles"].as_table().unwrap();
    assert_eq!(profiles.keys().collect::<Vec<_>>(), ["household"]);
    assert_eq!(
        profiles["household"]["display_name"].as_str(),
        Some("Everyone")
    );
    assert!(doc.get("custom_lists").is_none(), "{config}");
    assert!(!temp.path().join("packs/local.txt").exists());
}

/// A restore over an unchanged tree gives back every policy byte, through
/// the plan path: one journal intent, then a replay that journals nothing.
#[test]
fn restore_unchanged_tree_is_byte_exact() {
    let (temp, service) = fixture_with(MIXED);
    let before = files(temp.path(), true);
    agent_write(&service, "p", mixed_ops());
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    assert!(plan.byte_exact());
    assert!(plan.conflicts().is_empty() && plan.omitted().is_empty());
    assert_eq!(plan.tier(), Tier::One);
    assert_eq!(
        plan.rules().touched_members,
        ["config.toml", "packs/local.txt"]
    );
    let receipt = restore::apply(&service, &agent(), &plan, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    assert_eq!(files(temp.path(), true), before);
    let replay = restore::apply(&service, &agent(), &plan, |_| {
        panic!("a replay prepares nothing")
    })
    .unwrap();
    assert_eq!(replay.operation_id, receipt.operation_id);
    let audited = service
        .record_receipt_audit(&agent(), "restore-p", &receipt.operation_id)
        .unwrap();
    assert_eq!(audited.audit, "recorded");
    let event = crate::config::audit::tail(&audit_log(&service), usize::MAX)
        .unwrap()
        .into_iter()
        .filter_map(|(_, record)| record.ok()?.uor_operation)
        .find(|event| event.identity.request_id == "restore-p")
        .unwrap();
    assert_eq!(event.identity.actor, "mcp:cred-1");
    assert_eq!(event.identity.operation_id, receipt.operation_id);
    assert!(event.changed);
    let lines = journal(&service);
    let [_, crate::config::journal::JournalLine::Intent(intent)] = lines.as_slice() else {
        panic!("the point's intent, then the restore's: {lines:?}");
    };
    assert_eq!(intent.request_id, "restore-p");
    assert_eq!(intent.tier, 1);
    assert_eq!(intent.operations, ["restore point mcp:cred-1 p"]);
}

fn settle(service: &OperatorRulesService, request_id: &str, receipt: &Receipt) {
    use crate::config::policy_transaction::ReceiptCompletion;
    let operation = &receipt.operation_id;
    service
        .record_receipt_audit(&agent(), request_id, operation)
        .unwrap();
    let completion = ReceiptCompletion::Unknown {
        correlation_id: None,
        reload_outcome: "test".into(),
        failure: None,
    };
    service
        .complete_activation(&agent(), request_id, operation, completion)
        .unwrap();
}

/// Two settled agent points on [`CONFIG`]: `p1` creates the list, and `p2`,
/// a second later, adds a rule to it. `p2` is the credential's newest.
fn two_settled_points(service: &OperatorRulesService) {
    let first = vec![
        PolicyOp::CustomList(create()),
        PolicyOp::CustomList(deny("a.example")),
    ];
    let receipt = agent_write(service, "p1", first);
    settle(service, "p1", &receipt);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let receipt = agent_write(service, "p2", vec![PolicyOp::CustomList(deny("b.example"))]);
    settle(service, "p2", &receipt);
}

/// Evicts the images of `p1`: an agent write over a one-byte agent share
/// evicts every point it may, then is refused.
fn evict_p1(service: &OperatorRulesService) {
    use crate::config::policy_transaction::set_agent_share_cap_for_test;
    let plan = build(service, vec![PolicyOp::CustomList(deny("c.example"))]).unwrap();
    set_agent_share_cap_for_test(Some((100, 1)));
    let error = apply(service, &agent(), &plan, TransportLimits::REST, |_| {}).unwrap_err();
    set_agent_share_cap_for_test(None);
    assert_eq!(error.code, ErrorCode::AdmissionRejected, "{error:?}");
}

const P1_EVICTED: &str =
    "restore point mcp:cred-1 p1 was evicted: its images are gone, so it cannot be restored";

#[test]
fn restore_of_evicted_point_is_refused_with_reason() {
    let (_temp, service) = fixture();
    two_settled_points(&service);
    evict_p1(&service);
    let error =
        restore::RestorePlan::build(&service, &agent(), &point("p1"), &tier_one).unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound, "{error:?}");
    assert_eq!(error.message, P1_EVICTED);
    restore::RestorePlan::build(&service, &agent(), &point("p2"), &tier_one).unwrap();
    let error =
        restore::RestorePlan::build(&service, &agent(), &point("ghost"), &tier_one).unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound, "{error:?}");
    assert_eq!(
        error.message,
        "restore point mcp:cred-1 ghost has no live receipt: it expired or never existed"
    );
}

#[test]
fn restore_point_evicted_between_plan_and_apply_is_refused() {
    let (temp, service) = fixture();
    two_settled_points(&service);
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p1"), &tier_one).unwrap();
    evict_p1(&service);
    let before = files(temp.path(), true);
    let error = restore::apply(&service, &agent(), &plan, |_| {
        panic!("an evicted point prepares nothing")
    })
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound, "{error:?}");
    assert_eq!(error.message, P1_EVICTED);
    assert_eq!(files(temp.path(), true), before);
    let lines = journal(&service);
    let [.., crate::config::journal::JournalLine::Intent(intent), crate::config::journal::JournalLine::Refused(refused)] =
        lines.as_slice()
    else {
        panic!("the restore's intent, then its refusal: {lines:?}");
    };
    assert_eq!(intent.request_id, "restore-p1");
    assert_eq!(refused.payload_hash, intent.payload_hash);
    assert_eq!(refused.reason, format!("not_found: {P1_EVICTED}"));
}

/// The restore of a point never evicts that point to make room for itself.
#[test]
fn restore_does_not_evict_its_own_point() {
    use crate::config::policy_transaction::set_agent_share_cap_for_test;
    let (_temp, service) = fixture();
    two_settled_points(&service);
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p1"), &tier_one).unwrap();
    set_agent_share_cap_for_test(Some((100, 1)));
    let error = restore::apply(&service, &agent(), &plan, |_| {}).unwrap_err();
    set_agent_share_cap_for_test(None);
    assert_eq!(error.code, ErrorCode::AdmissionRejected, "{error:?}");
    restore::RestorePlan::build(&service, &agent(), &point("p1"), &tier_one).unwrap();
    // Any other write under the same share evicts it.
    evict_p1(&service);
    let error =
        restore::RestorePlan::build(&service, &agent(), &point("p1"), &tier_one).unwrap_err();
    assert_eq!(error.message, P1_EVICTED);
}

#[test]
fn restore_keeps_current_api_section() {
    let listen = "[api]\nlisten = \"127.0.0.1:9053\"\nrate_limit_per_minute = 30\n";
    let (edited, restored, plan) = restore_after_edit(&owned(), "[api]\n", listen);
    let (edited, doc): (toml::Value, toml::Value) = (
        toml::from_str(&edited).unwrap(),
        toml::from_str(&restored).unwrap(),
    );
    assert_eq!(doc["api"], edited["api"], "{restored}");
    assert_eq!(doc["devices"][0]["ip"].as_str(), Some("192.0.2.5"));
    assert!(!plan.byte_exact() && plan.conflicts().is_empty());
    assert_masked(&plan);
    assert_eq!(plan.tier(), Tier::One);
}

#[test]
fn revoked_credential_stays_revoked_after_restore() {
    let revoked = "id = \"cred-1\"\nrevoked = true\n";
    let (_, restored, plan) = restore_after_edit(&owned(), "id = \"cred-1\"\n", revoked);
    let doc: toml::Value = toml::from_str(&restored).unwrap();
    assert_eq!(
        doc["api"]["credentials"][0]["revoked"].as_bool(),
        Some(true),
        "{restored}"
    );
    assert_eq!(doc["devices"][0]["ip"].as_str(), Some("192.0.2.5"));
    assert_masked(&plan);
}

#[test]
fn rotated_token_hash_stays_after_restore() {
    let (old, new) = ("a".repeat(64), "b".repeat(64));
    let (_, restored, plan) = restore_after_edit(&owned(), &old, &new);
    let doc: toml::Value = toml::from_str(&restored).unwrap();
    assert_eq!(doc["api"]["token_hash"].as_str(), Some(new.as_str()));
    assert_eq!(doc["devices"][0]["ip"].as_str(), Some("192.0.2.5"));
    assert_masked(&plan);
}

#[test]
fn device_owner_and_notes_stay_after_restore() {
    let (from, to) = (
        "owner = \"alice\"\nnotes = \"hall\"",
        "owner = \"bob\"\nnotes = \"kitchen\"",
    );
    let (_, restored, plan) = restore_after_edit(&owned(), from, to);
    let doc: toml::Value = toml::from_str(&restored).unwrap();
    let phone = &doc["devices"][0];
    assert_eq!(phone["ip"].as_str(), Some("192.0.2.5"));
    assert_eq!(phone["owner"].as_str(), Some("bob"));
    assert_eq!(phone["notes"].as_str(), Some("kitchen"));
    assert!(plan.conflicts().is_empty(), "{:?}", plan.conflicts());
    assert_eq!(plan.tier(), Tier::One);
    assert_masked(&plan);
}

#[test]
fn restore_of_deleted_device_omits_owner_and_notes() {
    let (temp, service) = fixture_with(&owned());
    let remove = PolicyOp::Device(DeviceOp::Remove {
        name: "phone".into(),
    });
    agent_write(&service, "p", vec![remove]);
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    assert!(!plan.byte_exact());
    assert!(plan.conflicts().is_empty(), "{:?}", plan.conflicts());
    assert_eq!(
        plan.omitted(),
        ["config.toml: device phone: owner and notes"]
    );
    let receipt = restore::apply(&service, &agent(), &plan, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    let config = std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
    let doc: toml::Value = toml::from_str(&config).unwrap();
    let phone = &doc["devices"][0];
    assert_eq!(phone["id"].as_str(), Some("phone"), "{config}");
    assert_eq!(phone["ip"].as_str(), Some("192.0.2.5"));
    assert!(phone.get("owner").is_none() && phone.get("notes").is_none());
}

/// A point whose own change touched `[api]` or the cluster token hash is
/// refused, naming it.
#[test]
fn point_touching_api_is_refused_with_api_named() {
    let operator = Actor {
        identity: "api-admin".into(),
        origin: "rest".into(),
    };
    for (from, to, named) in [("a", "b", "[api]"), ("c", "d", "[cluster] token_hash")] {
        let config = owned();
        let (_temp, service) = fixture_with(&config);
        let rotated = config.replace(&from.repeat(64), &to.repeat(64));
        raw_write(&service, &operator, "rotate", &rotated);
        let request = restore::RestoreRequest {
            request_id: "restore-rotate".into(),
            point: restore::RestorePoint {
                actor: operator.identity.clone(),
                request_id: "rotate".into(),
            },
        };
        let error =
            restore::RestorePlan::build(&service, &agent(), &request, &tier_one).unwrap_err();
        assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
        assert_eq!(
            error.message,
            format!("the point changed {named} in config.toml; a restore never writes it")
        );
    }
}

#[test]
fn api_changed_between_plan_and_apply_is_refused() {
    let (temp, service) = fixture_with(&owned());
    agent_write(&service, "p", vec![move_phone("192.0.2.6")]);
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    let master = temp.path().join("config.toml");
    let edited = std::fs::read_to_string(&master)
        .unwrap()
        .replace(&"a".repeat(64), &"b".repeat(64));
    std::fs::write(&master, &edited).unwrap();
    let error = restore::apply(&service, &agent(), &plan, |_| {
        panic!("a changed [api] prepares nothing")
    })
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(
        error.message,
        "[api] changed after the plan; plan the restore again"
    );
    assert_eq!(std::fs::read_to_string(&master).unwrap(), edited);
}

#[test]
fn rotated_cluster_token_hash_stays_after_restore() {
    let (old, new) = ("c".repeat(64), "d".repeat(64));
    let (_, restored, plan) = restore_after_edit(&owned(), &old, &new);
    let doc: toml::Value = toml::from_str(&restored).unwrap();
    assert_eq!(doc["cluster"]["token_hash"].as_str(), Some(new.as_str()));
    assert_eq!(doc["devices"][0]["ip"].as_str(), Some("192.0.2.5"));
    assert_masked(&plan);
}

/// A restore never drops an owner or notes: neither one the operator set
/// after the point on a device the point added, nor one the point wrote.
#[test]
fn restore_never_drops_an_owner_or_notes() {
    let (temp, service) = fixture_with(MIXED);
    agent_write(&service, "p", mixed_ops());
    let master = temp.path().join("config.toml");
    let mut doc: toml::Value = toml::from_str(&std::fs::read_to_string(&master).unwrap()).unwrap();
    let devices = doc["devices"].as_array_mut().unwrap();
    let tablet = devices
        .iter_mut()
        .find(|device| device["id"].as_str() == Some("tablet"))
        .and_then(toml::Value::as_table_mut)
        .unwrap();
    tablet.insert("owner".into(), "alice".into());
    tablet.insert("notes".into(), "desk".into());
    std::fs::write(&master, toml::to_string(&doc).unwrap()).unwrap();
    let error =
        restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert_eq!(
        error.message,
        "the restore would remove device tablet and the owner set after the point in config.toml; a restore never writes it"
    );

    let (_temp, service) = fixture_with(MIXED);
    let tv = "\n[[devices]]\nid = \"tv\"\ndisplay_name = \"TV\"\nip = \"192.0.2.9\"\n\
              profile = \"household\"\nnotes = \"hall\"\n";
    raw_write(&service, &agent(), "p", &format!("{MIXED}{tv}"));
    let error =
        restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
    assert_eq!(
        error.message,
        "the point changed the notes of device tv in config.toml; a restore never writes it"
    );
}

/// A pack restores rule by rule: a rule the operator added after the point
/// stays, and the diff names the rule that goes. A pack the point created
/// goes whole, and the operator's later rule in it is a conflict.
#[test]
fn restore_reverses_a_pack_rule_by_rule() {
    let (temp, service) = fixture();
    agent_write(&service, "p1", vec![PolicyOp::CustomList(create())]);
    agent_write(
        &service,
        "p2",
        vec![PolicyOp::CustomList(deny("a.example"))],
    );
    let pack = temp.path().join("packs/local.txt");
    let mut text = std::fs::read_to_string(&pack).unwrap();
    assert_eq!(text, "||a.example^\n");
    text.push_str("||b.example^\n");
    std::fs::write(&pack, &text).unwrap();
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p2"), &tier_one).unwrap();
    assert!(!plan.byte_exact());
    assert!(plan.conflicts().is_empty(), "{:?}", plan.conflicts());
    assert_eq!(plan.tier(), Tier::One);
    let rows: Vec<_> = plan
        .diffs()
        .iter()
        .flat_map(|diff| &diff.sections)
        .flat_map(|section| &section.rows)
        .map(|row| (row.id.as_deref(), row.change))
        .collect();
    assert_eq!(rows, [(Some("||a.example^"), diff::Change::Removed)]);
    restore::apply(&service, &agent(), &plan, |_| {}).unwrap();
    assert_eq!(std::fs::read_to_string(&pack).unwrap(), "||b.example^\n");

    let plan = restore::RestorePlan::build(&service, &agent(), &point("p1"), &tier_one).unwrap();
    assert_eq!(plan.conflicts(), ["packs/local.txt: rule \"||b.example^\""]);
    assert_eq!(plan.tier(), Tier::Two);
    restore::apply(&service, &agent(), &plan, |_| {}).unwrap();
    assert!(!pack.exists());
}

/// A restore plan never rebases: a newer tree refuses the apply after its
/// intent, journaled, and no file changes.
#[test]
fn tree_changed_between_plan_and_apply_is_refused() {
    let (temp, service) = fixture_with(MIXED);
    agent_write(&service, "p", vec![move_phone("192.0.2.6")]);
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    let master = temp.path().join("config.toml");
    let edited = std::fs::read_to_string(&master)
        .unwrap()
        .replace("\"Whole household\"", "\"Everyone\"");
    std::fs::write(&master, &edited).unwrap();
    let error = restore::apply(&service, &agent(), &plan, |_| {
        panic!("a newer tree prepares nothing")
    })
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::RevisionConflict, "{error:?}");
    assert_eq!(std::fs::read_to_string(&master).unwrap(), edited);
    let lines = journal(&service);
    let [.., crate::config::journal::JournalLine::Intent(intent), crate::config::journal::JournalLine::Refused(refused)] =
        lines.as_slice()
    else {
        panic!("the restore's intent, then its refusal: {lines:?}");
    };
    assert_eq!(intent.request_id, "restore-p");
    assert_eq!(
        refused.reason,
        "revision_conflict: configuration changed; read and plan again"
    );
}

/// Journals the agent's tier-1 intent for the [`raw_write`] `request_id`.
fn journal_raw(service: &OperatorRulesService, request_id: &str) {
    use sha2::{Digest, Sha256};
    let intent = crate::config::journal::JournalIntent {
        actor: agent().identity,
        request_id: request_id.into(),
        credential_id: Some("cred-1".into()),
        tier: 1,
        approved_by: None,
        level: None,
        created_unix_seconds: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        operations: vec!["raw".into()],
        inverse: vec![],
        payload_hash: hex::encode(Sha256::digest(b"raw")),
    };
    let writer = crate::config::audit::AuditWriter::open(audit_log(service)).unwrap();
    crate::config::journal::append_journal_intent(&writer, &intent).unwrap();
}

/// A restore that changes `[security]` is tier 2 at least, and the diff
/// shows the section; the same tier-1 point without it is tier 1.
#[test]
fn restore_of_security_change_is_tier2() {
    let cases = [
        (format!("{CONFIG}# raw\n"), Tier::One),
        (format!("{CONFIG}[security]\nenabled = false\n"), Tier::Two),
    ];
    for (config, tier) in cases {
        let (_temp, service) = fixture();
        journal_raw(&service, "p");
        raw_write(&service, &agent(), "p", &config);
        let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
        assert!(plan.byte_exact());
        assert_eq!(plan.tier(), tier, "{:?}", plan.diffs());
        let mut sections = plan.diffs().iter().flat_map(|diff| &diff.sections);
        let security = sections.any(|section| {
            (section.name.as_str(), section.tag) == ("security", Some(diff::SectionTag::Security))
        });
        assert_eq!(security, tier == Tier::Two, "{:?}", plan.diffs());
    }
}

/// A restore is tier 2 when the journal entry of its point is incomplete,
/// or when the point is another actor's.
#[test]
fn restore_of_incomplete_or_foreign_point_is_tier2() {
    let tier = |service: &OperatorRulesService, actor: &Actor, point: &restore::RestoreRequest| {
        let plan = restore::RestorePlan::build(service, actor, point, &tier_one).unwrap();
        assert!(plan.byte_exact());
        plan.tier()
    };
    let (_temp, service) = fixture();
    agent_write(&service, "p", vec![PolicyOp::CustomList(create())]);
    assert_eq!(tier(&service, &agent(), &point("p")), Tier::One);
    // The intent loses its second line.
    let log = audit_log(&service);
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(text.matches("\"parts\":1").count(), 1, "{text}");
    std::fs::write(&log, text.replace("\"parts\":1", "\"parts\":2")).unwrap();
    assert_eq!(tier(&service, &agent(), &point("p")), Tier::Two);

    let (_temp, service) = fixture();
    let other = Actor {
        identity: "mcp:cred-2".into(),
        origin: "mcp".into(),
    };
    let proposal = PolicyRequest {
        request_id: "p".into(),
        ..request(&service, vec![PolicyOp::CustomList(create())])
    };
    let plan = PolicyPlan::build(&service, &proposal, TransportLimits::REST, &tier_one).unwrap();
    apply(&service, &other, &plan, TransportLimits::REST, |_| {}).unwrap();
    let mut theirs = point("p");
    theirs.point.actor.clone_from(&other.identity);
    assert_eq!(tier(&service, &other, &theirs), Tier::One);
    assert_eq!(tier(&service, &agent(), &theirs), Tier::Two);
}

/// A restore reaches the classify hook with no operations: the hook scores
/// it from the touched members and the impact of its diff.
#[test]
fn restore_view_carries_entity_impact() {
    let (_temp, service) = fixture_with(MIXED);
    agent_write(&service, "p", vec![move_phone("192.0.2.6")]);
    let stub = |view: &PlanView<'_>| {
        assert!(view.operations.is_empty());
        if view.rules.impacted_recipients.is_empty() {
            Tier::One
        } else {
            Tier::Two
        }
    };
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &stub).unwrap();
    assert_eq!(plan.rules().touched_members, ["config.toml"]);
    assert_eq!(plan.rules().impacted_recipients, ["device:phone"]);
    assert_eq!(plan.tier(), Tier::Two);
}

/// A restore on a cluster primary publishes the restored policy under its
/// own receipt.
#[cfg(feature = "cluster")]
#[test]
fn restore_on_a_cluster_primary_is_published() {
    let cluster = "[cluster]\nenabled = true\nrole = \"primary\"\ntoken_hash = \"fixture-token\"\n\
                   peer = \"https://192.0.2.1\"\n";
    let (_temp, service) = fixture_with(&format!("{CONFIG}{cluster}"));
    let operations = [create(), deny("a.example")];
    agent_write(&service, "p", operations.map(PolicyOp::CustomList).into());
    let plan = restore::RestorePlan::build(&service, &agent(), &point("p"), &tier_one).unwrap();
    let receipt = restore::apply(&service, &agent(), &plan, |_| {}).unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    assert_eq!(receipt.replication, "pending");
    let guard = crate::config::write_lock::acquire_for_migration(&service.master).unwrap();
    let store = crate::cluster::publication::PublicationStore::open(&guard).unwrap();
    let published = store.current().unwrap().unwrap();
    assert_eq!(published.receipt_id, receipt.operation_id);
}

/// An mcp origin goes with an mcp: actor only; a mismatch is refused before
/// the plan intent is journaled.
#[test]
fn mcp_origin_and_actor_mismatch_is_refused_with_no_journal_line() {
    let (_temp, service) = fixture();
    let plan = build(&service, vec![PolicyOp::CustomList(create())]).unwrap();
    let mismatched = [
        Actor {
            identity: "uid:123".into(),
            origin: "mcp".into(),
        },
        Actor {
            identity: "mcp:cred-1".into(),
            origin: "rest".into(),
        },
    ];
    for actor in &mismatched {
        let error = apply(&service, actor, &plan, TransportLimits::REST, |_| {
            panic!("a mismatched actor prepares nothing")
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidRequest, "{error:?}");
    }
    assert!(journal(&service).is_empty());
}

/// A subnet add, set and remove each name the subnet, and only it.
#[test]
fn a_subnet_plan_names_the_subnet_as_a_recipient() {
    let tree = pin_tree(&[]);
    let service = OperatorRulesService::new(tree.path().join("config.toml"));
    let add = SubnetOp::Add {
        id: "guests".into(),
        display_name: None,
        cidrs: vec!["192.0.2.128/25".into()],
        profile: "kids".into(),
        priority: None,
    };
    let set = SubnetOp::Set {
        id: "lan".into(),
        field: "priority".into(),
        value: "3".into(),
    };
    let remove = SubnetOp::Remove { id: "lan".into() };
    for (op, id) in [(add, "guests"), (set, "lan"), (remove, "lan")] {
        let plan = build(&service, vec![PolicyOp::Subnet(op)]).unwrap();
        assert_eq!(plan.rules().impacted_recipients, [format!("subnet:{id}")]);
        assert!(plan.rules().impacted_profiles.is_empty());
    }
}

/// The pin tree with a second device in the group `family`, by the group's
/// own list, and a third device that is in no group.
const FAMILY_MEMBERS: (&str, &str) = (
    "conf.d/home.toml",
    r#"[[devices]]
id = "laptop"
display_name = "Laptop"
ip = "192.0.2.10"
profile = "default"
groups = ["family"]

[[devices]]
id = "desk"
display_name = "Desk"
ip = "192.0.2.11"
profile = "default"

[[devices]]
id = "tv"
display_name = "TV"
ip = "192.0.2.12"
profile = "default"

[[groups]]
id = "family"
display_name = "Family"
profile = "default"
devices = ["desk"]
"#,
);

/// A schedule names itself and its target; a group target brings the
/// group's devices from its own list and from the devices that name it. A
/// remove reads the row before the plan, and a retarget names both sides.
#[test]
fn a_schedule_plan_names_the_schedule_its_target_and_the_group_members() {
    let tree = pin_tree(&[FAMILY_MEMBERS]);
    let service = OperatorRulesService::new(tree.path().join("config.toml"));
    let add = |id: &str, target_type: &str, target_id: &str| {
        PolicyOp::Schedule(ScheduleOp::Add {
            id: id.into(),
            display_name: "Night".into(),
            target_type: target_type.into(),
            target_id: target_id.into(),
            profile: "kids".into(),
            days: vec!["all".into()],
            hours: "22:00-06:00".into(),
            expires_at: None,
        })
    };
    let remove = |id: &str| PolicyOp::Schedule(ScheduleOp::Remove { id: id.into() });
    let recipients = |operations| {
        let plan = build(&service, operations).unwrap();
        plan.rules().impacted_recipients.clone()
    };
    assert_eq!(
        recipients(vec![add("night", "device", "laptop")]),
        ["device:laptop", "schedule:night"]
    );
    let family = [
        "device:desk",
        "device:laptop",
        "group:family",
        "schedule:SCHEDULE",
    ];
    let named = |id: &str| family.map(|name| name.replace("SCHEDULE", id));
    assert_eq!(
        recipients(vec![add("family-night", "group", "family")]),
        named("family-night")
    );
    assert_eq!(recipients(vec![remove("bedtime")]), named("bedtime"));
    // From the group family to the device tv: the group and its devices
    // come from the snapshot, the device from the staged tree.
    let retarget = vec![remove("bedtime"), add("bedtime", "device", "tv")];
    assert_eq!(
        recipients(retarget),
        [
            "device:desk",
            "device:laptop",
            "device:tv",
            "group:family",
            "schedule:bedtime"
        ]
    );
}

/// The settings that change what every client gets warn after the plan
/// hash: the plan still applies with the hash it was given.
#[test]
fn setting_plans_warn_after_the_hash() {
    let tree = pin_tree(&[]);
    let service = OperatorRulesService::new(tree.path().join("config.toml"));
    let tracking = PolicyOp::Tracking(TrackingPatch {
        query_log_enabled: Some(false),
        ..TrackingPatch::default()
    });
    let security = PolicyOp::Security(SecurityOp::Set {
        key: "rrl.responses_per_second".into(),
        value: "20".into(),
    });
    let local_dns = |domain: &str, match_subdomains| {
        PolicyOp::LocalDns(LocalDnsOp::Add {
            domain: domain.into(),
            record_type: "A".into(),
            value: "192.0.2.5".into(),
            profile: Some("kids".into()),
            match_subdomains,
            ttl_secs: None,
        })
    };
    let cases = [
        (tracking, "the operator has less to audit later"),
        (
            security,
            "security settings apply to every client of this node",
        ),
        (
            local_dns("nas.home", false),
            "the record answers the clients of profile \"kids\" before any blocklist, so a \
             list that blocks \"nas.home\" no longer blocks it",
        ),
        (
            local_dns("lab.home", true),
            "so a list that blocks \"lab.home\" and every name under it no longer blocks it",
        ),
    ];
    for (index, (op, said)) in cases.into_iter().enumerate() {
        let plan = applied(&service, &format!("warn-{index}"), vec![op]);
        let warnings = &plan.rules().warnings;
        assert!(
            matches!(warnings.as_slice(), [line] if line.contains(said)),
            "{warnings:?}"
        );
    }
}

/// Each line comes once and a global record warns of nothing. On a cluster
/// primary the lines of the settings that replicate say they reach every
/// secondary, and subnets and schedules warn only there; tracking is
/// node-local.
#[test]
fn setting_warnings_say_each_line_once() {
    let dns = |profile: Option<&str>| {
        PolicyOp::LocalDns(LocalDnsOp::Add {
            domain: "nas.home".into(),
            record_type: "A".into(),
            value: "192.0.2.5".into(),
            profile: profile.map(Into::into),
            match_subdomains: false,
            ttl_secs: None,
        })
    };
    let security = PolicyOp::Security(SecurityOp::Set {
        key: "rrl.responses_per_second".into(),
        value: "20".into(),
    });
    let operations = [
        security.clone(),
        security,
        dns(Some("kids")),
        dns(Some("kids")),
        dns(None),
        PolicyOp::Subnet(SubnetOp::Remove { id: "lan".into() }),
        PolicyOp::Schedule(ScheduleOp::Remove {
            id: "bedtime".into(),
        }),
    ];
    assert_eq!(setting_warnings(&operations, false).len(), 2);
    let primary = setting_warnings(&operations, true);
    assert_eq!(primary.len(), 4);
    assert!(
        primary.iter().all(|line| line.ends_with(REACH)),
        "{primary:?}"
    );

    let tracking = [PolicyOp::Tracking(TrackingPatch::default())];
    let alone = setting_warnings(&tracking, false);
    assert_eq!(alone, setting_warnings(&tracking, true));
    assert!(alone[0].contains("less to audit later"), "{alone:?}");
}

/// What a plan of one operation of each setting kind says of a secondary.
const REACH: &str = "; it reaches every secondary of this cluster at the next sync";

/// The warnings of a plan with a security, local DNS, subnet, schedule and
/// tracking operation on `config`, which holds the device `tv`; the same
/// plan built twice warns the same, so an approval compares equal.
fn setting_plan_warnings(config: &str) -> Vec<String> {
    let (_temp, service) = fixture_with(config);
    let operations = || {
        vec![
            PolicyOp::Security(SecurityOp::Set {
                key: "rrl.responses_per_second".into(),
                value: "20".into(),
            }),
            PolicyOp::LocalDns(LocalDnsOp::Add {
                domain: "nas.home".into(),
                record_type: "A".into(),
                value: "192.0.2.5".into(),
                profile: Some("household".into()),
                match_subdomains: false,
                ttl_secs: None,
            }),
            PolicyOp::Subnet(SubnetOp::Add {
                id: "guests".into(),
                display_name: None,
                cidrs: vec!["192.0.2.128/25".into()],
                profile: "household".into(),
                priority: None,
            }),
            PolicyOp::Schedule(ScheduleOp::Add {
                id: "tv-night".into(),
                display_name: "TV at night".into(),
                target_type: "device".into(),
                target_id: "tv".into(),
                profile: "household".into(),
                days: vec!["all".into()],
                hours: "22:00-06:00".into(),
                expires_at: None,
            }),
            PolicyOp::Tracking(TrackingPatch {
                query_log_enabled: Some(false),
                ..TrackingPatch::default()
            }),
        ]
    };
    let warnings = build(&service, operations())
        .unwrap()
        .rules()
        .warnings
        .clone();
    assert_eq!(
        warnings,
        build(&service, operations()).unwrap().rules().warnings
    );
    warnings
}

const TV: &str = "[[devices]]\nid = \"tv\"\ndisplay_name = \"TV\"\nip = \"192.0.2.9\"\n\
                  profile = \"household\"\n";
const PRIMARY: &str = "[cluster]\nenabled = true\nrole = \"primary\"\n\
                       token_hash = \"fixture-token\"\npeer = \"https://192.0.2.1\"\n";

/// A standalone node gets no tail and no subnet or schedule line, and a
/// primary section in a build without the cluster feature is inert.
#[test]
fn a_standalone_plan_warns_without_a_secondary_tail() {
    let alone = setting_plan_warnings(&format!("{CONFIG}{TV}"));
    assert_eq!(alone.len(), 3, "{alone:?}");
    assert!(
        alone.iter().all(|line| !line.contains("secondary")),
        "{alone:?}"
    );
    if !cfg!(feature = "cluster") {
        assert_eq!(
            setting_plan_warnings(&format!("{CONFIG}{TV}{PRIMARY}")),
            alone
        );
    }
}

/// On a cluster primary the security, local DNS, subnet and schedule lines
/// say the change reaches every secondary; the tracking line does not.
#[cfg(feature = "cluster")]
#[test]
fn a_cluster_primary_plan_says_it_reaches_every_secondary() {
    let warnings = setting_plan_warnings(&format!("{CONFIG}{TV}{PRIMARY}"));
    assert_eq!(warnings.len(), 5, "{warnings:?}");
    let (replicated, tracking) = warnings.split_at(4);
    assert!(
        replicated.iter().all(|line| line.ends_with(REACH)),
        "{warnings:?}"
    );
    assert!(tracking[0].contains("less to audit later"), "{warnings:?}");
    assert!(!tracking[0].contains("secondary"), "{warnings:?}");
}

/// The one lookup behind the device, schedule, subnet and list verbs. The
/// CLI prints its two error texts as they are, so they are compared in full.
#[test]
fn find_id_entry_mut_handles_every_shape_of_the_document() {
    use toml::Value;
    let row = |id: Option<&str>, n: i64| {
        let mut table = toml::Table::new();
        if let Some(id) = id {
            table.insert("id".into(), Value::String(id.into()));
        }
        table.insert("n".into(), Value::Integer(n));
        Value::Table(table)
    };
    let doc_with = |devices: Value| {
        let mut table = toml::Table::new();
        table.insert("devices".into(), devices);
        Value::Table(table)
    };
    // The document, and what the lookup of `tv` under `devices` gives back:
    // the `n` of the entry it found, or the exact error text.
    type Want = Result<Option<i64>, &'static str>;
    let cases: Vec<(&str, Value, Want)> = vec![
        (
            "a root that is not a table",
            Value::Array(vec![]),
            Err("config root is not a TOML table"),
        ),
        ("a missing key", Value::Table(toml::Table::new()), Ok(None)),
        (
            "a key that is not an array",
            doc_with(Value::String("tv".into())),
            Err("`devices` must be an array of tables"),
        ),
        (
            "an entry that is not a table is skipped",
            doc_with(Value::Array(vec![
                Value::Integer(1),
                Value::Array(vec![]),
                row(Some("tv"), 7),
            ])),
            Ok(Some(7)),
        ),
        (
            "a missing id",
            doc_with(Value::Array(vec![row(Some("radio"), 1), row(None, 2)])),
            Ok(None),
        ),
        (
            "two entries with the same id: the first wins",
            doc_with(Value::Array(vec![row(Some("tv"), 1), row(Some("tv"), 2)])),
            Ok(Some(1)),
        ),
    ];
    for (name, mut doc, want) in cases {
        match (want, find_id_entry_mut(&mut doc, "devices", "tv")) {
            (Err(text), Err(err)) => assert_eq!(err.to_string(), text, "{name}"),
            (Ok(n), Ok(entry)) => {
                let found = entry.map(|e| e.get("n").and_then(Value::as_integer).unwrap());
                assert_eq!(found, n, "{name}");
            }
            (want, got) => panic!("{name}: wanted {want:?}, got {got:?}"),
        }
    }

    // The entry is the document's own, not a copy: a write through it shows.
    let mut doc = doc_with(Value::Array(vec![row(Some("tv"), 1)]));
    let entry = find_id_entry_mut(&mut doc, "devices", "tv")
        .unwrap()
        .unwrap();
    entry
        .as_table_mut()
        .unwrap()
        .insert("n".into(), Value::Integer(9));
    assert_eq!(doc["devices"][0]["n"].as_integer(), Some(9));
}
