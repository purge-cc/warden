use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::dto::*;
use super::error::{ErrorCode, OperatorRulesError as Error};
use crate::config::custom_list::grammar::compose_line;
use crate::config::loader::LoadedConfigV5;
use crate::config::policy_revision::{
    PolicyMemberKind as Kind, PolicyRevisionInventory as Inventory, PolicyRevisionMember as Member,
    PolicyRevisionSnapshot,
};
use crate::config::schema::validator::{DISPLAY_NAME_MAX_BYTES, FREE_TEXT_MAX_BYTES};
use crate::config::schema::Id;
use crate::filter::operator_rules::parse_rule_ast;
use crate::mcp::psl::suffix_warning;
use crate::policy_write::{PolicyOp, Workspace};

pub(crate) fn digest(bytes: &[u8]) -> String {
    hex_key(Sha256::digest(bytes).into())
}

fn row_text(raw: &str) -> &str {
    raw.strip_suffix('\n')
        .unwrap_or(raw)
        .strip_suffix('\r')
        .unwrap_or_else(|| raw.strip_suffix('\n').unwrap_or(raw))
}

fn row_parts(raw: &str) -> (Option<RuleAction>, Option<[u8; 32]>, bool) {
    let text = row_text(raw);
    if text.trim().is_empty() || text.trim_start().starts_with('#') {
        return (None, None, true);
    }
    match parse_rule_ast(text) {
        Ok(ast) => (
            Some(if ast.tier().is_allow() {
                RuleAction::Allow
            } else {
                RuleAction::Deny
            }),
            Some(ast.rule_key().0),
            true,
        ),
        Err(_) => (None, None, false),
    }
}

pub(crate) fn pack_counts(body: &str) -> (usize, usize) {
    body.split_inclusive('\n')
        .fold((0, 0), |(rules, invalid), raw| {
            let (action, _, valid) = row_parts(raw);
            (
                rules + usize::from(action.is_some()),
                invalid + usize::from(!valid),
            )
        })
}

pub(crate) struct RowPage {
    pub rows: Vec<RuleRow>,
    pub total: usize,
}

pub(crate) fn row_page(id: &str, body: &str, offset: usize, limit: usize) -> RowPage {
    let revision = digest(body.as_bytes());
    let mut seen = BTreeSet::<[u8; 32]>::new();
    let mut selected = Vec::with_capacity(limit.min(512));
    let mut total = 0;
    for (index, raw) in body.split_inclusive('\n').enumerate() {
        let (action, key, valid) = row_parts(raw);
        let duplicate = key.is_some_and(|key| !seen.insert(key));
        if index >= offset && selected.len() < limit {
            selected.push(RuleRow {
                line: index + 1,
                raw: row_text(raw).to_string(),
                row_ref: format!("{id}:{revision}:{}:{}", index + 1, digest(raw.as_bytes())),
                rule_key: key.map(hex_key),
                action,
                valid,
                duplicate,
            });
        }
        total = index + 1;
    }
    RowPage {
        rows: selected,
        total,
    }
}

fn hex_key(bytes: [u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn valid_id(id: &str) -> Result<(), Error> {
    Id::new(id)
        .map(|_| ())
        .map_err(|e| Error::new(ErrorCode::InvalidId, e.to_string()))
}

/// `ops`, when given, are the operations of a policy plan, which stage in
/// place of the operations of `request`; those are then only the custom
/// list operations of `ops`.
pub(crate) fn validate_request(
    request: &BatchRequest,
    ops: Option<&[PolicyOp]>,
    limits: TransportLimits,
) -> Result<(), Error> {
    if request.contract_version != CONTRACT_VERSION {
        return Err(Error::new(
            ErrorCode::UnsupportedContract,
            "supported contract_version is 1",
        ));
    }
    if request.request_id.is_empty()
        || request.request_id.len() > 128
        || crate::tui::text::terminal_safe(&request.request_id) != request.request_id
    {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "request_id must contain 1–128 non-control bytes",
        ));
    }
    let count = ops.map_or(request.operations.len(), <[_]>::len);
    if count == 0 {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "operations must not be empty",
        ));
    }
    if count > limits.max_operations || count > 256 {
        return Err(Error::new(
            ErrorCode::TransportLimitExceeded,
            "batch exceeds transport operation limit; use REST for larger atomic batches",
        ));
    }
    if request.expected_config_revision.len() != 64
        || !request
            .expected_config_revision
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "expected_config_revision must be a SHA-256 digest",
        ));
    }
    for operation in &request.operations {
        match operation {
            Operation::AddRawRule { rule, .. } | Operation::ReplaceRule { rule, .. } => {
                canonical_rule(rule)?;
            }
            Operation::AddDomainRule { domain, action, .. } => {
                compose_line(domain, *action == RuleAction::Allow)
                    .map_err(|e| Error::new(ErrorCode::InvalidRule, e.to_string()))?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn canonicalize_request(request: &BatchRequest) -> Result<BatchRequest, Error> {
    let mut canonical = request.clone();
    for operation in &mut canonical.operations {
        match operation {
            Operation::AddDomainRule { domain, .. } => *domain = domain.to_ascii_lowercase(),
            Operation::AddRawRule { rule, .. } | Operation::ReplaceRule { rule, .. } => {
                *rule = canonical_rule(rule)?
            }
            _ => {}
        }
    }
    Ok(canonical)
}

pub(crate) fn primary_only(loaded: &LoadedConfigV5) -> Result<(), Error> {
    if loaded.config.cluster.enabled
        && loaded.config.cluster.role == crate::config::schema::ClusterRole::Secondary
    {
        return Err(Error::new(
            ErrorCode::PolicyOwnedByPrimary,
            "operator policy is owned by the primary, including offline operations",
        ));
    }
    Ok(())
}

fn canonical_rule(rule: &str) -> Result<String, Error> {
    if rule
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}'))
    {
        return Err(Error::new(
            ErrorCode::InvalidRule,
            "rule must contain exactly one record without control characters",
        ));
    }
    parse_rule_ast(rule).map_err(|e| Error::new(ErrorCode::InvalidRule, e.to_string()))?;
    Ok(rule.trim().to_string())
}

/// Refuses list text longer than `max` bytes, the bounds the validator
/// puts on the same fields of other entities, or text that would act on
/// the terminal of the operator who lists it. The refusal never quotes
/// the value.
fn shown_text(field: &str, value: &str, max: usize) -> Result<(), Error> {
    if value.len() > max {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            format!("{field} must be at most {max} bytes"),
        ));
    }
    if value.chars().any(crate::tui::text::is_terminal_unsafe) {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            format!("{field} must not contain control or bidi characters"),
        ));
    }
    Ok(())
}

pub(crate) struct Candidate {
    pub plan: Plan,
    pub inventory: Inventory,
}

struct PackEdit<'a> {
    revision: String,
    original: &'a str,
    replacements: BTreeMap<usize, String>,
    deletions: BTreeSet<usize>,
    appended: Vec<String>,
    edited_original_rows: BTreeSet<usize>,
}

impl<'a> PackEdit<'a> {
    fn new(original: &'a str) -> Self {
        Self {
            revision: digest(original.as_bytes()),
            original,
            replacements: BTreeMap::new(),
            deletions: BTreeSet::new(),
            appended: Vec::new(),
            edited_original_rows: BTreeSet::new(),
        }
    }

    fn resolve_original_ref(&self, id: &str, row_ref: &str) -> Result<usize, Error> {
        let prefix = format!("{id}:{}:", self.revision);
        let remainder = row_ref.strip_prefix(&prefix).ok_or_else(row_conflict)?;
        let (line, expected_digest) = remainder.rsplit_once(':').ok_or_else(row_conflict)?;
        if expected_digest.len() != 64
            || !expected_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(row_conflict());
        }
        let line = line.parse::<usize>().map_err(|_| row_conflict())?;
        if line == 0 {
            return Err(row_conflict());
        }
        let raw = self
            .original
            .split_inclusive('\n')
            .nth(line - 1)
            .ok_or_else(row_conflict)?;
        if digest(raw.as_bytes()) != expected_digest {
            return Err(row_conflict());
        }
        Ok(line)
    }

    fn begin_original_edit(&mut self, id: &str, row_ref: &str) -> Result<usize, Error> {
        let line = self.resolve_original_ref(id, row_ref)?;
        if !self.edited_original_rows.insert(line) {
            return Err(Error::new(
                ErrorCode::RowConflict,
                "the same original row cannot be edited twice in one batch",
            ));
        }
        Ok(line)
    }

    fn original_raw(&self, line: usize) -> Result<&str, Error> {
        self.original
            .split_inclusive('\n')
            .nth(line - 1)
            .ok_or_else(row_conflict)
    }

    fn contains_key(&self, expected: [u8; 32]) -> bool {
        self.effective_rows()
            .any(|raw| row_parts(raw).1.is_some_and(|key| key == expected))
    }

    fn effective_rows(&self) -> impl Iterator<Item = &str> {
        let original =
            self.original
                .split_inclusive('\n')
                .enumerate()
                .filter_map(|(index, raw)| {
                    let line = index + 1;
                    if self.deletions.contains(&line) {
                        None
                    } else {
                        Some(self.replacements.get(&line).map_or(raw, String::as_str))
                    }
                });
        original.chain(self.appended.iter().map(String::as_str))
    }

    fn render(self) -> Cow<'a, str> {
        // An untouched pack keeps its snapshot text as the member bytes.
        if self.replacements.is_empty() && self.deletions.is_empty() && self.appended.is_empty() {
            return Cow::Borrowed(self.original);
        }
        let mut body = String::with_capacity(
            self.original.len() + self.appended.iter().map(String::len).sum::<usize>(),
        );
        for raw in self.effective_rows() {
            body.push_str(raw);
        }
        Cow::Owned(body)
    }
}

fn row_conflict() -> Error {
    Error::new(
        ErrorCode::RowConflict,
        "row reference is stale or does not belong to this pack",
    )
}

/// Stages `request` on one workspace; `ops` as in [`validate_request`].
pub(crate) fn build(
    request: &BatchRequest,
    ops: Option<&[PolicyOp]>,
    snapshot: &PolicyRevisionSnapshot,
    loaded: &LoadedConfigV5,
    limits: TransportLimits,
) -> Result<Candidate, Error> {
    validate_request(request, ops, limits)?;
    primary_only(loaded)?;
    if request.expected_config_revision != snapshot.revision().to_string() {
        return Err(Error::new(
            ErrorCode::RevisionConflict,
            "configuration changed; read and plan again",
        ));
    }
    let (mut workspace, texts) = Workspace::open(snapshot)?;
    let mut packs = texts
        .into_iter()
        .map(|(id, text)| (id, PackEdit::new(text)))
        .collect::<BTreeMap<_, _>>();
    let before_mounts = profile_mounts(workspace.before())?;
    let rules_only: Vec<_>;
    let ops = match ops {
        Some(ops) => ops,
        None => {
            rules_only = request
                .operations
                .iter()
                .cloned()
                .map(PolicyOp::CustomList)
                .collect();
            rules_only.as_slice()
        }
    };
    let mut warnings = vec![];
    for op in ops {
        let PolicyOp::CustomList(operation) = op else {
            op.stage_entity(&mut workspace)?;
            continue;
        };
        let id = match operation {
            Operation::CreateList { id, .. }
            | Operation::SetMetadata { id, .. }
            | Operation::AddDomainRule { id, .. }
            | Operation::AddRawRule { id, .. }
            | Operation::ReplaceRule { id, .. }
            | Operation::RemoveRule { id, .. }
            | Operation::Mount { id, .. }
            | Operation::Unmount { id, .. }
            | Operation::DeleteList { id, .. } => id,
        };
        valid_id(id)?;
        let declaration_path = workspace
            .docs
            .iter()
            .find(|(_, (_, doc))| {
                entries(doc)
                    .iter()
                    .any(|row| row.get("id").and_then(toml::Value::as_str) == Some(id))
            })
            .map(|(path, _)| path.clone());
        if !matches!(operation, Operation::CreateList { .. }) && declaration_path.is_none() {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("custom list {id} does not exist"),
            ));
        }
        match operation {
            Operation::CreateList {
                display_name,
                description,
                into,
                ..
            } => {
                shown_text("display_name", display_name, DISPLAY_NAME_MAX_BYTES)?;
                shown_text("description", description, FREE_TEXT_MAX_BYTES)?;
                if declaration_path.is_some()
                    || snapshot
                        .orphan_packs()
                        .iter()
                        .any(|path| path == Path::new(&format!("packs/{id}.txt")))
                {
                    return Err(Error::new(
                        ErrorCode::AlreadyExists,
                        format!("custom list or orphan pack {id} already exists"),
                    ));
                }
                let path = into
                    .as_ref()
                    .map_or_else(|| workspace.master().to_path_buf(), PathBuf::from);
                if path.is_absolute()
                    || path
                        .components()
                        .any(|part| !matches!(part, std::path::Component::Normal(_)))
                {
                    return Err(Error::new(
                        ErrorCode::UnsafePath,
                        "into must be a canonical relative member path",
                    ));
                }
                if !workspace.docs.contains_key(&path) {
                    if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                        return Err(Error::new(
                            ErrorCode::UnsafePath,
                            "into must name a relative TOML member",
                        ));
                    }
                    workspace.docs.insert(
                        path.clone(),
                        (Kind::Include, toml::Value::Table(toml::map::Map::new())),
                    );
                }
                let doc = &mut workspace.docs.get_mut(&path).unwrap().1;
                let mut row = toml::map::Map::new();
                row.insert("id".into(), id.clone().into());
                row.insert("display_name".into(), display_name.clone().into());
                row.insert("description".into(), description.clone().into());
                doc.as_table_mut()
                    .unwrap()
                    .entry("custom_lists")
                    .or_insert_with(|| toml::Value::Array(vec![]))
                    .as_array_mut()
                    .ok_or_else(|| {
                        Error::new(ErrorCode::ValidationFailed, "custom_lists is not an array")
                    })?
                    .push(toml::Value::Table(row));
                packs.insert(id.clone(), PackEdit::new(""));
            }
            Operation::SetMetadata {
                display_name,
                description,
                ..
            } => {
                if let Some(value) = display_name {
                    shown_text("display_name", value, DISPLAY_NAME_MAX_BYTES)?;
                }
                if let Some(value) = description {
                    shown_text("description", value, FREE_TEXT_MAX_BYTES)?;
                }
                let doc = &mut workspace
                    .docs
                    .get_mut(&declaration_path.unwrap())
                    .unwrap()
                    .1;
                let row = doc
                    .get_mut("custom_lists")
                    .unwrap()
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|row| row.get("id").and_then(toml::Value::as_str) == Some(id))
                    .unwrap()
                    .as_table_mut()
                    .unwrap();
                if let Some(value) = display_name {
                    row.insert("display_name".into(), value.clone().into());
                }
                if let Some(value) = description {
                    row.insert("description".into(), value.clone().into());
                }
            }
            Operation::AddDomainRule { domain, action, .. } => {
                let line = compose_line(domain, *action == RuleAction::Allow)
                    .map_err(|e| Error::new(ErrorCode::InvalidRule, e.to_string()))?;
                warnings.extend(suffix_warning(id, &line));
                append_rule(packs.get_mut(id).unwrap(), &line)?;
            }
            Operation::AddRawRule { rule, .. } => {
                let rule = canonical_rule(rule)?;
                warnings.extend(suffix_warning(id, &rule));
                append_rule(packs.get_mut(id).unwrap(), &rule)?;
            }
            Operation::ReplaceRule { row_ref, rule, .. } => {
                let rule = canonical_rule(rule)?;
                warnings.extend(suffix_warning(id, &rule));
                let pack = packs.get_mut(id).unwrap();
                let line = pack.begin_original_edit(id, row_ref)?;
                let original = pack.original_raw(line)?;
                if parse_rule_ast(row_text(original)).ok() != parse_rule_ast(&rule).ok() {
                    let ending = if original.ends_with("\r\n") {
                        "\r\n"
                    } else if original.ends_with('\n') {
                        "\n"
                    } else {
                        ""
                    };
                    pack.replacements.insert(line, format!("{rule}{ending}"));
                }
            }
            Operation::RemoveRule { row_ref, .. } => {
                let pack = packs.get_mut(id).unwrap();
                let line = pack.begin_original_edit(id, row_ref)?;
                pack.deletions.insert(line);
            }
            Operation::Mount { profile_id, .. } | Operation::Unmount { profile_id, .. } => {
                valid_id(profile_id)?;
                let profile = workspace
                    .docs
                    .values_mut()
                    .find_map(|(_, doc)| {
                        doc.get_mut("profiles").and_then(|p| p.get_mut(profile_id))
                    })
                    .ok_or_else(|| {
                        Error::new(
                            ErrorCode::NotFound,
                            format!("profile {profile_id} does not exist"),
                        )
                    })?;
                patch_mount(profile, id, matches!(operation, Operation::Mount { .. }))?;
            }
            Operation::DeleteList {
                cascade_unmount, ..
            } => {
                for (_, doc) in workspace.docs.values_mut() {
                    if let Some(profiles) =
                        doc.get_mut("profiles").and_then(toml::Value::as_table_mut)
                    {
                        for (profile_id, profile) in profiles {
                            if mounted(profile, id) {
                                if !cascade_unmount {
                                    return Err(Error::new(ErrorCode::ListMounted, format!("custom list {id} is mounted by {profile_id}; use cascade_unmount")));
                                }
                                patch_mount(profile, id, false)?;
                            }
                        }
                    }
                }
                workspace
                    .docs
                    .get_mut(&declaration_path.unwrap())
                    .unwrap()
                    .1
                    .get_mut("custom_lists")
                    .unwrap()
                    .as_array_mut()
                    .unwrap()
                    .retain(|row| row.get("id").and_then(toml::Value::as_str) != Some(id));
                packs.remove(id);
            }
        }
    }
    crate::policy_write::check_references(ops, &workspace)?;
    let after_mounts = profile_mounts(&workspace.docs)?;
    let mut members = workspace.render()?;
    let mut pack_bytes_after = 0;
    let mut rules_after = 0;
    let mut content_changed_lists = BTreeSet::new();
    for (id, pack) in packs {
        let body = pack.render();
        if body.len() > loaded.config.custom_list_limits.max_file_bytes {
            return Err(Error::new(
                ErrorCode::BudgetExceeded,
                format!("pack {id} exceeds max_file_bytes"),
            ));
        }
        pack_bytes_after += body.len();
        let (pack_rules, invalid_rows, duplicates) = analyze_pack(&body);
        rules_after += pack_rules;
        if invalid_rows != 0 {
            warnings.push(format!(
                "{id}: invalid rows require correction before schema-5 activation"
            ));
        }
        if duplicates {
            warnings.push(format!("{id}: duplicate rule occurrences retained"));
        }
        let path = PathBuf::from(format!("packs/{id}.txt"));
        if workspace.original(&path) != Some(body.as_bytes()) {
            content_changed_lists.insert(id.clone());
        }
        members.push(
            Member::present(Kind::Pack, path, body.into_owned().into_bytes())
                .map_err(Error::storage)?,
        );
    }
    // A plan of custom list operations only keeps the impact, and so the
    // plan hash, it always had.
    let (mut impacted, mut recipients) =
        if ops.iter().all(|op| matches!(op, PolicyOp::CustomList(_))) {
            Default::default()
        } else {
            crate::policy_write::entity_impact(&workspace)
        };
    for profile_id in before_mounts.keys().chain(after_mounts.keys()) {
        let before = before_mounts.get(profile_id);
        let after = after_mounts.get(profile_id);
        if before != after
            || after
                .or(before)
                .is_some_and(|mounts| !mounts.is_disjoint(&content_changed_lists))
        {
            impacted.insert(profile_id.clone());
        }
    }
    let inventory = Inventory::new(members).map_err(Error::storage)?;
    let touched = workspace.touched(&inventory);
    for device in &loaded.config.devices {
        if device
            .profile
            .as_ref()
            .is_some_and(|id| impacted.contains(id.as_str()))
        {
            recipients.insert(format!("device:{}", device.id));
        }
    }
    for group in &loaded.config.groups {
        if impacted.contains(group.profile.as_str()) {
            recipients.insert(format!("group:{}", group.id));
            for id in &group.devices {
                recipients.insert(format!("device:{id}"));
            }
            for device in &loaded.config.devices {
                if device.groups.contains(&group.id) {
                    recipients.insert(format!("device:{}", device.id));
                }
            }
        }
    }
    for subnet in &loaded.config.subnets {
        if impacted.contains(subnet.profile.as_str()) {
            recipients.insert(format!("subnet:{}", subnet.id));
        }
    }
    for schedule in &loaded.config.schedules {
        if impacted.contains(schedule.profile.as_str()) {
            recipients.insert(format!("schedule:{}", schedule.id));
            match schedule.target_type {
                crate::config::schema::ScheduleTargetType::Device => {
                    recipients.insert(format!("device:{}", schedule.target_id));
                }
                crate::config::schema::ScheduleTargetType::Group => {
                    recipients.insert(format!("group:{}", schedule.target_id));
                    if let Some(group) = loaded
                        .config
                        .groups
                        .iter()
                        .find(|group| group.id == schedule.target_id)
                    {
                        for id in &group.devices {
                            recipients.insert(format!("device:{id}"));
                        }
                    }
                    for device in &loaded.config.devices {
                        if device.groups.contains(&schedule.target_id) {
                            recipients.insert(format!("device:{}", device.id));
                        }
                    }
                }
            }
        }
    }
    if loaded
        .config
        .server
        .default_profile
        .as_ref()
        .is_some_and(|id| impacted.contains(id.as_str()))
    {
        recipients.insert("default:unknown-clients".into());
    }
    let mut canonical = canonicalize_request(request)?;
    canonical.expected_plan_hash = None;
    let plan = Plan {
        contract_version: 1,
        planner_version: 3,
        request: canonical,
        base_config_revision: snapshot.revision().to_string(),
        candidate_config_revision: inventory.revision().to_string(),
        base_operator_policy_hash: String::new(),
        candidate_operator_policy_hash: String::new(),
        semantic_diff: SemanticDiffSummary::default(),
        plan_hash: String::new(),
        changed: !touched.is_empty(),
        touched_members: touched.into_iter().collect(),
        impacted_profiles: impacted.into_iter().collect(),
        impacted_recipients: recipients.into_iter().collect(),
        pack_bytes_after,
        rules_after,
        warnings,
        required_capabilities: vec!["operator-rule-grammar-1".into(), "semantic-hash-v1".into()],
    };
    Ok(Candidate { plan, inventory })
}

pub(crate) fn attach_semantic(
    plan: &mut Plan,
    semantic: &super::semantic::SemanticDiff,
    expected_plan_hash: Option<&str>,
) -> Result<(), Error> {
    plan.base_operator_policy_hash = semantic.before.to_string();
    plan.candidate_operator_policy_hash = semantic.after.to_string();
    plan.semantic_diff = SemanticDiffSummary {
        semantic_changed: semantic.semantic_changed,
        cosmetic_changed: semantic.cosmetic_changed,
        rules_added: semantic
            .rule_deltas
            .iter()
            .filter(|delta| delta.kind == super::semantic::RuleDeltaKind::Added)
            .count(),
        rules_removed: semantic
            .rule_deltas
            .iter()
            .filter(|delta| delta.kind == super::semantic::RuleDeltaKind::Removed)
            .count(),
        exact_changes: semantic
            .rule_deltas
            .iter()
            .filter(|delta| delta.class == super::semantic::RuleClass::Exact)
            .count(),
        wildcard_changes: semantic
            .rule_deltas
            .iter()
            .filter(|delta| delta.class == super::semantic::RuleClass::Wildcard)
            .count(),
        regex_changes: semantic
            .rule_deltas
            .iter()
            .filter(|delta| delta.class == super::semantic::RuleClass::Regex)
            .count(),
        changed_scopes: semantic
            .semantic_entries
            .iter()
            .map(|entry| entry.scope.clone())
            .collect(),
        omitted_entries: semantic.omitted_entries,
    };
    plan.plan_hash.clear();
    let encoded = serde_json::to_vec(&plan).map_err(Error::storage)?;
    let mut bytes = b"warden/uor/public-plan/v1\0".to_vec();
    bytes.extend_from_slice(&(encoded.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&encoded);
    plan.plan_hash = digest(&bytes);
    if expected_plan_hash.is_some_and(|hash| hash != plan.plan_hash) {
        return Err(Error::new(
            ErrorCode::PlanConflict,
            "plan hash differs from the requested candidate",
        ));
    }
    Ok(())
}

fn entries(doc: &toml::Value) -> &[toml::Value] {
    doc.get("custom_lists")
        .and_then(toml::Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn profile_mounts(
    docs: &BTreeMap<PathBuf, (Kind, toml::Value)>,
) -> Result<BTreeMap<String, BTreeSet<String>>, Error> {
    let mut result = BTreeMap::new();
    for (_, doc) in docs.values() {
        let Some(profiles) = doc.get("profiles") else {
            continue;
        };
        let profiles = profiles
            .as_table()
            .ok_or_else(|| Error::new(ErrorCode::ValidationFailed, "profiles is not a table"))?;
        for (profile_id, profile) in profiles {
            let mut mounts = BTreeSet::new();
            if let Some(values) = profile.get("custom_lists") {
                let values = values.as_array().ok_or_else(|| {
                    Error::new(
                        ErrorCode::ValidationFailed,
                        "custom_lists mount is not an array",
                    )
                })?;
                for value in values {
                    let id = value.as_str().ok_or_else(|| {
                        Error::new(
                            ErrorCode::ValidationFailed,
                            "custom_lists contains a non-string mount",
                        )
                    })?;
                    mounts.insert(id.to_string());
                }
            }
            if result.insert(profile_id.clone(), mounts).is_some() {
                return Err(Error::new(
                    ErrorCode::ValidationFailed,
                    format!("profile {profile_id} is declared more than once"),
                ));
            }
        }
    }
    Ok(result)
}

fn mounted(profile: &toml::Value, id: &str) -> bool {
    profile
        .get("custom_lists")
        .and_then(toml::Value::as_array)
        .is_some_and(|mounts| mounts.iter().any(|mount| mount.as_str() == Some(id)))
}
fn patch_mount(profile: &mut toml::Value, id: &str, add: bool) -> Result<bool, Error> {
    if profile
        .get("custom_lists")
        .and_then(toml::Value::as_array)
        .is_some_and(|mounts| mounts.iter().any(|value| value.as_str().is_none()))
    {
        return Err(Error::new(
            ErrorCode::ValidationFailed,
            "custom_lists contains a non-string mount",
        ));
    }
    if mounted(profile, id) == add {
        return Ok(false);
    }
    let mounts = profile
        .as_table_mut()
        .ok_or_else(|| Error::new(ErrorCode::ValidationFailed, "profile is not a table"))?
        .entry("custom_lists")
        .or_insert_with(|| toml::Value::Array(vec![]))
        .as_array_mut()
        .ok_or_else(|| {
            Error::new(
                ErrorCode::ValidationFailed,
                "custom_lists mount is not an array",
            )
        })?;
    if add {
        mounts.push(id.to_string().into());
    } else {
        mounts.retain(|value| value.as_str() != Some(id));
    }
    if mounts.is_empty() {
        profile.as_table_mut().unwrap().remove("custom_lists");
    }
    Ok(true)
}
fn analyze_pack(body: &str) -> (usize, usize, bool) {
    let mut rules = 0;
    let mut invalid = 0;
    let mut duplicate = false;
    let mut seen = BTreeSet::<[u8; 32]>::new();
    for raw in body.split_inclusive('\n') {
        let (action, key, valid) = row_parts(raw);
        rules += usize::from(action.is_some());
        invalid += usize::from(!valid);
        duplicate |= key.is_some_and(|key| !seen.insert(key));
    }
    (rules, invalid, duplicate)
}

fn append_rule(pack: &mut PackEdit, rule: &str) -> Result<bool, Error> {
    let key = parse_rule_ast(rule)
        .map_err(|e| Error::new(ErrorCode::InvalidRule, e.to_string()))?
        .rule_key()
        .0;
    if pack.contains_key(key) {
        return Ok(false);
    }
    if pack
        .effective_rows()
        .last()
        .is_some_and(|last| !last.ends_with('\n'))
    {
        pack.appended.push("\n".into());
    }
    pack.appended.push(format!("{rule}\n"));
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator_rules::{OperatorRulesService, PageRequest};

    const MASTER: &str = r#"# operator comment
schema_version = 5
includes = ["lists.d/*.toml"]

[upstream]
servers = ["192.0.2.1:53"]

[server]
default_profile = "household"

# The household mounts one list.
[profiles.household]
display_name = "Whole household"
custom_lists = ["kept"]

[profiles.kids]
display_name = "Kids"

[[devices]]
id = "tablet"
display_name = "Tablet"
ip = "192.0.2.10"
profile = "kids"
"#;
    const LISTS: &str = r#"# Lists the batch edits.
[[custom_lists]]
id = "kept"
display_name = "Kept"

[[custom_lists]]
id = "gone"
display_name = "Gone"
"#;
    const QUIET: &str = r#"# A list the batch never touches.
[[custom_lists]]
id = "quiet"
display_name = "Quiet"
"#;

    /// The hash covers every member's bytes, the touched members and the
    /// impact, so a change in how the tree is edited or rendered moves it.
    #[test]
    fn plan_hash_is_unchanged_for_a_fixed_batch() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join("lists.d")).unwrap();
        std::fs::create_dir_all(root.join("packs")).unwrap();
        std::fs::write(root.join("config.toml"), MASTER).unwrap();
        std::fs::write(root.join("lists.d/lists.toml"), LISTS).unwrap();
        std::fs::write(root.join("lists.d/quiet.toml"), QUIET).unwrap();
        std::fs::write(root.join("packs/kept.txt"), "||one.example^\n").unwrap();
        std::fs::write(root.join("packs/gone.txt"), "||two.example^\n").unwrap();
        std::fs::write(root.join("packs/quiet.txt"), "||three.example^\n").unwrap();
        let service = OperatorRulesService::new(root.join("config.toml"));
        let request = BatchRequest {
            contract_version: 1,
            request_id: "fixed".into(),
            expected_config_revision: service
                .read(PageRequest::default(), TransportLimits::IPC)
                .unwrap()
                .config_revision,
            operations: vec![
                Operation::CreateList {
                    id: "fresh".into(),
                    display_name: "Fresh".into(),
                    description: "new".into(),
                    into: Some("lists.d/lists.toml".into()),
                },
                Operation::AddDomainRule {
                    id: "fresh".into(),
                    domain: "ads.example".into(),
                    action: RuleAction::Deny,
                },
                Operation::Mount {
                    id: "fresh".into(),
                    profile_id: "kids".into(),
                },
                Operation::SetMetadata {
                    id: "kept".into(),
                    display_name: None,
                    description: Some("still here".into()),
                },
                Operation::AddRawRule {
                    id: "kept".into(),
                    rule: "@@||ok.example^".into(),
                },
                Operation::DeleteList {
                    id: "gone".into(),
                    cascade_unmount: false,
                },
            ],
            expected_plan_hash: None,
        };
        let plan = service.plan(&request, TransportLimits::IPC).unwrap();
        assert_eq!(
            plan.touched_members,
            [
                "config.toml",
                "lists.d/lists.toml",
                "packs/fresh.txt",
                "packs/gone.txt",
                "packs/kept.txt"
            ]
        );
        assert_eq!(
            plan.plan_hash,
            "c35f13241ba826ceb18d5f0d2baed138859a36def769f6e79570c552a67a2b1b"
        );
    }

    /// An editor keys on the line numbers and shows the text, so a page has
    /// every line of the file: in order, untrimmed, comments and errors too.
    #[test]
    fn a_rule_page_shows_every_line_of_the_file_as_it_is() {
        let body = "  # indented  \n||ads.example^\n\n  @@||cdn.example^ \n  not a rule  \n||last.example^";
        let page = row_page("local", body, 0, 10);
        assert_eq!(page.total, 6);
        let rows: Vec<_> = page
            .rows
            .iter()
            .map(|row| (row.line, row.raw.as_str(), row.action, row.valid))
            .collect();
        assert_eq!(
            rows,
            [
                (1, "  # indented  ", None, true),
                (2, "||ads.example^", Some(RuleAction::Deny), true),
                (3, "", None, true),
                (4, "  @@||cdn.example^ ", Some(RuleAction::Allow), true),
                (5, "  not a rule  ", None, false),
                (6, "||last.example^", Some(RuleAction::Deny), true),
            ]
        );
    }

    #[test]
    fn unchanged_packs_are_not_rerendered() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join("packs")).unwrap();
        std::fs::write(
            root.join("config.toml"),
            r#"schema_version = 5

[upstream]
servers = ["192.0.2.1:53"]

[profiles.edited]
display_name = "Edited"
custom_lists = ["edited"]

[profiles.quiet]
display_name = "Quiet"
custom_lists = ["quiet"]

[[custom_lists]]
id = "edited"
display_name = "Edited"

[[custom_lists]]
id = "quiet"
display_name = "Quiet"
"#,
        )
        .unwrap();
        std::fs::write(root.join("packs/edited.txt"), "||one.example^\n").unwrap();
        std::fs::write(root.join("packs/quiet.txt"), "# untouched\n||two.example^").unwrap();
        let master = root.join("config.toml");
        let now = time::OffsetDateTime::now_utc();
        let guard = crate::config::write_lock::acquire_for_read(&master).unwrap();
        let first =
            crate::config::loader::load_config_v5_with_policy_overlays_under_service_read_guard(
                &guard, &master, now, None, None,
            )
            .unwrap();
        let (snapshot, loaded) =
            crate::config::policy_revision::capture_coherent_loaded_v5_under_read_guard(
                &guard, &first, now,
            )
            .unwrap();
        let request = BatchRequest {
            contract_version: 1,
            request_id: "one-pack".into(),
            expected_config_revision: snapshot.revision().to_string(),
            operations: vec![Operation::AddDomainRule {
                id: "edited".into(),
                domain: "three.example".into(),
                action: RuleAction::Deny,
            }],
            expected_plan_hash: None,
        };
        let candidate = build(&request, None, &snapshot, &loaded, TransportLimits::IPC).unwrap();
        let state = |inventory: &Inventory, path: &str| {
            inventory
                .members()
                .iter()
                .find(|member| member.path() == Path::new(path))
                .map(|member| member.state().clone())
                .unwrap()
        };
        assert_eq!(
            state(&candidate.inventory, "packs/quiet.txt"),
            state(snapshot.inventory(), "packs/quiet.txt")
        );
        assert_ne!(
            state(&candidate.inventory, "packs/edited.txt"),
            state(snapshot.inventory(), "packs/edited.txt")
        );
        assert_eq!(candidate.plan.touched_members, ["packs/edited.txt"]);
        // Only the edited pack changed content, so only its profile is impacted.
        assert_eq!(candidate.plan.impacted_profiles, ["edited"]);
        // Equal bytes do not show a new render; the same buffer does.
        let edit = PackEdit::new("a\nb");
        let text = edit.original.as_ptr();
        let body = edit.render();
        assert_eq!(body.as_ptr(), text);
    }

    /// A list's name or description that would act on the terminal of the
    /// operator who lists it, or that is over its byte cap, is refused for
    /// every actor before any write, and the refusal does not quote it.
    /// Plain non-ASCII text up to the cap is kept.
    #[test]
    fn list_text_that_acts_on_a_terminal_is_refused_before_any_write() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join("packs")).unwrap();
        std::fs::write(
            root.join("config.toml"),
            "schema_version = 5\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\
             [profiles.household]\ndisplay_name = \"Household\"\n\
             [[custom_lists]]\nid = \"kept\"\ndisplay_name = \"Kept\"\n",
        )
        .unwrap();
        std::fs::write(root.join("packs/kept.txt"), "||one.example^\n").unwrap();
        let service = OperatorRulesService::new(root.join("config.toml"));
        let request = |id: &str, operation: Operation| BatchRequest {
            contract_version: 1,
            request_id: id.into(),
            expected_config_revision: service
                .read(PageRequest::default(), TransportLimits::IPC)
                .unwrap()
                .config_revision,
            operations: vec![operation],
            expected_plan_hash: None,
        };
        let create = |id: &str, display_name: &str, description: &str| Operation::CreateList {
            id: id.into(),
            display_name: display_name.into(),
            description: description.into(),
            into: None,
        };
        let set = |display_name: Option<&str>, description: Option<&str>| Operation::SetMetadata {
            id: "kept".into(),
            display_name: display_name.map(Into::into),
            description: description.map(Into::into),
        };
        let actors = [("uid:0", "test"), ("mcp:cred-1", "mcp")].map(|(identity, origin)| Actor {
            identity: identity.into(),
            origin: origin.into(),
        });
        let before = std::fs::read(root.join("config.toml")).unwrap();
        for (field, max) in [("display_name", 128), ("description", 1024)] {
            let unsafe_text = format!("{field} must not contain control or bidi characters");
            let too_long = format!("{field} must be at most {max} bytes");
            let mut cases: Vec<(String, &str)> = [
                '\u{1b}', '\u{7}', '\u{85}', '\u{9b}', '\u{202e}', '\u{2066}',
            ]
            .map(|c| (format!("a{c}b"), unsafe_text.as_str()))
            .into();
            cases.extend([
                ("a".repeat(max + 1), too_long.as_str()),
                // Two bytes each: the cap counts bytes, not characters.
                (format!("{}a", "é".repeat(max / 2)), too_long.as_str()),
                // The length is checked first.
                (format!("{}\u{1b}", "a".repeat(max)), too_long.as_str()),
            ]);
            for (text, message) in &cases {
                let operations = if field == "display_name" {
                    [create("fresh", text, ""), set(Some(text), None)]
                } else {
                    [create("fresh", "", text), set(None, Some(text))]
                };
                for operation in operations {
                    let request = request("refused", operation);
                    let mut errors =
                        vec![service.plan(&request, TransportLimits::IPC).unwrap_err()];
                    for actor in &actors {
                        errors.push(
                            service
                                .apply_with_prepared(actor, &request, TransportLimits::IPC, |_| {
                                    panic!("a refused request must not reach its intent")
                                })
                                .unwrap_err(),
                        );
                    }
                    for error in errors {
                        assert_eq!(error.code, ErrorCode::InvalidRequest, "{text:?}: {error:?}");
                        assert_eq!(error.message, *message, "{text:?}");
                    }
                    assert_eq!(std::fs::read(root.join("config.toml")).unwrap(), before);
                    assert!(!root.join("packs/fresh.txt").exists());
                }
            }
        }
        let plain = "Café 家";
        let (name, about) = ("é".repeat(64), "é".repeat(512));
        let (ascii_name, ascii_about) = ("a".repeat(128), "a".repeat(1024));
        for (n, (id, operation, shown)) in [
            ("fresh", create("fresh", plain, plain), (plain, plain)),
            ("kept", set(Some(plain), Some(plain)), (plain, plain)),
            (
                "long",
                create("long", &name, &ascii_about),
                (name.as_str(), ascii_about.as_str()),
            ),
            (
                "kept",
                set(Some(&ascii_name), Some(&about)),
                (ascii_name.as_str(), about.as_str()),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let receipt = service
                .apply_with_prepared(
                    &actors[0],
                    &request(&format!("kept-{n}"), operation),
                    TransportLimits::IPC,
                    |_| {},
                )
                .unwrap();
            assert_eq!(receipt.persistence, PersistenceState::Committed);
            let list = service.show(id).unwrap();
            assert_eq!(
                (list.display_name.as_str(), list.description.as_str()),
                shown
            );
        }
    }

    /// Each rule a plan adds or puts in place with no registrable domain
    /// gets a warning that names its suffix, and still counts as a rule.
    /// A rule the plan leaves alone does not warn here.
    #[test]
    fn a_plan_warns_on_each_rule_it_adds_with_no_registrable_domain() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join("packs")).unwrap();
        std::fs::write(
            root.join("config.toml"),
            "schema_version = 5\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\
             [profiles.household]\ndisplay_name = \"Household\"\n\
             [[custom_lists]]\nid = \"kept\"\ndisplay_name = \"Kept\"\n",
        )
        .unwrap();
        std::fs::write(root.join("packs/kept.txt"), "||net^\n").unwrap();
        let service = OperatorRulesService::new(root.join("config.toml"));
        let plan = |operation: Operation, rules: usize| {
            let request = BatchRequest {
                contract_version: 1,
                request_id: "suffix".into(),
                expected_config_revision: service
                    .read(PageRequest::default(), TransportLimits::IPC)
                    .unwrap()
                    .config_revision,
                operations: vec![operation],
                expected_plan_hash: None,
            };
            let plan = service.plan(&request, TransportLimits::IPC).unwrap();
            assert_eq!(plan.rules_after, rules, "{:?}", plan.request.operations);
            plan.warnings
        };
        let warned = |rule: &str, suffix: &str| {
            let warning = suffix_warning("kept", rule).unwrap();
            assert!(warning.contains(&format!("names {suffix}, ")), "{warning}");
            vec![warning]
        };
        for (rule, suffix) in crate::mcp::psl::SUFFIX_CASES {
            let operation = Operation::AddRawRule {
                id: "kept".into(),
                rule: format!(" {rule} "),
            };
            let warnings = plan(operation, 2);
            let want = suffix.map(|suffix| warned(rule, suffix));
            assert_eq!(warnings, want.unwrap_or_default(), "{rule}");
        }
        for (domain, want) in [
            ("co.uk", warned("||co.uk^", "co.uk")),
            ("example.co.uk", vec![]),
        ] {
            let operation = Operation::AddDomainRule {
                id: "kept".into(),
                domain: domain.into(),
                action: RuleAction::Deny,
            };
            let warnings = plan(operation, 2);
            assert_eq!(warnings, want, "{domain}");
        }
        let row_ref = service
            .rules("kept", PageRequest::default(), TransportLimits::IPC)
            .unwrap()
            .rows[0]
            .row_ref
            .clone();
        let operation = Operation::ReplaceRule {
            id: "kept".into(),
            row_ref,
            rule: "||co.za^".into(),
        };
        let warnings = plan(operation, 1);
        assert_eq!(warnings, warned("||co.za^", "co.za"));
    }
}
