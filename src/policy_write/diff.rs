//! The section diff of one member file, for the approval view of a plan or
//! a restore: each top-level section that changed and, in an id-keyed
//! section, each changed row; for a pack, each changed rule line. `[api]`,
//! a token hash or credentials in any section, a device's owner and notes,
//! and the owner labels show only as changed, never with a value.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use toml::map::Map;
use toml::Value;

use crate::cli::commands::target::EntityClass;
use crate::config::schema::LabelKind;

/// A section the approval view points out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionTag {
    /// `[api]`: credentials and the admin token, tier 3.
    Api,
    /// `[security]`: tier 2 at least.
    Security,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Added,
    Removed,
    Changed,
}

/// What the diff shows of one changed value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Shown {
    /// The value before and after, as TOML; None where it is absent.
    Values {
        before: Option<String>,
        after: Option<String>,
    },
    /// An `[api]`, secret or tier-3 value: only that it changed.
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldDiff {
    pub name: String,
    pub shown: Shown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RowDiff {
    /// The kind of a `[[labels]]` row, whose identity is the pair.
    pub kind: Option<String>,
    /// None for an owner label, whose id names a person.
    pub id: Option<String>,
    pub change: Change,
    pub fields: Vec<FieldDiff>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SectionDiff {
    pub name: String,
    pub tag: Option<SectionTag>,
    pub change: Change,
    /// The changed rows of an id-keyed section.
    pub rows: Vec<RowDiff>,
    /// The changed keys of any other table, or the section itself when it
    /// is not a table. Empty for `[api]`.
    pub fields: Vec<FieldDiff>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberDiff {
    pub path: String,
    pub change: Change,
    pub sections: Vec<SectionDiff>,
}

/// The diff of the member `path` from `before` to `after`, None for a
/// missing file. None when nothing changed.
pub fn member_diff(
    path: &str,
    before: Option<&Value>,
    after: Option<&Value>,
) -> Option<MemberDiff> {
    let empty = Map::new();
    let old_doc = before.and_then(Value::as_table).unwrap_or(&empty);
    let new_doc = after.and_then(Value::as_table).unwrap_or(&empty);
    let sections: Vec<_> = changed(old_doc, new_doc)
        .into_iter()
        .map(|(name, old, new)| section(name, old, new))
        .collect();
    let change = change_of(before, after);
    (change != Change::Changed || !sections.is_empty()).then(|| MemberDiff {
        path: path.to_string(),
        change,
        sections,
    })
}

fn section(name: &str, old: Option<&Value>, new: Option<&Value>) -> SectionDiff {
    let tag = match name {
        "api" => Some(SectionTag::Api),
        "security" => Some(SectionTag::Security),
        _ => None,
    };
    let holds_tier3 =
        name == EntityClass::Devices.toml_key() || name == EntityClass::Labels.toml_key();
    let empty = Map::new();
    let (rows, fields) = match (keyed(name, old), keyed(name, new)) {
        _ if tag == Some(SectionTag::Api) => (vec![], vec![]),
        (Some(old_rows), Some(new_rows)) => (row_diffs(name, &old_rows, &new_rows), vec![]),
        // Rows that are not id-keyed cannot be masked one by one.
        _ if holds_tier3 => (vec![], vec![field(name, old, new, true)]),
        _ => match (table_or(old, &empty), table_or(new, &empty)) {
            (Some(old_map), Some(new_map)) => (vec![], field_diffs(old_map, new_map, |_| false)),
            _ => (vec![], vec![field(name, old, new, false)]),
        },
    };
    SectionDiff {
        name: name.to_string(),
        tag,
        change: change_of(old, new),
        rows,
        fields,
    }
}

/// The key of a row: its label kind for `[[labels]]`, and its id.
type RowKey = (Option<String>, String);

/// The rows of an id-keyed section by key, an absent section as none:
/// an array of tables that each hold a unique id, or the named profiles.
fn keyed<'a>(
    section: &str,
    value: Option<&'a Value>,
) -> Option<BTreeMap<RowKey, &'a Map<String, Value>>> {
    let mut index = BTreeMap::new();
    match value {
        None => {}
        Some(Value::Array(items)) => {
            for item in items {
                let row = item.as_table()?;
                let id = row.get("id")?.as_str()?.to_string();
                let kind = if section == EntityClass::Labels.toml_key() {
                    Some(row.get("kind")?.as_str()?.to_string())
                } else {
                    None
                };
                index.insert((kind, id), row);
            }
            if index.len() != items.len() {
                return None;
            }
        }
        Some(Value::Table(map)) if section == EntityClass::Profiles.toml_key() => {
            for (id, row) in map {
                index.insert((None, id.clone()), row.as_table()?);
            }
        }
        Some(_) => return None,
    }
    Some(index)
}

fn row_diffs(
    section: &str,
    old: &BTreeMap<RowKey, &Map<String, Value>>,
    new: &BTreeMap<RowKey, &Map<String, Value>>,
) -> Vec<RowDiff> {
    let empty = Map::new();
    let devices = section == EntityClass::Devices.toml_key();
    let labels = section == EntityClass::Labels.toml_key();
    let keys: BTreeSet<_> = old.keys().chain(new.keys()).collect();
    let mut rows: Vec<_> = keys
        .into_iter()
        .filter_map(|key| {
            let (before, after) = (old.get(key).copied(), new.get(key).copied());
            if before == after {
                return None;
            }
            let (kind, id) = key.clone();
            let owner_label = labels && kind.as_deref() == Some(LabelKind::Owner.as_str());
            Some(if owner_label {
                RowDiff {
                    kind,
                    id: None,
                    change: Change::Changed,
                    fields: vec![],
                }
            } else {
                RowDiff {
                    kind,
                    id: Some(id),
                    change: change_of(before, after),
                    fields: field_diffs(
                        before.unwrap_or(&empty),
                        after.unwrap_or(&empty),
                        |name| devices && matches!(name, "owner" | "notes"),
                    ),
                }
            })
        })
        .collect();
    // The owner labels sort together and show as one masked row.
    rows.dedup();
    rows
}

fn field_diffs(
    old: &Map<String, Value>,
    new: &Map<String, Value>,
    masked: impl Fn(&str) -> bool,
) -> Vec<FieldDiff> {
    changed(old, new)
        .into_iter()
        .map(|(name, before, after)| field(name, before, after, masked(name)))
        .collect()
}

/// The keys whose values a diff never shows, in any section.
const SECRET_KEYS: [&str; 2] = ["token_hash", "credentials"];

/// Whether `value` holds a key of [`SECRET_KEYS`] at any depth.
fn holds_secret(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Table(map)) => map
            .iter()
            .any(|(key, value)| SECRET_KEYS.contains(&key.as_str()) || holds_secret(Some(value))),
        Some(Value::Array(items)) => items.iter().any(|item| holds_secret(Some(item))),
        _ => false,
    }
}

fn field(name: &str, before: Option<&Value>, after: Option<&Value>, masked: bool) -> FieldDiff {
    let secret = SECRET_KEYS.contains(&name) || holds_secret(before) || holds_secret(after);
    FieldDiff {
        name: name.to_string(),
        shown: if masked || secret {
            Shown::Changed
        } else {
            Shown::Values {
                before: before.map(Value::to_string),
                after: after.map(Value::to_string),
            }
        },
    }
}

/// The diff of the pack `path` from `before` to `after`, None for a
/// missing file: the rule lines only one side holds, as the rows of one
/// `rules` section. None when no rule line changed.
// shortcut: every changed rule line is listed, so a large pack gives a
// large diff; cap the rows with a count of the rest when the approval view
// gets a byte budget.
pub fn pack_diff(path: &str, before: Option<&str>, after: Option<&str>) -> Option<MemberDiff> {
    let (old, new) = (
        pack_rules(before.unwrap_or("")),
        pack_rules(after.unwrap_or("")),
    );
    let row = |line: &&str, change| RowDiff {
        kind: None,
        id: Some((*line).to_string()),
        change,
        fields: vec![],
    };
    let rows: Vec<_> = old
        .difference(&new)
        .map(|line| row(line, Change::Removed))
        .chain(new.difference(&old).map(|line| row(line, Change::Added)))
        .collect();
    let change = change_of(before, after);
    if change == Change::Changed && rows.is_empty() {
        return None;
    }
    let sections = (!rows.is_empty()).then(|| SectionDiff {
        name: "rules".into(),
        tag: None,
        change,
        rows,
        fields: vec![],
    });
    Some(MemberDiff {
        path: path.to_string(),
        change,
        sections: sections.into_iter().collect(),
    })
}

/// The text of one pack line, without its line ending.
pub(super) fn pack_line(raw: &str) -> &str {
    let line = raw.strip_suffix('\n').unwrap_or(raw);
    line.strip_suffix('\r').unwrap_or(line)
}

/// The lines of a pack that are not blank.
pub(super) fn pack_rules(text: &str) -> BTreeSet<&str> {
    let lines = text.split_inclusive('\n').map(pack_line);
    lines.filter(|line| !line.trim().is_empty()).collect()
}

/// The keys whose values differ, with both values, in key order.
fn changed<'a>(
    old: &'a Map<String, Value>,
    new: &'a Map<String, Value>,
) -> Vec<(&'a str, Option<&'a Value>, Option<&'a Value>)> {
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    keys.into_iter()
        .map(|key| (key.as_str(), old.get(key), new.get(key)))
        .filter(|(_, before, after)| before != after)
        .collect()
}

/// A table, an absent value as `empty`; None for any other value.
fn table_or<'a>(
    value: Option<&'a Value>,
    empty: &'a Map<String, Value>,
) -> Option<&'a Map<String, Value>> {
    value.map_or(Some(empty), Value::as_table)
}

fn change_of<T>(before: Option<T>, after: Option<T>) -> Change {
    match (before, after) {
        (None, _) => Change::Added,
        (_, None) => Change::Removed,
        _ => Change::Changed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> Value {
        toml::from_str(text).unwrap()
    }

    fn diff(before: &str, after: &str) -> MemberDiff {
        member_diff("config.toml", Some(&doc(before)), Some(&doc(after))).unwrap()
    }

    fn section_of<'a>(diff: &'a MemberDiff, name: &str) -> &'a SectionDiff {
        diff.sections.iter().find(|s| s.name == name).unwrap()
    }

    fn shown(name: &str, before: Option<&str>, after: Option<&str>) -> FieldDiff {
        FieldDiff {
            name: name.into(),
            shown: Shown::Values {
                before: before.map(str::to_string),
                after: after.map(str::to_string),
            },
        }
    }

    fn masked(name: &str) -> FieldDiff {
        FieldDiff {
            name: name.into(),
            shown: Shown::Changed,
        }
    }

    fn masks_owner_and_notes(row: &RowDiff) -> bool {
        row.fields.contains(&masked("owner")) && row.fields.contains(&masked("notes"))
    }

    /// Fails when the serialized diffs hold any of `secrets`.
    fn assert_no_values(diffs: &[MemberDiff], secrets: &[&str]) {
        let json = serde_json::to_string(diffs).unwrap();
        for secret in secrets {
            assert!(!json.contains(secret), "{secret} leaked into {json}");
        }
    }

    #[test]
    fn diff_tags_api_and_security() {
        let diff = diff(
            "schema_version = 5\n[api]\nenabled = false\n\
             [upstream]\nservers = [\"192.0.2.1:53\"]\n",
            "schema_version = 5\n[api]\nenabled = true\n[security]\nenabled = true\n\
             [upstream]\nservers = [\"192.0.2.2:53\"]\n",
        );
        let tags: Vec<_> = diff
            .sections
            .iter()
            .map(|s| (s.name.as_str(), s.tag))
            .collect();
        assert_eq!(
            tags,
            [
                ("api", Some(SectionTag::Api)),
                ("security", Some(SectionTag::Security)),
                ("upstream", None),
            ]
        );
        let api = section_of(&diff, "api");
        assert_eq!(api.change, Change::Changed);
        assert!(api.rows.is_empty() && api.fields.is_empty());
        let security = section_of(&diff, "security");
        assert_eq!(security.change, Change::Added);
        assert_eq!(security.fields, [shown("enabled", None, Some("true"))]);
        let upstream = section_of(&diff, "upstream");
        assert_eq!(
            upstream.fields,
            [shown(
                "servers",
                Some("[\"192.0.2.1:53\"]"),
                Some("[\"192.0.2.2:53\"]")
            )]
        );
        let same = doc("[security]\nenabled = true\n");
        assert_eq!(member_diff("config.toml", Some(&same), Some(&same)), None);
    }

    #[test]
    fn diff_reports_id_keyed_rows() {
        let diff = diff(
            r#"
[[devices]]
id = "tablet"
display_name = "Tablet"
profile = "kids"
[[devices]]
id = "laptop"
display_name = "Laptop"
[[devices]]
id = "tv"
display_name = "TV"
[profiles.kids]
block_all = false
[profiles.guests]
block_all = false
[[labels]]
id = "personal"
kind = "department"
display_name = "Personal"
[[labels]]
id = "personal"
kind = "device-type"
display_name = "Personal"
"#,
            r#"
[[devices]]
id = "tablet"
display_name = "Tablet"
profile = "guests"
[[devices]]
id = "tv"
display_name = "TV"
[[devices]]
id = "phone"
display_name = "Phone"
[profiles.kids]
block_all = true
[profiles.guests]
block_all = false
[[labels]]
id = "personal"
kind = "department"
display_name = "Personal"
[[labels]]
id = "personal"
kind = "device-type"
display_name = "Private"
"#,
        );
        let devices = section_of(&diff, "devices");
        assert!(devices.fields.is_empty());
        // The tv row moved but did not change.
        let rows: Vec<_> = devices
            .rows
            .iter()
            .map(|row| (row.id.as_deref(), row.change))
            .collect();
        assert_eq!(
            rows,
            [
                (Some("laptop"), Change::Removed),
                (Some("phone"), Change::Added),
                (Some("tablet"), Change::Changed),
            ]
        );
        assert_eq!(
            devices.rows[1].fields,
            [
                shown("display_name", None, Some("\"Phone\"")),
                shown("id", None, Some("\"phone\"")),
            ]
        );
        assert_eq!(
            devices.rows[2].fields,
            [shown("profile", Some("\"kids\""), Some("\"guests\""))]
        );
        let profiles = section_of(&diff, "profiles");
        assert_eq!(
            profiles.rows,
            [RowDiff {
                kind: None,
                id: Some("kids".into()),
                change: Change::Changed,
                fields: vec![shown("block_all", Some("false"), Some("true"))],
            }]
        );
        let labels = section_of(&diff, "labels");
        assert_eq!(
            labels.rows,
            [RowDiff {
                kind: Some("device-type".into()),
                id: Some("personal".into()),
                change: Change::Changed,
                fields: vec![shown(
                    "display_name",
                    Some("\"Personal\""),
                    Some("\"Private\"")
                )],
            }]
        );
    }

    #[test]
    fn diff_never_carries_api_or_tier3_values() {
        let diff = diff(
            r#"
[api]
enabled = true
token_hash = "hash-admin-old"
[[api.credentials]]
id = "cred-old"
token_hash = "hash-cred-old"
[[devices]]
id = "tablet"
display_name = "Tablet"
owner = "owner-old"
notes = "note-old"
[[devices]]
id = "laptop"
display_name = "Laptop"
owner = "owner-gone"
notes = "note-gone"
[[labels]]
id = "owner-label-old"
kind = "owner"
display_name = "Owner Label Old"
[[labels]]
id = "kids"
kind = "department"
display_name = "Kids"
"#,
            r#"
[api]
enabled = true
token_hash = "hash-admin-new"
[[api.credentials]]
id = "cred-new"
token_hash = "hash-cred-new"
[[devices]]
id = "tablet"
display_name = "Tablet"
owner = "owner-new"
notes = "note-new"
[[devices]]
id = "phone"
display_name = "Phone"
owner = "owner-added"
notes = "note-added"
[[labels]]
id = "owner-label-new"
kind = "owner"
display_name = "Owner Label New"
[[labels]]
id = "kids"
kind = "department"
display_name = "Kids"
"#,
        );
        let api = section_of(&diff, "api");
        assert_eq!(
            (api.tag, api.change),
            (Some(SectionTag::Api), Change::Changed)
        );
        assert!(api.rows.is_empty() && api.fields.is_empty());
        let devices = section_of(&diff, "devices");
        let laptop = &devices.rows[0];
        assert_eq!(laptop.change, Change::Removed);
        assert!(masks_owner_and_notes(laptop));
        let phone = &devices.rows[1];
        assert_eq!(phone.change, Change::Added);
        assert!(phone
            .fields
            .contains(&shown("display_name", None, Some("\"Phone\""))));
        assert!(masks_owner_and_notes(phone));
        assert_eq!(devices.rows[2].fields, [masked("notes"), masked("owner")]);
        // Both owner labels show as one row, with no id and no field.
        assert_eq!(
            section_of(&diff, "labels").rows,
            [RowDiff {
                kind: Some("owner".into()),
                id: None,
                change: Change::Changed,
                fields: vec![],
            }]
        );
        assert_no_values(
            &[diff],
            &[
                "token_hash",
                "credentials",
                "hash-",
                "cred-",
                "owner-",
                "note-",
                "Owner Label",
            ],
        );
    }

    #[test]
    fn restore_diff_masks_api_and_tier3_values() {
        let device = doc(
            "[api]\ntoken_hash = \"hash-admin\"\n[[devices]]\nid = \"tablet\"\n\
             display_name = \"Tablet\"\nowner = \"owner-a\"\nnotes = \"note-a\"\n",
        );
        // A restore re-creates or drops whole member files.
        let created = member_diff("devices.d/tablet.toml", None, Some(&device)).unwrap();
        let dropped = member_diff("devices.d/tablet.toml", Some(&device), None).unwrap();
        for (diff, change) in [(&created, Change::Added), (&dropped, Change::Removed)] {
            assert_eq!(diff.change, change);
            let api = section_of(diff, "api");
            assert_eq!((api.change, api.fields.len()), (change, 0));
            let row = &section_of(diff, "devices").rows[0];
            assert_eq!((row.id.as_deref(), row.change), (Some("tablet"), change));
            assert!(masks_owner_and_notes(row));
        }
        // Rows the diff cannot key show only as a changed section.
        let unkeyed = diff(
            "[[devices]]\ndisplay_name = \"Tablet\"\nowner = \"owner-b\"\n\
             [[labels]]\nid = \"owner-label-b\"\ndisplay_name = \"B\"\n",
            "[[devices]]\nid = \"tablet\"\ndisplay_name = \"Tablet\"\nnotes = \"note-b\"\n\
             [[devices]]\nid = \"tablet\"\ndisplay_name = \"Tablet\"\nnotes = \"note-c\"\n\
             [[labels]]\nid = \"owner-label-c\"\nkind = \"owner\"\ndisplay_name = \"C\"\n",
        );
        assert_eq!(section_of(&unkeyed, "devices").fields, [masked("devices")]);
        assert_eq!(section_of(&unkeyed, "labels").fields, [masked("labels")]);
        let shaped = diff(
            "[devices.tablet]\nowner = \"owner-d\"\n",
            "[devices.tablet]\nowner = \"owner-e\"\n",
        );
        assert_eq!(section_of(&shaped, "devices").fields, [masked("devices")]);
        assert_no_values(
            &[created, dropped, unkeyed, shaped],
            &["hash-", "owner-", "note-"],
        );
    }

    #[test]
    fn diff_masks_token_hashes_and_credentials_in_any_section() {
        let diff = diff(
            "[cluster]\nenabled = true\ntoken_hash = \"hash-cluster-old\"\n\
             [upstream]\nauth = { token_hash = \"hash-nested-old\" }\n\
             credentials = [\"hash-list-old\"]\n",
            "[cluster]\nenabled = false\ntoken_hash = \"hash-cluster-new\"\n\
             [upstream]\nauth = { token_hash = \"hash-nested-new\" }\n\
             credentials = [\"hash-list-new\"]\n",
        );
        assert_eq!(
            section_of(&diff, "cluster").fields,
            [
                shown("enabled", Some("true"), Some("false")),
                masked("token_hash")
            ]
        );
        assert_eq!(
            section_of(&diff, "upstream").fields,
            [masked("auth"), masked("credentials")]
        );
        assert_no_values(&[diff], &["hash-"]);
    }

    #[test]
    fn pack_diff_lists_changed_rule_lines() {
        let diff = pack_diff(
            "packs/local.txt",
            Some("||a.example^\n# note\n\n||c.example^\n"),
            Some("# note\n||c.example^\n||b.example^\r\n"),
        )
        .unwrap();
        assert_eq!(
            (diff.path.as_str(), diff.change),
            ("packs/local.txt", Change::Changed)
        );
        let rules = section_of(&diff, "rules");
        let rows: Vec<_> = rules
            .rows
            .iter()
            .map(|row| (row.id.as_deref(), row.change))
            .collect();
        assert_eq!(
            rows,
            [
                (Some("||a.example^"), Change::Removed),
                (Some("||b.example^"), Change::Added),
            ]
        );
        // Blank lines and order are not rules.
        let moved = pack_diff("p", Some("a\nb\n"), Some("b\n\na\n"));
        assert_eq!(moved, None);
        let created = pack_diff("p", None, Some("")).unwrap();
        assert_eq!((created.change, created.sections.len()), (Change::Added, 0));
        let dropped = pack_diff("p", Some("a\n"), None).unwrap();
        assert_eq!(dropped.change, Change::Removed);
        assert_eq!(
            section_of(&dropped, "rules").rows[0].change,
            Change::Removed
        );
    }
}
