//! The policy tree a plan edits in memory. Each TOML member is parsed once
//! and rendered once; a member the plan leaves unchanged keeps its bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::config::policy_revision::{
    PolicyMemberKind as Kind, PolicyMemberState, PolicyRevisionInventory as Inventory,
    PolicyRevisionMember as Member, PolicyRevisionSnapshot,
};
use crate::operator_rules::{ErrorCode, OperatorRulesError as Error};

/// The TOML members of one snapshot, by relative path.
pub(crate) struct Workspace<'a> {
    /// The documents the plan edits.
    pub(crate) docs: BTreeMap<PathBuf, (Kind, toml::Value)>,
    master: PathBuf,
    before: BTreeMap<PathBuf, (Kind, toml::Value)>,
    original: BTreeMap<PathBuf, &'a [u8]>,
}

impl<'a> Workspace<'a> {
    /// Parses every present member of `snapshot`. Returns the tree and the
    /// pack texts by list id; both borrow the snapshot bytes.
    pub(crate) fn open(
        snapshot: &'a PolicyRevisionSnapshot,
    ) -> Result<(Self, BTreeMap<String, &'a str>), Error> {
        let mut docs = BTreeMap::new();
        let mut packs = BTreeMap::new();
        let mut original = BTreeMap::new();
        let mut master = PathBuf::new();
        for member in snapshot.inventory().members() {
            let PolicyMemberState::Present(bytes) = member.state() else {
                continue;
            };
            original.insert(member.path().to_path_buf(), bytes.as_slice());
            let text = std::str::from_utf8(bytes).map_err(Error::storage)?;
            if member.kind() == Kind::Pack {
                let id = member
                    .path()
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| Error::new(ErrorCode::UnsafePath, "invalid pack path"))?;
                packs.insert(id.to_string(), text);
            } else {
                if member.kind() == Kind::Master {
                    master = member.path().to_path_buf();
                }
                docs.insert(
                    member.path().to_path_buf(),
                    (member.kind(), toml::from_str(text).map_err(Error::storage)?),
                );
            }
        }
        let before = docs.clone();
        Ok((
            Self {
                docs,
                master,
                before,
                original,
            },
            packs,
        ))
    }

    pub(crate) fn master(&self) -> &Path {
        &self.master
    }

    /// The documents as the snapshot holds them.
    pub(crate) fn before(&self) -> &BTreeMap<PathBuf, (Kind, toml::Value)> {
        &self.before
    }

    /// The snapshot bytes of any member, packs included.
    pub(crate) fn original(&self, path: &Path) -> Option<&[u8]> {
        self.original.get(path).copied()
    }

    /// Renders every document; one equal to its snapshot value keeps its bytes.
    pub(crate) fn render(&self) -> Result<Vec<Member>, Error> {
        let mut members = vec![];
        for (path, (kind, value)) in &self.docs {
            let bytes = if self.before.get(path).is_some_and(|(_, old)| old == value) {
                self.original[path].to_vec()
            } else {
                crate::config::toml_write::render_preserving(
                    std::str::from_utf8(self.original(path).unwrap_or_default())
                        .map_err(Error::storage)?,
                    value,
                )
                .map_err(Error::storage)?
                .into_bytes()
            };
            members.push(Member::present(*kind, path.clone(), bytes).map_err(Error::storage)?);
        }
        Ok(members)
    }

    /// The members of `inventory` whose bytes differ from the snapshot, and
    /// the snapshot members it no longer holds.
    pub(crate) fn touched(&self, inventory: &Inventory) -> BTreeSet<String> {
        let mut touched = BTreeSet::new();
        for member in inventory.members() {
            if let PolicyMemberState::Present(bytes) = member.state() {
                if self.original(member.path()) != Some(bytes.as_slice()) {
                    touched.insert(member.path().display().to_string());
                }
            }
        }
        for path in self.original.keys() {
            if !inventory
                .members()
                .iter()
                .any(|member| member.path() == path)
            {
                touched.insert(path.display().to_string());
            }
        }
        touched
    }
}
