//! Reading pack files.
//!
//! Nothing here writes. Edits go through
//! [`crate::operator_rules::OperatorRulesService`], which commits them in a
//! policy transaction with a journal and recovery.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use compact_str::CompactString;

use super::grammar::{parse_pack_line, PackLine};

/// One pack file, parsed.
///
/// `skipped` is part of the value, not only a log line: a rule that fails to
/// parse stops filtering silently, and a list that has lost fifty of them
/// must not look identical to an intact one on every surface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledCustomList {
    pub allow: Vec<CompactString>,
    pub deny: Vec<CompactString>,
    pub skipped: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum PackReadError {
    #[error("custom list file {path} does not exist")]
    Missing { path: PathBuf },
    #[error("custom list file {path} cannot be read (permission denied)")]
    Permission { path: PathBuf },
    #[error("custom list file {path} is {size} bytes, over the {cap}-byte limit")]
    TooLarge { path: PathBuf, size: u64, cap: u64 },
    #[error("custom list bodies would occupy {size} bytes, over the {cap}-byte aggregate limit")]
    AggregateTooLarge { path: PathBuf, size: u64, cap: u64 },
    #[error("custom list declaration {path} exceeds the {cap}-member limit ({count} declared)")]
    TooManyMembers {
        path: PathBuf,
        count: usize,
        cap: usize,
    },
    #[error("custom list file {path} is not valid UTF-8")]
    NotUtf8 { path: PathBuf },
    #[error("custom list file {path} is a symlink; refusing to follow it")]
    Symlink { path: PathBuf },
    #[error("custom list file {path} has multiple hard links; refusing to read it")]
    HardLink { path: PathBuf },
    #[error("custom list file {path} could not be read: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl PackReadError {
    /// The operator-facing remedy. A daemon that refuses to start has to say
    /// what to run, not only what it found.
    pub fn remedy(&self) -> &'static str {
        match self {
            Self::Missing { .. } => {
                "restore the file, or drop the [[custom_lists]] entry that names it"
            }
            Self::Permission { .. } => {
                "make the file readable by the warden user, or drop the entry that names it"
            }
            Self::TooLarge { .. } => "split the file, or raise [custom_list_limits] max_file_bytes",
            Self::AggregateTooLarge { .. } => {
                "split or remove custom list bodies until their total is within the hard aggregate limit"
            }
            Self::TooManyMembers { .. } => {
                "remove custom list declarations until their count is within the hard member limit"
            }
            Self::Symlink { .. } => {
                "replace the symlink with a plain single-link file, or drop the entry that names it"
            }
            Self::HardLink { .. } => {
                "replace the hard link with a plain single-link file, or drop the entry that names it"
            }
            Self::NotUtf8 { .. } | Self::Io { .. } => {
                "repair the file, or drop the [[custom_lists]] entry that names it"
            }
        }
    }
}

/// Read one descriptor-pinned pack after admitting its actual body size to a
/// running aggregate budget. The aggregate check occurs before UTF-8 decoding
/// or rule parsing, and the bounded read repeats the check if the inode grows.
///
/// An unreadable **file** is an error; an unparseable **line** is skipped and
/// counted. Treating an unreadable file as empty would drop its allow rules
/// and its deny rules together — the allows fail loudly, the denies fail
/// silently, and a daemon serving a silently degraded policy is worse than
/// one that refuses to start. Discarding two hundred good lines because one
/// has a typo is the same fail-open with the sign reversed.
pub(crate) fn read_pack_from_file_with_budget(
    file: std::fs::File,
    path: &Path,
    max_bytes: u64,
    total_before: u64,
    total_cap: u64,
) -> Result<(CompiledCustomList, u64), PackReadError> {
    let (text, bytes) =
        read_pack_text_from_file_with_budget(file, path, max_bytes, total_before, total_cap)?;
    Ok((parse_text(&text, path), bytes))
}

/// Admit an overlay body to the same running aggregate budget as a pack file.
/// Overlay bytes are already owned by the transaction, but are not decoded or
/// compiled until both the per-file and aggregate ceilings admit them.
pub(crate) fn read_pack_from_bytes_with_budget(
    bytes: &[u8],
    path: &Path,
    max_bytes: u64,
    total_before: u64,
    total_cap: u64,
) -> Result<(CompiledCustomList, u64), PackReadError> {
    let (text, len) =
        read_pack_text_from_bytes_with_budget(bytes, path, max_bytes, total_before, total_cap)?;
    Ok((parse_text(text, path), len))
}

pub(crate) fn read_pack_text_from_bytes_with_budget<'a>(
    bytes: &'a [u8],
    path: &Path,
    max_bytes: u64,
    total_before: u64,
    total_cap: u64,
) -> Result<(&'a str, u64), PackReadError> {
    let len = bytes.len() as u64;
    admit_pack_bytes(path, len, max_bytes, total_before, total_cap)?;
    let text = std::str::from_utf8(bytes).map_err(|_| PackReadError::NotUtf8 {
        path: path.to_path_buf(),
    })?;
    Ok((text, len))
}

fn parse_text(text: &str, path: &Path) -> CompiledCustomList {
    let mut out = CompiledCustomList::default();
    for (n, line) in text.lines().enumerate() {
        match parse_pack_line(line) {
            Ok(PackLine::Blank) => {}
            Ok(PackLine::Allow(d)) => out.allow.push(d),
            Ok(PackLine::Deny(d)) => out.deny.push(d),
            Err(e) => {
                out.skipped += 1;
                tracing::warn!(
                    file = %path.display(),
                    line = n + 1,
                    error = %e,
                    "custom list rule skipped — it enforces nothing"
                );
            }
        }
    }
    out
}

pub(crate) fn read_pack_text_from_file_with_budget(
    mut file: std::fs::File,
    path: &Path,
    max_bytes: u64,
    total_before: u64,
    total_cap: u64,
) -> Result<(String, u64), PackReadError> {
    let meta = file.metadata().map_err(|e| classify(path, e))?;
    validate_pack_metadata(&meta, path)?;
    admit_pack_bytes(path, meta.len(), max_bytes, total_before, total_cap)?;

    let remaining = total_cap.saturating_sub(total_before);
    let read_cap = max_bytes.min(remaining);
    let mut bytes = Vec::new();
    (&mut file)
        .take(read_cap)
        .read_to_end(&mut bytes)
        .map_err(|e| classify(path, e))?;
    let mut extra = [0_u8; 1];
    if file.read(&mut extra).map_err(|e| classify(path, e))? != 0 {
        if max_bytes < remaining {
            return Err(PackReadError::TooLarge {
                path: path.to_path_buf(),
                size: max_bytes.saturating_add(1),
                cap: max_bytes,
            });
        }
        return Err(PackReadError::AggregateTooLarge {
            path: path.to_path_buf(),
            size: total_before.saturating_add(read_cap).saturating_add(1),
            cap: total_cap,
        });
    }
    let bytes_read = bytes.len() as u64;
    let text = String::from_utf8(bytes).map_err(|_| PackReadError::NotUtf8 {
        path: path.to_path_buf(),
    })?;
    Ok((text, bytes_read))
}

fn validate_pack_metadata(meta: &std::fs::Metadata, path: &Path) -> Result<(), PackReadError> {
    if !meta.is_file() {
        return Err(PackReadError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"),
        });
    }
    if meta.nlink() != 1 {
        return Err(PackReadError::HardLink {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn admit_pack_bytes(
    path: &Path,
    size: u64,
    max_bytes: u64,
    total_before: u64,
    total_cap: u64,
) -> Result<(), PackReadError> {
    if size > max_bytes {
        return Err(PackReadError::TooLarge {
            path: path.to_path_buf(),
            size,
            cap: max_bytes,
        });
    }
    if size > total_cap.saturating_sub(total_before) {
        return Err(PackReadError::AggregateTooLarge {
            path: path.to_path_buf(),
            size: total_before.saturating_add(size),
            cap: total_cap,
        });
    }
    Ok(())
}

pub(crate) fn classify(path: &Path, e: std::io::Error) -> PackReadError {
    if e.raw_os_error() == Some(libc::ELOOP) {
        return PackReadError::Symlink {
            path: path.to_path_buf(),
        };
    }
    match e.kind() {
        std::io::ErrorKind::NotFound => PackReadError::Missing {
            path: path.to_path_buf(),
        },
        std::io::ErrorKind::PermissionDenied => PackReadError::Permission {
            path: path.to_path_buf(),
        },
        _ => PackReadError::Io {
            path: path.to_path_buf(),
            source: e,
        },
    }
}
