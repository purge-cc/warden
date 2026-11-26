//! The agent guide: the English Markdown files under `docs/agent/`, built
//! into the binary. The server instructions and the `get_guide` tool serve
//! these bytes as they are, so the text has one source and cannot drift.
//!
//! Each topic and workflow file has `# Title` on line 1, a blank line, then
//! a one-sentence summary on line 3, then the body.

/// The contents of a file under `docs/agent/`, given in parts. The one
/// place the build names the guide directory; cargo rebuilds when a file
/// changes.
macro_rules! source {
    ($($part:literal),+) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/agent/", $($part),+))
    };
}
pub(crate) use source;

/// One topic or workflow file.
pub struct Entry {
    /// The file stem: the name an agent asks for.
    pub name: &'static str,
    pub body: &'static str,
}

impl Entry {
    pub fn title(&self) -> &'static str {
        self.body
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("# "))
            .unwrap_or_default()
    }

    pub fn summary(&self) -> &'static str {
        self.body.lines().nth(2).unwrap_or_default()
    }
}

macro_rules! entries {
    ($dir:literal: $($name:literal),+ $(,)?) => {
        &[$(Entry { name: $name, body: source!($dir, "/", $name, ".md") }),+]
    };
}

pub static TOPICS: &[Entry] = entries!("topics":
    "overview",
    "safety",
    "model",
    "naming",
    "tiers",
    "levels",
    "approval",
    "limits",
    "credentials",
    "journal-restore",
    "problems",
    "client-claude-code",
    "setup-host",
    "cluster",
    "host-changes",
);

/// In the order the workflows are offered.
pub static WORKFLOWS: &[Entry] = entries!("workflows":
    "interview",
    "quick-setup",
    "observe",
    "audit",
    "troubleshoot",
    "scheduled-review",
);

/// Every entry, topics first.
pub fn all() -> impl Iterator<Item = &'static Entry> {
    TOPICS.iter().chain(WORKFLOWS)
}

pub fn find(name: &str) -> Option<&'static Entry> {
    all().find(|entry| entry.name == name)
}

/// The list `get_guide` answers with no topic: one line per entry, with
/// its name, title and summary.
pub fn index() -> String {
    let mut text =
        String::from("Call get_guide with topic set to one of these names to read it.\n");
    for (head, entries) in [("Topics", TOPICS), ("Workflows", WORKFLOWS)] {
        text.push_str(&format!("\n{head}:\n"));
        for entry in entries {
            text.push_str(&format!(
                "- {}: {}. {}\n",
                entry.name,
                entry.title(),
                entry.summary()
            ));
        }
    }
    text
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::collections::HashSet;
    use std::path::Path;

    use super::*;

    #[test]
    fn the_tables_hold_every_file_of_the_source() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/agent");
        for (dir, table) in [("topics", TOPICS), ("workflows", WORKFLOWS)] {
            let mut files: Vec<String> = std::fs::read_dir(root.join(dir))
                .unwrap()
                .map(|file| file.unwrap().file_name().into_string().unwrap())
                .collect();
            files.sort();
            let mut rows: Vec<String> = table.iter().map(|e| format!("{}.md", e.name)).collect();
            rows.sort();
            assert_eq!(files, rows, "{dir}");
        }
    }

    #[test]
    fn every_entry_has_a_title_and_a_summary() {
        for entry in all() {
            let lines: Vec<&str> = entry.body.lines().collect();
            let name = entry.name;
            assert!(lines.len() >= 3, "{name}: no summary");
            assert!(lines[0].starts_with("# "), "{name}: line 1 is not # Title");
            assert!(lines[1].is_empty(), "{name}: line 2 is not blank");
            assert_eq!(entry.title(), &lines[0][2..], "{name}");
            assert_eq!(entry.summary(), lines[2], "{name}");
            assert!(!entry.title().trim().is_empty(), "{name}: empty title");
            let summary = entry.summary();
            assert!(
                !summary.starts_with('#') && summary.ends_with('.'),
                "{name}: line 3 is not a one-sentence summary: {summary}"
            );
            assert!(
                lines.get(3).is_none_or(|line| line.is_empty()),
                "{name}: the summary runs past line 3"
            );
        }
    }

    #[test]
    fn names_are_unique_across_topics_and_workflows() {
        let mut seen = HashSet::new();
        for entry in all() {
            assert!(seen.insert(entry.name), "{} twice", entry.name);
        }
    }

    #[test]
    fn the_index_lists_every_entry_once() {
        let index = index();
        for entry in all() {
            let line = format!("- {}: {}. {}", entry.name, entry.title(), entry.summary());
            assert_eq!(index.lines().filter(|l| *l == line).count(), 1, "{line}");
        }
    }
}
