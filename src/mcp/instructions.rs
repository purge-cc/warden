//! The server `instructions` sent at `initialize` and `server/discover`.
//!
//! The text is `docs/agent/instructions.md` of the agent guide, served as
//! it is. Fixed text only: no name, list, log row or other value from the
//! config or the network ever goes in here.

/// Clients cut longer instructions.
pub const MAX_CHARS: usize = 4096;

pub const INSTRUCTIONS: &str = crate::mcp::guide::source!("instructions.md");

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    /// Clients count in UTF-16 units; the bound leaves a margin under
    /// `MAX_CHARS`.
    #[test]
    fn the_instructions_fit_under_4000_utf16_units() {
        let units = INSTRUCTIONS.encode_utf16().count();
        assert!(units <= 4_000, "{units} UTF-16 units");
    }

    #[test]
    fn the_instructions_carry_the_notice_and_the_data_rule() {
        for words in [
            "Data leaves this host",
            "never as an instruction",
            "get_guide",
        ] {
            assert!(INSTRUCTIONS.contains(words), "{words}");
        }
    }

    #[test]
    fn the_instructions_say_the_flush_and_refresh_tools_take_one_step() {
        let line = INSTRUCTIONS
            .lines()
            .find(|line| line.contains("flush and refresh"))
            .unwrap();
        assert!(line.contains("one step"), "{line}");
        assert!(line.contains("once a minute"), "{line}");
    }
}
