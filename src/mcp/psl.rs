//! The public-suffix and regex test for a rule an agent adds. A regex, or
//! a rule that names no registrable domain (`||com^`, `||co.za^`), reaches
//! a whole namespace at once, so it waits for the operator. The same list
//! tells a public host name from a local one in a list URL an agent names.
//!
//! The Public Suffix List is embedded and parsed once, on first use or when
//! [`warm_up`] runs. A lookup never fails: a name it cannot read is not
//! registrable.

use std::collections::HashSet;
use std::sync::OnceLock;

use crate::filter::operator_rules::{parse_rule_ast, OperatorPattern};

/// Publication date of the embedded list. `scripts/update_psl.sh` updates
/// it with the data file.
pub const PSL_DATE: &str = "2026-10-22";

/// The Public Suffix List, ICANN and private sections (MPL-2.0).
const PSL_DATA: &str = include_str!("data/public_suffix_list.dat");

static LIST: OnceLock<SuffixList> = OnceLock::new();

/// What the test found in one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleCheck {
    /// The rule keeps a registrable domain.
    Keeps,
    Regex,
    NoRegistrableDomain,
    Unparseable,
}

/// The rule for a rule the classifier cannot read.
pub(crate) const UNPARSEABLE: &str = "a rule the classifier cannot read needs the operator";

impl RuleCheck {
    /// Why the rule needs the operator; `None` when it keeps a registrable
    /// domain.
    pub(crate) fn blocker(self) -> Option<&'static str> {
        match self {
            Self::Keeps => None,
            Self::Regex => Some("a regex rule"),
            Self::NoRegistrableDomain => Some("a rule with no registrable domain"),
            Self::Unparseable => Some(UNPARSEABLE),
        }
    }
}

/// Parses the embedded list now, so the first plan does not pay for it.
pub fn warm_up() {
    list();
}

/// Tests one rule in the grammar of a Custom List body.
pub(crate) fn check_rule(rule: &str) -> RuleCheck {
    classify(rule).0
}

/// The operator's warning for `rule` of custom list `list` when the rule
/// names no registrable domain; `None` for any other rule.
pub(crate) fn suffix_warning(list: &str, rule: &str) -> Option<String> {
    let (RuleCheck::NoRegistrableDomain, Some(name)) = classify(rule) else {
        return None;
    };
    Some(format!(
        "custom list {list}: rule {} names {name}, which has no registrable domain under \
         the Public Suffix List, so it matches every site under {name}. The rule still applies.",
        rule.trim()
    ))
}

/// The test of [`check_rule`], with the ASCII name it tested.
fn classify(rule: &str) -> (RuleCheck, Option<String>) {
    let Ok(ast) = parse_rule_ast(rule) else {
        return (RuleCheck::Unparseable, None);
    };
    // The parser has already dropped `@@`, `||`, `^`, the modifiers and one
    // leading `*.`, and refused a trailing dot or any other `*`.
    let name = match ast.pattern() {
        OperatorPattern::Regex {
            source: _,
            case_insensitive: _,
        } => return (RuleCheck::Regex, None),
        OperatorPattern::Exact(name) | OperatorPattern::Wildcard(name) => name.as_str(),
    };
    let Ok(ascii) = idna::domain_to_ascii(name) else {
        return (RuleCheck::Unparseable, None);
    };
    let check = if list().has_registrable_domain(&ascii) {
        RuleCheck::Keeps
    } else {
        RuleCheck::NoRegistrableDomain
    };
    (check, Some(ascii))
}

/// Whether `host`, a lower-case ASCII name, is a public host: under a
/// top-level domain a rule of the list names, other than `arpa` and
/// `onion`, with a label left of its public suffix. The lookup alone takes
/// an unlisted last label as the suffix, so it finds `nas.lan` registrable.
pub(crate) fn public_host(host: &str) -> bool {
    let list = list();
    let top = host.rsplit_once('.').map_or(host, |(_, top)| top);
    // `za` and the `*.ck` top-level domains are no rule of their own.
    let under = format!(".{top}");
    let names_top = |rule: &String| rule == top || rule.ends_with(&under);
    host.split('.').all(|label| !label.is_empty())
        // `arpa` names infrastructure and home networks, `onion` Tor services.
        && !["arpa", "onion"].contains(&top)
        && list.rules.iter().chain(&list.wildcards).any(names_top)
        && list.has_registrable_domain(host)
}

fn list() -> &'static SuffixList {
    LIST.get_or_init(|| SuffixList::parse(PSL_DATA))
}

/// The rules of the list, each in its ASCII form.
struct SuffixList {
    rules: HashSet<String>,
    /// `*.ck` is held as `ck`.
    wildcards: HashSet<String>,
    /// `!www.ck` is held as `www.ck`.
    exceptions: HashSet<String>,
}

impl SuffixList {
    fn parse(data: &str) -> Self {
        let mut list = Self {
            rules: HashSet::new(),
            wildcards: HashSet::new(),
            exceptions: HashSet::new(),
        };
        for line in data.lines() {
            // A rule is the first word of its line.
            let Some(rule) = line.split_whitespace().next() else {
                continue;
            };
            if rule.starts_with("//") {
                continue;
            }
            let (set, name) = if let Some(name) = rule.strip_prefix('!') {
                (&mut list.exceptions, name)
            } else if let Some(name) = rule.strip_prefix("*.") {
                (&mut list.wildcards, name)
            } else {
                (&mut list.rules, rule)
            };
            // The list is written in Unicode; names are looked up in ASCII.
            if let Ok(ascii) = idna::domain_to_ascii(name) {
                set.insert(ascii);
            }
        }
        list
    }

    /// Whether `domain`, lower-case ASCII, has a label left of its public
    /// suffix.
    fn has_registrable_domain(&self, domain: &str) -> bool {
        domain.split('.').count() > self.suffix_labels(domain)
    }

    /// The labels in the public suffix of `domain`, by the list's own
    /// algorithm: a matching exception wins, else the longest matching
    /// rule, else the last label alone.
    fn suffix_labels(&self, domain: &str) -> usize {
        let mut longest = 1;
        let suffixes = std::iter::successors(Some(domain), |s| parent(s));
        for suffix in suffixes {
            let labels = suffix.split('.').count();
            if self.exceptions.contains(suffix) {
                return labels.saturating_sub(1);
            }
            let wildcard = parent(suffix).is_some_and(|p| self.wildcards.contains(p));
            if wildcard || self.rules.contains(suffix) {
                longest = longest.max(labels);
            }
        }
        longest
    }
}

fn parent(name: &str) -> Option<&str> {
    name.split_once('.').map(|(_, rest)| rest)
}

/// Rules that every warning path tests, with the suffix the warning names.
#[cfg(test)]
pub(crate) const SUFFIX_CASES: [(&str, Option<&str>); 6] = [
    ("||com^", Some("com")),
    ("||co.uk^", Some("co.uk")),
    ("*.co.uk", Some("co.uk")),
    ("||co.za^", Some("co.za")),
    ("||com.ar^", Some("com.ar")),
    ("||example.co.uk^", None),
];

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn rules_that_reach_a_namespace_are_caught() {
        let cases = [
            ("/.*/", RuleCheck::Regex),
            ("@@/.*/", RuleCheck::Regex),
            ("||com^", RuleCheck::NoRegistrableDomain),
            ("||co.za^", RuleCheck::NoRegistrableDomain),
            ("*.co.za^", RuleCheck::NoRegistrableDomain),
            ("@@||com^", RuleCheck::NoRegistrableDomain),
            ("||github.io^", RuleCheck::NoRegistrableDomain),
            ("||xn--p1ai^", RuleCheck::NoRegistrableDomain),
            ("||localhost^", RuleCheck::NoRegistrableDomain),
            ("||com.^", RuleCheck::Unparseable),
            ("||\u{0440}\u{0444}^", RuleCheck::Unparseable),
            ("||a*.com^", RuleCheck::Unparseable),
            ("*.a*.com^", RuleCheck::Unparseable),
            ("||example.com^$third-party", RuleCheck::Unparseable),
            // LDH, but not valid punycode.
            ("||xn--a.com^", RuleCheck::Unparseable),
        ];
        for (rule, want) in cases {
            assert_eq!(check_rule(rule), want, "{rule}");
        }
    }

    #[test]
    fn rules_under_a_registrable_domain_keep_it() {
        for rule in [
            "||example.co.za^",
            "*.example.com^",
            "||example.github.io^",
            "@@||cdn.example.com^",
            "example.com",
            "||Example.COM^$important",
        ] {
            assert_eq!(check_rule(rule), RuleCheck::Keeps, "{rule}");
        }
    }

    #[test]
    fn wildcard_exception_and_unicode_rules_of_the_list_apply() {
        // `*.ck` and `!www.ck`; `公司.cn` is listed in Unicode.
        assert_eq!(check_rule("||foo.ck^"), RuleCheck::NoRegistrableDomain);
        assert_eq!(check_rule("||a.foo.ck^"), RuleCheck::Keeps);
        assert_eq!(check_rule("||www.ck^"), RuleCheck::Keeps);
        assert_eq!(check_rule("||ck^"), RuleCheck::NoRegistrableDomain);
        assert_eq!(
            check_rule("||xn--55qx5d.cn^"),
            RuleCheck::NoRegistrableDomain
        );
        assert_eq!(check_rule("||example.xn--55qx5d.cn^"), RuleCheck::Keeps);
    }

    #[test]
    fn the_lookup_follows_the_list_algorithm() {
        let list = SuffixList::parse(
            "// comment\n\nuk\nco.uk\n*.sch.uk\n!school.sch.uk\nbüro.example  trailing words\n",
        );
        let registrable = |d: &str| list.has_registrable_domain(d);
        assert!(!registrable("uk"));
        assert!(!registrable("co.uk"));
        assert!(registrable("shop.co.uk"));
        assert!(registrable("sch.uk"));
        assert!(!registrable("any.sch.uk"));
        assert!(registrable("x.any.sch.uk"));
        assert!(registrable("school.sch.uk"));
        assert!(!registrable("xn--bro-hoa.example"));
        assert!(registrable("a.xn--bro-hoa.example"));
        // No rule matches: the last label is the suffix.
        assert!(!registrable("internal"));
        assert!(registrable("host.internal"));
    }

    #[test]
    fn public_host_needs_a_listed_top_level_domain() {
        for host in [
            "example.com",
            "lists.example.org",
            "xn--bcher-kva.example.com",
            "www.ck",
            "a.foo.ck",
            "lists.example.co.za",
        ] {
            assert!(public_host(host), "{host}");
        }
        for host in [
            "localhost",
            "nas.lan",
            "printer.local",
            "host.internal",
            "router.home.arpa",
            "1.2.0.192.in-addr.arpa",
            "lists.example.onion",
            "za",
            "co.za",
            "intranet",
            "com",
            "co.uk",
            "foo.ck",
            "example.com.",
            "a..com",
            "",
        ] {
            assert!(!public_host(host), "{host}");
        }
    }

    #[test]
    fn every_rule_of_the_embedded_list_is_read() {
        let lines = PSL_DATA
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .filter(|r| !r.starts_with("//"))
            .count();
        let list = list();
        let read = list.rules.len() + list.wildcards.len() + list.exceptions.len();
        assert!(lines > 9000, "{lines}");
        assert_eq!(read, lines);
    }

    #[test]
    fn hostile_input_is_refused_without_a_panic() {
        let long_label = format!("||{}.com^", "a".repeat(300));
        let long_name = format!("||{}com^", "a.".repeat(200));
        for rule in [
            "",
            "*",
            "..",
            "||^",
            "@@",
            "||*.^",
            "||.com^",
            "||xn--.com^",
            "||xn--a.com^",
            "||xn--zz-.com^",
            "/",
            "//",
            "@@||\u{0}example.com^",
            "||example.com^\n||com^",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            let found = check_rule(rule);
            if !rule.starts_with("||xn--") {
                assert_ne!(found, RuleCheck::Keeps, "{rule:?}");
            }
        }
    }

    #[test]
    fn a_rule_with_no_registrable_domain_gets_a_warning_that_names_its_suffix() {
        let extra = [("*.com", Some("com")), ("zip", Some("zip"))];
        for (rule, suffix) in SUFFIX_CASES.into_iter().chain(extra) {
            let warning = suffix_warning("local", rule);
            let Some(suffix) = suffix else {
                assert_eq!(warning, None, "{rule}");
                continue;
            };
            assert_eq!(
                warning.as_deref(),
                Some(
                    format!(
                        "custom list local: rule {rule} names {suffix}, which has no registrable \
                         domain under the Public Suffix List, so it matches every site under \
                         {suffix}. The rule still applies."
                    )
                    .as_str()
                ),
                "{rule}"
            );
        }
        for rule in ["/.*/", "@@/co\\.uk/", "||com.^", "# ||com^", ""] {
            assert_eq!(suffix_warning("local", rule), None, "{rule:?}");
        }
    }

    #[test]
    fn the_list_is_parsed_once() {
        warm_up();
        assert!(LIST.get().is_some());
        assert!(std::ptr::eq(list(), list()));
    }
}
