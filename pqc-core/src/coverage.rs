//! What the scan opened, and what it walked past.
//!
//! An inventory tool is judged on what it misses as much as on what it finds,
//! and the two look identical in a report that only lists findings: a clean
//! table means "nothing here" and "nobody looked" alike. This type is what
//! separates them.
//!
//! # No percentage
//!
//! A coverage ratio needs a denominator, and there is no defensible one. Do
//! images count? Lockfiles? Vendored dependencies? A tree with `node_modules`
//! would report a few percent and alarm a reader for no reason, while the same
//! tree with a `.gitignore` applied would report ninety. The number would say
//! more about the shape of the repository than about the scan.
//!
//! What is defensible is a count per extension: **"412 .go files were not
//! analysed"** names exactly what is missing and why, and it is the sentence
//! that turns "we found nothing" into a claim an auditor can check. It also
//! points at the fix - write a `LanguageSpec` for Go - where a percentage
//! points at nothing.

use std::collections::BTreeMap;

/// Label used for a file that has no extension at all.
///
/// Such files are real - `Makefile`, `Dockerfile`, scripts with a shebang -
/// and folding them into a blank key would make the row unreadable.
pub const NO_EXTENSION: &str = "(no extension)";

/// Files the walk saw, split by whether a detector could open them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    claimed: usize,
    unclaimed: BTreeMap<String, usize>,
    unreadable: usize,
    oversize: usize,
}

impl Coverage {
    /// An inventory with nothing recorded yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a file at least one detector claims by extension.
    pub const fn record_claimed(&mut self) {
        self.claimed += 1;
    }

    /// Record a file no detector claims, under its extension.
    ///
    /// The caller passes [`NO_EXTENSION`] for a file that has none. Extensions
    /// are expected lowercase: `.PY` and `.py` are the same gap, and two rows
    /// for one language would misstate its size.
    pub fn record_unclaimed(&mut self, extension: impl Into<String>) {
        *self.unclaimed.entry(extension.into()).or_default() += 1;
    }

    /// Record a file a detector refused to open because of its size.
    ///
    /// Counted apart from both the unclaimed and the unreadable: the extension
    /// was one this build handles and the file was readable, so folding it into
    /// either would misstate why it is missing. It is the only category the
    /// operator can act on by raising the cap.
    pub const fn record_oversize(&mut self) {
        self.oversize += 1;
    }

    /// Files skipped for their size.
    #[must_use]
    pub const fn oversize(&self) -> usize {
        self.oversize
    }

    /// Record an entry the walk could not read at all.
    ///
    /// Counted separately from the unclaimed: a file skipped for its extension
    /// is a known limit of the tool, one that could not be read is a condition
    /// on the machine, and conflating them would hide a permissions problem
    /// behind a missing parser.
    pub const fn record_unreadable(&mut self) {
        self.unreadable += 1;
    }

    /// Files a detector opened.
    #[must_use]
    pub const fn claimed(&self) -> usize {
        self.claimed
    }

    /// Files no detector claims, whatever their extension.
    #[must_use]
    pub fn unclaimed(&self) -> usize {
        self.unclaimed.values().sum()
    }

    /// Entries the walk could not read.
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }

    /// Unclaimed files per extension, largest group first.
    ///
    /// Ties break on the extension name so two runs over an unchanged tree
    /// render the same document.
    #[must_use]
    pub fn by_extension(&self) -> Vec<(&str, usize)> {
        let mut rows: Vec<(&str, usize)> = self
            .unclaimed
            .iter()
            .map(|(extension, count)| (extension.as_str(), *count))
            .collect();
        rows.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));
        rows
    }

    /// Whether the walk saw nothing at all.
    #[must_use]
    pub fn saw_nothing(&self) -> bool {
        self.claimed == 0 && self.unclaimed.is_empty() && self.unreadable == 0 && self.oversize == 0
    }
}

#[cfg(test)]
mod tests {
    use super::{Coverage, NO_EXTENSION};

    #[test]
    fn an_oversize_file_is_counted_apart() {
        // Neither unclaimed - the extension is handled - nor unreadable: the
        // file was readable and was deliberately not opened.
        let mut coverage = Coverage::new();
        coverage.record_oversize();

        assert_eq!(coverage.oversize(), 1);
        assert_eq!(coverage.claimed(), 0);
        assert_eq!(coverage.unclaimed(), 0);
        assert_eq!(coverage.unreadable(), 0);
        assert!(!coverage.saw_nothing());
    }

    #[test]
    fn a_fresh_inventory_saw_nothing() {
        let coverage = Coverage::new();
        assert!(coverage.saw_nothing());
        assert_eq!(coverage.claimed(), 0);
        assert_eq!(coverage.unclaimed(), 0);
        assert!(coverage.by_extension().is_empty());
    }

    #[test]
    fn gaps_are_grouped_by_extension_largest_first() {
        // The row an auditor reads is "412 .go files", not a percentage.
        let mut coverage = Coverage::new();
        for _ in 0..3 {
            coverage.record_unclaimed("go");
        }
        coverage.record_unclaimed("java");
        coverage.record_claimed();

        let rows = coverage.by_extension();
        assert_eq!(rows.first(), Some(&("go", 3)));
        assert_eq!(rows.get(1), Some(&("java", 1)));
        assert_eq!(coverage.unclaimed(), 4);
        assert_eq!(coverage.claimed(), 1);
    }

    #[test]
    fn ties_break_on_the_name_so_two_runs_agree() {
        let mut coverage = Coverage::new();
        coverage.record_unclaimed("zig");
        coverage.record_unclaimed("ada");
        let rows = coverage.by_extension();
        assert_eq!(rows.first().map(|row| row.0), Some("ada"));
        assert_eq!(rows.get(1).map(|row| row.0), Some("zig"));
    }

    #[test]
    fn a_file_with_no_extension_gets_a_row_of_its_own() {
        // Makefile, Dockerfile, a script with a shebang. A blank key would
        // render as an empty row.
        let mut coverage = Coverage::new();
        coverage.record_unclaimed(NO_EXTENSION);
        assert_eq!(coverage.by_extension().first(), Some(&(NO_EXTENSION, 1)));
    }

    #[test]
    fn an_unreadable_entry_is_not_a_missing_parser() {
        // One is a limit of the tool, the other a condition on the machine.
        // Reporting them together would hide a permissions problem.
        let mut coverage = Coverage::new();
        coverage.record_unreadable();
        assert_eq!(coverage.unreadable(), 1);
        assert_eq!(coverage.unclaimed(), 0);
        assert!(!coverage.saw_nothing());
    }
}
