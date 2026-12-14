//! File discovery.

use pqc_core::coverage::{Coverage, NO_EXTENSION};
use pqc_core::detector::ScanRequest;
use pqc_core::error::CoreError;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Collect the files under the request root carrying one of `extensions`.
///
/// Symlinks are not followed. A scanner that follows them can be walked into a
/// loop, or out of the directory the user consented to scan, by a repository it
/// is inspecting.
///
/// Entries that cannot be read are skipped rather than aborting: one unreadable
/// file in a large tree must not void an entire inventory. Only a root that
/// cannot be reached is an error.
///
/// # Errors
///
/// Returns [`CoreError::PathNotFound`] when the root does not exist, and
/// [`CoreError::PermissionDenied`] when it cannot be read.
pub(crate) fn collect_files(
    request: &ScanRequest,
    extensions: &[&str],
) -> Result<Vec<PathBuf>, CoreError> {
    collect_matching(request, |path| has_extension(path, extensions))
}

/// Same walk as [`collect_files`], for detectors that claim files by name.
///
/// # Errors
///
/// Same as [`collect_files`].
pub(crate) fn collect_matching(
    request: &ScanRequest,
    claims: impl Fn(&Path) -> bool,
) -> Result<Vec<PathBuf>, CoreError> {
    let root = request.root.as_path();

    if !root.exists() {
        return Err(CoreError::PathNotFound {
            path: root.to_path_buf(),
        });
    }
    if root.is_dir() && std::fs::read_dir(root).is_err() {
        return Err(CoreError::PermissionDenied {
            path: root.to_path_buf(),
        });
    }

    let mut files: Vec<PathBuf> = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !is_vcs_metadata(entry))
        .filter_map(Result::ok)
        .map(walkdir::DirEntry::into_path)
        .filter(|path| path.is_file())
        .filter(|path| !request.is_excluded(path))
        .filter(|path| claims(path))
        .collect();

    // Deterministic order: two runs on the same tree must produce the same
    // report, and the occurrence index used to build finding identifiers is
    // derived from this order.
    files.sort();
    Ok(files)
}

/// Metadata directories a version control system keeps for itself.
///
/// These are pruned before anything else looks at the tree, so they are absent
/// from the analysis *and* from the coverage count. Counting them would be
/// worse than skipping them: a repository with loose objects puts thousands of
/// extension-less blobs in the "not analysed" line, and the one figure that
/// says what the scan did not open becomes unreadable. They are also not the
/// working tree - a blob in `.git/objects` is a compressed copy of a file that
/// is already being scanned at its real path, so counting it would double the
/// same source.
///
/// The root itself is never pruned, so naming such a directory as the scan root
/// still works. Only encountering one during a walk prunes it.
fn is_vcs_metadata(entry: &walkdir::DirEntry) -> bool {
    const VCS_DIRECTORIES: [&str; 3] = [".git", ".hg", ".svn"];

    if entry.depth() == 0 || !entry.file_type().is_dir() {
        return false;
    }
    entry
        .file_name()
        .to_str()
        .is_some_and(|name| VCS_DIRECTORIES.contains(&name))
}

fn has_extension(path: &Path, extensions: &[&str]) -> bool {
    let Some(found) = path.extension().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    extensions
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(found))
}
/// Classify every file under the root against the extensions the tool claims.
///
/// One walk, the same exclusions and the same predicate the analysis uses, so
/// the answer comes from the code that does the work rather than from a second
/// list kept in parallel. A coverage figure produced by a different code path
/// than the analysis is exactly the claim that drifts without anyone noticing.
///
/// `claimed` is the union of every detector's declared extensions, lowercase
/// and without the dot.
///
/// # Errors
///
/// Same as [`collect_files`]: only an unreachable root is an error.
pub(crate) fn inventory(
    request: &ScanRequest,
    claimed: &[&str],
    claims_by_name: fn(&Path) -> bool,
) -> Result<Coverage, CoreError> {
    let root = request.root.as_path();

    if !root.exists() {
        return Err(CoreError::PathNotFound {
            path: root.to_path_buf(),
        });
    }
    if root.is_dir() && std::fs::read_dir(root).is_err() {
        return Err(CoreError::PermissionDenied {
            path: root.to_path_buf(),
        });
    }

    let mut coverage = Coverage::new();
    let walk = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !is_vcs_metadata(entry));
    for entry in walk {
        let Ok(entry) = entry else {
            // The walk could not stat this entry. Counted, because a directory
            // the process cannot enter is a hole in the inventory and silence
            // would present the scan as complete.
            coverage.record_unreadable();
            continue;
        };
        let path = entry.into_path();
        if !path.is_file() || request.is_excluded(&path) {
            continue;
        }
        if has_extension(&path, claimed) || claims_by_name(&path) {
            // Same predicate the detectors apply, so the line that says what
            // was opened cannot disagree with what actually was.
            if crate::within_size_limit(&path) {
                coverage.record_claimed();
            } else {
                coverage.record_oversize();
            }
        } else {
            coverage.record_unclaimed(extension_label(&path));
        }
    }
    Ok(coverage)
}

/// Lowercase extension of `path`, or [`NO_EXTENSION`].
///
/// Lowercased so `.PY` and `.py` are one row: two rows for one language would
/// understate each of them.
fn extension_label(path: &Path) -> String {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .map_or_else(|| NO_EXTENSION.to_owned(), str::to_lowercase)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{collect_files, has_extension, inventory};
    use pqc_core::compliance::ComplianceProfile;
    use pqc_core::detector::ScanRequest;
    use std::path::Path;

    /// A directory removed when the test that made it ends.
    ///
    /// Twenty lines rather than a `tempfile` dev-dependency: the walk is the
    /// only thing in this workspace that needs a scratch tree, and a crate in
    /// `Cargo.lock` shows up in the published SBOM whether it ships in the
    /// binary or not.
    struct TempTree(std::path::PathBuf);

    impl TempTree {
        fn new(label: &str) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static COUNTER: AtomicUsize = AtomicUsize::new(0);

            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("pqc-scan-{label}-{}-{unique}", std::process::id()));
            std::fs::create_dir_all(&path).expect("scratch directory");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            // A failure here would mask the assertion that already failed.
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A tree with a `.git` holding a file the detectors would otherwise claim.
    ///
    /// `.py` rather than an extension-less blob: the point to prove is that the
    /// prune happens before the extension test, not that extension-less files
    /// are ignored - which they already are.
    fn tree_with_a_git_directory(label: &str) -> TempTree {
        let dir = TempTree::new(label);
        std::fs::write(dir.path().join("app.py"), "import hashlib\n").expect("working tree file");
        std::fs::create_dir(dir.path().join(".git")).expect("metadata directory");
        std::fs::write(dir.path().join(".git").join("stale.py"), "x = 1\n").expect("metadata file");
        dir
    }

    fn request_for(root: &Path) -> ScanRequest {
        ScanRequest {
            root: root.to_path_buf(),
            profile: ComplianceProfile::Anssi2026,
            excluded: Vec::new(),
            anonymize: false,
        }
    }

    #[test]
    fn a_git_directory_is_not_analysed() {
        let dir = tree_with_a_git_directory("analysed");
        let request = request_for(dir.path());

        let files = collect_files(&request, &["py"]).expect("walk");

        assert_eq!(files.len(), 1, "only the working tree file: {files:?}");
        assert!(files.first().is_some_and(|path| path.ends_with("app.py")));
    }

    #[test]
    fn a_git_directory_is_not_counted_as_unanalysed_either() {
        // The regression this guards: pruning only the analysis would move the
        // object store into the coverage line, where thousands of blobs drown
        // the one figure that says what the scan did not open.
        let dir = tree_with_a_git_directory("counted");
        let request = request_for(dir.path());

        let coverage = inventory(&request, &["py"], |_| false).expect("walk");

        assert_eq!(coverage.claimed(), 1);
        assert_eq!(coverage.unclaimed(), 0, "{:?}", coverage.by_extension());
    }

    #[test]
    fn a_git_directory_named_as_the_root_is_still_scanned() {
        // The documented escape hatch. Pruning at depth 0 would make it false.
        let dir = tree_with_a_git_directory("root");
        let request = request_for(&dir.path().join(".git"));

        let files = collect_files(&request, &["py"]).expect("walk");

        assert_eq!(files.len(), 1, "{files:?}");
        assert!(files.first().is_some_and(|path| path.ends_with("stale.py")));
    }

    #[test]
    fn matches_the_extension_case_insensitively() {
        assert!(has_extension(Path::new("a/b/module.py"), &["py"]));
        assert!(has_extension(Path::new("a/b/MODULE.PY"), &["py"]));
    }

    #[test]
    fn rejects_a_different_extension() {
        assert!(!has_extension(Path::new("a/b/module.pyc"), &["py"]));
        assert!(!has_extension(Path::new("a/b/README"), &["py"]));
    }

    #[test]
    fn a_dotfile_without_extension_is_not_a_match() {
        // Path::extension treats ".py" as a file named ".py" with no extension.
        assert!(!has_extension(Path::new(".py"), &["py"]));
    }
}
