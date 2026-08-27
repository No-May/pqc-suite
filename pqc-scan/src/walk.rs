//! File discovery.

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
        .filter_map(Result::ok)
        .map(walkdir::DirEntry::into_path)
        .filter(|path| path.is_file())
        .filter(|path| !request.is_excluded(path))
        .filter(|path| has_extension(path, extensions))
        .collect();

    // Deterministic order: two runs on the same tree must produce the same
    // report, and the occurrence index used to build finding identifiers is
    // derived from this order.
    files.sort();
    Ok(files)
}

fn has_extension(path: &Path, extensions: &[&str]) -> bool {
    let Some(found) = path.extension().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    extensions
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(found))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::has_extension;
    use std::path::Path;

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
