use std::path::{Path, PathBuf};

/// Normalize coordinates lexically, without consulting the host filesystem.
///
/// Parents at the root are clamped; callers join relative operands to their
/// declared base before normalization. A rooted Windows path may lack a drive.
#[must_use = "use the normalized logical coordinate"]
pub fn lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            other => result.push(other),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn logical_coordinates_clamp_to_root_without_filesystem_resolution() {
        assert_eq!(
            lexical_path(Path::new("/../work/nonexistent/../output/./file")),
            Path::new("/work/output/file")
        );
        assert_eq!(lexical_path(Path::new("/a/../../..")), Path::new("/"));
    }

    #[cfg(windows)]
    #[test]
    fn logical_coordinates_preserve_windows_root_without_drive() {
        assert_eq!(
            lexical_path(Path::new(r"\work\nonexistent\..\output")),
            Path::new(r"\work\output")
        );
    }
}
