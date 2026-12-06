//! Deterministic length-framed SHA-256 over an explicit source closure.
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
};

fn collect(path: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    let kind = fs::symlink_metadata(path)?.file_type();
    if kind.is_dir() {
        for entry in fs::read_dir(path)? {
            collect(&entry?.path(), files)?;
        }
    } else if kind.is_file() {
        files.push(path.to_owned());
    } else {
        return Err(io::Error::other(format!(
            "non-regular build input: {}",
            path.display()
        )));
    }
    Ok(())
}

fn inputs(root: &Path, paths: &[&str]) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for input in paths {
        collect(&root.join(input), &mut files)?;
    }
    files.sort_unstable();
    Ok(files)
}

pub fn digest(root: &Path, paths: &[&str]) -> io::Result<String> {
    let mut digest = Sha256::new();
    for file in inputs(root, paths)? {
        let relative = file.strip_prefix(root).map_err(io::Error::other)?;
        let name = relative
            .to_str()
            .ok_or_else(|| io::Error::other("non-UTF8 build input"))?
            .replace('\\', "/");
        let bytes = fs::read(file)?;
        // Length framing prevents ambiguities between file names and contents.
        digest.update(
            u64::try_from(name.len())
                .map_err(io::Error::other)?
                .to_le_bytes(),
        );
        digest.update(name.as_bytes());
        digest.update(
            u64::try_from(bytes.len())
                .map_err(io::Error::other)?
                .to_le_bytes(),
        );
        digest.update(bytes);
    }
    let mut result = String::with_capacity(64);
    for byte in digest.finalize() {
        write!(result, "{byte:02x}").map_err(io::Error::other)?;
    }
    Ok(result)
}
