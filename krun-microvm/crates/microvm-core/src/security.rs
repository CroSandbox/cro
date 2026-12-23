// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use anyhow::{bail, Result};
use std::path::{Component, Path, PathBuf};

/// Validates a resource/instance/approval identifier against path traversal and injection.
pub fn validate_identifier(id: &str, max_len: usize) -> Result<()> {
    if id.is_empty() {
        bail!("Identifier cannot be empty");
    }
    if id.len() > max_len {
        bail!(
            "Identifier '{}' exceeds maximum length of {} characters",
            id,
            max_len
        );
    }
    if id.starts_with('.') || id.ends_with('.') || id.starts_with('-') || id.ends_with('-') {
        bail!("Identifier '{}' cannot start or end with '.' or '-'", id);
    }
    if id.contains("..") {
        bail!("Identifier '{}' cannot contain '..'", id);
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
    {
        bail!(
            "Identifier '{}' contains forbidden characters (allowed: [A-Za-z0-9_.-])",
            id
        );
    }
    Ok(())
}

/// Lexically normalizes `.` and `..` components without touching the filesystem.
pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut is_abs = false;
    let mut depth = 0usize;

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => {
                out.push(Component::RootDir.as_os_str());
                is_abs = true;
            }
            Component::CurDir => {}
            Component::Normal(c) => {
                out.push(c);
                depth += 1;
            }
            Component::ParentDir => {
                if depth > 0 {
                    out.pop();
                    depth -= 1;
                } else if !is_abs {
                    out.push(Component::ParentDir.as_os_str());
                }
            }
        }
    }

    if out.as_os_str().is_empty() {
        if is_abs {
            PathBuf::from("/")
        } else {
            PathBuf::from(".")
        }
    } else {
        out
    }
}

/// Checks that `candidate` is lexically contained within `base` after normalization.
/// Both relative and absolute bases are normalized consistently.
pub fn ensure_lexical_contained(base: &Path, candidate: &Path) -> Result<PathBuf> {
    let norm_base = lexical_normalize(base);
    let combined = if candidate.is_absolute() {
        lexical_normalize(candidate)
    } else {
        lexical_normalize(&norm_base.join(candidate))
    };

    if !combined.starts_with(&norm_base) {
        bail!(
            "Path traversal detected: '{}' escapes base '{}'",
            candidate.display(),
            base.display()
        );
    }

    Ok(combined)
}

/// Ensures `dir` exists and on Unix sets mode `0o700` (owner-only).
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically writes `data` to `dest` via a temp file in the same directory, applying `0o600` on Unix.
pub fn atomic_write_private(dest: &Path, data: &[u8]) -> Result<()> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    use std::io::Write;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.persist(dest)
        .map_err(|e| anyhow::anyhow!("Failed to persist '{}': {}", dest.display(), e.error))?;
    Ok(())
}

/// Truncates `s` to at most `max_bytes` along a valid UTF-8 character boundary.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_identifier() {
        assert!(validate_identifier("vm-123_abc.dev", 64).is_ok());
        assert!(validate_identifier("appr_1730000_1a2b_0001", 64).is_ok());
        assert!(validate_identifier("", 64).is_err());
        assert!(validate_identifier("-leading", 64).is_err());
        assert!(validate_identifier("trailing-", 64).is_err());
        assert!(validate_identifier(".hidden", 64).is_err());
        assert!(validate_identifier("a..b", 64).is_err());
        assert!(validate_identifier("../escape", 64).is_err());
        assert!(validate_identifier("bad;cmd", 64).is_err());
        assert!(validate_identifier("bad\0id", 64).is_err());
        assert!(validate_identifier("a".repeat(65).as_str(), 64).is_err());
    }

    #[test]
    fn test_lexical_normalize_and_containment() {
        assert_eq!(
            lexical_normalize(Path::new("/workspace/../etc/shadow")),
            PathBuf::from("/etc/shadow")
        );
        assert_eq!(
            lexical_normalize(Path::new("/../../etc/passwd")),
            PathBuf::from("/etc/passwd")
        );
        assert_eq!(
            lexical_normalize(Path::new("/workspace/./src/../main.rs")),
            PathBuf::from("/workspace/main.rs")
        );

        let base = Path::new("/workspace");
        assert_eq!(
            ensure_lexical_contained(base, Path::new("sub/../ok.txt")).unwrap(),
            PathBuf::from("/workspace/ok.txt")
        );
        assert!(ensure_lexical_contained(base, Path::new("../etc/passwd")).is_err());
        assert!(ensure_lexical_contained(base, Path::new("/workspace/../etc/passwd")).is_err());
        assert!(ensure_lexical_contained(base, Path::new("/etc/passwd")).is_err());
    }
}
