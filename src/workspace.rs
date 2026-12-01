//! Protocol-layer workspace constraints, not OS isolation of Agent-local tools.
use crate::{Error, Result};
use regex::Regex;
use std::path::{Component, Path, PathBuf};

pub struct Workspace {
    root: PathBuf,
    deny: Vec<Regex>,
    guest: bool,
}
impl Workspace {
    pub fn new(root: &Path, deny: &[String]) -> Result<Self> {
        let root = dunce::canonicalize(root).map_err(|_| Error::Workspace)?;
        if !root.is_dir() {
            return Err(Error::Workspace);
        }
        let deny = deny
            .iter()
            .map(|r| Regex::new(r).map_err(|_| Error::Workspace))
            .collect::<Result<_>>()?;
        Ok(Self {
            root,
            deny,
            guest: false,
        })
    }
    /// ACP callbacks from an isolated Linux guest name a logical workspace,
    /// never the host's absolute root. Files still use the same host policy.
    pub fn guest(root: &Path, deny: &[String]) -> Result<Self> {
        let mut policy = Self::new(root, deny)?;
        policy.guest = true;
        Ok(policy)
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn session_root(&self) -> &Path {
        if self.guest {
            Path::new("/workspace")
        } else {
            &self.root
        }
    }

    /// Existing ancestors are canonicalized so symlinks/junctions cannot escape.
    /// Call immediately before each protocol IO. This is not race-free against
    /// a separate process replacing ancestors between validation and access.
    pub fn check(&self, request: &Path) -> Result<PathBuf> {
        let request = dunce::simplified(request);
        let raw = request.to_str().ok_or(Error::Workspace)?;
        if raw.is_empty() || raw.contains('\0') {
            return Err(Error::Workspace);
        }
        // Treat both separators as traversal syntax on every OS; disallow ADS.
        if raw.split(['/', '\\']).any(|p| p == "..") {
            return Err(Error::Workspace);
        }
        if raw.starts_with("\\\\") || raw.starts_with("//") {
            return Err(Error::Workspace);
        }
        let portable = raw.replace('\\', "/");
        if self.guest && (raw.contains('\\') || raw.contains(':')) {
            return Err(Error::Workspace);
        }
        for (i, c) in portable.char_indices() {
            if c == ':'
                && !(cfg!(windows)
                    && i == 1
                    && portable.as_bytes()[0].is_ascii_alphabetic()
                    && portable.as_bytes().get(2) == Some(&b'/'))
            {
                return Err(Error::Workspace);
            }
        }
        let logical = if self.guest {
            if portable == "/workspace" {
                "."
            } else if let Some(relative) = portable.strip_prefix("/workspace/") {
                if relative.starts_with('/') {
                    return Err(Error::Workspace);
                }
                relative
            } else if portable.starts_with('/') {
                return Err(Error::Workspace);
            } else {
                &portable
            }
        } else {
            &portable
        };
        let path = Path::new(logical);
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(Error::Workspace);
        }
        #[cfg(windows)]
        for component in path.components() {
            if let Component::Normal(name) = component {
                let name = name.to_str().ok_or(Error::Workspace)?;
                let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
                if name.ends_with(['.', ' '])
                    || ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str())
                    || (stem.len() == 4
                        && (stem.starts_with("COM") || stem.starts_with("LPT"))
                        && matches!(stem.as_bytes()[3], b'1'..=b'9'))
                {
                    return Err(Error::Workspace);
                }
            }
        }
        let candidate = if path.is_absolute() {
            // Match a real root ancestor first: Windows casing/8.3 aliases must
            // resolve to the same whitelist root before lexical-prefix checks.
            let mut relative = None;
            for ancestor in path.ancestors() {
                match dunce::canonicalize(ancestor) {
                    Ok(canonical) if canonical == self.root => {
                        relative = Some(path.strip_prefix(ancestor).map_err(|_| Error::Workspace)?);
                        break;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(Error::Workspace),
                }
            }
            self.root.join(relative.ok_or(Error::Workspace)?)
        } else {
            self.root.join(path)
        };
        if !candidate.starts_with(&self.root) {
            return Err(Error::Workspace);
        }
        let lexical = candidate
            .strip_prefix(&self.root)
            .map_err(|_| Error::Workspace)?;
        self.check_deny(lexical)?;
        let mut current = self.root.clone();
        for component in lexical.components() {
            current.push(component);
            match std::fs::symlink_metadata(&current) {
                Ok(_) => {
                    current = dunce::canonicalize(&current).map_err(|_| Error::Workspace)?;
                    if !current.starts_with(&self.root) {
                        return Err(Error::Workspace);
                    }
                    self.check_deny(
                        current
                            .strip_prefix(&self.root)
                            .map_err(|_| Error::Workspace)?,
                    )?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(Error::Workspace),
            }
        }
        Ok(current)
    }
    fn check_deny(&self, path: &Path) -> Result<()> {
        let relative = path.to_str().ok_or(Error::Workspace)?.replace('\\', "/");
        // Include a trailing separator to make directory policies such as \.git/ work.
        let check = format!("{relative}/");
        if self
            .deny
            .iter()
            .any(|r| r.is_match(&relative) || r.is_match(&check))
        {
            return Err(Error::Workspace);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allows_nested_new_files_but_denies_traversal_prefix_siblings_and_sensitive_paths() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("flow");
        std::fs::create_dir(&root).unwrap();
        let ws = Workspace::new(
            &root,
            &[
                r"(?i)(^|/)(\.env|credentials)(/|$)".into(),
                r"(?i)(^|/)\.git/".into(),
            ],
        )
        .unwrap();
        assert!(
            ws.check(Path::new("src/new.rs"))
                .unwrap()
                .starts_with(ws.root())
        );
        for bad in [
            "../escape",
            "src/../../escape",
            "src\\..\\escape",
            ".env",
            "credentials/a",
            ".git/config",
            "x:stream",
            "//server/share",
            "\\\\server\\share",
        ] {
            assert!(ws.check(Path::new(bad)).is_err(), "{bad}");
        }
        assert!(ws.check(&dir.path().join("flow-sibling/x")).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape_and_denied_target_alias() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("flow");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join("credentials")).unwrap();
        symlink(dir.path(), root.join("outside")).unwrap();
        symlink(root.join("credentials"), root.join("alias")).unwrap();
        let ws = Workspace::new(&root, &["credentials".into()]).unwrap();
        assert!(ws.check(Path::new("outside/new")).is_err());
        assert!(ws.check(Path::new("alias/new")).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn rejects_windows_junction_escape_and_checks_absolute_paths() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("flow");
        std::fs::create_dir(&root).unwrap();
        let link = root.join("outside");
        let result = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(result.status.success(), "unable to create test junction");
        let ws = Workspace::new(&root, &[]).unwrap();
        let denied = ws.check(Path::new("outside/new.txt"));
        // Remove only the test junction itself before recursive temp-directory cleanup.
        std::fs::remove_dir(&link).unwrap();
        assert!(denied.is_err());
        assert!(ws.check(&root.join("new.txt")).is_ok());
        let uppercase = PathBuf::from(root.to_string_lossy().to_uppercase()).join("other.txt");
        assert!(ws.check(&uppercase).is_ok());
    }
    #[cfg(windows)]
    #[test]
    fn rejects_windows_devices_ads_and_drive_relative_paths() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::new(dir.path(), &[]).unwrap();
        for bad in [
            "CON",
            "nul.txt",
            "COM1",
            "a.",
            "a ",
            "a:secret",
            "C:relative",
            "\\rooted",
        ] {
            assert!(ws.check(Path::new(bad)).is_err(), "{bad}");
        }
    }
}
