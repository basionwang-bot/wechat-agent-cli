use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::error::KeychainError;

const OFFICIAL_WECHAT_APP: &str = "/Applications/WeChat.app";

/// A disposable, ad-hoc-signed copy of WeChat used for LLDB key capture.
///
/// The official app in `/Applications` is never modified. Dropping this value
/// does not remove the copy automatically; callers must invoke `cleanup()` so
/// that the official app can be reopened even after a capture error.
#[derive(Debug)]
pub struct ShadowWeChat {
    app_path: PathBuf,
    root: PathBuf,
}

impl ShadowWeChat {
    /// Copy the official WeChat bundle into wx-cli's cache and ad-hoc sign the
    /// copy with the two debugger entitlements required by Hardened Runtime.
    pub fn prepare() -> Result<Self, KeychainError> {
        let official = Path::new(OFFICIAL_WECHAT_APP);
        if !official.is_dir() {
            return Err(KeychainError::Other(format!(
                "official WeChat app not found at {OFFICIAL_WECHAT_APP}"
            )));
        }

        run_checked(
            Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(official),
            "verify official WeChat signature",
        )?;

        let paths = wx_paths::AppPaths::new()
            .map_err(|e| KeychainError::Other(format!("resolve wx-cli paths: {e}")))?;
        let root = paths.cache_root().join("shadow");
        let app_path = root.join("WeChat.app");
        if root.exists() {
            fs::remove_dir_all(&root)
                .map_err(|e| KeychainError::Other(format!("remove stale shadow directory: {e}")))?;
        }
        fs::create_dir_all(&root)?;

        run_checked(
            Command::new("/usr/bin/ditto").arg(official).arg(&app_path),
            "copy WeChat shadow app",
        )?;

        let entitlements = read_entitlements(official)?;
        let merged = merge_debug_entitlements(&entitlements)?;
        let entitlements_path = root.join("debug-entitlements.plist");
        write_private(&entitlements_path, merged.as_bytes())?;

        let sign_result = run_checked(
            Command::new("/usr/bin/codesign")
                .args(["--force", "--deep", "--sign", "-", "--entitlements"])
                .arg(&entitlements_path)
                .arg(&app_path),
            "sign WeChat shadow app",
        );
        let _ = fs::remove_file(&entitlements_path);
        sign_result?;

        run_checked(
            Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(&app_path),
            "verify WeChat shadow signature",
        )?;

        let shadow_entitlements = read_entitlements(&app_path)?;
        for required in [
            "com.apple.security.get-task-allow",
            "com.apple.security.cs.disable-library-validation",
        ] {
            if !plist_bool_is_true(&shadow_entitlements, required) {
                return Err(KeychainError::Other(format!(
                    "shadow signature is missing required entitlement {required}"
                )));
            }
        }

        // Prove that preparing the copy did not alter the installed app.
        run_checked(
            Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(official),
            "re-verify official WeChat signature",
        )?;

        Ok(Self { app_path, root })
    }

    pub fn app_path(&self) -> &Path {
        &self.app_path
    }

    /// Stop the disposable copy, remove it, and reopen the untouched official
    /// WeChat application. Cleanup is attempted in full even if one step fails.
    pub fn cleanup(&self) -> Result<(), KeychainError> {
        let _ = Command::new("/usr/bin/killall").arg("WeChat").output();
        std::thread::sleep(std::time::Duration::from_millis(500));

        let remove_result = if self.root.exists() {
            fs::remove_dir_all(&self.root)
                .map_err(|e| KeychainError::Other(format!("remove WeChat shadow directory: {e}")))
        } else {
            Ok(())
        };

        let reopen_result = run_checked(
            Command::new("/usr/bin/open").arg(OFFICIAL_WECHAT_APP),
            "reopen official WeChat",
        );

        remove_result.and(reopen_result)
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), KeychainError> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn run_checked(command: &mut Command, action: &str) -> Result<(), KeychainError> {
    let output = command
        .output()
        .map_err(|e| KeychainError::Other(format!("{action}: {e}")))?;
    if output.status.success() {
        return Ok(());
    }
    Err(command_failure(action, &output))
}

fn command_failure(action: &str, output: &Output) -> KeychainError {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() { stderr } else { stdout };
    KeychainError::Other(format!(
        "{action} failed ({}): {}",
        output.status,
        if detail.is_empty() {
            "no diagnostic output"
        } else {
            &detail
        }
    ))
}

fn read_entitlements(app: &Path) -> Result<String, KeychainError> {
    let output = Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", ":-"])
        .arg(app)
        .output()
        .map_err(|e| KeychainError::Other(format!("read WeChat entitlements: {e}")))?;
    if !output.status.success() {
        return Err(command_failure("read WeChat entitlements", &output));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.contains("<plist") {
        return Ok(extract_plist(&stdout)?.to_string());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Ok(extract_plist(&stderr)?.to_string())
}

fn extract_plist(text: &str) -> Result<&str, KeychainError> {
    let start = text.find("<?xml").or_else(|| text.find("<plist"));
    let end = text.rfind("</plist>").map(|index| index + "</plist>".len());
    match (start, end) {
        (Some(start), Some(end)) if start < end => Ok(&text[start..end]),
        _ => Err(KeychainError::Other(
            "codesign did not return a readable entitlements plist".into(),
        )),
    }
}

fn merge_debug_entitlements(source: &str) -> Result<String, KeychainError> {
    let mut merged = source.to_string();
    for key in [
        "com.apple.security.get-task-allow",
        "com.apple.security.cs.disable-library-validation",
    ] {
        merged = upsert_true(&merged, key)?;
    }
    Ok(merged)
}

fn upsert_true(source: &str, key: &str) -> Result<String, KeychainError> {
    let marker = format!("<key>{key}</key>");
    if let Some(key_start) = source.find(&marker) {
        let value_start = key_start + marker.len();
        let tail = &source[value_start..];
        if let Some(false_offset) = tail.find("<false/>") {
            let absolute = value_start + false_offset;
            let mut updated = source.to_string();
            updated.replace_range(absolute..absolute + "<false/>".len(), "<true/>");
            return Ok(updated);
        }
        if tail.find("<true/>").is_some() {
            return Ok(source.to_string());
        }
        return Err(KeychainError::Other(format!(
            "cannot update non-boolean entitlement {key}"
        )));
    }

    let insert_at = source
        .rfind("</dict>")
        .ok_or_else(|| KeychainError::Other("entitlements plist has no closing dict".into()))?;
    let mut updated = source.to_string();
    updated.insert_str(insert_at, &format!("<key>{key}</key><true/>"));
    Ok(updated)
}

fn plist_bool_is_true(plist: &str, key: &str) -> bool {
    let marker = format!("<key>{key}</key>");
    plist
        .find(&marker)
        .map(|start| {
            plist[start + marker.len()..]
                .trim_start()
                .starts_with("<true/>")
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::{merge_debug_entitlements, plist_bool_is_true};

    #[test]
    fn adds_debug_entitlements_without_dropping_existing_values() {
        let source =
            r#"<?xml version="1.0"?><plist><dict><key>existing</key><true/></dict></plist>"#;
        let merged = merge_debug_entitlements(source).unwrap();
        assert!(merged.contains("<key>existing</key><true/>"));
        assert!(plist_bool_is_true(
            &merged,
            "com.apple.security.get-task-allow"
        ));
        assert!(plist_bool_is_true(
            &merged,
            "com.apple.security.cs.disable-library-validation"
        ));
    }

    #[test]
    fn upgrades_existing_false_debug_entitlement() {
        let source =
            r#"<plist><dict><key>com.apple.security.get-task-allow</key><false/></dict></plist>"#;
        let merged = merge_debug_entitlements(source).unwrap();
        assert!(plist_bool_is_true(
            &merged,
            "com.apple.security.get-task-allow"
        ));
    }
}
