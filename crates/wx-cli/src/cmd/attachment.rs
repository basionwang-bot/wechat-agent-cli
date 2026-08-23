//! Locate exactly one locally downloaded file attachment.
//!
//! This command intentionally returns a path only.  It does not copy, export,
//! or inspect the attachment's contents, and it refuses the title-based
//! fallback used by bulk media export because that fallback cannot prove that a
//! same-named file belongs to the selected message.

use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use wx_context::{AccountContext, ContactResolver, ResolveParams};
use wx_db::{Message, MessageContent, MessageQuery, WechatDb};

use super::contacts::build_visibility;
use super::query::resolve_talker;
use crate::util::{open_db_all, print_cache_stats, print_detection_note};

#[derive(Debug, Serialize)]
struct AttachmentLocation {
    talker: String,
    server_id: i64,
    title: Option<String>,
    file_ext: Option<String>,
    file_size: Option<u64>,
    path: PathBuf,
}

/// Resolve a selected file message to its already-downloaded local path.
///
/// `talker` and `server_id` are both required.  The command never scans a
/// conversation or file directory, and it never copies the resolved file.
pub fn cmd_attachment(
    talker: &str,
    server_id: i64,
    data_dir: Option<PathBuf>,
    account: Option<String>,
    key: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let acct = AccountContext::resolve(&ResolveParams {
        account: account.as_deref(),
        data_dir: data_dir.as_deref(),
        key_hex: key.as_deref(),
    })?;
    print_detection_note(&acct);

    // Exact server_id lookup needs the message shards and hardlink index.  In
    // cache mode this touches only wx-cli's application cache, never the repo.
    let (db, cache, stats) = open_db_all(&acct, crate::util::decrypt_progress_callback)?;
    if let Some(ref stats) = stats {
        print_cache_stats(stats);
    }

    let resolver = ContactResolver::build(&db)?;
    let visibility = build_visibility(&acct, &resolver);
    let canonical_talker = resolve_talker(talker, &resolver, &db, Some(&visibility), false)?;
    let message = lookup_message(&db, &canonical_talker, server_id)?;

    if !visibility.allows_media_for_sender(&canonical_talker, &message.sender) {
        return Err(format!(
            "message not found for talker={}, server_id={server_id}",
            canonical_talker
        )
        .into());
    }

    let (title, file_ext, file_size, md5) = match &message.content {
        MessageContent::File {
            title,
            file_ext,
            file_size,
            md5,
            ..
        } => (title.clone(), file_ext.clone(), *file_size, md5.clone()),
        _ => {
            return Err(format!(
                "message for talker={}, server_id={server_id} is not a file attachment",
                canonical_talker
            )
            .into())
        }
    };
    let md5 = md5.ok_or_else(|| {
        format!(
            "attachment metadata missing for talker={}, server_id={server_id}; cannot safely locate a downloaded file",
            canonical_talker
        )
    })?;

    let hardlink_db = cache
        .as_ref()
        .map(|cache| cache.decrypted_root().join("hardlink").join("hardlink.db"))
        .unwrap_or_else(|| {
            acct.data_dir
                .join("db_storage")
                .join("hardlink")
                .join("hardlink.db")
        });
    if !hardlink_db.is_file() {
        return Err(download_required_error(&canonical_talker, server_id).into());
    }

    let hardlink_conn = db.open_related_readonly(&hardlink_db)?;
    let entries = match wx_media::query_hardlink_with_conn(&hardlink_conn, "file", &md5) {
        Ok(entries) => entries,
        Err(wx_media::MediaError::LookupMiss(_)) => {
            return Err(download_required_error(&canonical_talker, server_id).into())
        }
        Err(err) => return Err(format!("cannot safely query attachment index: {err}").into()),
    };

    let file_dir = acct.data_dir.join("msg").join("file");
    let path = downloaded_file_path(&file_dir, &md5, &entries)
        .ok_or_else(|| download_required_error(&canonical_talker, server_id))?;

    println!(
        "{}",
        serde_json::to_string_pretty(&AttachmentLocation {
            talker: canonical_talker,
            server_id,
            title,
            file_ext,
            file_size,
            path,
        })?
    );
    Ok(())
}

fn lookup_message(
    db: &WechatDb,
    talker: &str,
    server_id: i64,
) -> Result<Message, Box<dyn std::error::Error>> {
    let query = MessageQuery::for_talker(talker)
        .around_server_id(server_id)
        .context(0)
        .limit(1);
    let result = db.query_messages_anchor(&query)?;
    result
        .items
        .into_iter()
        .find(|message| message.server_id == server_id)
        .ok_or_else(|| {
            format!("message not found for talker={talker}, server_id={server_id}").into()
        })
}

fn download_required_error(talker: &str, server_id: i64) -> String {
    format!(
        "attachment for talker={talker}, server_id={server_id} is not downloaded locally; download this file in WeChat first, then retry"
    )
}

/// Return a path only when the selected message's exact MD5 has a hardlink
/// record and that record resolves to a regular file under WeChat's file root.
fn downloaded_file_path(
    file_root: &Path,
    expected_md5: &str,
    entries: &[wx_media::HardlinkEntry],
) -> Option<PathBuf> {
    let canonical_root = file_root.canonicalize().ok()?;

    entries
        .iter()
        .filter(|entry| entry.md5.eq_ignore_ascii_case(expected_md5))
        .filter(|entry| {
            is_normal_component(&entry.dir1)
                && is_normal_component(&entry.dir2)
                && is_normal_component(&entry.file_name)
        })
        .find_map(|entry| {
            let candidate = canonical_root
                .join(&entry.dir1)
                .join(&entry.dir2)
                .join(&entry.file_name);
            if !candidate.is_file() {
                return None;
            }
            let canonical_candidate = candidate.canonicalize().ok()?;
            canonical_candidate
                .starts_with(&canonical_root)
                .then_some(canonical_candidate)
        })
}

fn is_normal_component(value: &str) -> bool {
    let mut components = Path::new(value).components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(md5: &str, dir1: &str, dir2: &str, file_name: &str) -> wx_media::HardlinkEntry {
        wx_media::HardlinkEntry {
            media_type: "file".to_string(),
            md5: md5.to_string(),
            file_name: file_name.to_string(),
            file_size: 1,
            modify_time: 0,
            dir1: dir1.to_string(),
            dir2: dir2.to_string(),
        }
    }

    #[test]
    fn locates_only_the_exact_hardlink_record_under_file_root() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("file");
        let expected = root.join("2026-08").join("peer").join("report.pdf");
        std::fs::create_dir_all(expected.parent().unwrap()).unwrap();
        std::fs::write(&expected, b"pdf").unwrap();

        let result = downloaded_file_path(
            &root,
            "correct-md5",
            &[
                entry("wrong-md5", "2026-08", "peer", "report.pdf"),
                entry("correct-md5", "2026-08", "peer", "report.pdf"),
            ],
        );

        assert_eq!(result, Some(expected.canonicalize().unwrap()));
    }

    #[test]
    fn rejects_path_traversal_in_hardlink_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("file");
        std::fs::create_dir_all(&root).unwrap();
        let outside = temp.path().join("outside.pdf");
        std::fs::write(&outside, b"not an attachment").unwrap();

        let result = downloaded_file_path(
            &root,
            "correct-md5",
            &[entry("correct-md5", "..", "ignored", "outside.pdf")],
        );

        assert_eq!(result, None);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_symlink_that_escapes_the_wechat_file_root() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("file");
        let dir = root.join("2026-08").join("peer");
        std::fs::create_dir_all(&dir).unwrap();
        let outside = temp.path().join("outside.pdf");
        std::fs::write(&outside, b"not an attachment").unwrap();
        symlink(&outside, dir.join("report.pdf")).unwrap();

        let result = downloaded_file_path(
            &root,
            "correct-md5",
            &[entry("correct-md5", "2026-08", "peer", "report.pdf")],
        );

        assert_eq!(result, None);
    }
}
