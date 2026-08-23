pub mod pattern;
pub mod reader;
pub mod scanner;

#[cfg(target_os = "macos")]
pub mod mach_reader;

pub use pattern::{scan_chunk, FoundKey};
pub use reader::{MemRegion, MemoryReader};
pub use scanner::{MemoryScanner, ScanResult};

#[cfg(target_os = "macos")]
pub use mach_reader::MachVmReader;

use crate::error::KeychainError;
use crate::process::AccountDirInfo;
use std::collections::HashMap;
use std::path::PathBuf;
use wx_decrypt::{EncKeyPair, KeyMaterial};

/// Result of a successful Mach VM key capture for one account.
#[derive(Debug, Clone)]
pub struct MachCaptureResult {
    pub key_material: KeyMaterial,
    pub matched_account: AccountDirInfo,
}

/// Recursively find all `.db` files under a directory.
fn find_db_files(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut result = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return result,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            result.extend(find_db_files(&path));
        } else if path.extension().is_some_and(|e| e == "db") {
            result.push(path);
        }
    }
    result
}

/// Scan WeChat process memory for pre-derived encryption keys.
///
/// Attaches to the process via `task_for_pid`, enumerates RW regions, scans for
/// `x'<enc_key><salt>'` patterns, matches each candidate's salt against the
/// provided account DBs, and HMAC-validates before returning.
#[cfg(target_os = "macos")]
pub fn capture_key_mach(
    pid: u32,
    accounts: &[AccountDirInfo],
    params: &wx_decrypt::CryptoParams,
) -> Result<Vec<MachCaptureResult>, KeychainError> {
    let reader = MachVmReader::attach(pid)?;
    capture_key_with_reader(reader, accounts, params)
}

/// Windows：以只读方式附加到 Weixin.exe 进程并提取内存中的密钥。
///
/// 微信 4.1+ 不再缓存明文 raw key，主路径是 `Config.Cipher` 运行时对象扫描
///（XOR 掩码混淆的 `x'<key><salt>'` 片段，见 win_config.rs）；对所有 Weixin
/// 进程逐个尝试。全部无果时回退到 MemoryScanner 的 4.0 内存扫描链。
#[cfg(windows)]
pub fn capture_key_windows(
    pid: u32,
    accounts: &[AccountDirInfo],
    params: &wx_decrypt::CryptoParams,
) -> Result<Vec<MachCaptureResult>, KeychainError> {
    let db_salts = collect_db_salts(accounts);
    if db_salts.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }
    let db_salt_refs: Vec<([u8; 16], &std::path::Path)> = db_salts
        .iter()
        .map(|(salt, path)| (*salt, path.as_path()))
        .collect();

    // 全部 Weixin.exe 进程，按内存大小降序（主进程通常最大），指定 pid 提到最前
    let mut pids: Vec<u32> = crate::process_win::find_weixin_processes()
        .into_iter()
        .map(|p| p.pid)
        .collect();
    if pids.is_empty() {
        pids.push(pid);
    }
    pids.sort_by_key(|p| std::cmp::Reverse(crate::process_win::process_memory_size(*p)));
    if let Some(pos) = pids.iter().position(|&p| p == pid) {
        pids.swap(0, pos);
    }

    // 第一遍：Config.Cipher 运行时扫描（4.1+ 主路径）
    for p in &pids {
        let Ok(reader) = crate::win_mem::WindowsProcessReader::attach(*p) else {
            continue;
        };
        if let Ok(results) = crate::win_config::scan_config_cipher(&reader, &db_salt_refs, params)
        {
            if !results.is_empty() {
                return aggregate_results(results, accounts);
            }
        }
    }

    // 第二遍：完整 MemoryScanner 兜底链（4.0 内存扫描路径）
    for p in &pids {
        let Ok(reader) = crate::win_mem::WindowsProcessReader::attach(*p) else {
            continue;
        };
        let scanner = MemoryScanner::new(reader);
        let scan_results = scanner.scan(&db_salt_refs, params)?;
        if !scan_results.is_empty() {
            return aggregate_results(scan_results, accounts);
        }
    }

    Err(KeychainError::NoKeysFound)
}

/// 平台无关的扫描与账号聚合逻辑（macOS LLDB/Mach 路径使用）。
#[cfg(target_os = "macos")]
fn capture_key_with_reader<R: MemoryReader + Sync>(
    reader: R,
    accounts: &[AccountDirInfo],
    params: &wx_decrypt::CryptoParams,
) -> Result<Vec<MachCaptureResult>, KeychainError> {
    let db_salts = collect_db_salts(accounts);

    if db_salts.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }

    let scanner = MemoryScanner::new(reader);
    let db_salt_refs: Vec<([u8; 16], &std::path::Path)> = db_salts
        .iter()
        .map(|(salt, path)| (*salt, path.as_path()))
        .collect();
    let scan_results = scanner.scan(&db_salt_refs, params)?;

    if scan_results.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }

    aggregate_results(scan_results, accounts)
}

/// 收集所有账号下全部 .db 文件的 (salt, path)。
fn collect_db_salts(accounts: &[AccountDirInfo]) -> Vec<([u8; 16], PathBuf)> {
    let mut db_salts: Vec<([u8; 16], PathBuf)> = Vec::new();
    for account in accounts {
        let db_storage = account.data_dir.join("db_storage");
        if !db_storage.exists() {
            continue;
        }

        for db_path in find_db_files(&db_storage) {
            if let Ok(salt) = wx_decrypt::read_db_salt(&db_path) {
                db_salts.push((salt, db_path));
            }
        }
    }
    db_salts
}

/// 把扫描结果按账号聚合为 KeyMaterial::EncKeys。
fn aggregate_results(
    scan_results: Vec<ScanResult>,
    accounts: &[AccountDirInfo],
) -> Result<Vec<MachCaptureResult>, KeychainError> {
    // Aggregate scan results by account: collect all (enc_key, salt) pairs per account.
    let mut account_pairs: HashMap<String, (AccountDirInfo, Vec<EncKeyPair>)> = HashMap::new();
    for sr in scan_results {
        if let Some(account) = accounts.iter().find(|a| {
            let db_storage = a.data_dir.join("db_storage");
            sr.db_path.starts_with(&db_storage)
        }) {
            let entry = account_pairs
                .entry(account.account_id.clone())
                .or_insert_with(|| (account.clone(), Vec::new()));
            entry.1.push(EncKeyPair {
                key: sr.enc_key,
                salt: sr.salt,
            });
        }
    }

    if account_pairs.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }

    let mut results: Vec<MachCaptureResult> = Vec::new();
    for (_account_id, (account, mut pairs)) in account_pairs {
        // Deduplicate by (salt, key) and sort for stable output.
        pairs.sort_by(|a, b| a.salt.cmp(&b.salt).then_with(|| a.key.cmp(&b.key)));
        pairs.dedup();

        if pairs.is_empty() {
            continue;
        }

        // Always use EncKeys as the canonical format, even for a single pair.
        results.push(MachCaptureResult {
            key_material: KeyMaterial::EncKeys(pairs),
            matched_account: account,
        });
    }

    if results.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }

    // Sort by account_id for stable cross-account output order.
    results.sort_by(|a, b| {
        a.matched_account
            .account_id
            .cmp(&b.matched_account.account_id)
    });

    Ok(results)
}
