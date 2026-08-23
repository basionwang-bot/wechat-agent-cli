use std::collections::HashSet;
use std::path::Path;

use crate::error::KeychainError;
use crate::mach_vm::pattern::{scan_chunk, FoundKey, MAX_PATTERN_BYTES};
use crate::mach_vm::reader::MemoryReader;

/// The maximum supported pattern is `x'<192 hex>'` = 195 bytes.
/// Keep `MAX_PATTERN_BYTES - 1` bytes so chunk-boundary matches are not missed.
const OVERLAP: usize = MAX_PATTERN_BYTES - 1;

/// Default chunk size for reading memory regions.
const CHUNK_SIZE: usize = 2 * 1024 * 1024; // 2 MiB

/// A validated scan result: enc_key + salt matched to a specific DB file.
#[derive(Debug, Clone)]
pub struct ScanResult {
    pub enc_key: [u8; 32],
    pub salt: [u8; 16],
    pub db_path: std::path::PathBuf,
}

/// Scan process memory for enc_key candidates, match them against known DB salts,
/// and HMAC-validate each match.
pub struct MemoryScanner<R: MemoryReader> {
    reader: R,
}

impl<R: MemoryReader + Sync> MemoryScanner<R> {
    pub fn new(reader: R) -> Self {
        Self { reader }
    }

    /// Scan all RW regions for supported SQL hex literal patterns, then match
    /// candidates against known DB salts via HMAC validation.
    pub fn scan(
        &self,
        db_salts: &[([u8; 16], &Path)],
        params: &wx_decrypt::CryptoParams,
    ) -> Result<Vec<ScanResult>, KeychainError> {
        let regions = self.reader.rw_regions()?;
        let candidates = self.scan_regions(&regions)?;

        let mut results = Vec::new();
        let mut seen = HashSet::new();

        for found in &candidates {
            self.validate_candidate(found, db_salts, params, &mut results, &mut seen);
        }

        self.cross_validate_known_keys(db_salts, params, &mut results, &mut seen);

        // x'...' 十六进制文本模式是 macOS 客户端的特征；Windows 客户端内存中通常
        // 只有原始 32 字节密钥。模式扫描无果时，退回到盐值锚定扫描。
        if results.is_empty() {
            results = self.scan_regions_salt_anchored(&regions, db_salts, params);
        }

        // 盐值锚定也无果（盐值在内存中仅存于元数据结构、附近没有密钥）时，
        // 尝试全局搜索 64 字符十六进制串（密钥可能以 hex 文本形式存放）。
        if results.is_empty() {
            results = self.scan_regions_hex_keys(&regions, db_salts, params);
        }

        // 最后用 AES 快速校验做全内存暴力扫描。
        if results.is_empty() {
            results = self.scan_regions_bruteforce(&regions, db_salts, params);
        }

        Ok(results)
    }

    /// 预读各数据库首页（含盐值、IV、HMAC），供锚定/暴力扫描复用。
    fn load_db_pages<'a>(
        db_salts: &[([u8; 16], &'a Path)],
        params: &wx_decrypt::CryptoParams,
    ) -> Vec<([u8; 16], &'a Path, Vec<u8>)> {
        let mut db_pages = Vec::new();
        for (salt, db_path) in db_salts {
            if let Ok(data) = std::fs::read(db_path) {
                if data.len() >= params.page_size {
                    db_pages.push((*salt, *db_path, data[..params.page_size].to_vec()));
                }
            }
        }
        db_pages
    }

    /// 盐值锚定扫描：在内存中直接搜索各数据库的 16 字节盐值，
    /// 把命中点前后 WINDOW 范围内的每个 32 字节窗口当作候选密钥验证；
    /// 窗口内的 64 字符十六进制串也会解码后验证（密钥可能以 hex 字符串形式存放）。
    /// 用于内存中没有 `x'<hex>'` 文本模式的平台（Windows 微信）。
    fn scan_regions_salt_anchored(
        &self,
        regions: &[crate::mach_vm::MemRegion],
        db_salts: &[([u8; 16], &Path)],
        params: &wx_decrypt::CryptoParams,
    ) -> Vec<ScanResult> {
        // 盐值在内存中通常存于某种元数据结构体里，密钥可能在同一结构体的较远处
        const WINDOW: usize = 4096;
        const CARRY: usize = 16 + WINDOW;

        let db_pages = Self::load_db_pages(db_salts, params);
        if db_pages.is_empty() {
            return Vec::new();
        }

        let mut results = Vec::new();
        let mut seen = HashSet::new();

        for region in regions {
            let region_len = (region.end - region.start) as usize;
            if region_len == 0 {
                continue;
            }

            let mut offset: u64 = 0;
            let mut carry: Vec<u8> = Vec::new();

            while (offset as usize) < region_len {
                let read_len = CHUNK_SIZE.min(region_len - offset as usize);
                let chunk = match self.reader.read_bytes(region.start + offset, read_len) {
                    Ok(data) => data,
                    Err(_) => {
                        offset += read_len as u64;
                        carry.clear();
                        continue;
                    }
                };

                let scan_buf = if carry.is_empty() {
                    chunk.clone()
                } else {
                    let mut buf = carry.clone();
                    buf.extend_from_slice(&chunk);
                    buf
                };

                for (salt, db_path, first_page) in &db_pages {
                    for hit in memchr::memmem::find_iter(&scan_buf, salt) {
                        let win_start = hit.saturating_sub(WINDOW);
                        let win_end = (hit + 16 + WINDOW).min(scan_buf.len());
                        if win_end - win_start < 32 {
                            continue;
                        }
                        let window = &scan_buf[win_start..win_end];

                        // 候选一：原始 32 字节窗口
                        for pos in 0..=(window.len() - 32) {
                            let candidate: &[u8; 32] = window[pos..pos + 32].try_into().unwrap();
                            if wx_decrypt::validate_enc_key(first_page, candidate, salt, params)
                                && seen.insert((*candidate, *salt))
                            {
                                results.push(ScanResult {
                                    enc_key: *candidate,
                                    salt: *salt,
                                    db_path: db_path.to_path_buf(),
                                });
                            }
                        }

                        // 候选二：窗口内 64 字符十六进制串解码后的密钥
                        for run in hex_runs(window, 64) {
                            for off in 0..=(run.len() - 64) {
                                let text = &run[off..off + 64];
                                let Ok(decoded) = hex::decode(text) else {
                                    continue;
                                };
                                let candidate: &[u8; 32] = decoded.as_slice().try_into().unwrap();
                                if wx_decrypt::validate_enc_key(first_page, candidate, salt, params)
                                    && seen.insert((*candidate, *salt))
                                {
                                    results.push(ScanResult {
                                        enc_key: *candidate,
                                        salt: *salt,
                                        db_path: db_path.to_path_buf(),
                                    });
                                }
                            }
                        }
                    }
                }

                carry = if scan_buf.len() > CARRY {
                    scan_buf[scan_buf.len() - CARRY..].to_vec()
                } else {
                    scan_buf
                };

                offset += read_len as u64;
            }
        }

        // 交叉验证：一个密钥通常能打开同账号所有数据库（各自盐值不同）
        if !results.is_empty() {
            let matched_salts: HashSet<[u8; 16]> = results.iter().map(|r| r.salt).collect();
            let known_keys: HashSet<[u8; 32]> = results.iter().map(|r| r.enc_key).collect();
            for (salt, db_path, first_page) in &db_pages {
                if matched_salts.contains(salt) {
                    continue;
                }
                for enc_key in &known_keys {
                    if wx_decrypt::validate_enc_key(first_page, enc_key, salt, params)
                        && seen.insert((*enc_key, *salt))
                    {
                        results.push(ScanResult {
                            enc_key: *enc_key,
                            salt: *salt,
                            db_path: db_path.to_path_buf(),
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    /// 全局 hex 扫描：搜索内存中所有 >=64 字符的十六进制文本，
    /// 解码前 64 字符为 32 字节候选密钥并校验。
    /// 覆盖"密钥以裸 hex 字符串存放（无 x'...' 包装）"的情形。
    fn scan_regions_hex_keys(
        &self,
        regions: &[crate::mach_vm::MemRegion],
        db_salts: &[([u8; 16], &Path)],
        params: &wx_decrypt::CryptoParams,
    ) -> Vec<ScanResult> {
        const CARRY: usize = 256;

        let db_pages = Self::load_db_pages(db_salts, params);
        if db_pages.is_empty() {
            return Vec::new();
        }

        // 每个账号一个参考库（与暴力扫描相同的选择逻辑）
        let mut refs: Vec<([u8; 16], &Path, &[u8])> = Vec::new();
        let mut seen_parents = HashSet::new();
        for (salt, db_path, first_page) in &db_pages {
            if db_path.file_name().is_some_and(|n| n == "message_0.db") {
                let parent = db_path.parent().map(|p| p.as_os_str().to_owned());
                if seen_parents.insert(parent) {
                    refs.push((*salt, *db_path, first_page.as_slice()));
                }
            }
        }
        if refs.is_empty() {
            let (salt, db_path, first_page) = &db_pages[0];
            refs.push((*salt, *db_path, first_page.as_slice()));
        }

        let mut results = Vec::new();
        let mut seen = HashSet::new();

        for region in regions {
            let region_len = (region.end - region.start) as usize;
            if region_len == 0 {
                continue;
            }

            let mut offset: u64 = 0;
            let mut carry: Vec<u8> = Vec::new();

            while (offset as usize) < region_len {
                let read_len = CHUNK_SIZE.min(region_len - offset as usize);
                let chunk = match self.reader.read_bytes(region.start + offset, read_len) {
                    Ok(data) => data,
                    Err(_) => {
                        offset += read_len as u64;
                        carry.clear();
                        continue;
                    }
                };

                let scan_buf = if carry.is_empty() {
                    chunk.clone()
                } else {
                    let mut buf = carry.clone();
                    buf.extend_from_slice(&chunk);
                    buf
                };

                for run in hex_runs(&scan_buf, 64) {
                    for off in 0..=(run.len() - 64) {
                        let Ok(decoded) = hex::decode(&run[off..off + 64]) else {
                            continue;
                        };
                        let candidate: &[u8; 32] = decoded.as_slice().try_into().unwrap();
                        for (salt, db_path, first_page) in &refs {
                            if wx_decrypt::quick_check_page1(first_page, candidate, params)
                                && wx_decrypt::validate_enc_key(first_page, candidate, salt, params)
                                && seen.insert((*candidate, *salt))
                            {
                                results.push(ScanResult {
                                    enc_key: *candidate,
                                    salt: *salt,
                                    db_path: db_path.to_path_buf(),
                                });
                                break;
                            }
                        }
                    }
                }

                carry = if scan_buf.len() > CARRY {
                    scan_buf[scan_buf.len() - CARRY..].to_vec()
                } else {
                    scan_buf
                };

                offset += read_len as u64;
            }
        }

        // 交叉验证扩展到其余数据库
        if !results.is_empty() {
            let matched_salts: HashSet<[u8; 16]> = results.iter().map(|r| r.salt).collect();
            let known_keys: HashSet<[u8; 32]> = results.iter().map(|r| r.enc_key).collect();
            for (salt, db_path, first_page) in &db_pages {
                if matched_salts.contains(salt) {
                    continue;
                }
                for enc_key in &known_keys {
                    if wx_decrypt::validate_enc_key(first_page, enc_key, salt, params)
                        && seen.insert((*enc_key, *salt))
                    {
                        results.push(ScanResult {
                            enc_key: *enc_key,
                            salt: *salt,
                            db_path: db_path.to_path_buf(),
                        });
                        break;
                    }
                }
            }
        }

        results
    }
    /// 全内存暴力扫描：把每个 32 字节窗口当作候选密钥，
    /// 先用 [`wx_decrypt::quick_check_page1`]（单次 AES 块解密）预过滤，
    /// 通过后再做完整 HMAC 校验。多线程（rayon）并行扫描各内存区域。
    ///
    /// 这是最后的兜底手段，成本远高于模式/锚定扫描。
    fn scan_regions_bruteforce(
        &self,
        regions: &[crate::mach_vm::MemRegion],
        db_salts: &[([u8; 16], &Path)],
        params: &wx_decrypt::CryptoParams,
    ) -> Vec<ScanResult> {
        use rayon::prelude::*;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        let db_pages = Self::load_db_pages(db_salts, params);
        if db_pages.is_empty() {
            return Vec::new();
        }

        // 每个账号取一个参考库（message_0.db 优先），暴力扫描时逐账号试配
        let mut refs: Vec<([u8; 16], &Path, &[u8])> = Vec::new();
        let mut seen_parents = HashSet::new();
        for (salt, db_path, first_page) in &db_pages {
            if db_path.file_name().is_some_and(|n| n == "message_0.db") {
                let parent = db_path.parent().map(|p| p.as_os_str().to_owned());
                if seen_parents.insert(parent) {
                    refs.push((*salt, *db_path, first_page.as_slice()));
                }
            }
        }
        if refs.is_empty() {
            let (salt, db_path, first_page) = &db_pages[0];
            refs.push((*salt, *db_path, first_page.as_slice()));
        }

        let found_count = AtomicUsize::new(0);
        let results = Mutex::new(Vec::<ScanResult>::new());
        let seen = Mutex::new(HashSet::<([u8; 32], [u8; 16])>::new());

        regions.par_iter().for_each(|region| {
            let region_len = (region.end - region.start) as usize;
            let mut offset = 0usize;

            while offset < region_len {
                if found_count.load(Ordering::Relaxed) as usize >= refs.len() {
                    return; // 所有账号的密钥都已找到，提前收工
                }
                let read_len = CHUNK_SIZE.min(region_len - offset);
                // 多读 31 字节覆盖跨块窗口
                let want = (read_len + 31).min(region_len - offset);
                let buf = match self.reader.read_bytes(region.start + offset as u64, want) {
                    Ok(b) => b,
                    Err(_) => {
                        offset += read_len;
                        continue;
                    }
                };
                if buf.len() < 32 {
                    offset += read_len;
                    continue;
                }

                for pos in 0..=(buf.len() - 32) {
                    let window = &buf[pos..pos + 32];
                    // 廉价预过滤：全零页 / 纯 ASCII 文本区域不可能是原始密钥
                    if window[..16].iter().all(|&b| b == 0) {
                        continue;
                    }
                    if window.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                        continue;
                    }
                    let candidate: &[u8; 32] = window.try_into().unwrap();

                    for (salt, db_path, first_page) in &refs {
                        if wx_decrypt::quick_check_page1(first_page, candidate, params)
                            && wx_decrypt::validate_enc_key(first_page, candidate, salt, params)
                        {
                            let mut seen = seen.lock().unwrap();
                            if seen.insert((*candidate, *salt)) {
                                results.lock().unwrap().push(ScanResult {
                                    enc_key: *candidate,
                                    salt: *salt,
                                    db_path: db_path.to_path_buf(),
                                });
                                found_count.fetch_add(1, Ordering::Relaxed);
                            }
                            break;
                        }
                    }
                }

                offset += read_len;
            }
        });

        let mut results = results.into_inner().unwrap();
        let mut seen = seen.into_inner().unwrap();

        // 交叉验证扩展到其余数据库
        if !results.is_empty() {
            let matched_salts: HashSet<[u8; 16]> = results.iter().map(|r| r.salt).collect();
            let known_keys: HashSet<[u8; 32]> = results.iter().map(|r| r.enc_key).collect();
            for (salt, db_path, first_page) in &db_pages {
                if matched_salts.contains(salt) {
                    continue;
                }
                for enc_key in &known_keys {
                    if wx_decrypt::validate_enc_key(first_page, enc_key, salt, params)
                        && seen.insert((*enc_key, *salt))
                    {
                        results.push(ScanResult {
                            enc_key: *enc_key,
                            salt: *salt,
                            db_path: db_path.to_path_buf(),
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn validate_candidate(
        &self,
        found: &FoundKey,
        db_salts: &[([u8; 16], &Path)],
        params: &wx_decrypt::CryptoParams,
        results: &mut Vec<ScanResult>,
        seen: &mut HashSet<([u8; 32], [u8; 16])>,
    ) {
        match found.salt {
            Some(salt_hint) => {
                for (salt, db_path) in db_salts {
                    if *salt != salt_hint {
                        continue;
                    }
                    if validate_key_for_db(&found.enc_key, salt, db_path, params)
                        && seen.insert((found.enc_key, *salt))
                    {
                        results.push(ScanResult {
                            enc_key: found.enc_key,
                            salt: *salt,
                            db_path: db_path.to_path_buf(),
                        });
                    }
                    break;
                }
            }
            None => {
                for (salt, db_path) in db_salts {
                    if validate_key_for_db(&found.enc_key, salt, db_path, params)
                        && seen.insert((found.enc_key, *salt))
                    {
                        results.push(ScanResult {
                            enc_key: found.enc_key,
                            salt: *salt,
                            db_path: db_path.to_path_buf(),
                        });
                    }
                }
            }
        }
    }

    fn cross_validate_known_keys(
        &self,
        db_salts: &[([u8; 16], &Path)],
        params: &wx_decrypt::CryptoParams,
        results: &mut Vec<ScanResult>,
        seen: &mut HashSet<([u8; 32], [u8; 16])>,
    ) {
        if results.is_empty() {
            return;
        }

        let matched_salts: HashSet<[u8; 16]> = results.iter().map(|r| r.salt).collect();
        let known_keys: HashSet<[u8; 32]> = results.iter().map(|r| r.enc_key).collect();

        for (salt, db_path) in db_salts {
            if matched_salts.contains(salt) {
                continue;
            }
            for enc_key in &known_keys {
                if validate_key_for_db(enc_key, salt, db_path, params)
                    && seen.insert((*enc_key, *salt))
                {
                    results.push(ScanResult {
                        enc_key: *enc_key,
                        salt: *salt,
                        db_path: db_path.to_path_buf(),
                    });
                    break;
                }
            }
        }
    }

    /// Scan all regions, returning deduplicated candidates.
    fn scan_regions(
        &self,
        regions: &[crate::mach_vm::MemRegion],
    ) -> Result<Vec<FoundKey>, KeychainError> {
        let mut seen = HashSet::new();
        let mut all_keys = Vec::new();

        for region in regions {
            let region_len = (region.end - region.start) as usize;
            if region_len == 0 {
                continue;
            }

            let mut offset: u64 = 0;
            let mut carry: Vec<u8> = Vec::new();

            while (offset as usize) < region_len {
                let read_len = CHUNK_SIZE.min(region_len - offset as usize);
                let chunk = match self.reader.read_bytes(region.start + offset, read_len) {
                    Ok(data) => data,
                    Err(_) => {
                        offset += read_len as u64;
                        carry.clear();
                        continue;
                    }
                };

                let scan_buf = if carry.is_empty() {
                    chunk.clone()
                } else {
                    let mut buf = carry.clone();
                    buf.extend_from_slice(&chunk);
                    buf
                };

                for found in scan_chunk(&scan_buf) {
                    if seen.insert(found.clone()) {
                        all_keys.push(found);
                    }
                }

                carry = if chunk.len() > OVERLAP {
                    chunk[chunk.len() - OVERLAP..].to_vec()
                } else {
                    chunk.clone()
                };

                offset += read_len as u64;
            }
        }

        Ok(all_keys)
    }
}

fn validate_key_for_db(
    enc_key: &[u8; 32],
    salt: &[u8; 16],
    db_path: &Path,
    params: &wx_decrypt::CryptoParams,
) -> bool {
    let first_page = match std::fs::read(db_path) {
        Ok(data) if data.len() >= params.page_size => data[..params.page_size].to_vec(),
        _ => return false,
    };

    wx_decrypt::validate_enc_key(&first_page, enc_key, salt, params)
}

/// 返回 buf 中所有长度 >= min_len 的连续 ASCII 十六进制字符片段。
fn hex_runs(buf: &[u8], min_len: usize) -> Vec<&[u8]> {
    let mut runs = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in buf.iter().enumerate() {
        if b.is_ascii_hexdigit() {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= min_len {
                runs.push(&buf[s..i]);
            }
        }
    }
    if let Some(s) = start {
        if buf.len() - s >= min_len {
            runs.push(&buf[s..]);
        }
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mach_vm::reader::MemRegion;
    use wx_decrypt::MACOS_4_1_7_31;

    struct MockReader {
        regions: Vec<MemRegion>,
        data: Vec<u8>,
    }

    impl MemoryReader for MockReader {
        fn rw_regions(&self) -> Result<Vec<MemRegion>, KeychainError> {
            Ok(self.regions.clone())
        }

        fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, KeychainError> {
            let start = addr as usize;
            let end = (start + len).min(self.data.len());
            if start >= self.data.len() {
                return Err(KeychainError::Other("out of bounds".into()));
            }
            Ok(self.data[start..end].to_vec())
        }
    }

    fn make_pattern(enc_key: &[u8; 32], salt: &[u8; 16]) -> Vec<u8> {
        format!("x'{}{}'", hex::encode(enc_key), hex::encode(salt)).into_bytes()
    }

    fn make_key_only_pattern(enc_key: &[u8; 32]) -> Vec<u8> {
        format!("x'{}'", hex::encode(enc_key)).into_bytes()
    }

    fn make_long_pattern(enc_key: &[u8; 32], middle_hex: &str, salt: &[u8; 16]) -> Vec<u8> {
        format!(
            "x'{}{}{}'",
            hex::encode(enc_key),
            middle_hex,
            hex::encode(salt)
        )
        .into_bytes()
    }

    fn build_first_page(enc_key: &[u8; 32], salt: &[u8; 16]) -> Vec<u8> {
        build_first_page_with_plaintext(
            enc_key,
            salt,
            &vec![
                0u8;
                MACOS_4_1_7_31.page_size - MACOS_4_1_7_31.reserve - MACOS_4_1_7_31.salt_size
            ],
        )
    }

    /// 构造一页带自定义明文内容的加密页一（明文前 16 字节应为 SQLite 头）。
    fn build_first_page_with_plaintext(
        enc_key: &[u8; 32],
        salt: &[u8; 16],
        plaintext: &[u8],
    ) -> Vec<u8> {
        use aes::cipher::{block_padding::NoPadding, BlockModeEncrypt, KeyIvInit};
        use hmac::{Hmac, Mac};
        use sha2::Sha512;

        let params = &MACOS_4_1_7_31;
        let iv = [0x42u8; 16];
        let data_len = params.page_size - params.reserve - params.salt_size;
        assert_eq!(plaintext.len(), data_len);

        let mut ciphertext = plaintext.to_vec();
        type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
        Aes256CbcEnc::new(enc_key.into(), (&iv).into())
            .encrypt_padded::<NoPadding>(&mut ciphertext, data_len)
            .unwrap();

        let mut page = vec![0u8; params.page_size];
        page[..params.salt_size].copy_from_slice(salt);
        page[params.salt_size..params.salt_size + data_len].copy_from_slice(&ciphertext);

        let iv_start = params.page_size - params.reserve;
        page[iv_start..iv_start + params.iv_size].copy_from_slice(&iv);

        let hmac_data_end = params.page_size - params.reserve + params.iv_size;
        let mac_key = wx_decrypt::kdf::derive_mac_key(enc_key, salt, params);
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&mac_key).unwrap();
        mac.update(&page[params.salt_size..hmac_data_end]);
        mac.update(&1u32.to_le_bytes());
        let hmac_result = mac.finalize().into_bytes();
        page[hmac_data_end..hmac_data_end + params.hmac_size]
            .copy_from_slice(&hmac_result[..params.hmac_size]);

        page
    }

    #[test]
    fn mock_reader_finds_valid_pattern() {
        let enc_key = [0xABu8; 32];
        let salt = [0x01u8; 16];

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        std::fs::write(&db_path, build_first_page(&enc_key, &salt)).unwrap();

        let mut data = vec![0u8; 1000];
        let pattern = make_pattern(&enc_key, &salt);
        data[100..100 + pattern.len()].copy_from_slice(&pattern);

        let scanner = MemoryScanner::new(MockReader {
            regions: vec![MemRegion {
                start: 0,
                end: data.len() as u64,
            }],
            data,
        });
        let results = scanner.scan(&[(salt, &db_path)], &MACOS_4_1_7_31).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].enc_key, enc_key);
        assert_eq!(results[0].salt, salt);
    }

    #[test]
    fn key_only_pattern_validates_against_known_dbs() {
        let enc_key = [0xABu8; 32];
        let salt = [0x01u8; 16];

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        std::fs::write(&db_path, build_first_page(&enc_key, &salt)).unwrap();

        let mut data = vec![0u8; 1000];
        let pattern = make_key_only_pattern(&enc_key);
        data[100..100 + pattern.len()].copy_from_slice(&pattern);

        let scanner = MemoryScanner::new(MockReader {
            regions: vec![MemRegion {
                start: 0,
                end: data.len() as u64,
            }],
            data,
        });
        let results = scanner.scan(&[(salt, &db_path)], &MACOS_4_1_7_31).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].salt, salt);
    }

    #[test]
    fn long_hex_pattern_uses_first_key_and_last_salt() {
        let enc_key = [0xCDu8; 32];
        let salt = [0x02u8; 16];

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        std::fs::write(&db_path, build_first_page(&enc_key, &salt)).unwrap();

        let mut data = vec![0u8; 2048];
        let pattern = make_long_pattern(&enc_key, &"a1".repeat(20), &salt);
        data[300..300 + pattern.len()].copy_from_slice(&pattern);

        let scanner = MemoryScanner::new(MockReader {
            regions: vec![MemRegion {
                start: 0,
                end: data.len() as u64,
            }],
            data,
        });
        let results = scanner.scan(&[(salt, &db_path)], &MACOS_4_1_7_31).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].enc_key, enc_key);
        assert_eq!(results[0].salt, salt);
    }

    #[test]
    fn cross_validation_reuses_known_key_for_missing_salt() {
        let enc_key = [0xAAu8; 32];
        let salt1 = [0x01u8; 16];
        let salt2 = [0x02u8; 16];

        let dir = tempfile::tempdir().unwrap();
        let db1 = dir.path().join("db1.db");
        let db2 = dir.path().join("db2.db");
        std::fs::write(&db1, build_first_page(&enc_key, &salt1)).unwrap();
        std::fs::write(&db2, build_first_page(&enc_key, &salt2)).unwrap();

        let mut data = vec![0u8; 1000];
        let pattern = make_pattern(&enc_key, &salt1);
        data[100..100 + pattern.len()].copy_from_slice(&pattern);

        let scanner = MemoryScanner::new(MockReader {
            regions: vec![MemRegion {
                start: 0,
                end: data.len() as u64,
            }],
            data,
        });
        let results = scanner
            .scan(
                &[(salt1, db1.as_path()), (salt2, db2.as_path())],
                &MACOS_4_1_7_31,
            )
            .unwrap();

        assert_eq!(results.len(), 2);
        let salts: Vec<_> = results.iter().map(|r| r.salt).collect();
        assert!(salts.contains(&salt1));
        assert!(salts.contains(&salt2));
    }

    #[test]
    fn pattern_spanning_chunks_found_via_overlap() {
        let enc_key = [0xEFu8; 32];
        let salt = [0x03u8; 16];

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        std::fs::write(&db_path, build_first_page(&enc_key, &salt)).unwrap();

        let pattern = make_long_pattern(&enc_key, &"a1".repeat(20), &salt);
        let split_point = CHUNK_SIZE - 100;
        let total_len = split_point + pattern.len();
        let mut data = vec![0u8; total_len];
        data[split_point..split_point + pattern.len()].copy_from_slice(&pattern);

        let scanner = MemoryScanner::new(MockReader {
            regions: vec![MemRegion {
                start: 0,
                end: data.len() as u64,
            }],
            data,
        });
        let results = scanner.scan(&[(salt, &db_path)], &MACOS_4_1_7_31).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].salt, salt);
    }

    /// 带正确 SQLite 头的加密页一（模拟真实数据库文件）。
    fn build_realistic_first_page(enc_key: &[u8; 32], salt: &[u8; 16]) -> Vec<u8> {
        let params = &MACOS_4_1_7_31;
        let data_len = params.page_size - params.reserve - params.salt_size;
        let mut plaintext = vec![0u8; data_len];
        plaintext[..16].copy_from_slice(b"SQLite format 3\0");
        build_first_page_with_plaintext(enc_key, salt, &plaintext)
    }

    #[test]
    fn quick_check_page1_accepts_correct_key_only() {
        let enc_key = [0xABu8; 32];
        let salt = [0x01u8; 16];
        let page = build_realistic_first_page(&enc_key, &salt);

        assert!(wx_decrypt::quick_check_page1(
            &page,
            &enc_key,
            &MACOS_4_1_7_31
        ));
        assert!(!wx_decrypt::quick_check_page1(
            &page,
            &[0xCDu8; 32],
            &MACOS_4_1_7_31
        ));
        // 全零明文页（无 SQLite 头）不应通过快速校验
        let zero_page = build_first_page(&enc_key, &salt);
        assert!(!wx_decrypt::quick_check_page1(
            &zero_page,
            &enc_key,
            &MACOS_4_1_7_31
        ));
    }

    #[test]
    fn bruteforce_finds_planted_raw_key() {
        let enc_key = [0xABu8; 32]; // 注意避开纯 ASCII（预过滤会跳过）
        let salt = [0x07u8; 16];

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("message_0.db");
        std::fs::write(&db_path, build_realistic_first_page(&enc_key, &salt)).unwrap();

        let mut data = vec![0u8; 8192];
        data[1000..1032].copy_from_slice(&enc_key);

        let scanner = MemoryScanner::new(MockReader {
            regions: vec![MemRegion {
                start: 0,
                end: data.len() as u64,
            }],
            data,
        });
        let regions = vec![MemRegion {
            start: 0,
            end: 8192,
        }];
        let results = scanner.scan_regions_bruteforce(
            &regions,
            &[(salt, db_path.as_path())],
            &MACOS_4_1_7_31,
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].enc_key, enc_key);
        assert_eq!(results[0].salt, salt);
    }
}
