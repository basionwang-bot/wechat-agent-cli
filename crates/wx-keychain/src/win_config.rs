//! Windows 微信 4.1+ 密钥提取：`Config.Cipher` 运行时对象扫描。
//!
//! 背景：微信 4.1+ 不再在进程内存中缓存明文 raw key（老的 `x'<hex>'` 全文
//! 扫描因此失效），但 WCDB 的 Cipher 配置对象仍留在内存里，其中
//! `x'<64hex key><32hex salt>'` 片段被固定的 32 字节 XOR 掩码混淆。
//!
//! 定位链（参考 wcdb-key-tool 的 Windows 路线，该路线已验证到 4.1.11）：
//! 1. 全文搜索 `com.Tencent.WCDB.Config.Cipher` 字符串 → needle 地址
//! 2. 搜索 `<needle_addr:u64le><len:u64le>` 引用 → string 对象（map 节点内）
//! 3. 节点校验后取 `node+0x28` → Config 对象指针
//! 4. `config+0x88` 处的子对象给出 blob 指针和长度
//! 5. blob 用 XOR 掩码解码，正则提取 `x'<hex>'` 候选
//! 6. 数据库首页 HMAC 校验（唯一可信判据）

use std::collections::HashSet;
use std::path::Path;

use crate::error::KeychainError;
use crate::mach_vm::reader::{MemRegion, MemoryReader};
use crate::mach_vm::scanner::ScanResult;

/// WCDB Cipher 配置项名称（内存中的 ASCII 字符串）。
const NEEDLE: &[u8] = b"com.Tencent.WCDB.Config.Cipher";

/// 配置 blob 的固定 32 字节 XOR 掩码（4.1.x 的混淆手段）。
const XOR_MASK: [u8; 32] = [
    0xd2, 0xc7, 0x44, 0x24, 0x58, 0x02, 0x00, 0x00, //
    0x00, 0x48, 0x89, 0x44, 0x24, 0x50, 0x48, 0x8b, //
    0x45, 0x00, 0x48, 0x84, 0x4c, 0x24, 0x48, 0x48, //
    0x89, 0x44, 0x25, 0x40, 0x48, 0x58, 0x4c, 0x24,
];

/// 64 位 Windows 用户态地址上限（用于指针合法性判断）。
const MAX_USER_ADDR: u64 = 0x0000_8000_0000_0000;
/// 配置 blob 的合理长度上限。
const BLOB_MAX: u64 = 1024;

fn u64_le(data: &[u8], offset: usize) -> u64 {
    if offset + 8 > data.len() {
        return 0;
    }
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

/// 分块读取所有区域并搜索 needle 的全部出现地址。
fn find_all<R: MemoryReader>(reader: &R, regions: &[MemRegion], needle: &[u8]) -> Vec<u64> {
    const CHUNK: usize = 2 * 1024 * 1024;
    let overlap = needle.len().saturating_sub(1);
    let mut hits = Vec::new();
    let mut seen = HashSet::new();

    for region in regions {
        let region_len = (region.end - region.start) as usize;
        let mut offset = 0usize;
        let mut carry: Vec<u8> = Vec::new();

        while offset < region_len {
            let read_len = CHUNK.min(region_len - offset);
            let chunk = match reader.read_bytes(region.start + offset as u64, read_len) {
                Ok(c) => c,
                Err(_) => {
                    offset += read_len;
                    carry.clear();
                    continue;
                }
            };
            let scan_buf = if carry.is_empty() {
                chunk.clone()
            } else {
                let mut b = carry.clone();
                b.extend_from_slice(&chunk);
                b
            };
            // carry 比 needle 短 1 字节，跨块命中不可能在上一轮完整出现过，
            // 所以直接上报全部命中，按绝对地址去重即可
            let base = region.start + offset as u64 - (scan_buf.len() - chunk.len()) as u64;
            for pos in memchr::memmem::find_iter(&scan_buf, needle) {
                let addr = base + pos as u64;
                if seen.insert(addr) {
                    hits.push(addr);
                }
            }
            carry = if scan_buf.len() > overlap {
                scan_buf[scan_buf.len() - overlap..].to_vec()
            } else {
                scan_buf
            };
            offset += read_len;
        }
    }
    hits
}

/// 启发式：32 字节看起来像随机密钥（>=15 种不同字节、非全 0/全 FF）。
fn probable_key(key: &[u8; 32]) -> bool {
    let distinct: HashSet<u8> = key.iter().copied().collect();
    distinct.len() >= 15 && key != &[0u8; 32] && key != &[0xFFu8; 32]
}

/// 从解码后的 blob 中提取 (key, 可选内嵌 salt) 候选。
fn extract_key_candidates(decoded: &[u8]) -> Vec<([u8; 32], Option<[u8; 16]>)> {
    let re = regex::bytes::Regex::new(r"[xX]'([0-9a-fA-F]{64,192})'").unwrap();
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for caps in re.captures_iter(decoded) {
        let run = caps.get(1).unwrap().as_bytes();
        let mut starts: Vec<usize> = vec![0];
        if run.len() > 96 {
            for i in (0..run.len() - 63).step_by(32) {
                starts.push(i);
            }
            starts.push(run.len() - 64);
        }
        for start in starts {
            if start + 64 > run.len() {
                continue;
            }
            let Ok(key_bytes) = hex::decode(&run[start..start + 64]) else {
                continue;
            };
            let key: [u8; 32] = key_bytes.as_slice().try_into().unwrap();
            if !probable_key(&key) {
                continue;
            }
            let salt: Option<[u8; 16]> = if start + 96 <= run.len() {
                hex::decode(&run[start + 64..start + 96])
                    .ok()
                    .and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok())
            } else {
                None
            };
            if seen.insert((key, salt)) {
                out.push((key, salt));
            }
        }
    }
    out
}

/// Config.Cipher 运行时扫描主入口。
pub fn scan_config_cipher<R: MemoryReader>(
    reader: &R,
    db_salts: &[([u8; 16], &Path)],
    params: &wx_decrypt::CryptoParams,
) -> Result<Vec<ScanResult>, KeychainError> {
    // 预读各数据库首页用于校验
    let mut db_pages: Vec<([u8; 16], &Path, Vec<u8>)> = Vec::new();
    for (salt, db_path) in db_salts {
        if let Ok(data) = std::fs::read(db_path) {
            if data.len() >= params.page_size {
                db_pages.push((*salt, *db_path, data[..params.page_size].to_vec()));
            }
        }
    }
    if db_pages.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }

    let regions = reader.rw_regions()?;
    let needle_addrs = find_all(reader, &regions, NEEDLE);
    if needle_addrs.is_empty() {
        return Ok(Vec::new());
    }
    let needle_set: HashSet<u64> = needle_addrs.iter().copied().collect();

    let mut results = Vec::new();
    let mut seen: HashSet<([u8; 32], [u8; 16])> = HashSet::new();
    let mut seen_blobs: HashSet<u64> = HashSet::new();

    for needle_addr in &needle_addrs {
        // string 对象引用模式：<ptr:u64le><len:u64le>
        let mut pat = [0u8; 16];
        pat[..8].copy_from_slice(&needle_addr.to_le_bytes());
        pat[8..].copy_from_slice(&(NEEDLE.len() as u64).to_le_bytes());

        for ref_addr in find_all(reader, &regions, &pat) {
            let Some(node_base) = ref_addr.checked_sub(0x10) else {
                continue;
            };
            let Ok(node) = reader.read_bytes(node_base, 0x50) else {
                continue;
            };
            // 节点校验：string 数据指针必须是某个 needle 地址，长度匹配
            if !needle_set.contains(&u64_le(&node, 0x10)) {
                continue;
            }
            if u64_le(&node, 0x18) != NEEDLE.len() as u64 {
                continue;
            }
            let config_ptr = u64_le(&node, 0x28);
            if !(0x10000..MAX_USER_ADDR).contains(&config_ptr) {
                continue;
            }
            let Ok(obj) = reader.read_bytes(config_ptr + 0x88, 0x28) else {
                continue;
            };
            if obj.len() < 0x18 {
                continue;
            }
            let data_ptr = u64_le(&obj, 0x8);
            let data_len = u64_le(&obj, 0x10);
            if data_len == 0
                || data_len > BLOB_MAX
                || !(0x10000..MAX_USER_ADDR).contains(&data_ptr)
            {
                continue;
            }
            if !seen_blobs.insert(data_ptr) {
                continue;
            }
            let Ok(blob) = reader.read_bytes(data_ptr, data_len as usize) else {
                continue;
            };
            if blob.len() != data_len as usize {
                continue;
            }

            let decoded: Vec<u8> = blob
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ XOR_MASK[i % 32])
                .collect();

            for (key, embedded_salt) in extract_key_candidates(&decoded) {
                for (salt, db_path, first_page) in &db_pages {
                    if let Some(s) = embedded_salt {
                        if s != *salt {
                            continue;
                        }
                    }
                    if wx_decrypt::validate_enc_key(first_page, &key, salt, params)
                        && seen.insert((key, *salt))
                    {
                        results.push(ScanResult {
                            enc_key: key,
                            salt: *salt,
                            db_path: db_path.to_path_buf(),
                        });
                        if embedded_salt.is_some() {
                            break;
                        }
                    }
                }
            }
        }
    }

    // 交叉验证：同账号其余数据库共用密钥（盐不同）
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

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mach_vm::reader::MemRegion;

    /// 稀疏地址空间的 mock reader：一块从 0 开始的平坦内存。
    struct FlatMock {
        data: Vec<u8>,
    }

    impl FlatMock {
        fn new(size: usize) -> Self {
            Self {
                data: vec![0u8; size],
            }
        }
        fn write(&mut self, addr: usize, bytes: &[u8]) {
            self.data[addr..addr + bytes.len()].copy_from_slice(bytes);
        }
    }

    impl MemoryReader for FlatMock {
        fn rw_regions(&self) -> Result<Vec<MemRegion>, KeychainError> {
            Ok(vec![MemRegion {
                start: 0,
                end: self.data.len() as u64,
            }])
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

    /// 构造带 SQLite 头的加密页一。
    fn build_page1(enc_key: &[u8; 32], salt: &[u8; 16]) -> Vec<u8> {
        use aes::cipher::{block_padding::NoPadding, BlockModeEncrypt, KeyIvInit};
        use hmac::{Hmac, Mac};
        use sha2::Sha512;

        let params = &wx_decrypt::MACOS_4_1_7_31;
        let iv = [0x42u8; 16];
        let data_len = params.page_size - params.reserve - params.salt_size;
        let mut plaintext = vec![0u8; data_len];
        plaintext[..16].copy_from_slice(b"SQLite format 3\0");

        let mut ciphertext = plaintext;
        type Enc = cbc::Encryptor<aes::Aes256>;
        Enc::new(enc_key.into(), (&iv).into())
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
    fn config_cipher_scan_finds_xor_masked_key() {
        // 密钥必须有足够的字节多样性才能通过 probable_key 启发式过滤
        let enc_key: [u8; 32] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc,
            0xcd, 0xde, 0xef, 0xf0,
        ];
        let salt = [0x07u8; 16];

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("message_0.db");
        std::fs::write(&db_path, build_page1(&enc_key, &salt)).unwrap();

        // 构造一块平坦内存，手工布置整条指针链
        let mut mem = FlatMock::new(0x100000);

        // 1) needle 字符串
        let needle_addr = 0x5000usize;
        mem.write(needle_addr, NEEDLE);

        // 2) string 对象引用：<needle_addr><len> 位于 0x8010，节点在 ref-0x10 = 0x8000
        let ref_addr = 0x8010usize;
        let mut pat = [0u8; 16];
        pat[..8].copy_from_slice(&(needle_addr as u64).to_le_bytes());
        pat[8..].copy_from_slice(&(NEEDLE.len() as u64).to_le_bytes());
        mem.write(ref_addr, &pat);
        // node+0x10 = needle_addr（即 ref 处），node+0x18 = len，node+0x28 = config_ptr
        // ref_addr 正好是 node+0x10，所以前两个字段已就位，只需写 config_ptr
        let config_ptr = 0x20000u64;
        mem.write(ref_addr + 0x18, &config_ptr.to_le_bytes());

        // 3) config+0x88 子对象：+0x8 data_ptr, +0x10 data_len
        let blob_plain = format!(
            "garbage!x'{}{}'more",
            hex::encode(enc_key),
            hex::encode(salt)
        );
        let blob: Vec<u8> = blob_plain
            .bytes()
            .enumerate()
            .map(|(i, b)| b ^ XOR_MASK[i % 32])
            .collect();
        let data_ptr = 0x40000u64;
        mem.write(data_ptr as usize, &blob);
        let obj_addr = (config_ptr + 0x88) as usize;
        mem.write(obj_addr + 0x8, &data_ptr.to_le_bytes());
        mem.write(obj_addr + 0x10, &(blob.len() as u64).to_le_bytes());

        let results = scan_config_cipher(
            &mem,
            &[(salt, db_path.as_path())],
            &wx_decrypt::MACOS_4_1_7_31,
        )
        .unwrap();

        assert_eq!(results.len(), 1, "results: {results:?}");
        assert_eq!(results[0].enc_key, enc_key);
        assert_eq!(results[0].salt, salt);
    }
}
