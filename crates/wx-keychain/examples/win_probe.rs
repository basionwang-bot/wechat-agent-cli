//! Windows 内存诊断探针：验证扫描链路的每一环。
//!
//! 用法: wx-keychain --example win-probe -- <db文件路径>
//! 输出: 内存区域统计、盐值命中地址、命中点周围的 hex dump。

#[cfg(not(windows))]
fn main() {
    eprintln!("win-probe only works on Windows");
}

#[cfg(windows)]
use wx_keychain::mach_vm::reader::MemoryReader;

#[cfg(windows)]
fn main() {
    let db_path = std::env::args().nth(1).expect("usage: win-probe <db_path>");

    // 1. 读盐值
    let data = std::fs::read(&db_path).expect("read db file");
    let salt: [u8; 16] = data[..16].try_into().unwrap();
    eprintln!("[probe] db = {db_path}");
    eprintln!("[probe] salt = {}", hex::encode(salt));

    // 2. 找进程 + 附加
    let proc = wx_keychain::process_win::find_weixin_process().expect("Weixin.exe not running");
    eprintln!("[probe] pid = {}", proc.pid);
    let reader =
        wx_keychain::win_mem::WindowsProcessReader::attach(proc.pid).expect("attach failed");

    // 3. 区域统计
    let regions = reader.rw_regions().expect("rw_regions failed");
    let total: u64 = regions.iter().map(|r| r.end - r.start).sum();
    eprintln!(
        "[probe] {} writable regions, total {:.1} MiB",
        regions.len(),
        total as f64 / 1024.0 / 1024.0
    );

    // 4. 逐区域读并搜盐值
    let mut read_ok_bytes: u64 = 0;
    let mut read_fail_regions = 0u32;
    let mut hits = 0u32;
    let mut shown = 0u32;

    for region in &regions {
        let len = (region.end - region.start) as usize;
        let mut offset = 0usize;
        while offset < len {
            let want = (2 * 1024 * 1024).min(len - offset);
            match reader.read_bytes(region.start + offset as u64, want) {
                Ok(buf) => {
                    read_ok_bytes += buf.len() as u64;
                    for hit in memchr::memmem::find_iter(&buf, &salt) {
                        hits += 1;
                        let abs = region.start + offset as u64 + hit as u64;
                        if shown < 8 {
                            shown += 1;
                            let dump_start = hit.saturating_sub(96);
                            let dump_end = (hit + 16 + 96).min(buf.len());
                            eprintln!("[probe] HIT @ {abs:#x}");
                            for (i, b) in buf[dump_start..dump_end].chunks(16).enumerate() {
                                let row_addr = abs - (hit - dump_start) as u64 + (i * 16) as u64;
                                let hexs: Vec<String> =
                                    b.iter().map(|x| format!("{x:02x}")).collect();
                                eprintln!("    {row_addr:#014x}: {}", hexs.join(" "));
                            }
                        }
                    }
                }
                Err(_) => {
                    read_fail_regions += 1;
                }
            }
            offset += want;
        }
    }

    eprintln!(
        "[probe] read OK {:.1} MiB, failed chunks/regions: {read_fail_regions}",
        read_ok_bytes as f64 / 1024.0 / 1024.0
    );
    eprintln!("[probe] salt hits: {hits}");
    if hits == 0 {
        eprintln!("[probe] 盐值不在进程内存中 → 盐值锚定方案不可行，需要纯暴力搜索");
    } else {
        eprintln!("[probe] 盐值在内存中，请检查上方 dump 判断密钥与盐值的相对位置");
    }
}
