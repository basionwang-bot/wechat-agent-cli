//! Windows 平台实现：进程检测、版本读取、数据目录探测、内存访问检查。
//!
//! 对应 macOS 侧的 `pgrep` / `defaults read` / 沙箱容器路径。

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

/// Windows 微信 4.x 进程名（3.x 旧版为 WeChat.exe，一并兼容）。
const WECHAT_PROCESS_NAMES: &[&str] = &["Weixin.exe", "WeChat.exe"];

/// 一个运行中的微信进程。
#[derive(Debug, Clone, Copy)]
pub struct WeixinProcess {
    pub pid: u32,
}

fn utf16_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn os_str_to_wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// 在进程快照中查找微信进程（Weixin.exe / WeChat.exe）。
pub fn find_weixin_process() -> Option<WeixinProcess> {
    find_weixin_processes().into_iter().next()
}

/// 枚举所有微信进程（Weixin.exe 可能同时存在主进程、渲染进程等多个实例）。
pub fn find_weixin_processes() -> Vec<WeixinProcess> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let _guard = HandleGuard(snapshot);

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    let mut found = Vec::new();
    if unsafe { Process32FirstW(snapshot, &mut entry) } != 0 {
        loop {
            let name = utf16_z_to_string(&entry.szExeFile);
            if WECHAT_PROCESS_NAMES
                .iter()
                .any(|n| name.eq_ignore_ascii_case(n))
            {
                found.push(WeixinProcess {
                    pid: entry.th32ProcessID,
                });
            }
            if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
                break;
            }
        }
    }
    found
}

/// 进程工作集大小（字节），用于在多个 Weixin.exe 中识别主进程。
pub fn process_memory_size(pid: u32) -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let _guard = HandleGuard(handle);

    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let ok = unsafe {
        GetProcessMemoryInfo(
            handle,
            &mut counters,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    };
    if ok == 0 {
        return None;
    }
    Some(counters.WorkingSetSize as u64)
}

/// 通过 PID 取进程可执行文件完整路径。
pub fn process_exe_path(pid: u32) -> Option<PathBuf> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let _guard = HandleGuard(handle);

    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(
        &buf[..len as usize],
    )))
}

/// 读取 exe 文件版本资源中的 ProductVersion（语言无关，走 VS_FIXEDFILEINFO）。
pub fn exe_product_version(path: &Path) -> Option<String> {
    let wide = os_str_to_wide(path.as_os_str());

    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), std::ptr::null_mut()) };
    if size == 0 {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    if unsafe { GetFileVersionInfoW(wide.as_ptr(), 0, size, data.as_mut_ptr() as *mut _) } == 0 {
        return None;
    }

    let root: Vec<u16> = "\\".encode_utf16().chain(std::iter::once(0)).collect();
    let mut info_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut info_len: u32 = 0;
    if unsafe {
        VerQueryValueW(
            data.as_ptr() as *const _,
            root.as_ptr(),
            &mut info_ptr,
            &mut info_len,
        )
    } == 0
    {
        return None;
    }
    if info_ptr.is_null() || (info_len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
        return None;
    }

    let info = unsafe { &*(info_ptr as *const VS_FIXEDFILEINFO) };
    // 0xFEEF04BD 是 VS_FIXEDFILEINFO 的固定签名
    if info.dwSignature != 0xFEEF04BD {
        return None;
    }
    let ms = info.dwProductVersionMS;
    let ls = info.dwProductVersionLS;
    Some(format!(
        "{}.{}.{}.{}",
        ms >> 16,
        ms & 0xFFFF,
        ls >> 16,
        ls & 0xFFFF
    ))
}

/// 检查当前进程是否有权限读取目标进程内存（密钥提取的前置条件）。
pub fn can_read_process_memory(pid: u32) -> bool {
    let handle =
        unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    unsafe {
        CloseHandle(handle);
    }
    true
}

/// 探测 Windows 微信 4.x 的数据根目录（xwechat_files）候选列表。
///
/// 顺序：
/// 1. `%APPDATA%\Tencent\xwechat\config\*.ini` 中记录的文件保存路径（纯文本，
///    如 `C:\Users\foo`，微信「设置 → 文件管理」里改的就是它）；
/// 2. 默认位置 `Documents\xwechat_files`；
/// 3. 兜底 `%USERPROFILE%\xwechat_files`（部分迁移场景）。
///
/// 便携/测试模式（`WX_CLI_HOME` 已设置）下不读真实 APPDATA，只在
/// 该根目录内探测，保证与真实系统状态隔离。
pub fn data_root_candidates(home: &Path) -> Vec<PathBuf> {
    if std::env::var_os("WX_CLI_HOME").is_some_and(|v| !v.is_empty()) {
        return vec![
            home.join(r"Documents\xwechat_files"),
            home.join("xwechat_files"),
        ];
    }

    let mut roots: Vec<PathBuf> = Vec::new();

    if let Some(appdata) = std::env::var_os("APPDATA") {
        let config_dir = PathBuf::from(appdata).join(r"Tencent\xwechat\config");
        if let Ok(entries) = std::fs::read_dir(&config_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "ini") {
                    if let Ok(content) = std::fs::read_to_string(&path) {
                        let trimmed = content.trim();
                        if !trimmed.is_empty() {
                            roots.push(PathBuf::from(trimmed).join("xwechat_files"));
                        }
                    }
                }
            }
        }
    }

    roots.push(home.join(r"Documents\xwechat_files"));
    roots.push(home.join("xwechat_files"));

    roots.dedup();
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_weixin_process_does_not_panic() {
        // 不保证机器上装着微信，只验证调用不崩溃
        let _ = find_weixin_process();
    }

    #[test]
    fn data_root_candidates_contains_defaults() {
        let roots = data_root_candidates(Path::new(r"C:\Users\test"));
        assert!(roots
            .iter()
            .any(|r| r.ends_with(r"Documents\xwechat_files")));
        assert!(roots
            .iter()
            .any(|r| r == &Path::new(r"C:\Users\test\xwechat_files")));
    }
}
