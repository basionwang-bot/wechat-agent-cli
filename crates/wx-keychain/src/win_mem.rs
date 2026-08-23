//! Windows 进程内存读取后端：OpenProcess + VirtualQueryEx + ReadProcessMemory。
//!
//! 实现 [`MemoryReader`] trait，对接 mach_vm 下平台无关的扫描/验证逻辑。
//! 只读内存，不向目标进程写入或注入任何东西。

use crate::error::KeychainError;
use crate::mach_vm::reader::{MemRegion, MemoryReader};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

/// 64 位 Windows 用户态地址空间上限。
const USER_SPACE_END: usize = 0x0000_7FFF_FFFF_FFFF;

pub struct WindowsProcessReader {
    handle: HANDLE,
}

impl WindowsProcessReader {
    /// 以只读方式附加到目标进程。权限不足（非管理员）时返回错误。
    pub fn attach(pid: u32) -> Result<Self, KeychainError> {
        let handle = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) };
        if handle.is_null() {
            return Err(KeychainError::Other(format!(
                "OpenProcess failed for pid {pid}: {} (可能需要以管理员权限运行)",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { handle })
    }
}

impl Drop for WindowsProcessReader {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

// ReadProcessMemory 是无状态的只读系统调用，同一句柄可安全地并发读取
//（暴力扫描用 rayon 多线程共享 reader）。
unsafe impl Sync for WindowsProcessReader {}

impl MemoryReader for WindowsProcessReader {
    fn rw_regions(&self) -> Result<Vec<MemRegion>, KeychainError> {
        let mut regions = Vec::new();
        let mut addr: usize = 0;

        loop {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let got = unsafe {
                VirtualQueryEx(
                    self.handle,
                    addr as *const _,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if got == 0 {
                break;
            }

            let base = mbi.BaseAddress as usize;
            let size = mbi.RegionSize;
            let end = base.saturating_add(size);

            // 所有已提交的可读区域（含 MEM_IMAGE：WCDB 的 Config 字符串常量
            // 就位于模块映像的只读数据段里，不能排除）
            let readable_protect = mbi.Protect
                & (PAGE_READONLY
                    | PAGE_READWRITE
                    | PAGE_WRITECOPY
                    | PAGE_EXECUTE_READ
                    | PAGE_EXECUTE_READWRITE
                    | PAGE_EXECUTE_WRITECOPY)
                != 0;
            let excluded = mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS) != 0;
            if mbi.State == MEM_COMMIT && readable_protect && !excluded && size > 0 {
                regions.push(MemRegion {
                    start: base as u64,
                    end: end as u64,
                });
            }

            if end <= addr || end >= USER_SPACE_END {
                break;
            }
            addr = end;
        }

        Ok(regions)
    }

    fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, KeychainError> {
        let mut buf = vec![0u8; len];
        let mut bytes_read: usize = 0;
        let ok = unsafe {
            ReadProcessMemory(
                self.handle,
                addr as *const _,
                buf.as_mut_ptr() as *mut _,
                len,
                &mut bytes_read,
            )
        };
        if ok == 0 {
            return Err(KeychainError::Other(format!(
                "ReadProcessMemory failed at {addr:#x}: {}",
                std::io::Error::last_os_error()
            )));
        }
        buf.truncate(bytes_read);
        Ok(buf)
    }
}
