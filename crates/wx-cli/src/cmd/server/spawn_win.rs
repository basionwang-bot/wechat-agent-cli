//! Windows 守护进程 spawn：通过 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 精确控制
//! 子进程继承的句柄（仅三个 stdio）。
//!
//! 背景：Rust 的 `std::process::Command` 在重定向 stdio 时会以
//! `bInheritHandles=TRUE` 创建子进程，子进程会继承父进程**所有**可继承句柄。
//! 若 `server run` 自身是被管道捕获启动的（集成测试 `.output()`、CI、
//! 任务编排器等），这些管道句柄会泄漏进常驻的 server worker，导致上层进程
//! 永远等不到管道 EOF（表现为调用方挂死）。

use std::ffi::OsStr;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    InitializeProcThreadAttributeList, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

pub struct SpawnedProcess {
    handle: HANDLE,
    pid: u32,
}

impl SpawnedProcess {
    pub fn id(&self) -> u32 {
        self.pid
    }

    /// 非阻塞等待：进程已退出则返回退出码。
    pub fn try_wait_exit(&self) -> Result<Option<u32>, Box<dyn std::error::Error>> {
        let r = unsafe { WaitForSingleObject(self.handle, 0) };
        if r == WAIT_OBJECT_0 {
            let mut code: u32 = 0;
            unsafe {
                GetExitCodeProcess(self.handle, &mut code);
            }
            Ok(Some(code))
        } else {
            Ok(None)
        }
    }

    pub fn kill(&self) {
        unsafe {
            TerminateProcess(self.handle, 1);
        }
    }
}

impl Drop for SpawnedProcess {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// 复制一个可继承的句柄副本（Rust 的 File 句柄默认不可继承）。
fn dup_inheritable(src: HANDLE) -> Result<HANDLE, Box<dyn std::error::Error>> {
    let mut out: HANDLE = std::ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            src,
            GetCurrentProcess(),
            &mut out,
            0,
            1, // bInheritHandle = TRUE
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(out)
}

/// 命令行参数引号处理（Windows 无 execvp 数组语义，需自行拼命令行）。
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// 以分离方式 spawn 当前 exe 的子命令，仅继承三个 stdio 句柄。
pub fn spawn_detached(
    exe: &Path,
    args: &[String],
    stdout_log: &Path,
    stderr_log: &Path,
) -> Result<SpawnedProcess, Box<dyn std::error::Error>> {
    use std::os::windows::io::AsRawHandle;

    // 1. 准备 stdio：stdin 指向 NUL，stdout/stderr 追加到日志文件
    let stdin_file = std::fs::File::open("NUL")?;
    let stdout_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(stdout_log)?;
    let stderr_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(stderr_log)?;

    let stdin_h = dup_inheritable(stdin_file.as_raw_handle() as HANDLE)?;
    let stdout_h = dup_inheritable(stdout_file.as_raw_handle() as HANDLE)?;
    let stderr_h = dup_inheritable(stderr_file.as_raw_handle() as HANDLE)?;

    let result = spawn_with_stdio(exe, args, stdin_h, stdout_h, stderr_h);

    // 父进程侧的句柄副本用完即关（子进程已持有自己的继承副本）
    unsafe {
        CloseHandle(stdin_h);
        CloseHandle(stdout_h);
        CloseHandle(stderr_h);
    }

    result
}

fn spawn_with_stdio(
    exe: &Path,
    args: &[String],
    stdin_h: HANDLE,
    stdout_h: HANDLE,
    stderr_h: HANDLE,
) -> Result<SpawnedProcess, Box<dyn std::error::Error>> {
    use std::os::windows::ffi::OsStrExt;

    // 2. 句柄继承白名单
    let mut attr_size: usize = 0;
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
    }
    if attr_size == 0 {
        return Err("InitializeProcThreadAttributeList size query failed".into());
    }
    let mut attr_buf = vec![0u8; attr_size];
    let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let mut allowed: [HANDLE; 3] = [stdin_h, stdout_h, stderr_h];
    let updated = unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            allowed.as_mut_ptr() as *mut _,
            std::mem::size_of_val(&allowed),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if updated == 0 {
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
        }
        return Err(std::io::Error::last_os_error().into());
    }

    // 3. STARTUPINFOEX + 命令行
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = stdin_h;
    si.StartupInfo.hStdOutput = stdout_h;
    si.StartupInfo.hStdError = stderr_h;
    si.lpAttributeList = attr_list;

    let mut cmdline_text = quote_arg(&exe.to_string_lossy());
    for arg in args {
        cmdline_text.push(' ');
        cmdline_text.push_str(&quote_arg(arg));
    }
    let mut cmdline: Vec<u16> = OsStr::new(&cmdline_text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let created = unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // bInheritHandles = TRUE（配合白名单只继承三个 stdio）
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            std::ptr::null(), // 继承父进程环境变量
            std::ptr::null(),
            &mut si.StartupInfo,
            &mut pi,
        )
    };

    unsafe {
        DeleteProcThreadAttributeList(attr_list);
    }

    if created == 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    unsafe {
        CloseHandle(pi.hThread);
    }

    Ok(SpawnedProcess {
        handle: pi.hProcess,
        pid: pi.dwProcessId,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_arg_rules() {
        assert_eq!(quote_arg("plain"), "plain");
        assert_eq!(quote_arg("has space"), "\"has space\"");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(
            quote_arg("C:\\path with space\\"),
            "\"C:\\path with space\\\\\""
        );
    }
}
