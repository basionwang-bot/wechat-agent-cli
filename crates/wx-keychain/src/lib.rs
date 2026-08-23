pub mod account_id;
pub mod error;
pub mod lldb;
pub mod mach_vm;
pub mod nickname;
pub mod process;
#[cfg(windows)]
pub mod process_win;
pub mod script;
#[cfg(target_os = "macos")]
pub mod shadow;
pub mod store;
#[cfg(windows)]
pub mod win_config;
#[cfg(windows)]
pub mod win_mem;

pub use account_id::AccountId;
pub use error::KeychainError;
pub use lldb::{capture_key, capture_key_from_app, CaptureResult};
#[cfg(target_os = "macos")]
pub use mach_vm::{capture_key_mach, MachCaptureResult};
#[cfg(windows)]
pub use mach_vm::{capture_key_windows, MachCaptureResult};
pub use nickname::resolve_nickname;
pub use process::config_dir;
pub use process::detect_active_account;
pub use process::{
    ensure_supported_wechat_version, extract_base_wxid, find_account_dirs, find_account_dirs_under,
    find_wechat_pid, is_xwechat_files_root, wechat_data_roots, AccountDirInfo, ActiveAccount,
    DetectionSource, SUPPORTED_VERSION,
};
#[cfg(target_os = "macos")]
pub use shadow::ShadowWeChat;
pub use store::{AccountKey, EncKeyEntry, KeyStore};
pub use wx_decrypt::read_db_salt;

use std::process::Command;

/// 单项前置条件检查的结果。
pub struct PreflightCheck {
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
    pub fix_cmd: Option<String>,
}

pub fn check_sip() -> PreflightCheck {
    let (passed, detail) = match Command::new("csrutil").arg("status").output() {
        Ok(output) => {
            let s = String::from_utf8_lossy(&output.stdout).to_lowercase();
            if s.contains("disabled") {
                (true, "SIP is disabled".into())
            } else {
                (false, "SIP is enabled".into())
            }
        }
        Err(e) => (false, format!("cannot run csrutil: {e}")),
    };
    PreflightCheck {
        name: "SIP disabled",
        passed,
        detail,
        fix_cmd: if passed {
            None
        } else {
            Some("csrutil disable  # run in Recovery Mode".into())
        },
    }
}

/// SIP status for the default disposable-shadow LLDB flow.
///
/// The shadow app is ad-hoc signed with `get-task-allow`, so enabled SIP is a
/// supported and preferred state. The legacy Mach VM scanner still calls
/// `check_sip()` directly because that command has different requirements.
pub fn check_sip_shadow_compatible() -> PreflightCheck {
    let sip = check_sip();
    if sip.passed {
        PreflightCheck {
            name: "SIP",
            passed: true,
            detail: "SIP is disabled (shadow extraction also works)".into(),
            fix_cmd: None,
        }
    } else if sip.detail == "SIP is enabled" {
        PreflightCheck {
            name: "SIP",
            passed: true,
            detail: "SIP is enabled (supported by disposable shadow extraction)".into(),
            fix_cmd: None,
        }
    } else {
        PreflightCheck {
            name: "SIP",
            passed: false,
            detail: sip.detail,
            fix_cmd: None,
        }
    }
}

pub fn check_dev_tools_security() -> PreflightCheck {
    let (passed, detail) = match Command::new("DevToolsSecurity").arg("-status").output() {
        Ok(output) => {
            let s = String::from_utf8_lossy(&output.stdout).to_lowercase();
            if s.contains("enabled") {
                (true, "DevToolsSecurity is enabled".into())
            } else {
                (false, "DevToolsSecurity is not enabled".into())
            }
        }
        Err(e) => (false, format!("cannot run DevToolsSecurity: {e}")),
    };
    PreflightCheck {
        name: "DevToolsSecurity",
        passed,
        detail,
        fix_cmd: if passed {
            None
        } else {
            Some("sudo DevToolsSecurity -enable".into())
        },
    }
}

pub fn check_developer_group() -> PreflightCheck {
    let sudo_user = std::env::var("SUDO_USER").ok();

    let (passed, detail) = match &sudo_user {
        Some(user) => {
            // Running under sudo — check the invoking user's groups, not root's.
            match Command::new("id").args(["-Gn", user]).output() {
                Ok(output) => {
                    let s = String::from_utf8_lossy(&output.stdout);
                    if s.split_whitespace().any(|g| g == "_developer") {
                        (true, format!("{user} is in _developer group"))
                    } else {
                        (false, format!("{user} is NOT in _developer group"))
                    }
                }
                Err(e) => (false, format!("cannot check groups for {user}: {e}")),
            }
        }
        None => match Command::new("groups").output() {
            Ok(output) => {
                let s = String::from_utf8_lossy(&output.stdout);
                if s.split_whitespace().any(|g| g == "_developer") {
                    (true, "user is in _developer group".into())
                } else {
                    (false, "user is NOT in _developer group".into())
                }
            }
            Err(e) => (false, format!("cannot run groups: {e}")),
        },
    };

    let fix_user = sudo_user.as_deref().unwrap_or("$USER");
    PreflightCheck {
        name: "_developer group",
        passed,
        detail,
        fix_cmd: if passed {
            None
        } else {
            Some(format!(
                "sudo dscl . -append /Groups/_developer GroupMembership {fix_user}"
            ))
        },
    }
}

pub fn check_binary(name: &'static str, version_flag: &str) -> PreflightCheck {
    let (passed, detail) = match Command::new(name).arg(version_flag).output() {
        Ok(output) if output.status.success() => {
            let ver = String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            (
                true,
                if ver.is_empty() {
                    format!("{name} OK")
                } else {
                    ver
                },
            )
        }
        Ok(_) => (false, format!("{name} found but returned error")),
        Err(_) => (false, format!("{name} not found")),
    };
    PreflightCheck {
        name,
        passed,
        detail,
        fix_cmd: if passed {
            None
        } else {
            Some("xcode-select --install".into())
        },
    }
}

/// 运行所有前置条件检查，返回结果列表。
#[cfg(not(windows))]
pub fn all_preflight_checks() -> Vec<PreflightCheck> {
    vec![
        check_sip_shadow_compatible(),
        check_dev_tools_security(),
        check_developer_group(),
        check_binary("lldb", "--version"),
        check_binary("python3", "-V"),
    ]
}

/// Windows 版前置条件检查：进程、版本、数据目录、内存读取权限。
#[cfg(windows)]
pub fn all_preflight_checks() -> Vec<PreflightCheck> {
    let proc = crate::process_win::find_weixin_process();

    let running = PreflightCheck {
        name: "Weixin.exe running",
        passed: proc.is_some(),
        detail: match &proc {
            Some(p) => format!("running (pid {})", p.pid),
            None => "Weixin.exe is not running".into(),
        },
        fix_cmd: if proc.is_some() {
            None
        } else {
            Some("启动微信 (Weixin.exe) 并登录".into())
        },
    };

    let version = proc
        .and_then(|p| crate::process_win::process_exe_path(p.pid))
        .and_then(|exe| crate::process_win::exe_product_version(&exe));
    let version_ok = version
        .as_deref()
        .map(crate::process::is_extraction_compatible)
        .unwrap_or(false);
    let version_check = PreflightCheck {
        name: "WeChat version",
        passed: version_ok,
        detail: match &version {
            Some(v) => format!("v{v}"),
            None => "unknown (WeChat not running?)".into(),
        },
        fix_cmd: if version_ok {
            None
        } else {
            Some("需要 4.1.7 / 4.1.8 / 4.1.12 系列版本".into())
        },
    };

    let data_root = crate::process::wechat_data_roots()
        .unwrap_or_default()
        .into_iter()
        .find(|p| crate::process::is_xwechat_files_root(p));
    let data_check = PreflightCheck {
        name: "xwechat_files found",
        passed: data_root.is_some(),
        detail: match &data_root {
            Some(p) => p.display().to_string(),
            None => "not found (config ini / Documents / USERPROFILE)".into(),
        },
        fix_cmd: if data_root.is_some() {
            None
        } else {
            Some("确认微信「设置 → 文件管理」中的保存位置".into())
        },
    };

    let can_read = proc
        .map(|p| crate::process_win::can_read_process_memory(p.pid))
        .unwrap_or(false);
    let memory_check = PreflightCheck {
        name: "process memory readable",
        passed: can_read,
        detail: if can_read {
            "OpenProcess(PROCESS_VM_READ) OK".into()
        } else {
            "cannot open Weixin.exe for memory read".into()
        },
        fix_cmd: if can_read {
            None
        } else {
            Some("用管理员权限重新运行 wx-cli".into())
        },
    };

    vec![running, version_check, data_check, memory_check]
}

/// Pre-flight checks before key extraction.
///
/// Verifies the requirements for disposable-shadow LLDB extraction.
///
/// SIP may remain enabled; the legacy Mach VM scanner performs its own stricter
/// SIP check.
pub fn preflight_checks() -> Result<(), KeychainError> {
    for check in all_preflight_checks() {
        if !check.passed {
            #[cfg(not(windows))]
            return Err(match check.name {
                "SIP" => KeychainError::Other(check.detail),
                "DevToolsSecurity" => KeychainError::DevToolsSecurityDisabled,
                "_developer group" => {
                    let user = std::env::var("SUDO_USER")
                        .or_else(|_| std::env::var("USER"))
                        .unwrap_or_else(|_| "$USER".into());
                    KeychainError::NotInDeveloperGroup(user)
                }
                "lldb" => KeychainError::LldbNotFound,
                "python3" => KeychainError::Python3NotFound,
                _ => KeychainError::Other(check.detail),
            });
            #[cfg(windows)]
            return Err(KeychainError::Other(match &check.fix_cmd {
                Some(fix) => format!("{}: {} — {fix}", check.name, check.detail),
                None => format!("{}: {}", check.name, check.detail),
            }));
        }
    }
    Ok(())
}
