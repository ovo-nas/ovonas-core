//! 设置读写的安全子集（P1）。
//!
//! * 只暴露**可以公开**的配置：绑定地址、主机名、存储池根、会话参数；
//!   绝不返回 ticket key、数据库路径、Helper socket 等内部信息。
//! * PATCH 只接受白名单键（`hostname` / `session_idle_minutes` / `storage.strict_pool_root`），
//!   规则在 `ovonas_common::settings` 中与 Helper 共用。
//! * 生产环境由 Helper 以 root 写入 `/etc/ovonas/config.toml`（Core 的 systemd
//!   沙箱对 `/etc` 只读）；本地测试没有 Helper 时由本模块做同样的校验与原子写。

use std::path::Path;

use ovonas_common::config::Config;
use ovonas_common::error::Problem;
use serde_json::Value;

use crate::api::dto::{SettingsAuthView, SettingsStorageView, SettingsView};
use crate::error::ApiError;

pub use ovonas_common::settings::WRITABLE_KEYS;

/// 构造公开视图。
#[must_use]
pub fn view(config: &Config, restart_required: bool) -> SettingsView {
    SettingsView {
        bind: config.server.bind.clone(),
        http_bind: config.server.http_bind.clone(),
        hostname: config.server.hostname.clone(),
        storage: SettingsStorageView {
            pool_root: config.storage.pool_root.display().to_string(),
            strict_pool_root: config.storage.strict_pool_root,
        },
        auth: SettingsAuthView {
            session_absolute_hours: config.auth.session_absolute_hours,
            session_idle_minutes: config.auth.session_idle_minutes,
            login_max_failures: config.auth.login_max_failures,
            lockout_minutes: config.auth.lockout_minutes,
            pam_service: config.auth.pam_service.clone(),
        },
        version: ovonas_common::VERSION.to_owned(),
        restart_required,
    }
}

/// 校验补丁并返回新配置（不写文件）；用于 Helper 写入后构造返回视图。
pub fn validate_patch(current: &Config, patch: &Value) -> Result<Option<Config>, ApiError> {
    let text = toml::to_string(current).map_err(|error| ApiError::internal(error.to_string()))?;
    ovonas_common::settings::apply_patch(current, &text, patch)
        .map(|applied| applied.map(|applied| applied.config))
        .map_err(ApiError::from_problem)
}

/// 本地回退实现：仅在没有 Helper（测试/开发）或 Helper 不可用时使用。
///
/// 生产 systemd 沙箱下 `/etc/ovonas` 对 Core 只读，该路径会返回 500；
/// 正常部署应由 Helper 的 `ConfigPatch` 完成写回。
pub fn apply(
    config_path: &Path,
    current: &Config,
    patch: &Value,
) -> Result<SettingsView, ApiError> {
    let text = std::fs::read_to_string(config_path).map_err(|error| {
        ApiError::internal(format!(
            "无法读取配置文件 {}：{error}",
            config_path.display()
        ))
    })?;
    let Some(applied) = ovonas_common::settings::apply_patch(current, &text, patch)
        .map_err(ApiError::from_problem)?
    else {
        return Ok(view(current, false));
    };
    write_atomic(config_path, &applied.text)?;
    Ok(view(&applied.config, true))
}

/// 主机名校验（保留给旧调用方/测试）。
pub fn validate_hostname(hostname: &str) -> Result<(), ApiError> {
    ovonas_common::settings::validate_hostname(hostname).map_err(map_problem)
}

fn map_problem(problem: Problem) -> ApiError {
    ApiError::from_problem(problem)
}

/// 备份 + 原子写；任何一步失败都尝试恢复原文件。
fn write_atomic(path: &Path, contents: &str) -> Result<(), ApiError> {
    let file_name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("config.toml");
    let backup = path.with_file_name(format!("{file_name}.bak"));
    let temporary = path.with_file_name(format!(
        ".{file_name}.tmp.{}",
        uuid::Uuid::new_v4().simple()
    ));

    let permissions = std::fs::metadata(path)
        .map_err(|error| ApiError::internal(format!("无法读取配置文件属性：{error}")))?
        .permissions();

    std::fs::copy(path, &backup)
        .map_err(|error| ApiError::internal(format!("配置备份失败：{error}")))?;
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600))
            .map_err(|error| ApiError::internal(format!("设置配置备份权限失败：{error}")))?;
    }

    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(0o400000); // O_NOFOLLOW
        }
        let mut file = options.open(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        std::fs::set_permissions(&temporary, permissions)?;
        std::fs::rename(&temporary, path)?;
        Ok(())
    })();

    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&temporary);
        if let Err(rollback) = std::fs::copy(&backup, path) {
            return Err(ApiError::internal(format!(
                "配置写入失败（{error}），且回滚失败（{rollback}）；备份位于 {}",
                backup.display()
            )));
        }
        return Err(ApiError::internal(format!("配置写入失败，已回滚：{error}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config::default()
    }

    #[test]
    fn hostname_rules() {
        for ok in ["ovonas.local", "nas", "a-b.example.com"] {
            assert!(validate_hostname(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".ovonas", "ovonas.", "a..b", "-nas", "nas-", "na s"] {
            assert!(validate_hostname(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unknown_keys_are_rejected_with_stable_code() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, " [server]\nhostname = \"ovonas.local\"\n").expect("write");
        let error = apply(
            &path,
            &config(),
            &serde_json::json!({ "database": { "path": "/tmp/x" } }),
        )
        .expect_err("未知键必须拒绝");
        assert_eq!(
            error.problem().code,
            ovonas_common::error::codes::SETTINGS_UNSUPPORTED_KEY
        );
    }

    #[test]
    fn patch_updates_whitelisted_values_and_keeps_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[server]\nbind = \"127.0.0.1:8443\"\nhostname = \"old.local\"\n\
             [auth]\nsession_idle_minutes = 30\n",
        )
        .expect("write");

        let view = apply(
            &path,
            &config(),
            &serde_json::json!({
                "hostname": "nas.local",
                "session_idle_minutes": 15,
                "storage": { "strict_pool_root": true }
            }),
        )
        .expect("应写入成功");

        assert_eq!(view.hostname, "nas.local");
        assert_eq!(view.auth.session_idle_minutes, 15);
        assert!(view.storage.strict_pool_root);
        assert!(view.restart_required);

        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("nas.local"));
        assert!(text.contains("strict_pool_root = true"));
        assert!(dir.path().join("config.toml.bak").exists(), "应保留备份");

        let parsed = Config::from_toml(&text).expect("新配置应合法");
        assert_eq!(parsed.server.hostname, "nas.local");
    }

    #[test]
    fn idle_timeout_cannot_exceed_absolute() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[auth]\nsession_idle_minutes = 30\n").expect("write");
        let error = apply(
            &path,
            &config(),
            &serde_json::json!({ "session_idle_minutes": 9999 }),
        )
        .expect_err("超范围应拒绝");
        assert_eq!(
            error.problem().code,
            ovonas_common::error::codes::VALIDATION
        );
    }
}
