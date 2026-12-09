//! 设置读写的安全子集（P1）。
//!
//! * 只暴露**可以公开**的配置：绑定地址、主机名、存储池根、会话参数；
//!   绝不返回 ticket key、数据库路径、Helper socket 等内部信息。
//! * PATCH 只接受白名单键（`hostname` / `session_idle_minutes` / `storage.strict_pool_root`），
//!   先写临时文件、校验通过后再原子 `rename`，失败用 `<file>.bak` 回滚。
//! * 写入成功后返回 `restart_required: true`：P1 不热重载配置，避免半生效状态。

use std::path::Path;

use ovonas_common::config::Config;
use ovonas_common::error::{Problem, codes};
use serde_json::Value;

use crate::api::dto::{SettingsAuthView, SettingsStorageView, SettingsView};
use crate::error::ApiError;

/// 允许 PATCH 的顶层键。
pub const WRITABLE_KEYS: &[&str] = &["hostname", "session_idle_minutes", "storage"];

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

/// 应用 PATCH 并把结果写回 `config_path`。
///
/// `patch` 是原始 JSON：未知键会得到 `settings.unsupported_key`，而不是被静默忽略。
pub fn apply(
    config_path: &Path,
    current: &Config,
    patch: &Value,
) -> Result<SettingsView, ApiError> {
    let object = patch
        .as_object()
        .ok_or_else(|| ApiError::validation("请求体必须是 JSON 对象", "settings"))?;

    for key in object.keys() {
        if !WRITABLE_KEYS.contains(&key.as_str()) {
            return Err(unsupported(key));
        }
    }

    let hostname = match object.get("hostname") {
        Some(value) => {
            let hostname = value
                .as_str()
                .ok_or_else(|| ApiError::validation("hostname 必须是字符串", "hostname"))?
                .trim()
                .to_owned();
            validate_hostname(&hostname)?;
            Some(hostname)
        }
        None => None,
    };

    let idle_minutes = match object.get("session_idle_minutes") {
        Some(value) => {
            let minutes = value.as_i64().ok_or_else(|| {
                ApiError::validation("session_idle_minutes 必须是整数", "session_idle_minutes")
            })?;
            if !(1..=1_440).contains(&minutes) {
                return Err(ApiError::validation(
                    "session_idle_minutes 超出范围",
                    "允许 1..=1440 分钟",
                ));
            }
            if minutes > current.auth.session_absolute_hours.saturating_mul(60) {
                return Err(ApiError::validation(
                    "闲置过期不能晚于绝对过期",
                    format!(
                        "session_absolute_hours={} → 最多 {} 分钟",
                        current.auth.session_absolute_hours,
                        current.auth.session_absolute_hours.saturating_mul(60)
                    ),
                ));
            }
            Some(minutes)
        }
        None => None,
    };

    let strict_pool_root = match object.get("storage") {
        Some(value) => {
            let storage = value
                .as_object()
                .ok_or_else(|| ApiError::validation("storage 必须是对象", "storage"))?;
            for key in storage.keys() {
                if key != "strict_pool_root" {
                    return Err(unsupported(&format!("storage.{key}")));
                }
            }
            match storage.get("strict_pool_root") {
                Some(value) => Some(value.as_bool().ok_or_else(|| {
                    ApiError::validation(
                        "storage.strict_pool_root 必须是布尔值",
                        "storage.strict_pool_root",
                    )
                })?),
                None => None,
            }
        }
        None => None,
    };

    if hostname.is_none() && idle_minutes.is_none() && strict_pool_root.is_none() {
        // 没有可写的键：不触碰文件。
        return Ok(view(current, false));
    }

    let text = std::fs::read_to_string(config_path).map_err(|error| {
        ApiError::internal(format!(
            "无法读取配置文件 {}：{error}",
            config_path.display()
        ))
    })?;
    let mut document: toml::Value = text
        .parse()
        .map_err(|error| ApiError::internal(format!("配置不是合法 TOML：{error}")))?;

    if let Some(hostname) = &hostname {
        table_mut(&mut document, "server")?
            .insert("hostname".to_owned(), toml::Value::String(hostname.clone()));
    }
    if let Some(minutes) = idle_minutes {
        table_mut(&mut document, "auth")?.insert(
            "session_idle_minutes".to_owned(),
            toml::Value::Integer(minutes),
        );
    }
    if let Some(strict) = strict_pool_root {
        table_mut(&mut document, "storage")?
            .insert("strict_pool_root".to_owned(), toml::Value::Boolean(strict));
    }

    let new_text = toml::to_string(&document)
        .map_err(|error| ApiError::internal(format!("配置序列化失败：{error}")))?;
    // 先校验再落盘：绝不把无法启动的配置写进文件。
    let updated = Config::from_toml(&new_text)
        .map_err(|error| ApiError::validation("修改后的配置未通过校验", error.to_string()))?;

    write_atomic(config_path, &new_text)?;
    Ok(view(&updated, true))
}

fn unsupported(key: &str) -> ApiError {
    ApiError::new(
        axum::http::StatusCode::BAD_REQUEST,
        Problem::new(codes::SETTINGS_UNSUPPORTED_KEY, "不支持的设置项").with_detail(format!(
            "未知设置项：{key}；允许的键：{}",
            WRITABLE_KEYS.join(", ")
        )),
    )
}

fn table_mut<'a>(
    document: &'a mut toml::Value,
    key: &str,
) -> Result<&'a mut toml::value::Table, ApiError> {
    let root = document
        .as_table_mut()
        .ok_or_else(|| ApiError::internal("配置根节点不是表"))?;
    let entry = root
        .entry(key.to_owned())
        .or_insert_with(|| toml::Value::Table(toml::value::Table::new()));
    entry
        .as_table_mut()
        .ok_or_else(|| ApiError::internal(format!("配置项 {key} 不是表")))
}

/// 主机名：RFC 1123 风格，允许点分标签。
pub fn validate_hostname(hostname: &str) -> Result<(), ApiError> {
    let invalid = |detail: &str| ApiError::validation("hostname 不合法", detail.to_owned());

    if hostname.is_empty() || hostname.len() > 253 {
        return Err(invalid("长度必须在 1..=253 之间"));
    }
    if hostname.starts_with('.') || hostname.ends_with('.') {
        return Err(invalid("不能以点开头或结尾"));
    }
    for label in hostname.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid("每个标签长度为 1..=63"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid("标签不能以连字符开头或结尾"));
        }
        if !label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        {
            return Err(invalid("只允许字母、数字、连字符和点"));
        }
    }
    Ok(())
}

/// 备份 + 原子写；任何一步失败都尝试恢复原文件。
fn write_atomic(path: &Path, contents: &str) -> Result<(), ApiError> {
    let file_name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("config.toml");
    let backup = path.with_file_name(format!("{file_name}.bak"));
    let temporary = path.with_file_name(format!(".{file_name}.tmp"));

    let permissions = std::fs::metadata(path)
        .map_err(|error| ApiError::internal(format!("无法读取配置文件属性：{error}")))?
        .permissions();

    std::fs::copy(path, &backup)
        .map_err(|error| ApiError::internal(format!("配置备份失败：{error}")))?;

    let write_result = std::fs::write(&temporary, contents)
        .and_then(|()| std::fs::set_permissions(&temporary, permissions))
        .and_then(|()| std::fs::rename(&temporary, path));

    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&temporary);
        // 回滚：把备份复制回原路径。回滚失败时保留备份文件并在错误里说明。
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
        assert_eq!(error.problem().code, codes::SETTINGS_UNSUPPORTED_KEY);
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

        // 解析后的配置确实是新值。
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
        assert_eq!(error.problem().code, codes::VALIDATION);
    }
}
