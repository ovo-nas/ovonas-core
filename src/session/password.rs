//! Argon2id 密码哈希与校验。
//!
//! 只做两件事：校验 `admin_users.password_hash`、给初始化/测试生成哈希。
//! 明文密码以 [`SecretString`] 传入，本模块不打印、不记录任何密码内容。
//!
//! 注意：Argon2 校验时使用的参数来自 PHC 字符串本身，因此 `verify_password`
//! 不需要（也不应该）用配置里的参数重建 hasher；配置里的参数只影响**生成**哈希
//! （安装脚本 / CLI 创建管理员时使用）。

use std::sync::OnceLock;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use ovonas_common::config::Argon2Config;
use ovonas_common::secret::SecretString;

/// 密码处理错误。
#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("Argon2 参数不合法：{0}")]
    Params(String),
    #[error("无法生成密码哈希：{0}")]
    Hash(String),
    #[error("密码哈希格式不合法：{0}")]
    Format(String),
}

/// 用配置参数生成 Argon2id PHC 字符串。
pub fn hash_password(
    password: &SecretString,
    config: &Argon2Config,
) -> Result<String, PasswordError> {
    let params = Params::new(config.m_cost_kib, config.t_cost, config.p_cost, None)
        .map_err(|error| PasswordError::Params(error.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let salt = SaltString::generate(&mut OsRng);
    argon
        .hash_password(password.expose().as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| PasswordError::Hash(error.to_string()))
}

/// 校验密码；密码不匹配返回 `Ok(false)`，哈希本身损坏返回 `Err`。
pub fn verify_password(password: &SecretString, phc_hash: &str) -> Result<bool, PasswordError> {
    let parsed =
        PasswordHash::new(phc_hash).map_err(|error| PasswordError::Format(error.to_string()))?;
    match Argon2::default().verify_password(password.expose().as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(error) => Err(PasswordError::Format(error.to_string())),
    }
}

/// 用户不存在时也跑一遍同等代价的校验，避免通过响应时间枚举用户名。
///
/// 虚构哈希在第一次需要时生成并缓存（用默认参数，代价与真实哈希同量级）。
pub fn dummy_verify(password: &SecretString) {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let hash = DUMMY.get_or_init(|| {
        let params = Params::new(19_456, 2, 1, None);
        let Ok(params) = params else {
            return String::new();
        };
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt = SaltString::generate(&mut OsRng);
        argon
            .hash_password(b"ovonas-dummy-password", &salt)
            .map(|hash| hash.to_string())
            .unwrap_or_default()
    });
    if hash.is_empty() {
        return;
    }
    // 结果没有意义，只利用它消耗时间。
    let _ = verify_password(password, hash);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap() -> Argon2Config {
        Argon2Config {
            m_cost_kib: 4_096,
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn hash_then_verify_round_trip() {
        let password = SecretString::new("correct horse battery staple");
        let hash = hash_password(&password, &cheap()).expect("hash");
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(&password, &hash).expect("verify"));
        assert!(!verify_password(&SecretString::new("wrong"), &hash).expect("verify"));
    }

    #[test]
    fn malformed_hash_is_reported() {
        let error = verify_password(&SecretString::new("x"), "not-a-phc-string");
        assert!(error.is_err());
    }
}
