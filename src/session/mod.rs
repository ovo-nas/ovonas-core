//! 服务端会话表（§21.1 / 审查 §2.5）。
//!
//! ## P0 取舍：会话放在进程内存
//!
//! 迁移文件里已经建好 `sessions` 表，但 P0 的活跃会话保存在内存 `RwLock<HashMap>`：
//!
//! * 优点：实现简单；Core 重启后所有会话立即失效，对安全有利（不存在陈旧 Cookie 可用）；
//!   读写不经过 SQLite，登录态检查的延迟稳定。
//! * 缺点：无法多实例部署；`systemctl restart` 会让用户重新登录（会话 8 小时本来也是短周期）。
//! * 切换路径：`sessions` 表字段与 [`Session`] 一一对应，P1 换成 SQLite 时只需替换
//!   [`SessionStore`] 内部的存储，`create` / `authenticate` / `remove` 三个方法的签名不变。
//!
//! 令牌本身**从不落库**：内存表也只是以 `SHA-256(token)` 为 key，即使导出内存
//! 也拿不到可用的 Cookie 值。CSRF token 与会话令牌分离，登录响应里以 JSON 返回。

pub mod admin;
pub mod cookie;
pub mod login;
pub mod password;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ovonas_common::auth::Role;
use ovonas_common::config::AuthConfig;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::clock::Clock;
use crate::error::ApiError;

/// 会话里的用户快照。角色在登录时固化：改权限需要重新登录才生效（P0 简化）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionUser {
    pub id: i64,
    pub username: String,
    pub role: Role,
    pub host_uid: Option<u32>,
}

/// 一条活跃会话。
#[derive(Debug, Clone)]
pub struct Session {
    pub user: SessionUser,
    /// CSRF token；仅通过 JSON 返回给前端，不写 Cookie。
    pub csrf_token: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    /// 绝对过期（登录时间 + 8h），不因活跃而延长。
    pub absolute_expires_at: DateTime<Utc>,
    /// 闲置过期（最近活动 + 30min），每次请求滑动延长，但不超过绝对过期。
    pub idle_expires_at: DateTime<Utc>,
}

impl Session {
    #[must_use]
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.absolute_expires_at || now >= self.idle_expires_at
    }

    /// 绝对过期剩余秒数（用于 Cookie `Max-Age`）。
    #[must_use]
    pub fn remaining_secs(&self, now: DateTime<Utc>) -> i64 {
        (self.absolute_expires_at - now).num_seconds().max(0)
    }
}

/// 内存会话表。
#[derive(Debug)]
pub struct SessionStore {
    sessions: RwLock<HashMap<String, Session>>,
    clock: Arc<dyn Clock>,
    idle_timeout: chrono::Duration,
    absolute_timeout: chrono::Duration,
}

impl SessionStore {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, config: &AuthConfig) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            clock,
            idle_timeout: chrono::Duration::minutes(config.session_idle_minutes.max(1)),
            absolute_timeout: chrono::Duration::hours(config.session_absolute_hours.max(1)),
        }
    }

    /// 新建会话；返回 `(明文令牌, 会话)`。明文令牌只出现在 Set-Cookie 里。
    pub async fn create(&self, user: SessionUser) -> (String, Session) {
        let now = self.clock.now();
        let token = random_token();
        let session = Session {
            user,
            csrf_token: random_token_hex(24),
            created_at: now,
            last_seen_at: now,
            absolute_expires_at: now + self.absolute_timeout,
            idle_expires_at: now + self.idle_timeout,
        };

        let mut guard = self.sessions.write().await;
        // 顺手清理过期会话，避免长期运行后无限增长。
        guard.retain(|_, existing| !existing.is_expired(now));
        guard.insert(token_key(&token), session.clone());
        (token, session)
    }

    /// 认证并滑动续期；失败统一返回 `auth.unauthenticated`（不区分"不存在"与"过期"，
    /// 避免给攻击者提供会话探测信号）。
    pub async fn authenticate(&self, token: &str) -> Result<Session, ApiError> {
        let now = self.clock.now();
        let key = token_key(token);
        let mut guard = self.sessions.write().await;

        let Some(session) = guard.get_mut(&key) else {
            return Err(ApiError::unauthenticated("会话不存在"));
        };

        if now >= session.absolute_expires_at {
            guard.remove(&key);
            return Err(ApiError::unauthenticated("会话已超过绝对有效期"));
        }
        if now >= session.idle_expires_at {
            guard.remove(&key);
            return Err(ApiError::unauthenticated("会话闲置超时"));
        }

        session.last_seen_at = now;
        let idle_deadline = now + self.idle_timeout;
        session.idle_expires_at = idle_deadline.min(session.absolute_expires_at);
        Ok(session.clone())
    }

    /// 只读探测（不续期、不删除），用于审计中间件为请求挂上 actor。
    pub async fn peek(&self, token: &str) -> Option<SessionUser> {
        let now = self.clock.now();
        let guard = self.sessions.read().await;
        guard
            .get(&token_key(token))
            .filter(|session| !session.is_expired(now))
            .map(|session| session.user.clone())
    }

    /// 登出：删除会话。
    pub async fn remove(&self, token: &str) {
        self.sessions.write().await.remove(&token_key(token));
    }

    /// 用户被删除或停用后立刻吊销其全部会话（P1）。
    /// 返回被吊销的会话数。
    pub async fn revoke_user(&self, user_id: i64) -> usize {
        let mut guard = self.sessions.write().await;
        let before = guard.len();
        guard.retain(|_, session| session.user.id != user_id);
        before - guard.len()
    }

    /// 当前活跃会话数（运维 / 测试用）。
    pub async fn active_count(&self) -> usize {
        self.sessions.read().await.len()
    }
}

/// `SHA-256(token)` 的十六进制表示。
fn token_key(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // 写入 String 不会失败。
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn random_token() -> String {
    random_token_hex(32)
}

fn random_token_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buffer = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buffer);
    hex_encode(&buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    fn store() -> (Arc<SessionStore>, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::default());
        let store = Arc::new(SessionStore::new(clock.clone(), &AuthConfig::default()));
        (store, clock)
    }

    fn user() -> SessionUser {
        SessionUser {
            id: 1,
            username: "admin".to_owned(),
            role: Role::Administrator,
            host_uid: Some(1000),
        }
    }

    #[tokio::test]
    async fn session_expires_after_idle_timeout() {
        let (store, clock) = store();
        let (token, _) = store.create(user()).await;
        store.authenticate(&token).await.expect("刚创建应有效");

        clock.advance(chrono::Duration::minutes(31));
        let error = store.authenticate(&token).await.expect_err("闲置超时");
        assert_eq!(error.problem().code, "auth.unauthenticated");
    }

    #[tokio::test]
    async fn activity_extends_idle_but_not_absolute() {
        let (store, clock) = store();
        let (token, _) = store.create(user()).await;

        // 每 20 分钟活动一次：闲置计时不断被重置，会话一直有效。
        // 23 × 20min = 460min（7h40m），仍在 8 小时绝对有效期内。
        for _ in 0..23 {
            clock.advance(chrono::Duration::minutes(20));
            store.authenticate(&token).await.expect("持续活动应有效");
        }

        // 再过一个闲置周期：虽然刚刚活动过，但已越过 8 小时绝对上限。
        clock.advance(chrono::Duration::minutes(20));
        let error = store.authenticate(&token).await.expect_err("绝对过期");
        assert_eq!(error.problem().code, "auth.unauthenticated");
    }

    #[tokio::test]
    async fn logout_invalidates_session() {
        let (store, _clock) = store();
        let (token, _) = store.create(user()).await;
        assert!(store.peek(&token).await.is_some());
        store.remove(&token).await;
        assert!(store.authenticate(&token).await.is_err());
    }

    #[tokio::test]
    async fn token_is_not_stored_in_plaintext() {
        let (store, _clock) = store();
        let (token, _) = store.create(user()).await;
        assert!(store.sessions.read().await.get(&token).is_none());
        assert!(store.sessions.read().await.contains_key(&token_key(&token)));
    }
}
