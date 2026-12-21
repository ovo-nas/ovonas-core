//! 登录失败计数与临时锁定（审查 §2.5：失败 5 次锁 15 分钟）。
//!
//! 计数放在内存里：P0 单进程部署，重启后清零是可接受的（重启本身会中断攻击）。
//! 多实例部署时需要换成 SQLite 或共享存储，届时把本模块的实现替换即可，
//! 调用方只依赖 [`LoginThrottle`] 的三个方法。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use ovonas_common::config::AuthConfig;
use ovonas_common::error::{Problem, codes};

use crate::clock::Clock;
use crate::error::ApiError;

#[derive(Debug, Default, Clone, Copy)]
struct Attempts {
    failures: u32,
    locked_until: Option<DateTime<Utc>>,
    last_failure: Option<DateTime<Utc>>,
}

/// 一次失败后的状态，用于决定响应码与提示文案。
#[derive(Debug, Clone, Copy)]
pub struct FailureOutcome {
    /// 距离锁定还剩几次尝试。
    pub remaining: u32,
    /// 本次失败触发了锁定时的时间点。
    pub locked_until: Option<DateTime<Utc>>,
}

/// 登录限速器。
/// 只记录 Known 用户名的失败；触发清理时仅清理已过期条目，绝不淘汰活跃失败计数。
const PRUNE_THRESHOLD: usize = 4096;

#[derive(Debug)]
pub struct LoginThrottle {
    inner: Mutex<HashMap<String, Attempts>>,
    clock: Arc<dyn Clock>,
    max_failures: u32,
    lockout: chrono::Duration,
}

impl LoginThrottle {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, config: &AuthConfig) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            clock,
            max_failures: config.login_max_failures.max(1),
            lockout: chrono::Duration::minutes(config.lockout_minutes.max(1)),
        }
    }

    /// 检查账号当前是否被锁定；锁定返回 `auth.account_locked`。
    pub fn check(&self, username: &str) -> Result<(), ApiError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let Some(attempts) = inner.get_mut(&normalize(username)) else {
            return Ok(());
        };
        match attempts.locked_until {
            Some(until) if now < until => {
                let seconds = (until - now).num_seconds().max(1);
                Err(locked_error(seconds))
            }
            Some(_) => {
                // 锁定期已过，重新计数。
                attempts.locked_until = None;
                attempts.failures = 0;
                attempts.last_failure = None;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// 记一次失败；达到上限时开始锁定。
    pub fn record_failure(&self, username: &str) -> FailureOutcome {
        let now = self.clock.now();
        let mut inner = self.lock();
        if inner.len() > PRUNE_THRESHOLD {
            let lockout = self.lockout;
            inner.retain(|_, attempts| attempts_is_active(attempts, now, lockout));
        }
        let key = normalize(username);
        let attempts = inner.entry(key).or_default();

        if attempts.locked_until.is_some_and(|until| now >= until) {
            attempts.failures = 0;
            attempts.locked_until = None;
            attempts.last_failure = None;
        } else if attempts.locked_until.is_none()
            && attempts
                .last_failure
                .is_some_and(|at| now - at > self.lockout)
        {
            // 超过锁定窗口的旧失败计数不再累计，避免长期残留。
            attempts.failures = 0;
        }

        attempts.failures = attempts.failures.saturating_add(1);
        attempts.last_failure = Some(now);

        if attempts.failures >= self.max_failures {
            let until = now + self.lockout;
            attempts.failures = 0;
            attempts.locked_until = Some(until);
            FailureOutcome {
                remaining: 0,
                locked_until: Some(until),
            }
        } else {
            FailureOutcome {
                remaining: self.max_failures - attempts.failures,
                locked_until: None,
            }
        }
    }

    /// 登录成功：清空该账号的失败计数。
    pub fn record_success(&self, username: &str) {
        self.lock().remove(&normalize(username));
    }

    /// 清理已经解锁或失败计数已过期的条目，避免长期运行后内存缓慢增长。
    pub fn prune(&self) {
        let now = self.clock.now();
        let lockout = self.lockout;
        let mut inner = self.lock();
        inner.retain(|_, attempts| attempts_is_active(attempts, now, lockout));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Attempts>> {
        // 中毒的锁只说明某个线程 panic 过，数据是计数表，直接沿用即可。
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn attempts_is_active(attempts: &Attempts, now: DateTime<Utc>, lockout: chrono::Duration) -> bool {
    match attempts.locked_until {
        Some(until) => until > now,
        None => {
            attempts.failures > 0 && attempts.last_failure.is_some_and(|at| now - at <= lockout)
        }
    }
}

fn normalize(username: &str) -> String {
    username.trim().to_owned()
}

fn locked_error(seconds: i64) -> ApiError {
    ApiError::from_problem(
        Problem::new(codes::LOCKED, "账号已临时锁定，请稍后再试")
            .with_detail(format!("剩余 {seconds} 秒")),
    )
}

/// 失败次数耗尽时的响应：明确返回 423，而不是继续返回 401 让用户猜。
pub fn locked_after_failure(until: DateTime<Utc>, now: DateTime<Utc>) -> ApiError {
    locked_error((until - now).num_seconds().max(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    fn config() -> AuthConfig {
        AuthConfig {
            login_max_failures: 3,
            lockout_minutes: 15,
            ..AuthConfig::default()
        }
    }

    #[test]
    fn locks_after_max_failures_and_unlocks() {
        let clock = Arc::new(ManualClock::default());
        let throttle = LoginThrottle::new(clock.clone(), &config());

        for _ in 0..2 {
            let outcome = throttle.record_failure("alice");
            assert!(outcome.locked_until.is_none());
        }
        let outcome = throttle.record_failure("alice");
        assert!(outcome.locked_until.is_some());

        let error = throttle.check("alice").expect_err("应已锁定");
        assert_eq!(error.problem().code, codes::LOCKED);

        clock.advance(chrono::Duration::minutes(16));
        throttle.check("alice").expect("锁定应已过期");
    }

    #[test]
    fn flooding_other_usernames_does_not_clear_target_failures() {
        let clock = Arc::new(ManualClock::default());
        let throttle = LoginThrottle::new(clock, &config());
        assert!(throttle.record_failure("alice").locked_until.is_none());
        assert!(throttle.record_failure("alice").locked_until.is_none());
        for index in 0..3000 {
            let _ = throttle.record_failure(&format!("ghost-{index}"));
        }
        let outcome = throttle.record_failure("alice");
        assert!(outcome.locked_until.is_some());
        let error = throttle.check("alice").expect_err("应保持锁定");
        assert_eq!(error.problem().code, codes::LOCKED);
    }

    #[test]
    fn success_resets_counter() {
        let clock = Arc::new(ManualClock::default());
        let throttle = LoginThrottle::new(clock, &config());
        throttle.record_failure("bob");
        throttle.record_failure("bob");
        throttle.record_success("bob");
        for _ in 0..2 {
            assert!(throttle.record_failure("bob").locked_until.is_none());
        }
    }
}
