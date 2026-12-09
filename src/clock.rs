//! 可注入的时钟。
//!
//! 会话的绝对过期 / 闲置过期、登录失败锁定都依赖"现在几点"，直接调用
//! [`chrono::Utc::now`] 会让这些行为无法在测试里稳定复现。这里用最薄的 trait
//! 抽象提供接缝；生产代码只用 [`SystemClock`]。

use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, TimeZone, Utc};

/// 时间来源。
pub trait Clock: fmt::Debug + Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// 真实系统时钟。
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// 手动推进的时钟，仅供测试使用（`#[doc(hidden)]` 语义）。
///
/// 不用 `cfg(test)` 限制：集成测试是独立的 crate，看不到被测 crate 的
/// `cfg(test)` 代码。
#[derive(Debug)]
pub struct ManualClock {
    /// Unix 毫秒。
    millis: AtomicI64,
}

impl ManualClock {
    #[must_use]
    pub fn new(at: DateTime<Utc>) -> Self {
        Self {
            millis: AtomicI64::new(at.timestamp_millis()),
        }
    }

    /// 向前推进指定时长；返回推进后的时间。
    pub fn advance(&self, by: chrono::Duration) -> DateTime<Utc> {
        self.millis
            .fetch_add(by.num_milliseconds(), Ordering::SeqCst);
        self.now()
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new(Utc::now())
    }
}

impl Clock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.timestamp_millis_opt(self.millis.load(Ordering::SeqCst))
            .single()
            .unwrap_or_else(Utc::now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_advances() {
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = ManualClock::new(start);
        assert_eq!(clock.now(), start);
        let later = clock.advance(chrono::Duration::minutes(30));
        assert_eq!(later, start + chrono::Duration::minutes(30));
        assert_eq!(clock.now(), later);
    }
}
