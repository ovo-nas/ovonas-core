//! 会话 Cookie 的构造与解析。
//!
//! 规格（§16 / 审查 §2.5）要求：Cookie `HttpOnly` + `Secure` + `SameSite=Lax`，
//! 另配一个 CSRF token 通过 JSON 返回给前端（**不是** HttpOnly Cookie，
//! 前端需要读出来放进请求头）。
//!
//! 这里不引入 cookie crate：只需要解析一个 `name=value; name2=value2` 头，
//! 自己实现反而更容易保证行为固定、可测试。

/// 会话 Cookie 名。
pub const SESSION_COOKIE: &str = "ovonas_session";
/// CSRF 请求头名。
pub const CSRF_HEADER: &str = "x-csrf-token";

/// 从 `Cookie` 请求头里取出指定名字的值。
///
/// 容忍多余空格、空段与缺少 `=` 的畸形段；找不到返回 `None`。
#[must_use]
pub fn parse_cookie(header: &str, name: &str) -> Option<String> {
    header.split(';').find_map(|segment| {
        let (key, value) = segment.split_once('=')?;
        if key.trim() == name {
            let value = value.trim();
            if value.is_empty() {
                None
            } else {
                Some(value.to_owned())
            }
        } else {
            None
        }
    })
}

/// 构造 `Set-Cookie` 值。`Secure` 始终开启：
/// 生产环境同源 HTTPS 部署，浏览器把 `http://localhost` 视为安全上下文，
/// 本地开发同样可以工作。
#[must_use]
pub fn session_cookie(token: &str, max_age_secs: i64) -> String {
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={}",
        max_age_secs.max(0)
    )
}

/// 登出时清除 Cookie。
#[must_use]
pub fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_named_cookie_among_others() {
        let header = "theme=dark; ovonas_session=abc123 ; other=1";
        assert_eq!(
            parse_cookie(header, SESSION_COOKIE).as_deref(),
            Some("abc123")
        );
        assert_eq!(parse_cookie(header, "theme").as_deref(), Some("dark"));
    }

    #[test]
    fn missing_cookie_is_none() {
        assert_eq!(parse_cookie("theme=dark", SESSION_COOKIE), None);
        assert_eq!(parse_cookie("", SESSION_COOKIE), None);
        assert_eq!(parse_cookie("ovonas_session=", SESSION_COOKIE), None);
    }

    #[test]
    fn malformed_segments_are_ignored() {
        let header = "garbage; ; ovonas_session=tok";
        assert_eq!(parse_cookie(header, SESSION_COOKIE).as_deref(), Some("tok"));
    }

    #[test]
    fn session_cookie_has_required_attributes() {
        let value = session_cookie("tok", 28_800);
        assert!(value.contains("HttpOnly"));
        assert!(value.contains("Secure"));
        assert!(value.contains("SameSite=Lax"));
        assert!(value.contains("Path=/"));
        assert!(value.contains("Max-Age=28800"));
        assert!(value.starts_with("ovonas_session=tok"));
    }

    #[test]
    fn clear_cookie_expires_immediately() {
        assert!(clear_session_cookie().contains("Max-Age=0"));
    }
}
