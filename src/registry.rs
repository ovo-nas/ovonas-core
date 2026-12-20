//! 镜像仓库搜索（Docker Hub 公共 API，以及 1ms 镜像源的搜索接口）。
//!
//! 只请求固定的公共 API 域名（`hub.docker.com` / `1ms.run`），不接受用户传入域名；
//! 结果只用于展示和构造 `pull_ref`，实际拉取仍由 Helper 以 rootless Podman 完成。

use ovonas_common::error::{Problem, codes};
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct RegistryImage {
    pub name: String,
    pub description: String,
    pub pull_count: u64,
    pub star_count: u64,
    pub official: bool,
    /// 传给 Podman pull 的引用（官方镜像去掉 `library/` 前缀）。
    pub pull_ref: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegistrySearchResult {
    pub total: u64,
    pub page: u32,
    pub page_size: u32,
    pub items: Vec<RegistryImage>,
}

fn text(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn number(value: &Value, keys: &[&str]) -> u64 {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_u64))
        .unwrap_or(0)
}

/// 解析 Docker Hub 搜索或 library 列表响应（可测试，不发网络）。
pub fn parse_search(value: &Value, page: u32, page_size: u32) -> RegistrySearchResult {
    let total = value
        .get("count")
        .and_then(Value::as_u64)
        .or_else(|| value.get("total").and_then(Value::as_u64))
        .unwrap_or(0);
    let mut items = Vec::new();
    if let Some(results) = value.get("results").and_then(Value::as_array) {
        for item in results {
            let raw_name = text(item, &["repo_name", "name"]);
            if raw_name.is_empty() {
                continue;
            }
            let namespace = text(item, &["namespace"]);
            let is_library = raw_name.starts_with("library/")
                || namespace == "library"
                || (item.get("is_official").and_then(Value::as_bool) == Some(true));
            let pull_ref = raw_name
                .strip_prefix("library/")
                .unwrap_or(raw_name.as_str())
                .to_owned();
            let name = if is_library {
                pull_ref.clone()
            } else {
                raw_name.clone()
            };
            let description = text(item, &["short_description", "description"]);
            items.push(RegistryImage {
                name,
                description,
                pull_count: number(item, &["pull_count", "downloads"]),
                star_count: number(item, &["star_count", "stars"]),
                official: is_library,
                pull_ref,
            });
        }
    }
    RegistrySearchResult {
        total,
        page,
        page_size,
        items,
    }
}

/// 解析 1ms 镜像源搜索接口响应（可测试，不发网络）。
pub fn parse_1ms_search(
    value: &Value,
    page: u32,
    page_size: u32,
) -> Result<RegistrySearchResult, String> {
    let code = value.get("code").and_then(Value::as_i64).unwrap_or(-1);
    if code != 0 {
        let message = text(value, &["message", "msg"]);
        return Err(format!("1ms 搜索接口返回 code={code} {message}"));
    }
    let data = value
        .get("data")
        .ok_or_else(|| "1ms 搜索接口缺少 data".to_owned())?;
    let total = data.get("total").and_then(Value::as_u64).unwrap_or(0);
    let actual_page = data
        .get("page")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(page);
    let actual_size = data
        .get("page_size")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(page_size);
    let mut items = Vec::new();
    if let Some(list) = data.get("list").and_then(Value::as_array) {
        for item in list {
            let namespace = text(item, &["namespace"]);
            let short_name = text(item, &["name"]);
            let mut raw_name = text(item, &["repository_name"]);
            if raw_name.is_empty() {
                raw_name = match (namespace.as_str(), short_name.as_str()) {
                    ("", "") => continue,
                    ("", name) => name.to_owned(),
                    (namespace, "") => namespace.to_owned(),
                    (namespace, name) => format!("{namespace}/{name}"),
                };
            }
            let is_library = raw_name.starts_with("library/")
                || namespace == "library"
                || item.get("is_official").and_then(Value::as_bool) == Some(true);
            let pull_ref = raw_name
                .strip_prefix("library/")
                .unwrap_or(raw_name.as_str())
                .to_owned();
            let name = if is_library {
                pull_ref.clone()
            } else {
                raw_name.clone()
            };
            items.push(RegistryImage {
                name,
                description: text(item, &["description", "short_description"]),
                pull_count: number(item, &["pull_count", "downloads"]),
                star_count: number(item, &["star_count", "stars"]),
                official: is_library,
                pull_ref,
            });
        }
    }
    Ok(RegistrySearchResult {
        total,
        page: actual_page,
        page_size: actual_size,
        items,
    })
}

fn build_http_client() -> Result<reqwest::Client, Problem> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("ovoNAS/0.1")
        .build()
        .map_err(|error| {
            Problem::new(
                codes::RUNTIME_REGISTRY_UNAVAILABLE,
                "无法初始化镜像仓库客户端",
            )
            .with_detail(error.to_string())
        })
}

fn validate_query(query: &str) -> Result<(String, u32, u32), Problem> {
    let query = query.trim();
    if query.len() > 100 || query.chars().any(char::is_control) {
        return Err(Problem::new(codes::VALIDATION, "搜索关键词不合法"));
    }
    Ok((query.to_owned(), 0, 0))
}

fn percent_query(query: &str) -> String {
    query
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

/// 通过 1ms 镜像源的公开搜索接口查询 Docker Hub 镜像列表。
pub async fn search_1ms(
    query: &str,
    page: u32,
    page_size: u32,
) -> Result<RegistrySearchResult, Problem> {
    let (query, _, _) = validate_query(query)?;
    let page = page.max(1);
    let page_size = page_size.clamp(1, 50);
    let url = format!(
        "https://1ms.run/api/v1/registry/search?query={}&page={page}&page_size={page_size}",
        percent_query(&query)
    );
    let client = build_http_client()?;
    let response = client.get(&url).send().await.map_err(|error| {
        Problem::new(
            codes::RUNTIME_REGISTRY_UNAVAILABLE,
            "1ms 镜像搜索服务不可达",
        )
        .with_detail(error.to_string())
    })?;
    if !response.status().is_success() {
        return Err(Problem::new(
            codes::RUNTIME_REGISTRY_UNAVAILABLE,
            format!("1ms 镜像搜索服务返回 HTTP {}", response.status().as_u16()),
        ));
    }
    let value: Value = response.json().await.map_err(|error| {
        Problem::new(codes::RUNTIME_REGISTRY_UNAVAILABLE, "1ms 搜索响应解析失败")
            .with_detail(error.to_string())
    })?;
    parse_1ms_search(&value, page, page_size).map_err(|detail| {
        Problem::new(codes::RUNTIME_REGISTRY_UNAVAILABLE, "1ms 搜索接口返回异常")
            .with_detail(detail)
    })
}

/// 根据当前用户的镜像加速源决定优先使用的搜索提供方：
/// 配置了 1ms 源（docker.1ms.run / 1ms.run）时优先走 1ms 搜索接口。
#[must_use]
pub fn mirrors_prefer_1ms(mirrors: &[String]) -> bool {
    mirrors.iter().any(|mirror| {
        let lower = mirror.trim().to_ascii_lowercase();
        let host = lower
            .split_once("://")
            .map_or(lower.as_str(), |(_, rest)| rest)
            .split('/')
            .next()
            .unwrap_or("");
        host == "1ms.run" || host == "docker.1ms.run" || host.ends_with(".1ms.run")
    })
}

pub async fn search(
    query: &str,
    page: u32,
    page_size: u32,
) -> Result<RegistrySearchResult, Problem> {
    let page = page.max(1);
    let page_size = page_size.clamp(1, 50);
    let query = query.trim();
    if query.len() > 100 || query.chars().any(|ch| ch.is_control()) {
        return Err(Problem::new(codes::VALIDATION, "搜索关键词不合法"));
    }
    let url = if query.is_empty() {
        format!("https://hub.docker.com/v2/repositories/library/?page={page}&page_size={page_size}")
    } else {
        let encoded = query
            .bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
                    (byte as char).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect::<String>();
        format!(
            "https://hub.docker.com/v2/search/repositories/?query={encoded}&page={page}&page_size={page_size}"
        )
    };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("ovoNAS/0.1")
        .build()
        .map_err(|error| {
            Problem::new(
                codes::RUNTIME_REGISTRY_UNAVAILABLE,
                "无法初始化镜像仓库客户端",
            )
            .with_detail(error.to_string())
        })?;
    let response = client.get(&url).send().await.map_err(|error| {
        Problem::new(
            codes::RUNTIME_REGISTRY_UNAVAILABLE,
            "镜像仓库网络不可达（检查服务器网络或代理配置）",
        )
        .with_detail(error.to_string())
    })?;
    if !response.status().is_success() {
        return Err(Problem::new(
            codes::RUNTIME_REGISTRY_UNAVAILABLE,
            format!("镜像仓库返回 HTTP {}", response.status().as_u16()),
        ));
    }
    let value: Value = response.json().await.map_err(|error| {
        Problem::new(codes::RUNTIME_REGISTRY_UNAVAILABLE, "镜像仓库响应解析失败")
            .with_detail(error.to_string())
    })?;
    Ok(parse_search(&value, page, page_size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_search_and_library_shapes() {
        let value = serde_json::json!({
            "count": 2500,
            "results": [
                {"repo_name": "library/nginx", "short_description": "Official Nginx", "pull_count": 12345678901u64, "star_count": 21451, "is_official": true},
                {"repo_name": "someone/tool", "short_description": "Tool", "pull_count": 4200, "star_count": 3}
            ]
        });
        let parsed = parse_search(&value, 2, 20);
        assert_eq!(parsed.total, 2500);
        assert_eq!(parsed.page, 2);
        assert_eq!(parsed.items.len(), 2);
        assert_eq!(parsed.items[0].name, "nginx");
        assert_eq!(parsed.items[0].pull_ref, "nginx");
        assert!(parsed.items[0].official);
        assert_eq!(parsed.items[1].name, "someone/tool");
        assert!(!parsed.items[1].official);

        let library = serde_json::json!({
            "count": 10,
            "results": [{"name": "redis", "namespace": "library", "description": "Redis", "pull_count": 10, "star_count": 2}]
        });
        let parsed = parse_search(&library, 1, 20);
        assert_eq!(parsed.items[0].pull_ref, "redis");
    }

    #[test]
    fn parses_1ms_search_response() {
        let value = serde_json::json!({
            "code": 0,
            "data": {
                "total": 4482,
                "page": 1,
                "page_size": 5,
                "list": [
                    {
                        "name": "nginx",
                        "namespace": "library",
                        "repository_name": "library/nginx",
                        "description": "Official build of Nginx.",
                        "pull_count": 13748907288u64,
                        "star_count": 21451,
                        "is_official": true
                    },
                    {
                        "name": "nginx",
                        "namespace": "arm64v8",
                        "repository_name": "arm64v8/nginx",
                        "description": "Arm build",
                        "pull_count": 5042573,
                        "star_count": 64,
                        "is_official": false
                    }
                ]
            }
        });
        let parsed = parse_1ms_search(&value, 1, 5).expect("应解析成功");
        assert_eq!(parsed.total, 4482);
        assert_eq!(parsed.items.len(), 2);
        assert_eq!(parsed.items[0].name, "nginx");
        assert_eq!(parsed.items[0].pull_ref, "nginx");
        assert!(parsed.items[0].official);
        assert_eq!(parsed.items[1].name, "arm64v8/nginx");
        assert_eq!(parsed.items[1].pull_ref, "arm64v8/nginx");
        assert!(!parsed.items[1].official);
        assert!(parse_1ms_search(&serde_json::json!({"code": 1, "message": "bad"}), 1, 5).is_err());
    }

    #[test]
    fn detects_1ms_mirror_hosts() {
        assert!(mirrors_prefer_1ms(&["https://docker.1ms.run".to_owned()]));
        assert!(mirrors_prefer_1ms(&["https://1ms.run/".to_owned()]));
        assert!(!mirrors_prefer_1ms(&[
            "https://docker.m.daocloud.io".to_owned()
        ]));
        assert!(!mirrors_prefer_1ms(&[]));
    }
}
