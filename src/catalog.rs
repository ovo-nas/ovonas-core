//! 本地 Compose Catalog（§8 的 v1 落点）。
//!
//! Catalog 是一个目录树，每个应用目录包含 `app.yaml` + `compose.yaml` + `README.md`。
//! v1 只读取本地目录（由管理员把官方/社区仓库检出或复制到这里）；Git 拉取、
//! 多仓库优先级与 GPG 验签留到后续版本。
//!
//! 解析失败的应用**只跳过自己**，不影响其它应用（ADR-0014）。

use std::collections::HashSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use ovonas_common::app::{COMPOSE_MAX_BYTES, app_project_name, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::app::AppState;
use crate::error::ApiError;
use crate::installed_apps::InstalledApp;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppMetadata {
    #[serde(default)]
    pub website: Option<String>,
    #[serde(default)]
    pub documentation: Option<String>,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppRequirements {
    #[serde(default)]
    pub runtime: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppMaintainer {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Deployment {
    #[serde(default)]
    compose: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Manifest {
    #[serde(default)]
    schema_version: u32,
    id: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    icon: Option<String>,
    #[serde(default)]
    metadata: Option<AppMetadata>,
    #[serde(default)]
    requirements: Option<AppRequirements>,
    #[serde(default)]
    maintainer: Option<AppMaintainer>,
    #[serde(default)]
    deployment: Option<Deployment>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    commit: Option<String>,
}

/// Catalog 条目（与 Web `CatalogApp` 对齐）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogApp {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub version: Option<String>,
    pub category: Option<String>,
    pub icon: Option<String>,
    pub metadata: Option<AppMetadata>,
    pub requirements: Option<AppRequirements>,
    pub maintainer: Option<AppMaintainer>,
    pub installed: bool,
    pub installed_version: Option<String>,
    pub status: Option<String>,
    pub repository: Option<String>,
    pub commit: Option<String>,
    pub updated_at: Option<String>,
    /// 商店安装使用的固定 Compose 项目名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// 当前 catalog 中 compose.yaml 的 SHA-256（部署摘要绑定其内容）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_sha256: Option<String>,
}

/// 应用详情（含 compose / readme / 风险）。
#[derive(Debug, Clone, Serialize)]
pub struct AppDetail {
    #[serde(flatten)]
    pub app: CatalogApp,
    pub compose: Option<String>,
    pub readme: Option<String>,
    #[serde(default)]
    pub env: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    pub risks: Vec<String>,
}

#[derive(Debug, Clone)]
struct LoadedApp {
    dir: PathBuf,
    manifest: Manifest,
    compose_path: PathBuf,
}

fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.chars().all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '_' | '.')
        })
}

fn scan_dir(root: &Path, depth: usize, out: &mut Vec<LoadedApp>) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        // 不跟随符号链接目录：catalog 可能是管理员从社区仓库检出的不可信内容。
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            let manifest_path = path.join("app.yaml");
            let manifest_is_file = std::fs::symlink_metadata(&manifest_path)
                .map(|meta| meta.file_type().is_file() && meta.len() <= 65_536)
                .unwrap_or(false);
            if manifest_is_file {
                if let Ok(text) = std::fs::read_to_string(&manifest_path)
                    && let Ok(manifest) = serde_yaml::from_str::<Manifest>(&text)
                    && manifest.schema_version == 1
                    && safe_id(&manifest.id)
                    && let Some(compose_name) = manifest
                        .deployment
                        .as_ref()
                        .and_then(|deployment| deployment.compose.as_deref())
                        .or(Some("compose.yaml"))
                    && let Some(compose_path) = safe_join(&path, compose_name)
                {
                    out.push(LoadedApp {
                        dir: path.clone(),
                        manifest,
                        compose_path,
                    });
                }
            } else {
                scan_dir(&path, depth + 1, out);
            }
        }
    }
}

/// 只允许单个普通文件名，拒绝 `../`、绝对路径与子目录。
fn safe_join(base: &Path, name: &str) -> Option<PathBuf> {
    let path = Path::new(name);
    if name.is_empty() || name == "." || name == ".." || path.is_absolute() {
        return None;
    }
    let mut components = path.components();
    let first = components.next()?;
    if components.next().is_some() {
        return None;
    }
    match first {
        std::path::Component::Normal(_) => Some(base.join(first)),
        _ => None,
    }
}

/// 读取 app 目录下的文件，并确保 canonical 路径仍在 app 目录内（防符号链接逃逸）。
/// 读取大小限制为 `limit` 字节（含 1 字节哨兵，超限直接拒绝）。
fn read_under(base: &Path, name: &str, limit: usize) -> Option<String> {
    let name = Path::new(name);
    if name.is_absolute() || name.components().count() != 1 {
        return None;
    }
    let base = std::fs::canonicalize(base).ok()?;
    let target = std::fs::canonicalize(base.join(name)).ok()?;
    if !target.starts_with(&base) {
        return None;
    }
    let file = std::fs::File::open(target).ok()?;
    let metadata = file.metadata().ok()?;
    if metadata.len() > limit as u64 {
        return None;
    }
    let mut text = String::new();
    file.take(limit as u64 + 1).read_to_string(&mut text).ok()?;
    if text.len() > limit {
        return None;
    }
    Some(text)
}

fn read_compose(loaded: &LoadedApp) -> Option<String> {
    loaded
        .compose_path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| read_under(&loaded.dir, name, COMPOSE_MAX_BYTES))
}

fn load_all(catalog_dir: &Path) -> Vec<LoadedApp> {
    let mut apps = Vec::new();
    scan_dir(catalog_dir, 0, &mut apps);
    apps.sort_by(|left, right| left.manifest.id.cmp(&right.manifest.id));
    // 重复 ID 不允许按目录顺序随机选一个（防影子应用），冲突条目全部忽略。
    let mut seen = HashSet::new();
    let mut duplicates = HashSet::new();
    for app in &apps {
        if !seen.insert(app.manifest.id.clone()) {
            duplicates.insert(app.manifest.id.clone());
        }
    }
    if !duplicates.is_empty() {
        tracing::warn!(?duplicates, "Catalog 存在重复应用 ID，已忽略这些条目");
        apps.retain(|app| !duplicates.contains(&app.manifest.id));
    }
    apps
}

fn to_view(
    loaded: &LoadedApp,
    installed: Option<&InstalledApp>,
    compose: Option<&str>,
) -> CatalogApp {
    let manifest = &loaded.manifest;
    let updated_at = std::fs::metadata(loaded.dir.join("app.yaml"))
        .and_then(|meta| meta.modified())
        .ok()
        .map(|time| DateTime::<Utc>::from(time).to_rfc3339());
    let compose_sha256 = compose.map(sha256_hex);
    CatalogApp {
        id: manifest.id.clone(),
        name: manifest.name.clone(),
        description: manifest.description.clone(),
        version: manifest.version.clone(),
        category: manifest.category.clone(),
        icon: manifest.icon.clone(),
        metadata: manifest.metadata.clone(),
        requirements: manifest.requirements.clone(),
        maintainer: manifest.maintainer.clone(),
        installed: installed.is_some(),
        installed_version: installed.and_then(|item| item.version.clone()),
        status: installed.map(|item| item.status.clone()),
        repository: manifest.repository.clone(),
        commit: manifest.commit.clone(),
        updated_at,
        project: installed
            .map(|item| item.project.clone())
            .or_else(|| app_project_name(&manifest.id)),
        compose_sha256,
    }
}

/// 列出 Catalog 中所有合法应用，并合并当前用户的安装状态。
#[must_use]
pub fn list(state: &AppState, installed: &[InstalledApp]) -> Vec<CatalogApp> {
    load_all(&state.config.apps.catalog_dir)
        .iter()
        .map(|loaded| {
            let record = installed
                .iter()
                .find(|item| item.app_id == loaded.manifest.id);
            let compose = read_compose(loaded);
            to_view(loaded, record, compose.as_deref())
        })
        .collect()
}

/// 读取单个应用详情，并附带当前用户的安装状态。
pub fn get(
    state: &AppState,
    id: &str,
    installed: Option<&InstalledApp>,
) -> Result<AppDetail, ApiError> {
    let loaded = load_all(&state.config.apps.catalog_dir)
        .into_iter()
        .find(|app| app.manifest.id == id)
        .ok_or_else(|| {
            ApiError::not_found(format!(
                "应用目录中没有 {id}（目录 {}）",
                state.config.apps.catalog_dir.display()
            ))
        })?;
    let compose = read_compose(&loaded);
    let readme = read_under(&loaded.dir, "README.md", 262_144);
    let risks = compose.as_deref().map(scan_risks).unwrap_or_default();
    Ok(AppDetail {
        app: to_view(&loaded, installed, compose.as_deref()),
        compose,
        readme,
        env: None,
        risks,
    })
}

/// Compose 风险扫描；只做提示，不替代最终人工确认。
///
/// 结构化解析 YAML 后按字段判断，避免 `privileged: "true"`、流式写法或注释
/// 造成的字符串匹配绕过；无法解析时退回保守的文本扫描并提示人工确认。
#[must_use]
pub fn scan_risks(compose: &str) -> Vec<String> {
    let mut risks = Vec::new();
    match serde_yaml::from_str::<serde_yaml::Value>(compose) {
        Ok(value) => walk_compose(&value, &mut risks),
        Err(_) => {
            push_once(
                &mut risks,
                "compose 不是合法 YAML：无法自动评估风险，请人工确认".to_owned(),
            );
            scan_risks_text(compose, &mut risks);
        }
    }
    risks
}

fn push_once(risks: &mut Vec<String>, risk: String) {
    if !risks.iter().any(|existing| existing == &risk) {
        risks.push(risk);
    }
}

fn walk_compose(value: &serde_yaml::Value, risks: &mut Vec<String>) {
    match value {
        serde_yaml::Value::Mapping(map) => {
            for (key, item) in map {
                let key = key.as_str().unwrap_or_default();
                match key {
                    "privileged" if yaml_truthy(item) => {
                        push_once(risks, "privileged：容器拥有完整 root 权限".to_owned());
                    }
                    "network_mode"
                        if yaml_str(item).is_some_and(|v| v.eq_ignore_ascii_case("host")) =>
                    {
                        push_once(
                            risks,
                            "network_mode: host：共享宿主机网络命名空间".to_owned(),
                        );
                    }
                    "pid" if yaml_str(item).is_some_and(|v| v.eq_ignore_ascii_case("host")) => {
                        push_once(risks, "pid: host：可见并操作宿主机进程".to_owned());
                    }
                    "cap_add" if yaml_non_empty(item) => {
                        push_once(risks, "cap_add：追加了 Linux capabilities".to_owned());
                    }
                    "devices" if yaml_non_empty(item) => {
                        push_once(risks, "挂载了敏感宿主机路径/设备".to_owned());
                    }
                    _ => {}
                }
                walk_compose(item, risks);
            }
        }
        serde_yaml::Value::Sequence(items) => {
            for item in items {
                walk_compose(item, risks);
            }
        }
        serde_yaml::Value::String(text) => {
            if text.contains("docker.sock") || text.contains("podman.sock") {
                push_once(
                    risks,
                    "挂载容器运行时 socket（docker/podman.sock）：可能绕过隔离".to_owned(),
                );
            }
            if text.starts_with("/proc") || text.starts_with("/sys") || text.starts_with("/dev/") {
                push_once(risks, "挂载了敏感宿主机路径/设备".to_owned());
            }
        }
        _ => {}
    }
}

fn yaml_str(value: &serde_yaml::Value) -> Option<&str> {
    value.as_str()
}

fn yaml_truthy(value: &serde_yaml::Value) -> bool {
    match value {
        serde_yaml::Value::Bool(value) => *value,
        serde_yaml::Value::String(text) => text.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn yaml_non_empty(value: &serde_yaml::Value) -> bool {
    match value {
        serde_yaml::Value::Sequence(items) => !items.is_empty(),
        serde_yaml::Value::String(text) => !text.trim().is_empty(),
        serde_yaml::Value::Mapping(map) => !map.is_empty(),
        _ => false,
    }
}

fn scan_risks_text(compose: &str, risks: &mut Vec<String>) {
    let lower = compose.to_ascii_lowercase();
    if lower.contains("privileged: true") || lower.contains("privileged:true") {
        push_once(risks, "privileged：容器拥有完整 root 权限".to_owned());
    }
    if lower.contains("network_mode: host") || lower.contains("network_mode:host") {
        push_once(
            risks,
            "network_mode: host：共享宿主机网络命名空间".to_owned(),
        );
    }
    if lower.contains("pid: host") || lower.contains("pid:host") {
        push_once(risks, "pid: host：可见并操作宿主机进程".to_owned());
    }
    if lower.contains("cap_add") {
        push_once(risks, "cap_add：追加了 Linux capabilities".to_owned());
    }
    if lower.contains("docker.sock") || lower.contains("podman.sock") {
        push_once(
            risks,
            "挂载容器运行时 socket（docker/podman.sock）：可能绕过隔离".to_owned(),
        );
    }
    if lower.contains("/proc") || lower.contains("/sys") || lower.contains("devices:") {
        push_once(risks, "挂载了敏感宿主机路径/设备".to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_risky_compose() {
        let text = "services:\n  app:\n    privileged: true\n    network_mode: host\n";
        let risks = scan_risks(text);
        assert_eq!(risks.len(), 2);
    }

    #[test]
    fn scans_structured_variants() {
        let flow = "services:\n  app: {privileged: \"true\", network_mode: \"host\"}\n";
        let risks = scan_risks(flow);
        assert!(risks.iter().any(|r| r.contains("privileged")));
        assert!(risks.iter().any(|r| r.contains("network_mode")));

        let comments = "services:\n  app:\n    # privileged: true\n    image: nginx\n";
        assert!(scan_risks(comments).is_empty());

        let mounts = "services:\n  app:\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n      - /run/podman/podman.sock:/run/podman/podman.sock\n      - /proc:/host/proc\n";
        let risks = scan_risks(mounts);
        assert!(risks.iter().any(|r| r.contains("socket")));
        assert!(risks.iter().any(|r| r.contains("敏感")));
    }

    #[test]
    fn safe_join_rejects_traversal() {
        let base = Path::new("/catalog/app");
        assert_eq!(
            safe_join(base, "compose.yaml"),
            Some(PathBuf::from("/catalog/app/compose.yaml"))
        );
        assert!(safe_join(base, "../../etc/passwd").is_none());
        assert!(safe_join(base, "/etc/passwd").is_none());
        assert!(safe_join(base, "sub/compose.yaml").is_none());
    }

    #[test]
    fn duplicate_app_ids_are_all_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        for folder in ["a", "b"] {
            let app_dir = dir.path().join(folder);
            std::fs::create_dir_all(&app_dir).expect("dir");
            std::fs::write(
                app_dir.join("app.yaml"),
                "schema_version: 1
id: shadow
name: Shadow
",
            )
            .expect("manifest");
            std::fs::write(app_dir.join("compose.yaml"), "services: {}\n").expect("compose");
        }
        let ok_dir = dir.path().join("ok");
        std::fs::create_dir_all(&ok_dir).expect("dir");
        std::fs::write(
            ok_dir.join("app.yaml"),
            "schema_version: 1
id: ok
name: OK
",
        )
        .expect("manifest");
        std::fs::write(ok_dir.join("compose.yaml"), "services: {}\n").expect("compose");
        let apps = load_all(dir.path());
        let ids: Vec<&str> = apps.iter().map(|app| app.manifest.id.as_str()).collect();
        assert_eq!(ids, vec!["ok"]);
    }

    #[test]
    fn read_under_enforces_size_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("small.yaml"), "abc").expect("small");
        assert_eq!(
            read_under(dir.path(), "small.yaml", 4).as_deref(),
            Some("abc")
        );
        assert!(read_under(dir.path(), "small.yaml", 2).is_none());
        std::fs::write(dir.path().join("big.yaml"), vec![b'x'; 100]).expect("big");
        assert!(read_under(dir.path(), "big.yaml", 99).is_none());
    }

    #[test]
    fn validates_ids() {
        assert!(safe_id("jellyfin"));
        assert!(safe_id("my-app_1"));
        assert!(!safe_id("../etc"));
        assert!(!safe_id("Upper"));
    }
}
