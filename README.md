# ovonas-core

ovoNAS Core：非特权 API 服务、会话与 RBAC、任务调度、文件与共享编排、审计与 Web UI 静态托管。以 `nas` 用户运行，不执行任何特权命令。

## 主要模块

- `api/`：`/api/v1` handlers、DTO、OpenAPI；覆盖认证、设置引导、系统信息/指标/依赖、用户/组、存储池/设备/告警、文件/回收站、共享、任务、审计、应用/用户态 Podman 容器与镜像管理。
- `session/`：Linux PAM 登录（经 Helper）、限流、会话 Cookie/CSRF、首次管理员引导。
- `tasks/`：SQLite 持久化任务队列（并发 worker、目标互斥）；`StorageTaskRunner` 执行存储计划、后台文件复制/移动（跨池）、审计归档与应用商店部署任务；重启恢复 interrupted。
- `storage/`：池记录仓储、计划编排、创建/导入/挂载/卸载/Scrub/在线扩容/销毁/擦除任务。
- `storage_monitor/`：每 5 秒探测设备，成员盘丢失自动卸载并写主页告警；盘恢复后解除告警/状态。
- `file_access.rs`：经 Helper 的分块文件读写/回收站/重命名/清理封装；Core 不直接碰用户数据。
- `shares.rs`、`share_runtime.rs`、`smb.rs`、`webdav.rs`、`ftp.rs`：三协议开关（SMB / WebDAV / FTP）、自动暴露在线存储池、内置 WebDAV(HTTPS)/FTP(FTPS) 热启停与系统权限隔离。
- `audit.rs`、`audit_archive.rs`：SQLite + JSONL 双写、过滤/分页/计数/清空；归档策略持久化、周期检查、JSONL 导出、SHA-256 与保留份数清理。
- `settings.rs`：白名单设置校验与 Helper 落盘。
- `api/network.rs` + `doh.rs`：网络配置 commit-confirm API 与本地 DoH（DNS over HTTPS）代理。
- `identity_sync.rs`：启动时用户映射对账；通过 Helper `chpasswd` 同步 Linux 账号密码。
- `users.rs`：用户/组 CRUD、用户名与宿主 UID/GID 映射；首个管理员为受保护超级管理员（不可禁用、删除或降级）。
- `storage_monitor.rs`：启动自动挂载上次在线且成员齐全的存储池；周期检测离线成员自动卸载与挂载状态校正。
- `catalog.rs`、`installed_apps.rs`：本地 Compose Catalog、结构化 YAML 风险扫描与按用户安装状态；安装/更新/卸载走 Compose 安全子集、绑定 Compose SHA-256 的票据和后台任务。
- `api/runtime.rs`：当前登录用户映射的 rootless Podman 状态/容器/镜像；容器启停重启删除与镜像删除要求 `AppManage` 权限与绑定对象/动作的一次性票据（Core 侧超时 75s 覆盖 10s 优雅停止）。
- `db.rs`：SQLite 迁移与升级前 `VACUUM INTO` 备份。

## 认证与授权

- Web 登录：ovoNAS 用户名映射宿主机 Linux 账号，Helper PAM 校验密码；Core 不保存密码哈希；会话默认 8h 绝对/30min 空闲；CSRF 校验所有非 GET 请求。
- 二次认证：密码只经 `VerifyPassword` 转发给 Helper，Core 不保存、不写日志。
- 票据：计划摘要由 Core、Helper、Web 使用同一 `operation_digest`；Core 只能请 Helper 校验/消费。容器/镜像操作计划分别为 `{ action, container_id }` / `{ action, image_id }`。
- 权限矩阵：`ovonas_common::auth::allows`；存储破坏操作仅 Administrator。

## 构建与测试

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## 当前边界

- 应用商店仅支持本地 Catalog 的安全 Compose 子集；不支持 Git 拉取/GPG 验签、变量展开、bind mount、build/env_file 或本地 Override 合并。运行时自动安装接口返回明确错误；支持当前用户 rootless Podman 状态/容器/日志/启停重启删除/镜像浏览删除。
- 审计归档只导出 SQLite 可查询表，不移动/截断追加式 JSONL 留痕文件；归档文件不提供下载/压缩。
- WebDAV LOCK 为进程内锁；PROPPATCH 死属性已持久化。

## 版本与许可

当前 `0.1.0`（Demo 基线）。AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
