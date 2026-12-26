//! ovoNAS Core：非特权 API 服务。
//!
//! 模块划分：
//! - [`app`]：`AppState`、路由装配、审计中间件、静态资源托管；
//! - [`api`]：`/api/v1` 的 handler 与 DTO；
//! - [`session`]：会话表、Cookie、Argon2id、登录限速；
//! - [`tasks`]：任务持久化状态机、执行器与重启恢复；
//! - [`storage`]：存储池记录、计划编排与任务载荷；
//! - [`audit`]：审计事件写入（只追加）；
//! - [`db`]：SQLite 连接、迁移、升级前备份；
//! - [`error`]：`application/problem+json` 映射；
//! - [`clock`]：可注入时钟（测试接缝）。
//!
//! 安全边界：Core **不执行任何特权命令**，所有特权操作经 `ovonas-rpc` 交给
//! Root Helper（§16 依赖规则）。

pub mod api;
pub mod app;
pub mod audit;
pub mod audit_archive;
pub mod catalog;
pub mod clock;
pub mod db;
pub mod doh;
pub mod error;
pub mod file_access;
pub mod ftp;
pub mod identity_sync;
pub mod installed_apps;
pub mod linux_auth;
pub mod nfs;
pub mod registry;
pub mod runtime_autostart;
pub mod session;
pub mod settings;
pub mod share_runtime;
pub mod shares;
pub mod smb;
pub mod storage;
pub mod storage_monitor;
pub mod tasks;
pub mod tls;
pub mod users;
pub mod webdav;

pub use app::{AppState, router};
