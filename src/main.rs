//! `ovonas-core` 入口。
//!
//! 启动顺序（每一步失败都直接退出，不做"半启动"）：
//! 1. 解析 `--config`（默认 `/etc/ovonas/config.toml`）并加载配置；
//! 2. 初始化 `tracing`（尊重 `logging.filter` / `logging.json`）；
//! 3. 打开 SQLite；升级前用 `VACUUM INTO` 备份；
//! 4. 执行内置迁移；
//! 5. 启动恢复：残留 `running` 任务标为 `interrupted`，不重试；
//! 6. 监听并存服务。
//!
//! 由 systemd 以 `nas` 用户启动（`deploy/systemd/ovonas-core.service`）。

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::config::Config;
use ovonas_core::{AppState, db, router, session};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "ovonas-core",
    version,
    about = "ovoNAS Core：非特权 API 服务、会话与 RBAC、任务调度、Web UI 托管"
)]
struct Args {
    /// 配置文件路径。
    #[arg(long, default_value = "/etc/ovonas/config.toml")]
    config: PathBuf,

    /// 覆盖 `server.bind`（调试用；生产环境改配置文件）。
    #[arg(long)]
    bind: Option<String>,

    /// 覆盖 `database.path`（调试 / 容器测试用）。
    #[arg(long)]
    database: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    let mut config = Config::load(&args.config)?;
    if let Some(bind) = args.bind {
        config.server.bind = bind;
    }
    if let Some(database) = args.database {
        config.database.path = database;
    }
    init_tracing(&config);

    tracing::info!(
        version = ovonas_common::VERSION,
        config = %args.config.display(),
        bind = %config.server.bind,
        database = %config.database.path.display(),
        "ovonas-core 启动"
    );

    // 3. 打开数据库；只有在文件已存在且非空时才做升级前备份。
    let had_database = db::has_existing_database(&config.database);
    let pool = db::connect(&config.database).await?;
    if had_database && db::has_pending_migrations(&pool).await? {
        match db::backup_database(&pool, &config.database).await {
            Ok(Some(path)) => tracing::info!(backup = %path.display(), "升级前已备份数据库"),
            Ok(None) => {}
            Err(error) => {
                // 备份失败意味着升级可能不可回滚：宁可拒绝启动。
                return Err(Box::new(error) as Box<dyn std::error::Error>);
            }
        }
    }

    // 4. 迁移。
    db::migrate(&pool).await?;
    tracing::info!("数据库迁移完成");

    let state = AppState::new(Arc::new(config.clone()), pool).with_config_path(args.config.clone());

    // 4.2 协议开关：首次从 config.toml 导入，之后以 SQLite 为准并同步到运行时。
    if let Err(error) = ovonas_core::shares::seed_protocols(&state).await {
        tracing::warn!(%error, "初始化文件共享协议开关失败，沿用配置默认值");
    }
    if let Err(error) = ovonas_core::shares::sync_runtime(&state).await {
        tracing::warn!(%error, "同步文件共享协议开关到运行时失败");
    }

    // P0 调试入口：admin_users 为空且设置了环境变量时创建一个管理员。
    match session::admin::bootstrap_from_env(&state.db).await {
        Ok(Some(username)) => tracing::warn!(
            %username,
            "已按环境变量创建初始管理员（仅调试用，请尽快通过 CLI 重设密码）"
        ),
        Ok(None) => {
            if let Ok(0) = session::admin::count(&state.db).await {
                tracing::warn!(
                    "admin_users 为空：没有任何账号可以登录，请用安装脚本或 ovocli 创建管理员"
                );
            }
        }
        Err(error) => tracing::error!(%error, "初始管理员创建失败"),
    }

    // 4.5 Helper 身份映射对账：Helper 重启或映射文件丢失后自动恢复。
    //     Helper 不可达时只告警，Core 仍然可以启动并显示降级状态。
    ovonas_core::identity_sync::reconcile(&state).await;
    ovonas_core::smb::apply_or_warn(&state, "startup").await;
    ovonas_core::nfs::apply_or_warn(&state, "startup").await;

    // 5. 重启恢复：不自动重试任何任务。
    let interrupted = state.tasks.recover_interrupted().await?;
    if interrupted > 0 {
        tracing::warn!(
            count = interrupted,
            "检测到上次未结束的任务，已标记为 interrupted"
        );
        state
            .audit
            .record_lossy(
                &AuditEvent::new(AuditSource::Core, Actor::system(), "task.recover")
                    .with_outcome(AuditOutcome::Success)
                    .with_detail(serde_json::json!({ "interrupted": interrupted })),
            )
            .await;
    }

    // 任务 worker：把 queued 任务交给执行器（Helper），结果写回任务表。
    state.start_workers();
    // 存储池成员盘离线监控：自动卸载失联的池并在主页产生告警。
    ovonas_core::storage_monitor::spawn(state.clone());
    // 用户态 Podman 开机自动启动带 ovonas.autostart=true 标签的托管容器。
    ovonas_core::runtime_autostart::spawn(state.clone());
    // 审计归档策略周期检查（达到阈值时入队本地归档任务）。
    ovonas_core::audit_archive::spawn(state.clone());
    // 网络配置选择 DoH 时启动本地回环 DNS-over-HTTPS 代理（配置热切换）。
    ovonas_core::doh::spawn();

    ovonas_core::app::warn_if_missing_dist(&config.web.dist_dir);

    // 6. 文件共享协议服务：按运行时开火热启动/停止 WebDAV 与 FTP（SMB/NFS 由
    //    Helper 配置生成与重载）。文件 I/O 仍经 Helper，身份由登录解析为用户。
    ovonas_core::share_runtime::spawn(state.clone());

    // 7. 监听并存服务。
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(&config.server.bind).await?;
    if config.server.tls.enabled {
        let acceptor =
            ovonas_core::tls::build_acceptor(&config.server.tls).map_err(std::io::Error::other)?;
        tracing::info!(addr = %listener.local_addr()?, tls = true, "开始监听（HTTPS）");
        let listener = ovonas_core::tls::TlsListener::new(listener, acceptor);
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    } else {
        tracing::info!(addr = %listener.local_addr()?, tls = false, "开始监听");
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    }

    tracing::info!("ovonas-core 已退出");
    Ok(())
}

/// 初始化日志。过滤器语法见 `tracing_subscriber::EnvFilter`（`RUST_LOG` 风格）。
fn init_tracing(config: &Config) {
    let filter = match EnvFilter::try_new(&config.logging.filter) {
        Ok(filter) => filter,
        Err(error) => {
            // 日志还没初始化，只能写 stderr。
            eprintln!(
                "logging.filter 不合法（{}），回退到 info：{error}",
                config.logging.filter
            );
            EnvFilter::new("info")
        }
    };

    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true);

    let result = if config.logging.json {
        builder.json().try_init()
    } else {
        builder.try_init()
    };

    if let Err(error) = result {
        eprintln!("初始化日志失败：{error}");
    }
}

/// 等待 Ctrl-C 或 SIGTERM，然后优雅关闭。
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "监听 Ctrl-C 失败");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "监听 SIGTERM 失败");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    tracing::info!("收到退出信号，开始优雅关闭");
}
