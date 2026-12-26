//! 文件共享协议运行时开关与 WebDAV / FTP 服务热启停。
//!
//! 协议开关持久化在 `share_protocols` 表；这里持有内存中的 watch 状态：
//! * SMB / NFS 由 Helper 配置生成与重载，开关直接传给 `smb::apply` / `nfs::apply`；
//! * WebDAV / FTP 由本模块监听开关变化，在 Core 进程内启动或中止对应监听任务。

use std::sync::Arc;

use ovonas_common::config::Config;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::app::AppState;
use crate::shares::ShareProtocol;

/// 四个协议当前的启用标记。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShareFlags {
    pub smb: bool,
    pub webdav: bool,
    pub ftp: bool,
    pub nfs: bool,
}

impl ShareFlags {
    #[must_use]
    pub fn get(self, protocol: ShareProtocol) -> bool {
        match protocol {
            ShareProtocol::Smb => self.smb,
            ShareProtocol::Webdav => self.webdav,
            ShareProtocol::Ftp => self.ftp,
            ShareProtocol::Nfs => self.nfs,
        }
    }

    pub fn set(&mut self, protocol: ShareProtocol, enabled: bool) {
        match protocol {
            ShareProtocol::Smb => self.smb = enabled,
            ShareProtocol::Webdav => self.webdav = enabled,
            ShareProtocol::Ftp => self.ftp = enabled,
            ShareProtocol::Nfs => self.nfs = enabled,
        }
    }
}

/// 全应用共享的协议运行时状态（内部是 tokio watch channel）。
#[derive(Clone)]
pub struct ShareRuntime {
    tx: Arc<watch::Sender<ShareFlags>>,
}

impl std::fmt::Debug for ShareRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareRuntime")
            .field("flags", &self.flags())
            .finish()
    }
}

impl ShareRuntime {
    /// 由启动配置初始化（数据库同步后会被 [`Self::set_flags`] 覆盖）。
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let flags = ShareFlags {
            smb: config.shares.smb_enabled,
            webdav: config.shares.webdav_enabled,
            ftp: config.shares.ftp_enabled,
            nfs: config.shares.nfs_enabled,
        };
        let (tx, _rx) = watch::channel(flags);
        Self { tx: Arc::new(tx) }
    }

    #[must_use]
    pub fn flags(&self) -> ShareFlags {
        *self.tx.borrow()
    }

    #[must_use]
    pub fn is_enabled(&self, protocol: ShareProtocol) -> bool {
        self.flags().get(protocol)
    }

    pub fn set_enabled(&self, protocol: ShareProtocol, enabled: bool) {
        self.tx.send_modify(|flags| flags.set(protocol, enabled));
    }

    pub fn set_flags(&self, flags: ShareFlags) {
        self.tx.send_replace(flags);
    }

    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<ShareFlags> {
        self.tx.subscribe()
    }
}

/// 启动协议服务监督任务：根据开关变化热启动/停止 WebDAV 与 FTP 监听。
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut rx = state.share_runtime.subscribe();
        let mut webdav: Option<JoinHandle<()>> = None;
        let mut ftp: Option<JoinHandle<()>> = None;
        loop {
            let flags = { *rx.borrow_and_update() };
            if !flags.webdav {
                if let Some(handle) = webdav.take() {
                    handle.abort();
                    tracing::info!("WebDAV 服务已通过协议开关停止");
                }
            } else if webdav.as_ref().is_none_or(JoinHandle::is_finished) {
                let task_state = state.clone();
                webdav = Some(tokio::spawn(async move {
                    crate::webdav::run(task_state).await;
                }));
            }
            if !flags.ftp {
                if let Some(handle) = ftp.take() {
                    handle.abort();
                    tracing::info!("FTP 服务已通过协议开关停止");
                }
            } else if ftp.as_ref().is_none_or(JoinHandle::is_finished) {
                let task_state = state.clone();
                ftp = Some(tokio::spawn(async move {
                    crate::ftp::run(task_state).await;
                }));
            }
            if rx.changed().await.is_err() {
                break;
            }
        }
        if let Some(handle) = webdav.take() {
            handle.abort();
        }
        if let Some(handle) = ftp.take() {
            handle.abort();
        }
    });
}
