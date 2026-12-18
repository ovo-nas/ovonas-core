//! Core → Helper 的用户映射同步。
//!
//! `users.host_uid/host_gid` 是管理员在 Core 里维护的业务映射；Helper 需要一份
//! 自己持有的副本才能安全执行文件操作。本模块负责：
//!
//! * 启动时全量对账（Helper 重启/映射文件丢失后自动恢复）；
//! * 用户创建/更新/删除后增量同步；
//! * 未映射 host_uid/gid 的用户从 Helper 映射表移除（fail-closed）。
//!
//! 同步失败不会回滚用户表：Core 仍可登录与管理，但该用户的文件操作会返回
//! `file.identity_unmapped`，日志里会留下明确告警。

use ovonas_common::error::Problem;
use ovonas_common::rpc::{
    IdentityEntry, IdentityOperationResult, IdentityPutParams, IdentityRemoveParams,
    LinuxUserDeleteParams, LinuxUserEnsureParams, LinuxUserIdsResult, LinuxUserNextIdsParams,
    LinuxUserResult, LinuxUserSyncParams, Request, RpcRequest, RpcResult, TicketUse,
    UserPasswordResult, UserSetPasswordParams,
};
use ovonas_common::secret::SecretString;

use crate::app::AppState;
use crate::error::ApiError;
use crate::users::UserRecord;

async fn call_identity(
    state: &AppState,
    request: RpcRequest,
) -> Result<IdentityOperationResult, ApiError> {
    match state.helper.call(&Request::new(request)).await {
        Ok(RpcResult::Identity(result)) => Ok(result),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非身份映射结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// 同步一个用户的映射；没有 host_uid/gid 时删除旧映射。
///
/// `ticket` 是新映射/映射变化时必须携带的一次性授权（由用户管理 API 从
/// `X-Ovonas-Ticket` 传入）；幂等同步（对账）可不带。
pub async fn sync_user_with_ticket(
    state: &AppState,
    user: &UserRecord,
    ticket: Option<TicketUse>,
) -> Result<(), ApiError> {
    let (Some(uid), Some(gid)) = (user.host_uid, user.host_gid) else {
        return remove_user(state, user.id).await;
    };
    let entry = IdentityEntry {
        user_id: user.id,
        uid,
        gid,
        username: user.username.clone(),
    };
    call_identity(
        state,
        RpcRequest::IdentityPut(IdentityPutParams { entry, ticket }),
    )
    .await?;
    Ok(())
}

async fn call_password_rpc(
    state: &AppState,
    request: RpcRequest,
) -> Result<UserPasswordResult, ApiError> {
    match state.helper.call(&Request::new(request)).await {
        Ok(RpcResult::UserPasswordChanged(result)) => Ok(result),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非密码修改结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// 通过 Helper `chpasswd` 修改映射宿主机 Linux 账号的密码（Web/SMB/二次认证统一来源）。
pub async fn set_linux_password(
    state: &AppState,
    user: &UserRecord,
    password: &SecretString,
) -> Result<(), ApiError> {
    call_password_rpc(
        state,
        RpcRequest::UserSetPassword(UserSetPasswordParams {
            user_id: user.id,
            password: password.clone(),
        }),
    )
    .await?;
    Ok(())
}

async fn call_linux_user(
    state: &AppState,
    request: RpcRequest,
) -> Result<LinuxUserResult, ApiError> {
    match state.helper.call(&Request::new(request)).await {
        Ok(RpcResult::LinuxUser(result)) => Ok(result),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非 Linux 用户同步结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// 查询宿主机从 `start` 起下一个同时空闲的 Linux UID/GID。
pub async fn next_linux_ids(state: &AppState, start: u32) -> Result<(u32, u32), ApiError> {
    match state
        .helper
        .call(&Request::new(RpcRequest::LinuxUserNextIds(
            LinuxUserNextIdsParams { start },
        )))
        .await
    {
        Ok(RpcResult::LinuxUserIds(LinuxUserIdsResult { uid, gid })) => Ok((uid, gid)),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非 UID/GID 查询结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// 确保 ovoNAS 用户对应的 Linux 系统账号与 UID/GID 存在；返回是否新建了 Linux 账号。
pub async fn ensure_linux_user(state: &AppState, user: &UserRecord) -> Result<bool, ApiError> {
    let (Some(uid), Some(gid)) = (user.host_uid, user.host_gid) else {
        return Err(ApiError::validation(
            "用户缺少宿主机 UID/GID，无法同步 Linux 账号",
            "host_uid/host_gid",
        ));
    };
    let result = call_linux_user(
        state,
        RpcRequest::LinuxUserEnsure(LinuxUserEnsureParams {
            username: user.username.clone(),
            uid,
            gid,
        }),
    )
    .await?;
    Ok(result.changed)
}

/// 同步用户名 / UID/GID 变更到 Linux 系统账号；返回是否实际修改了宿主机账号。
pub async fn sync_linux_user(
    state: &AppState,
    old: &UserRecord,
    new: &UserRecord,
) -> Result<bool, ApiError> {
    let (Some(old_uid), Some(old_gid), Some(new_uid), Some(new_gid)) =
        (old.host_uid, old.host_gid, new.host_uid, new.host_gid)
    else {
        return Err(ApiError::validation(
            "用户缺少宿主机 UID/GID，无法同步 Linux 账号",
            "host_uid/host_gid",
        ));
    };
    let result = call_linux_user(
        state,
        RpcRequest::LinuxUserSync(LinuxUserSyncParams {
            user_id: old.id,
            old_username: old.username.clone(),
            new_username: new.username.clone(),
            old_uid,
            old_gid,
            new_uid,
            new_gid,
        }),
    )
    .await?;
    Ok(result.changed)
}

/// 删除 ovoNAS 用户对应的 Linux 系统账号（不删除用户文件）；返回是否实际删除了账号。
pub async fn delete_linux_user(state: &AppState, user: &UserRecord) -> Result<bool, ApiError> {
    let (Some(uid), Some(gid)) = (user.host_uid, user.host_gid) else {
        return Ok(false);
    };
    let result = call_linux_user(
        state,
        RpcRequest::LinuxUserDelete(LinuxUserDeleteParams {
            user_id: user.id,
            username: user.username.clone(),
            uid,
            gid,
        }),
    )
    .await?;
    Ok(result.changed)
}

/// 同步一个用户的映射（对账/首次引导，不带票据；Helper 会要求幂等或引导例外）。
pub async fn sync_user(state: &AppState, user: &UserRecord) -> Result<(), ApiError> {
    sync_user_with_ticket(state, user, None).await
}

/// 删除一个用户的映射（幂等）。
pub async fn remove_user(state: &AppState, user_id: i64) -> Result<(), ApiError> {
    call_identity(
        state,
        RpcRequest::IdentityRemove(IdentityRemoveParams { user_id }),
    )
    .await?;
    Ok(())
}

/// 启动时全量对账。单个用户失败只告警，不阻塞 Core 启动。
pub async fn reconcile(state: &AppState) {
    let users = match crate::users::list(&state.db, 500, 0).await {
        Ok(users) => users,
        Err(error) => {
            tracing::warn!(%error, "读取用户表失败，跳过 Helper 身份映射对账");
            return;
        }
    };

    let mut synced = 0usize;
    let mut failed = 0usize;
    for user in &users {
        match sync_user(state, user).await {
            Ok(()) => synced += 1,
            Err(error) => {
                failed += 1;
                tracing::warn!(
                    user_id = user.id,
                    username = %user.username,
                    %error,
                    "同步 Helper 身份映射失败"
                );
            }
        }
    }
    tracing::info!(synced, failed, "Helper 身份映射对账完成");
}

/// 把同步错误压缩成一行日志（不包含 uid 以外的敏感信息）。
pub fn warn_sync(user: &UserRecord, error: &ApiError) {
    tracing::warn!(
        user_id = user.id,
        username = %user.username,
        error = %error.problem(),
        "Helper 身份映射同步失败；该用户的文件操作会保持失败关闭"
    );
}

/// 兼容：把 `Problem` 转成 API 错误的辅助函数，供测试使用。
#[allow(dead_code)]
fn as_api_error(problem: Problem) -> ApiError {
    ApiError::from_problem(problem)
}
