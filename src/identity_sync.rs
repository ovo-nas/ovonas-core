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
    IdentityEntry, IdentityOperationResult, IdentityPutParams, IdentityRemoveParams, Request,
    RpcRequest, RpcResult, TicketUse, UserCredentialPutParams, UserCredentialResult,
};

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

async fn call_credential(
    state: &AppState,
    request: RpcRequest,
) -> Result<UserCredentialResult, ApiError> {
    match state.helper.call(&Request::new(request)).await {
        Ok(RpcResult::Credential(result)) => Ok(result),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非凭据结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// 同步用户的 Argon2 凭据哈希到 Helper，供二次认证与 Web 登录共用同一密码。
pub async fn sync_credential(state: &AppState, user: &UserRecord) -> Result<(), ApiError> {
    call_credential(
        state,
        RpcRequest::UserCredentialPut(UserCredentialPutParams {
            user_id: user.id,
            username: user.username.clone(),
            password_hash: user.password_hash.clone(),
        }),
    )
    .await?;
    Ok(())
}

/// 凭据同步失败告警（不包含哈希与密码）。
pub fn warn_credential(user: &UserRecord, error: &ApiError) {
    tracing::warn!(
        user_id = user.id,
        username = %user.username,
        error = %error.problem(),
        "Helper 账号凭据同步失败；二次认证可能暂时回退到 PAM"
    );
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
    let mut credentials_synced = 0usize;
    let mut credentials_failed = 0usize;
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
        match sync_credential(state, user).await {
            Ok(()) => credentials_synced += 1,
            Err(error) => {
                credentials_failed += 1;
                warn_credential(user, &error);
            }
        }
    }
    tracing::info!(
        synced,
        failed,
        credentials_synced,
        credentials_failed,
        "Helper 身份映射与账号凭据对账完成"
    );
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
