//! 统一认证：ovoNAS 账号认证委托 Helper 对映射的宿主机 Linux 账号做 PAM 校验。
//!
//! Core 不保存密码哈希；Web/API 登录、WebDAV、FTP 与高危操作二次认证共用
//! 同一个 Linux 账号密码。

use ovonas_common::error::codes;
use ovonas_common::rpc::{Request, RpcRequest, RpcResult, UserAuthenticateParams};
use ovonas_common::secret::SecretString;

use crate::app::AppState;
use crate::error::ApiError;

/// 登录密码校验失败分类。
#[derive(Debug)]
pub enum LinuxAuthError {
    /// 用户名/密码不正确（或用户尚未映射 Linux 账号）。
    Rejected,
    /// Helper/PAM 不可用或内部错误，需要向上返回服务错误。
    Unavailable(ApiError),
}

/// 用 Helper PAM 校验 ovoNAS 用户名对应的 Linux 账号密码。
pub async fn authenticate(
    state: &AppState,
    username: &str,
    password: &SecretString,
) -> Result<(), LinuxAuthError> {
    let request = Request::new(RpcRequest::UserAuthenticate(UserAuthenticateParams {
        username: username.to_owned(),
        password: password.clone(),
    }));
    match state.helper.call(&request).await {
        Ok(RpcResult::UserAuthenticated(_)) => Ok(()),
        Ok(RpcResult::Denied(problem)) => {
            if problem.code == codes::UNAUTHENTICATED {
                Err(LinuxAuthError::Rejected)
            } else {
                Err(LinuxAuthError::Unavailable(ApiError::from_problem(problem)))
            }
        }
        Ok(other) => Err(LinuxAuthError::Unavailable(ApiError::internal(format!(
            "Helper 返回了意外的登录校验结果：{other:?}"
        )))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => {
            if problem.code == codes::UNAUTHENTICATED {
                Err(LinuxAuthError::Rejected)
            } else {
                Err(LinuxAuthError::Unavailable(ApiError::from_problem(problem)))
            }
        }
        Err(error) => Err(LinuxAuthError::Unavailable(ApiError::unavailable(
            error.to_string(),
        ))),
    }
}
