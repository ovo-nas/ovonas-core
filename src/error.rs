//! HTTP 错误到 `application/problem+json` 的映射。
//!
//! 对外只暴露 [`Problem`]（稳定机器码 + 人类可读说明），内部细节写日志、不进响应体。
//! 机器码本身来自 `ovonas_common::error::codes`，本模块**不新增**机器码语义。

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ovonas_common::error::{Problem, codes};
use ovonas_rpc::ClientError;

/// API 层统一错误：HTTP 状态码 + 稳定机器码。
#[derive(Debug, Clone)]
pub struct ApiError {
    status: StatusCode,
    problem: Problem,
}

impl ApiError {
    #[must_use]
    pub fn new(status: StatusCode, problem: Problem) -> Self {
        Self { status, problem }
    }

    /// 按机器码推断状态码（用于把 Helper 返回的错误原样透传给前端）。
    #[must_use]
    pub fn from_problem(problem: Problem) -> Self {
        let status = status_for_code(&problem.code);
        Self { status, problem }
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            Problem::new(codes::INTERNAL, message),
        )
    }

    #[must_use]
    pub fn validation(message: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            Problem::new(codes::VALIDATION, message).with_detail(detail),
        )
    }

    #[must_use]
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            Problem::new(codes::NOT_FOUND, "资源不存在").with_detail(detail),
        )
    }

    #[must_use]
    pub fn task_not_found(id: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            Problem::new(codes::TASK_NOT_FOUND, "任务不存在").with_detail(format!("任务 {id}")),
        )
    }

    #[must_use]
    pub fn unauthenticated(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            Problem::new(codes::UNAUTHENTICATED, "未认证或会话已失效").with_detail(detail),
        )
    }

    #[must_use]
    pub fn forbidden(permission: &str, role: &str) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            Problem::new(codes::FORBIDDEN, "当前角色无权执行该操作")
                .with_detail(format!("角色 {role} 缺少权限 {permission}")),
        )
    }

    #[must_use]
    pub fn csrf(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            Problem::new(codes::CSRF, "CSRF 校验失败").with_detail(detail),
        )
    }

    #[must_use]
    pub fn conflict(message: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            Problem::new(codes::CONFLICT, message).with_detail(detail),
        )
    }

    #[must_use]
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            Problem::new(codes::UNAVAILABLE, "特权侧不可用").with_detail(detail),
        )
    }

    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    #[must_use]
    pub fn problem(&self) -> &Problem {
        &self.problem
    }

    #[must_use]
    pub fn into_problem(self) -> Problem {
        self.problem
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.status.as_u16(), self.problem)
    }
}

impl std::error::Error for ApiError {}

impl From<Problem> for ApiError {
    fn from(problem: Problem) -> Self {
        Self::from_problem(problem)
    }
}

impl From<ovonas_common::error::Error> for ApiError {
    fn from(value: ovonas_common::error::Error) -> Self {
        Self::from_problem(value.problem())
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(value: sqlx::Error) -> Self {
        // SQL 细节（表名、约束名）只进日志，不返回给客户端。
        tracing::error!(error = %value, "数据库操作失败");
        Self::internal("数据库操作失败")
    }
}

impl From<ClientError> for ApiError {
    fn from(value: ClientError) -> Self {
        match &value {
            ClientError::Denied(problem) => Self::from_problem(problem.clone()),
            ClientError::Connect(error) => {
                tracing::warn!(error = %error, "无法连接 Helper");
                Self::unavailable(format!("无法连接 Helper：{error}"))
            }
            ClientError::Timeout => Self::new(
                StatusCode::GATEWAY_TIMEOUT,
                Problem::new(codes::TIMEOUT, "Helper 响应超时"),
            ),
            ClientError::Transport(error) => {
                tracing::warn!(error = %error, "Helper 传输失败");
                Self::new(
                    StatusCode::BAD_GATEWAY,
                    Problem::new(codes::UNAVAILABLE, "Helper 通信失败"),
                )
            }
            ClientError::Protocol(detail) => {
                tracing::warn!(detail = %detail, "Helper 响应不合法");
                Self::new(
                    StatusCode::BAD_GATEWAY,
                    Problem::new(codes::RPC_PROTOCOL, "Helper 响应不合法"),
                )
            }
        }
    }
}

/// 机器码 → HTTP 状态码。新增机器码时在这里补齐，默认按 500 处理。
#[must_use]
pub fn status_for_code(code: &str) -> StatusCode {
    match code {
        codes::VALIDATION | codes::FILE_PATH_INVALID | codes::APP_COMPOSE_REJECTED => {
            StatusCode::BAD_REQUEST
        }
        codes::UNAUTHENTICATED | codes::REAUTH_FAILED => StatusCode::UNAUTHORIZED,
        codes::FORBIDDEN
        | codes::REAUTH_REQUIRED
        | codes::CSRF
        | codes::USER_DISABLED
        | codes::SETUP_TOKEN_INVALID => StatusCode::FORBIDDEN,
        codes::SETTINGS_UNSUPPORTED_KEY => StatusCode::BAD_REQUEST,
        codes::LOCKED => StatusCode::LOCKED,
        codes::NOT_FOUND
        | codes::TASK_NOT_FOUND
        | codes::USER_NOT_FOUND
        | codes::GROUP_NOT_FOUND
        | codes::GROUP_MEMBER_NOT_FOUND
        | codes::STORAGE_POOL_NOT_FOUND
        | codes::STORAGE_DEVICE_UNKNOWN
        | codes::FILE_NOT_FOUND
        | codes::RUNTIME_CONTAINER_NOT_FOUND
        | codes::RUNTIME_IMAGE_NOT_FOUND
        | codes::RUNTIME_COMPOSE_NOT_FOUND
        | codes::RUNTIME_NETWORK_NOT_FOUND => StatusCode::NOT_FOUND,
        codes::CONFLICT
        | codes::USERNAME_TAKEN
        | codes::USER_LAST_ADMIN
        | codes::GROUP_NAME_TAKEN
        | codes::GROUP_MEMBER_EXISTS
        | codes::STORAGE_DEVICE_BUSY
        | codes::RPC_TICKET_CONSUMED
        | codes::RPC_TICKET_INVALID
        | codes::RPC_TICKET_EXPIRED
        | codes::RPC_TARGET_MISMATCH
        | codes::RPC_PEER_REJECTED => StatusCode::FORBIDDEN,
        codes::FILE_IDENTITY_UNMAPPED | codes::FILE_CONFLICT | codes::APP_ALREADY_INSTALLED => {
            StatusCode::CONFLICT
        }
        codes::APP_NOT_INSTALLED => StatusCode::NOT_FOUND,
        codes::FILE_IO_ERROR => StatusCode::INTERNAL_SERVER_ERROR,
        codes::STORAGE_UNSUPPORTED
        | codes::STORAGE_PLAN_BLOCKED
        | codes::STORAGE_COMMAND_REJECTED
        | codes::STORAGE_COMMAND_FAILED
        | codes::STORAGE_MOUNT_OUTSIDE_ROOT
        | codes::RUNTIME_UNSUPPORTED
        | codes::APP_INSTALL_UNSUPPORTED => StatusCode::BAD_REQUEST,
        codes::STORAGE_DEVICE_PROTECTED | codes::RUNTIME_CONTAINER_UNMANAGED => {
            StatusCode::FORBIDDEN
        }
        codes::RUNTIME_NOT_INSTALLED | codes::RUNTIME_UNAVAILABLE => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        codes::RUNTIME_COMMAND_FAILED | codes::RUNTIME_ROOTLESS_SETUP | codes::RUNTIME_DISABLED => {
            StatusCode::CONFLICT
        }
        codes::RUNTIME_REGISTRY_UNAVAILABLE => StatusCode::BAD_GATEWAY,
        codes::UNAVAILABLE => StatusCode::SERVICE_UNAVAILABLE,
        codes::TIMEOUT => StatusCode::GATEWAY_TIMEOUT,
        codes::RPC_PROTOCOL | codes::RPC_UNKNOWN_METHOD | codes::RPC_FRAME_TOO_LARGE => {
            StatusCode::BAD_GATEWAY
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(self.problem);
        let mut response = (self.status, body).into_response();
        // `Json` 会写成 application/json，这里改成 problem+json（RFC 9457）。
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unauthenticated_maps_to_401() {
        assert_eq!(
            status_for_code(codes::UNAUTHENTICATED),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(status_for_code(codes::FORBIDDEN), StatusCode::FORBIDDEN);
        assert_eq!(status_for_code(codes::LOCKED), StatusCode::LOCKED);
        assert_eq!(
            status_for_code(codes::TASK_NOT_FOUND),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status_for_code(codes::STORAGE_POOL_NOT_FOUND),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status_for_code(codes::STORAGE_UNSUPPORTED),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status_for_code(codes::STORAGE_DEVICE_PROTECTED),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_for_code(codes::RUNTIME_CONTAINER_UNMANAGED),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status_for_code(codes::RUNTIME_CONTAINER_NOT_FOUND),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status_for_code(codes::RUNTIME_NOT_INSTALLED),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            status_for_code("whatever.unknown"),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn problem_body_keeps_code_and_detail() {
        let error = ApiError::conflict("目标已被占用", "/dev/disk/by-id/ata-X");
        assert_eq!(error.status(), StatusCode::CONFLICT);
        let problem = error.into_problem();
        assert_eq!(problem.code, codes::CONFLICT);
        assert_eq!(problem.detail.as_deref(), Some("/dev/disk/by-id/ata-X"));
    }
}
