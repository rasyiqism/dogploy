use axum::http::StatusCode;
use serde_json::{json, Map, Value};
use std::fmt;

/// tRPC v11 error codes mapped to exact JSON-RPC 2.0 numeric codes and HTTP status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrpcErrorCode {
    BadRequest,
    Unauthorized,
    Forbidden,
    MethodNotSupported,
    NotFound,
    Conflict,
    PreconditionFailed,
    PayloadTooLarge,
    TooManyRequests,
    InternalServerError,
    NotImplemented,
}

impl TrpcErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "BAD_REQUEST",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Forbidden => "FORBIDDEN",
            Self::MethodNotSupported => "METHOD_NOT_SUPPORTED",
            Self::NotFound => "NOT_FOUND",
            Self::Conflict => "CONFLICT",
            Self::PreconditionFailed => "PRECONDITION_FAILED",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            Self::TooManyRequests => "TOO_MANY_REQUESTS",
            Self::InternalServerError => "INTERNAL_SERVER_ERROR",
            Self::NotImplemented => "NOT_IMPLEMENTED",
        }
    }

    /// Matches `TRPC_ERROR_CODES_BY_KEY` in `@trpc/server` v11.10.0.
    pub const fn rpc_code(self) -> i32 {
        match self {
            Self::BadRequest => -32600,
            Self::Unauthorized => -32001,
            Self::Forbidden => -32003,
            Self::MethodNotSupported => -32005,
            Self::NotFound => -32004,
            Self::Conflict => -32009,
            Self::PreconditionFailed => -32012,
            Self::PayloadTooLarge => -32013,
            Self::TooManyRequests => -32029,
            Self::InternalServerError | Self::NotImplemented => -32603,
        }
    }

    /// Matches `JSONRPC2_TO_HTTP_CODE` in `@trpc/server` v11.10.0.
    pub const fn http_status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::MethodNotSupported => 405,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::PreconditionFailed => 412,
            Self::PayloadTooLarge => 413,
            Self::TooManyRequests => 429,
            Self::InternalServerError => 500,
            Self::NotImplemented => 501,
        }
    }

    pub fn axum_status(self) -> StatusCode {
        StatusCode::from_u16(self.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

impl fmt::Display for TrpcErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TrpcError {
    pub code: TrpcErrorCode,
    pub message: String,
    pub path: Option<String>,
    pub extra_data: Option<Value>,
}

impl TrpcError {
    pub fn new(code: TrpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            path: None,
            extra_data: None,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(TrpcErrorCode::BadRequest, message)
    }

    pub fn not_implemented(path: &str) -> Self {
        Self {
            code: TrpcErrorCode::NotImplemented,
            message: format!("Procedure \"{path}\" is not implemented"),
            path: Some(path.to_string()),
            extra_data: None,
        }
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn with_extra_data(mut self, extra_data: Value) -> Self {
        self.extra_data = Some(extra_data);
        self
    }

    /// Inner tRPC error shape (`{ message, code, data }`) used in JSONL chunks and wire envelopes.
    pub fn to_error_shape(&self) -> Value {
        let mut data = Map::new();
        if let Some(extra) = &self.extra_data {
            match extra {
                Value::Object(map) => {
                    for (k, v) in map {
                        if matches!(k.as_str(), "code" | "httpStatus" | "path") {
                            continue;
                        }
                        data.insert(k.clone(), v.clone());
                    }
                }
                other => {
                    data.insert("extra".to_string(), other.clone());
                }
            }
        }
        // Core protocol fields cannot be overridden by extra_data.
        data.insert("code".to_string(), json!(self.code.as_str()));
        data.insert("httpStatus".to_string(), json!(self.code.http_status()));
        if let Some(path) = &self.path {
            data.insert("path".to_string(), json!(path));
        }

        json!({
            "message": self.message,
            "code": self.code.rpc_code(),
            "data": Value::Object(data),
        })
    }

    /// SuperJSON-wrapped wire envelope (`{ "error": { "json": { message, code, data } } }`).
    pub fn to_wire_json(&self) -> Value {
        json!({
            "error": {
                "json": self.to_error_shape()
            }
        })
    }
}

impl fmt::Display for TrpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for TrpcError {}
