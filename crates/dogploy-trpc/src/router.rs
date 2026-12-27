use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::http::{HeaderMap, Method, StatusCode};
use serde_json::Value;
use tokio::task::JoinSet;

use crate::error::{TrpcError, TrpcErrorCode};
use crate::protocol::{
    batch_http_status, encode_batch_stream_chunk_output, encode_batch_stream_head,
    encode_single_result_output, json_headers, parse_request, serialize_response_bytes,
    ProcedureKind,
};
use crate::superjson::{SuperJsonValue, SuperValue};

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;
type HandlerFn =
    Arc<dyn Fn(Value, TrpcContext) -> BoxFuture<Result<TrpcOutput, TrpcError>> + Send + Sync>;

/// Output returned by a tRPC procedure handler.
///
/// Use [`TrpcOutput::Super`] when the response must preserve SuperJSON v2
/// type metadata (`Date`, `bigint`, `Map`, `Set`, `undefined`).
#[derive(Debug, Clone, PartialEq)]
pub enum TrpcOutput {
    Json(Value),
    Super(SuperValue),
}

impl TrpcOutput {
    pub fn to_envelope(&self) -> Value {
        match self {
            Self::Json(value) => SuperJsonValue::serialize(value, None),
            Self::Super(value) => value.to_envelope(),
        }
    }
}

impl From<Value> for TrpcOutput {
    fn from(value: Value) -> Self {
        Self::Json(value)
    }
}

impl From<SuperValue> for TrpcOutput {
    fn from(value: SuperValue) -> Self {
        Self::Super(value)
    }
}

#[derive(Clone, Debug)]
pub struct TrpcContext {
    pub session: Option<Value>,
    pub request_headers: HeaderMap,
    pub client_ip: Option<String>,
}

#[derive(Clone)]
struct RegisteredProcedure {
    kind: ProcedureKind,
    handler: HandlerFn,
}

#[derive(Default)]
pub struct TrpcRouter {
    procedures: BTreeMap<&'static str, RegisteredProcedure>,
}

impl TrpcRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_query<F, Fut>(&mut self, path: &'static str, handler: F)
    where
        F: Fn(Value, TrpcContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, TrpcError>> + Send + 'static,
    {
        self.register(path, ProcedureKind::Query, move |input, ctx| {
            let fut = handler(input, ctx);
            async move { fut.await.map(TrpcOutput::Json) }
        });
    }

    pub fn register_mutation<F, Fut>(&mut self, path: &'static str, handler: F)
    where
        F: Fn(Value, TrpcContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, TrpcError>> + Send + 'static,
    {
        self.register(path, ProcedureKind::Mutation, move |input, ctx| {
            let fut = handler(input, ctx);
            async move { fut.await.map(TrpcOutput::Json) }
        });
    }

    pub fn register_query_typed<F, Fut>(&mut self, path: &'static str, handler: F)
    where
        F: Fn(Value, TrpcContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<TrpcOutput, TrpcError>> + Send + 'static,
    {
        self.register(path, ProcedureKind::Query, handler);
    }

    pub fn register_mutation_typed<F, Fut>(&mut self, path: &'static str, handler: F)
    where
        F: Fn(Value, TrpcContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<TrpcOutput, TrpcError>> + Send + 'static,
    {
        self.register(path, ProcedureKind::Mutation, handler);
    }

    fn register<F, Fut>(&mut self, path: &'static str, kind: ProcedureKind, handler: F)
    where
        F: Fn(Value, TrpcContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<TrpcOutput, TrpcError>> + Send + 'static,
    {
        let wrapped: HandlerFn = Arc::new(move |input, ctx| Box::pin(handler(input, ctx)));
        self.procedures
            .insert(path, RegisteredProcedure { kind, handler: wrapped });
    }

    pub fn registered_paths(&self) -> Vec<&'static str> {
        self.procedures.keys().copied().collect()
    }

    /// Dispatches a tRPC v11 HTTP request (single GET/POST, batch `?batch=1`, or streaming batch
    /// JSONL via `trpc-batch-mode: stream`, `trpc-accept: application/jsonl`, or `accept`).
    ///
    /// Note: For buffered `Vec<u8>` responses, `transfer-encoding: chunked` is intentionally
    /// omitted here so HTTP/1.1 servers (Hyper/Axum) never emit conflicting `content-length` and
    /// `transfer-encoding` headers.
    pub async fn handle_http(
        &self,
        method: Method,
        path_segment: &str,
        query: &str,
        body: &[u8],
        ctx: TrpcContext,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let headers = json_headers();

        if method == Method::HEAD {
            return (StatusCode::NO_CONTENT, headers, Vec::new());
        }

        let req = match parse_request(&method, path_segment, query, body, &ctx.request_headers) {
            Ok(req) => req,
            Err(err) => {
                return (
                    err.code.axum_status(),
                    headers,
                    serialize_response_bytes(&err.to_wire_json()),
                );
            }
        };

        // Match tRPC v11 `contentType.ts`: reject batches that mix queries and mutations.
        let kinds: BTreeSet<&'static str> = req
            .paths
            .iter()
            .filter_map(|p| self.procedures.get(p.as_str()).map(|proc| proc.kind.as_str()))
            .collect();
        if kinds.len() > 1 {
            let joined = kinds.into_iter().collect::<Vec<_>>().join(", ");
            let err = TrpcError::bad_request(format!("Cannot mix procedure types in call: {joined}"));
            return (
                err.code.axum_status(),
                headers,
                serialize_response_bytes(&err.to_wire_json()),
            );
        }

        if !req.is_batch {
            let path = req.paths.into_iter().next().unwrap_or_default();
            let input = req.inputs.into_iter().next().unwrap_or(Value::Null);
            let proc = self.procedures.get(path.as_str()).cloned();
            let result = invoke_one(&method, path, input, ctx, proc).await;
            let status = match &result {
                Ok(_) => StatusCode::OK,
                Err(err) => err.code.axum_status(),
            };
            let wire = encode_single_result_output(&result);
            return (status, headers, serialize_response_bytes(&wire));
        }

        let count = req.paths.len();
        let mut join_set = JoinSet::new();
        for (idx, (path, input)) in req.paths.into_iter().zip(req.inputs).enumerate() {
            let proc = self.procedures.get(path.as_str()).cloned();
            let call_method = method.clone();
            let call_ctx = ctx.clone();
            join_set.spawn(async move {
                let res = invoke_one(&call_method, path.clone(), input, call_ctx, proc).await;
                (idx, path, res)
            });
        }

        if req.is_stream {
            let mut out = encode_batch_stream_head(count).into_bytes();
            while let Some(joined) = join_set.join_next().await {
                let (idx, res) = match joined {
                    Ok((idx, _path, res)) => (idx, res),
                    Err(join_err) => {
                        tracing::error!(error = %join_err, "tRPC batch stream task failed");
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            headers,
                            serialize_response_bytes(
                                &TrpcError::new(
                                    TrpcErrorCode::InternalServerError,
                                    "Procedure task failed",
                                )
                                .to_wire_json(),
                            ),
                        );
                    }
                };
                out.extend_from_slice(encode_batch_stream_chunk_output(idx, &res).as_bytes());
            }
            return (StatusCode::OK, headers, out);
        }

        let mut results: Vec<Option<Result<TrpcOutput, TrpcError>>> = vec![None; count];
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((idx, _path, res)) => {
                    if let Some(slot) = results.get_mut(idx) {
                        *slot = Some(res);
                    }
                }
                Err(join_err) => {
                    tracing::error!(error = %join_err, "tRPC batch task failed");
                }
            }
        }

        let ordered: Vec<Result<TrpcOutput, TrpcError>> = results
            .into_iter()
            .map(|entry| {
                entry.unwrap_or_else(|| {
                    Err(TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "Procedure task failed",
                    ))
                })
            })
            .collect();

        let status = batch_http_status(&ordered);
        let wire_items: Vec<Value> = ordered.iter().map(encode_single_result_output).collect();
        (status, headers, serialize_response_bytes(&Value::Array(wire_items)))
    }
}

async fn invoke_one(
    method: &Method,
    path: String,
    input: Value,
    ctx: TrpcContext,
    proc: Option<RegisteredProcedure>,
) -> Result<TrpcOutput, TrpcError> {
    let Some(proc) = proc else {
        return Err(TrpcError::not_implemented(&path));
    };

    if !proc.kind.accepts_method(method) {
        return Err(TrpcError::new(
            TrpcErrorCode::MethodNotSupported,
            format!(
                "Unsupported {method}-request to {} procedure at path \"{path}\"",
                proc.kind.as_str()
            ),
        )
        .with_path(path));
    }

    match (proc.handler)(input, ctx).await {
        Ok(val) => Ok(val),
        Err(mut err) => {
            if err.path.is_none() {
                err.path = Some(path);
            }
            Err(err)
        }
    }
}
