use std::collections::{BTreeMap, HashMap};

use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{json, Map, Value};

use crate::error::{TrpcError, TrpcErrorCode};
use crate::router::TrpcOutput;
use crate::superjson::{SuperJsonValue, SuperValue};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcedureKind {
    Query,
    Mutation,
}

impl ProcedureKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Mutation => "mutation",
        }
    }

    pub const fn accepts_method(self, method: &Method) -> bool {
        match self {
            Self::Query => matches!(*method, Method::GET),
            Self::Mutation => matches!(*method, Method::POST),
        }
    }
}

#[derive(Debug)]
pub struct ParsedRequest {
    pub is_batch: bool,
    pub is_stream: bool,
    pub paths: Vec<String>,
    pub inputs: Vec<Value>,
}

/// Detects tRPC v11 `httpBatchStreamLink` requests via any supported header form:
/// - `trpc-batch-mode: stream`
/// - `trpc-accept: application/jsonl` (default sent by `@trpc/client` v11.10.0)
/// - `accept: application/jsonl`
pub fn is_batch_stream(headers: &HeaderMap) -> bool {
    let header_eq_ignore_ascii = |name: &str, expected: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().eq_ignore_ascii_case(expected))
            .unwrap_or(false)
    };

    if header_eq_ignore_ascii("trpc-batch-mode", "stream")
        || header_eq_ignore_ascii("trpc-accept", "application/jsonl")
    {
        return true;
    }

    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(',')
                .any(|part| {
                    part.split(';')
                        .next()
                        .map(|mime| mime.trim().eq_ignore_ascii_case("application/jsonl"))
                        .unwrap_or(false)
                })
        })
        .unwrap_or(false)
}

pub fn parse_query_params(query: &str) -> Result<HashMap<String, String>, TrpcError> {
    let mut params = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
        let key = urlencoding::decode(raw_key)
            .map_err(|_| TrpcError::bad_request("Invalid percent-encoding in query key"))?
            .into_owned();
        let val = urlencoding::decode(raw_val)
            .map_err(|_| TrpcError::bad_request("Invalid percent-encoding in query value"))?
            .into_owned();
        params.insert(key, val);
    }
    Ok(params)
}

pub fn parse_request(
    method: &Method,
    path_segment: &str,
    query: &str,
    body: &[u8],
    headers: &HeaderMap,
) -> Result<ParsedRequest, TrpcError> {
    if !matches!(*method, Method::GET | Method::POST) {
        return Err(TrpcError::new(
            TrpcErrorCode::MethodNotSupported,
            format!("Unsupported HTTP method {method}"),
        ));
    }

    let params = parse_query_params(query)?;
    let is_batch = params.get("batch").map(|v| v == "1").unwrap_or(false);
    let is_stream = is_batch_stream(headers);

    if is_stream && !is_batch {
        return Err(TrpcError::bad_request(
            "Streaming requests must be batched (you can do a batch of 1)",
        ));
    }

    let trimmed = path_segment.trim_matches('/');
    let decoded_path = urlencoding::decode(trimmed)
        .map_err(|_| TrpcError::bad_request("Invalid percent-encoding in procedure path"))?
        .into_owned();

    if decoded_path.is_empty() {
        return Err(TrpcError::bad_request("Missing tRPC procedure path"));
    }

    let paths: Vec<String> = if is_batch {
        let parts: Vec<String> = decoded_path.split(',').map(str::to_string).collect();
        if parts.iter().any(String::is_empty) {
            return Err(TrpcError::bad_request(
                "Empty procedure path in tRPC batch request",
            ));
        }
        parts
    } else {
        vec![decoded_path]
    };

    let raw_input: Option<Value> = if *method == Method::GET {
        match params.get("input") {
            Some(s) if !s.is_empty() => Some(
                serde_json::from_str(s)
                    .map_err(|e| TrpcError::bad_request(format!("Invalid JSON query input: {e}")))?,
            ),
            _ => None,
        }
    } else if body.iter().all(u8::is_ascii_whitespace) {
        None
    } else {
        Some(
            serde_json::from_slice(body)
                .map_err(|e| TrpcError::bad_request(format!("Invalid JSON request body: {e}")))?,
        )
    };

    let inputs = decode_inputs(is_batch, paths.len(), raw_input)?;

    Ok(ParsedRequest {
        is_batch,
        is_stream,
        paths,
        inputs,
    })
}

fn decode_inputs(
    is_batch: bool,
    count: usize,
    raw_input: Option<Value>,
) -> Result<Vec<Value>, TrpcError> {
    let Some(raw) = raw_input else {
        return Ok(vec![Value::Null; count]);
    };

    if !is_batch {
        if raw.is_null() {
            return Ok(vec![Value::Null]);
        }
        return Ok(vec![SuperJsonValue::deserialize(&raw)?]);
    }

    let map = raw.as_object().ok_or_else(|| {
        TrpcError::bad_request("\"input\" needs to be an object when doing a batch call")
    })?;

    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        match map.get(&idx.to_string()) {
            None | Some(Value::Null) => out.push(Value::Null),
            Some(entry) => out.push(SuperJsonValue::deserialize(entry)?),
        }
    }
    Ok(out)
}

pub fn json_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("trpc-accept"));
    headers
}

pub fn encode_single_ok(data: &Value) -> Value {
    json!({
        "result": {
            "data": SuperJsonValue::serialize(data, None)
        }
    })
}

pub fn encode_single_result(result: &Result<Value, TrpcError>) -> Value {
    match result {
        Ok(data) => encode_single_ok(data),
        Err(err) => err.to_wire_json(),
    }
}

pub fn encode_single_result_output(result: &Result<TrpcOutput, TrpcError>) -> Value {
    match result {
        Ok(data) => json!({
            "result": {
                "data": data.to_envelope()
            }
        }),
        Err(err) => err.to_wire_json(),
    }
}

/// Computes the aggregate HTTP status code for a batch response per tRPC v11 `getHTTPStatusCode`.
/// Returns the shared status if every item matches, or `207 Multi-Status` when mixed.
pub fn batch_http_status<T>(results: &[Result<T, TrpcError>]) -> StatusCode {
    let mut first: Option<u16> = None;
    for res in results {
        let code = match res {
            Ok(_) => 200,
            Err(err) => err.code.http_status(),
        };
        match first {
            None => first = Some(code),
            Some(prev) if prev == code => {}
            Some(_) => return StatusCode::MULTI_STATUS,
        }
    }
    first
        .and_then(|c| StatusCode::from_u16(c).ok())
        .unwrap_or(StatusCode::OK)
}

/// First line (head) of a tRPC v11 `httpBatchStreamLink` JSONL response.
/// Matches `jsonlStreamProducer` in `@trpc/server` v11.10.0: each batch key points to a
/// deferred promise chunk identifier matching its batch index.
pub fn encode_batch_stream_head(count: usize) -> String {
    let mut head = Map::with_capacity(count);
    for idx in 0..count {
        head.insert(idx.to_string(), json!([[0], [null, 0, idx]]));
    }
    let wrapped = SuperJsonValue::serialize(&Value::Object(head), None);
    let mut line = serde_json::to_string(&wrapped).unwrap_or_else(|_| r#"{"json":{}}"#.to_string());
    line.push('\n');
    line
}

/// Subsequent JSONL chunk line for a fulfilled or errored batch slot.
///
/// Uses `PROMISE_STATUS_FULFILLED` (0) for both outcomes because `resolveResponse.ts`
/// wraps procedure errors as `{ error: shape }` inside the resolved batch response entry.
pub fn encode_batch_stream_chunk(idx: usize, result: &Result<Value, TrpcError>) -> String {
    let output_result = result.as_ref().map(|v| TrpcOutput::Json(v.clone())).map_err(Clone::clone);
    encode_batch_stream_chunk_output(idx, &output_result)
}

/// Same as [`encode_batch_stream_chunk`], preserving [`SuperValue`] type metadata in `meta.values`.
pub fn encode_batch_stream_chunk_output(
    idx: usize,
    result: &Result<TrpcOutput, TrpcError>,
) -> String {
    let wrapped = match result {
        Ok(TrpcOutput::Super(data)) => {
            let mut result_obj = BTreeMap::new();
            result_obj.insert("data".to_string(), data.clone());
            let mut payload_obj = BTreeMap::new();
            payload_obj.insert("result".to_string(), SuperValue::Object(result_obj));
            SuperValue::Array(vec![
                SuperValue::Number(idx.into()),
                SuperValue::Number(0.into()),
                SuperValue::Array(vec![SuperValue::Array(vec![SuperValue::Object(payload_obj)])]),
            ])
            .to_envelope()
        }
        Ok(TrpcOutput::Json(data)) => {
            let payload = json!({ "result": { "data": data } });
            let chunk = json!([idx, 0, [[payload]]]);
            SuperJsonValue::serialize(&chunk, None)
        }
        Err(err) => {
            let payload = json!({ "error": err.to_error_shape() });
            let chunk = json!([idx, 0, [[payload]]]);
            SuperJsonValue::serialize(&chunk, None)
        }
    };
    let mut line = serde_json::to_string(&wrapped).unwrap_or_else(|_| {
        format!(
            r#"{{"json":[{idx},0,[[{{"error":{{"message":"serialization error","code":-32603,"data":{{"code":"INTERNAL_SERVER_ERROR","httpStatus":500}}}}}}]]]}}"#
        )
    });
    line.push('\n');
    line
}

pub fn serialize_response_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_else(|_| {
        br#"{"error":{"json":{"message":"Failed to serialize response","code":-32603,"data":{"code":"INTERNAL_SERVER_ERROR","httpStatus":500}}}}"#.to_vec()
    })
}
