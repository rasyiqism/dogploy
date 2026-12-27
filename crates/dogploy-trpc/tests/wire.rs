use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use dogploy_trpc::{
    SuperJsonValue, SuperValue, TrpcContext, TrpcError, TrpcErrorCode, TrpcRouter,
};
use serde_json::{json, Map, Value};

fn empty_ctx() -> TrpcContext {
    TrpcContext {
        session: None,
        request_headers: HeaderMap::new(),
        client_ip: None,
    }
}

fn ctx_with_header(name: &'static str, value: &'static str) -> TrpcContext {
    let mut headers = HeaderMap::new();
    headers.insert(name, HeaderValue::from_static(value));
    TrpcContext {
        session: None,
        request_headers: headers,
        client_ip: Some("127.0.0.1".to_string()),
    }
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("response body should be valid JSON")
}

#[test]
fn test_superjson_roundtrip_date_bigint_map_set_undefined() {
    // Matches JS `superjson.serialize(...)` v2.2.2 output exactly.
    let fixture = json!({
        "json": {
            "createdAt": "2026-12-27T05:30:00.123Z",
            "bigId": "90071992547409931234567890",
            "tags": ["rust", "dokploy"],
            "metaMap": [["when", "2026-01-02T03:04:05.000Z"], ["count", "42"]],
            "missing": null,
            "foo.bar": "2025-06-07T08:09:10.000Z",
            "list": [1, null, 3],
            "plain": "hello"
        },
        "meta": {
            "values": {
                "createdAt": ["Date"],
                "bigId": ["bigint"],
                "tags": ["set"],
                "metaMap": ["map", {
                    "0.1": ["Date"],
                    "1.1": ["bigint"]
                }],
                "missing": ["undefined"],
                "foo\\.bar": ["Date"],
                "list.1": ["undefined"]
            }
        }
    });

    let typed = SuperValue::from_envelope(&fixture).expect("valid superjson envelope");
    match &typed {
        SuperValue::Object(obj) => {
            assert_eq!(
                obj.get("createdAt"),
                Some(&SuperValue::Date("2026-12-27T05:30:00.123Z".to_string()))
            );
            assert_eq!(
                obj.get("bigId"),
                Some(&SuperValue::BigInt("90071992547409931234567890".to_string()))
            );
            assert_eq!(
                obj.get("tags"),
                Some(&SuperValue::Set(vec![
                    SuperValue::String("rust".to_string()),
                    SuperValue::String("dokploy".to_string()),
                ]))
            );
            assert_eq!(
                obj.get("metaMap"),
                Some(&SuperValue::Map(vec![
                    (
                        SuperValue::String("when".to_string()),
                        SuperValue::Date("2026-01-02T03:04:05.000Z".to_string()),
                    ),
                    (
                        SuperValue::String("count".to_string()),
                        SuperValue::BigInt("42".to_string()),
                    ),
                ]))
            );
            assert_eq!(obj.get("missing"), Some(&SuperValue::Undefined));
            assert_eq!(
                obj.get("foo.bar"),
                Some(&SuperValue::Date("2025-06-07T08:09:10.000Z".to_string()))
            );
            assert_eq!(
                obj.get("list"),
                Some(&SuperValue::Array(vec![
                    SuperValue::Number(1.into()),
                    SuperValue::Undefined,
                    SuperValue::Number(3.into()),
                ]))
            );
        }
        other => panic!("expected Object, got {other:?}"),
    }

    assert_eq!(typed.to_envelope(), fixture);

    // Public SuperJsonValue::deserialize / serialize helpers preserve shapes.
    let plain = SuperJsonValue::deserialize(&fixture).expect("deserialize should succeed");
    assert_eq!(plain["createdAt"], json!("2026-12-27T05:30:00.123Z"));
    assert_eq!(plain["bigId"], json!("90071992547409931234567890"));
    assert_eq!(plain["tags"], json!(["rust", "dokploy"]));
    assert_eq!(
        plain["metaMap"],
        json!([["when", "2026-01-02T03:04:05.000Z"], ["count", "42"]])
    );
    assert_eq!(plain["missing"], Value::Null);
    assert_eq!(plain["foo.bar"], json!("2025-06-07T08:09:10.000Z"));
    assert_eq!(plain["list"], json!([1, null, 3]));
    assert_eq!(plain["plain"], json!("hello"));

    let meta_values = fixture["meta"]["values"].as_object().cloned();
    assert_eq!(SuperJsonValue::serialize(&plain, meta_values), fixture);

    // Empty meta omits `meta` key completely.
    assert_eq!(
        SuperJsonValue::serialize(&json!({"ok": true}), Some(Map::new())),
        json!({"json": {"ok": true}})
    );
    assert_eq!(
        SuperJsonValue::serialize(&json!({"ok": true}), None),
        json!({"json": {"ok": true}})
    );

    // Root-level scalar annotations (Date, undefined).
    let root_date = json!({
        "json": "2026-12-27T00:00:00.000Z",
        "meta": { "values": ["Date"] }
    });
    assert_eq!(
        SuperValue::from_envelope(&root_date).unwrap().to_envelope(),
        root_date
    );
    let root_undef = json!({
        "json": null,
        "meta": { "values": ["undefined"] }
    });
    assert_eq!(
        SuperValue::from_envelope(&root_undef).unwrap(),
        SuperValue::Undefined
    );
    assert_eq!(
        SuperValue::from_envelope(&root_undef).unwrap().to_envelope(),
        root_undef
    );
}

#[test]
fn test_superjson_referential_equalities_expanded() {
    let fixture = json!({
        "json": {
            "primary": { "name": "shared", "at": "2026-01-01T00:00:00.000Z" },
            "alias": null,
            "nested": {
                "ref.dot": null
            },
            "arr": [null]
        },
        "meta": {
            "values": {
                "primary.at": ["Date"]
            },
            "referentialEqualities": {
                "primary": ["alias", "nested.ref\\.dot", "arr.0"]
            }
        }
    });

    let typed = SuperValue::from_envelope(&fixture).expect("referentialEqualities expand");
    let reencoded = typed.to_envelope();
    assert_eq!(
        reencoded["meta"]["values"]["alias.at"],
        json!(["Date"])
    );
    assert_eq!(
        reencoded["meta"]["values"]["nested.ref\\.dot.at"],
        json!(["Date"])
    );
    assert_eq!(
        reencoded["meta"]["values"]["arr.0.at"],
        json!(["Date"])
    );

    let plain = SuperJsonValue::deserialize(&fixture).expect("deserialize should expand refs");
    let expected = json!({ "name": "shared", "at": "2026-01-01T00:00:00.000Z" });
    assert_eq!(plain["primary"], expected);
    assert_eq!(plain["alias"], expected);
    assert_eq!(plain["nested"]["ref.dot"], expected);
    assert_eq!(plain["arr"][0], expected);
}

#[test]
fn test_superjson_rejects_malformed_meta_and_values_without_panic() {
    let cases = vec![
        // Missing json key when meta present
        json!({ "meta": { "values": {} } }),
        // Non-object meta
        json!({ "json": {}, "meta": "bad" }),
        // Non-object/non-array meta.values
        json!({ "json": {}, "meta": { "values": 123 } }),
        // Invalid Date string
        json!({ "json": { "d": "not-a-date" }, "meta": { "values": { "d": ["Date"] } } }),
        // Invalid bigint string
        json!({ "json": { "b": "12.34" }, "meta": { "values": { "b": ["bigint"] } } }),
        // Non-array map
        json!({ "json": { "m": {} }, "meta": { "values": { "m": ["map"] } } }),
        // Map entry wrong tuple length
        json!({ "json": { "m": [["only-one"]] }, "meta": { "values": { "m": ["map"] } } }),
        // Non-array set
        json!({ "json": { "s": "nope" }, "meta": { "values": { "s": ["set"] } } }),
        // Non-null undefined
        json!({ "json": { "u": 1 }, "meta": { "values": { "u": ["undefined"] } } }),
        // Unknown annotation tag
        json!({ "json": { "x": 1 }, "meta": { "values": { "x": ["bogus"] } } }),
        // Out of bounds array index
        json!({ "json": { "a": [1] }, "meta": { "values": { "a.9": ["Date"] } } }),
        // Non-numeric array index
        json!({ "json": { "a": [1] }, "meta": { "values": { "a.foo": ["Date"] } } }),
        // Prototype pollution in meta.values
        json!({ "json": {}, "meta": { "values": { "__proto__.polluted": ["Date"] } } }),
        // Prototype pollution in referentialEqualities
        json!({ "json": { "a": {} }, "meta": { "referentialEqualities": { "a": ["constructor.prototype"] } } }),
        // Circular referential equality (target inside source)
        json!({ "json": { "a": { "b": null } }, "meta": { "referentialEqualities": { "a": ["a.b"] } } }),
        // Root circular referential equality
        json!({ "json": { "self": null }, "meta": { "referentialEqualities": [["self"]] } }),
        // Missing source path in referentialEqualities
        json!({ "json": { "b": null }, "meta": { "referentialEqualities": { "missing": ["b"] } } }),
        // Non-object envelope without empty object
        json!(["not", "an", "envelope"]),
    ];

    for (idx, payload) in cases.into_iter().enumerate() {
        let res = SuperJsonValue::deserialize(&payload);
        assert!(
            matches!(res, Err(TrpcError { code: TrpcErrorCode::BadRequest, .. })),
            "case {idx} expected BadRequest, got {res:?} for {payload}"
        );
    }
}

#[tokio::test]
async fn test_single_query_and_mutation() {
    let mut router = TrpcRouter::new();
    router.register_query("demo.byId", |input, _ctx| async move {
        Ok(json!({ "id": input["id"], "found": true }))
    });
    router.register_mutation("demo.create", |input, ctx| async move {
        Ok(json!({
            "name": input["name"],
            "ip": ctx.client_ip,
            "created": true
        }))
    });

    let encoded_input = urlencoding::encode(r#"{"json":{"id":"proj/1+2=3"}}"#);
    let (status, headers, body) = router
        .handle_http(
            Method::GET,
            "demo.byId",
            &format!("input={encoded_input}"),
            b"",
            empty_ctx(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("content-type").unwrap(), "application/json");
    assert_eq!(
        parse_json(&body),
        json!({ "result": { "data": { "json": { "id": "proj/1+2=3", "found": true } } } })
    );

    let post_body = serde_json::to_vec(&json!({ "json": { "name": "api" } })).unwrap();
    let (status, _headers, body) = router
        .handle_http(
            Method::POST,
            "demo.create",
            "",
            &post_body,
            ctx_with_header("content-type", "application/json"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        parse_json(&body),
        json!({ "result": { "data": { "json": { "name": "api", "ip": "127.0.0.1", "created": true } } } })
    );
}

#[tokio::test]
async fn test_batch_mixed_success_error_undefined_preserves_index_alignment() {
    let mut router = TrpcRouter::new();
    router.register_query("health.ping", |input, _ctx| async move {
        Ok(json!({ "echo": input }))
    });
    router.register_query("secret.deny", |_input, _ctx| async move {
        Err(TrpcError::new(TrpcErrorCode::Forbidden, "denied"))
    });
    router.register_query("nullable.in", |input, _ctx| async move {
        Ok(json!({ "wasNull": input.is_null() }))
    });

    let batch_input = json!({
        "0": {
            "json": {
                "at": "2026-12-27T01:02:03.000Z",
                "big": "99999999999999999999"
            },
            "meta": {
                "values": {
                    "at": ["Date"],
                    "big": ["bigint"]
                }
            }
        },
        "2": {
            "json": null,
            "meta": {
                "values": ["undefined"]
            }
        }
    });
    let batch_input_json = serde_json::to_string(&batch_input).unwrap();
    let encoded = urlencoding::encode(&batch_input_json);
    let (status, _headers, body) = router
        .handle_http(
            Method::GET,
            "health.ping,secret.deny,nullable.in,missing.proc",
            &format!("batch=1&input={encoded}"),
            b"",
            empty_ctx(),
        )
        .await;

    assert_eq!(status, StatusCode::MULTI_STATUS);
    let arr = parse_json(&body);
    let items = arr.as_array().expect("batch response must be array");
    assert_eq!(items.len(), 4);

    assert_eq!(
        items[0],
        json!({
            "result": {
                "data": {
                    "json": {
                        "echo": {
                            "at": "2026-12-27T01:02:03.000Z",
                            "big": "99999999999999999999"
                        }
                    }
                }
            }
        })
    );
    assert_eq!(items[1]["error"]["json"]["message"], json!("denied"));
    assert_eq!(items[1]["error"]["json"]["code"], json!(-32003));
    assert_eq!(items[1]["error"]["json"]["data"]["code"], json!("FORBIDDEN"));
    assert_eq!(items[1]["error"]["json"]["data"]["httpStatus"], json!(403));
    assert_eq!(items[1]["error"]["json"]["data"]["path"], json!("secret.deny"));

    assert_eq!(
        items[2],
        json!({
            "result": {
                "data": {
                    "json": {
                        "wasNull": true
                    }
                }
            }
        })
    );

    assert_eq!(items[3]["error"]["json"]["code"], json!(-32603));
    assert_eq!(
        items[3]["error"]["json"]["data"]["code"],
        json!("NOT_IMPLEMENTED")
    );
    assert_eq!(items[3]["error"]["json"]["data"]["httpStatus"], json!(501));
    assert_eq!(items[3]["error"]["json"]["data"]["path"], json!("missing.proc"));
}

#[tokio::test]
async fn test_batch_stream_emits_ndjson_with_aligned_indices() {
    let mut router = TrpcRouter::new();
    router.register_query("slow.first", |_input, _ctx| async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        Ok(json!({ "order": 0 }))
    });
    router.register_query("fast.second", |_input, _ctx| async move {
        Ok(json!({ "order": 1 }))
    });

    for (hdr, val) in [
        ("trpc-batch-mode", "stream"),
        ("trpc-accept", "application/jsonl"),
        ("accept", "application/jsonl"),
    ] {
        let (status, headers, body) = router
            .handle_http(
                Method::GET,
                "slow.first,fast.second,unknown.third",
                "batch=1",
                b"",
                ctx_with_header(hdr, val),
            )
            .await;

        assert_eq!(status, StatusCode::OK, "header {hdr}: {val}");
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
        assert_eq!(headers.get("vary").unwrap(), "trpc-accept");

        let text = String::from_utf8(body).expect("utf8 NDJSON");
        assert!(text.ends_with('\n'), "NDJSON must end with newline");
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid JSON line"))
            .collect();
        assert_eq!(lines.len(), 4, "1 head line + 3 chunk lines");

        // Head declares chunk indices aligned to batch position 0, 1, 2 per tRPC v11 jsonl.ts.
        assert_eq!(
            lines[0],
            json!({
                "json": {
                    "0": [[0], [null, 0, 0]],
                    "1": [[0], [null, 0, 1]],
                    "2": [[0], [null, 0, 2]]
                }
            })
        );

        let mut by_idx = std::collections::HashMap::new();
        for chunk_line in &lines[1..] {
            let chunk = chunk_line["json"].as_array().expect("chunk must be tuple array");
            let idx = chunk[0].as_u64().unwrap() as usize;
            assert_eq!(chunk[1], json!(0)); // PROMISE_STATUS_FULFILLED
            let encoded_val = chunk[2].as_array().unwrap();
            let payload = &encoded_val[0][0];
            by_idx.insert(idx, payload.clone());
        }

        assert_eq!(by_idx.len(), 3);
        assert_eq!(by_idx[&0], json!({ "result": { "data": { "order": 0 } } }));
        assert_eq!(by_idx[&1], json!({ "result": { "data": { "order": 1 } } }));
        assert_eq!(by_idx[&2]["error"]["code"], json!(-32603));
        assert_eq!(by_idx[&2]["error"]["data"]["code"], json!("NOT_IMPLEMENTED"));
        assert_eq!(by_idx[&2]["error"]["data"]["httpStatus"], json!(501));
        assert_eq!(by_idx[&2]["error"]["data"]["path"], json!("unknown.third"));
    }
}

#[tokio::test]
async fn test_unknown_path_returns_not_implemented_501_wire_shape() {
    let router = TrpcRouter::new();
    let (status, _headers, body) = router
        .handle_http(Method::GET, "settings.notYet", "", b"", empty_ctx())
        .await;

    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let wire = parse_json(&body);
    assert_eq!(wire["error"]["json"]["code"], json!(-32603));
    assert_eq!(
        wire["error"]["json"]["data"]["code"],
        json!("NOT_IMPLEMENTED")
    );
    assert_eq!(wire["error"]["json"]["data"]["httpStatus"], json!(501));
    assert_eq!(
        wire["error"]["json"]["data"]["path"],
        json!("settings.notYet")
    );
}

#[test]
fn test_error_extra_data_preserved_for_sensitive_action_and_sign_in_requirement() {
    let sensitive = TrpcError::new(TrpcErrorCode::Forbidden, "SENSITIVE_VERIFICATION_REQUIRED")
        .with_path("user.deleteAccount")
        .with_extra_data(json!({
            "reason": "reauth_required",
            "methods": ["password", "passkey"],
            "code": "MUST_NOT_CLOBBER",
            "httpStatus": 999
        }));
    let wire_s = sensitive.to_wire_json();
    assert_eq!(
        wire_s["error"]["json"]["message"],
        json!("SENSITIVE_VERIFICATION_REQUIRED")
    );
    assert_eq!(wire_s["error"]["json"]["code"], json!(-32003));
    assert_eq!(wire_s["error"]["json"]["data"]["code"], json!("FORBIDDEN"));
    assert_eq!(wire_s["error"]["json"]["data"]["httpStatus"], json!(403));
    assert_eq!(
        wire_s["error"]["json"]["data"]["path"],
        json!("user.deleteAccount")
    );
    assert_eq!(
        wire_s["error"]["json"]["data"]["reason"],
        json!("reauth_required")
    );
    assert_eq!(
        wire_s["error"]["json"]["data"]["methods"],
        json!(["password", "passkey"])
    );

    let sign_in = TrpcError::new(TrpcErrorCode::Forbidden, "TWO_FACTOR_REQUIRED")
        .with_path("project.all")
        .with_extra_data(json!({
            "redirectPath": "/sign-in-requirement",
            "requirement": "TWO_FACTOR_REQUIRED"
        }));
    let wire_r = sign_in.to_wire_json();
    assert_eq!(
        wire_r["error"]["json"]["message"],
        json!("TWO_FACTOR_REQUIRED")
    );
    assert_eq!(wire_r["error"]["json"]["data"]["code"], json!("FORBIDDEN"));
    assert_eq!(wire_r["error"]["json"]["data"]["httpStatus"], json!(403));
    assert_eq!(
        wire_r["error"]["json"]["data"]["redirectPath"],
        json!("/sign-in-requirement")
    );
    assert_eq!(
        wire_r["error"]["json"]["data"]["requirement"],
        json!("TWO_FACTOR_REQUIRED")
    );
}

#[test]
fn test_error_extra_data_cannot_inject_reserved_fields_when_path_is_none() {
    let err = TrpcError::new(TrpcErrorCode::Forbidden, "denied").with_extra_data(json!({
        "code": "INJECTED",
        "httpStatus": 200,
        "path": "spoofed.path",
        "reason": "policy"
    }));
    let wire = err.to_wire_json();
    let data = wire["error"]["json"]["data"].as_object().expect("data object");
    assert_eq!(data.get("code"), Some(&json!("FORBIDDEN")));
    assert_eq!(data.get("httpStatus"), Some(&json!(403)));
    assert_eq!(data.get("path"), None);
    assert_eq!(data.get("reason"), Some(&json!("policy")));
}

#[tokio::test]
async fn test_wrong_http_method_query_vs_mutation_rejected_405() {
    let mut router = TrpcRouter::new();
    router.register_query("app.get", |_input, _ctx| async move { Ok(json!(true)) });
    router.register_mutation("app.update", |_input, _ctx| async move { Ok(json!(true)) });

    // POST to query -> 405
    let (status, _headers, body) = router
        .handle_http(Method::POST, "app.get", "", b"{}", empty_ctx())
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let wire = parse_json(&body);
    assert_eq!(wire["error"]["json"]["code"], json!(-32005));
    assert_eq!(
        wire["error"]["json"]["data"]["code"],
        json!("METHOD_NOT_SUPPORTED")
    );
    assert_eq!(wire["error"]["json"]["data"]["httpStatus"], json!(405));
    assert_eq!(wire["error"]["json"]["data"]["path"], json!("app.get"));

    // GET to mutation -> 405
    let (status, _headers, body) = router
        .handle_http(Method::GET, "app.update", "", b"", empty_ctx())
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let wire = parse_json(&body);
    assert_eq!(wire["error"]["json"]["code"], json!(-32005));
    assert_eq!(
        wire["error"]["json"]["data"]["code"],
        json!("METHOD_NOT_SUPPORTED")
    );
    assert_eq!(wire["error"]["json"]["data"]["httpStatus"], json!(405));
    assert_eq!(wire["error"]["json"]["data"]["path"], json!("app.update"));

    // PUT -> 405
    let (status, _headers, _body) = router
        .handle_http(Method::PUT, "app.get", "", b"", empty_ctx())
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn test_registered_paths_sorted_and_batch_mixed_types_rejected_400() {
    let mut router = TrpcRouter::new();
    router.register_mutation("z.mut", |_input, _ctx| async move { Ok(json!(null)) });
    router.register_query("a.qry", |_input, _ctx| async move { Ok(json!(null)) });
    assert_eq!(router.registered_paths(), vec!["a.qry", "z.mut"]);

    let (status, _headers, body) = router
        .handle_http(Method::GET, "a.qry,z.mut", "batch=1", b"", empty_ctx())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let wire = parse_json(&body);
    assert_eq!(wire["error"]["json"]["code"], json!(-32600));
    assert_eq!(wire["error"]["json"]["data"]["code"], json!("BAD_REQUEST"));
    assert_eq!(wire["error"]["json"]["data"]["httpStatus"], json!(400));

    // HEAD returns 204 No Content.
    let (status, _headers, body) = router
        .handle_http(Method::HEAD, "a.qry", "", b"", empty_ctx())
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(body.is_empty());

    // Stream request without batch=1 rejected with 400.
    let (status, _headers, _body) = router
        .handle_http(
            Method::GET,
            "a.qry",
            "",
            b"",
            ctx_with_header("trpc-accept", "application/jsonl"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[test]
fn test_superjson_rejects_exponential_referential_equality_bomb() {
    let mut json_obj = Map::new();
    for i in 0..=20 {
        json_obj.insert(format!("n{i:02}"), json!({ "a": null, "b": null }));
    }
    let mut eqs = Map::new();
    for i in 0..20 {
        let src = format!("n{i:02}");
        let dst_a = format!("n{:02}.a", i + 1);
        let dst_b = format!("n{:02}.b", i + 1);
        eqs.insert(src, json!([dst_a, dst_b]));
    }
    let payload = json!({
        "json": Value::Object(json_obj),
        "meta": { "referentialEqualities": Value::Object(eqs) }
    });
    let res = SuperJsonValue::deserialize(&payload);
    assert!(matches!(
        res,
        Err(TrpcError {
            code: TrpcErrorCode::BadRequest,
            ..
        })
    ));
}

#[tokio::test]
async fn test_trpc_super_output_preserves_date_metadata() {
    use std::collections::BTreeMap;
    use dogploy_trpc::TrpcOutput;

    let mut router = TrpcRouter::new();
    router.register_query_typed("project.timestamp", |_input, _ctx| async move {
        let mut obj = BTreeMap::new();
        obj.insert(
            "createdAt".to_string(),
            SuperValue::Date("2026-12-27T05:30:00.123Z".to_string()),
        );
        obj.insert(
            "bigId".to_string(),
            SuperValue::BigInt("9007199254740993".to_string()),
        );
        obj.insert(
            "tags".to_string(),
            SuperValue::Set(vec![SuperValue::String("rust".to_string())]),
        );
        obj.insert(
            "kv".to_string(),
            SuperValue::Map(vec![(
                SuperValue::String("when".to_string()),
                SuperValue::Date("2026-01-02T03:04:05.000Z".to_string()),
            )]),
        );
        obj.insert("missing".to_string(), SuperValue::Undefined);
        Ok(TrpcOutput::Super(SuperValue::Object(obj)))
    });
    router.register_mutation_typed("project.touch", |_input, _ctx| async move {
        Ok(TrpcOutput::Super(SuperValue::Date(
            "2026-12-27T06:00:00.000Z".to_string(),
        )))
    });

    // Single typed query
    let (status, _headers, body) = router
        .handle_http(Method::GET, "project.timestamp", "", b"", empty_ctx())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        parse_json(&body),
        json!({
            "result": {
                "data": {
                    "json": {
                        "bigId": "9007199254740993",
                        "createdAt": "2026-12-27T05:30:00.123Z",
                        "kv": [["when", "2026-01-02T03:04:05.000Z"]],
                        "missing": null,
                        "tags": ["rust"]
                    },
                    "meta": {
                        "values": {
                            "bigId": ["bigint"],
                            "createdAt": ["Date"],
                            "kv": ["map", { "0.1": ["Date"] }],
                            "missing": ["undefined"],
                            "tags": ["set"]
                        }
                    }
                }
            }
        })
    );

    // Single typed mutation with root Date
    let (status, _headers, body) = router
        .handle_http(
            Method::POST,
            "project.touch",
            "",
            b"{}",
            ctx_with_header("content-type", "application/json"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        parse_json(&body),
        json!({
            "result": {
                "data": {
                    "json": "2026-12-27T06:00:00.000Z",
                    "meta": { "values": ["Date"] }
                }
            }
        })
    );

    // Batch stream preserves SuperValue metadata under chunk path
    let (status, _headers, body) = router
        .handle_http(
            Method::GET,
            "project.timestamp",
            "batch=1",
            b"",
            ctx_with_header("trpc-accept", "application/jsonl"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body).expect("utf8 NDJSON");
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON line"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[1]["meta"]["values"]["2.0.0.result.data.createdAt"],
        json!(["Date"])
    );
    assert_eq!(
        lines[1]["meta"]["values"]["2.0.0.result.data.bigId"],
        json!(["bigint"])
    );
    assert_eq!(
        lines[1]["meta"]["values"]["2.0.0.result.data.tags"],
        json!(["set"])
    );
    assert_eq!(
        lines[1]["meta"]["values"]["2.0.0.result.data.kv"],
        json!(["map", { "0.1": ["Date"] }])
    );
    assert_eq!(
        lines[1]["meta"]["values"]["2.0.0.result.data.missing"],
        json!(["undefined"])
    );
}
