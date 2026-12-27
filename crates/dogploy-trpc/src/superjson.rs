use std::collections::BTreeMap;

use chrono::DateTime;
use serde_json::{json, Map, Number, Value};

use crate::error::TrpcError;

const MAX_PATH_DEPTH: usize = 64;
const MAX_REF_EXPANSIONS: usize = 1024;
const MAX_EXPANDED_NODES: usize = 65_536;

/// Deterministic typed representation of a SuperJSON v2 value.
///
/// Preserves exact type identity for `Date`, `bigint`, `map`, `set`, and `undefined`
/// across deserialization and serialization without losing metadata.
#[derive(Debug, Clone, PartialEq)]
pub enum SuperValue {
    Null,
    Undefined,
    Bool(bool),
    Number(Number),
    String(String),
    Date(String),
    BigInt(String),
    Array(Vec<SuperValue>),
    Set(Vec<SuperValue>),
    Map(Vec<(SuperValue, SuperValue)>),
    Object(BTreeMap<String, SuperValue>),
}

impl SuperValue {
    /// Decodes a SuperJSON `{ json, meta? }` envelope into a typed `SuperValue`.
    pub fn from_envelope(envelope: &Value) -> Result<Self, TrpcError> {
        let obj = envelope
            .as_object()
            .ok_or_else(|| TrpcError::bad_request("Invalid superjson envelope: expected object"))?;

        let Some(json_val) = obj.get("json") else {
            if obj.is_empty() {
                return Ok(Self::Null);
            }
            return Err(TrpcError::bad_request(
                "Invalid superjson envelope: missing 'json' field",
            ));
        };

        let mut root = Self::from_plain_json(json_val);

        if let Some(meta_val) = obj.get("meta") {
            let meta = meta_val
                .as_object()
                .ok_or_else(|| TrpcError::bad_request("Invalid superjson meta: expected object"))?;

            if let Some(values) = meta.get("values") {
                apply_value_annotations(&mut root, values, &[])?;
            }

            if let Some(eqs) = meta.get("referentialEqualities") {
                apply_referential_equalities(&mut root, eqs)?;
            }
        }

        Ok(root)
    }

    /// Encodes this `SuperValue` back into a SuperJSON `{ json, meta? }` envelope.
    pub fn to_envelope(&self) -> Value {
        let (json, annotation) = self.encode_node();
        let mut envelope = Map::new();
        envelope.insert("json".to_string(), json);

        if let Some(ann) = annotation {
            let meta_values = match ann {
                AnnotationNode::Leaf(tag) => json!([tag]),
                AnnotationNode::Inner(tag, children) => {
                    if children.is_empty() {
                        json!([tag])
                    } else {
                        json!([tag, Value::Object(children)])
                    }
                }
                AnnotationNode::MapOnly(children) => Value::Object(children),
            };
            let mut meta = Map::new();
            meta.insert("values".to_string(), meta_values);
            envelope.insert("meta".to_string(), Value::Object(meta));
        }

        Value::Object(envelope)
    }

    /// Converts this typed `SuperValue` into a plain `serde_json::Value` preserving object shapes.
    pub fn into_json_value(self) -> Value {
        match self {
            Self::Null | Self::Undefined => Value::Null,
            Self::Bool(b) => Value::Bool(b),
            Self::Number(n) => Value::Number(n),
            Self::String(s) | Self::Date(s) | Self::BigInt(s) => Value::String(s),
            Self::Array(items) | Self::Set(items) => {
                Value::Array(items.into_iter().map(Self::into_json_value).collect())
            }
            Self::Map(entries) => Value::Array(
                entries
                    .into_iter()
                    .map(|(k, v)| Value::Array(vec![k.into_json_value(), v.into_json_value()]))
                    .collect(),
            ),
            Self::Object(map) => Value::Object(
                map.into_iter()
                    .map(|(k, v)| (k, v.into_json_value()))
                    .collect(),
            ),
        }
    }

    fn from_plain_json(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Bool(*b),
            Value::Number(n) => Self::Number(n.clone()),
            Value::String(s) => Self::String(s.clone()),
            Value::Array(items) => Self::Array(items.iter().map(Self::from_plain_json).collect()),
            Value::Object(map) => Self::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), Self::from_plain_json(v)))
                    .collect(),
            ),
        }
    }

    fn encode_node(&self) -> (Value, Option<AnnotationNode>) {
        match self {
            Self::Null => (Value::Null, None),
            Self::Undefined => (Value::Null, Some(AnnotationNode::Leaf("undefined"))),
            Self::Bool(b) => (Value::Bool(*b), None),
            Self::Number(n) => (Value::Number(n.clone()), None),
            Self::String(s) => (Value::String(s.clone()), None),
            Self::Date(s) => (Value::String(s.clone()), Some(AnnotationNode::Leaf("Date"))),
            Self::BigInt(s) => (
                Value::String(s.clone()),
                Some(AnnotationNode::Leaf("bigint")),
            ),
            Self::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                let mut children = Map::new();
                for (idx, item) in items.iter().enumerate() {
                    let (v, ann) = item.encode_node();
                    out.push(v);
                    insert_child_annotation(&mut children, &idx.to_string(), ann);
                }
                let node = if children.is_empty() {
                    None
                } else {
                    Some(AnnotationNode::MapOnly(children))
                };
                (Value::Array(out), node)
            }
            Self::Set(items) => {
                let mut out = Vec::with_capacity(items.len());
                let mut children = Map::new();
                for (idx, item) in items.iter().enumerate() {
                    let (v, ann) = item.encode_node();
                    out.push(v);
                    insert_child_annotation(&mut children, &idx.to_string(), ann);
                }
                let node = if children.is_empty() {
                    AnnotationNode::Leaf("set")
                } else {
                    AnnotationNode::Inner("set", children)
                };
                (Value::Array(out), Some(node))
            }
            Self::Map(entries) => {
                let mut out = Vec::with_capacity(entries.len());
                let mut children = Map::new();
                for (idx, (k, v)) in entries.iter().enumerate() {
                    let (kv, kann) = k.encode_node();
                    let (vv, vann) = v.encode_node();
                    out.push(Value::Array(vec![kv, vv]));
                    insert_child_annotation(&mut children, &format!("{idx}.0"), kann);
                    insert_child_annotation(&mut children, &format!("{idx}.1"), vann);
                }
                let node = if children.is_empty() {
                    AnnotationNode::Leaf("map")
                } else {
                    AnnotationNode::Inner("map", children)
                };
                (Value::Array(out), Some(node))
            }
            Self::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                let mut children = Map::new();
                for (k, item) in map {
                    let (v, ann) = item.encode_node();
                    out.insert(k.clone(), v);
                    insert_child_annotation(&mut children, &escape_key(k), ann);
                }
                let node = if children.is_empty() {
                    None
                } else {
                    Some(AnnotationNode::MapOnly(children))
                };
                (Value::Object(out), node)
            }
        }
    }
}

enum AnnotationNode {
    Leaf(&'static str),
    Inner(&'static str, Map<String, Value>),
    MapOnly(Map<String, Value>),
}

fn insert_child_annotation(target: &mut Map<String, Value>, key: &str, ann: Option<AnnotationNode>) {
    let Some(ann) = ann else {
        return;
    };
    match ann {
        AnnotationNode::Leaf(tag) => {
            target.insert(key.to_string(), json!([tag]));
        }
        AnnotationNode::Inner(tag, nested) => {
            if nested.is_empty() {
                target.insert(key.to_string(), json!([tag]));
            } else {
                target.insert(key.to_string(), json!([tag, Value::Object(nested)]));
            }
        }
        AnnotationNode::MapOnly(nested) => {
            for (sub_key, sub_val) in nested {
                target.insert(format!("{key}.{sub_key}"), sub_val);
            }
        }
    }
}

/// Public helper struct for SuperJSON v2 envelope decoding/encoding.
pub struct SuperJsonValue;

impl SuperJsonValue {
    /// Unwraps `{ json, meta?: { values, referentialEqualities } }`, validates tagged types
    /// (`Date`, `bigint`, `map`, `set`, `undefined`), expands `referentialEqualities`, and
    /// preserves object shapes for Rust handlers.
    pub fn deserialize(envelope: &Value) -> Result<Value, TrpcError> {
        Ok(SuperValue::from_envelope(envelope)?.into_json_value())
    }

    /// Wraps `{ json, meta? }`, omitting `meta` when `meta_values` is `None` or empty.
    pub fn serialize(value: &Value, meta_values: Option<Map<String, Value>>) -> Value {
        let mut envelope = Map::new();
        envelope.insert("json".to_string(), value.clone());
        if let Some(values) = meta_values {
            if !values.is_empty() {
                let mut meta = Map::new();
                meta.insert("values".to_string(), Value::Object(values));
                envelope.insert("meta".to_string(), Value::Object(meta));
            }
        }
        Value::Object(envelope)
    }
}

fn escape_key(key: &str) -> String {
    key.replace('.', r"\.")
}

/// Parses a SuperJSON dot-delimited path honoring `\.` escapes.
/// Rejects prototype-pollution keys and excessive path depth.
fn parse_path(raw: &str) -> Result<Vec<String>, TrpcError> {
    if raw.is_empty() {
        return Err(TrpcError::bad_request(
            "Invalid superjson path: path must not be empty",
        ));
    }

    let mut segments = Vec::new();
    let mut segment = String::new();
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'.') {
            segment.push('.');
            chars.next();
            continue;
        }
        if ch == '.' {
            validate_segment(&segment)?;
            segments.push(std::mem::take(&mut segment));
            if segments.len() >= MAX_PATH_DEPTH {
                return Err(TrpcError::bad_request(
                    "Invalid superjson path: maximum depth exceeded",
                ));
            }
            continue;
        }
        segment.push(ch);
    }

    validate_segment(&segment)?;
    segments.push(segment);

    if segments.len() > MAX_PATH_DEPTH {
        return Err(TrpcError::bad_request(
            "Invalid superjson path: maximum depth exceeded",
        ));
    }

    Ok(segments)
}

fn validate_segment(segment: &str) -> Result<(), TrpcError> {
    if matches!(segment, "__proto__" | "prototype" | "constructor") {
        return Err(TrpcError::bad_request(format!(
            "Forbidden superjson path segment \"{segment}\""
        )));
    }
    Ok(())
}

fn validate_path_depth(path: &[String]) -> Result<(), TrpcError> {
    if path.len() > MAX_PATH_DEPTH {
        return Err(TrpcError::bad_request(
            "Invalid superjson path: maximum depth exceeded",
        ));
    }
    Ok(())
}

fn apply_value_annotations(
    root: &mut SuperValue,
    node: &Value,
    origin: &[String],
) -> Result<(), TrpcError> {
    validate_path_depth(origin)?;

    match node {
        Value::Object(map) => {
            for (raw_key, subtree) in map {
                let mut child_path = origin.to_vec();
                child_path.extend(parse_path(raw_key)?);
                apply_value_annotations(root, subtree, &child_path)?;
            }
            Ok(())
        }
        Value::Array(arr) => {
            if arr.is_empty() || arr.len() > 2 {
                return Err(TrpcError::bad_request(
                    "Invalid superjson annotation tuple: expected [type] or [type, children]",
                ));
            }
            let tag = arr[0].as_str().ok_or_else(|| {
                TrpcError::bad_request("Invalid superjson annotation tag: expected string")
            })?;

            // Post-order: apply nested child annotations before transforming parent (e.g. map/set).
            if let Some(children) = arr.get(1) {
                if !children.is_object() {
                    return Err(TrpcError::bad_request(
                        "Invalid superjson nested annotation map: expected object",
                    ));
                }
                apply_value_annotations(root, children, origin)?;
            }

            let target = get_mut_by_path(root, origin)?;
            apply_tag(target, tag)
        }
        _ => Err(TrpcError::bad_request(
            "Invalid superjson meta.values: expected object or annotation array",
        )),
    }
}

fn apply_tag(target: &mut SuperValue, tag: &str) -> Result<(), TrpcError> {
    match tag {
        "Date" => match target {
            SuperValue::String(s) => {
                if DateTime::parse_from_rfc3339(s).is_err() {
                    return Err(TrpcError::bad_request(
                        "Invalid Date value in superjson payload",
                    ));
                }
                *target = SuperValue::Date(std::mem::take(s));
                Ok(())
            }
            _ => Err(TrpcError::bad_request(
                "Invalid Date value in superjson payload: expected ISO string",
            )),
        },
        "bigint" => match target {
            SuperValue::String(s) if is_valid_bigint(s) => {
                *target = SuperValue::BigInt(std::mem::take(s));
                Ok(())
            }
            _ => Err(TrpcError::bad_request(
                "Invalid bigint value in superjson payload: expected decimal integer string",
            )),
        },
        "map" => {
            let owned = std::mem::replace(target, SuperValue::Null);
            match owned {
                SuperValue::Array(items) => {
                    let mut entries = Vec::with_capacity(items.len());
                    for entry in items {
                        match entry {
                            SuperValue::Array(mut pair) if pair.len() == 2 => {
                                let v = pair.pop().unwrap_or(SuperValue::Null);
                                let k = pair.pop().unwrap_or(SuperValue::Null);
                                entries.push((k, v));
                            }
                            _ => {
                                return Err(TrpcError::bad_request(
                                    "Invalid map entry in superjson payload: expected [key, value] pair",
                                ));
                            }
                        }
                    }
                    *target = SuperValue::Map(entries);
                    Ok(())
                }
                _ => Err(TrpcError::bad_request(
                    "Invalid map value in superjson payload: expected array of pairs",
                )),
            }
        }
        "set" => {
            let owned = std::mem::replace(target, SuperValue::Null);
            match owned {
                SuperValue::Array(items) => {
                    *target = SuperValue::Set(items);
                    Ok(())
                }
                _ => Err(TrpcError::bad_request(
                    "Invalid set value in superjson payload: expected array",
                )),
            }
        }
        "undefined" => match target {
            SuperValue::Null => {
                *target = SuperValue::Undefined;
                Ok(())
            }
            _ => Err(TrpcError::bad_request(
                "Invalid undefined value in superjson payload: expected null placeholder",
            )),
        },
        other => Err(TrpcError::bad_request(format!(
            "Unsupported superjson type annotation \"{other}\""
        ))),
    }
}

fn is_valid_bigint(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn apply_referential_equalities(root: &mut SuperValue, eqs: &Value) -> Result<(), TrpcError> {
    let mut ref_budget = MAX_REF_EXPANSIONS;
    let mut node_budget = MAX_EXPANDED_NODES;

    match eqs {
        Value::Object(map) => apply_ref_map(root, map, &mut ref_budget, &mut node_budget),
        Value::Array(arr) => {
            if arr.is_empty() || arr.len() > 2 {
                return Err(TrpcError::bad_request(
                    "Invalid superjson referentialEqualities array",
                ));
            }
            let root_targets = arr[0].as_array().ok_or_else(|| {
                TrpcError::bad_request(
                    "Invalid superjson referentialEqualities root targets: expected array",
                )
            })?;
            if let Some(target_val) = root_targets.first() {
                let target_raw = target_val.as_str().ok_or_else(|| {
                    TrpcError::bad_request(
                        "Invalid superjson referentialEqualities target: expected string path",
                    )
                })?;
                let _target_path = parse_path(target_raw)?;
                return Err(TrpcError::bad_request(
                    "Circular referentialEqualities reference from root is not supported",
                ));
            }
            if let Some(other) = arr.get(1) {
                let map = other.as_object().ok_or_else(|| {
                    TrpcError::bad_request(
                        "Invalid superjson referentialEqualities map: expected object",
                    )
                })?;
                apply_ref_map(root, map, &mut ref_budget, &mut node_budget)?;
            }
            Ok(())
        }
        _ => Err(TrpcError::bad_request(
            "Invalid superjson referentialEqualities: expected object or array",
        )),
    }
}

fn count_nodes_bounded(value: &SuperValue, limit: usize) -> Option<usize> {
    let mut count = 0usize;
    let mut stack = vec![value];
    while let Some(cur) = stack.pop() {
        count += 1;
        if count > limit {
            return None;
        }
        match cur {
            SuperValue::Array(items) | SuperValue::Set(items) => stack.extend(items.iter()),
            SuperValue::Map(entries) => {
                for (k, v) in entries {
                    stack.push(k);
                    stack.push(v);
                }
            }
            SuperValue::Object(map) => stack.extend(map.values()),
            _ => {}
        }
    }
    Some(count)
}

fn apply_ref_map(
    root: &mut SuperValue,
    map: &Map<String, Value>,
    ref_budget: &mut usize,
    node_budget: &mut usize,
) -> Result<(), TrpcError> {
    for (source_raw, targets_val) in map {
        let source_path = parse_path(source_raw)?;
        let targets = targets_val.as_array().ok_or_else(|| {
            TrpcError::bad_request(
                "Invalid superjson referentialEqualities targets: expected array of paths",
            )
        })?;

        let source_ref = get_by_path(root, &source_path)?;
        let source_nodes = count_nodes_bounded(source_ref, *node_budget).ok_or_else(|| {
            TrpcError::bad_request(
                "Invalid superjson referentialEqualities: expanded node limit exceeded",
            )
        })?;
        let source_clone = source_ref.clone();

        for target_val in targets {
            if *ref_budget == 0 {
                return Err(TrpcError::bad_request(
                    "Invalid superjson referentialEqualities: expansion limit exceeded",
                ));
            }
            *ref_budget -= 1;

            if source_nodes > *node_budget {
                return Err(TrpcError::bad_request(
                    "Invalid superjson referentialEqualities: expanded node limit exceeded",
                ));
            }
            *node_budget -= source_nodes;

            let target_raw = target_val.as_str().ok_or_else(|| {
                TrpcError::bad_request(
                    "Invalid superjson referentialEqualities target: expected string path",
                )
            })?;
            let target_path = parse_path(target_raw)?;
            if target_path.starts_with(&source_path) || source_path.starts_with(&target_path) {
                return Err(TrpcError::bad_request(
                    "Circular referentialEqualities reference is not supported",
                ));
            }

            set_by_path(root, &target_path, source_clone.clone())?;
        }
    }
    Ok(())
}

fn parse_index(segment: &str, len: usize) -> Result<usize, TrpcError> {
    let idx = segment
        .parse::<usize>()
        .map_err(|_| TrpcError::bad_request(format!("Invalid array index \"{segment}\"")))?;
    if idx >= len {
        return Err(TrpcError::bad_request(format!(
            "Superjson path index {idx} out of bounds for length {len}"
        )));
    }
    Ok(idx)
}

fn get_by_path<'a>(root: &'a SuperValue, path: &[String]) -> Result<&'a SuperValue, TrpcError> {
    let mut cur = root;
    let mut i = 0;

    while i < path.len() {
        let seg = &path[i];
        match cur {
            SuperValue::Object(map) => {
                cur = map.get(seg).ok_or_else(|| {
                    TrpcError::bad_request(format!("Superjson path segment \"{seg}\" not found"))
                })?;
                i += 1;
            }
            SuperValue::Array(items) | SuperValue::Set(items) => {
                let idx = parse_index(seg, items.len())?;
                cur = &items[idx];
                i += 1;
            }
            SuperValue::Map(entries) => {
                let row = parse_index(seg, entries.len())?;
                let kind = path.get(i + 1).ok_or_else(|| {
                    TrpcError::bad_request(
                        "Superjson path into map requires entry key/value selector (0 or 1)",
                    )
                })?;
                cur = match kind.as_str() {
                    "0" => &entries[row].0,
                    "1" => &entries[row].1,
                    _ => {
                        return Err(TrpcError::bad_request(format!(
                            "Invalid map entry selector \"{kind}\": expected 0 or 1"
                        )));
                    }
                };
                i += 2;
            }
            _ => {
                return Err(TrpcError::bad_request(format!(
                    "Cannot traverse superjson path segment \"{seg}\" through scalar value"
                )));
            }
        }
    }

    Ok(cur)
}

fn get_mut_by_path<'a>(
    root: &'a mut SuperValue,
    path: &[String],
) -> Result<&'a mut SuperValue, TrpcError> {
    let mut cur = root;
    let mut i = 0;

    while i < path.len() {
        let seg = &path[i];
        match cur {
            SuperValue::Object(map) => {
                cur = map.get_mut(seg).ok_or_else(|| {
                    TrpcError::bad_request(format!("Superjson path segment \"{seg}\" not found"))
                })?;
                i += 1;
            }
            SuperValue::Array(items) | SuperValue::Set(items) => {
                let idx = parse_index(seg, items.len())?;
                cur = &mut items[idx];
                i += 1;
            }
            SuperValue::Map(entries) => {
                let row = parse_index(seg, entries.len())?;
                let kind = path.get(i + 1).ok_or_else(|| {
                    TrpcError::bad_request(
                        "Superjson path into map requires entry key/value selector (0 or 1)",
                    )
                })?;
                cur = match kind.as_str() {
                    "0" => &mut entries[row].0,
                    "1" => &mut entries[row].1,
                    _ => {
                        return Err(TrpcError::bad_request(format!(
                            "Invalid map entry selector \"{kind}\": expected 0 or 1"
                        )));
                    }
                };
                i += 2;
            }
            _ => {
                return Err(TrpcError::bad_request(format!(
                    "Cannot traverse superjson path segment \"{seg}\" through scalar value"
                )));
            }
        }
    }

    Ok(cur)
}

fn set_by_path(root: &mut SuperValue, path: &[String], value: SuperValue) -> Result<(), TrpcError> {
    let Some((last, parent_path)) = path.split_last() else {
        return Err(TrpcError::bad_request(
            "Invalid superjson path: target path must not be empty",
        ));
    };

    if let Some((second_last, grand_path)) = parent_path.split_last() {
        if let Ok(SuperValue::Map(entries)) = get_mut_by_path(root, grand_path) {
            let row = parse_index(second_last, entries.len())?;
            match last.as_str() {
                "0" => {
                    entries[row].0 = value;
                    return Ok(());
                }
                "1" => {
                    entries[row].1 = value;
                    return Ok(());
                }
                _ => {
                    return Err(TrpcError::bad_request(format!(
                        "Invalid map entry selector \"{last}\": expected 0 or 1"
                    )));
                }
            }
        }
    }

    let parent = get_mut_by_path(root, parent_path)?;
    match parent {
        SuperValue::Object(map) => {
            map.insert(last.clone(), value);
            Ok(())
        }
        SuperValue::Array(items) | SuperValue::Set(items) => {
            let idx = parse_index(last, items.len())?;
            items[idx] = value;
            Ok(())
        }
        _ => Err(TrpcError::bad_request(format!(
            "Cannot assign superjson path segment \"{last}\" on non-container value"
        ))),
    }
}
