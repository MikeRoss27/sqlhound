//! OpenAPI JSON ingestion into scan tasks.

use crate::prelude::*;

pub(crate) fn resolve_json_ref<'a>(doc: &'a Value, node: &'a Value) -> &'a Value {
    let mut current = node;
    for _ in 0..8 {
        let Some(reference) = current.get("$ref").and_then(|r| r.as_str()) else {
            return current;
        };
        let Some(pointer) = reference.strip_prefix("#/") else {
            return current;
        };
        let mut target = doc;
        for part in pointer.split('/') {
            let key = part.replace("~1", "/").replace("~0", "~");
            match target.get(&key) {
                Some(next) => target = next,
                None => return current,
            }
        }
        current = target;
    }
    current
}

pub(crate) fn sample_from_schema(
    doc: &Value,
    schema: &Value,
    name: &str,
    depth: usize,
) -> Option<Value> {
    if depth > 5 {
        return None;
    }
    let schema = resolve_json_ref(doc, schema);
    if let Some(example) = schema.get("example") {
        return Some(example.clone());
    }
    if let Some(default) = schema.get("default") {
        return Some(default.clone());
    }
    if let Some(first) = schema
        .get("enum")
        .and_then(|e| e.as_array())
        .and_then(|a| a.first())
    {
        return Some(first.clone());
    }
    if let Some(all_of) = schema.get("allOf").and_then(|a| a.as_array()) {
        let mut merged = serde_json::Map::new();
        for part in all_of {
            if let Some(Value::Object(obj)) = sample_from_schema(doc, part, name, depth + 1) {
                merged.extend(obj);
            }
        }
        if !merged.is_empty() {
            return Some(Value::Object(merged));
        }
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(first) = schema
            .get(key)
            .and_then(|a| a.as_array())
            .and_then(|a| a.first())
        {
            return sample_from_schema(doc, first, name, depth + 1);
        }
    }
    match schema.get("type").and_then(|t| t.as_str()) {
        Some("object") | None if schema.get("properties").is_some() => {
            let properties = schema.get("properties")?.as_object()?;
            let mut map = serde_json::Map::new();
            for (key, prop_schema) in properties.iter().take(20) {
                if let Some(value) = sample_from_schema(doc, prop_schema, key, depth + 1) {
                    map.insert(key.clone(), value);
                }
            }
            if map.is_empty() {
                None
            } else {
                Some(Value::Object(map))
            }
        }
        Some("array") => {
            let items = schema.get("items")?;
            sample_from_schema(doc, items, name, depth + 1).map(|value| Value::Array(vec![value]))
        }
        Some("integer") | Some("number") => Some(Value::Number(1.into())),
        Some("boolean") => Some(Value::Bool(true)),
        Some("string") => {
            let format = schema.get("format").and_then(|f| f.as_str()).unwrap_or("");
            let value = match format {
                "email" => "alice@example.test".to_string(),
                "date" => "2026-01-01".to_string(),
                "date-time" => "2026-01-01T00:00:00Z".to_string(),
                "uuid" => "00000000-0000-4000-8000-000000000001".to_string(),
                _ => sample_value_for_name(name),
            };
            Some(Value::String(value))
        }
        _ => None,
    }
}

/// Scan tasks from an OpenAPI JSON document. GET/POST/PUT/PATCH only;
/// DELETE is never probed. Returns (tasks, operations inspected).
pub(crate) fn openapi_tasks(doc: &Value, doc_url: &Url) -> (Vec<CrawlTask>, usize) {
    let mut tasks = Vec::new();
    let mut operations = 0usize;
    let Some(paths) = doc.get("paths").and_then(|p| p.as_object()) else {
        return (tasks, operations);
    };
    // Server base path, same-origin only.
    let mut base_prefix = String::new();
    if let Some(server_url) = doc
        .get("servers")
        .and_then(|s| s.as_array())
        .and_then(|a| a.first())
        .and_then(|s| s.get("url"))
        .and_then(|u| u.as_str())
    {
        if server_url.starts_with('/') {
            base_prefix = server_url.trim_end_matches('/').to_string();
        } else if let Some(resolved) = resolve_asset_url(doc_url, server_url) {
            base_prefix = resolved.path.trim_end_matches('/').to_string();
            if base_prefix == "/" {
                base_prefix.clear();
            }
        } else {
            return (tasks, operations);
        }
    }
    for (path_template, path_item) in paths {
        let path_item = resolve_json_ref(doc, path_item);
        for method in ["get", "post", "put", "patch"] {
            let Some(operation) = path_item.get(method) else {
                continue;
            };
            operations += 1;
            // Merge path-level and operation-level parameters.
            let mut parameters: Vec<&Value> = Vec::new();
            for source in [path_item.get("parameters"), operation.get("parameters")] {
                if let Some(list) = source.and_then(|p| p.as_array()) {
                    parameters.extend(list.iter());
                }
            }
            let mut path = format!("{base_prefix}{path_template}");
            let mut query: Vec<(String, String)> = Vec::new();
            for raw_param in parameters {
                let param = resolve_json_ref(doc, raw_param);
                let Some(name) = param.get("name").and_then(|n| n.as_str()) else {
                    continue;
                };
                let location = param.get("in").and_then(|i| i.as_str()).unwrap_or("");
                let schema = param.get("schema").cloned().unwrap_or(Value::Null);
                let sample = param
                    .get("example")
                    .cloned()
                    .or_else(|| sample_from_schema(doc, &schema, name, 0))
                    .and_then(|v| scalar_to_string(&v))
                    .unwrap_or_else(|| sample_value_for_name(name));
                match location {
                    "path" => {
                        path = path.replace(&format!("{{{name}}}"), &sample);
                    }
                    "query" if !query.iter().any(|(n, _)| n == name) => {
                        query.push((name.to_string(), sample));
                    }
                    _ => {}
                }
            }
            // Any remaining {placeholder} gets a sample segment.
            while let Some(open) = path.find('{') {
                let Some(close) = path[open..].find('}').map(|c| open + c) else {
                    break;
                };
                path.replace_range(open..=close, "1");
            }
            let mut url = doc_url.clone();
            url.path = path;
            url.params = query;
            let mut body: Option<BodyKind> = None;
            if method != "get" {
                if let Some(request_body) = operation.get("requestBody") {
                    let request_body = resolve_json_ref(doc, request_body);
                    if let Some(content) = request_body.get("content").and_then(|c| c.as_object()) {
                        for (media_type, media) in content {
                            let Some(schema) = media.get("schema") else {
                                continue;
                            };
                            let Some(sample) = sample_from_schema(doc, schema, "body", 0) else {
                                continue;
                            };
                            if media_type.contains("json") && sample.is_object() {
                                body = Some(BodyKind::Json(sample));
                                break;
                            }
                            if media_type.contains("form") {
                                if let Value::Object(obj) = sample {
                                    let fields: Vec<(String, String)> = obj
                                        .iter()
                                        .filter_map(|(k, v)| {
                                            scalar_to_string(v).map(|s| (k.clone(), s))
                                        })
                                        .collect();
                                    if !fields.is_empty() {
                                        body = Some(BodyKind::Form(fields));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for param in target_params_for(&url, &body) {
                tasks.push(CrawlTask {
                    param,
                    url: url.clone(),
                    method: method.to_ascii_uppercase(),
                    body: body.clone(),
                    source: "openapi".to_string(),
                });
            }
        }
    }
    (tasks, operations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_tasks_cover_query_path_and_json_body() {
        let doc: Value = serde_json::from_str(r##"{
            "openapi": "3.0.0",
            "servers": [{"url": "/api"}],
            "paths": {
                "/items/{id}": {"get": {
                    "parameters": [
                        {"name": "id", "in": "path", "schema": {"type": "integer"}},
                        {"name": "q", "in": "query", "schema": {"type": "string", "example": "books"}}
                    ],
                    "responses": {"200": {"description": "ok"}}
                }},
                "/nested-search": {"post": {
                    "requestBody": {"content": {"application/json": {"schema": {
                        "$ref": "#/components/schemas/SearchBody"
                    }}}},
                    "responses": {"200": {"description": "ok"}}
                }},
                "/items/{id}/delete": {"delete": {
                    "parameters": [
                        {"name": "q", "in": "query", "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "ok"}}
                }}
            },
            "components": {"schemas": {"SearchBody": {
                "type": "object",
                "properties": {"filter": {"type": "object", "properties": {
                    "q": {"type": "string", "example": "books"}
                }}}
            }}}
        }"##).unwrap();
        let doc_url = parse_url("http://127.0.0.1:18080/openapi.json").unwrap();
        let (tasks, operations) = openapi_tasks(&doc, &doc_url);
        assert_eq!(operations, 2); // DELETE is never probed
        let labels: Vec<String> = tasks
            .iter()
            .map(|t| format!("{} {} {}", t.method, t.url.path, t.param.name))
            .collect();
        assert!(
            labels.contains(&"GET /api/items/1 q".to_string()),
            "{labels:?}"
        );
        assert!(
            labels.contains(&"POST /api/nested-search filter.q".to_string()),
            "{labels:?}"
        );
        assert!(tasks.iter().all(|t| t.source == "openapi"));
    }
}
