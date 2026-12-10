//! GraphQL introspection into inline-argument scan tasks.

use crate::prelude::*;

pub(crate) const GRAPHQL_INTROSPECTION_QUERY: &str = "query { __schema { queryType { name } types { name kind fields { name args { name defaultValue type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } inputFields { name defaultValue type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } enumValues { name } } } }";

pub(crate) fn graphql_unwrap_type(type_ref: &Value) -> (String, String) {
    let kind = type_ref.get("kind").and_then(|k| k.as_str()).unwrap_or("");
    if matches!(kind, "NON_NULL" | "LIST") {
        if let Some(inner) = type_ref.get("ofType") {
            return graphql_unwrap_type(inner);
        }
    }
    (
        kind.to_string(),
        type_ref
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("")
            .to_string(),
    )
}

/// Build an inline literal for one GraphQL argument. Returns
/// (literal, carries_string) or None when no plausible value exists.
pub(crate) fn graphql_arg_literal(
    types: &std::collections::HashMap<String, &Value>,
    name: &str,
    type_ref: &Value,
    default_value: Option<&Value>,
    depth: usize,
) -> Option<(String, bool)> {
    if depth > 4 {
        return None;
    }
    if let Some(default) = default_value.and_then(|d| d.as_str()) {
        if let Some((decoded, _)) = parse_graphql_string(default, 0) {
            let encoded = serde_json::to_string(&decoded).ok()?;
            return Some((encoded, true));
        }
        return Some((default.to_string(), false));
    }
    let (kind, type_name) = graphql_unwrap_type(type_ref);
    match kind.as_str() {
        "SCALAR" => match type_name.as_str() {
            "Int" => Some(("1".into(), false)),
            "Float" => Some(("1.0".into(), false)),
            "Boolean" => Some(("true".into(), false)),
            "ID" => Some(("\"1\"".into(), true)),
            _ => {
                let sample = sample_value_for_name(name);
                Some((serde_json::to_string(&sample).ok()?, true))
            }
        },
        "ENUM" => {
            let first = types
                .get(&type_name)
                .and_then(|t| t.get("enumValues"))
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.get("name"))
                .and_then(|n| n.as_str())?;
            Some((first.to_string(), false))
        }
        "INPUT_OBJECT" => {
            let input_fields = types
                .get(&type_name)
                .and_then(|t| t.get("inputFields"))
                .and_then(|v| v.as_array())?;
            let mut parts = Vec::new();
            let mut carries_string = false;
            for field in input_fields.iter().take(10) {
                let field_name = field.get("name").and_then(|n| n.as_str())?;
                let (literal, field_string) = graphql_arg_literal(
                    types,
                    field_name,
                    field.get("type")?,
                    field.get("defaultValue"),
                    depth + 1,
                )?;
                carries_string |= field_string;
                parts.push(format!("{field_name}: {literal}"));
            }
            Some((format!("{{ {} }}", parts.join(", ")), carries_string))
        }
        _ => None,
    }
}

/// Scan tasks from a GraphQL introspection response: one generated
/// query document per query-root field carrying a string argument.
/// Mutations are never probed (they write).
pub(crate) fn graphql_introspection_tasks(response: &Value, endpoint: &Url) -> Vec<CrawlTask> {
    let mut tasks = Vec::new();
    let Some(schema) = response.get("data").and_then(|d| d.get("__schema")) else {
        return tasks;
    };
    let Some(query_type_name) = schema
        .get("queryType")
        .and_then(|q| q.get("name"))
        .and_then(|n| n.as_str())
    else {
        return tasks;
    };
    let mut types: std::collections::HashMap<String, &Value> = std::collections::HashMap::new();
    if let Some(list) = schema.get("types").and_then(|t| t.as_array()) {
        for type_def in list {
            if let Some(name) = type_def.get("name").and_then(|n| n.as_str()) {
                types.insert(name.to_string(), type_def);
            }
        }
    }
    let Some(fields) = types
        .get(query_type_name)
        .and_then(|t| t.get("fields"))
        .and_then(|f| f.as_array())
    else {
        return tasks;
    };
    for field in fields.iter().take(50) {
        let Some(field_name) = field.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        if field_name.starts_with("__") {
            continue;
        }
        let mut arg_parts = Vec::new();
        let mut carries_string = false;
        let mut usable = true;
        if let Some(args) = field.get("args").and_then(|a| a.as_array()) {
            for arg in args {
                let Some(arg_name) = arg.get("name").and_then(|n| n.as_str()) else {
                    usable = false;
                    break;
                };
                let Some(arg_type) = arg.get("type") else {
                    usable = false;
                    break;
                };
                match graphql_arg_literal(&types, arg_name, arg_type, arg.get("defaultValue"), 0) {
                    Some((literal, is_string)) => {
                        carries_string |= is_string;
                        arg_parts.push(format!("{arg_name}: {literal}"));
                    }
                    None => {
                        usable = false;
                        break;
                    }
                }
            }
        }
        if !usable || !carries_string {
            continue;
        }
        let (return_kind, return_name) = field
            .get("type")
            .map(graphql_unwrap_type)
            .unwrap_or_default();
        let selection = if matches!(return_kind.as_str(), "OBJECT" | "INTERFACE") {
            let scalar_fields: Vec<String> = types
                .get(&return_name)
                .and_then(|t| t.get("fields"))
                .and_then(|f| f.as_array())
                .map(|fields| {
                    fields
                        .iter()
                        .filter(|f| {
                            let (kind, _) =
                                f.get("type").map(graphql_unwrap_type).unwrap_or_default();
                            matches!(kind.as_str(), "SCALAR" | "ENUM")
                        })
                        .filter_map(|f| {
                            f.get("name")
                                .and_then(|n| n.as_str())
                                .map(|n| n.to_string())
                        })
                        .take(5)
                        .collect()
                })
                .unwrap_or_default();
            if scalar_fields.is_empty() {
                " { __typename }".to_string()
            } else {
                format!(" {{ {} }}", scalar_fields.join(" "))
            }
        } else {
            String::new()
        };
        let args = if arg_parts.is_empty() {
            String::new()
        } else {
            format!("({})", arg_parts.join(", "))
        };
        let document = format!("query {{ {field_name}{args}{selection} }}");
        let mut envelope = serde_json::Map::new();
        envelope.insert("query".to_string(), Value::String(document));
        envelope.insert(
            "variables".to_string(),
            Value::Object(serde_json::Map::new()),
        );
        let body = BodyKind::GraphQL(Value::Object(envelope));
        for param in target_params_for(endpoint, &Some(body.clone())) {
            tasks.push(CrawlTask {
                param,
                url: endpoint.clone(),
                method: "POST".to_string(),
                body: Some(body.clone()),
                source: "graphql-introspection".to_string(),
            });
        }
    }
    tasks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graphql_introspection_generates_inline_query_tasks() {
        let response: Value = serde_json::from_str(
            r#"{"data": {"__schema": {
            "queryType": {"name": "Query"},
            "types": [
                {"name": "Query", "kind": "OBJECT", "fields": [
                    {"name": "search",
                     "args": [{"name": "q", "defaultValue": null,
                               "type": {"kind": "SCALAR", "name": "String", "ofType": null}}],
                     "type": {"kind": "OBJECT", "name": "SearchResult", "ofType": null}},
                    {"name": "count",
                     "args": [{"name": "limit", "defaultValue": null,
                               "type": {"kind": "SCALAR", "name": "Int", "ofType": null}}],
                     "type": {"kind": "SCALAR", "name": "Int", "ofType": null}}
                ]},
                {"name": "SearchResult", "kind": "OBJECT", "fields": [
                    {"name": "id", "args": [],
                     "type": {"kind": "SCALAR", "name": "ID", "ofType": null}},
                    {"name": "title", "args": [],
                     "type": {"kind": "SCALAR", "name": "String", "ofType": null}}
                ]}
            ]
        }}}"#,
        )
        .unwrap();
        let endpoint = parse_url("http://127.0.0.1:18080/graphql").unwrap();
        let tasks = graphql_introspection_tasks(&response, &endpoint);
        // Only the string-carrying field becomes a task; Int-only is skipped.
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].param.name, "search.q");
        assert_eq!(tasks[0].param.value, "books");
        assert_eq!(tasks[0].source, "graphql-introspection");
        match &tasks[0].body {
            Some(BodyKind::GraphQL(envelope)) => {
                assert_eq!(
                    envelope["query"],
                    r#"query { search(q: "books") { id title } }"#
                );
            }
            _ => panic!("unexpected body"),
        }
        // Introspection disabled / error payload: no tasks, no panic.
        let denied: Value =
            serde_json::from_str(r#"{"errors": [{"message": "introspection disabled"}]}"#).unwrap();
        assert!(graphql_introspection_tasks(&denied, &endpoint).is_empty());
    }
}
