//! GraphQL document handling: envelopes, variables and inline arguments.

use crate::prelude::*;

pub(crate) fn is_graphql_envelope(body: &Value) -> bool {
    let Some(obj) = body.as_object() else {
        return false;
    };
    let query_ok = obj
        .get("query")
        .and_then(|q| q.as_str())
        .map(|q| q.contains('{'))
        .unwrap_or(false);
    let variables_ok = obj.get("variables").map(|v| v.is_object()).unwrap_or(true);
    query_ok && variables_ok
}

pub(crate) fn build_graphql_envelope(
    query: &str,
    variables_s: Option<&str>,
    operation_name: Option<&str>,
) -> Result<Value, String> {
    if !query.contains('{') {
        return Err("--graphql-query must contain a selection set like { search { id } }".into());
    }
    let variables: Value = match variables_s {
        Some(s) => {
            serde_json::from_str(s).map_err(|e| format!("invalid --graphql-variables: {e}"))?
        }
        None => Value::Object(serde_json::Map::new()),
    };
    if !variables.is_object() {
        return Err("--graphql-variables must be a JSON object".into());
    }
    let mut envelope = serde_json::Map::new();
    envelope.insert("query".to_string(), Value::String(query.to_string()));
    envelope.insert("variables".to_string(), variables);
    if let Some(name) = operation_name {
        envelope.insert("operationName".to_string(), Value::String(name.to_string()));
    }
    Ok(Value::Object(envelope))
}

/// Decode a GraphQL string literal starting at `start` (a quote or a
/// block-string delimiter). Returns (decoded value, end byte index).
pub(crate) fn parse_graphql_string(query: &str, start: usize) -> Option<(String, usize)> {
    let bytes = query.as_bytes();
    if query[start..].starts_with("\"\"\"") {
        let content_start = start + 3;
        let end = query[content_start..].find("\"\"\"")? + content_start;
        return Some((query[content_start..end].trim().to_string(), end + 3));
    }
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                let esc = *bytes.get(i + 1)?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = query.get(i + 2..i + 6)?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        i += 4;
                    }
                    _ => return None,
                }
                i += 2;
            }
            _ => {
                let ch_len = query[i..].chars().next()?.len_utf8();
                out.push_str(&query[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    None
}

pub(crate) fn skip_graphql_space(query: &str, mut i: usize) -> usize {
    let bytes = query.as_bytes();
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b',') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        return i;
    }
}

pub(crate) fn parse_graphql_name(query: &str, start: usize) -> Option<(String, usize)> {
    let bytes = query.as_bytes();
    if start >= bytes.len() || !(bytes[start].is_ascii_alphabetic() || bytes[start] == b'_') {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    Some((query[start..i].to_string(), i))
}

/// Skip a balanced (...) block starting at the opening parenthesis,
/// honoring string literals. Returns the index just past ')'.
pub(crate) fn skip_graphql_parens(query: &str, start: usize) -> usize {
    let bytes = query.as_bytes();
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                if let Some((_, end)) = parse_graphql_string(query, i) {
                    i = end;
                    continue;
                }
                return bytes.len();
            }
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    i
}

/// Parse one argument value, collecting inline string literals under
/// `path` (field.arg[.nested...]). Variables, numbers, booleans and
/// enums are skipped: only string arguments can carry a SQL payload
/// without breaking GraphQL typing. Returns the next index.
pub(crate) fn parse_graphql_value(
    query: &str,
    start: usize,
    path: &str,
    leaf: &str,
    out: &mut Vec<TargetParam>,
) -> usize {
    let i = skip_graphql_space(query, start);
    let bytes = query.as_bytes();
    if i >= bytes.len() || out.len() >= 50 {
        return i;
    }
    match bytes[i] {
        b'"' => match parse_graphql_string(query, i) {
            Some((value, end)) => {
                out.push(TargetParam {
                    name: path.to_string(),
                    leaf: leaf.to_string(),
                    value,
                    location: Location::GraphQLInline(i, end),
                });
                end
            }
            None => bytes.len(),
        },
        b'{' => {
            let mut j = i + 1;
            loop {
                j = skip_graphql_space(query, j);
                if j >= bytes.len() {
                    return j;
                }
                if bytes[j] == b'}' {
                    return j + 1;
                }
                let Some((key, after_key)) = parse_graphql_name(query, j) else {
                    return j + 1;
                };
                let colon = skip_graphql_space(query, after_key);
                if bytes.get(colon) != Some(&b':') {
                    return colon;
                }
                j = parse_graphql_value(query, colon + 1, &format!("{path}.{key}"), &key, out);
            }
        }
        b'[' => {
            let mut j = i + 1;
            let mut idx = 0usize;
            loop {
                j = skip_graphql_space(query, j);
                if j >= bytes.len() {
                    return j;
                }
                if bytes[j] == b']' {
                    return j + 1;
                }
                j = parse_graphql_value(query, j, &format!("{path}[{idx}]"), leaf, out);
                idx += 1;
            }
        }
        b'$' => {
            // Variable reference: probed through `variables`, not inline.
            match parse_graphql_name(query, i + 1) {
                Some((_, end)) => end,
                None => i + 1,
            }
        }
        _ => {
            // Number / boolean / enum / null literal: skip the token.
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || matches!(bytes[j], b'_' | b'-' | b'+' | b'.'))
            {
                j += 1;
            }
            if j == i {
                i + 1
            } else {
                j
            }
        }
    }
}

/// Inline string arguments in a GraphQL document, as target params whose
/// location is the literal's byte span. Operation variable definitions
/// and directive arguments are not field arguments and are skipped.
pub(crate) fn graphql_inline_params(query: &str) -> Vec<TargetParam> {
    let bytes = query.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 50 {
        match bytes[i] {
            b'"' => {
                i = parse_graphql_string(query, i)
                    .map(|(_, end)| end)
                    .unwrap_or(bytes.len());
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'@' => {
                // Directive: skip its name and argument block.
                let after = parse_graphql_name(query, i + 1)
                    .map(|(_, end)| end)
                    .unwrap_or(i + 1);
                let next = skip_graphql_space(query, after);
                i = if bytes.get(next) == Some(&b'(') {
                    skip_graphql_parens(query, next)
                } else {
                    after
                };
            }
            _ if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' => {
                let Some((name, after_name)) = parse_graphql_name(query, i) else {
                    i += 1;
                    continue;
                };
                if matches!(name.as_str(), "query" | "mutation" | "subscription") {
                    // Skip the operation name and variable definitions;
                    // default values there are not field arguments.
                    let mut next = skip_graphql_space(query, after_name);
                    if let Some((_, end)) = parse_graphql_name(query, next) {
                        next = skip_graphql_space(query, end);
                    }
                    i = if bytes.get(next) == Some(&b'(') {
                        skip_graphql_parens(query, next)
                    } else {
                        after_name
                    };
                    continue;
                }
                let next = skip_graphql_space(query, after_name);
                if bytes.get(next) != Some(&b'(') {
                    i = after_name;
                    continue;
                }
                // Field argument list: name: value pairs.
                let mut j = next + 1;
                loop {
                    j = skip_graphql_space(query, j);
                    if j >= bytes.len() {
                        break;
                    }
                    if bytes[j] == b')' {
                        j += 1;
                        break;
                    }
                    let Some((arg, after_arg)) = parse_graphql_name(query, j) else {
                        j += 1;
                        continue;
                    };
                    let colon = skip_graphql_space(query, after_arg);
                    if bytes.get(colon) != Some(&b':') {
                        j = colon;
                        continue;
                    }
                    j = parse_graphql_value(
                        query,
                        colon + 1,
                        &format!("{name}.{arg}"),
                        &arg,
                        &mut out,
                    );
                }
                i = j;
            }
            _ => i += 1,
        }
    }
    out
}

/// Replace an inline string literal in a GraphQL document with a probe
/// value, re-encoded as a JSON string literal (valid GraphQL syntax).
pub(crate) fn replace_graphql_inline(query: &str, start: usize, end: usize, value: &str) -> String {
    let encoded = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());
    format!("{}{}{}", &query[..start], encoded, &query[end..])
}

/// Scalar fields under `variables` (paths like variables.filter.q) plus
/// inline string arguments in the query document (search.q).
pub(crate) fn graphql_target_params(body: &Value) -> Vec<TargetParam> {
    let mut out: Vec<TargetParam> = json_target_params(body)
        .into_iter()
        .filter(|p| {
            matches!(&p.location, Location::Json(path)
            if matches!(path.first(), Some(PathSeg::Key(k)) if k == "variables"))
        })
        .collect();
    if let Some(query) = body.get("query").and_then(|q| q.as_str()) {
        out.extend(graphql_inline_params(query));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graphql_envelope_and_variable_params() {
        let envelope = build_graphql_envelope(
            "query($q:String,$sort:String){search(q:$q,sort:$sort){id}}",
            Some(r#"{"q":"books","filter":{"sort":"createdAt"}}"#),
            Some("Search"),
        )
        .unwrap();
        assert!(is_graphql_envelope(&envelope));
        assert_eq!(envelope["operationName"], "Search");
        let params = graphql_target_params(&envelope);
        assert_eq!(params.len(), 2);
        assert!(params
            .iter()
            .any(|p| p.name == "variables.q" && p.leaf == "q"));
        assert!(params
            .iter()
            .any(|p| p.name == "variables.filter.sort" && p.leaf == "sort"));
        assert!(!params
            .iter()
            .any(|p| p.leaf == "query" || p.leaf == "operationName"));
        assert!(build_graphql_envelope("search", None, None).is_err());
        assert!(build_graphql_envelope("{search{id}}", Some("[1]"), None).is_err());
        // A plain JSON body with a query field is not a GraphQL envelope.
        let plain: Value = serde_json::from_str(r#"{"query":"books"}"#).unwrap();
        assert!(!is_graphql_envelope(&plain));
    }

    #[test]
    fn graphql_inline_args_are_parsed_and_replaced() {
        let query = r#"query Search($q: String = "ignored") {
            search(q: "books", filter: { sort: "createdAt" }, ids: ["a", "b"]) { id }
            invoices(sort: $sort) { id }
            safe(q: "x") @include(if: true) { value }
        }"#;
        let params = graphql_inline_params(query);
        let names: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "search.q",
                "search.filter.sort",
                "search.ids[0]",
                "search.ids[1]",
                "safe.q"
            ]
        );
        assert_eq!(params[0].value, "books");
        assert_eq!(params[0].leaf, "q");
        // Variable defaults and directive args are not field arguments.
        assert!(!params.iter().any(|p| p.value == "ignored"));
        let Location::GraphQLInline(start, end) = params[0].location else {
            panic!("unexpected location");
        };
        let mutated = replace_graphql_inline(query, start, end, "books' AND '1'='2");
        assert!(mutated.contains(r#"search(q: "books' AND '1'='2""#));
        // Envelope without variables still exposes inline params.
        let envelope: Value =
            serde_json::from_str(r#"{"query":"{ search(q: \"books\") { id } }"}"#).unwrap();
        assert!(is_graphql_envelope(&envelope));
        let params = graphql_target_params(&envelope);
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].name, "search.q");
    }
}
