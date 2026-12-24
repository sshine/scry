use crate::error::{CliError, CliResult};
use serde_json::Value;

const GO_TIME_MARKER_KEY: &str = "__scry_go_time__";

/// Render the subset of Go templates supported by `skopeo inspect --format`.
///
/// Supported forms:
/// - `{{.Field}}` / `{{ .Field }}` (nested fields with dots)
/// - `{{json .}}`, `{{json .Field}}`
/// - `{{join .Field ","}}`, `{{split .Field ","}}`, `{{lower .Field}}`,
///   `{{upper .Field}}`, `{{title .Field}}`, `{{pad .Field 1 2}}`,
///   `{{truncate .Field 10}}`
/// - `{{if .Field}}...{{end}}`, `{{if not .Field}}...{{end}}`
/// - `{{range .Field}}...{{end}}` with `{{.}}`
///
/// This intentionally stays dependency-free; it covers the templates shown in
/// skopeo's documentation and system tests.
pub fn render(format: &str, data: &Value) -> CliResult<String> {
    let data = wrap_go_time_fields(data);
    let mut out = String::new();
    let mut format = format.replace("\\t", "\t").replace("\\n", "\n");
    if !format.ends_with('\n') {
        format.push('\n');
    }
    let mut ctx = RenderContext {
        root: &data,
        current: &data,
    };
    render_segment(&format, &mut ctx, &mut out, &[])?;
    Ok(out)
}

struct RenderContext<'a> {
    root: &'a Value,
    current: &'a Value,
}

struct ParsedGoTime {
    rfc3339: String,
    go_string: String,
}

fn parse_go_time(input: &str) -> Option<ParsedGoTime> {
    let (date, rest) = input.split_once('T')?;
    if date.len() != 10
        || !date.bytes().enumerate().all(|(index, byte)| {
            if index == 4 || index == 7 {
                byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
    {
        return None;
    }

    let (clock, zone) = if let Some(clock) = rest.strip_suffix('Z') {
        (clock, "Z")
    } else {
        let zone_start = rest.rfind(['+', '-'])?;
        (&rest[..zone_start], &rest[zone_start..])
    };

    let (whole_clock, fraction) = match clock.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (clock, None),
    };
    if whole_clock.len() != 8
        || !whole_clock.bytes().enumerate().all(|(index, byte)| {
            if index == 2 || index == 5 {
                byte == b':'
            } else {
                byte.is_ascii_digit()
            }
        })
    {
        return None;
    }

    let time = match fraction {
        Some(fraction) => {
            if fraction.is_empty() || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let trimmed = fraction.trim_end_matches('0');
            if trimmed.is_empty() {
                whole_clock.to_string()
            } else {
                format!("{whole_clock}.{trimmed}")
            }
        }
        None => whole_clock.to_string(),
    };

    let (offset, zone_name) = if zone == "Z" {
        ("+0000".to_string(), "UTC".to_string())
    } else {
        let bytes = zone.as_bytes();
        if bytes.len() != 6
            || !matches!(bytes[0], b'+' | b'-')
            || bytes[3] != b':'
            || !bytes[1..3].iter().all(|byte| byte.is_ascii_digit())
            || !bytes[4..6].iter().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let offset = format!("{}{}", &zone[..3], &zone[4..6]);
        (offset.clone(), offset)
    };

    Some(ParsedGoTime {
        rfc3339: format!("{date}T{time}{zone}"),
        go_string: format!("{date} {time} {offset} {zone_name}"),
    })
}

fn go_time_marker(rfc3339: &str) -> Option<Value> {
    let parsed = parse_go_time(rfc3339)?;
    let mut marker = serde_json::Map::new();
    marker.insert(
        GO_TIME_MARKER_KEY.to_string(),
        Value::String(parsed.rfc3339),
    );
    Some(Value::Object(marker))
}

fn go_time_marker_value(value: &Value) -> Option<&str> {
    let obj = value.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    obj.get(GO_TIME_MARKER_KEY)?.as_str()
}

fn go_time_display(value: &Value) -> Option<String> {
    let time = go_time_marker_value(value)?;
    Some(
        parse_go_time(time)
            .map(|parsed| parsed.go_string)
            .unwrap_or_else(|| time.to_string()),
    )
}

fn wrap_go_time_fields(data: &Value) -> Value {
    let Some(obj) = data.as_object() else {
        return data.clone();
    };
    let mut out = obj.clone();
    if let Some(created) = obj.get("Created").and_then(Value::as_str)
        && let Some(marker) = go_time_marker(created)
    {
        out.insert("Created".to_string(), marker);
    }
    if let Some(history) = obj.get("History").and_then(Value::as_array) {
        let wrapped = history
            .iter()
            .map(|entry| {
                let Some(entry_obj) = entry.as_object() else {
                    return entry.clone();
                };
                let Some(created) = entry_obj.get("Created").and_then(Value::as_str) else {
                    return entry.clone();
                };
                let Some(marker) = go_time_marker(created) else {
                    return entry.clone();
                };
                let mut item = entry_obj.clone();
                item.insert("Created".to_string(), marker);
                Value::Object(item)
            })
            .collect();
        out.insert("History".to_string(), Value::Array(wrapped));
    }
    Value::Object(out)
}

fn unwrap_go_times(value: &Value) -> Value {
    if let Some(time) = go_time_marker_value(value) {
        return Value::String(time.to_string());
    }
    match value {
        Value::Array(items) => Value::Array(items.iter().map(unwrap_go_times).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| (key.clone(), unwrap_go_times(value)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn render_segment(
    input: &str,
    ctx: &mut RenderContext<'_>,
    out: &mut String,
    stops: &[&str],
) -> CliResult<()> {
    let mut rest = input;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            return Err(CliError::new("template: unclosed action"));
        };
        let action = after_open[..close].trim();
        rest = &after_open[close + 2..];

        if let Some(stop) = stops.iter().find(|s| action == **s) {
            let _ = stop;
            return Ok(());
        }

        if action == "end" {
            return Ok(());
        }

        if let Some(cond) = action.strip_prefix("if ") {
            let cond = cond.trim();
            let block = extract_block(rest, "if")?;
            let truthy = eval_condition(cond, ctx)?;
            if truthy {
                render_segment(block.body, ctx, out, &["end"])?;
            } else if let Some(alternative) = block.alternative {
                render_segment(alternative, ctx, out, &["end"])?;
            }
            rest = block.rest;
            continue;
        }

        if let Some(expr) = action.strip_prefix("range ") {
            let expr = expr.trim();
            let block = extract_block(rest, "range")?;
            let value = eval_expr(expr, ctx)?;
            match value {
                Value::Array(items) => {
                    for item in items {
                        let mut child = RenderContext {
                            root: ctx.root,
                            current: &item,
                        };
                        render_segment(block.body, &mut child, out, &["end"])?;
                    }
                }
                Value::Object(map) => {
                    for (_k, item) in map {
                        let mut child = RenderContext {
                            root: ctx.root,
                            current: &item,
                        };
                        render_segment(block.body, &mut child, out, &["end"])?;
                    }
                }
                Value::Null => {}
                other => {
                    let mut child = RenderContext {
                        root: ctx.root,
                        current: &other,
                    };
                    render_segment(block.body, &mut child, out, &["end"])?;
                }
            }
            rest = block.rest;
            continue;
        }

        render_action(action, ctx, out)?;
    }
    out.push_str(rest);
    Ok(())
}

struct TemplateBlock<'a> {
    body: &'a str,
    alternative: Option<&'a str>,
    rest: &'a str,
}

fn extract_block<'a>(input: &'a str, kind: &str) -> CliResult<TemplateBlock<'a>> {
    let mut depth = 1usize;
    let mut search = input;
    let mut offset = 0usize;
    let mut else_span: Option<(usize, usize)> = None;
    while let Some(pos) = search.find("{{") {
        let after = &search[pos + 2..];
        let Some(close) = after.find("}}") else {
            return Err(CliError::new("template: unclosed action"));
        };
        let action = after[..close].trim();
        let action_start = offset + pos;
        let action_end = action_start + 2 + close + 2;
        if action.starts_with("if ") || action.starts_with("range ") || action.starts_with("with ")
        {
            depth += 1;
        } else if action == "else" {
            if depth == 1 && kind == "if" {
                if else_span.is_some() {
                    return Err(CliError::new("template: multiple else clauses"));
                }
                else_span = Some((action_start, action_end));
            } else if depth == 1 {
                return Err(CliError::new(format!(
                    "template: unexpected else in {kind}"
                )));
            }
        } else if action == "end" {
            depth -= 1;
            if depth == 0 {
                if let Some((else_start, after_else)) = else_span {
                    return Ok(TemplateBlock {
                        body: &input[..else_start],
                        alternative: Some(&input[after_else..action_start]),
                        rest: &input[action_end..],
                    });
                }
                return Ok(TemplateBlock {
                    body: &input[..action_start],
                    alternative: None,
                    rest: &input[action_end..],
                });
            }
        }
        offset = action_end;
        search = &input[offset..];
    }
    Err(CliError::new(format!(
        "template: unexpected EOF, expecting {kind} end"
    )))
}

fn render_action(action: &str, ctx: &RenderContext<'_>, out: &mut String) -> CliResult<()> {
    if action.is_empty() {
        return Ok(());
    }
    let value = eval_expr(action, ctx)?;
    out.push_str(&go_sprint(&value));
    Ok(())
}

/// Approximates Go's `fmt.Sprint` formatting used by `text/template` for
/// non-string values (slices print as `[a b]`, maps as `map[k:v]`).
fn go_sprint(value: &Value) -> String {
    if let Some(time) = go_time_display(value) {
        return time;
    }
    match value {
        Value::String(s) => s.clone(),
        Value::Null => "<nil>".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(go_sprint).collect();
            format!("[{}]", parts.join(" "))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{k}:{}", go_sprint(&map[k])))
                .collect();
            format!("map[{}]", parts.join(" "))
        }
    }
}

fn eval_condition(cond: &str, ctx: &RenderContext<'_>) -> CliResult<bool> {
    let cond = cond.trim();
    if let Some(rest) = cond.strip_prefix("not ") {
        return Ok(!eval_condition(rest, ctx)?);
    }
    if let Some(rest) = cond.strip_prefix("eq ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() == 2 {
            let a = eval_expr(parts[0], ctx)?;
            let b = eval_expr(parts[1], ctx)?;
            return Ok(a == b);
        }
    }
    let value = eval_expr(cond, ctx)?;
    if let Some(time) = go_time_marker_value(&value) {
        return Ok(!time.is_empty());
    }
    Ok(match value {
        Value::Null => false,
        Value::Bool(b) => b,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    })
}

fn eval_expr(expr: &str, ctx: &RenderContext<'_>) -> CliResult<Value> {
    let expr = expr.trim();
    if expr == "." {
        return Ok(ctx.current.clone());
    }
    if let Some(rest) = expr.strip_prefix('.') {
        if rest.is_empty() {
            return Ok(ctx.current.clone());
        }
        let current = lookup_path(ctx.current, rest);
        if current.is_some() {
            return Ok(current.unwrap_or(Value::Null));
        }
        if let Some(v) = lookup_path(ctx.root, rest) {
            return Ok(v);
        }
        return Err(CliError::new(format!(
            "template: can't evaluate field {rest} in type interface {{}}"
        )));
    }
    if (expr.starts_with('"') && expr.ends_with('"'))
        || (expr.starts_with('\'') && expr.ends_with('\''))
    {
        return Ok(Value::String(expr[1..expr.len() - 1].to_string()));
    }
    if expr == "true" {
        return Ok(Value::Bool(true));
    }
    if expr == "false" {
        return Ok(Value::Bool(false));
    }
    if let Ok(n) = expr.parse::<i64>() {
        return Ok(Value::from(n));
    }
    // Split function call: `name arg arg ...`
    let mut parts = split_template_args(expr);
    if parts.is_empty() {
        return Ok(Value::Null);
    }
    let func = parts.remove(0);
    let args: Vec<Value> = parts
        .iter()
        .map(|p| eval_expr(p, ctx))
        .collect::<CliResult<Vec<_>>>()?;
    match func.as_str() {
        "json" => {
            let v = args.first().map(unwrap_go_times).unwrap_or(Value::Null);
            let mut s =
                serde_json::to_string(&v).map_err(|e| CliError::new(format!("template: {e}")))?;
            // Go's json encoder escapes <, > and & by default, but report.json
            // disables HTML escaping.
            s = s
                .replace("\\u003c", "<")
                .replace("\\u003e", ">")
                .replace("\\u0026", "&");
            Ok(Value::String(s))
        }
        "join" => {
            let v = args.first().cloned().unwrap_or(Value::Null);
            let sep = args
                .get(1)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let joined = match v {
                Value::Array(items) => items
                    .iter()
                    .map(|item| {
                        if go_time_marker_value(item).is_some() {
                            value_to_string(item)
                        } else {
                            match item {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            }
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(&sep),
                Value::Null => String::new(),
                other => other.to_string(),
            };
            Ok(Value::String(joined))
        }
        "split" => {
            let s = args
                .first()
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let sep = args
                .get(1)
                .and_then(Value::as_str)
                .unwrap_or(" ")
                .to_string();
            Ok(Value::Array(
                s.split(&sep)
                    .map(|part| Value::String(part.to_string()))
                    .collect(),
            ))
        }
        "lower" => Ok(Value::String(
            args.first()
                .map(value_to_string)
                .unwrap_or_default()
                .to_lowercase(),
        )),
        "upper" => Ok(Value::String(
            args.first()
                .map(value_to_string)
                .unwrap_or_default()
                .to_uppercase(),
        )),
        "title" => {
            let s = args.first().map(value_to_string).unwrap_or_default();
            let mut chars = s.chars();
            let out = match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            };
            Ok(Value::String(out))
        }
        "pad" => {
            let s = args.first().map(value_to_string).unwrap_or_default();
            let pre = args.get(1).and_then(Value::as_i64).unwrap_or(0);
            let post = args.get(2).and_then(Value::as_i64).unwrap_or(0);
            if s.is_empty() {
                Ok(Value::String(String::new()))
            } else {
                Ok(Value::String(format!(
                    "{}{}{}",
                    " ".repeat(pre.max(0) as usize),
                    s,
                    " ".repeat(post.max(0) as usize)
                )))
            }
        }
        "truncate" => {
            let s = args.first().map(value_to_string).unwrap_or_default();
            let len = args.get(1).and_then(Value::as_i64).unwrap_or(0).max(0) as usize;
            Ok(Value::String(s.chars().take(len).collect()))
        }
        "printf" => {
            let fmt = args.first().map(value_to_string).unwrap_or_default();
            let rest = &args[1..];
            Ok(Value::String(simple_printf(&fmt, rest)))
        }
        "len" => {
            let v = args.first().cloned().unwrap_or(Value::Null);
            let n = match v {
                Value::Array(a) => a.len(),
                Value::Object(o) => o.len(),
                Value::String(s) => s.len(),
                _ => 0,
            };
            Ok(Value::from(n as i64))
        }
        "index" => {
            let base = args.first().cloned().unwrap_or(Value::Null);
            let key = args.get(1).cloned().unwrap_or(Value::Null);
            let value = match (base, key) {
                (Value::Array(a), Value::Number(n)) => n
                    .as_u64()
                    .and_then(|i| a.get(i as usize).cloned())
                    .unwrap_or(Value::Null),
                (Value::Object(o), Value::String(k)) => o.get(&k).cloned().unwrap_or(Value::Null),
                _ => Value::Null,
            };
            Ok(value)
        }
        _ => Err(CliError::new(format!(
            "template: function \"{func}\" not defined"
        ))),
    }
}

fn value_to_string(v: &Value) -> String {
    if let Some(time) = go_time_display(v) {
        return time;
    }
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn split_template_args(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match quote {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    current.push(ch);
                } else if ch.is_whitespace() {
                    if !current.is_empty() {
                        out.push(std::mem::take(&mut current));
                    }
                } else {
                    current.push(ch);
                }
            }
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn lookup_path(value: &Value, path: &str) -> Option<Value> {
    let mut current = value;
    for part in path.split('.') {
        if part.is_empty() {
            continue;
        }
        current = match current {
            Value::Object(map) => map.get(part)?,
            Value::Array(arr) => arr.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current.clone())
}

fn simple_printf(fmt: &str, args: &[Value]) -> String {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    let mut arg_idx = 0;
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            out.push('%');
            continue;
        }
        let mut spec = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_ascii_alphabetic() {
                spec.push_chars(&mut chars);
                break;
            }
            spec.push(chars.next().unwrap_or_default());
        }
        let arg = args.get(arg_idx).cloned().unwrap_or(Value::Null);
        arg_idx += 1;
        let kind = spec.chars().last().unwrap_or('v');
        match kind {
            'q' => out.push_str(&format!("\"{}\"", value_to_string(&arg))),
            'd' => out.push_str(
                &arg.as_i64()
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| value_to_string(&arg)),
            ),
            _ => out.push_str(&value_to_string(&arg)),
        }
    }
    out
}

trait PushChars {
    fn push_chars(&mut self, chars: &mut std::iter::Peekable<std::str::Chars<'_>>);
}

impl PushChars for String {
    fn push_chars(&mut self, chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
        if let Some(c) = chars.next() {
            self.push(c);
        }
    }
}
