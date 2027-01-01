//! Corrections that name the wrong argument and say what was wrong with it.

use rmcp::ErrorData;
use serde_json::{Map, Value, json};
use serde_path_to_error::{Error, Segment};

pub(crate) fn correction(
    error: &Error<serde_json::Error>,
    schema: &Value,
    fallback: &str,
) -> ErrorData {
    let mut path = String::from("/arguments");
    let mut current = Some(schema);
    for segment in error.path() {
        let name = match segment {
            Segment::Map { key } => key.clone(),
            Segment::Enum { variant } => variant.clone(),
            Segment::Seq { index } => index.to_string(),
            Segment::Unknown => break,
        };
        current = current.and_then(|parent| match segment {
            Segment::Seq { .. } => resolve(parent, schema, 0)?.get("items"),
            _ => property(parent, schema, &name, 0),
        });
        push(&mut path, &name);
    }

    let message = error.inner().to_string();
    let named = |prefix: &str| {
        message
            .strip_prefix(prefix)
            .and_then(|rest| rest.split('`').next())
    };
    if let Some(name) = named("missing field `") {
        push(&mut path, name);
        return invalid(format!("Missing required property {}.", json!(name)), &path);
    }
    if let Some(name) = named("unknown field `")
        && !path.ends_with(&format!("/{}", escaped(name)))
    {
        push(&mut path, name);
    }
    let constraints = current.map_or_else(
        || "see the operation's inputSchema".to_owned(),
        |current| constraints(current, schema),
    );
    invalid(
        format!("{fallback}. {path}: {message}. Declared constraints: {constraints}"),
        &path,
    )
}

/// Name every argument that breaks the published schema.
pub(crate) fn schema_violations(validator: &jsonschema::Validator, arguments: &Value) -> ErrorData {
    let mut first = None;
    let problems = validator
        .iter_errors(arguments)
        .map(|error| {
            let path = format!("/arguments{}", error.instance_path());
            let problem = format!("{path}: {error}");
            first.get_or_insert(path);
            problem
        })
        .collect::<Vec<_>>();
    invalid(
        format!(
            "Arguments do not match the operation schema. {}",
            problems.join("; ")
        ),
        first.as_deref().unwrap_or("/arguments"),
    )
}

fn invalid(message: String, path: &str) -> ErrorData {
    ErrorData::invalid_params(message, Some(json!({"argumentFieldPath": path})))
}

fn escaped(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

fn push(path: &mut String, name: &str) {
    path.push('/');
    path.push_str(&escaped(name));
}

fn resolve<'a>(schema: &'a Value, root: &'a Value, depth: usize) -> Option<&'a Value> {
    if depth >= 32 {
        return None;
    }
    match schema.get("$ref").and_then(Value::as_str) {
        Some(reference) => root
            .pointer(reference.strip_prefix('#')?)
            .and_then(|target| resolve(target, root, depth + 1)),
        None => Some(schema),
    }
}

fn property<'a>(schema: &'a Value, root: &'a Value, name: &str, depth: usize) -> Option<&'a Value> {
    if depth >= 32 {
        return None;
    }
    let schema = resolve(schema, root, depth)?;
    if let Some(child) = schema
        .get("properties")
        .and_then(|properties| properties.get(name))
    {
        return Some(child);
    }
    ["allOf", "anyOf", "oneOf"].into_iter().find_map(|keyword| {
        schema
            .get(keyword)
            .and_then(Value::as_array)
            .and_then(|branches| {
                branches
                    .iter()
                    .find_map(|branch| property(branch, root, name, depth + 1))
            })
    })
}

/// What the schema says about a value, with references and alternatives resolved.
fn constraints(schema: &Value, root: &Value) -> String {
    let selected = constraint_projection(schema, root);
    if selected.as_object().is_none_or(Map::is_empty) {
        return "see the operation's inputSchema".into();
    }
    selected.to_string()
}

fn constraint_projection(schema: &Value, root: &Value) -> Value {
    let Some(schema) = resolve(schema, root, 0) else {
        return schema.clone();
    };
    let mut selected = Map::new();
    for key in [
        "type",
        "const",
        "enum",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "pattern",
        "required",
    ] {
        if let Some(value) = schema.get(key) {
            selected.insert(key.into(), value.clone());
        }
    }
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        selected.insert(
            "acceptedProperties".into(),
            json!(properties.keys().collect::<Vec<_>>()),
        );
    }
    for keyword in ["allOf", "anyOf", "oneOf"] {
        if let Some(branches) = schema.get(keyword).and_then(Value::as_array) {
            selected.insert(
                keyword.into(),
                branches
                    .iter()
                    .map(|branch| constraint_projection(branch, root))
                    .collect(),
            );
        }
    }
    Value::Object(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use schemars::{JsonSchema, schema_for};
    use serde::Deserialize;

    #[derive(Deserialize, JsonSchema)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Input {
        #[allow(dead_code)]
        project_id: String,
        #[allow(dead_code)]
        #[schemars(range(min = 1))]
        limit: usize,
    }

    fn error(arguments: Value) -> ErrorData {
        let error = serde_path_to_error::deserialize::<_, Input>(arguments)
            .err()
            .unwrap();
        correction(
            &error,
            &serde_json::to_value(schema_for!(Input)).unwrap(),
            "Invalid arguments",
        )
    }

    #[test]
    fn missing_field_names_the_declared_correction() {
        let error = error(json!({"limit": 1}));
        assert_eq!(error.message, "Missing required property \"projectId\".");
        assert_eq!(
            error.data.unwrap()["argumentFieldPath"],
            "/arguments/projectId"
        );
    }

    #[test]
    fn wrong_and_unknown_arguments_are_named_with_the_reason() {
        let wrong = error(json!({"projectId":"fixture", "limit":"many"}));
        assert!(wrong.message.contains("many"), "{}", wrong.message);
        assert!(wrong.message.contains("minimum"), "{}", wrong.message);
        assert_eq!(wrong.data.unwrap()["argumentFieldPath"], "/arguments/limit");
        let unknown = error(json!({"projectId":"fixture", "limit":1, "confirm":true}));
        assert!(unknown.message.contains("unknown field `confirm`"));
        assert_eq!(
            unknown.data.unwrap()["argumentFieldPath"],
            "/arguments/confirm"
        );
    }

    #[test]
    fn nested_references_and_array_indices_identify_declared_fields() {
        #[derive(Deserialize, JsonSchema)]
        struct Batch {
            #[allow(dead_code)]
            entries: Vec<Input>,
        }
        let arguments = json!({"entries":[{"projectId":"fixture", "limit":"many"}]});
        let error = serde_path_to_error::deserialize::<_, Batch>(arguments)
            .err()
            .unwrap();
        let error = correction(
            &error,
            &serde_json::to_value(schema_for!(Batch)).unwrap(),
            "Invalid batch",
        );
        assert_eq!(
            error.data.unwrap()["argumentFieldPath"],
            "/arguments/entries/0/limit"
        );
    }

    #[test]
    fn dynamic_map_keys_are_named() {
        #[derive(Deserialize, JsonSchema)]
        struct Dynamic {
            #[allow(dead_code)]
            entries: std::collections::BTreeMap<String, usize>,
        }
        let arguments = json!({"entries":{"first":"many"}});
        let error = serde_path_to_error::deserialize::<_, Dynamic>(arguments)
            .err()
            .unwrap();
        let error = correction(
            &error,
            &serde_json::to_value(schema_for!(Dynamic)).unwrap(),
            "Invalid map",
        );
        assert_eq!(
            error.data.unwrap()["argumentFieldPath"],
            "/arguments/entries/first"
        );
    }

    #[test]
    fn alternatives_explain_nullable_types_and_enum_choices() {
        let schema = json!({"anyOf":[
            {"allOf":[{"type":"string"},{"enum":["shared","personal"]}]},
            {"type":"null"}
        ]});
        let hint = constraints(&schema, &schema);
        for expected in ["string", "null", "shared", "personal"] {
            assert!(hint.contains(expected), "missing {expected}: {hint}");
        }
    }

    #[test]
    fn every_alternative_and_choice_is_named() {
        let schema = json!({"oneOf":vec![json!({"type":"integer","minimum":1}); 20]});
        assert_eq!(constraints(&schema, &schema).matches("minimum").count(), 20);
        let choice = "a".repeat(2048);
        let schema = json!({"enum":[choice]});
        assert!(constraints(&schema, &schema).contains(&choice));
    }
}
