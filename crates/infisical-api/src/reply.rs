//! Reading single fields of an Infisical reply that is otherwise passed on unchanged.

use serde_json::Value;

use crate::{ClientError, Page, PageRequest, ResourceError, resources::paginate};

/// Select one local page from the records a reply carries under `field`.
///
/// The records and every other field of the reply are passed on unchanged.
pub(crate) fn local_page(
    call: &str,
    mut reply: Value,
    field: &str,
    request: PageRequest,
) -> Result<Page<Value>, ResourceError> {
    let records = take_records(call, &mut reply, field)?;
    Ok(with_other_fields(paginate(request, records)?, reply))
}

/// Return the page Infisical selected, whose records the reply carries under `field`.
///
/// The records and every other field of the reply are passed on unchanged.
pub(crate) fn upstream_page(
    call: &str,
    mut reply: Value,
    field: &str,
    request: PageRequest,
) -> Result<Page<Value>, ResourceError> {
    let records = take_records(call, &mut reply, field)?;
    let total = reply.get("totalCount").and_then(Value::as_u64);
    Ok(with_other_fields(
        Page::new(request, records, total)?,
        reply,
    ))
}

/// Find, before a change, the record of a reply list whose `field` holds `expected`.
///
/// The error names the call, the list, the field and the value it needs.
pub(crate) fn listed<'a>(
    call: &str,
    reply: &'a Value,
    list: &str,
    field: &str,
    expected: &str,
) -> Result<&'a Value, ResourceError> {
    let records = reply.get(list);
    let records = records
        .and_then(Value::as_array)
        .ok_or_else(|| unexpected(call, list, "a list", records))?;
    records
        .iter()
        .find(|record| record.get(field).and_then(Value::as_str) == Some(expected))
        .ok_or_else(|| {
            ResourceError::Precondition(format!(
                "{call} needs a record with `{field}` {expected} in `{list}`, got {} other records",
                records.len()
            ))
        })
}

/// Check, before a change, that the field at the JSON pointer `field` holds `expected`.
pub(crate) fn require(
    call: &str,
    reply: &Value,
    field: &str,
    expected: &str,
) -> Result<(), ResourceError> {
    match reply.pointer(field) {
        Some(Value::String(got)) if got == expected => Ok(()),
        got => Err(ResourceError::Precondition(format!(
            "{call} needs {expected} in `{field}`, got {}",
            got.map_or_else(|| "nothing".to_owned(), Value::to_string)
        ))),
    }
}

/// Say whether a stored credential is set instead of returning it.
///
/// Used for credentials that no operation hands out; every other field is passed on
/// unchanged. `holder` is the JSON pointer of the object that carries `field`.
pub(crate) fn withhold_credential(mut reply: Value, holder: &str, field: &str) -> Value {
    if let Some(Value::Object(fields)) = reply.pointer_mut(holder)
        && let Some(stored) = fields.remove(field)
    {
        let configured = !stored.is_null() && stored != "";
        fields.insert(format!("{field}Configured"), configured.into());
    }
    reply
}

fn take_records(call: &str, reply: &mut Value, field: &str) -> Result<Vec<Value>, ResourceError> {
    match reply
        .as_object_mut()
        .and_then(|fields| fields.remove(field))
    {
        Some(Value::Array(records)) => Ok(records),
        other => Err(unexpected(call, field, "a list", other.as_ref())),
    }
}

fn with_other_fields(mut page: Page<Value>, reply: Value) -> Page<Value> {
    if let Value::Object(fields) = reply {
        page.other = fields;
    }
    page
}

fn unexpected(call: &str, field: &str, expected: &str, got: Option<&Value>) -> ResourceError {
    let got = match got {
        None => "nothing",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "a boolean",
        Some(Value::Number(_)) => "a number",
        Some(Value::String(_)) => "a text",
        Some(Value::Array(_)) => "a list",
        Some(Value::Object(_)) => "an object",
    };
    ClientError::InvalidResponse(format!("{call} needs {expected} in `{field}`, got {got}")).into()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{listed, local_page, require, upstream_page};
    use crate::PageRequest;

    #[test]
    fn records_and_unknown_fields_are_passed_on_unchanged() {
        let request = PageRequest::new(1, 1).unwrap();
        let reply = json!({"things": [{"id": 1}, {"id": 2, "new": [null]}], "etag": "a"});
        let page = local_page("things.list", reply, "things", request).unwrap();
        let page = serde_json::to_value(page).unwrap();
        assert_eq!(page["items"], json!([{"id": 2, "new": [null]}]));
        assert_eq!(page["total"], 2);
        assert_eq!(page["etag"], "a");

        let reply = json!({"things": [{"id": 2}], "totalCount": 3, "etag": "a"});
        let page = upstream_page("things.list", reply, "things", request).unwrap();
        let page = serde_json::to_value(page).unwrap();
        assert_eq!(page["items"], json!([{"id": 2}]));
        assert_eq!(page["total"], 3);
        assert_eq!(page["next"]["offset"], 2);
        assert_eq!(page["etag"], "a");

        let error = local_page("things.list", json!({"things": null}), "things", request)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("things.list needs a list in `things`, got null"),
            "{error}"
        );
    }

    #[test]
    fn a_failed_precondition_names_what_was_needed_and_found() {
        let reply = json!({"things": [{"id": "one"}]});
        assert_eq!(
            listed("things.delete", &reply, "things", "id", "one").unwrap(),
            &json!({"id": "one"})
        );
        assert_eq!(
            listed("things.delete", &reply, "things", "id", "two")
                .unwrap_err()
                .to_string(),
            "things.delete needs a record with `id` two in `things`, got 1 other records"
        );
        require("things.delete", &reply, "/things/0/id", "one").unwrap();
        assert_eq!(
            require("things.delete", &reply, "/things/0/id", "two")
                .unwrap_err()
                .to_string(),
            "things.delete needs two in `/things/0/id`, got \"one\""
        );
    }
}
