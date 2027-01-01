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
    let records = match reply.get_mut(field).map(Value::take) {
        Some(Value::Array(records)) => records,
        other => return Err(unexpected(call, field, "a list", other.as_ref())),
    };
    let mut page = paginate(request, records)?;
    if let Value::Object(mut fields) = reply {
        fields.remove(field);
        page.other = fields;
    }
    Ok(page)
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

    use super::local_page;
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

        let error = local_page("things.list", json!({"things": null}), "things", request)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("things.list needs a list in `things`, got null"),
            "{error}"
        );
    }
}
