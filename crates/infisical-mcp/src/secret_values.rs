//! Secret values in Infisical replies, which only the audited reveal hands out.

use serde_json::Value;

/// What Infisical sends instead of a value it hides from this machine identity.
const HIDDEN_BY_INFISICAL: &str = "<hidden-by-infisical>";

/// Put the name of the audited reveal in place of every secret value.
///
/// Every other field stays as Infisical sent it, and so does a value that
/// Infisical left out or hid by itself.
pub(crate) fn name_the_reveal(reply: &mut Value) {
    take(reply, Some(crate::tools::SECRET_REVEAL_TOOL));
}

/// Remove every secret value from a reply whose values are delivered as a file.
///
/// Returns whether there was a value to remove.
pub(crate) fn remove(reply: &mut Value) -> bool {
    take(reply, None)
}

fn take(reply: &mut Value, source: Option<&str>) -> bool {
    match reply {
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |found, item| take(item, source) | found),
        Value::Object(fields) => {
            let held = fields
                .get("secretValue")
                .is_some_and(|value| !value.is_null() && value != HIDDEN_BY_INFISICAL);
            if held {
                crate::files::zeroize_tree(&mut fields["secretValue"]);
                fields.remove("secretValue");
                if let Some(source) = source {
                    fields.insert("secretValueFrom".into(), source.into());
                }
            }
            fields
                .values_mut()
                .fold(held, |found, field| take(field, source) | found)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn only_the_value_is_replaced_and_masks_are_passed_on() {
        let mut reply = json!({
            "secrets": [
                {"secretKey": "A", "secretValue": "one", "secretComment": "note", "new": 1},
                {"secretKey": "B", "secretValue": "<hidden-by-infisical>", "secretValueHidden": true}
            ],
            "imports": [{"secrets": [{"secretKey": "C", "secretValue": ""}]}]
        });
        super::name_the_reveal(&mut reply);
        assert_eq!(
            reply,
            json!({
                "secrets": [
                    {"secretKey": "A", "secretValueFrom": "secrets.reveal", "secretComment": "note", "new": 1},
                    {"secretKey": "B", "secretValue": "<hidden-by-infisical>", "secretValueHidden": true}
                ],
                "imports": [{"secrets": [{"secretKey": "C", "secretValueFrom": "secrets.reveal"}]}]
            })
        );
    }
}
