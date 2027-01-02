use super::*;

#[test]
fn metadata_lookup_and_search_do_not_construct_schemas() {
    let registry = OperationRegistry::new();
    assert!(registry.get("not.a.served.operation").is_none());
    assert_eq!(registry.get("projects.list").unwrap().tier, ToolTier::Read);
    let terms = crate::discovery::query_terms("rotate database password").unwrap();
    assert!(
        registry
            .operations
            .iter()
            .any(|operation| { operation.search.score(&terms).is_some() })
    );
    assert!(registry.operations.iter().all(|operation| {
        operation.input_schema.get().is_none() && operation.output_schema.get().is_none()
    }));

    let selected = registry.get("projects.list").unwrap();
    let input = selected.input_schema();
    assert!(input.contains_key("properties"));
    assert!(selected.output_schema.get().is_none());
    assert!(Arc::ptr_eq(input, selected.input_schema()));
    assert!(registry.operations.iter().all(|operation| {
        operation.name == selected.name
            || (operation.input_schema.get().is_none() && operation.output_schema.get().is_none())
    }));
    let tool = selected.materialize();
    assert!(Arc::ptr_eq(&tool.input_schema, input));
    assert!(Arc::ptr_eq(
        tool.output_schema.as_ref().unwrap(),
        selected.output_schema()
    ));
}
