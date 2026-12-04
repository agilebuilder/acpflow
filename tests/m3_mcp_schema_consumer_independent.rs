#![cfg(feature = "integration")]
//! Independent validator of actual MCP tools/list output; never calls exporter.
use jsonschema::{Draft, Retrieve, Uri};
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;

struct NoExternalResources;
impl Retrieve for NoExternalResources {
    fn retrieve(&self, _: &Uri<String>) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err("exported schema must be self-contained".into())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Instance {
    value: Value,
    valid: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cases {
    title: String,
    input: Vec<Instance>,
    output: Vec<Instance>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Consumer {
    tools: Vec<Value>,
    cases: Vec<Cases>,
}

#[test]
#[ignore = "explicit frozen external campaign schema consumer"]
fn independently_validate_actual_listed_schemas() {
    let path = PathBuf::from(std::env::var_os("M3_MCP_SCHEMA_CASES").unwrap());
    assert!(path.is_absolute());
    let consumer: Consumer = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert!(!consumer.cases.is_empty());
    let mut assertions = 0;
    for cases in consumer.cases {
        let selected: Vec<_> = consumer
            .tools
            .iter()
            .filter(|tool| tool["title"] == cases.title)
            .collect();
        assert_eq!(selected.len(), 1);
        for (field, instances) in [("inputSchema", cases.input), ("outputSchema", cases.output)] {
            assert!(!instances.is_empty());
            let validator = jsonschema::options()
                .with_draft(Draft::Draft7)
                .with_retriever(NoExternalResources)
                .build(&selected[0][field])
                .unwrap();
            for instance in instances {
                assert_eq!(
                    validator.is_valid(&instance.value),
                    instance.valid,
                    "independent {} {} vector {}",
                    cases.title,
                    field,
                    assertions
                );
                assertions += 1;
            }
        }
    }
    println!("independent_schema_assertions={assertions}");
}

#[test]
#[ignore = "explicit external campaign trusted revocation fixture"]
fn independently_revoke_existing_principal() {
    let database = PathBuf::from(std::env::var_os("M3_MCP_REVOKE_DB").unwrap());
    let principal = std::env::var("M3_MCP_REVOKE_PRINCIPAL").unwrap();
    assert!(database.is_absolute());
    assert_eq!(principal.len(), 35);
    assert!(principal.starts_with("pr_"));
    let mut api = acpflow::integration::facade::Integration::open(&database).unwrap();
    api.revoke_principal(&principal).unwrap();
    println!("trusted_existing_principal_revocation_completed");
}
