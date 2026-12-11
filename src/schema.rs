//! Local-only schemas compiled once and frozen with their transitive resources.
use crate::{Error, Result};
use jsonschema::{Draft, Retrieve, Uri};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use url::Url;
pub(crate) mod validator_cache;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaSnapshot {
    pub base_uri: String,
    pub root: Value,
    pub resources: BTreeMap<String, Value>,
}

impl SchemaSnapshot {
    /// Resolution uses absolute URIs, while version hashes depend on content and
    /// relative resource names so moving a checkout does not create a new version.
    pub fn content(&self) -> Result<Value> {
        let base = Url::parse(&self.base_uri).map_err(|_| Error::Schema)?;
        let resources = self
            .resources
            .iter()
            .map(|(uri, value)| {
                let uri = Url::parse(uri).map_err(|_| Error::Schema)?;
                let relative = base.make_relative(&uri).ok_or(Error::Schema)?;
                Ok((relative, value.clone()))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        Ok(serde_json::json!({"root":self.root,"resources":resources}))
    }
}

#[derive(Clone)]
pub struct CompiledSchema {
    pub snapshot: SchemaSnapshot,
    validator: Arc<jsonschema::Validator>,
}

#[derive(Clone)]
struct LocalRetriever {
    resources: Arc<Mutex<BTreeMap<String, Value>>>,
    frozen: Arc<AtomicBool>,
}

fn draft7(schema: &Value) -> Result<()> {
    if let Some(declared) = schema.get("$schema")
        && !matches!(
            declared.as_str(),
            Some(
                "http://json-schema.org/draft-07/schema#"
                    | "https://json-schema.org/draft-07/schema#"
                    | "http://json-schema.org/draft-07/schema"
                    | "https://json-schema.org/draft-07/schema"
            )
        )
    {
        return Err(Error::Schema);
    }
    Ok(())
}

impl Retrieve for LocalRetriever {
    fn retrieve(
        &self,
        uri: &Uri<String>,
    ) -> std::result::Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let denied =
            || Box::<dyn std::error::Error + Send + Sync>::from("schema resource unavailable");
        let url = Url::parse(uri.as_str()).map_err(|_| denied())?;
        if url.scheme() != "file" || url.host_str().is_some() {
            return Err(denied());
        }
        let mut resources = self.resources.lock().map_err(|_| denied())?;
        if let Some(schema) = resources.get(uri.as_str()) {
            return Ok(schema.clone());
        }
        if self.frozen.load(Ordering::SeqCst) {
            return Err(denied());
        }
        let path = url.to_file_path().map_err(|_| denied())?;
        let bytes = std::fs::read(path).map_err(|_| denied())?;
        let schema: Value = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        draft7(&schema).map_err(|_| denied())?;
        resources.insert(uri.as_str().into(), schema.clone());
        Ok(schema)
    }
}

impl CompiledSchema {
    pub fn load(path: &Path) -> Result<Self> {
        let path = path.canonicalize().map_err(|_| Error::Schema)?;
        let uri = Url::from_file_path(&path).map_err(|_| Error::Schema)?;
        if uri.host_str().is_some() {
            return Err(Error::Schema);
        }
        let root = serde_json::from_slice(&std::fs::read(path).map_err(|_| Error::Schema)?)
            .map_err(|_| Error::Schema)?;
        Self::compile(
            SchemaSnapshot {
                base_uri: uri.into(),
                root,
                resources: BTreeMap::new(),
            },
            false,
        )
    }
    pub fn inline(root: Value, base: &Path) -> Result<Self> {
        let path = base
            .canonicalize()
            .map_err(|_| Error::Schema)?
            .join("_inline_input_schema.json");
        let uri = Url::from_file_path(path).map_err(|_| Error::Schema)?;
        if uri.host_str().is_some() {
            return Err(Error::Schema);
        }
        Self::compile(
            SchemaSnapshot {
                base_uri: uri.into(),
                root,
                resources: BTreeMap::new(),
            },
            false,
        )
    }
    pub fn from_snapshot(snapshot: SchemaSnapshot) -> Result<Self> {
        use validator_cache::Domain;
        let key = validator_cache::key(&snapshot);
        if let Some(key) = &key
            && let Some(validator) = validator_cache::get(Domain::FrozenDraft7, key)
        {
            return Ok(Self {
                snapshot,
                validator,
            });
        }
        // Only frozen, fully supplied resources are reusable. Filesystem-backed
        // load/inline calls still perform their original fresh resource discovery.
        let mut compiled = Self::compile(snapshot, true)?;
        if let Some(key) = key {
            compiled.validator =
                validator_cache::remember(Domain::FrozenDraft7, key, compiled.validator);
        }
        Ok(compiled)
    }
    fn compile(snapshot: SchemaSnapshot, frozen: bool) -> Result<Self> {
        draft7(&snapshot.root)?;
        let retriever = LocalRetriever {
            resources: Arc::new(Mutex::new(snapshot.resources)),
            frozen: Arc::new(AtomicBool::new(frozen)),
        };
        let validator = jsonschema::options()
            .with_draft(Draft::Draft7)
            .with_base_uri(snapshot.base_uri.clone())
            .with_retriever(retriever.clone())
            .build(&snapshot.root)
            .map_err(|_| Error::Schema)?;
        retriever.frozen.store(true, Ordering::SeqCst);
        let resources = retriever
            .resources
            .lock()
            .map_err(|_| Error::Schema)?
            .clone();
        Ok(Self {
            snapshot: SchemaSnapshot {
                base_uri: snapshot.base_uri,
                root: snapshot.root,
                resources,
            },
            validator: Arc::new(validator),
        })
    }
    pub fn is_valid(&self, value: &Value) -> bool {
        self.validator.is_valid(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn freezes_local_refs_and_survives_files_being_removed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root.json");
        let child = dir.path().join("child.json");
        std::fs::write(&root, r#"{"$ref":"child.json#/definitions/value"}"#).unwrap();
        std::fs::write(
            &child,
            r#"{"definitions":{"value":{"type":"integer","minimum":2}}}"#,
        )
        .unwrap();
        let schema = CompiledSchema::load(&root).unwrap();
        let snapshot = schema.snapshot.clone();
        std::fs::remove_file(child).unwrap();
        let restored = CompiledSchema::from_snapshot(snapshot).unwrap();
        assert!(restored.is_valid(&json!(2)));
        assert!(!restored.is_valid(&json!(1)));
    }
    #[test]
    fn rejects_remote_refs_and_other_drafts_without_network() {
        let dir = tempfile::tempdir().unwrap();
        for schema in [
            json!({"$ref":"https://example.invalid/x"}),
            json!({"$schema":"https://json-schema.org/draft/2020-12/schema"}),
            json!({"type":"invalid"}),
        ] {
            assert!(CompiledSchema::inline(schema, dir.path()).is_err());
        }
        // Literal application data containing $ref is not a schema reference.
        assert!(
            CompiledSchema::inline(
                json!({"const":{"$ref":"https://example.invalid/literal"}}),
                dir.path()
            )
            .is_ok()
        );
    }
}
