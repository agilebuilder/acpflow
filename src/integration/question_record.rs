//! Private question record integrity, not caller/controller authority.
//! Keys and canonical content belong only in protected storage. This module
//! neither persists records nor establishes their event-chain association.
use super::question::{QuestionError, QuestionPolicy, QuestionSchema, identifier, raw_value};
use crate::event;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"acpflow/question-record/hmac-sha256/v1";
// One bounded source transport plus bounded machine identity/JSON framing.
const MAX_RECORD_BYTES: usize = super::request::MAX_BODY_BYTES + 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("invalid private question record")]
    Invalid,
    #[error("private question random source unavailable")]
    RandomUnavailable,
    #[error(transparent)]
    Validation(#[from] QuestionError),
}
type Result<T> = std::result::Result<T, RecordError>;

/// Compare against authoritative frozen bindings at recovery, never bindings
/// selected by a Runtime/host request. Digests identify frozen runtime/workspace
/// values; they are not a request credential or evidence of native containment.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordBinding {
    pub installation: String,
    pub operation: String,
    pub flow: String,
    pub node_instance: String,
    pub node: String,
    pub attempt: u32,
    pub question: String,
    pub logical: String,
    pub generation: u32,
    pub catalog_revision: String,
    pub runtime_binding: String,
    pub workspace_binding: String,
}
impl RecordBinding {
    /// Address syntax only. Store context and the live host must separately
    /// authenticate this exact persisted occurrence and its actual authority.
    fn canonical_node_instance(&self) -> bool {
        if self.node_instance == crate::store::node_instance_id(&self.flow, &self.node) {
            return true;
        }
        let Some(physical) = self.node_instance.strip_prefix(&format!("{}:", self.flow)) else {
            return false;
        };
        let Ok(Some((region, iteration, logical))) = crate::loop_region::occurrence(physical)
        else {
            return false;
        };
        logical == self.node
            && crate::loop_region::physical(&region, iteration, &logical) == physical
            && crate::store::node_instance_id(&self.flow, physical) == self.node_instance
    }
    fn validate(&self) -> Result<()> {
        if self.attempt == 0
            || self.generation == 0
            || !self.canonical_node_instance()
            || ![&self.flow, &self.node, &self.question, &self.logical]
                .iter()
                .all(|id| identifier(id))
            || !hexadecimal(&self.installation, 32)
            || !self
                .operation
                .strip_prefix("op_")
                .is_some_and(|id| hexadecimal(id, 32))
            || ![
                &self.catalog_revision,
                &self.runtime_binding,
                &self.workspace_binding,
            ]
            .iter()
            .all(|hash| hexadecimal(hash, 64))
        {
            return Err(RecordError::Invalid);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    version: u8,
    kind: String,
    binding: RecordBinding,
    message: String,
    schema: Value,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerOutcome {
    Accept,
    Decline,
    Cancel,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    version: u8,
    kind: String,
    binding: RecordBinding,
    descriptor_commitment: String,
    outcome: AnswerOutcome,
    data: Option<Value>,
}

struct PrivateRecord {
    key: Zeroizing<[u8; 32]>,
    canonical: Zeroizing<String>,
    commitment: String,
}
impl PrivateRecord {
    fn seal(kind: &[u8], value: &impl Serialize) -> Result<Self> {
        let canonical = canonical(value)?;
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key).map_err(|_| RecordError::RandomUnavailable)?;
        let mac = authenticator(&*key, kind, canonical.as_bytes())?;
        let tag = mac.finalize().into_bytes();
        let commitment = tag.iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self {
            key,
            canonical,
            commitment,
        })
    }
    fn restore(kind: &[u8], key: &[u8], text: &str, tag: &str) -> Result<Self> {
        if key.len() != 32 || text.len() > MAX_RECORD_BYTES || !hexadecimal(tag, 64) {
            return Err(RecordError::Invalid);
        }
        let mut private_key = Zeroizing::new([0; 32]);
        private_key.copy_from_slice(key);
        let tag_bytes: Vec<u8> = tag
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let digit = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect();
        authenticator(&*private_key, kind, text.as_bytes())?
            .verify_slice(&tag_bytes)
            .map_err(|_| RecordError::Invalid)?;
        Ok(Self {
            key: private_key,
            canonical: Zeroizing::new(text.to_owned()),
            commitment: tag.to_owned(),
        })
    }
}
fn authenticator(key: &[u8], kind: &[u8], content: &[u8]) -> Result<Hmac<Sha256>> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| RecordError::Invalid)?;
    for part in [DOMAIN, kind, content] {
        mac.update(
            &u64::try_from(part.len())
                .map_err(|_| RecordError::Invalid)?
                .to_be_bytes(),
        );
        mac.update(part);
    }
    Ok(mac)
}
fn canonical(value: &impl Serialize) -> Result<Zeroizing<String>> {
    let text = Zeroizing::new(event::canonical_encode(value).map_err(|_| RecordError::Invalid)?);
    if text.len() > MAX_RECORD_BYTES {
        return Err(RecordError::Invalid);
    }
    Ok(text)
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(text: &str) -> Result<T> {
    let value = raw_value(text.as_bytes(), MAX_RECORD_BYTES).map_err(|_| RecordError::Invalid)?;
    let decoded: T = serde_json::from_value(value).map_err(|_| RecordError::Invalid)?;
    if canonical(&decoded)?.as_str() != text {
        return Err(RecordError::Invalid);
    }
    Ok(decoded)
}
fn hexadecimal(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Opaque verified source. Debug and ordinary serialization cannot expose it.
pub struct QuestionSource {
    record: PrivateRecord,
    source: Source,
    schema: QuestionSchema,
}
impl fmt::Debug for QuestionSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QuestionSource([private])")
    }
}
impl QuestionSource {
    pub fn seal(
        policy: &QuestionPolicy,
        binding: RecordBinding,
        message: &str,
        schema: &Value,
        known: &[String],
    ) -> Result<Self> {
        binding.validate()?;
        let validated = policy.validate_source(
            &binding.node,
            &binding.question,
            &binding.logical,
            message,
            schema,
            known,
        )?;
        let source = Source {
            version: 1,
            kind: "source".into(),
            binding,
            message: message.into(),
            schema: schema.clone(),
        };
        let record = PrivateRecord::seal(b"source", &source)?;
        Ok(Self {
            record,
            source,
            schema: validated,
        })
    }
    /// The expected binding and public event commitment must be independently
    /// authenticated by recovery. A matching MAC alone does not prove history.
    pub fn restore(
        policy: &QuestionPolicy,
        expected: &RecordBinding,
        key: &[u8],
        text: &str,
        commitment: &str,
        known: &[String],
    ) -> Result<Self> {
        expected.validate()?;
        let record = PrivateRecord::restore(b"source", key, text, commitment)?;
        let source: Source = decode(text)?;
        if source.version != 1 || source.kind != "source" || source.binding != *expected {
            return Err(RecordError::Invalid);
        }
        let schema = policy.validate_source(
            &expected.node,
            &expected.question,
            &expected.logical,
            &source.message,
            &source.schema,
            known,
        )?;
        Ok(Self {
            record,
            source,
            schema,
        })
    }
    pub fn binding(&self) -> &RecordBinding {
        &self.source.binding
    }
    pub fn message(&self) -> &str {
        &self.source.message
    }
    pub fn schema(&self) -> &Value {
        &self.source.schema
    }
    pub fn commitment(&self) -> &str {
        &self.record.commitment
    }
    /// Only for the protected private row, never an event, envelope or log.
    pub fn key_for_protected_storage(&self) -> &[u8; 32] {
        &self.record.key
    }
    /// Only for the protected private row, never a public projection.
    pub fn json_for_protected_storage(&self) -> &str {
        &self.record.canonical
    }
}

/// An immutable answer bound to one verified source and its opaque commitment.
pub struct QuestionAnswer {
    record: PrivateRecord,
    answer: Answer,
}
impl fmt::Debug for QuestionAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QuestionAnswer([private])")
    }
}
impl QuestionAnswer {
    pub fn seal(
        source: &QuestionSource,
        outcome: AnswerOutcome,
        data: Option<Value>,
        known: &[String],
    ) -> Result<Self> {
        validate_answer(source, outcome, data.as_ref(), known)?;
        let answer = Answer {
            version: 1,
            kind: "answer".into(),
            binding: source.binding().clone(),
            descriptor_commitment: source.commitment().into(),
            outcome,
            data,
        };
        let record = PrivateRecord::seal(b"answer", &answer)?;
        Ok(Self { record, answer })
    }
    pub fn restore(
        source: &QuestionSource,
        key: &[u8],
        text: &str,
        commitment: &str,
        known: &[String],
    ) -> Result<Self> {
        let record = PrivateRecord::restore(b"answer", key, text, commitment)?;
        let answer: Answer = decode(text)?;
        if answer.version != 1
            || answer.kind != "answer"
            || answer.binding != *source.binding()
            || answer.descriptor_commitment != source.commitment()
        {
            return Err(RecordError::Invalid);
        }
        validate_answer(source, answer.outcome, answer.data.as_ref(), known)?;
        Ok(Self { record, answer })
    }
    pub fn outcome(&self) -> AnswerOutcome {
        self.answer.outcome
    }
    pub fn data(&self) -> Option<&Value> {
        self.answer.data.as_ref()
    }
    pub fn commitment(&self) -> &str {
        &self.record.commitment
    }
    /// Only for the protected private row, never an event, envelope or log.
    pub fn key_for_protected_storage(&self) -> &[u8; 32] {
        &self.record.key
    }
    pub fn json_for_protected_storage(&self) -> &str {
        &self.record.canonical
    }
}
fn validate_answer(
    source: &QuestionSource,
    outcome: AnswerOutcome,
    data: Option<&Value>,
    known: &[String],
) -> Result<()> {
    // A verified source can outlive an update to the known-secret set. Recheck
    // its semantics even for decline/cancel; no public API relies on the caller
    // remembering to restore the source again before an answer operation.
    if [
        source.source.binding.node.as_str(),
        source.source.binding.question.as_str(),
        source.source.binding.logical.as_str(),
        source.source.message.as_str(),
    ]
    .iter()
    .any(|text| super::question::sensitive(&Value::String((*text).into()), known))
    {
        return Err(QuestionError::Sensitive.into());
    }
    QuestionSchema::new(&source.source.schema, known)?;
    match (outcome, data) {
        (AnswerOutcome::Accept, Some(data)) => source
            .schema
            .validate_answer(data, known)
            .map_err(Into::into),
        (AnswerOutcome::Decline | AnswerOutcome::Cancel, None) => Ok(()),
        _ => Err(RecordError::Invalid),
    }
}
