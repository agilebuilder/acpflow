//! Worker-private QuickJS evaluation and non-coercing JSON encoding.
use super::{CodeError, CodeResult, Payload, contains_secret};
use rquickjs::{Context, Ctx, Function, Runtime, Value as JsValue, qjs};
use serde_json::Value;
use std::{collections::BTreeSet, io::Write, ptr, time::Instant};

pub(super) fn evaluate(payload: &Payload, deadline: Instant) -> CodeResult<Value> {
    #[cfg(all(windows, feature = "test-hooks"))]
    {
        evaluate_inner(payload, deadline, None)
    }
    #[cfg(not(all(windows, feature = "test-hooks")))]
    {
        evaluate_inner(payload, deadline)
    }
}
#[cfg(all(windows, feature = "test-hooks"))]
pub(super) fn evaluate_with_progress(
    payload: &Payload,
    deadline: Instant,
    progress: std::sync::Arc<super::vm_progress::Page>,
) -> CodeResult<Value> {
    evaluate_inner(payload, deadline, Some(progress))
}
fn evaluate_inner(
    payload: &Payload,
    deadline: Instant,
    #[cfg(all(windows, feature = "test-hooks"))] progress: Option<
        std::sync::Arc<super::vm_progress::Page>,
    >,
) -> CodeResult<Value> {
    #[cfg(all(windows, feature = "test-hooks"))]
    let result = evaluate_within(payload, deadline, progress);
    #[cfg(not(all(windows, feature = "test-hooks")))]
    let result = evaluate_within(payload, deadline);
    // QuickJS reports an interrupted call as an exception. Check the fixed
    // deadline even on error paths so exhaustion retains its timeout category.
    if Instant::now() >= deadline {
        Err(CodeError::Timeout)
    } else {
        result
    }
}

fn evaluate_within(
    payload: &Payload,
    deadline: Instant,
    #[cfg(all(windows, feature = "test-hooks"))] progress: Option<
        std::sync::Arc<super::vm_progress::Page>,
    >,
) -> CodeResult<Value> {
    payload.validate()?;
    let runtime = Runtime::new().map_err(|_| CodeError::Worker)?;
    runtime.set_memory_limit(payload.limits.memory_mb as usize * 1024 * 1024);
    runtime.set_max_stack_size(payload.limits.stack_kb as usize * 1024);
    #[cfg(all(windows, feature = "test-hooks"))]
    let interrupt_progress = progress.clone();
    runtime.set_interrupt_handler(Some(Box::new(move || {
        let expired = Instant::now() >= deadline;
        #[cfg(all(windows, feature = "test-hooks"))]
        if !expired && let Some(progress) = &interrupt_progress {
            progress.tick();
        }
        expired
    })));
    let context = Context::full(&runtime).map_err(|_| CodeError::JsError)?;
    let value = context.with(|ctx| {
        // Capture native identities before untrusted code can replace globals.
        let object: JsValue = ctx.eval("Object.prototype").map_err(|_| CodeError::JsError)?;
        let array: JsValue = ctx.eval("Array.prototype").map_err(|_| CodeError::JsError)?;
        let object_class = unsafe { qjs::JS_GetClassID(object.as_raw()) };
        let array_class = unsafe { qjs::JS_GetClassID(array.as_raw()) };
        let freeze: Function = ctx.eval(r#"(function(value) {
            const freeze = Object.freeze, keys = Object.keys;
            function visit(v) {
                if (v !== null && typeof v === 'object') {
                    for (const key of keys(v)) visit(v[key]);
                    freeze(v);
                }
                return v;
            }
            return visit(value);
        })"#).map_err(|_| CodeError::JsError)?;
        let input: JsValue = ctx.json_parse(serde_json::to_vec(&payload.input).map_err(|_| CodeError::InputLimit)?).map_err(|_| CodeError::InputLimit)?;
        let secrets: JsValue = ctx.json_parse(serde_json::to_vec(&payload.secrets).map_err(|_| CodeError::InvalidSecret)?).map_err(|_| CodeError::InvalidSecret)?;
        let artifacts: JsValue = ctx.json_parse(serde_json::to_vec(&payload.artifacts).map_err(|_| CodeError::InvalidArtifact)?).map_err(|_| CodeError::InvalidArtifact)?;
        let input: JsValue = freeze.call((input,)).map_err(|_| CodeError::InputLimit)?;
        let secrets: JsValue = freeze.call((secrets,)).map_err(|_| CodeError::InvalidSecret)?;
        let artifacts: JsValue = freeze.call((artifacts,)).map_err(|_| CodeError::InvalidArtifact)?;
        ctx.eval::<(), _>(r#"
            delete globalThis.Date;
            delete globalThis.performance;
            Object.defineProperty(Math, 'random', {value: function(){throw Error();}, writable:false, configurable:false});
        "#).map_err(|_| CodeError::JsError)?;
        let function: Function = ctx.eval(format!("(function(input,secrets,artifacts){{'use strict';\n{}\n}})", payload.source)).map_err(|_| CodeError::JsError)?;
        let result: JsValue = {
            #[cfg(all(windows, feature = "test-hooks"))]
            let _business_call = progress.as_ref().and_then(|page| page.enter());
            function.call((input, secrets, artifacts)).map_err(|_| CodeError::JsError)?
        };
        let mut encoder = Encoder {
            bytes: LimitedBytes { bytes: Vec::new(), limit: payload.limits.output_bytes },
            object, array, object_class, array_class, active: Vec::new(),
        };
        encoder.value(&ctx, &result, 0)?;
        // Check the trusted wire encoding as well as decoded strings/keys.
        // A numeric credential can otherwise escape via Number(secret), and a
        // secret can itself contain JSON punctuation spanning adjacent fields.
        let encoded = std::str::from_utf8(&encoder.bytes.bytes)
            .map_err(|_| CodeError::InvalidOutput)?;
        if payload.secrets.values().any(|secret| encoded.contains(secret)) {
            return Err(CodeError::SecretOutput);
        }
        serde_json::from_slice(&encoder.bytes.bytes).map_err(|_| CodeError::InvalidOutput)
    })?;
    if Instant::now() >= deadline {
        return Err(CodeError::Timeout);
    }
    let secrets = payload
        .secrets
        .values()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    if contains_secret(&value, &secrets) {
        return Err(CodeError::SecretOutput);
    }
    // This native validation may be expensive. It stays in the process owned
    // by the parent watchdog and independent lease thread, under OS memory/CPU
    // limits; the retriever is frozen and cannot open files or network URLs.
    if let Some(snapshot) = &payload.schema {
        let schema = crate::schema::CompiledSchema::from_snapshot(snapshot.clone())
            .map_err(|_| CodeError::Schema)?;
        if !schema.is_valid(&value) {
            return Err(CodeError::Schema);
        }
    }
    if Instant::now() >= deadline {
        return Err(CodeError::Timeout);
    }
    Ok(value)
}

struct LimitedBytes {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for LimitedBytes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(std::io::Error::other("code output limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl LimitedBytes {
    fn token(&mut self, bytes: &[u8]) -> CodeResult<()> {
        self.write_all(bytes).map_err(|_| CodeError::OutputLimit)
    }
    fn scalar(&mut self, value: impl serde::Serialize) -> CodeResult<()> {
        serde_json::to_writer(self, &value).map_err(|_| CodeError::OutputLimit)
    }
}

struct Encoder<'js> {
    bytes: LimitedBytes,
    object: JsValue<'js>,
    array: JsValue<'js>,
    object_class: qjs::JSClassID,
    array_class: qjs::JSClassID,
    active: Vec<JsValue<'js>>,
}
impl<'js> Encoder<'js> {
    fn value(&mut self, ctx: &Ctx<'js>, value: &JsValue<'js>, depth: usize) -> CodeResult<()> {
        // JS_IsProxy is a native tag query, including revoked proxies. Nothing
        // which could dispatch an exotic object's hooks precedes this check.
        if value.is_proxy() || depth > 64 {
            return Err(CodeError::InvalidOutput);
        }
        if value.is_null() {
            return self.bytes.token(b"null");
        }
        if let Some(v) = value.as_bool() {
            return self.bytes.scalar(v);
        }
        if value.is_number() {
            if let Some(n) = value.as_int() {
                return self.bytes.scalar(n);
            }
            let n = value.as_number().ok_or(CodeError::InvalidOutput)?;
            if !n.is_finite() {
                return Err(CodeError::InvalidOutput);
            }
            if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0 {
                return self.bytes.scalar(n as i64);
            }
            return self.bytes.scalar(n);
        }
        if let Some(v) = value.as_string() {
            return self
                .bytes
                .scalar(v.to_string().map_err(|_| CodeError::InvalidOutput)?);
        }
        if !value.is_object()
            || value.is_function()
            || value.is_promise()
            || self.active.contains(value)
        {
            return Err(CodeError::InvalidOutput);
        }
        // A forged prototype does not turn a typed array, RegExp, boxed scalar,
        // or other exotic object into an ordinary JSON object.
        let class = unsafe { qjs::JS_GetClassID(value.as_raw()) };
        let is_array = class == self.array_class;
        if class != self.object_class && !is_array {
            return Err(CodeError::InvalidOutput);
        }
        let raw_proto = unsafe { qjs::JS_GetPrototype(ctx.as_raw().as_ptr(), value.as_raw()) };
        let proto = unsafe { JsValue::from_raw(ctx.clone(), raw_proto) };
        if proto.is_exception()
            || if is_array {
                proto != self.array
            } else {
                !proto.is_null() && proto != self.object
            }
        {
            return Err(CodeError::InvalidOutput);
        }
        self.active.push(value.clone());
        let result = self.object_value(ctx, value, is_array, depth);
        self.active.pop();
        result
    }
    fn object_value(
        &mut self,
        ctx: &Ctx<'js>,
        value: &JsValue<'js>,
        array: bool,
        depth: usize,
    ) -> CodeResult<()> {
        let properties = Properties::new(ctx, value)?;
        let mut entries = Vec::new();
        let mut length = None;
        // Even a one-character JSON key needs bytes. Refuse obviously oversized
        // collections before allocating a second full property table in Rust.
        if properties.len as usize > self.bytes.limit.saturating_add(1) {
            return Err(CodeError::OutputLimit);
        }
        for index in 0..properties.len {
            let atom = unsafe { (*properties.raw.add(index as usize)).atom };
            let key = unsafe {
                JsValue::from_raw(
                    ctx.clone(),
                    qjs::JS_AtomToValue(ctx.as_raw().as_ptr(), atom),
                )
            };
            let key = key
                .as_string()
                .ok_or(CodeError::InvalidOutput)?
                .to_string()
                .map_err(|_| CodeError::InvalidOutput)?;
            let mut descriptor = std::mem::MaybeUninit::<qjs::JSPropertyDescriptor>::uninit();
            let rc = unsafe {
                qjs::JS_GetOwnProperty(
                    ctx.as_raw().as_ptr(),
                    descriptor.as_mut_ptr(),
                    value.as_raw(),
                    atom,
                )
            };
            if rc != 1 {
                return Err(CodeError::InvalidOutput);
            }
            // All three owned references from a successful native descriptor
            // call are transferred to RAII Values, including on early errors.
            let descriptor = unsafe { descriptor.assume_init() };
            let data = unsafe { JsValue::from_raw(ctx.clone(), descriptor.value) };
            let _getter = unsafe { JsValue::from_raw(ctx.clone(), descriptor.getter) };
            let _setter = unsafe { JsValue::from_raw(ctx.clone(), descriptor.setter) };
            if descriptor.flags as u32 & qjs::JS_PROP_TMASK != 0 {
                return Err(CodeError::InvalidOutput);
            }
            if array && key == "length" {
                let n = data.as_number().ok_or(CodeError::InvalidOutput)?;
                if n < 0.0 || n.fract() != 0.0 || n > u32::MAX as f64 {
                    return Err(CodeError::InvalidOutput);
                }
                length = Some(n as usize);
                continue;
            }
            if key == "toJSON" || descriptor.flags as u32 & qjs::JS_PROP_ENUMERABLE == 0 {
                return Err(CodeError::InvalidOutput);
            }
            entries.push((key, data));
        }
        if array {
            if length != Some(entries.len()) {
                return Err(CodeError::InvalidOutput);
            }
            self.bytes.token(b"[")?;
            for (index, (key, value)) in entries.iter().enumerate() {
                if *key != index.to_string() {
                    return Err(CodeError::InvalidOutput);
                }
                if index != 0 {
                    self.bytes.token(b",")?;
                }
                self.value(ctx, value, depth + 1)?;
            }
            self.bytes.token(b"]")
        } else {
            self.bytes.token(b"{")?;
            for (index, (key, value)) in entries.iter().enumerate() {
                if index != 0 {
                    self.bytes.token(b",")?;
                }
                self.bytes.scalar(key)?;
                self.bytes.token(b":")?;
                self.value(ctx, value, depth + 1)?;
            }
            self.bytes.token(b"}")
        }
    }
}

struct Properties<'a, 'js> {
    ctx: &'a Ctx<'js>,
    raw: *mut qjs::JSPropertyEnum,
    len: u32,
}
impl<'a, 'js> Properties<'a, 'js> {
    fn new(ctx: &'a Ctx<'js>, value: &JsValue<'js>) -> CodeResult<Self> {
        let mut result = Self {
            ctx,
            raw: ptr::null_mut(),
            len: 0,
        };
        let rc = unsafe {
            qjs::JS_GetOwnPropertyNames(
                ctx.as_raw().as_ptr(),
                &mut result.raw,
                &mut result.len,
                value.as_raw(),
                (qjs::JS_GPN_STRING_MASK | qjs::JS_GPN_SYMBOL_MASK) as i32,
            )
        };
        if rc < 0 {
            return Err(CodeError::InvalidOutput);
        }
        Ok(result)
    }
}
impl Drop for Properties<'_, '_> {
    fn drop(&mut self) {
        unsafe {
            qjs::JS_FreePropertyEnum(self.ctx.as_raw().as_ptr(), self.raw, self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code::{CodeLimits, EXECUTOR_VERSION};
    use serde_json::json;
    use std::{collections::BTreeMap, time::Duration};
    fn payload(source: &str) -> Payload {
        Payload {
            executor: EXECUTOR_VERSION.into(),
            source: source.into(),
            input: json!({"nested":{"n":3}}),
            secrets: BTreeMap::new(),
            artifacts: BTreeMap::from([("declared".into(), "frozen content".into())]),
            limits: CodeLimits::default(),
            schema: None,
        }
    }
    fn run(payload: &Payload) -> CodeResult<Value> {
        evaluate(payload, Instant::now() + Duration::from_secs(5))
    }
    #[test]
    fn interrupted_javascript_is_a_timeout() {
        assert_eq!(
            evaluate(
                &payload("while(true){}"),
                Instant::now() + Duration::from_millis(30)
            ),
            Err(CodeError::Timeout)
        );
    }
    #[test]
    fn strict_values_and_no_coercion_or_proxy_traps() {
        assert_eq!(
            run(&payload(
                "return {a:[null,true,3,'中文'], shared: input.nested};"
            ))
            .unwrap(),
            json!({"a":[null,true,3,"中文"],"shared":{"n":3}})
        );
        for source in [
            "return undefined",
            "return NaN",
            "return Infinity",
            "return 1n",
            "return Symbol()",
            "return ()=>1",
            "return Promise.resolve(1)",
            "return [1,,3]",
            "return {x:undefined}",
            "return {x:function(){}}",
            "const a={};a.a=a;return a",
            "return {get x(){for(;;){}}}",
            "return {toJSON(){return 1}}",
            "return Object.defineProperty({},'x',{value:1})",
            "return {[Symbol()]:1}",
            "return new Proxy({}, {ownKeys(){for(;;){}}})",
            "return {nested:new Proxy({}, {getPrototypeOf(){for(;;){}}})}",
            "const p=Proxy.revocable({},{});p.revoke();return p.proxy",
            "return Object.setPrototypeOf(new Uint8Array(1),Object.prototype)",
            "const a=[];a.extra=1;return a",
            "return /x/",
            "return new Number(1)",
        ] {
            assert_eq!(
                run(&payload(source)),
                Err(CodeError::InvalidOutput),
                "{source}"
            );
        }
        assert_eq!(
            run(&payload("const a={x:1};return [a,a]")).unwrap(),
            json!([{"x":1},{"x":1}])
        );
        assert_eq!(
            run(&payload("JSON.stringify=()=>{throw 1};return {x:3}")).unwrap(),
            json!({"x":3})
        );
    }
    #[test]
    fn bindings_are_frozen_and_capabilities_absent() {
        assert_eq!(run(&payload("return [typeof Date,typeof process,typeof fetch,typeof require,typeof console,typeof readFile,typeof performance,artifacts.declared,artifacts.other===undefined]" )).unwrap(), json!(["undefined","undefined","undefined","undefined","undefined","undefined","undefined","frozen content",true]));
        assert_eq!(
            run(&payload("input.nested.n=4;return input")),
            Err(CodeError::JsError)
        );
        assert_eq!(
            run(&payload("Math.random();return 1")),
            Err(CodeError::JsError)
        );
        assert_eq!(run(&payload("return Object.isFrozen(input) && Object.isFrozen(input.nested) && Object.isFrozen(secrets) && Object.isFrozen(artifacts)" )).unwrap(), json!(true));
    }
    #[test]
    fn output_limits_depth_and_decoded_secret_check() {
        let mut p = payload("return 'four'");
        p.limits.output_bytes = 5;
        assert_eq!(run(&p), Err(CodeError::OutputLimit));
        p.limits.output_bytes = 6;
        assert_eq!(run(&p).unwrap(), json!("four"));
        assert_eq!(
            run(&payload("let a={};for(let i=0;i<65;i++)a={a};return a")),
            Err(CodeError::InvalidOutput)
        );
        let mut p = payload("return {[secrets.KEY]:0}");
        p.secrets
            .insert("KEY".into(), "private-canary-value".into());
        assert_eq!(run(&p), Err(CodeError::SecretOutput));
        p.source = "return {x:secrets.KEY}".into();
        assert_eq!(run(&p), Err(CodeError::SecretOutput));
        p.secrets.insert("KEY".into(), "314159265".into());
        p.source = "return Number(secrets.KEY)".into();
        assert_eq!(run(&p), Err(CodeError::SecretOutput));
    }
}
