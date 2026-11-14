use crate::envelope::Usage;
use serde_json::Value;

/// Prefer the typed end-turn usage. Never add a vendor duplicate to it.
pub fn normalize(response: &Value) -> Usage {
    let source = response
        .get("usage")
        .filter(|v| v.is_object())
        .or_else(|| response.pointer("/_meta/usage").filter(|v| v.is_object()));
    let number = |key: &str| source.and_then(|v| v.get(key)).and_then(Value::as_u64);
    Usage {
        input_tokens: number("inputTokens"),
        output_tokens: number("outputTokens"),
        cache_read_tokens: number("cachedReadTokens"),
        cache_write_tokens: number("cachedWriteTokens"),
    }
}

pub fn event(response: &Value, source: &str) -> Value {
    serde_json::json!({"usage":normalize(response),"source":source,"reported_usage":{
        "inputTokens":response.pointer("/usage/inputTokens"),
        "outputTokens":response.pointer("/usage/outputTokens"),
        "cachedReadTokens":response.pointer("/usage/cachedReadTokens"),
        "cachedWriteTokens":response.pointer("/usage/cachedWriteTokens")
    }})
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn usage_is_unknown_when_absent_and_vendor_duplicates_are_not_added() {
        assert_eq!(normalize(&json!({})), Usage::default());
        let u = normalize(
            &json!({"usage":{"inputTokens":3,"outputTokens":5,"cachedReadTokens":7},"_meta":{"usage":{"inputTokens":900}}}),
        );
        assert_eq!(u.input_tokens, Some(3));
        assert_eq!(u.output_tokens, Some(5));
        assert_eq!(u.cache_read_tokens, Some(7));
        assert_eq!(u.cache_write_tokens, None);
        assert_eq!(
            normalize(&json!({"usage":{"inputTokens":-1}})).input_tokens,
            None
        );
    }
}
