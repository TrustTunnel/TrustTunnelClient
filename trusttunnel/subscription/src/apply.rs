use trusttunnel_settings::composer::apply_endpoint_to_document;

use crate::{parse_endpoint_toml, SubscriptionError, SubscriptionResponse};

/// Merge the subscription document into the endpoint TOML fragment: rewrite
/// the live endpoint fields, stamp the fetch time, and preserve everything
/// the model does not represent — comments, key order, unknown keys.
pub fn apply_endpoint(
    endpoint_toml: &str,
    subscription_json: &str,
) -> Result<String, SubscriptionError> {
    apply_endpoint_at(endpoint_toml, subscription_json, &utc_now_rfc3339)
}

fn apply_endpoint_at(
    endpoint_toml: &str,
    subscription_json: &str,
    now: &dyn Fn() -> String,
) -> Result<String, SubscriptionError> {
    let response = SubscriptionResponse::from_json(subscription_json)?;
    // Parse both views up front; a broken or incomplete endpoint fails here
    // as an ordinary parse error.
    let mut endpoint = parse_endpoint_toml(endpoint_toml)?;
    let document = endpoint_toml
        .parse::<toml_edit::Document>()
        .map_err(|_| SubscriptionError::Other("Failed to parse endpoint document".into()))?;

    if endpoint.subscription.is_none() {
        return Err(SubscriptionError::NoSubscription);
    }

    response.apply_to(&mut endpoint);
    if let Some(subscription) = &mut endpoint.subscription {
        subscription.last_fetched_at = Some(now());
    }

    // The connect-time fields come from the document, so a gap here is its defect.
    endpoint.validate().map_err(|reason| {
        SubscriptionError::InvalidDocument(format!("refreshed endpoint: {reason}"))
    })?;

    let document = apply_endpoint_to_document(document, &endpoint)
        .map_err(|e| SubscriptionError::Other(format!("Failed to compose endpoint: {e}")))?;
    Ok(document.to_string())
}

fn utc_now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{extract_endpoint, replace_endpoint};

    #[derive(serde::Deserialize)]
    struct EndpointWrapper {
        endpoint: trusttunnel_settings::Endpoint,
    }

    const ENDPOINT: &str = r#"
[endpoint]
hostname = "old.example.com"
addresses = ["1.1.1.1:443"]
username = "alice"
password = "old"
certificate = "-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----\n"
# a comment that must survive
unknown_key_the_cpp_parser_reads = "keep me"

[endpoint.subscription]
url = "https://u:p@old.example.com/subscription"
"#;

    fn body() -> String {
        serde_json::json!({
            "version": 1,
            "hostname": "new.example.com",
            "address": "5.6.7.8:443",
            "username": "bob",
            "password": "hunter2",
            "has_ipv6": true,
            "upstream_protocol": "http3",
            "anti_dpi": false,
            "skip_verification": false
        })
        .to_string()
    }

    fn fixed_now() -> String {
        "2026-07-28T12:00:00Z".to_string()
    }

    #[test]
    fn apply_rewrites_live_fields_and_stamps_time() {
        let outcome = apply_endpoint_at(ENDPOINT, &body(), &fixed_now).unwrap();
        let doc: toml_edit::Document = outcome.parse().unwrap();
        assert_eq!(
            doc["endpoint"]["hostname"].as_str(),
            Some("new.example.com")
        );
        assert_eq!(
            doc["endpoint"]["addresses"]
                .as_array()
                .unwrap()
                .get(0)
                .and_then(|item| item.as_str()),
            Some("5.6.7.8:443")
        );
        assert_eq!(
            doc["endpoint"]["subscription"]["last_fetched_at"].as_str(),
            Some("2026-07-28T12:00:00Z")
        );
        assert_eq!(doc["endpoint"]["certificate"].as_str(), Some(""));
        assert!(outcome.contains("# a comment that must survive"));
        assert!(outcome.contains("unknown_key_the_cpp_parser_reads = \"keep me\""));
        assert!(outcome.contains("url = \"https://u:p@old.example.com/subscription\""));
    }

    #[test]
    fn apply_installs_the_client_random_auth_key() {
        let mut body: serde_json::Value = serde_json::from_str(&body()).unwrap();
        body["client_random_auth_key"] = serde_json::json!("00112233445566778899aabbccddeeff");
        let outcome = apply_endpoint_at(ENDPOINT, &body.to_string(), &fixed_now).unwrap();
        let doc: toml_edit::Document = outcome.parse().unwrap();
        assert_eq!(
            doc["endpoint"]["client_random_auth_key"].as_str(),
            Some("00112233445566778899aabbccddeeff")
        );
        assert_eq!(doc["endpoint"]["client_random"].as_str(), Some(""));
    }

    #[test]
    fn apply_installs_the_tls_profile() {
        let mut body: serde_json::Value = serde_json::from_str(&body()).unwrap();
        body["tls_profile"] = serde_json::json!("chrome_canary");
        let outcome = apply_endpoint_at(ENDPOINT, &body.to_string(), &fixed_now).unwrap();
        let doc: toml_edit::Document = outcome.parse().unwrap();
        assert_eq!(
            doc["endpoint"]["tls_profile"].as_str(),
            Some("chrome_canary")
        );
    }

    #[test]
    fn apply_keeps_the_endpoint_scope() {
        let outcome = apply_endpoint_at(ENDPOINT, &body(), &fixed_now).unwrap();
        assert!(!outcome.contains("loglevel"), "unexpected: {outcome}");
        assert!(!outcome.contains("[listener]"), "unexpected: {outcome}");
    }

    #[test]
    fn apply_updates_an_inline_subscription_table_in_place() {
        // A valid TOML spelling of the same settings that deserializes into
        // `Endpoint`; the composer must neither panic on it nor rewrite it.
        let endpoint = ENDPOINT.replace(
            "[endpoint.subscription]\nurl = \"https://u:p@old.example.com/subscription\"\n",
            "# inline subscription\nsubscription = { url = \"https://u:p@old.example.com/subscription\" }\n",
        );
        let outcome = apply_endpoint_at(&endpoint, &body(), &fixed_now).unwrap();
        let doc: toml_edit::Document = outcome.parse().unwrap();
        assert_eq!(
            doc["endpoint"]["hostname"].as_str(),
            Some("new.example.com")
        );
        assert_eq!(
            doc["endpoint"]["subscription"]["last_fetched_at"].as_str(),
            Some("2026-07-28T12:00:00Z")
        );
        assert!(
            outcome.contains("subscription = {"),
            "unexpected: {outcome}"
        );
        assert!(
            outcome.contains("# inline subscription"),
            "unexpected: {outcome}"
        );
    }

    #[test]
    fn missing_subscription_table_is_a_distinct_error() {
        let endpoint = ENDPOINT.replace(
            "[endpoint.subscription]\nurl = \"https://u:p@old.example.com/subscription\"\n",
            "",
        );
        let err = apply_endpoint_at(&endpoint, &body(), &fixed_now).unwrap_err();
        assert_eq!(err.to_string(), "No subscription URL configured.");

        // An empty hint is a missing subscription, not a parse error.
        let err = apply_endpoint_at("[endpoint]\n", &body(), &fixed_now).unwrap_err();
        assert_eq!(err.to_string(), "No subscription URL configured.");
        assert_eq!(err.code(), "no_subscription");
    }

    #[test]
    fn invalid_document_is_an_error() {
        let mut doc: serde_json::Value = serde_json::from_str(&body()).unwrap();
        doc["version"] = serde_json::json!(2);
        let err = apply_endpoint_at(ENDPOINT, &doc.to_string(), &fixed_now).unwrap_err();
        assert!(err.to_string().contains("upgrade"), "unexpected: {err}");
    }

    #[test]
    fn applies_to_a_fragment_with_only_the_subscription_url() {
        let endpoint = "[endpoint]\n[endpoint.subscription]\nurl = \"https://u:p@h/s\"\n";
        let outcome = apply_endpoint_at(endpoint, &body(), &fixed_now).unwrap();
        let doc: toml_edit::Document = outcome.parse().unwrap();
        assert_eq!(
            doc["endpoint"]["hostname"].as_str(),
            Some("new.example.com")
        );
        assert_eq!(
            doc["endpoint"]["addresses"]
                .as_array()
                .unwrap()
                .get(0)
                .and_then(|item| item.as_str()),
            Some("5.6.7.8:443")
        );
        assert_eq!(doc["endpoint"]["username"].as_str(), Some("bob"));
        assert_eq!(doc["endpoint"]["password"].as_str(), Some("hunter2"));
        assert_eq!(
            doc["endpoint"]["subscription"]["last_fetched_at"].as_str(),
            Some("2026-07-28T12:00:00Z")
        );
        let refreshed: trusttunnel_settings::Endpoint = toml::from_str::<EndpointWrapper>(&outcome)
            .map(|wrapper| wrapper.endpoint)
            .unwrap();
        assert_eq!(refreshed.validate(), Ok(()), "unexpected: {outcome}");
    }

    #[test]
    fn fills_unset_creation_only_fields_on_first_fetch() {
        let endpoint = "[endpoint]\n[endpoint.subscription]\nurl = \"https://u:p@h/s\"\n";
        let mut doc: serde_json::Value = serde_json::from_str(&body()).unwrap();
        doc["name"] = serde_json::json!("Subscription Name");
        doc["dns_upstreams"] = serde_json::json!(["tls://9.9.9.9"]);
        let outcome = apply_endpoint_at(endpoint, &doc.to_string(), &fixed_now).unwrap();
        let doc: toml_edit::Document = outcome.parse().unwrap();
        assert_eq!(doc["endpoint"]["name"].as_str(), Some("Subscription Name"));
        assert_eq!(
            doc["endpoint"]["dns_upstreams"]
                .as_array()
                .unwrap()
                .get(0)
                .and_then(|item| item.as_str()),
            Some("tls://9.9.9.9")
        );
    }

    #[test]
    fn subsequent_refresh_ignores_creation_only_fields() {
        let endpoint = "[endpoint]\n[endpoint.subscription]\nurl = \"https://u:p@h/s\"\nlast_fetched_at = \"2026-01-01T00:00:00Z\"\n";
        let mut doc: serde_json::Value = serde_json::from_str(&body()).unwrap();
        doc["name"] = serde_json::json!("Subscription Name");
        doc["dns_upstreams"] = serde_json::json!(["tls://9.9.9.9"]);
        let outcome = apply_endpoint_at(endpoint, &doc.to_string(), &fixed_now).unwrap();
        let doc: toml_edit::Document = outcome.parse().unwrap();
        assert_eq!(doc["endpoint"]["name"].as_str(), Some(""));
        assert!(doc["endpoint"]["dns_upstreams"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(
            doc["endpoint"]["subscription"]["last_fetched_at"].as_str(),
            Some("2026-07-28T12:00:00Z")
        );
    }

    #[test]
    fn applies_when_the_endpoint_table_is_implicit() {
        let endpoint = "[endpoint.subscription]\nurl = \"https://u:p@h/s\"\n";
        let outcome = apply_endpoint_at(endpoint, &body(), &fixed_now).unwrap();
        let doc: toml_edit::Document = outcome.parse().unwrap();
        assert_eq!(
            doc["endpoint"]["hostname"].as_str(),
            Some("new.example.com")
        );
        assert_eq!(doc["endpoint"]["username"].as_str(), Some("bob"));
    }

    #[test]
    fn a_malformed_endpoint_fragment_is_still_a_parse_error() {
        let err = apply_endpoint_at("[endpoint\n", &body(), &fixed_now).unwrap_err();
        assert!(
            err.to_string().contains("Failed to parse endpoint"),
            "unexpected: {err}"
        );
        assert_eq!(err.code(), "invalid_config");
    }

    #[test]
    fn parse_error_does_not_leak_credentials() {
        // The unterminated string puts the parse error on the URL line.
        let endpoint = ENDPOINT.replace(
            "url = \"https://u:p@old.example.com/subscription\"",
            "url = \"https://u:p@old.example.com/subscription",
        );
        let err = apply_endpoint_at(&endpoint, &body(), &fixed_now).unwrap_err();
        assert!(
            err.to_string().contains("Failed to parse endpoint"),
            "unexpected: {err}"
        );
        assert!(!err.to_string().contains("u:p@"), "unexpected: {err}");
    }

    #[test]
    fn extract_apply_replace_roundtrip_preserves_the_config() {
        let config = format!("# a top-level comment\nloglevel = \"info\"\n{ENDPOINT}\n[listener.socks]\naddress = \"127.0.0.1:1080\"\n");
        let fragment = extract_endpoint(&config).unwrap();
        let refreshed = apply_endpoint_at(&fragment, &body(), &fixed_now).unwrap();
        let updated = replace_endpoint(&config, &refreshed).unwrap();
        let doc: toml_edit::Document = updated.parse().unwrap();
        assert_eq!(
            doc["endpoint"]["hostname"].as_str(),
            Some("new.example.com")
        );
        assert!(updated.contains("# a top-level comment"));
        assert!(updated.contains("loglevel = \"info\""));
        assert!(updated.contains("[listener.socks]"));
        // Unknown keys of the endpoint ride through extract and apply.
        assert!(updated.contains("unknown_key_the_cpp_parser_reads = \"keep me\""));
    }
}
