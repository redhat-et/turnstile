//! Unit tests for the Turnstile auth and usage filters.

use std::collections::HashMap;
use std::sync::LazyLock;

use http::{HeaderMap, HeaderValue, Method, Uri};
use praxis_core::id::IdGenerator;
use praxis_core::time::SystemTimeSource;
use praxis_filter::{BodyMode, FilterAction, HttpFilterContext, Request, RequestExtensions, Response};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::{
    extract_bearer, extract_model, TurnstileAuthFilter, TurnstileUsageFilter,
};

static TEST_ID_GENERATOR: LazyLock<IdGenerator> = LazyLock::new(|| IdGenerator::with_seed(0));

fn make_request(method: Method, path: &str, bearer: Option<&str>) -> Request {
    let mut headers = HeaderMap::new();
    if let Some(token) = bearer {
        headers.insert("authorization", HeaderValue::from_str(token).expect("valid header"));
    }
    Request {
        method,
        uri: path.parse::<Uri>().expect("valid URI"),
        headers,
    }
}

#[allow(clippy::too_many_lines)]
fn make_filter_context(req: &Request) -> HttpFilterContext<'_> {
    HttpFilterContext {
        buffered_request_body: None,
        body_done_indices: Vec::new(),
        branch_iterations: HashMap::new(),
        client_addr: None,
        cluster: None,
        current_filter_id: None,
        downstream_tls: false,
        extensions: RequestExtensions::default(),
        executed_filter_indices: Vec::new(),
        extra_request_headers: Vec::new(),
        request_headers_to_remove: Vec::new(),
        request_headers_to_set: Vec::new(),
        filter_metadata: HashMap::new(),
        pre_read_mutations: Vec::new(),
        prior_pre_read_mutations: Vec::new(),
        structured_metadata: HashMap::new(),
        filter_results: HashMap::new(),
        filter_state: HashMap::new(),
        health_registry: None,
        id_generator: &TEST_ID_GENERATOR,
        kv_stores: None,
        session_stores: None,
        metrics_route: None,
        peer_identity: None,
        request: req,
        request_body_bytes: 0,
        request_body_mode: BodyMode::Stream,
        request_start: std::time::Instant::now(),
        response_body_bytes: 0,
        response_body_mode: BodyMode::Stream,
        response_header: None,
        response_headers_modified: false,
        subrequest_client: None,
        subrequest_response_mode: praxis_filter::SubRequestResponseMode::Buffered,
        attempted_endpoints: Vec::new(),
        retry_policy: None,
        route_retry_policy: None,
        cluster_retry_state: None,
        cluster_retry_state_released: false,
        endpoint_reselector: None,
        pinned_endpoint_address: None,
        rewritten_path: None,
        selected_endpoint_index: None,
        time_source: &SystemTimeSource,
        upstream: None,
        upstream_reached: false,
    }
}

fn auth_filter(validate_url: &str, fail_open: bool) -> Box<dyn praxis_filter::HttpFilter> {
    let yaml = serde_yaml::from_str(&format!(
        "validate_url: \"{validate_url}\"\ninternal_secret: \"secret\"\ncache_ttl_secs: 60\nfail_open: {fail_open}\n"
    ))
    .expect("valid yaml");
    TurnstileAuthFilter::from_config(&yaml).expect("config should parse")
}

fn usage_filter(usage_url: &str) -> Box<dyn praxis_filter::HttpFilter> {
    let yaml = serde_yaml::from_str(&format!(
        "usage_url: \"{usage_url}\"\ninternal_secret: \"secret\"\nprovider: \"deepseek\"\ndefault_model: \"deepseek-ai/DeepSeek-V4-Flash-0731\"\n"
    ))
    .expect("valid yaml");
    TurnstileUsageFilter::from_config(&yaml).expect("config should parse")
}

fn assert_reject_401(action: &FilterAction) {
    match action {
        FilterAction::Reject(rejection) => assert_eq!(rejection.status, 401, "expected 401 rejection"),
        other => panic!("expected rejection, got {other:?}"),
    }
}

fn assert_continue(action: &FilterAction) {
    assert!(matches!(action, FilterAction::Continue), "expected continue, got {action:?}");
}

// -----------------------------------------------------------------------------
// Auth: config
// -----------------------------------------------------------------------------

#[test]
fn auth_from_config_minimal() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        "validate_url: \"http://127.0.0.1:1/v\"\ninternal_secret: \"secret\"\n",
    )
    .expect("valid yaml");
    let filter = TurnstileAuthFilter::from_config(&yaml).expect("minimal config should parse");
    assert_eq!(filter.name(), "turnstile_auth");
}

#[test]
fn auth_from_config_rejects_missing_url() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(r#"internal_secret: "secret""#).expect("valid yaml");
    assert!(TurnstileAuthFilter::from_config(&yaml).is_err());
}

// -----------------------------------------------------------------------------
// Auth: on_request
// -----------------------------------------------------------------------------

#[tokio::test]
async fn auth_missing_bearer_rejected() {
    let server = MockServer::start().await;
    let filter = auth_filter(&format!("{}/validate", server.uri()), false);
    let req = make_request(Method::POST, "/v1/chat/completions", None);
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("no filter error");
    assert_reject_401(&action);
}

#[tokio::test]
async fn auth_invalid_key_rejected() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"valid": false})))
        .mount(&server)
        .await;

    let filter = auth_filter(&format!("{}/validate", server.uri()), false);
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-bad_key"));
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("no filter error");
    assert_reject_401(&action);
}

#[tokio::test]
async fn auth_valid_key_sets_identity_metadata() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "valid": true, "key_id": "k1", "user_id": "u1", "user_name": "mrodden"
        })))
        .mount(&server)
        .await;

    let filter = auth_filter(&format!("{}/validate", server.uri()), false);
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-good_key"));
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("no filter error");
    assert_continue(&action);
    assert_eq!(ctx.filter_metadata["turnstile.key_id"], "k1");
    assert_eq!(ctx.filter_metadata["turnstile.user_id"], "u1");
    assert_eq!(ctx.filter_metadata["turnstile.user_name"], "mrodden");
}

#[tokio::test]
async fn auth_caches_valid_key() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "valid": true, "key_id": "k1", "user_id": "u1", "user_name": "m"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let filter = auth_filter(&format!("{}/validate", server.uri()), false);
    for _ in 0..2 {
        let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-cached_key"));
        let mut ctx = make_filter_context(&req);
        assert_continue(&filter.on_request(&mut ctx).await.expect("no filter error"));
    }
    server.verify().await;
}

#[tokio::test]
async fn auth_unreachable_rejects_closed() {
    // No mock mounted: connecting to the (unused) mock port fails after timeout is
    // not immediate, so point at an unroutable/closed loopback port instead.
    let server = MockServer::start().await;
    let _ = server.uri();
    let filter = auth_filter("http://127.0.0.1:1/validate", false);
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-x"));
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("no filter error");
    match action {
        FilterAction::Reject(rejection) => assert_eq!(rejection.status, 503, "expected 503 unavailable"),
        other => panic!("expected reject, got {other:?}"),
    }
}

#[tokio::test]
async fn auth_unreachable_fails_open() {
    let filter = auth_filter("http://127.0.0.1:1/validate", true);
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-x"));
    let mut ctx = make_filter_context(&req);
    assert_continue(&filter.on_request(&mut ctx).await.expect("no filter error"));
}

// -----------------------------------------------------------------------------
// Auth: model scoping (on_request_body)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn auth_body_allows_scoped_model_and_posts_model() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "valid": true, "key_id": "k1", "user_id": "u1", "user_name": "m"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let filter = auth_filter(&format!("{}/validate", server.uri()), false);
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-x"));
    let mut ctx = make_filter_context(&req);
    let mut body = Some(bytes::Bytes::from_static(br#"{"model":"gpt-4","messages":[]}"#));
    let action = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("no filter error");
    assert_continue(&action);

    let requests = server.received_requests().await.expect("requests");
    let sent: serde_json::Value = serde_json::from_slice(&requests[0].body).expect("json");
    assert_eq!(sent["key"], "ts-x");
    assert_eq!(sent["model"], "gpt-4");
}

#[tokio::test]
async fn auth_body_denies_out_of_scope_model() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"valid": false})))
        .mount(&server)
        .await;

    let filter = auth_filter(&format!("{}/validate", server.uri()), false);
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-x"));
    let mut ctx = make_filter_context(&req);
    let mut body = Some(bytes::Bytes::from_static(br#"{"model":"gpt-4"}"#));
    let action = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("no filter error");
    assert_reject_401(&action);
}

#[tokio::test]
async fn auth_body_skips_when_no_model_field() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"valid": false})))
        .expect(0)
        .mount(&server)
        .await;

    let filter = auth_filter(&format!("{}/validate", server.uri()), false);
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-x"));
    let mut ctx = make_filter_context(&req);
    let mut body = Some(bytes::Bytes::from_static(br#"{"messages":[]}"#));
    let action = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("no filter error");
    assert_continue(&action);
    server.verify().await;
}

#[tokio::test]
async fn auth_body_mid_stream_is_ignored() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"valid": true})))
        .expect(0)
        .mount(&server)
        .await;

    let filter = auth_filter(&format!("{}/validate", server.uri()), false);
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-x"));
    let mut ctx = make_filter_context(&req);
    let mut body = Some(bytes::Bytes::from_static(br#"{"model":"gpt-4"}"#));
    let action = filter
        .on_request_body(&mut ctx, &mut body, false)
        .await
        .expect("no filter error");
    assert_continue(&action);
    server.verify().await;
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

#[test]
fn extract_model_from_json_body() {
    let body = Some(bytes::Bytes::from_static(br#"{"model":"gpt-4","messages":[]}"#));
    assert_eq!(extract_model(&body).as_deref(), Some("gpt-4"));
    let empty = Some(bytes::Bytes::from_static(b"{}"));
    assert_eq!(extract_model(&empty), None);
    let none = None;
    assert_eq!(extract_model(&none), None);
}

#[test]
fn extract_bearer_from_header() {
    let req = make_request(Method::GET, "/v1/models", Some("Bearer ts-abc"));
    let ctx = make_filter_context(&req);
    assert_eq!(extract_bearer(&ctx), Some("ts-abc"));
    let req = make_request(Method::GET, "/v1/models", Some("Basic abc"));
    let ctx = make_filter_context(&req);
    assert_eq!(extract_bearer(&ctx), None);
}

// -----------------------------------------------------------------------------
// Usage
// -----------------------------------------------------------------------------

fn usage_ctx<'a>(req: &'a Request) -> HttpFilterContext<'a> {
    let mut ctx = make_filter_context(req);
    ctx.filter_metadata.insert("token.input".to_owned(), "6".to_owned());
    ctx.filter_metadata.insert("token.output".to_owned(), "2".to_owned());
    ctx.filter_metadata.insert("token.total".to_owned(), "8".to_owned());
    ctx.filter_metadata.insert("turnstile.key_id".to_owned(), "k1".to_owned());
    ctx.filter_metadata.insert("turnstile.user_id".to_owned(), "u1".to_owned());
    ctx.response_header = Some(Box::leak(Box::new(Response {
        headers: HeaderMap::new(),
        status: http::StatusCode::OK,
    })));
    ctx
}

#[tokio::test(flavor = "multi_thread")]
async fn usage_reports_at_end_of_stream() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/usage"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"accepted": 1, "skipped": 0})))
        .expect(1)
        .mount(&server)
        .await;

    let filter = usage_filter(&format!("{}/usage", server.uri()));
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-x"));
    let mut ctx = usage_ctx(&req);
    let mut body = None;
    filter
        .on_response_body(&mut ctx, &mut body, true)
        .expect("no filter error");

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    server.verify().await;

    let requests = server.received_requests().await.expect("requests");
    let sent: serde_json::Value = serde_json::from_slice(&requests[0].body).expect("json");
    let ev = &sent["events"][0];
    assert_eq!(ev["key_id"], "k1");
    assert_eq!(ev["user_id"], "u1");
    assert_eq!(ev["model"], "deepseek-ai/DeepSeek-V4-Flash-0731");
    assert_eq!(ev["provider"], "deepseek");
    assert_eq!(ev["input_tokens"], 6);
    assert_eq!(ev["output_tokens"], 2);
    assert_eq!(ev["total_tokens"], 8);
    assert_eq!(ev["status"], "ok");
    assert!(ev["request_id"].is_string());
}

#[tokio::test]
async fn usage_skips_mid_stream() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/usage"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let filter = usage_filter(&format!("{}/usage", server.uri()));
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-x"));
    let mut ctx = usage_ctx(&req);
    let mut body = None;
    filter
        .on_response_body(&mut ctx, &mut body, false)
        .expect("no filter error");
    server.verify().await;
}

#[tokio::test]
async fn usage_skips_without_key_or_tokens() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/usage"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let filter = usage_filter(&format!("{}/usage", server.uri()));
    let req = make_request(Method::POST, "/v1/chat/completions", Some("Bearer ts-x"));
    let mut ctx = make_filter_context(&req);
    let mut body = None;
    filter
        .on_response_body(&mut ctx, &mut body, true)
        .expect("no filter error");
    server.verify().await;
}

#[test]
fn usage_from_config_minimal() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        "usage_url: \"http://127.0.0.1:1/usage\"\ninternal_secret: \"secret\"\n",
    )
    .expect("valid yaml");
    let filter = TurnstileUsageFilter::from_config(&yaml).expect("minimal config should parse");
    assert_eq!(filter.name(), "turnstile_usage");
}
