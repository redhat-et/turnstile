//! Turnstile auth and usage filters for the praxis-ai gateway.
//!
//! These filters front any LLM provider with a Turnstile validation
//! endpoint (the internal `/internal/v1/keys/validate` API) and
//! report per-request token usage back to the internal
//! `/internal/v1/usage` API.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use praxis_filter::{
    parse_filter_config, BodyAccess, BodyMode, FilterAction, FilterError, FilterRegistry, HttpFilter,
    HttpFilterContext, Rejection,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

// -----------------------------------------------------------------------------
// Shared metadata keys
// -----------------------------------------------------------------------------

const META_KEY_ID: &str = "turnstile.key_id";
const META_USER_ID: &str = "turnstile.user_id";
const META_USER_NAME: &str = "turnstile.user_name";

const META_TOKEN_INPUT: &str = "token.input";
const META_TOKEN_OUTPUT: &str = "token.output";
const META_TOKEN_TOTAL: &str = "token.total";

const INTERNAL_HEADER: &str = "X-Turnstile-Internal";

const VALIDATE_TIMEOUT: Duration = Duration::from_secs(5);

// -----------------------------------------------------------------------------
// turnstile_auth
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
struct AuthConfig {
    /// Turnstile validation endpoint, e.g. `http://turnstile:8100/internal/v1/keys/validate`.
    validate_url: String,
    /// Shared secret that must match `TURNSTILE_INTERNAL_SECRET` on the app.
    internal_secret: String,
    /// How long a validated key is cached before re-validation (seconds).
    #[serde(default)]
    cache_ttl_secs: Option<u64>,
    /// Allow requests through when the validation endpoint is unreachable.
    /// Defaults to `false` (deny closed) because this is an auth filter.
    #[serde(default)]
    fail_open: Option<bool>,
}

#[derive(Deserialize)]
struct ValidateResponse {
    #[serde(default)]
    valid: bool,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    user_name: Option<String>,
}

#[derive(Clone, Default)]
struct Validation {
    valid: bool,
    key_id: Option<String>,
    user_id: Option<String>,
    user_name: Option<String>,
}

/// Maximum request body buffered by `turnstile_auth` to read the model field.
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Validates `Authorization: Bearer ts-...` API keys against Turnstile.
///
/// Keys are validated against the app's `/internal/v1/keys/validate` endpoint,
/// which also enforces per-key `model_scopes` when the request body carries a
/// `model` field. Bodyless requests (e.g. `GET /v1/models`) validate the key
/// alone.
///
/// # YAML configuration
///
/// ```yaml
/// filter: turnstile_auth
/// validate_url: "http://turnstile:8100/internal/v1/keys/validate"
/// internal_secret: "<shared secret>"
/// cache_ttl_secs: 30
/// ```
pub struct TurnstileAuthFilter {
    validate_url: String,
    internal_secret: String,
    cache_ttl: Duration,
    fail_open: bool,
    client: reqwest::Client,
    cache: Mutex<HashMap<(u64, String), (Instant, Validation)>>,
}

/// The auth service could not be reached.
struct Unavailable;

impl TurnstileAuthFilter {
    /// Parse from YAML config.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if config parsing fails.
    pub fn from_config(value: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        let config: AuthConfig = parse_filter_config("turnstile_auth", value)?;
        let client = reqwest::Client::builder()
            .timeout(VALIDATE_TIMEOUT)
            .build()
            .map_err(|err| -> FilterError { Box::new(err) })?;
        Ok(Box::new(Self {
            validate_url: config.validate_url,
            internal_secret: config.internal_secret,
            cache_ttl: Duration::from_secs(config.cache_ttl_secs.unwrap_or(30)),
            fail_open: config.fail_open.unwrap_or(false),
            client,
            cache: Mutex::new(HashMap::new()),
        }))
    }

    fn reject() -> FilterAction {
        FilterAction::Reject(
            Rejection::status(401)
                .with_header("content-type", "application/json")
                .with_body(r#"{"error":"invalid_api_key"}"#),
        )
    }

    fn reject_unavailable() -> FilterAction {
        FilterAction::Reject(
            Rejection::status(503)
                .with_header("content-type", "application/json")
                .with_body(r#"{"error":"auth_service_unavailable"}"#),
        )
    }

    fn cache_hash(key: &str, model: &str) -> u64 {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        model.hash(&mut hasher);
        hasher.finish()
    }

    fn cached(&self, key: &str, model: &str) -> Option<Validation> {
        let cache = self.cache.lock().expect("auth cache poisoned");
        cache
            .get(&(Self::cache_hash(key, model), model.to_owned()))
            .and_then(|(at, validation)| (at.elapsed() < self.cache_ttl).then(|| validation.clone()))
    }

    fn store(&self, key: &str, model: &str, validation: Validation) {
        self.cache
            .lock()
            .expect("auth cache poisoned")
            .insert((Self::cache_hash(key, model), model.to_owned()), (Instant::now(), validation));
    }

    /// Call the Turnstile validation endpoint for `key` and optional `model`.
    async fn check(&self, key: &str, model: Option<&str>) -> Result<Validation, Unavailable> {
        let response = match self
            .client
            .post(&self.validate_url)
            .json(&serde_json::json!({ "key": key, "model": model }))
            .header(INTERNAL_HEADER, &self.internal_secret)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                warn!(error = %err, "turnstile_auth: validation endpoint unreachable");
                return Err(Unavailable);
            }
        };
        let status = response.status();
        let parsed: Option<ValidateResponse> = response.json().await.ok();
        Ok(Validation {
            valid: status.is_success() && parsed.as_ref().is_some_and(|v| v.valid),
            key_id: parsed.as_ref().and_then(|v| v.key_id.clone()),
            user_id: parsed.as_ref().and_then(|v| v.user_id.clone()),
            user_name: parsed.as_ref().and_then(|v| v.user_name.clone()),
        })
    }

    fn apply_identity(&self, ctx: &mut HttpFilterContext<'_>, validation: &Validation) {
        if let Some(key_id) = &validation.key_id {
            ctx.set_metadata(META_KEY_ID, key_id.clone());
        }
        if let Some(user_id) = &validation.user_id {
            ctx.set_metadata(META_USER_ID, user_id.clone());
        }
        if let Some(user_name) = &validation.user_name {
            ctx.set_metadata(META_USER_NAME, user_name.clone());
        }
    }
}

#[async_trait]
impl HttpFilter for TurnstileAuthFilter {
    fn name(&self) -> &'static str {
        "turnstile_auth"
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let key = extract_bearer(ctx);
        let Some(key) = key else {
            debug!("turnstile_auth: missing bearer token");
            return Ok(Self::reject());
        };

        if let Some(validation) = self.cached(key, "") {
            if validation.valid {
                self.apply_identity(ctx, &validation);
                return Ok(FilterAction::Continue);
            }
            return Ok(Self::reject());
        }

        let validation = match self.check(key, None).await {
            Ok(validation) => validation,
            Err(_) if self.fail_open => {
                trace_continue_fail_open();
                return Ok(FilterAction::Continue);
            }
            Err(_) => return Ok(Self::reject_unavailable()),
        };

        self.store(key, "", validation.clone());

        if validation.valid {
            debug!("turnstile_auth: key validated");
            self.apply_identity(ctx, &validation);
            Ok(FilterAction::Continue)
        } else {
            debug!("turnstile_auth: key rejected");
            Ok(Self::reject())
        }
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer {
            max_bytes: Some(MAX_BODY_BYTES),
        }
    }

    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if !end_of_stream {
            return Ok(FilterAction::Continue);
        }

        let Some(key) = extract_bearer(ctx) else {
            return Ok(Self::reject());
        };

        let Some(model) = extract_model(body) else {
            return Ok(FilterAction::Continue);
        };

        if let Some(validation) = self.cached(key, &model) {
            if validation.valid {
                self.apply_identity(ctx, &validation);
                return Ok(FilterAction::Continue);
            }
            return Ok(Self::reject());
        }

        let validation = match self.check(key, Some(&model)).await {
            Ok(validation) => validation,
            Err(_) if self.fail_open => {
                trace_continue_fail_open();
                return Ok(FilterAction::Continue);
            }
            Err(_) => return Ok(Self::reject_unavailable()),
        };

        self.store(key, &model, validation.clone());

        if validation.valid {
            debug!(model = %model, "turnstile_auth: key validated for model");
            self.apply_identity(ctx, &validation);
            Ok(FilterAction::Continue)
        } else {
            debug!(model = %model, "turnstile_auth: key rejected for model");
            Ok(Self::reject())
        }
    }
}

// -----------------------------------------------------------------------------
// turnstile_usage
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
struct UsageConfig {
    /// Turnstile usage endpoint, e.g. `http://turnstile:8100/internal/v1/usage`.
    usage_url: String,
    /// Shared secret that must match `TURNSTILE_INTERNAL_SECRET` on the app.
    internal_secret: String,
    /// Provider label recorded with each event.
    #[serde(default)]
    provider: Option<String>,
    /// Model to record when the request did not carry model metadata.
    #[serde(default)]
    default_model: Option<String>,
}

#[derive(Serialize)]
struct UsageEvent {
    request_id: String,
    key_id: Option<String>,
    user_id: Option<String>,
    model: String,
    route: Option<String>,
    provider: String,
    input_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
    status: &'static str,
}

#[derive(Serialize)]
struct UsagePayload {
    events: Vec<UsageEvent>,
}

/// Reports token usage for validated requests back to Turnstile.
///
/// Fire-and-forget: usage POST failures are logged and never fail the response.
///
/// # YAML configuration
///
/// ```yaml
/// filter: turnstile_usage
/// usage_url: "http://turnstile:8100/internal/v1/usage"
/// internal_secret: "<shared secret>"
/// provider: "deepseek"
/// default_model: "deepseek-ai/DeepSeek-V4-Flash-0731"
/// ```
pub struct TurnstileUsageFilter {
    usage_url: String,
    internal_secret: String,
    provider: String,
    default_model: Option<String>,
    client: reqwest::Client,
}

impl TurnstileUsageFilter {
    /// Parse from YAML config.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if config parsing fails.
    pub fn from_config(value: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        let config: UsageConfig = parse_filter_config("turnstile_usage", value)?;
        let client = reqwest::Client::builder()
            .timeout(VALIDATE_TIMEOUT)
            .build()
            .map_err(|err| -> FilterError { Box::new(err) })?;
        Ok(Box::new(Self {
            usage_url: config.usage_url,
            internal_secret: config.internal_secret,
            provider: config.provider.unwrap_or_else(|| "praxis".to_owned()),
            default_model: config.default_model,
            client,
        }))
    }

    fn resolve_model(&self, ctx: &HttpFilterContext<'_>) -> String {
        ctx.filter_metadata
            .get("model")
            .or_else(|| ctx.filter_metadata.get("turnstile.model"))
            .cloned()
            .or_else(|| {
                ctx.request
                    .headers
                    .get("x-praxis-ai-model")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            })
            .or_else(|| self.default_model.clone())
            .unwrap_or_default()
    }
}

#[async_trait]
impl HttpFilter for TurnstileUsageFilter {
    fn name(&self) -> &'static str {
        "turnstile_usage"
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly
    }

    fn response_body_mode(&self) -> BodyMode {
        BodyMode::Stream
    }

    async fn on_response(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if end_of_stream {
            self.report(ctx);
        }
        Ok(FilterAction::Continue)
    }
}

impl TurnstileUsageFilter {
    fn report(&self, ctx: &mut HttpFilterContext<'_>) {
        let total = ctx
            .filter_metadata
            .get(META_TOKEN_TOTAL)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let key_id = ctx.filter_metadata.get(META_KEY_ID).cloned();
        let user_id = ctx.filter_metadata.get(META_USER_ID).cloned();

        if total == 0 && key_id.is_none() {
            return;
        }

        let status = if ctx.response_header.as_ref().is_some_and(|r| !r.status.is_success()) {
            "error"
        } else {
            "ok"
        };

        let event = UsageEvent {
            request_id: ctx.id_generator.generate(ctx.time_source),
            key_id,
            user_id,
            model: self.resolve_model(ctx),
            route: ctx
                .filter_metadata
                .get("turnstile.route")
                .or_else(|| ctx.filter_metadata.get("route"))
                .cloned(),
            provider: self.provider.clone(),
            input_tokens: ctx
                .filter_metadata
                .get(META_TOKEN_INPUT)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0),
            output_tokens: ctx
                .filter_metadata
                .get(META_TOKEN_OUTPUT)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0),
            total_tokens: total,
            status,
        };

        let payload = UsagePayload { events: vec![event] };
        let client = self.client.clone();
        let url = self.usage_url.clone();
        let secret = self.internal_secret.clone();

        tokio::spawn(async move {
            match client
                .post(url)
                .header(INTERNAL_HEADER, &secret)
                .json(&payload)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {}
                Ok(resp) => warn!(status = resp.status().as_u16(), "turnstile_usage: rejected"),
                Err(err) => warn!(error = %err, "turnstile_usage: endpoint unreachable"),
            }
        });
    }
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

fn extract_bearer<'a>(ctx: &'a HttpFilterContext<'a>) -> Option<&'a str> {
    ctx.request
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|k| !k.is_empty())
}

/// Read the `model` field from a buffered JSON request body.
fn extract_model(body: &Option<bytes::Bytes>) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body.as_deref()?).ok()?;
    value
        .get("model")
        .and_then(|m| m.as_str())
        .map(str::to_owned)
        .filter(|m| !m.is_empty())
}

fn trace_continue_fail_open() {
    tracing::trace!("turnstile_auth: admitting request (fail-open)");
}

// -----------------------------------------------------------------------------
// Registration
// -----------------------------------------------------------------------------

/// Register the Turnstile HTTP filters into `registry`.
///
/// # Errors
///
/// This function cannot fail.
pub fn register_filters(registry: &mut FilterRegistry) {
    praxis_filter::register_filters!(
        @register registry,
        http "turnstile_auth" => TurnstileAuthFilter::from_config
    );
    praxis_filter::register_filters!(
        @register registry,
        http "turnstile_usage" => TurnstileUsageFilter::from_config
    );
}

#[cfg(test)]
mod tests;

