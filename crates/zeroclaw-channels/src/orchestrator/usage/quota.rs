use std::fmt::Write;
use std::sync::LazyLock;
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Utc};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use zeroclaw_config::schema::Config;

use super::ChannelRuntimeContext;

// The tenant sandbox maps this address to the quota proxy on its own host.
// Never derive the request URL from an agent, route override or environment proxy.
const QUOTA_PROXY: &str = "http://169.254.1.3:4000";
const QUOTA_URL: &str = "http://169.254.1.3:4000/v1/cota";
const WEEK_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const MAX_REPORT_BYTES: usize = 64 * 1_024;

static CLIENT: LazyLock<Option<reqwest::Client>> = LazyLock::new(|| {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .ok()
});

#[derive(Deserialize)]
struct QuotaResponse {
    quota: bool,
    reports: Vec<Report>,
}

#[derive(Deserialize)]
struct Report {
    limits: Vec<Limit>,
}

#[derive(Deserialize)]
struct Limit {
    scope: Scope,
    window: Window,
    amount: Amount,
    status: Option<String>,
}

#[derive(Deserialize)]
struct Scope {
    shared: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Window {
    duration_ms: u64,
    resets_at: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Amount {
    used_fraction: f64,
}

#[derive(Debug, PartialEq)]
struct WeeklyQuota {
    used_fraction: f64,
    resets_at: Option<i64>,
    waiting_for_first_use: bool,
}

fn tenant_token<'a>(config: &'a Config, provider_ref: &str) -> Option<&'a str> {
    let (provider_type, alias) = provider_ref.split_once('.')?;
    let provider = config.providers.models.find(provider_type, alias)?;
    if provider.uri.as_deref()?.trim_end_matches('/') != QUOTA_PROXY {
        return None;
    }
    provider.api_key.as_deref().filter(|key| !key.is_empty())
}

fn parse_weekly(body: &[u8]) -> Option<WeeklyQuota> {
    let report: QuotaResponse = serde_json::from_slice(body).ok()?;
    if !report.quota {
        return None;
    }
    let mut windows = report
        .reports
        .into_iter()
        .flat_map(|report| report.limits)
        .filter(|limit| limit.scope.shared && limit.window.duration_ms == WEEK_MS)
        .map(|limit| WeeklyQuota {
            used_fraction: limit.amount.used_fraction,
            resets_at: limit.window.resets_at,
            waiting_for_first_use: limit.window.resets_at.is_none()
                && limit.amount.used_fraction == 0.0
                && limit.status.as_deref() == Some("ok"),
        });
    let week = windows.next()?;
    // The proxy repeats the same shared quota under every authorized provider.
    if !(0.0..=1.0).contains(&week.used_fraction) || windows.any(|other| other != week) {
        return None;
    }
    Some(week)
}

async fn fetch(url: &str, token: &str) -> Option<WeeklyQuota> {
    let mut key = HeaderValue::from_str(token).ok()?;
    key.set_sensitive(true);
    let mut response = CLIENT
        .as_ref()?
        .get(url)
        .header("x-api-key", key)
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let content_length = response.content_length().unwrap_or(0);
    if content_length > MAX_REPORT_BYTES as u64 {
        return None;
    }
    let mut body = Vec::with_capacity(content_length as usize);
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > MAX_REPORT_BYTES - body.len() {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    parse_weekly(&body)
}

fn append_status(reply: &mut String, week: Option<WeeklyQuota>) {
    reply.push_str("\n\nCota semanal do tenant (compartilhada): ");
    let Some(week) = week else {
        reply.push_str("indisponível.");
        return;
    };
    let used = (week.used_fraction * 1_000.0).round() as u16;
    let remaining = 1_000 - used;
    let _ = write!(
        reply,
        "{},{}% usados; {},{}% disponíveis.",
        used / 10,
        used % 10,
        remaining / 10,
        remaining % 10
    );
    if let Some(reset) = week
        .resets_at
        .filter(|&timestamp| timestamp > 0)
        .and_then(DateTime::<Utc>::from_timestamp_millis)
    {
        let offset = FixedOffset::west_opt(3 * 3_600).expect("Brasília UTC−03:00 is a valid offset");
        let local = reset.with_timezone(&offset);
        let _ = write!(
            reply,
            "\nRenovação: {} (Brasília, UTC−03:00).",
            local.format("%d/%m/%Y às %H:%M")
        );
    } else if week.waiting_for_first_use {
        reply.push_str("\nA janela semanal começa no primeiro uso.");
    } else {
        reply.push_str("\nData de renovação indisponível.");
    }
    reply.push_str("\nFonte: proxy de cota do tenant.");
}

pub(super) async fn append(reply: &mut String, ctx: &ChannelRuntimeContext) {
    let week = match tenant_token(ctx.prompt_config.as_ref(), &ctx.model_provider_ref) {
        Some(token) => fetch(QUOTA_URL, token).await,
        None => None,
    };
    append_status(reply, week);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn report(used: f64, reset: Option<i64>) -> String {
        let limits = serde_json::json!([
            {
                "scope": {"shared": true}, "window": {"durationMs": 18_000_000},
                "amount": {"usedFraction": 0.9}, "status": "ok"
            },
            {
                "scope": {"shared": true}, "window": {"durationMs": WEEK_MS, "resetsAt": reset},
                "amount": {"usedFraction": used}, "status": "ok"
            }
        ]);
        serde_json::json!({"quota": true, "reports": [{"limits": limits}, {"limits": limits}]})
            .to_string()
    }

    #[test]
    fn channel_context_usage_weekly_quota_uses_only_shared_week_and_labels_reset() {
        let render = |used, reset| {
            let mut reply = String::from("contexto");
            append_status(&mut reply, parse_weekly(report(used, reset).as_bytes()));
            reply
        };
        let active = render(0.271, Some(1_735_689_600_000));
        assert!(active.contains("27,1% usados; 72,9% disponíveis"));
        assert!(active.contains("31/12/2024 às 21:00 (Brasília, UTC−03:00)"));
        assert!(active.contains("Fonte: proxy de cota do tenant."));
        assert!(render(0.0, None).contains("começa no primeiro uso"));
        assert!(render(0.5, None).contains("Data de renovação indisponível"));
        assert!(render(1.5, None).ends_with("indisponível."));
    }

    #[tokio::test]
    async fn channel_context_usage_weekly_quota_isolates_tokens_and_rejects_redirects() {
        let fixture = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!("http://{}/trap", trap.local_addr().unwrap());
        let url = format!("http://{}/v1/cota", fixture.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut stream, _) = fixture.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0; 256];
                while !request.ends_with(b"\r\n\r\n") {
                    let count = stream.read(&mut buffer).await.unwrap();
                    assert!(count > 0 && request.len() < 1_024);
                    request.extend_from_slice(&buffer[..count]);
                }
                let request = std::str::from_utf8(&request).unwrap();
                assert!(request.starts_with("GET /v1/cota HTTP/1.1\r\n"));
                let (status, extra, body) = if request.contains("x-api-key: synthetic-a\r\n") {
                    ("200 OK", String::new(), report(0.2, None))
                } else if request.contains("x-api-key: synthetic-b\r\n") {
                    ("200 OK", String::new(), report(0.7, None))
                } else if request.contains("x-api-key: synthetic-redirect\r\n") {
                    ("302 Found", format!("Location: {location}\r\n"), String::new())
                } else {
                    ("401 Unauthorized", String::new(), String::new())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\n{extra}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let config = |token, uri| {
            toml::from_str::<Config>(&format!(
                "[providers.models.anthropic.startup]\napi_key = '{token}'\nuri = '{uri}'\n"
            ))
            .unwrap()
        };
        let a = config("synthetic-a", QUOTA_PROXY);
        let b = config("synthetic-b", QUOTA_PROXY);
        let a_token = tenant_token(&a, "anthropic.startup").unwrap();
        let b_token = tenant_token(&b, "anthropic.startup").unwrap();
        assert_eq!(fetch(&url, a_token).await.unwrap().used_fraction, 0.2);
        assert_eq!(fetch(&url, b_token).await.unwrap().used_fraction, 0.7);
        assert!(fetch(&url, "synthetic-invalid").await.is_none());
        assert!(fetch(&url, "synthetic-redirect").await.is_none());
        server.await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(25), trap.accept()).await.is_err());
        let untrusted = config("synthetic-a", "https://example.invalid:4000");
        assert!(tenant_token(&untrusted, "anthropic.startup").is_none());
    }
}
