//! One loopback GOWA account per sandbox. Never route by a participant or a model output.
use super::{AppState, ServeTasks, run_gateway_chat_with_tools};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full, Limited};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{Notify, watch},
    time::timeout,
};
use zeroclaw_providers::multimodal::{IMAGE_MARKER_PREFIX, with_trusted_image};

const MEDIA_LIMIT: u64 = 5 * 1024 * 1024;
const SIGNATURE: &str = "x-hub-signature-256";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    tenant: String,
    slot: String,
    jid: String,
    webhook_secret: String,
    username: String,
    password: String,
    dm: Vec<String>,
    groups: Vec<String>,
    api_port: u16,
    webhook_port: u16,
    database: PathBuf,
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn phone(jid: &str) -> bool {
    jid.strip_suffix("@s.whatsapp.net").is_some_and(digits)
}

fn identifier(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl Account {
    fn validate(&self, addr: SocketAddr) -> Result<()> {
        ensure!(
            addr == SocketAddr::from((Ipv4Addr::LOCALHOST, self.webhook_port))
                && self.api_port != 0
                && self.api_port != self.webhook_port,
            "GOWA requires a dedicated loopback API and loopback gateway"
        );
        ensure!(
            identifier(&self.slot)
                && identifier(&self.tenant)
                && phone(&self.jid)
                && self.database.is_absolute()
                && !self.username.is_empty()
                && !self.username.contains(':')
                && !self.password.is_empty()
                && !self.webhook_secret.is_empty()
                && self.password != self.webhook_secret,
            "invalid GOWA account"
        );
        ensure!(
            self.dm.iter().all(|id| phone(id) && id != &self.jid)
                && self
                    .groups
                    .iter()
                    .all(|id| id.strip_suffix("@g.us").is_some_and(|n| {
                        n.split_once('-')
                            .map_or_else(|| digits(n), |(a, b)| digits(a) && digits(b))
                    })),
            "invalid GOWA allowlist"
        );
        Ok(())
    }

    fn verify(&self, raw: &[u8], signature: &[u8]) -> bool {
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(self.webhook_secret.as_bytes()) else {
            return false;
        };
        mac.update(raw);
        mac.verify_slice(signature).is_ok()
    }

    fn session(&self, chat: &str) -> String {
        let key = format!("{}\0{}\0{}\0{chat}", self.tenant, self.slot, self.jid);
        format!("gowa-{}", hex::encode(Sha256::digest(key)))
    }

    fn admit<'a>(&self, event: &'a Value) -> Option<Message<'a>> {
        if event["event"] != "message"
            || event["device_id"] != self.jid
            || event
                .get("session_id")
                .is_some_and(|s| s.as_str() != Some(self.slot.as_str()))
        {
            return None;
        }
        let p = &event["payload"];
        let id = p["id"].as_str()?;
        let chat = p["chat_id"].as_str()?;
        let own = p["is_from_me"].as_bool()?;
        let sender = p["from"].as_str()?;
        let group = self.groups.iter().any(|g| g == chat);
        if !identifier(id)
            || !(group || self.dm.iter().any(|d| d == chat))
            || (!own && (sender.is_empty() || sender == self.jid || (!group && sender != chat)))
            || p["view_once"] == true
            || [
                "poll",
                "reaction",
                "audio",
                "video",
                "video_note",
                "document",
                "sticker",
                "contact",
                "contacts_array",
                "list",
                "live_location",
                "location",
                "order",
                "template",
                "buttons",
                "product",
                "selection",
                "interactive",
                "interactive_reply",
                "album",
                "placeholder",
            ]
            .iter()
            .any(|key| p.get(*key).is_some())
        {
            return None;
        }
        let body = p["body"].as_str().unwrap_or_default();
        if body.contains(IMAGE_MARKER_PREFIX) {
            return None;
        }
        let media = if p.get("image").is_some() || p.get("media_info").is_some() {
            let info = &p["media_info"];
            let size = info["file_length"].as_u64()?;
            let hash = info["file_sha256"].as_str()?;
            if !p["image"].is_object()
                || !matches!(info["mime_type"].as_str()?, "image/jpeg" | "image/png")
                || !(1..=MEDIA_LIMIT).contains(&size)
                || STANDARD.decode(hash).ok()?.len() != 32
            {
                return None;
            }
            Some((size, hash))
        } else {
            None
        };
        if media.is_none() && body.trim().is_empty() {
            return None;
        }
        Some(Message {
            id,
            chat,
            body,
            media,
            own,
        })
    }

    // A fresh connection to a literal address: no proxies, redirects, or retry of a POST.
    async fn api(&self, path: &str, body: Option<Value>) -> Result<Value> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.api_port));
        let auth = STANDARD.encode(format!("{}:{}", self.username, self.password));
        let request = hyper::Request::builder()
            .method(if body.is_some() { "POST" } else { "GET" })
            .uri(path)
            .header("host", addr.to_string())
            .header("x-device-id", &self.slot)
            .header("authorization", format!("Basic {auth}"))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                body.map(|b| b.to_string()).unwrap_or_default(),
            )))?;
        timeout(Duration::from_secs(30), async {
            let socket = hyper_util::rt::TokioIo::new(TcpStream::connect(addr).await?);
            let (mut client, connection) = hyper::client::conn::http1::handshake(socket).await?;
            let exchange = async {
                let response = client.send_request(request).await?;
                ensure!(response.status() == StatusCode::OK, "GOWA HTTP error");
                let bytes = Limited::new(response.into_body(), super::MAX_BODY_SIZE)
                    .collect()
                    .await
                    .map_err(|_| anyhow::anyhow!("invalid GOWA response"))?
                    .to_bytes();
                let mut data: Value = serde_json::from_slice(&bytes)?;
                ensure!(data["code"] == "SUCCESS", "GOWA API refused request");
                Ok(data["results"].take())
            };
            tokio::pin!(exchange);
            tokio::select! {
                result = &mut exchange => result,
                done = connection => { done?; exchange.await }
            }
        })
        .await?
    }

    async fn check_binding(&self) -> Result<()> {
        let device = self.api(&format!("/devices/{}", self.slot), None).await?;
        ensure!(
            device["id"] == self.slot
                && device["jid"] == self.jid
                && device["state"] == "logged_in",
            "GOWA account not connected"
        );
        let hook = self
            .api(&format!("/devices/{}/webhook", self.slot), None)
            .await?;
        ensure!(
            hook["device_id"] == self.slot
                && hook["webhook_secret"] == self.webhook_secret
                && hook["webhook_url"] == format!("http://127.0.0.1:{}/gowa", self.webhook_port),
            "GOWA webhook revoked"
        );
        Ok(())
    }
}

struct Message<'a> {
    id: &'a str,
    chat: &'a str,
    body: &'a str,
    media: Option<(u64, &'a str)>,
    own: bool,
}

// Only the authenticated local download API supplies a path. Never dereference webhook URLs.
fn take_image(
    root: &cap_std::fs::Dir,
    result: &Value,
    msg: &Message<'_>,
    size: u64,
    hash: &str,
) -> Result<Vec<u8>> {
    let path = result["file_path"]
        .as_str()
        .and_then(|p| p.strip_prefix("statics/media/"))
        .context("invalid media root")?;
    let mut parts = path.split('/');
    let chat = parts.next().context("missing media chat")?;
    let date = parts.next().context("missing media date")?;
    let file = parts.next().context("missing media filename")?;
    ensure!(
        parts.next().is_none()
            && digits(chat)
            && Some(chat) == msg.chat.split(['-', '@']).next()
            && chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").is_ok()
            && !file.starts_with('.')
            && !file.contains('\\')
            && !file.is_empty()
            && result["filename"] == file
            && result["message_id"] == msg.id
            && result["media_type"] == "image",
        "invalid GOWA media binding"
    );
    let mut dir = root.try_clone()?;
    for component in [chat, date] {
        ensure!(
            dir.symlink_metadata(component)?.is_dir(),
            "invalid media directory"
        );
        dir = dir.open_dir(component)?;
    }
    ensure!(dir.symlink_metadata(file)?.is_file(), "invalid media file");
    let input = dir.open(file)?;
    dir.remove_file(file)?;
    ensure!(
        result["file_size"] == size && input.metadata()?.len() == size,
        "invalid media size"
    );
    let mut bytes = Vec::with_capacity(size as usize);
    input.take(size + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == size && STANDARD.encode(Sha256::digest(&bytes)) == hash,
        "wrong image digest"
    );
    Ok(bytes)
}

struct Channel {
    account: Account,
    db: Mutex<Connection>,
    wake: Notify,
}

impl Channel {
    fn open(account: Account) -> Result<Self> {
        let db = Connection::open(&account.database)?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
            PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS inbound (
                session TEXT NOT NULL, id TEXT NOT NULL, raw BLOB, signature BLOB,
                status TEXT NOT NULL, digest BLOB, attempted INTEGER, outbound TEXT,
                PRIMARY KEY(session,id), UNIQUE(session,outbound));
            CREATE INDEX IF NOT EXISTS pending ON inbound(status) WHERE status='pending';",
        )?;
        Ok(Self {
            account,
            db: Mutex::new(db),
            wake: Notify::new(),
        })
    }

    fn accept(&self, raw: &[u8], signature: &[u8], vision: bool) -> Result<()> {
        let event: Value = serde_json::from_slice(raw)?;
        let Some(msg) = self.account.admit(&event) else {
            return Ok(());
        };
        if msg.media.is_some() && !vision {
            return Ok(());
        }
        let session = self.account.session(msg.chat);
        if msg.own {
            // Never start a turn from an echo. Resolve only a single matching attempt,
            // counting confirmed attempts too so repeated replies remain ambiguous.
            if let Some(timestamp) = event["payload"]["timestamp"].as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()) {
                // An operator could also have typed identical text. Distinguish
                // echo evidence from a receipt returned by our own HTTP POST.
                self.db.lock().execute("UPDATE OR IGNORE inbound SET status='echo_matched', outbound=?1
                    WHERE status='uncertain' AND rowid=(
                        SELECT min(rowid) FROM inbound WHERE session=?2 AND digest=?3
                        AND attempted BETWEEN ?4-30 AND ?4+1 HAVING count(*)=1)",
                    params![msg.id, session, Sha256::digest(msg.body).as_slice(), timestamp.timestamp()])?;
            }
        } else if self.db.lock().execute("INSERT INTO inbound(session,id,raw,signature,status) VALUES(?1,?2,?3,?4,'pending') ON CONFLICT(session,id) DO NOTHING",
            params![session, msg.id, raw, signature])? == 1 {
            self.wake.notify_one();
        }
        Ok(())
    }

    async fn process(
        &self,
        state: &AppState,
        row: i64,
        raw: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        ensure!(self.account.verify(raw, signature), "revoked webhook");
        let event = serde_json::from_slice(raw)?;
        let msg = self.account.admit(&event).context("revoked route")?;
        let session = self.account.session(msg.chat);
        ensure!(!msg.own && self.db.lock().query_row("SELECT EXISTS(SELECT 1 FROM inbound WHERE rowid=?1 AND session=?2 AND id=?3 AND status='pending')", params![row, session, msg.id], |r| r.get::<_,bool>(0))?, "stale GOWA binding");
        self.account.check_binding().await?;
        let text = if msg.body.trim().is_empty() {
            "Descreva a imagem."
        } else {
            msg.body
        };
        let turn = run_gateway_chat_with_tools(state, text, Some(&session), Some("assistant"));
        let outcome = if let Some((size, hash)) = msg.media {
            ensure!(vision_enabled(state), "GOWA vision disabled");
            let result = self
                .account
                .api(
                    &format!("/message/{}/download?phone={}", msg.id, msg.chat),
                    None,
                )
                .await?;
            let root = cap_std::fs::Dir::open_ambient_dir(
                "/var/lib/clawnest/statics/media",
                cap_std::ambient_authority(),
            )?;
            let bytes = take_image(&root, &result, &msg, size, hash)?;
            ensure!(vision_enabled(state), "GOWA vision disabled");
            with_trusted_image(&bytes, turn).await??
        } else {
            turn.await?
        };
        let response = outcome.response.trim();
        ensure!(
            !response.is_empty() && !response.contains(IMAGE_MARKER_PREFIX),
            "invalid GOWA reply"
        );
        self.account.check_binding().await?;
        // Commit before writing to the socket. Even process death cannot schedule a second POST.
        ensure!(self.db.lock().execute("UPDATE inbound SET raw=NULL, signature=NULL, status='uncertain', attempted=unixepoch(), digest=?1 WHERE rowid=?2 AND status='pending'", params![Sha256::digest(response).as_slice(), row])? == 1, "already attempted");
        // GOWA resolves reply_message_id by device + ID, not by chat. A collision
        // would quote a different conversation. Correlate in our ledger instead.
        let sent = self
            .account
            .api(
                "/send/message",
                Some(json!({"phone":msg.chat,"message":response})),
            )
            .await?;
        let outbound = sent["message_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("missing GOWA receipt")?;
        self.db.lock().execute("UPDATE inbound SET status='sent',outbound=?1 WHERE rowid=?2 AND status IN ('uncertain','echo_matched')", params![outbound,row])?;
        Ok(())
    }

    // One account, one FIFO: concurrent messages never overlap in the same agent history.
    async fn drain(&self, state: &AppState) -> Result<()> {
        loop {
            let pending = self.db.lock().query_row("SELECT rowid, raw, signature FROM inbound WHERE status='pending' ORDER BY rowid LIMIT 1", [], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,Vec<u8>>(1)?, r.get::<_,Vec<u8>>(2)?))).optional()?;
            let Some((row, raw, signature)) = pending else {
                return Ok(());
            };
            if !matches!(
                timeout(
                    Duration::from_secs(300),
                    self.process(state, row, &raw, &signature)
                )
                .await,
                Ok(Ok(()))
            ) {
                self.db.lock().execute("UPDATE inbound SET raw=NULL, signature=NULL, status='failed' WHERE rowid=?1 AND status='pending'", [row])?;
            }
        }
    }
}

fn vision_enabled(state: &AppState) -> bool {
    let config = state.config.read();
    config.multimodal.trusted_images_only
        && config
            .agents
            .get("assistant")
            .and_then(|a| a.model_provider.strip_prefix("openai."))
            .and_then(|alias| config.providers.models.openai.get(alias))
            .is_some_and(|p| p.base.vision == Some(true))
}

async fn webhook(
    State((channel, state)): State<(Arc<Channel>, Arc<AppState>)>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let mut signatures = headers.get_all(SIGNATURE).iter();
    let Some(signature) = signatures
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("sha256="))
        .filter(|s| s.len() == 64)
        .and_then(|s| hex::decode(s).ok())
    else {
        return StatusCode::UNAUTHORIZED;
    };
    if signatures.next().is_some() || !channel.account.verify(&body, &signature) {
        return StatusCode::UNAUTHORIZED;
    }
    match channel.accept(&body, &signature, vision_enabled(&state)) {
        Ok(()) => StatusCode::OK,
        Err(e) if e.is::<serde_json::Error>() => StatusCode::BAD_REQUEST,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

pub(super) fn router(
    state: &AppState,
    addr: SocketAddr,
    tasks: &ServeTasks,
    mut stop: watch::Receiver<bool>,
) -> Result<Router> {
    let raw = match std::fs::read("/etc/clawnest/gowa.json") {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Router::new()),
        Err(e) => return Err(e.into()),
    };
    let account: Account =
        serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("invalid GOWA configuration"))?;
    account.validate(addr)?;
    ensure!(
        state.pairing.require_pairing(),
        "GOWA requires gateway pairing"
    );
    let channel = Arc::new(Channel::open(account)?);
    let worker = Arc::clone(&channel);
    let gateway = Arc::new(state.clone());
    let state = Arc::clone(&gateway);
    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop.changed() => return,
                result = worker.drain(&state) => {
                    if result.is_err() {
                        ::zeroclaw_log::record!(ERROR, ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note), "GOWA queue unavailable");
                    }
                }
            }
            tokio::select! { _ = stop.changed() => return, _ = worker.wake.notified() => {} }
        }
    });
    Ok(Router::new()
        .route("/gowa", post(webhook))
        .with_state((channel, gateway))
        .layer(axum::extract::DefaultBodyLimit::max(super::MAX_BODY_SIZE)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, method, path},
    };

    fn fixture(tmp: &tempfile::TempDir, port: u16) -> Account {
        Account {
            tenant: "alpha".into(),
            slot: "alpha".into(),
            jid: "111@s.whatsapp.net".into(),
            webhook_secret: "signing-key".into(),
            username: "api".into(),
            password: "local".into(),
            dm: vec!["222@s.whatsapp.net".into()],
            groups: vec!["123-456@g.us".into()],
            api_port: port,
            webhook_port: 3099,
            database: tmp.path().join("messages.db"),
        }
    }

    fn event() -> Value {
        json!({"event":"message","device_id":"111@s.whatsapp.net","session_id":"alpha",
            "payload":{"id":"ABC","from":"222@s.whatsapp.net","chat_id":"123-456@g.us","body":"hi","is_from_me":false}})
    }

    fn signed(event: &Value) -> (HeaderMap, Bytes) {
        let bytes = Bytes::from(event.to_string());
        let mut mac = Hmac::<Sha256>::new_from_slice(b"signing-key").unwrap();
        mac.update(&bytes);
        let mut headers = HeaderMap::new();
        headers.insert(
            SIGNATURE,
            format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
                .parse()
                .unwrap(),
        );
        (headers, bytes)
    }

    #[test]
    fn exact_binding_chat_and_content_only() {
        let tmp = tempfile::tempdir().unwrap();
        let mut a = fixture(&tmp, 3000);
        a.validate("127.0.0.1:3099".parse().unwrap()).unwrap();
        assert!(a.validate("0.0.0.0:3099".parse().unwrap()).is_err());
        let mut dm = event();
        dm["payload"]["chat_id"] = json!("222@s.whatsapp.net");
        dm.as_object_mut().unwrap().remove("session_id");
        assert!(a.admit(&dm).is_some());
        assert_ne!(a.session("222@s.whatsapp.net"), a.session("123-456@g.us"));
        dm["payload"]["from"] = json!("333@s.whatsapp.net");
        assert!(a.admit(&dm).is_none());
        for (field, value) in [
            ("/session_id", json!("bravo")),
            ("/session_id", Value::Null),
            ("/device_id", json!("999@s.whatsapp.net")),
            ("/event", json!("message.edited")),
            ("/payload/chat_id", json!("333@g.us")),
            ("/payload/from", json!("111@s.whatsapp.net")),
            ("/payload/body", json!("[IMAGE:/etc/secret]")),
            ("/payload/id", json!("../x")),
        ] {
            let mut e = event();
            *e.pointer_mut(field).unwrap() = value;
            assert!(a.admit(&e).is_none(), "{field}");
        }
        a.groups.clear();
        assert!(a.admit(&event()).is_none());
    }

    #[tokio::test]
    async fn simultaneous_duplicate_restart_uncertain_post_and_signed_echo() {
        let _capture = crate::lock_gateway_chat_dispatch_capture_for_test().await;
        let tmp = tempfile::tempdir().unwrap();
        let api = MockServer::start().await;
        let port = api.address().port();
        Mock::given(method("GET"))
            .and(path("/devices/alpha"))
            .and(header("authorization", "Basic YXBpOmxvY2Fs"))
            .and(header("x-device-id", "alpha"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"code":"SUCCESS","results":{
                "id":"alpha","jid":"111@s.whatsapp.net","state":"logged_in"}})),
            )
            .expect(2)
            .mount(&api)
            .await;
        Mock::given(method("GET")).and(path("/devices/alpha/webhook"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"code":"SUCCESS","results":{
                "device_id":"alpha","webhook_url":"http://127.0.0.1:3099/gowa","webhook_secret":"signing-key"}})))
            .expect(2).mount(&api).await;
        Mock::given(method("POST"))
            .and(path("/send/message"))
            .and(header("x-device-id", "alpha"))
            .and(body_json(json!({"phone":"123-456@g.us","message":"ok"})))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"code":"SUCCESS","results":{}})),
            )
            .expect(1)
            .mount(&api)
            .await;
        let state = Arc::new(crate::tests::admin_paircode_state(&tmp, true, false));
        let channel = Arc::new(Channel::open(fixture(&tmp, port)).unwrap());
        let (headers, body) = signed(&event());
        let ctx = State((channel.clone(), state.clone()));
        assert_eq!(
            webhook(ctx.clone(), headers.clone(), Bytes::from_static(b"{}")).await,
            StatusCode::UNAUTHORIZED
        );
        let (left, right) = tokio::join!(
            webhook(ctx.clone(), headers.clone(), body.clone()),
            webhook(ctx, headers.clone(), body.clone())
        );
        assert_eq!((left, right), (StatusCode::OK, StatusCode::OK));
        drop(channel);
        let channel = Arc::new(Channel::open(fixture(&tmp, port)).unwrap());
        channel.drain(&state).await.unwrap();
        drop(channel);
        let channel = Arc::new(Channel::open(fixture(&tmp, port)).unwrap());
        let ctx = State((channel.clone(), state.clone()));
        webhook(ctx.clone(), headers, body).await;
        channel.drain(&state).await.unwrap();
        let status = || {
            channel
                .db
                .lock()
                .query_row(
                    "SELECT status FROM inbound WHERE id='ABC' AND raw IS NULL",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .unwrap()
        };
        assert_eq!(status(), "uncertain");
        let mut echo = event();
        echo["payload"] = json!({"id":"OUT","chat_id":"123-456@g.us","from":"111@s.whatsapp.net",
            "body":"other","is_from_me":true,"timestamp":chrono::Utc::now().to_rfc3339()});
        let (h, b) = signed(&echo);
        webhook(ctx.clone(), h, b).await;
        assert_eq!(status(), "uncertain");
        echo["payload"]["body"] = json!("ok");
        let (h, b) = signed(&echo);
        webhook(ctx, h, b).await;
        channel.drain(&state).await.unwrap();
        assert_eq!(status(), "echo_matched");
        api.verify().await;
    }

    #[tokio::test]
    async fn revoked_number_and_disabled_vision_do_not_send() {
        let tmp = tempfile::tempdir().unwrap();
        let api = MockServer::start().await;
        Mock::given(path("/devices/alpha")).respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"code":"SUCCESS","results":{"id":"alpha","jid":"333@s.whatsapp.net","state":"logged_in"}})))
            .expect(1).mount(&api).await;
        let state = Arc::new(crate::tests::admin_paircode_state(&tmp, true, false));
        let channel = Arc::new(Channel::open(fixture(&tmp, api.address().port())).unwrap());
        let ctx = State((channel.clone(), state.clone()));
        let mut image = event();
        image["payload"]["image"] = json!({"url":"http://127.0.0.1/"});
        image["payload"]["media_info"] = json!({"mime_type":"image/png","file_length":3,"file_sha256":STANDARD.encode(Sha256::digest(b"png"))});
        let (h, b) = signed(&image);
        webhook(ctx.clone(), h, b).await;
        assert_eq!(
            channel
                .db
                .lock()
                .query_row("SELECT count(*) FROM inbound", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        let (h, b) = signed(&event());
        webhook(ctx, h, b).await;
        channel.drain(&state).await.unwrap();
        assert_eq!(api.received_requests().await.unwrap().len(), 1);
    }

    #[test]
    fn image_is_bound_to_chat_message_and_digest_then_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let a = fixture(&tmp, 3000);
        let e = event();
        let msg = a.admit(&e).unwrap();
        let root =
            cap_std::fs::Dir::open_ambient_dir(tmp.path(), cap_std::ambient_authority()).unwrap();
        root.create_dir_all("123/2026-12-15").unwrap();
        let path = "123/2026-12-15/a.jpg";
        let result = json!({"file_path":format!("statics/media/{path}"),"filename":"a.jpg","media_type":"image","file_size":3,"message_id":"ABC"});
        let hash = STANDARD.encode(Sha256::digest(b"abc"));
        root.write(path, b"bad").unwrap();
        assert!(take_image(&root, &result, &msg, 3, &hash).is_err());
        assert!(!root.exists(path));
        root.write(path, b"abc").unwrap();
        for other in [
            "statics/media/999/2026-12-15/a.jpg",
            "statics/media/123/../a.jpg",
            "/tmp/a.jpg",
        ] {
            let mut bad = result.clone();
            bad["file_path"] = json!(other);
            assert!(take_image(&root, &bad, &msg, 3, &hash).is_err());
        }
        assert_eq!(take_image(&root, &result, &msg, 3, &hash).unwrap(), b"abc");
        assert!(!root.exists(path));
    }
}
