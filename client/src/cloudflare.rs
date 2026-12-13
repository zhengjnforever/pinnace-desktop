use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pinnace_core::transport::{IceAgent, IceServer, Mapping, Paths};
use rand::RngCore;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use url::Url;

pub const CLIENT_ID: &str = "8fec6fca692ab28b5fd46478c438b3b9";
pub const SCOPES: &str = "account-settings.read account-analytics.read d1.read d1.write realtime.read realtime.write offline_access";
const AUTHORIZE_URL: &str = "https://dash.cloudflare.com/oauth2/auth";
const TOKEN_URL: &str = "https://dash.cloudflare.com/oauth2/token";
const REVOKE_URL: &str = "https://dash.cloudflare.com/oauth2/revoke";
const API_BASE: &str = "https://api.cloudflare.com/client/v4";
const MAILBOX_DB_NAME: &str = "pinnace";
const SIGNAL_LIFETIME_SECS: i64 = 300;

pub const DEFAULT_STUN_URLS: &[&str] = &[
    "stun:stun.hitv.com:3478",
    "stun:stun.chat.bilibili.com:3478",
    "stun:stun.cloudflare.com:3478",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CloudflareAuth {
    OAuth {
        access_token: String,
        refresh_token: String,
        expiry_unix: u64,
    },
    ApiToken {
        token: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudflareAccount {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudflareDatabase {
    pub uuid: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudflareHost {
    pub key: String,
    pub name: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IceServerEntry {
    pub urls: Vec<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub credential: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignalIce {
    #[serde(rename = "type")]
    pub kind: String,
    pub attempt: String,
    pub ufrag: String,
    pub pwd: String,
    pub candidates: Vec<String>,
    pub nat: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_base64url_32() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn pkce_challenge(verifier: &str) -> String {
    let hash = digest(&SHA256, verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

fn random_attempt_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn mapping_to_str(m: Mapping) -> &'static str {
    match m {
        Mapping::Independent => "independent",
        Mapping::Dependent => "dependent",
        Mapping::Unknown => "unknown",
    }
}

pub fn str_to_mapping(s: &str) -> Mapping {
    match s {
        "independent" => Mapping::Independent,
        "dependent" => Mapping::Dependent,
        _ => Mapping::Unknown,
    }
}

pub fn is_relay_candidate(candidate: &str) -> bool {
    let mut parts = candidate.split_whitespace();
    while let Some(tok) = parts.next() {
        if tok == "typ" {
            return parts.next() == Some("relay");
        }
    }
    false
}

pub fn filter_candidates(candidates: &[String], relay_only: bool) -> Vec<String> {
    candidates
        .iter()
        .filter(|c| is_relay_candidate(c) == relay_only)
        .cloned()
        .collect()
}

pub fn open_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

fn parse_http_query(request: &str) -> Option<HashMap<String, String>> {
    let first_line = request.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    if method != "GET" || target.starts_with("/favicon.ico") {
        return None;
    }
    let full = format!("http://127.0.0.1{target}");
    let parsed = Url::parse(&full).ok()?;
    let map: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if map.is_empty() { None } else { Some(map) }
}

/// Runs the native Cloudflare OAuth 2.0 + PKCE loopback redirect flow (`http://127.0.0.1:<port>`).
pub async fn start_oauth_login(on_url: impl FnOnce(String)) -> Result<CloudflareAuth> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("无法监听本地 OAuth 回调端口")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}");

    let verifier = random_base64url_32();
    let state = random_base64url_32();
    let challenge = pkce_challenge(&verifier);

    let mut auth_url = Url::parse(AUTHORIZE_URL)?;
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", CLIENT_ID)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", SCOPES)
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");

    let url_str = auth_url.to_string();
    open_in_browser(&url_str);
    on_url(url_str);

    let code = tokio::time::timeout(Duration::from_secs(300), async {
        loop {
            let (mut stream, _) = listener.accept().await?;
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.starts_with("GET /favicon.ico") {
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await;
                continue;
            }
            let Some(query) = parse_http_query(&req) else {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                continue;
            };
            let ok = query.get("state").map(String::as_str) == Some(state.as_str())
                && query.contains_key("code");
            let html = if ok {
                "<!doctype html><meta charset=\"utf-8\"><title>Pinnace Desktop</title><body style=\"font-family:sans-serif;text-align:center;padding:60px\"><h2>Cloudflare 登录成功</h2><p>可以关闭此页面并返回 Pinnace Desktop。</p></body>"
            } else {
                "<!doctype html><meta charset=\"utf-8\"><title>Pinnace Desktop</title><body style=\"font-family:sans-serif;text-align:center;padding:60px\"><h2>Cloudflare 授权未完成</h2><p>请返回 Pinnace Desktop 重试。</p></body>"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                html.len(),
                html
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;

            if query.get("state").map(String::as_str) != Some(state.as_str()) {
                continue;
            }
            if let Some(err) = query.get("error") {
                let desc = query.get("error_description").unwrap_or(err);
                bail!("Cloudflare 拒绝了授权: {desc}");
            }
            if let Some(code) = query.get("code") {
                return Ok(code.clone());
            }
        }
    })
    .await
    .map_err(|_| anyhow!("等待 Cloudflare 浏览器授权超时（5 分钟）"))??;

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;
    exchange_token(
        &http,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect_uri),
            ("code_verifier", &verifier),
            ("client_id", CLIENT_ID),
        ],
        None,
    )
    .await
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn exchange_token(
    http: &reqwest::Client,
    form: &[(&str, &str)],
    fallback_refresh: Option<&str>,
) -> Result<CloudflareAuth> {
    let resp = http.post(TOKEN_URL).form(form).send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    let body: TokenReply = serde_json::from_str(&text)
        .map_err(|_| anyhow!("Cloudflare Token 响应无法解析: {}", &text[..text.len().min(300)]))?;
    if !status.is_success() {
        let reason = body
            .error_description
            .or(body.error)
            .unwrap_or_else(|| text[..text.len().min(300)].to_owned());
        bail!("Cloudflare 登录失败: {reason}");
    }
    let access_token = body
        .access_token
        .ok_or_else(|| anyhow!("Cloudflare 未返回 access_token"))?;
    let refresh_token = body
        .refresh_token
        .or_else(|| fallback_refresh.map(str::to_owned))
        .ok_or_else(|| anyhow!("Cloudflare 未返回 refresh_token"))?;
    let expiry_unix = now_unix() + body.expires_in.unwrap_or(3600);
    Ok(CloudflareAuth::OAuth {
        access_token,
        refresh_token,
        expiry_unix,
    })
}

pub struct CloudflareClient {
    http: reqwest::Client,
    auth: Mutex<CloudflareAuth>,
    on_auth_updated: Box<dyn Fn(CloudflareAuth) + Send + Sync>,
}

#[derive(Deserialize)]
struct CfEnvelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<CfMessage>,
    result: Option<T>,
}

#[derive(Deserialize)]
struct CfMessage {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct D1QueryResult<R> {
    #[serde(default = "Vec::new")]
    results: Vec<R>,
}

#[derive(Deserialize)]
struct HostRow {
    key: String,
    name: String,
    addresses: String,
}

#[derive(Deserialize)]
struct IceServersRow {
    #[serde(rename = "iceServers")]
    ice_servers: String,
}

#[derive(Deserialize)]
struct SignalRow {
    id: i64,
    #[allow(dead_code)]
    sender: String,
    recipient: String,
    body: String,
}

#[derive(Deserialize)]
struct NoRow {}

impl CloudflareClient {
    pub fn new(
        auth: CloudflareAuth,
        on_auth_updated: impl Fn(CloudflareAuth) + Send + Sync + 'static,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            http,
            auth: Mutex::new(auth),
            on_auth_updated: Box::new(on_auth_updated),
        })
    }

    async fn bearer_token(&self) -> Result<String> {
        let mut guard = self.auth.lock().await;
        match &*guard {
            CloudflareAuth::ApiToken { token } => Ok(token.clone()),
            CloudflareAuth::OAuth {
                access_token,
                refresh_token,
                expiry_unix,
            } => {
                if *expiry_unix > now_unix() + 60 {
                    return Ok(access_token.clone());
                }
                let refreshed = exchange_token(
                    &self.http,
                    &[
                        ("grant_type", "refresh_token"),
                        ("refresh_token", refresh_token.as_str()),
                        ("client_id", CLIENT_ID),
                    ],
                    Some(refresh_token.as_str()),
                )
                .await?;
                let token = match &refreshed {
                    CloudflareAuth::OAuth { access_token, .. } => access_token.clone(),
                    CloudflareAuth::ApiToken { token } => token.clone(),
                };
                *guard = refreshed.clone();
                (self.on_auth_updated)(refreshed);
                Ok(token)
            }
        }
    }

    pub async fn revoke(&self) {
        let refresh = {
            let guard = self.auth.lock().await;
            match &*guard {
                CloudflareAuth::OAuth { refresh_token, .. } => Some(refresh_token.clone()),
                CloudflareAuth::ApiToken { .. } => None,
            }
        };
        if let Some(rt) = refresh {
            let _ = self
                .http
                .post(REVOKE_URL)
                .form(&[
                    ("token", rt.as_str()),
                    ("token_type_hint", "refresh_token"),
                    ("client_id", CLIENT_ID),
                ])
                .send()
                .await;
        }
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<T> {
        let token = self.bearer_token().await?;
        let url = format!("{API_BASE}/{path}");
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&token)
            .query(query)
            .send()
            .await?;
        parse_cf_envelope(resp.text().await?)
    }

    async fn d1_query<R: serde::de::DeserializeOwned>(
        &self,
        account_id: &str,
        db_uuid: &str,
        sql: &str,
        params: &[String],
    ) -> Result<Vec<R>> {
        let token = self.bearer_token().await?;
        let url = format!("{API_BASE}/accounts/{account_id}/d1/database/{db_uuid}/query");
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&token)
            .json(&serde_json::json!({ "sql": sql, "params": params }))
            .send()
            .await?;
        let batches: Vec<D1QueryResult<R>> = parse_cf_envelope(resp.text().await?)?;
        Ok(batches.into_iter().flat_map(|b| b.results).collect())
    }

    pub async fn find_mailbox(&self) -> Result<(CloudflareAccount, CloudflareDatabase)> {
        let accounts: Vec<CloudflareAccount> = self.get_json("accounts", &[]).await?;
        let account = accounts
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("Cloudflare 账号下未找到可用 Account"))?;
        let dbs: Vec<CloudflareDatabase> = self
            .get_json(
                &format!("accounts/{}/d1/database", account.id),
                &[("name", MAILBOX_DB_NAME)],
            )
            .await?;
        let db = dbs
            .into_iter()
            .find(|d| d.name == MAILBOX_DB_NAME)
            .ok_or_else(|| {
                anyhow!(
                    "未在 Cloudflare 账号（{}）中找到名为 `{MAILBOX_DB_NAME}` 的 D1 数据库，请确认被控 Mac 的 Pinnace Host 已开启 Cloudflare",
                    account.name
                )
            })?;
        Ok((account, db))
    }

    pub async fn list_hosts(
        &self,
        account_id: &str,
        db_uuid: &str,
    ) -> Result<Vec<CloudflareHost>> {
        let rows: Vec<HostRow> = self
            .d1_query(account_id, db_uuid, "SELECT key, name, addresses FROM host", &[])
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let addresses: Vec<String> = serde_json::from_str(&r.addresses).ok()?;
                Some(CloudflareHost {
                    key: r.key,
                    name: r.name,
                    addresses,
                })
            })
            .collect())
    }

    pub async fn host_ice_servers(
        &self,
        account_id: &str,
        db_uuid: &str,
        host_key: &str,
    ) -> Result<Vec<IceServerEntry>> {
        let rows: Vec<IceServersRow> = self
            .d1_query(
                account_id,
                db_uuid,
                "SELECT iceServers FROM host WHERE key = ?1",
                &[host_key.to_owned()],
            )
            .await?;
        if let Some(row) = rows.first() {
            let parsed: Vec<IceServerEntry> = serde_json::from_str(&row.ice_servers)
                .context("解析主机 iceServers 失败")?;
            Ok(parsed)
        } else {
            Ok(Vec::new())
        }
    }

    pub async fn send_offer(
        &self,
        account_id: &str,
        db_uuid: &str,
        own_key: &str,
        host_key: &str,
        offer: &SignalIce,
    ) -> Result<()> {
        let body = serde_json::to_string(offer)?;
        let _: Vec<NoRow> = self
            .d1_query(
                account_id,
                db_uuid,
                "INSERT INTO signal (recipient, sender, body, created) VALUES (?1, ?2, ?3, unixepoch())",
                &[host_key.to_owned(), own_key.to_owned(), body],
            )
            .await?;
        Ok(())
    }

    pub async fn take_answer(
        &self,
        account_id: &str,
        db_uuid: &str,
        own_key: &str,
        attempt: &str,
    ) -> Result<Option<SignalIce>> {
        let sql = format!(
            "DELETE FROM signal WHERE (recipient = ?1 AND json_extract(body, '$.attempt') = ?2) \
             OR created < unixepoch() - {SIGNAL_LIFETIME_SECS} RETURNING id, sender, recipient, body"
        );
        let mut rows: Vec<SignalRow> = self
            .d1_query(
                account_id,
                db_uuid,
                &sql,
                &[own_key.to_owned(), attempt.to_owned()],
            )
            .await?;
        rows.sort_by_key(|r| r.id);
        for row in rows {
            if row.recipient != own_key {
                continue;
            }
            if let Ok(sig) = serde_json::from_str::<SignalIce>(&row.body)
                && sig.kind == "answer"
                && sig.attempt == attempt
            {
                return Ok(Some(sig));
            }
        }
        Ok(None)
    }
}

fn parse_cf_envelope<T: serde::de::DeserializeOwned>(text: String) -> Result<T> {
    let env: CfEnvelope<T> = serde_json::from_str(&text)
        .map_err(|_| anyhow!("Cloudflare API 响应无法解析: {}", &text[..text.len().min(300)]))?;
    if !env.success {
        let msg = env
            .errors
            .into_iter()
            .map(|e| format!("{} ({})", e.message, e.code))
            .collect::<Vec<_>>()
            .join("; ");
        bail!("Cloudflare API 报错: {msg}");
    }
    env.result.ok_or_else(|| anyhow!("Cloudflare API 返回空结果"))
}

fn stun_ice_servers() -> Vec<IceServer> {
    DEFAULT_STUN_URLS
        .iter()
        .map(|u| IceServer {
            url: (*u).to_owned(),
            username: String::new(),
            credential: String::new(),
        })
        .collect()
}

fn turn_ice_servers(entries: &[IceServerEntry]) -> Vec<IceServer> {
    let mut out = Vec::new();
    for entry in entries {
        let (Some(user), Some(cred)) = (&entry.username, &entry.credential) else {
            continue;
        };
        for u in &entry.urls {
            if u.starts_with("turn:") || u.starts_with("turns:") {
                out.push(IceServer {
                    url: u.clone(),
                    username: user.clone(),
                    credential: cred.clone(),
                });
            }
        }
    }
    out
}

/// Starts both parallel ICE attempts (P2P STUN hole punching + Cloudflare Realtime TURN relay)
/// per `Protocol/v1.md` Section 11, attaching confirmed paths directly onto `paths`.
pub async fn start_ice_attempts(
    client: Arc<CloudflareClient>,
    account_id: String,
    db_uuid: String,
    own_key: String,
    host: CloudflareHost,
    paths: Arc<Paths>,
) -> Result<Vec<JoinHandle<()>>> {
    // Best-effort LAN direct ways if the host advertised reachable LAN addresses
    for raw in &host.addresses {
        if let Ok(sock) = raw.parse::<SocketAddr>() {
            let _ = paths.add_address(sock, raw.clone()).await;
        }
    }

    let ice_entries = client
        .host_ice_servers(&account_id, &db_uuid, &host.key)
        .await
        .unwrap_or_default();
    let turn_servers = turn_ice_servers(&ice_entries);
    let mut handles = Vec::new();

    // 1. Relay attempt (Cloudflare Realtime TURN) — usually confirms first across strict NATs
    if !turn_servers.is_empty() {
        let c = Arc::clone(&client);
        let acc = account_id.clone();
        let db = db_uuid.clone();
        let ok = own_key.clone();
        let hk = host.key.clone();
        let p = Arc::clone(&paths);
        handles.push(tokio::spawn(async move {
            if let Err(e) = run_single_attempt(c, acc, db, ok, hk, p, turn_servers, true, "cloudflare-turn").await {
                tracing::warn!("Cloudflare TURN relay attempt ended: {e}");
            }
        }));
    }

    // 2. P2P hole-punching attempt (public STUN only) — seamlessly takes over QUIC if direct punch succeeds
    {
        let c = Arc::clone(&client);
        let acc = account_id;
        let db = db_uuid;
        let ok = own_key;
        let hk = host.key;
        let p = paths;
        let stun_servers = stun_ice_servers();
        handles.push(tokio::spawn(async move {
            if let Err(e) = run_single_attempt(c, acc, db, ok, hk, p, stun_servers, false, "cloudflare-p2p").await {
                tracing::warn!("Cloudflare P2P punch attempt ended: {e}");
            }
        }));
    }

    Ok(handles)
}

#[allow(clippy::too_many_arguments)]
async fn run_single_attempt(
    client: Arc<CloudflareClient>,
    account_id: String,
    db_uuid: String,
    own_key: String,
    host_key: String,
    paths: Arc<Paths>,
    servers: Vec<IceServer>,
    relay_only: bool,
    label: &'static str,
) -> Result<()> {
    let mut agent = IceAgent::gather(&servers, false)
        .await
        .map_err(|e| anyhow!("ICE gather ({label}) 失败: {e}"))?;
    let all_candidates = agent.candidates().await;
    let candidates = filter_candidates(&all_candidates, relay_only);
    if candidates.is_empty() {
        bail!("ICE ({label}) 未收集到候选地址");
    }

    let (ufrag, pwd) = agent.credentials().await;
    let attempt = random_attempt_id();
    let nat = if relay_only {
        "unknown"
    } else {
        mapping_to_str(agent.mapping())
    };
    let offer = SignalIce {
        kind: "offer".to_owned(),
        attempt: attempt.clone(),
        ufrag,
        pwd,
        candidates,
        nat: nat.to_owned(),
    };

    client
        .send_offer(&account_id, &db_uuid, &own_key, &host_key, &offer)
        .await?;
    tracing::info!("sent Cloudflare ICE offer ({label}, attempt {})", &attempt[..8]);

    let deadline = Instant::now() + Duration::from_secs(60);
    let answer = loop {
        if Instant::now() >= deadline {
            bail!("等待 Mac 响应 Cloudflare ICE offer 超时 ({label})");
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
        if let Ok(Some(ans)) = client
            .take_answer(&account_id, &db_uuid, &own_key, &attempt)
            .await
        {
            break ans;
        }
    };

    let remote_candidates = filter_candidates(&answer.candidates, relay_only);
    if remote_candidates.is_empty() {
        bail!("Mac 返回的 ICE answer 无可用候选地址 ({label})");
    }

    let peer_mapping = if relay_only {
        Mapping::Unknown
    } else {
        str_to_mapping(&answer.nat)
    };
    agent
        .add_remote(&remote_candidates, peer_mapping)
        .await
        .map_err(|e| anyhow!("add_remote ({label}) 失败: {e}"))?;
    let joined = agent
        .join(&paths, label.to_owned(), answer.ufrag, answer.pwd)
        .await
        .map_err(|e| anyhow!("ICE join ({label}) 失败: {e}"))?;
    tracing::info!("Cloudflare ICE ({label}) join finished: confirmed={joined}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_matches_rfc7636_vector() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(pkce_challenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn signal_ice_json_matches_protocol_v1() {
        let offer = SignalIce {
            kind: "offer".into(),
            attempt: "0123456789abcdef0123456789abcdef".into(),
            ufrag: "abcd".into(),
            pwd: "0123456789012345678901".into(),
            candidates: vec![
                "candidate:1 1 udp 2130706431 192.168.1.20 61234 typ host".into(),
                "candidate:2 1 udp 16777215 1.2.3.4 55555 typ relay raddr 0.0.0.0 rport 0".into(),
            ],
            nat: "independent".into(),
        };
        let json = serde_json::to_string(&offer).expect("serialize");
        assert!(json.contains("\"type\":\"offer\""));
        let decoded: SignalIce = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, offer);

        assert_eq!(filter_candidates(&offer.candidates, true).len(), 1);
        assert_eq!(filter_candidates(&offer.candidates, false).len(), 1);
    }
}
