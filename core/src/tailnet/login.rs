//! Registering this device with the control server, in the browser or with an auth key.

use std::time::{Duration, Instant};

use super::{Error, Problem};
use super::control::{ControlSession, RegisterResp};
use super::keys::{PrivateKey, TailnetState};

const LOGIN_POLL_INTERVAL: Duration = Duration::from_millis(800);
const LOGIN_WAIT_TIMEOUT: Duration = Duration::from_secs(600);

/// Interactive browser OAuth registration handle: gives `auth_url` right away, then `wait_authorized` blocks on H2
/// until the user approves in the browser and returns the serialized `TailnetState` JSON.
pub struct LoginSession {
    auth_url: String,
    authorized_immediately: bool,
    control: ControlSession,
    state: TailnetState,
    node_pub: [u8; 32],
}

impl LoginSession {
    pub async fn start(control_url: Option<&str>, hostname: &str, machine_key_hex: &str) -> Result<Self, Error> {
        let (control, state, node_pub, resp) = register(control_url, hostname, machine_key_hex, None).await?;
        let authorized_immediately = resp.machine_authorized && resp.auth_url.is_empty();
        if !authorized_immediately && resp.auth_url.is_empty() {
            return Err(Error::Auth(Problem::NoLoginLink));
        }
        Ok(Self {
            auth_url: resp.auth_url,
            authorized_immediately,
            control,
            state,
            node_pub,
        })
    }

    pub fn auth_url(&self) -> &str {
        &self.auth_url
    }

    pub async fn wait_authorized(self) -> Result<String, Error> {
        self.wait_authorized_inner(LOGIN_POLL_INTERVAL, LOGIN_WAIT_TIMEOUT).await
    }

    async fn wait_authorized_inner(mut self, poll_interval: Duration, timeout: Duration) -> Result<String, Error> {
        if self.authorized_immediately {
            return self.state.to_json();
        }

        // 1. Try Followup long-poll first (completes immediately on single-instance Headscale or matching shard).
        match self
            .control
            .register(&self.state, &self.node_pub, None, &self.auth_url, false)
            .await
        {
            Ok(resp) if resp.machine_authorized || resp.auth_url.is_empty() => {
                self.state.set_login_name(resp.login.login_name);
                return self.state.to_json();
            }
            Ok(_) => {}
            Err(err @ (Error::Auth(_) | Error::State(_) | Error::Crypto(_))) => return Err(err),
            Err(err) => {
                // On multi-shard controlplane, Followup before NodeKey is bound to a tailnet
                // can route to a different shard and return `HTTP 410: auth path not found`.
                log::info!("Tailscale register followup fell back to read-only map poll: {err}");
            }
        }

        // 2. Poll read-only `/machine/map` without mutating or invalidating `self.auth_url`.
        let machine_key = self.state.machine_key()?;
        let disco_pub = PrivateKey::generate().public_bytes();
        let deadline = Instant::now() + timeout;

        loop {
            match tokio::time::timeout(
                Duration::from_secs(10),
                self.control.probe_authorized(&self.state, &self.node_pub, &disco_pub),
            )
            .await
            {
                Ok(Ok(Some(snap))) => {
                    self.state.absorb(&snap);
                    return self.state.to_json();
                }
                Ok(Ok(None)) => {}
                Ok(Err(err @ Error::Auth(_))) => return Err(err),
                Ok(Err(_)) | Err(_) => {
                    if let Ok(Ok(reconnected)) = tokio::time::timeout(
                        Duration::from_secs(10),
                        ControlSession::connect(&self.state.control_url, &machine_key),
                    )
                    .await
                    {
                        self.control = reconnected;
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(Error::Auth(Problem::LoginTimedOut));
            }
            tokio::time::sleep(poll_interval).await;
        }
    }
}

/// Registers headlessly using a pre-generated Tailscale / Headscale Auth Key (`tskey-auth-...`) and returns state JSON.
pub async fn login_with_auth_key(
    control_url: Option<&str>,
    hostname: &str,
    auth_key: &str,
    machine_key_hex: &str,
) -> Result<String, Error> {
    let (_, state, _, _) = register(control_url, hostname, machine_key_hex, Some(auth_key.trim())).await?;
    state.to_json()
}

/// Registers a new node key for this device's machine key with the control server, with `auth_key` if given. Gives the
/// control session, the node's state with the login the server named, the node's public key and the server's answer.
async fn register(
    control_url: Option<&str>,
    hostname: &str,
    machine_key_hex: &str,
    auth_key: Option<&str>,
) -> Result<(ControlSession, TailnetState, [u8; 32], RegisterResp), Error> {
    let mut state = TailnetState::new(control_url, hostname, machine_key_hex);
    let node_pub = state.node_key()?.public_bytes();
    let control = ControlSession::connect(&state.control_url, &state.machine_key()?).await?;
    let mut resp = control.register(&state, &node_pub, auth_key, "", false).await?;
    state.set_login_name(std::mem::take(&mut resp.login.login_name));
    Ok((control, state, node_pub, resp))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bytes::Bytes;

    use super::*;

    #[tokio::test]
    async fn login_session_recovers_when_followup_returns_410_auth_path_not_found() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
            let mut map_calls = 0usize;
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                let path = req.uri().path().to_owned();
                let mut body = req.into_body();
                let mut raw = Vec::new();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    raw.extend_from_slice(&chunk);
                }
                match path.as_str() {
                    "/machine/register" => {
                        let val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                        assert_eq!(val["Expiry"], "0001-01-01T00:00:00Z");
                        assert_eq!(val["Followup"], "/a/mock123");
                        assert_eq!(val["Hostinfo"]["Package"], "tsnet");
                        assert_eq!(val["Hostinfo"]["NoLogsNoSupport"], true);
                        assert_eq!(val["Hostinfo"]["Hostname"], "test-iphone-pinnace");
                        let resp = http::Response::builder().status(410).body(()).unwrap();
                        let mut tx = respond.send_response(resp, false).unwrap();
                        tx.send_data(Bytes::from_static(b"auth path not found"), true).unwrap();
                    }
                    "/machine/map" => {
                        let val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                        assert_eq!(val["ReadOnly"], true);
                        assert_eq!(val["OmitPeers"], true);
                        assert_eq!(val["Stream"], false);
                        map_calls += 1;
                        if map_calls == 1 {
                            let resp = http::Response::builder().status(401).body(()).unwrap();
                            let mut tx = respond.send_response(resp, false).unwrap();
                            tx.send_data(Bytes::from_static(b"unauthorized"), true).unwrap();
                        } else {
                            let map_json = serde_json::json!({
                                "Domain": "example.ts.net",
                                "UserProfiles": [{
                                    "ID": 7,
                                    "LoginName": "user@example.com",
                                    "DisplayName": "Test User"
                                }],
                                "Node": {
                                    "ID": 42,
                                    "User": 7,
                                    "Name": "iphone.example.ts.net.",
                                    "Addresses": ["100.88.1.2/32", "fd7a:115c:a1e0::2/128"],
                                    "MachineAuthorized": true,
                                    "Expired": false
                                }
                            });
                            let encoded = serde_json::to_vec(&map_json).unwrap();
                            let mut framed = Vec::with_capacity(4 + encoded.len());
                            framed.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
                            framed.extend_from_slice(&encoded);
                            let resp = http::Response::builder().status(200).body(()).unwrap();
                            let mut tx = respond.send_response(resp, false).unwrap();
                            tx.send_data(Bytes::from(framed), true).unwrap();
                        }
                    }
                    other => panic!("unexpected path: {other}"),
                }
            }
        });

        let state = TailnetState::new(None, "test-iphone", "");
        let node_pub = state.node_key().unwrap().public_bytes();
        let control = ControlSession::from_h2_io("control.test".into(), client_io).await.unwrap();
        let session = LoginSession {
            auth_url: "/a/mock123".into(),
            authorized_immediately: false,
            control,
            state,
            node_pub,
        };

        let saved_json = session
            .wait_authorized_inner(Duration::from_millis(10), Duration::from_secs(5))
            .await
            .unwrap();
        let restored = TailnetState::from_json(&saved_json).unwrap();
        assert_eq!(restored.ipv4, Some(Ipv4Addr::new(100, 88, 1, 2)));
        assert_eq!(restored.login_name, "user@example.com");
        assert_eq!(restored.tailnet_name, "example.ts.net");
        server_task.abort();
    }
}
