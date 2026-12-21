//! Google Cloud KMS keys: the private key is made in Cloud KMS (software or
//! HSM protection) and never leaves Google; SSHush keeps its public key, the
//! key version's resource name (the handle) and a Google credential, sealed to
//! the device key like a YubiKey PIN (`hardware.rs`). Touch ID opens the
//! credential once per unlock; each signature is one `asymmetricSign` call.
//!
//! Spoken by the core itself, like PIV: the app only drives the setup screens
//! through `sshush_gcp` / `sshush_agent_add_kms_key` (`ffi.rs`).
//!
//! A credential is Google's own JSON format (what `gcloud auth
//! application-default login` writes, or a service-account key): an
//! `authorized_user` refresh token from the in-app sign-in ([`sign_in`]), or a
//! `service_account` key, which signs its own token request (RS256 JWT).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::hardware::{Factor, HardwareError, HardwareKey, HardwareKind, HardwareSignRequest, Interaction};

const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const KMS: &str = "https://cloudkms.googleapis.com/v1";
const PROJECTS: &str = "https://cloudresourcemanager.googleapis.com/v1";
const BILLING: &str = "https://cloudbilling.googleapis.com/v1";
const SERVICES: &str = "https://serviceusage.googleapis.com/v1";

/// The Cloud KMS algorithm for an SSH key type SSHush makes there:
/// P-256 (works with OpenSSH today) or ML-DSA-65 (post-quantum,
/// draft-sfluhrer-ssh-mldsa; few SSH implementations accept it yet).
pub fn kms_algorithm(ssh_algorithm: &str) -> Result<&'static str, GcpError> {
    match ssh_algorithm {
        "ecdsa-sha2-nistp256" => Ok("EC_SIGN_P256_SHA256"),
        "ssh-mldsa-65" => Ok("PQ_SIGN_ML_DSA_65"),
        other => Err(GcpError::Other(format!("SSHush can't make {other} keys in Cloud KMS"))),
    }
}

#[derive(Debug, Error)]
pub enum GcpError {
    /// The credential is unusable (revoked, expired, malformed): sign in again.
    #[error("Google refused the sign-in: {0}")]
    Credential(String),
    #[error("{0}")]
    Api(String),
    #[error("couldn't reach Google: {0}")]
    Network(String),
    #[error("{0}")]
    Other(String),
}

impl From<GcpError> for HardwareError {
    fn from(e: GcpError) -> Self {
        match e {
            GcpError::Credential(_) => HardwareError::SecretRejected(e.to_string()),
            GcpError::Network(_) => HardwareError::Unavailable(e.to_string()),
            _ => HardwareError::Failed(e.to_string()),
        }
    }
}

/// A Google credential: the sealed secret of a KMS key.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Credential {
    AuthorizedUser { client_id: String, client_secret: String, refresh_token: String },
    ServiceAccount {
        client_email: String,
        private_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_uri: Option<String>,
    },
}

impl Credential {
    /// Read a credential from Google's JSON (extra fields are dropped).
    pub fn parse(json: &str) -> Result<Self, GcpError> {
        serde_json::from_str(json)
            .map_err(|e| GcpError::Credential(format!("not a Google user or service-account credential ({e})")))
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("credential serializes")
    }

    /// The service account's email; a user login's account comes from [`sign_in`].
    pub fn account(&self) -> Option<&str> {
        match self {
            Credential::ServiceAccount { client_email, .. } => Some(client_email),
            Credential::AuthorizedUser { .. } => None,
        }
    }
}

fn http() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into()
    })
}

/// A response body as JSON, or Google's error message.
fn answer(resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Value, GcpError> {
    let mut resp = resp.map_err(|e| GcpError::Network(e.to_string()))?;
    let status = resp.status().as_u16();
    let body: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
    if (200..300).contains(&status) {
        return Ok(body);
    }
    // Token endpoint: {"error": "invalid_grant", "error_description": "..."};
    // APIs: {"error": {"code", "message", "status"}}.
    let message = match &body["error"] {
        Value::String(code) => {
            let why = body["error_description"].as_str().unwrap_or(code);
            if code == "invalid_grant" || code == "invalid_client" {
                return Err(GcpError::Credential(why.to_string()));
            }
            why.to_string()
        }
        Value::Object(e) => e.get("message").and_then(Value::as_str).unwrap_or("unknown error").to_string(),
        _ => format!("HTTP {status}"),
    };
    if status == 401 {
        return Err(GcpError::Credential(message));
    }
    Err(GcpError::Api(message))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Access tokens by credential hash, until a minute before they expire.
fn tokens() -> &'static Mutex<HashMap<[u8; 32], (String, Instant)>> {
    static TOKENS: OnceLock<Mutex<HashMap<[u8; 32], (String, Instant)>>> = OnceLock::new();
    TOKENS.get_or_init(Default::default)
}

/// An OAuth access token for `cred` (cached).
pub fn access_token(cred: &Credential) -> Result<String, GcpError> {
    let key: [u8; 32] = Sha256::digest(cred.to_json().as_bytes()).into();
    if let Some((token, until)) = tokens().lock().unwrap().get(&key) {
        if Instant::now() < *until {
            return Ok(token.clone());
        }
    }
    let (url, form): (&str, Vec<(&str, String)>) = match cred {
        Credential::AuthorizedUser { client_id, client_secret, refresh_token } => (
            TOKEN_URL,
            vec![
                ("grant_type", "refresh_token".into()),
                ("client_id", client_id.clone()),
                ("client_secret", client_secret.clone()),
                ("refresh_token", refresh_token.clone()),
            ],
        ),
        Credential::ServiceAccount { client_email, private_key, token_uri } => {
            let url = token_uri.as_deref().unwrap_or(TOKEN_URL);
            (
                url,
                vec![
                    ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer".into()),
                    ("assertion", assertion(client_email, private_key, url, now())?),
                ],
            )
        }
    };
    let body = answer(http().post(url).send_form(form.iter().map(|(k, v)| (*k, v.as_str()))))?;
    let token = body["access_token"].as_str().ok_or_else(|| GcpError::Api("no access token in Google's answer".into()))?;
    let ttl = body["expires_in"].as_u64().unwrap_or(3600).saturating_sub(60);
    tokens().lock().unwrap().insert(key, (token.to_string(), Instant::now() + Duration::from_secs(ttl)));
    Ok(token.to_string())
}

/// A service account's signed token request (RFC 7523, RS256).
fn assertion(email: &str, pem: &str, audience: &str, iat: u64) -> Result<String, GcpError> {
    use rsa::pkcs8::DecodePrivateKey;
    use signature::{SignatureEncoding, Signer};
    let key = rsa::PrivateKey::from_pkcs8_pem(pem)
        .map_err(|e| GcpError::Credential(format!("the service account's private key is unreadable ({e})")))?;
    let header = BASE64_URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = json!({ "iss": email, "scope": SCOPE, "aud": audience, "iat": iat, "exp": iat + 3600 });
    let claims = BASE64_URL_SAFE_NO_PAD.encode(claims.to_string());
    let signing_input = format!("{header}.{claims}");
    let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(key);
    let sig = signer.try_sign(signing_input.as_bytes()).map_err(|e| GcpError::Other(e.to_string()))?;
    Ok(format!("{signing_input}.{}", BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes())))
}

fn get(cred: &Credential, url: &str) -> Result<Value, GcpError> {
    let token = access_token(cred)?;
    answer(http().get(url).header("Authorization", format!("Bearer {token}")).call())
}

fn post(cred: &Credential, url: &str, body: Value) -> Result<Value, GcpError> {
    let token = access_token(cred)?;
    answer(http().post(url).header("Authorization", format!("Bearer {token}")).send_json(body))
}

/// Every item of a paged list (the array under `field`).
fn list(cred: &Credential, url: &str, field: &str) -> Result<Vec<Value>, GcpError> {
    let mut out = vec![];
    let mut page = String::new();
    loop {
        let sep = if url.contains('?') { '&' } else { '?' };
        let paged = if page.is_empty() { url.to_string() } else { format!("{url}{sep}pageToken={}", pct(&page)) };
        let body = get(cred, &paged)?;
        out.extend(body[field].as_array().cloned().unwrap_or_default());
        match body["nextPageToken"].as_str() {
            Some(next) if !next.is_empty() => page = next.to_string(),
            _ => return Ok(out),
        }
    }
}

/// Wait for a long-running operation (`name` under `base`), up to `limit`.
fn wait(cred: &Credential, base: &str, mut op: Value, limit: Duration) -> Result<Value, GcpError> {
    let deadline = Instant::now() + limit;
    loop {
        if op["done"].as_bool() == Some(true) {
            if let Some(message) = op["error"]["message"].as_str() {
                return Err(GcpError::Api(message.to_string()));
            }
            return Ok(op);
        }
        let name = op["name"].as_str().ok_or_else(|| GcpError::Api("operation without a name".into()))?.to_string();
        if Instant::now() >= deadline {
            return Err(GcpError::Api(format!("Google is still working on {name}; try again in a minute")));
        }
        std::thread::sleep(Duration::from_secs(2));
        op = get(cred, &format!("{base}/{name}"))?;
    }
}

/// Percent-encode everything but RFC 3986 unreserved characters.
fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn unpct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'+', _) => out.push(b' '),
            (b'%', Some(v)) => {
                out.push(v);
                i += 2;
            }
            (c, _) => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn random_token() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("system RNG");
    BASE64_URL_SAFE_NO_PAD.encode(b)
}

/// The app's Google OAuth client ("Desktop app" type, whose secret Google
/// documents as not confidential): `SSHUSH_GCP_CLIENT_ID` and
/// `SSHUSH_GCP_CLIENT_SECRET`, at run time or else at build time.
fn oauth_client() -> Result<(String, String), GcpError> {
    let pick = |run: &str, built: Option<&'static str>| {
        std::env::var(run).ok().filter(|v| !v.is_empty()).or(built.filter(|v| !v.is_empty()).map(String::from))
    };
    match (
        pick("SSHUSH_GCP_CLIENT_ID", option_env!("SSHUSH_GCP_CLIENT_ID")),
        pick("SSHUSH_GCP_CLIENT_SECRET", option_env!("SSHUSH_GCP_CLIENT_SECRET")),
    ) {
        (Some(id), Some(secret)) => Ok((id, secret)),
        _ => Err(GcpError::Other(
            "this build has no Google sign-in client (SSHUSH_GCP_CLIENT_ID and SSHUSH_GCP_CLIENT_SECRET); use a service-account key instead"
                .into(),
        )),
    }
}

/// The URL that starts the sign-in, for a loopback redirect to `port`.
fn auth_url(client_id: &str, port: u16, challenge: &str, state: &str) -> String {
    format!(
        "{AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope={}&code_challenge={challenge}\
         &code_challenge_method=S256&state={state}&access_type=offline&prompt=consent",
        pct(client_id),
        pct(&format!("http://127.0.0.1:{port}")),
        pct(&format!("{SCOPE} openid email")),
    )
}

/// The query parameters of the redirect's request line (`GET /?a=b HTTP/1.1`).
fn redirect_params(request_line: &str) -> HashMap<String, String> {
    let target = request_line.split_whitespace().nth(1).unwrap_or("");
    let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
    query.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (unpct(k), unpct(v))).collect()
}

/// The account email in an OpenID `id_token` (from Google over TLS: read, not verified).
fn id_token_email(id_token: &str) -> Option<String> {
    let payload = BASE64_URL_SAFE_NO_PAD.decode(id_token.split('.').nth(1)?).ok()?;
    serde_json::from_slice::<Value>(&payload).ok()?["email"].as_str().map(String::from)
}

/// Google sign-in in the browser (OAuth 2.0 with PKCE and a loopback
/// redirect, as Google prescribes for desktop apps). `open` shows the URL;
/// waits up to `timeout` for the redirect. Returns the credential and the
/// account's email.
pub fn sign_in(
    open: impl FnOnce(&str) -> Result<(), String>,
    timeout: Duration,
) -> Result<(Credential, Option<String>), GcpError> {
    let (client_id, client_secret) = oauth_client()?;
    let other = |e: std::io::Error| GcpError::Other(e.to_string());
    let listener = TcpListener::bind("127.0.0.1:0").map_err(other)?;
    let port = listener.local_addr().map_err(other)?.port();
    let verifier = random_token();
    let challenge = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = random_token();
    open(&auth_url(&client_id, port, &challenge, &state)).map_err(GcpError::Other)?;

    listener.set_nonblocking(true).map_err(other)?;
    let deadline = Instant::now() + timeout;
    let params = loop {
        if Instant::now() >= deadline {
            return Err(GcpError::Other("the Google sign-in didn't finish in time".into()));
        }
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            Err(e) => return Err(other(e)),
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut line = String::new();
        let _ = BufReader::new(&stream).read_line(&mut line);
        let params = redirect_params(&line);
        // Anything else the browser asks for (a favicon) isn't the redirect.
        if !params.contains_key("code") && !params.contains_key("error") {
            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            continue;
        }
        let page = "<html><body style=\"font-family: -apple-system, sans-serif\"><h3>Signed in. You can close this tab and go back to SSHush.</h3></body></html>";
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
            page.len()
        );
        break params;
    };
    if let Some(error) = params.get("error") {
        return Err(GcpError::Other(format!("Google sign-in ended: {error}")));
    }
    if params.get("state") != Some(&state) {
        return Err(GcpError::Other("the sign-in answer doesn't belong to this sign-in".into()));
    }
    let redirect = format!("http://127.0.0.1:{port}");
    let form = [
        ("grant_type", "authorization_code"),
        ("code", params["code"].as_str()),
        ("client_id", client_id.as_str()),
        ("client_secret", client_secret.as_str()),
        ("redirect_uri", redirect.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    let body = answer(http().post(TOKEN_URL).send_form(form))?;
    let refresh_token = body["refresh_token"]
        .as_str()
        .ok_or_else(|| GcpError::Api("Google didn't return a refresh token".into()))?
        .to_string();
    let email = body["id_token"].as_str().and_then(id_token_email);
    Ok((Credential::AuthorizedUser { client_id, client_secret, refresh_token }, email))
}

#[derive(Debug, Clone, Serialize)]
pub struct Project {
    pub id: String,
    pub name: String,
}

/// The active projects the credential can see.
pub fn projects(cred: &Credential) -> Result<Vec<Project>, GcpError> {
    let items = list(cred, &format!("{PROJECTS}/projects?filter={}", pct("lifecycleState:ACTIVE")), "projects")?;
    let mut out: Vec<Project> = items
        .iter()
        .filter_map(|p| {
            let id = p["projectId"].as_str()?.to_string();
            Some(Project { name: p["name"].as_str().unwrap_or(&id).to_string(), id })
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct BillingAccount {
    /// "billingAccounts/0X0X0X-…"
    pub name: String,
    pub display_name: String,
}

/// Open billing accounts the credential can use for a project.
pub fn billing_accounts(cred: &Credential) -> Result<Vec<BillingAccount>, GcpError> {
    let items = list(cred, &format!("{BILLING}/billingAccounts"), "billingAccounts")?;
    Ok(items
        .iter()
        .filter(|a| a["open"].as_bool() == Some(true))
        .filter_map(|a| {
            Some(BillingAccount {
                name: a["name"].as_str()?.to_string(),
                display_name: a["displayName"].as_str().unwrap_or("").to_string(),
            })
        })
        .collect())
}

/// A Google Cloud project id: 6–30 of a-z, 0-9, '-', starting with a letter.
fn valid_project_id(id: &str) -> bool {
    (6..=30).contains(&id.len())
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && !id.ends_with('-')
        && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Create a project (no organization parent: Google picks the account's default).
pub fn create_project(cred: &Credential, id: &str, name: &str) -> Result<Project, GcpError> {
    if !valid_project_id(id) {
        return Err(GcpError::Other(format!(
            "{id:?} can't be a project id: use 6 to 30 lowercase letters, digits or hyphens, starting with a letter"
        )));
    }
    let op = post(cred, &format!("{PROJECTS}/projects"), json!({ "projectId": id, "name": name }))?;
    wait(cred, PROJECTS, op, Duration::from_secs(120))?;
    Ok(Project { id: id.to_string(), name: name.to_string() })
}

/// Whether the project has billing; KMS needs it.
pub fn billing_enabled(cred: &Credential, project: &str) -> Result<bool, GcpError> {
    let info = get(cred, &format!("{BILLING}/projects/{project}/billingInfo"))?;
    Ok(info["billingEnabled"].as_bool() == Some(true))
}

/// Pay for the project with `account` ("billingAccounts/…").
pub fn link_billing(cred: &Credential, project: &str, account: &str) -> Result<(), GcpError> {
    let token = access_token(cred)?;
    answer(
        http()
            .put(&format!("{BILLING}/projects/{project}/billingInfo"))
            .header("Authorization", format!("Bearer {token}"))
            .send_json(json!({ "billingAccountName": account })),
    )?;
    Ok(())
}

/// Turn on the Cloud KMS API in the project (nothing to do when it's on).
pub fn enable_kms(cred: &Credential, project: &str) -> Result<(), GcpError> {
    let service = format!("{SERVICES}/projects/{project}/services/cloudkms.googleapis.com");
    if get(cred, &service)?["state"].as_str() == Some("ENABLED") {
        return Ok(());
    }
    let op = post(cred, &format!("{service}:enable"), json!({}))?;
    wait(cred, SERVICES, op, Duration::from_secs(180))?;
    Ok(())
}

/// Cloud KMS locations of the project, e.g. "us-central1", "global".
pub fn locations(cred: &Credential, project: &str) -> Result<Vec<String>, GcpError> {
    let items = list(cred, &format!("{KMS}/projects/{project}/locations?pageSize=200"), "locations")?;
    let mut out: Vec<String> = items.iter().filter_map(|l| l["locationId"].as_str().map(String::from)).collect();
    out.sort();
    Ok(out)
}

/// Key ring ids in a location.
pub fn key_rings(cred: &Credential, project: &str, location: &str) -> Result<Vec<String>, GcpError> {
    let items = list(cred, &format!("{KMS}/projects/{project}/locations/{location}/keyRings?pageSize=1000"), "keyRings")?;
    Ok(items.iter().filter_map(|r| r["name"].as_str()?.rsplit('/').next().map(String::from)).collect())
}

/// How long a destroyed key version stays restorable before Cloud KMS
/// erases it: Google's minimum, so a key deleted on purpose can be removed
/// for good (versions, key, key ring) a day later. Fixed at key creation.
const DESTROY_SCHEDULED_DURATION: &str = "86400s";

/// A Cloud KMS resource id: 1–63 of letters, digits, '_' and '-'.
fn valid_resource_id(id: &str) -> bool {
    (1..=63).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// A key id from the SSH key's name, plus a random suffix so names can repeat.
pub fn key_id_for(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .chars()
        .take(40)
        .collect();
    let mut b = [0u8; 3];
    getrandom::fill(&mut b).expect("system RNG");
    let suffix: String = b.iter().map(|x| format!("{x:02x}")).collect();
    if slug.is_empty() { format!("sshush-{suffix}") } else { format!("sshush-{slug}-{suffix}") }
}

/// Make a signing key of `ssh_algorithm` (see [`kms_algorithm`]) in `ring`
/// (created if missing) and wait for its first version. Returns the
/// version's resource name and its raw public key (see [`public_key`]).
pub fn create_key(
    cred: &Credential,
    project: &str,
    location: &str,
    ring: &str,
    key_id: &str,
    hsm: bool,
    ssh_algorithm: &str,
) -> Result<(String, Vec<u8>), GcpError> {
    let algorithm = kms_algorithm(ssh_algorithm)?;
    for (what, id) in [("key ring", ring), ("key", key_id)] {
        if !valid_resource_id(id) {
            return Err(GcpError::Other(format!("{id:?} can't be a {what} name: use letters, digits, '_' or '-'")));
        }
    }
    let rings = format!("{KMS}/projects/{project}/locations/{location}/keyRings");
    match post(cred, &format!("{rings}?keyRingId={ring}"), json!({})) {
        Ok(_) => {}
        Err(GcpError::Api(m)) if m.contains("already exists") => {}
        Err(e) => return Err(e),
    }
    let key = post(
        cred,
        &format!("{rings}/{ring}/cryptoKeys?cryptoKeyId={key_id}"),
        json!({
            "purpose": "ASYMMETRIC_SIGN",
            "versionTemplate": { "algorithm": algorithm, "protectionLevel": if hsm { "HSM" } else { "SOFTWARE" } },
            "destroyScheduledDuration": DESTROY_SCHEDULED_DURATION,
            "labels": { "created-by": "sshush" },
        }),
    )?;
    let key_name = key["name"].as_str().ok_or_else(|| GcpError::Api("no key name in Google's answer".into()))?;
    let version = format!("{key_name}/cryptoKeyVersions/1");
    // An HSM key is generated asynchronously: its public key isn't there yet.
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        match public_key(cred, &version, ssh_algorithm) {
            Ok(point) => return Ok((version, point)),
            Err(GcpError::Api(m)) if Instant::now() < deadline && m.contains("PENDING_GENERATION") => {
                std::thread::sleep(Duration::from_secs(2))
            }
            Err(e) => return Err(e),
        }
    }
}

/// The key version's public key, raw as [`crate::hardware::public_key_from_device`]
/// takes it: an uncompressed SEC1 point (65 bytes) for P-256, the FIPS 204
/// encoding for ML-DSA (Cloud KMS's NIST_PQC format). Fails unless the key
/// is of `ssh_algorithm`.
pub fn public_key(cred: &Credential, version: &str, ssh_algorithm: &str) -> Result<Vec<u8>, GcpError> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    use p256::pkcs8::DecodePublicKey;
    let algorithm = kms_algorithm(ssh_algorithm)?;
    let pq = algorithm.starts_with("PQ_");
    // PQC keys have no PEM form; Cloud KMS refuses them without a format.
    let format = if pq { "?publicKeyFormat=NIST_PQC" } else { "" };
    let body = get(cred, &format!("{KMS}/{version}/publicKey{format}"))?;
    if body["algorithm"].as_str() != Some(algorithm) {
        return Err(GcpError::Other(format!(
            "the key is {}, not {algorithm}",
            body["algorithm"].as_str().unwrap_or("of an unknown type")
        )));
    }
    let missing = || GcpError::Api("no public key in Google's answer".into());
    if pq {
        let data = body["publicKey"]["data"].as_str().ok_or_else(missing)?;
        return BASE64_STANDARD.decode(data).map_err(|e| GcpError::Api(format!("unreadable public key: {e}")));
    }
    let pem = body["pem"].as_str().ok_or_else(missing)?;
    let pk = p256::PublicKey::from_public_key_pem(pem).map_err(|e| GcpError::Api(format!("unreadable public key: {e}")))?;
    Ok(pk.as_affine().to_sec1_point(false).as_bytes().to_vec())
}

/// Sign `data` with a key of `ssh_algorithm`. P-256: SHA-256 here, the
/// digest in KMS; returns raw `r ‖ s`. ML-DSA: the whole message goes to KMS
/// (pure ML-DSA, as SSH requires); returns the FIPS 204 signature.
pub fn sign(cred: &Credential, version: &str, ssh_algorithm: &str, data: &[u8]) -> Result<Vec<u8>, GcpError> {
    let pq = kms_algorithm(ssh_algorithm)?.starts_with("PQ_");
    let body = if pq {
        json!({ "data": BASE64_STANDARD.encode(data) })
    } else {
        json!({ "digest": { "sha256": BASE64_STANDARD.encode(Sha256::digest(data)) } })
    };
    let body = post(cred, &format!("{KMS}/{version}:asymmetricSign"), body)?;
    let sig = body["signature"]
        .as_str()
        .and_then(|s| BASE64_STANDARD.decode(s).ok())
        .ok_or_else(|| GcpError::Api("no signature in Google's answer".into()))?;
    if pq {
        return Ok(sig);
    }
    crate::piv::der_to_raw(&sig, 32).map_err(|e| GcpError::Api(e.to_string()))
}

/// The [`HardwareKey`] of a new KMS key version. The credential is the sealed secret.
pub fn hardware_key(version: &str, hsm: bool) -> HardwareKey {
    HardwareKey {
        kind: HardwareKind::GcpKms,
        handle: version.to_string(),
        sealed: true,
        secret_rejected: false,
        device: Some(format!("Google Cloud KMS ({})", if hsm { "HSM" } else { "software" })),
        interaction: Interaction { per_unlock: vec![Factor::UserPresence], per_signature: vec![] },
    }
}

/// [`crate::platform::Platform::hardware_sign`] for KMS keys.
pub fn sign_request(req: &HardwareSignRequest<'_>) -> Result<Vec<u8>, HardwareError> {
    let secret = req.secret.ok_or_else(|| HardwareError::SecretRejected("no Google sign-in saved for this key".into()))?;
    Ok(sign(&Credential::parse(secret)?, &req.key.handle, &req.algorithm, req.data)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_parse_and_drop_extra_fields() {
        let user = Credential::parse(
            r#"{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r","quota_project_id":"q"}"#,
        )
        .unwrap();
        assert_eq!(user.to_json(), r#"{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}"#);
        assert_eq!(user.account(), None);
        let sa = Credential::parse(
            r#"{"type":"service_account","client_email":"a@p.iam.gserviceaccount.com","private_key":"k","project_id":"p"}"#,
        )
        .unwrap();
        assert_eq!(sa.account(), Some("a@p.iam.gserviceaccount.com"));
        assert!(matches!(Credential::parse(r#"{"type":"external_account"}"#), Err(GcpError::Credential(_))));
        assert!(matches!(Credential::parse("{}"), Err(GcpError::Credential(_))));
    }

    #[test]
    fn service_account_assertion_is_a_verifiable_rs256_jwt() {
        use rsa::pkcs8::EncodePrivateKey;
        use signature::Verifier;
        let key = rsa::PrivateKey::new(&mut rand_core::UnwrapErr(getrandom::SysRng), 2048).unwrap();
        let pem = key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
        let jwt = assertion("sa@p.iam.gserviceaccount.com", &pem, TOKEN_URL, 1_000).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: Value = serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(
            claims,
            json!({"iss": "sa@p.iam.gserviceaccount.com", "scope": SCOPE, "aud": TOKEN_URL, "iat": 1000, "exp": 4600})
        );
        let sig = rsa::pkcs1v15::Signature::try_from(BASE64_URL_SAFE_NO_PAD.decode(parts[2]).unwrap().as_slice()).unwrap();
        let verifier = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key.to_public_key());
        verifier.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig).unwrap();
        assert!(matches!(assertion("x", "not a key", TOKEN_URL, 0), Err(GcpError::Credential(_))));
    }

    #[test]
    fn sign_in_url_and_redirect_parsing() {
        let url = auth_url("123-abc.apps.googleusercontent.com", 50123, "CH", "ST");
        assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?client_id=123-abc.apps.googleusercontent.com&"));
        assert!(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A50123&"));
        assert!(url.contains("scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform%20openid%20email&"));
        assert!(url.contains("code_challenge=CH&code_challenge_method=S256&state=ST&access_type=offline&prompt=consent"));
        let p = redirect_params("GET /?state=ST&code=4%2F0Ab_x-y&scope=email+openid HTTP/1.1\r\n");
        assert_eq!(p["code"], "4/0Ab_x-y");
        assert_eq!(p["state"], "ST");
        assert_eq!(p["scope"], "email openid");
        assert!(redirect_params("GET /favicon.ico HTTP/1.1").is_empty());
        assert_eq!(unpct("a%2"), "a%2");
        assert_eq!(unpct("%zz%41"), "%zzA");
    }

    #[test]
    fn id_token_email_is_read_from_the_payload() {
        let payload = BASE64_URL_SAFE_NO_PAD.encode(r#"{"email":"me@example.com"}"#);
        assert_eq!(id_token_email(&format!("h.{payload}.s")).as_deref(), Some("me@example.com"));
        assert_eq!(id_token_email("garbage"), None);
    }

    #[test]
    fn ids_are_checked_and_derived() {
        assert!(valid_project_id("sshush-keys-1"));
        assert!(!valid_project_id("Upper-case"));
        assert!(!valid_project_id("short"));
        assert!(!valid_project_id("ends-with-"));
        let id = key_id_for("Work laptop (exe.dev)!");
        assert!(id.starts_with("sshush-work-laptop-exe-dev-"), "{id}");
        assert!(valid_resource_id(&id));
        assert!(key_id_for("✓").starts_with("sshush-"));
        assert!(!valid_resource_id("has space"));
    }

    #[test]
    fn ssh_algorithms_map_to_kms_algorithms() {
        assert_eq!(kms_algorithm("ecdsa-sha2-nistp256").unwrap(), "EC_SIGN_P256_SHA256");
        assert_eq!(kms_algorithm("ssh-mldsa-65").unwrap(), "PQ_SIGN_ML_DSA_65");
        assert!(kms_algorithm("ssh-ed25519").is_err());
    }

    #[test]
    fn credential_errors_become_rejected_secrets() {
        assert!(matches!(HardwareError::from(GcpError::Credential("x".into())), HardwareError::SecretRejected(_)));
        assert!(matches!(HardwareError::from(GcpError::Network("x".into())), HardwareError::Unavailable(_)));
        assert!(matches!(HardwareError::from(GcpError::Api("x".into())), HardwareError::Failed(_)));
    }
}
