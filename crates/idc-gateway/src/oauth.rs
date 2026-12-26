//! OAuth resource-server boundary. An external authorization server issues/revokes tokens.
//! No token minting or custom grant handling here.
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use idc_gateway::wire::valid_id;
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
const SCOPE: &str = "kassentra.read";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    issuer: String,
    resource: String,
    introspection_endpoint: String,
    client_id: String,
    client_secret_file: PathBuf,
    ca_file: PathBuf,
    acl: BTreeMap<String, Vec<String>>,
    allowed_client_ids: Vec<String>,
}
#[derive(Clone)]
pub struct Principal {
    pub actor: String,
    pub devices: Arc<HashSet<String>>,
}
#[derive(Clone)]
pub struct OAuth {
    client: Client,
    config: Arc<Config>,
    secret: Arc<str>,
    slots: Arc<Semaphore>,
    metadata_url: String,
    metadata_path: String,
    local_authority: String,
    external_authority: Option<String>,
    allowed_hosts: Vec<String>,
}
#[derive(Deserialize)]
struct Claims {
    active: bool,
    sub: Option<String>,
    client_id: Option<String>,
    aud: Option<Value>,
    iss: Option<String>,
    exp: Option<u64>,
    nbf: Option<u64>,
    scope: Option<String>,
    token_type: Option<String>,
    cnf: Option<Value>,
}
fn safe_identity(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
}
fn valid_client_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control)
}
fn secret_file(path: &Path) -> Result<String> {
    let before = std::fs::symlink_metadata(path)?;
    ensure!(
        before.is_file(),
        "OAuth secret must be a regular file, not a symlink"
    );
    let f = std::fs::File::open(path)?;
    let meta = f.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= 2048,
        "invalid OAuth secret file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure!(
            meta.dev() == before.dev()
                && meta.ino() == before.ino()
                && meta.permissions().mode() & 0o077 == 0,
            "OAuth secret must be private"
        );
    }
    let mut raw = String::new();
    f.take(2049).read_to_string(&mut raw)?;
    let raw = raw.trim_end_matches(['\r', '\n']);
    ensure!(
        (16..=1024).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_graphic()),
        "invalid OAuth client secret"
    );
    Ok(raw.to_owned())
}
fn encode_basic(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
impl OAuth {
    pub fn load(path: &Path, port: u16, external: bool) -> Result<Self> {
        let config: Config = serde_json::from_slice(&std::fs::read(path)?)?;
        ensure!(port != 0, "OAuth requires explicit port");
        let local_authority = format!("127.0.0.1:{port}");
        let resource = Url::parse(&config.resource)?;
        let mut allowed_hosts = vec!["127.0.0.1".to_owned()];
        let external_authority = if external {
            ensure!(
                resource.scheme() == "https"
                    && resource.path().len() <= 256
                    && resource.path() != "/"
                    && resource.path().split('/').skip(1).all(|part| !part.is_empty() && part != "." && part != ".." &&
                        part.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
                    && resource.username().is_empty()
                    && resource.password().is_none()
                    && resource.query().is_none()
                    && resource.fragment().is_none()
                    && resource.as_str() == config.resource
                    && resource.port().is_none(),
                "external resource must be a canonical HTTPS endpoint with a safe explicit path on port 443"
            );
            let host = resource
                .domain()
                .filter(|h| {
                    h.contains('.')
                        && !h.ends_with('.')
                        && !h.ends_with(".localhost")
                        && !h.ends_with(".local")
                })
                .context("external resource must use a DNS hostname")?;
            allowed_hosts.push(host.to_owned());
            Some(host.to_owned())
        } else {
            ensure!(
                config.resource == format!("https://{local_authority}/mcp"),
                "resource must exactly match TLS loopback endpoint"
            );
            None
        };
        let issuer = Url::parse(&config.issuer)?;
        let endpoint = Url::parse(&config.introspection_endpoint)?;
        ensure!(
            issuer.scheme() == "https"
                && endpoint.scheme() == "https"
                && issuer.origin() == endpoint.origin()
                && issuer.username().is_empty()
                && issuer.password().is_none()
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && issuer.fragment().is_none()
                && endpoint.fragment().is_none()
                && issuer.query().is_none()
                && endpoint.query().is_none(),
            "invalid pinned HTTPS issuer/introspection endpoint"
        );
        ensure!(
            valid_client_id(&config.client_id)
                && !config.allowed_client_ids.is_empty()
                && config.allowed_client_ids.len() <= 32
                && config
                    .allowed_client_ids
                    .iter()
                    .all(|id| valid_client_id(id))
                && !config.acl.is_empty()
                && config.acl.len() <= 32
                && config.acl.iter().all(|(s, d)| safe_identity(s)
                    && d.len() <= 16
                    && d.iter().all(|id| valid_id(id))),
            "invalid OAuth ACL"
        );
        let secret = secret_file(&config.client_secret_file)?;
        let cas = reqwest::Certificate::from_pem_bundle(&std::fs::read(&config.ca_file)?)?;
        ensure!(!cas.is_empty(), "empty issuer CA bundle");
        let mut builder = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4))
            .tls_built_in_root_certs(false)
            .no_proxy();
        for ca in cas {
            builder = builder.add_root_certificate(ca);
        }
        let client = builder.build()?;
        let metadata_path = format!("/.well-known/oauth-protected-resource{}", resource.path());
        let metadata_url = resource.join(&metadata_path)?.to_string();
        Ok(Self {
            client,
            config: Arc::new(config),
            secret: secret.into(),
            slots: Arc::new(Semaphore::new(8)),
            metadata_url,
            metadata_path,
            local_authority,
            external_authority,
            allowed_hosts,
        })
    }
    pub fn metadata_path(&self) -> &str {
        &self.metadata_path
    }
    pub fn allowed_hosts(&self) -> Vec<String> {
        self.allowed_hosts.clone()
    }
    fn host_ok(&self, headers: &HeaderMap, uri: &Uri) -> bool {
        let mut vals = headers.get_all(header::HOST).iter();
        let explicit = vals.next();
        if vals.next().is_some() {
            return false;
        }
        let authority = uri.authority().map(|a| a.as_str());
        let host = match explicit {
            Some(h) => match h.to_str() {
                Ok(h) if authority.is_none_or(|a| a == h) => h,
                _ => return false,
            },
            None => match authority {
                Some(h) => h,
                None => return false,
            },
        };
        host == self.local_authority
            || self
                .external_authority
                .as_ref()
                .is_some_and(|a| host == a || host == format!("{a}:443"))
    }
    async fn verify(&self, token: &str) -> std::result::Result<Principal, StatusCode> {
        let _slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let mut response = self
            .client
            .post(&self.config.introspection_endpoint)
            .basic_auth(
                encode_basic(&self.config.client_id),
                Some(encode_basic(self.secret.as_ref())),
            )
            .form(&[("token", token), ("token_type_hint", "access_token")])
            .send()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !response.status().is_success() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        {
            if bytes.len() + chunk.len() > 32768 {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            bytes.extend_from_slice(&chunk);
        }
        let c: Claims =
            serde_json::from_slice(&bytes).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .as_secs();
        let audience = c.aud.as_ref().is_some_and(|v| {
            v.as_str() == Some(&self.config.resource)
                || v.as_array()
                    .is_some_and(|a| a.len() == 1 && a[0].as_str() == Some(&self.config.resource))
        });
        if c.cnf.is_some()
            || !c.active
            || !audience
            || c.exp.is_none_or(|e| e <= now)
            || c.nbf.is_some_and(|n| n > now)
            || c.iss.as_deref() != Some(self.config.issuer.as_str())
            || c.token_type
                .as_ref()
                .is_none_or(|t| !t.eq_ignore_ascii_case("bearer"))
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let sub = c
            .sub
            .as_deref()
            .filter(|s| safe_identity(s))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let client_id = c
            .client_id
            .as_deref()
            .filter(|s| valid_client_id(s))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if !self
            .config
            .allowed_client_ids
            .iter()
            .any(|id| id == client_id)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if !c
            .scope
            .as_ref()
            .is_some_and(|s| s.split_whitespace().any(|v| v == SCOPE))
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let devices = self
            .config
            .acl
            .get(sub)
            .ok_or(StatusCode::FORBIDDEN)?
            .iter()
            .cloned()
            .collect();
        // JSON encoding prevents ambiguous concatenation of subject/client identities.
        let actor =
            json!({"issuer":self.config.issuer,"sub":sub,"client_id":client_id}).to_string();
        Ok(Principal {
            actor,
            devices: Arc::new(devices),
        })
    }
}
pub async fn metadata(State(o): State<OAuth>, uri: Uri, headers: HeaderMap) -> Response {
    if !o.host_ok(&headers, &uri) || headers.contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(json!({"resource":o.config.resource,"authorization_servers":[o.config.issuer],"scopes_supported":[SCOPE],"bearer_methods_supported":["header"]})).into_response()
}
pub async fn gate(State(o): State<OAuth>, mut req: Request, next: Next) -> Response {
    if !o.host_ok(req.headers(), req.uri()) || req.headers().contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    // OAuth mode is deliberately stateless; no cross-principal session reuse.
    if req.headers().contains_key("mcp-session-id") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut values = req.headers().get_all(header::AUTHORIZATION).iter();
    let token = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.is_empty() && v.len() <= 8192 && !v.chars().any(char::is_whitespace));
    let principal = match (token, values.next()) {
        (Some(t), None) => o.verify(t).await,
        _ => Err(StatusCode::UNAUTHORIZED),
    };
    match principal {
        Ok(p) => {
            req.extensions_mut().insert(p);
            super::bounded(req, next).await
        }
        Err(status) => {
            let mut response = status.into_response();
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                let kind = if status == StatusCode::FORBIDDEN {
                    "insufficient_scope"
                } else {
                    "invalid_token"
                };
                let value = format!(
                    "Bearer error=\"{kind}\", resource_metadata=\"{}\", scope=\"{SCOPE}\"",
                    o.metadata_url
                );
                response.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_str(&value).expect("validated metadata URL"),
                );
            }
            response
        }
    }
}
pub fn principal(ctx: &rmcp::service::RequestContext<rmcp::RoleServer>) -> Result<Principal> {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<Principal>())
        .cloned()
        .context("verified HTTP principal missing")
}
