//! Credit issuer client (docs/CREDITS.md "Issuer API"): a signed
//! `POST /v2/redeem` for every presentation a client makes, `GET /v2/info`
//! for the gas parameters at startup, and the minimal HTTP/1.1 client over
//! rustls with the Mozilla roots that carries both.
//!
//! Trust: the transport authenticates the issuer's host name; the redeem
//! answer is additionally signed by the issuer's Ed25519 key, which the
//! server pins (`--credit-issuer-pubkey`), and bound to the request nonce,
//! so nothing between server and issuer (a CDN, a proxy) can grant gas. Requests are signed by the server's identity key and carry its
//! operator-signed certificate, so the issuer can settle per server.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pir_credit::issuer::{
    IssuerErrorV1, IssuerInfoV2, RedeemItemV1, RedeemRequestV1, RedeemResponseV1,
    CREDIT_PRESENT_KIND_CASHU, ISSUER_API_VERSION, REDEEM_NONCE_LEN,
};
use pir_identity::IdentityCert;
use pir_runtime_core::protocol::MAX_CREDIT_PRESENT_PAYLOAD_LEN;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::cli::CliArgs;
use crate::io::read_regular_file_bounded_v1;

/// Whole-request budget (connect, TLS, write, read) for one issuer call.
pub const ISSUER_TIMEOUT: Duration = Duration::from_secs(15);
/// Largest issuer response body the client reads.
const MAX_ISSUER_RESPONSE_BYTES: usize = 1024 * 1024;
/// The credits contract lives under `/v2/`.
const REDEEM_PATH: &str = "/v2/redeem";
const INFO_PATH: &str = "/v2/info";

/// Everything credits need on this server.
pub struct CreditsV1 {
    pub issuer: CreditIssuerClientV1,
}

/// A public-key file is 32 raw bytes or 64 hex characters plus whitespace.
const MAX_PUBLIC_KEY_FILE_BYTES: usize = 128;

/// The issuer's Ed25519 key from `path`: 32 raw bytes, or 64 hex characters
/// with surrounding whitespace.
pub fn load_issuer_public_key(path: &Path) -> Result<VerifyingKey, String> {
    let bytes =
        read_regular_file_bounded_v1(path, MAX_PUBLIC_KEY_FILE_BYTES, "credit issuer public key")?;
    let invalid = |why: &str| format!("credit issuer public key {}: {why}", path.display());
    let key: [u8; 32] = if bytes.len() == 32 {
        bytes.as_slice().try_into().expect("32 bytes")
    } else {
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| invalid("expected 32 raw bytes or 64 hex characters"))?
            .trim();
        if text.len() != 64 {
            return Err(invalid("expected 32 raw bytes or 64 hex characters"));
        }
        hex::decode(text)
            .map_err(|_| invalid("not hexadecimal"))?
            .try_into()
            .expect("64 hex characters are 32 bytes")
    };
    VerifyingKey::from_bytes(&key).map_err(|_| invalid("not an Ed25519 public key"))
}

impl CreditsV1 {
    /// `None` without `--credit-issuer-url`. With it, the issuer's answers
    /// need at least one pinned `--credit-issuer-pubkey` key and the redeem
    /// requests need the server identity to sign with.
    pub fn from_cli(
        args: &CliArgs,
        identity: Option<(SigningKey, IdentityCert)>,
    ) -> Result<Option<Self>, String> {
        let Some(url) = args.credit_issuer_url.as_deref() else {
            if args.require_credits {
                return Err("--require-credits needs --credit-issuer-url URL".to_owned());
            }
            return Ok(None);
        };
        let url = IssuerUrl::parse(url)?;
        if args.credit_issuer_pubkeys.is_empty() {
            return Err(
                "--credit-issuer-url needs at least one --credit-issuer-pubkey FILE: the issuer's redeem answers are verified under that key"
                    .to_owned(),
            );
        }
        let mut issuer_keys = Vec::with_capacity(args.credit_issuer_pubkeys.len());
        for path in &args.credit_issuer_pubkeys {
            issuer_keys.push(load_issuer_public_key(path)?);
        }
        let Some((identity_key, cert)) = identity else {
            return Err(
                "--credit-issuer-url needs the server identity (--identity-key-path, --identity-cert-path, --identity-server-id) to sign redeem requests"
                    .to_owned(),
            );
        };
        let server_id = args
            .credit_server_id
            .clone()
            .unwrap_or_else(|| cert.server_id.clone());
        Ok(Some(Self {
            issuer: CreditIssuerClientV1::new(url, server_id, identity_key, &cert, issuer_keys),
        }))
    }

    pub fn startup_log_line(&self) -> String {
        format!(
            "Credits: issuer={} server_id={} ({} issuer key(s) pinned); what each backend charges is the access policy below",
            self.issuer.url.display(),
            self.issuer.server_id,
            self.issuer.issuer_keys.len()
        )
    }
}

/// Structural check of a presentation before it costs the issuer a call.
pub fn validate_presentation(kind: u8, payload: &[u8]) -> Result<(), String> {
    if kind != CREDIT_PRESENT_KIND_CASHU {
        return Err(format!(
            "unknown credit presentation kind {kind} (1 = Cashu token)"
        ));
    }
    if payload.is_empty() {
        return Err("empty credit presentation".to_owned());
    }
    if payload.len() > MAX_CREDIT_PRESENT_PAYLOAD_LEN {
        return Err("credit presentation above the size limit".to_owned());
    }
    Ok(())
}

/// `https://host[:port][/prefix]`, or `http://` on loopback for tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerUrl {
    https: bool,
    host: String,
    port: u16,
    prefix: String,
}

impl IssuerUrl {
    pub fn parse(url: &str) -> Result<Self, String> {
        let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(format!(
                "--credit-issuer-url must start with https:// (got {url:?})"
            ));
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (
                host,
                port.parse::<u16>()
                    .map_err(|_| format!("--credit-issuer-url: bad port in {authority:?}"))?,
            ),
            None => (authority, if https { 443 } else { 80 }),
        };
        if host.is_empty() || host.contains(['/', '?', '#', '@']) {
            return Err(format!("--credit-issuer-url: bad host in {url:?}"));
        }
        if !https && host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
            return Err(
                "--credit-issuer-url: plain http is allowed on loopback only; use https://"
                    .to_owned(),
            );
        }
        let prefix = path.trim_end_matches('/').to_owned();
        if prefix.contains(['?', '#']) {
            return Err(format!("--credit-issuer-url: query or fragment in {url:?}"));
        }
        Ok(Self {
            https,
            host: host.to_owned(),
            port,
            prefix,
        })
    }

    fn display(&self) -> String {
        let default_port = if self.https { 443 } else { 80 };
        let port = if self.port == default_port {
            String::new()
        } else {
            format!(":{}", self.port)
        };
        format!(
            "{}://{}{}{}",
            if self.https { "https" } else { "http" },
            self.host,
            port,
            self.prefix
        )
    }

    fn host_header(&self) -> String {
        let default_port = if self.https { 443 } else { 80 };
        if self.port == default_port {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// A parsed HTTP/1.1 response: status code and body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

pub struct CreditIssuerClientV1 {
    url: IssuerUrl,
    server_id: String,
    identity_key: SigningKey,
    identity_cert_hex: String,
    issuer_keys: Vec<VerifyingKey>,
    tls: Arc<rustls::ClientConfig>,
    timeout: Duration,
}

impl CreditIssuerClientV1 {
    pub fn new(
        url: IssuerUrl,
        server_id: String,
        identity_key: SigningKey,
        cert: &IdentityCert,
        issuer_keys: Vec<VerifyingKey>,
    ) -> Self {
        Self {
            url,
            server_id,
            identity_key,
            identity_cert_hex: hex::encode(cert.encode()),
            issuer_keys,
            tls: tls_config(),
            timeout: ISSUER_TIMEOUT,
        }
    }

    /// Forward `items` (`(kind, payload)`) to the issuer and return its
    /// verified answer. Transport failures are retried once with the same
    /// nonce; the issuer answers a repeated nonce from its store.
    pub async fn redeem(&self, items: &[(u8, Vec<u8>)]) -> Result<RedeemResponseV1, String> {
        let nonce: [u8; REDEEM_NONCE_LEN] = rand::random();
        let unix_time = crate::io::current_unix_seconds_v1()?;
        let request = self.build_redeem_request(&nonce, unix_time, items);
        let body =
            serde_json::to_vec(&request).map_err(|e| format!("encode redeem request: {e}"))?;
        let mut last_error = String::new();
        for attempt in 0..2 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            match self.http("POST", REDEEM_PATH, Some(&body)).await {
                Ok(response) => return self.verify_redeem_response(&nonce, &response),
                Err(error) => last_error = error,
            }
        }
        Err(format!("issuer unreachable: {last_error}"))
    }

    /// `GET /v2/info`, parsed and version-checked.
    pub async fn fetch_info(&self) -> Result<IssuerInfoV2, String> {
        let response = self.http("GET", INFO_PATH, None).await?;
        if response.status != 200 {
            return Err(format!("issuer info: HTTP {}", response.status));
        }
        let info: IssuerInfoV2 =
            serde_json::from_slice(&response.body).map_err(|e| format!("issuer info: {e}"))?;
        if info.version != ISSUER_API_VERSION {
            return Err(format!(
                "issuer info: version {} (this server speaks {ISSUER_API_VERSION})",
                info.version
            ));
        }
        info.gas_params()
            .validate()
            .map_err(|e| format!("issuer info: {e}"))?;
        Ok(info)
    }

    pub fn build_redeem_request(
        &self,
        nonce: &[u8; REDEEM_NONCE_LEN],
        unix_time: u64,
        items: &[(u8, Vec<u8>)],
    ) -> RedeemRequestV1 {
        let borrowed: Vec<(u8, &[u8])> = items
            .iter()
            .map(|(kind, payload)| (*kind, payload.as_slice()))
            .collect();
        let preimage =
            RedeemRequestV1::signing_preimage(&self.server_id, nonce, unix_time, &borrowed);
        let signature = self.identity_key.sign(&preimage);
        RedeemRequestV1 {
            server_id: self.server_id.clone(),
            identity_cert_hex: self.identity_cert_hex.clone(),
            nonce_hex: hex::encode(nonce),
            unix_time,
            items: items
                .iter()
                .map(|(kind, payload)| RedeemItemV1 {
                    kind: *kind,
                    payload_hex: hex::encode(payload),
                })
                .collect(),
            signature_hex: hex::encode(signature.to_bytes()),
        }
    }

    /// Accept a 200 whose body is a `RedeemResponseV1` signed by a pinned
    /// issuer key over this request's nonce; turn every other answer into
    /// the error the client sees.
    pub fn verify_redeem_response(
        &self,
        nonce: &[u8; REDEEM_NONCE_LEN],
        response: &HttpResponse,
    ) -> Result<RedeemResponseV1, String> {
        if response.status != 200 {
            return Err(
                match serde_json::from_slice::<IssuerErrorV1>(&response.body) {
                    Ok(error) => format!("issuer refused: {}: {}", error.error, error.message),
                    Err(_) => format!("issuer error: HTTP {}", response.status),
                },
            );
        }
        let answer: RedeemResponseV1 = serde_json::from_slice(&response.body)
            .map_err(|e| format!("issuer answer unreadable: {e}"))?;
        let signature = hex::decode(&answer.issuer_signature_hex)
            .ok()
            .and_then(|bytes| Signature::from_slice(&bytes).ok())
            .ok_or_else(|| "issuer answer: malformed signature".to_owned())?;
        let preimage = RedeemResponseV1::signing_preimage(
            nonce,
            answer.gas_added,
            answer.sat_value,
            answer.items_accepted,
        );
        if !self
            .issuer_keys
            .iter()
            .any(|key| key.verify(&preimage, &signature).is_ok())
        {
            return Err(
                "issuer answer: signature does not verify under a pinned issuer key".to_owned(),
            );
        }
        Ok(answer)
    }

    async fn http(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, String> {
        let mut request = format!(
            "{method} {}{path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: bitcoinpir-unified-server\r\nAccept: application/json\r\nConnection: close\r\n",
            self.url.prefix,
            self.url.host_header()
        )
        .into_bytes();
        if let Some(body) = body {
            request.extend_from_slice(
                format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    body.len()
                )
                .as_bytes(),
            );
        }
        request.extend_from_slice(b"\r\n");
        if let Some(body) = body {
            request.extend_from_slice(body);
        }
        let raw = tokio::time::timeout(self.timeout, self.exchange(&request))
            .await
            .map_err(|_| {
                format!(
                    "issuer {method} {path}: timed out after {}s",
                    self.timeout.as_secs()
                )
            })??;
        parse_http_response(&raw)
    }

    async fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, String> {
        let tcp = TcpStream::connect((self.url.host.as_str(), self.url.port))
            .await
            .map_err(|e| format!("connect {}:{}: {e}", self.url.host, self.url.port))?;
        if self.url.https {
            let name = rustls_pki_types::ServerName::try_from(self.url.host.clone())
                .map_err(|_| format!("{}: not a valid TLS server name", self.url.host))?;
            let stream = tokio_rustls::TlsConnector::from(Arc::clone(&self.tls))
                .connect(name, tcp)
                .await
                .map_err(|e| format!("tls {}: {e}", self.url.host))?;
            exchange_on(stream, request).await
        } else {
            exchange_on(tcp, request).await
        }
    }
}

async fn exchange_on<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    stream
        .write_all(request)
        .await
        .map_err(|e| format!("write: {e}"))?;
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if raw.len() > MAX_ISSUER_RESPONSE_BYTES {
            return Err("response above the size limit".to_owned());
        }
    }
    Ok(raw)
}

/// Status code and body of one `Connection: close` HTTP/1.1 response
/// (`Content-Length` or chunked transfer encoding).
pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "http: no header terminator".to_owned())?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "http: header is not UTF-8".to_owned())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(format!("http: bad status line {status_line:?}"));
    }
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("http: bad status line {status_line:?}"))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = Some(
                value
                    .parse()
                    .map_err(|_| format!("http: bad content-length {value:?}"))?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.to_ascii_lowercase().contains("chunked");
        }
    }
    let rest = &raw[header_end + 4..];
    let body = if chunked {
        decode_chunked(rest)?
    } else if let Some(len) = content_length {
        if rest.len() < len {
            return Err(format!(
                "http: body truncated ({} of {len} bytes)",
                rest.len()
            ));
        }
        rest[..len].to_vec()
    } else {
        rest.to_vec()
    };
    Ok(HttpResponse { status, body })
}

fn decode_chunked(mut rest: &[u8]) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "http: chunk size line missing".to_owned())?;
        let size_line = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| "http: chunk size not UTF-8".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("http: bad chunk size {size_hex:?}"))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(body);
        }
        if rest.len() < size + 2 {
            return Err("http: chunk truncated".to_owned());
        }
        body.extend_from_slice(&rest[..size]);
        if body.len() > MAX_ISSUER_RESPONSE_BYTES {
            return Err("response above the size limit".to_owned());
        }
        rest = &rest[size + 2..];
    }
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

#[cfg(test)]
mod tests;
