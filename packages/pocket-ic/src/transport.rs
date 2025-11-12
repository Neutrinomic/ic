use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use reqwest::{Method as ReqwestMethod, Url};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::debug;

type RequestBody = Full<Bytes>;

#[derive(Clone)]
pub(crate) struct PocketIcTransport {
    inner: Arc<dyn Transport + Send + Sync>,
}

impl PocketIcTransport {
    pub(crate) fn network(client: reqwest::Client) -> Self {
        Self {
            inner: Arc::new(NetworkTransport { client }),
        }
    }

    fn stdio(sender: Arc<Mutex<http1::SendRequest<RequestBody>>>) -> Self {
        Self {
            inner: Arc::new(StdioTransport { sender }),
        }
    }

    pub(crate) async fn send(
        &self,
        request: TransportRequest,
    ) -> Result<TransportResponse, TransportError> {
        self.inner.send(request).await
    }
}

#[async_trait]
trait Transport {
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportError>;
}

pub(crate) struct TransportRequest {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Option<Vec<u8>>,
}

impl TransportRequest {
    pub fn new(method: Method, url: Url) -> Self {
        Self {
            method,
            url,
            headers: HeaderMap::new(),
            body: None,
        }
    }

    pub fn with_body(mut self, body: Vec<u8>) -> Self {
        self.body = Some(body);
        self
    }

    pub fn with_json_body<T: Serialize>(mut self, value: &T) -> Self {
        let bytes = serde_json::to_vec(value).expect("Failed to serialize request body to JSON");
        self.body = Some(bytes);
        self.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        self
    }
}

#[derive(Clone)]
pub(crate) struct TransportResponse {
    status: StatusCode,
    body: Vec<u8>,
}

impl TransportResponse {
    pub fn new(status: StatusCode, body: Vec<u8>) -> Self {
        Self { status, body }
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn bytes(&self) -> &[u8] {
        &self.body
    }

    pub fn text(&self) -> Result<String, std::string::FromUtf8Error> {
        String::from_utf8(self.body.clone())
    }

    pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

#[derive(Debug)]
pub(crate) enum TransportError {
    Request(String),
    Io(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Request(msg) => write!(f, "{msg}"),
            TransportError::Io(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for TransportError {}

struct NetworkTransport {
    client: reqwest::Client,
}

#[async_trait]
impl Transport for NetworkTransport {
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportError> {
        let TransportRequest {
            method,
            url,
            headers,
            body,
        } = request;

        let req_method = ReqwestMethod::from_bytes(method.as_str().as_bytes())
            .expect("Failed to convert HTTP method");
        let mut req = self.client.request(req_method, url);
        for (name, value) in headers.iter() {
            req = req.header(name, value);
        }
        if let Some(body) = body {
            req = req.body(body);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| TransportError::Request(e.to_string()))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| TransportError::Request(e.to_string()))?
            .to_vec();
        Ok(TransportResponse::new(status, bytes))
    }
}

struct StdioTransport {
    sender: Arc<Mutex<http1::SendRequest<RequestBody>>>,
}

#[async_trait]
impl Transport for StdioTransport {
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportError> {
        let TransportRequest {
            method,
            url,
            mut headers,
            body,
        } = request;

        let mut path = url.path().to_string();
        if path.is_empty() {
            path = "/".to_string();
        }
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }

        if !headers.contains_key(http::header::HOST) {
            if let Some(host) = url.host_str() {
                headers.insert(
                    http::header::HOST,
                    HeaderValue::from_str(host)
                        .unwrap_or_else(|_| HeaderValue::from_static("localhost")),
                );
            }
        }

        let body = body.map_or_else(
            || Full::new(Bytes::new()),
            |bytes| Full::new(Bytes::from(bytes)),
        );

        let request = http::Request::builder()
            .method(method)
            .uri(path)
            .body(body)
            .map_err(|e| TransportError::Io(e.to_string()))?;

        let mut request = request;
        *request.headers_mut() = headers;

        let mut sender = self.sender.lock().await;
        sender
            .ready()
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?;
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?
            .to_bytes()
            .to_vec();

        Ok(TransportResponse::new(status, body))
    }
}

pub(crate) struct StdioProcess {
    child: Child,
    driver: JoinHandle<()>,
}

impl StdioProcess {
    pub async fn shutdown(mut self) {
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
        self.driver.abort();
        let _ = self.driver.await;
    }
}

pub(crate) async fn into_stdio_transport(
    mut child: Child,
) -> Result<(PocketIcTransport, StdioProcess), TransportError> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| TransportError::Io("Missing stdout handle for stdio transport".into()))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| TransportError::Io("Missing stdin handle for stdio transport".into()))?;

    let io = TokioIo::new(ChildIo { stdout, stdin });
    let (sender, connection) = http1::handshake(io)
        .await
        .map_err(|e| TransportError::Io(format!("Failed to initialize stdio transport: {e}")))?;
    let sender = Arc::new(Mutex::new(sender));

    let driver = tokio::spawn(async move {
        if let Err(err) = connection.without_shutdown().await {
            debug!("stdio connection closed: {err}");
        }
    });

    let transport = PocketIcTransport::stdio(sender);
    Ok((transport, StdioProcess { child, driver }))
}

struct ChildIo {
    stdout: ChildStdout,
    stdin: ChildStdin,
}

impl AsyncRead for ChildIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChildIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}
