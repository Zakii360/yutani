//! Local dashboard and file upload endpoint.

use std::{path::PathBuf, sync::Arc};

use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, State, WebSocketUpgrade},
    http::{HeaderMap, header::ORIGIN, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use rust_embed::RustEmbed;
use serde::Serialize;
use tokio::{
    fs::{self, OpenOptions},
    io::AsyncWriteExt,
};
use uuid::Uuid;

use crate::{
    app::{App, AppError, OutgoingRequestInfo},
    protocol::{UiCommand, YutaniEvent, DEFAULT_TRANSFER_PORT},
};

const MAX_WEB_FILE_SIZE: u64 = 10 * 1024 * 1024 * 1024;

#[derive(RustEmbed)]
#[folder = "web/"]
struct WebFiles;

#[derive(Debug)]
enum WebError {
    BadRequest(String),
    Io(std::io::Error),
    App(AppError),
    Forbidden,
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            Self::Io(error) => (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
            Self::App(error) => (StatusCode::BAD_REQUEST, error.to_string()),
            Self::Forbidden => (StatusCode::FORBIDDEN, "request origin is not allowed".to_owned()),
        };

        (status, message).into_response()
    }
}

#[derive(Clone)]
struct WebState {
    app: Arc<App>,
    origin: String,
}

pub async fn serve(app: Arc<App>, port: u16) -> Result<(), std::io::Error> {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(address).await?;
    let actual = listener.local_addr()?;

    let state = WebState {
        app,
        origin: format!("http://{actual}"),
    };

    let router = Router::new()
        .route("/", get(index))
        .route("/ws", get(websocket))
        .route("/api/send/{device_id}", post(upload))
        .layer(DefaultBodyLimit::disable())
        .with_state(state);

    println!("Yutani dashboard: http://{actual}/");
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}

async fn index() -> Response {
    match WebFiles::get("index.html") {
        Some(file) => Html(String::from_utf8_lossy(file.data.as_ref()).into_owned()).into_response(),
        None => (StatusCode::NOT_FOUND, "web/index.html is missing").into_response(),
    }
}

async fn websocket(
    State(state): State<WebState>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    if !origin_matches(&headers, &state.origin) {
        return WebError::Forbidden.into_response();
    }

    upgrade
        .on_upgrade(move |socket| handle_socket(socket, state.app))
        .into_response()
}

async fn handle_socket(socket: axum::extract::ws::WebSocket, app: Arc<App>) {
    use axum::extract::ws::Message;

    let (mut sender, mut receiver) = socket.split();
    let mut events = app.subscribe();

    let devices = app.devices().await;
    for device in devices {
        let event = YutaniEvent::DeviceDiscovered(device);
        let Ok(encoded) = serde_json::to_string(&event) else {
            continue;
        };
        if sender.send(Message::Text(encoded.into())).await.is_err() {
            return;
        }
    }

    for event in app.pending_events().await {
        if let Ok(encoded) = serde_json::to_string(&event) {
            if sender.send(Message::Text(encoded.into())).await.is_err() {
                return;
            }
        }
    }

    let initial = YutaniEvent::ReceiveModeChanged {
        enabled: app.is_receiving(),
    };
    if let Ok(encoded) = serde_json::to_string(&initial) {
        if sender.send(Message::Text(encoded.into())).await.is_err() {
            return;
        }
    }

    loop {
        tokio::select! {
            event = events.recv() => {
                match event {
                    Ok(event) => {
                        if let Ok(encoded) = serde_json::to_string(&event) {
                            if sender.send(Message::Text(encoded.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            message = receiver.next() => {
                match message {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<UiCommand>(&text) {
                            Ok(command) => {
                                if let Err(error) = handle_command(&app, command).await {
                                    let payload = serde_json::json!({
                                        "type": "error",
                                        "payload": { "message": error.to_string() }
                                    });
                                    if sender.send(Message::Text(payload.to_string().into())).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(error) => {
                                let payload = serde_json::json!({
                                    "type": "error",
                                    "payload": { "message": format!("invalid command: {error}") }
                                });
                                if sender.send(Message::Text(payload.to_string().into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(bytes))) => {
                        if sender.send(Message::Pong(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}

async fn handle_command(app: &Arc<App>, command: UiCommand) -> Result<(), AppError> {
    match command {
        UiCommand::SetReceiveMode { enabled } => {
            if enabled {
                app.enable_receive(DEFAULT_TRANSFER_PORT).await?;
            } else {
                app.disable_receive().await?;
            }
        }
        UiCommand::AcceptTransfer { transfer_id } => {
            app.accept_transfer(transfer_id).await?;
        }
        UiCommand::RejectTransfer { transfer_id } => {
            app.reject_transfer(transfer_id).await?;
        }
        UiCommand::CancelTransfer { transfer_id } => {
            app.cancel_transfer(transfer_id).await?;
        }
        UiCommand::ConfirmOutgoing {
            request_id,
            approved,
        } => {
            app.confirm_outgoing(request_id, approved).await?;
        }
        UiCommand::ConfirmIncomingPeer {
            request_id,
            approved,
        } => {
            app.confirm_incoming_peer(request_id, approved).await?;
        }
    }

    Ok(())
}

async fn upload(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(device_id): Path<Uuid>,
    mut multipart: Multipart,
) -> Result<Json<OutgoingRequestInfo>, WebError> {
    if !origin_matches(&headers, &state.origin) {
        return Err(WebError::Forbidden);
    }

    let app = state.app;
    let mut saved_file: Option<(PathBuf, PathBuf)> = None;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|error| WebError::BadRequest(error.to_string()))?
    {
        if field.name() != Some("file") {
            continue;
        }

        let original_name = field
            .file_name()
            .map(str::to_owned)
            .ok_or_else(|| WebError::BadRequest("file name is missing".to_owned()))?;
        let safe_name = safe_upload_name(&original_name);
        let directory = app.data_dir().join("outgoing").join(Uuid::new_v4().to_string());
        fs::create_dir_all(&directory).await.map_err(WebError::Io)?;

        let path = directory.join(&safe_name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await
            .map_err(WebError::Io)?;

        let mut total = 0u64;
        while let Some(chunk) = field
            .chunk()
            .await
            .map_err(|error| WebError::BadRequest(error.to_string()))?
        {
            total = total
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| WebError::BadRequest("file is too large".to_owned()))?;
            if total > MAX_WEB_FILE_SIZE {
                drop(file);
                let _ = fs::remove_dir_all(&directory).await;
                return Err(WebError::BadRequest("file exceeds the 10 GiB upload limit".to_owned()));
            }
            file.write_all(&chunk).await.map_err(WebError::Io)?;
        }

        file.flush().await.map_err(WebError::Io)?;
        file.sync_all().await.map_err(WebError::Io)?;
        drop(file);

        saved_file = Some((directory, path));
        break;
    }

    let Some((directory, path)) = saved_file else {
        return Err(WebError::BadRequest("select a file to send".to_owned()));
    };

    match app.begin_send(device_id, &path).await {
        Ok(request) => {
            if let Err(error) = app
                .attach_outgoing_cleanup(request.request_id, directory.clone())
                .await
            {
                let _ = fs::remove_dir_all(directory).await;
                return Err(WebError::App(error));
            }
            Ok(Json(request))
        }
        Err(error) => {
            let _ = fs::remove_dir_all(directory).await;
            Err(WebError::App(error))
        }
    }
}

fn origin_matches(headers: &HeaderMap, expected_origin: &str) -> bool {
    headers
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|origin| origin == expected_origin)
}

fn safe_upload_name(name: &str) -> String {
    let base = name
        .rsplit(|character| character == '/' || character == '\\')
        .next()
        .unwrap_or_default();

    let mut safe = base
        .chars()
        .map(|character| {
            if character.is_control()
                || matches!(character, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
            {
                '_'
            } else {
                character
            }
        })
        .collect::<String>();

    safe = safe.trim().trim_matches('.').to_owned();
    while safe.encode_utf16().count() > 240 {
        safe.pop();
    }
    if safe.is_empty() || safe == "." || safe == ".." {
        "upload".to_owned()
    } else {
        safe
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn dashboard_accepts_only_its_own_origin() {
        let expected = "http://127.0.0.1:7700";
        let mut headers = HeaderMap::new();

        headers.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:7700"));
        assert!(origin_matches(&headers, expected));

        headers.insert(ORIGIN, HeaderValue::from_static("https://example.com"));
        assert!(!origin_matches(&headers, expected));

        headers.remove(ORIGIN);
        assert!(!origin_matches(&headers, expected));
    }
}
