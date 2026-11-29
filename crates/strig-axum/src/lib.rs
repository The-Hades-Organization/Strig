//! Axum SSE and WebSocket routes on top of [`strig_sync::Session`].
//!
//! Authentication stays with the application: your handler identifies the subject and calls
//! [`Realtime::sse`] or [`Realtime::websocket`]. The subject is trusted as given, and so are the
//! scopes unless you set a filter with [`SessionOptions::with_scope_filter`].
//!
//! - [`Realtime`]: holds the [`Hub`], an optional [`CapabilityProvider`] and the [`SessionOptions`];
//!   put it in your router state.
//! - The messages on the wire are [`strig_sync::ServerMessage`] and [`strig_sync::ClientMessage`].
//!
//! Documentation: <https://strig.vercel.app/docs>. See also the
//! [repository README](https://github.com/The-Hades-Organization/Strig).
//!
//! # Examples
//!
//! ```no_run
//! use axum::{Router, extract::{Query, State, WebSocketUpgrade}, routing::get, response::IntoResponse};
//! use strig::Subject;
//! use strig_axum::Realtime;
//! use strig_sync::scope_from_str;
//!
//! #[derive(serde::Deserialize)]
//! struct Params { scope: String }
//!
//! async fn sse(State(rt): State<Realtime>, Query(p): Query<Params>) -> impl IntoResponse {
//!     let subject = Subject::user("alice"); // comes from your authentication middleware
//!     rt.sse(subject, vec![scope_from_str(&p.scope)])
//! }
//!
//! async fn ws(State(rt): State<Realtime>, upgrade: WebSocketUpgrade) -> impl IntoResponse {
//!     rt.websocket(upgrade, Subject::user("alice"), Vec::new())
//! }
//!
//! # fn app(rt: Realtime) -> Router {
//! Router::new().route("/permissions/events", get(sse)).route("/permissions/ws", get(ws)).with_state(rt)
//! # }
//! ```

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, Stream, StreamExt};
use strig::{Resource, Revision, Subject};
use strig_sync::{CapabilityProvider, Hub, ServerMessage, Session, SessionOptions};

/// Hub, capability provider and session options shared by the routes.
///
/// Cheap to clone; keep one in the router state. Each [`Realtime::sse`] or [`Realtime::websocket`]
/// call opens a [`Session`] on the hub.
#[derive(Clone)]
pub struct Realtime {
    hub: Hub,
    provider: Option<Arc<dyn CapabilityProvider>>,
    options: SessionOptions,
}

impl Realtime {
    /// Creates the routes' shared state over `hub`, with no provider and default [`SessionOptions`].
    ///
    /// Without a provider, clients receive change notices and reload on their own.
    pub fn new(hub: Hub) -> Self {
        Self {
            hub,
            provider: None,
            options: SessionOptions::default(),
        }
    }

    /// With a provider, the session sends the capabilities of each scope and resends them on every change.
    pub fn with_provider(mut self, provider: Arc<dyn CapabilityProvider>) -> Self {
        self.provider = Some(provider);
        self
    }

    /// Sets the [`SessionOptions`] every session opens with (heartbeat, buffer, scope cap, scope filter).
    pub fn with_options(mut self, options: SessionOptions) -> Self {
        self.options = options;
        self
    }

    /// The hub the sessions listen to; publish changes on it.
    pub fn hub(&self) -> &Hub {
        &self.hub
    }

    /// `text/event-stream` response. SSE is one-way: the scopes are set when the connection opens.
    pub fn sse(
        &self,
        subject: Subject,
        scopes: Vec<Resource>,
    ) -> Sse<impl Stream<Item = Result<Event, Infallible>> + use<>> {
        let (_control, stream) = Session::open(&self.hub, subject, scopes, self.provider.clone(), self.options.clone());
        Sse::new(stream.map(|message| Ok(to_event(&message))))
    }

    /// Like [`Realtime::sse`], for a client that reconnects asking for `?min_revision=`: no set is sent
    /// until it comes from data at `min_revision` or later (the client gets the reason code instead).
    pub fn sse_at_least(
        &self,
        subject: Subject,
        scopes: Vec<Resource>,
        min_revision: Revision,
    ) -> Sse<impl Stream<Item = Result<Event, Infallible>> + use<>> {
        let options = self.options.clone().with_min_revision(min_revision);
        let (_control, stream) = Session::open(&self.hub, subject, scopes, self.provider.clone(), options);
        Sse::new(stream.map(|message| Ok(to_event(&message))))
    }

    /// Performs the upgrade and binds the socket to the session. Once connected, the client can send
    /// `watch`, `unwatch` and `refresh`. Lower the frame limit with `WebSocketUpgrade::max_message_size`
    /// (the default is far larger than any `watch` needs), and cap the scopes with
    /// [`SessionOptions::with_max_scopes`].
    pub fn websocket(&self, upgrade: WebSocketUpgrade, subject: Subject, scopes: Vec<Resource>) -> Response {
        let realtime = self.clone();
        upgrade
            .on_upgrade(move |socket| realtime.serve_socket(socket, subject, scopes))
            .into_response()
    }

    async fn serve_socket(self, socket: WebSocket, subject: Subject, scopes: Vec<Resource>) {
        let (control, mut outgoing) = Session::open(&self.hub, subject, scopes, self.provider, self.options);
        let (mut sink, mut incoming) = socket.split();
        loop {
            tokio::select! {
                message = outgoing.next() => {
                    let Some(message) = message else { break };
                    if sink.send(Message::Text(message.to_json().into())).await.is_err() {
                        break;
                    }
                }
                frame = incoming.next() => match frame {
                    Some(Ok(Message::Text(text))) => match control.handle_text(text.as_str()).await {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(error) => {
                            let reply = ServerMessage::Error { message: error.to_string() };
                            if sink.send(Message::Text(reply.to_json().into())).await.is_err() {
                                break;
                            }
                        }
                    },
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                },
            }
        }
        let _ = sink.close().await;
    }
}

fn to_event(message: &ServerMessage) -> Event {
    Event::default().event(message.event_name()).data(message.to_json())
}
