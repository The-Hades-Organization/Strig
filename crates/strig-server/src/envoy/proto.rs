//! The part of `envoy.service.auth.v3` the adapter speaks, written as prost messages.
//!
//! Only the fields the adapter reads or writes are declared, with the field numbers of the Envoy
//! protos (`envoy/service/auth/v3/{external_auth,attribute_context}.proto`,
//! `envoy/config/core/v3/base.proto`, `envoy/type/v3/http_status.proto`, `google/rpc/status.proto`).
//! Protobuf skips what a message does not declare, so a newer Envoy that sends more still decodes.
//! Written by hand so the build needs no `protoc` and no code generation.

use std::collections::HashMap;

/// `google.rpc.Code.OK`.
pub const CODE_OK: i32 = 0;
/// `google.rpc.Code.PERMISSION_DENIED`.
pub const CODE_PERMISSION_DENIED: i32 = 7;
/// `envoy.type.v3.StatusCode.Forbidden`.
pub const HTTP_FORBIDDEN: i32 = 403;

/// `envoy.service.auth.v3.CheckRequest`: what Envoy asks before it forwards a request.
#[derive(Clone, PartialEq, prost::Message)]
pub struct CheckRequest {
    /// What Envoy knows about the request (`attributes`). Absent, the adapter has no subject and
    /// denies.
    #[prost(message, optional, tag = "1")]
    pub attributes: Option<AttributeContext>,
}

/// `envoy.service.auth.v3.AttributeContext`, reduced to the fields the adapter uses.
#[derive(Clone, PartialEq, prost::Message)]
pub struct AttributeContext {
    /// The request being checked (`request`).
    #[prost(message, optional, tag = "4")]
    pub request: Option<Request>,
    /// Per-route settings Envoy sends from its configuration (`context_extensions`). Declared so the
    /// message round-trips; the adapter does not read it.
    #[prost(map = "string, string", tag = "10")]
    pub context_extensions: HashMap<String, String>,
    /// Dynamic metadata that earlier filters wrote, such as the claims of a validated JWT
    /// (`metadata_context`). The adapter can read the subject and the roles from it.
    #[prost(message, optional, tag = "11")]
    pub metadata_context: Option<Metadata>,
}

/// `envoy.service.auth.v3.AttributeContext.Request`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Request {
    /// The HTTP part of the request (`http`). Absent, the adapter denies.
    #[prost(message, optional, tag = "2")]
    pub http: Option<HttpRequest>,
}

/// `envoy.service.auth.v3.AttributeContext.HttpRequest`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct HttpRequest {
    /// The HTTP method, such as `GET` (`method`).
    #[prost(string, tag = "2")]
    pub method: String,
    /// The request headers, with lower-case names (`headers`). Envoy joins repeated headers with a
    /// comma.
    #[prost(map = "string, string", tag = "3")]
    pub headers: HashMap<String, String>,
    /// The path with the query string, as received (`path`). Matched after decoding and
    /// normalization; see [`PathParams`](super::PathParams).
    #[prost(string, tag = "4")]
    pub path: String,
}

/// `envoy.config.core.v3.Metadata`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Metadata {
    /// Metadata by filter name (`filter_metadata`), such as `envoy.filters.http.jwt_authn`.
    #[prost(map = "string, message", tag = "1")]
    pub filter_metadata: HashMap<String, prost_types::Struct>,
}

/// `envoy.service.auth.v3.CheckResponse`: the verdict Envoy enforces.
///
/// The adapter answers `OK` with an empty [`OkHttpResponse`] on an allow, and `PERMISSION_DENIED`
/// with HTTP 403 on everything else.
#[derive(Clone, PartialEq, prost::Message)]
pub struct CheckResponse {
    /// The verdict (`status`): code `0` (`OK`) lets the request through, any other code denies.
    #[prost(message, optional, tag = "1")]
    pub status: Option<Status>,
    /// What Envoy sends or adds, depending on the verdict (`denied_response` or `ok_response`).
    #[prost(oneof = "check_response::HttpResponse", tags = "2, 3")]
    pub http_response: Option<check_response::HttpResponse>,
}

/// The `oneof` of [`CheckResponse`].
pub mod check_response {
    use super::{DeniedHttpResponse, OkHttpResponse};

    /// What Envoy does with the HTTP exchange.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum HttpResponse {
        /// The request is denied: Envoy answers the client itself (`denied_response`, field 2).
        #[prost(message, tag = "2")]
        DeniedResponse(DeniedHttpResponse),
        /// The request goes on (`ok_response`, field 3).
        #[prost(message, tag = "3")]
        OkResponse(OkHttpResponse),
    }
}

/// `google.rpc.Status`, without `details`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Status {
    /// A `google.rpc.Code`: `0` (`OK`) or `7` (`PERMISSION_DENIED`) (`code`).
    #[prost(int32, tag = "1")]
    pub code: i32,
    /// A message for the developer (`message`). The adapter leaves it empty.
    #[prost(string, tag = "2")]
    pub message: String,
}

/// `envoy.service.auth.v3.DeniedHttpResponse`: the answer Envoy gives the client on a denial.
#[derive(Clone, PartialEq, prost::Message)]
pub struct DeniedHttpResponse {
    /// The HTTP status (`status`). The adapter sets 403.
    #[prost(message, optional, tag = "1")]
    pub status: Option<HttpStatus>,
    /// Headers added to the answer (`headers`). The adapter adds the reason header only when
    /// [`EnvoyConfig::with_reasons`](super::EnvoyConfig::with_reasons) is on.
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HeaderValueOption>,
    /// The response body (`body`). The adapter leaves it empty.
    #[prost(string, tag = "3")]
    pub body: String,
}

/// `envoy.type.v3.HttpStatus`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct HttpStatus {
    /// The HTTP status code, such as 403 (`code`).
    #[prost(int32, tag = "1")]
    pub code: i32,
}

/// `envoy.service.auth.v3.OkHttpResponse`: what Envoy changes before it forwards an allowed request.
#[derive(Clone, PartialEq, prost::Message)]
pub struct OkHttpResponse {
    /// Headers to set on the forwarded request (`headers`). The adapter sends none.
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HeaderValueOption>,
}

/// `envoy.config.core.v3.HeaderValueOption`, reduced to the header itself.
#[derive(Clone, PartialEq, prost::Message)]
pub struct HeaderValueOption {
    /// The header (`header`).
    #[prost(message, optional, tag = "1")]
    pub header: Option<HeaderValue>,
}

/// `envoy.config.core.v3.HeaderValue`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct HeaderValue {
    /// The header name (`key`).
    #[prost(string, tag = "1")]
    pub key: String,
    /// The header value (`value`).
    #[prost(string, tag = "2")]
    pub value: String,
}

impl CheckResponse {
    pub(crate) fn allow() -> Self {
        Self {
            status: Some(Status {
                code: CODE_OK,
                message: String::new(),
            }),
            http_response: Some(check_response::HttpResponse::OkResponse(OkHttpResponse::default())),
        }
    }

    pub(crate) fn deny(reason: Option<&str>) -> Self {
        let headers = reason
            .map(|code| HeaderValueOption {
                header: Some(HeaderValue {
                    key: super::REASON_HEADER.to_string(),
                    value: code.to_string(),
                }),
            })
            .into_iter()
            .collect();
        Self {
            status: Some(Status {
                code: CODE_PERMISSION_DENIED,
                message: String::new(),
            }),
            http_response: Some(check_response::HttpResponse::DeniedResponse(DeniedHttpResponse {
                status: Some(HttpStatus { code: HTTP_FORBIDDEN }),
                headers,
                body: String::new(),
            })),
        }
    }
}
