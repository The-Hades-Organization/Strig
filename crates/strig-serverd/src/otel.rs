//! OpenTelemetry export of the engine and server spans over OTLP/HTTP.
//!
//! Spans only: the numbers stay on `/metrics` (Prometheus), because the process has one global
//! metrics recorder. The exporter is the optional `otel` feature; asking for an endpoint in a binary
//! built without it is an error at start, not a silent no-export.

use crate::config::OtelSection;

/// Flushes the exporter when dropped.
pub struct Guard {
    #[cfg(feature = "otel")]
    provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        #[cfg(feature = "otel")]
        if let Some(provider) = self.provider.take() {
            let _ = provider.shutdown();
        }
    }
}

#[cfg(feature = "otel")]
pub type Layer = Box<dyn tracing_subscriber::Layer<tracing_subscriber::Registry> + Send + Sync>;
#[cfg(not(feature = "otel"))]
pub type Layer = tracing_subscriber::layer::Identity;

/// The tracing layer that exports spans, if an endpoint is configured.
///
/// # Errors
///
/// The exporter could not be built, or an endpoint is set in a binary built without `otel`.
#[cfg(feature = "otel")]
pub fn layer(section: &OtelSection) -> Result<(Option<Layer>, Guard), String> {
    use opentelemetry::KeyValue;
    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_otlp::{SpanExporter, WithExportConfig};
    use opentelemetry_sdk::Resource;
    use opentelemetry_sdk::trace::SdkTracerProvider;
    use tracing_subscriber::Layer as _;

    let Some(endpoint) = section.endpoint.as_deref() else {
        return Ok((None, Guard { provider: None }));
    };
    let exporter = SpanExporter::builder()
        .with_http()
        .with_endpoint(format!("{}/v1/traces", endpoint.trim_end_matches('/')))
        .build()
        .map_err(|e| format!("otel.endpoint: {e}"))?;
    let name = section.service_name.clone().unwrap_or_else(|| "strig-server".into());
    let provider = SdkTracerProvider::builder()
        .with_resource(
            Resource::builder()
                .with_attributes([KeyValue::new("service.name", name)])
                .build(),
        )
        .with_batch_exporter(exporter)
        .build();
    let tracer = provider.tracer("strig-server");
    let layer = tracing_opentelemetry::OpenTelemetryLayer::new(tracer).boxed();
    Ok((
        Some(layer),
        Guard {
            provider: Some(provider),
        },
    ))
}

#[cfg(not(feature = "otel"))]
pub fn layer(section: &OtelSection) -> Result<(Option<Layer>, Guard), String> {
    if section.endpoint.is_some() {
        return Err(
            "otel.endpoint is set but this binary was built without the `otel` feature (the published image has it)"
                .into(),
        );
    }
    Ok((None, Guard {}))
}
