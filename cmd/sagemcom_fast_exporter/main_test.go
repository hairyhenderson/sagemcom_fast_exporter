package main

import (
	"testing"

	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
)

// Resource detection can fail in part, such as when the username can't be looked
// up in a scratch container. That mustn't stop the exporter from starting.
func TestSetupTracingPartialResource(t *testing.T) {
	t.Setenv("OTEL_TRACES_EXPORTER", "none")
	// malformed, so detection returns an error on every platform
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "missing-value")

	res, err := traceResource(t.Context(), "test")
	if err == nil {
		t.Fatal("traceResource: expected a detection error")
	}

	if got, _ := res.Set().Value(semconv.ServiceNameKey); got.AsString() != "test" {
		t.Errorf("service.name = %q, want %q", got.AsString(), "test")
	}

	closer, err := setupTracing(t.Context(), "test")
	if err != nil {
		t.Fatalf("setupTracing: %v", err)
	}

	if err := closer(t.Context()); err != nil {
		t.Errorf("closer: %v", err)
	}
}
