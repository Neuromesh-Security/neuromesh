package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
)

const smallReview = `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"uid-123"}}`

// recordingHandler is a reviewHandler that records whether it was reached.
func recordingHandler(called *bool) reviewHandler {
	return func(_ context.Context, _ *admissionv1.AdmissionRequest) *admissionv1.AdmissionResponse {
		*called = true
		return &admissionv1.AdmissionResponse{Allowed: true}
	}
}

func serve(t *testing.T, method string, body io.Reader) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	called := false
	req := httptest.NewRequest(method, validatePath, body)
	rec := httptest.NewRecorder()
	admissionHandler(recordingHandler(&called))(rec, req)
	return rec, called
}

func TestAdmissionHandlerValidReview(t *testing.T) {
	rec, called := serve(t, http.MethodPost, strings.NewReader(smallReview))
	if rec.Code != http.StatusOK || !called {
		t.Fatalf("status=%d called=%v, want 200 and handler reached; body=%q", rec.Code, called, rec.Body.String())
	}
	var out admissionv1.AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not an AdmissionReview: %v", err)
	}
	if out.Kind != admissionReviewKind || out.APIVersion != "admission.k8s.io/v1" {
		t.Fatalf("kind=%q apiVersion=%q", out.Kind, out.APIVersion)
	}
	if out.Response == nil || out.Response.UID != "uid-123" || !out.Response.Allowed {
		t.Fatalf("response=%+v, want allowed with the request UID echoed", out.Response)
	}
}

func TestAdmissionHandlerRejectsNonPost(t *testing.T) {
	rec, called := serve(t, http.MethodGet, nil)
	if rec.Code != http.StatusMethodNotAllowed || called {
		t.Fatalf("status=%d called=%v, want 405 and handler not reached", rec.Code, called)
	}
}

func TestAdmissionHandlerRejectsMalformedReviews(t *testing.T) {
	for name, body := range map[string]string{
		"invalid JSON":    `{"request":`,
		"missing request": `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview"}`,
	} {
		t.Run(name, func(t *testing.T) {
			rec, called := serve(t, http.MethodPost, strings.NewReader(body))
			if rec.Code != http.StatusBadRequest || called {
				t.Fatalf("status=%d called=%v, want 400 and handler not reached", rec.Code, called)
			}
		})
	}
}

// NM-007: a body one byte over the limit is rejected with 413 before decoding.
func TestAdmissionHandlerRejectsOversizedBody(t *testing.T) {
	body := smallReview + strings.Repeat(" ", maxAdmissionReviewBytes+1-len(smallReview))
	rec, called := serve(t, http.MethodPost, strings.NewReader(body))
	if rec.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("status=%d called=%v, want 413 and handler not reached", rec.Code, called)
	}
}

// The limit is inclusive: a valid review of exactly maxAdmissionReviewBytes is served.
func TestAdmissionHandlerAcceptsBodyAtLimit(t *testing.T) {
	body := smallReview + strings.Repeat(" ", maxAdmissionReviewBytes-len(smallReview))
	rec, called := serve(t, http.MethodPost, strings.NewReader(body))
	if rec.Code != http.StatusOK || !called {
		t.Fatalf("status=%d called=%v, want 200 and handler reached", rec.Code, called)
	}
}

// countingReader serves n spaces and records how many bytes were consumed.
type countingReader struct{ remaining, consumed int64 }

func (c *countingReader) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > c.remaining {
		n = c.remaining
	}
	copy(p, bytes.Repeat([]byte{' '}, int(n)))
	c.remaining -= n
	c.consumed += n
	return int(n), nil
}

// NM-007: memory is bounded. A sender streaming far more than the limit is
// cut off after at most limit+1 bytes instead of being read to the end.
func TestAdmissionHandlerStopsReadingPastLimit(t *testing.T) {
	src := &countingReader{remaining: 4 * maxAdmissionReviewBytes}
	rec, called := serve(t, http.MethodPost, src)
	if rec.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("status=%d called=%v, want 413 and handler not reached", rec.Code, called)
	}
	if src.consumed > maxAdmissionReviewBytes+1 {
		t.Fatalf("consumed %d bytes, want at most %d", src.consumed, maxAdmissionReviewBytes+1)
	}
}
