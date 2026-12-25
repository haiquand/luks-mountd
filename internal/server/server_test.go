package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/haiquand/luks-mountd/internal/config"
	"github.com/haiquand/luks-mountd/internal/storage"
)

const validTestToken = "test-bearer-token-123"

type fakeVerifier struct {
	token []byte
	err   error
}

func (v fakeVerifier) VerifyToken(ctx context.Context, bearerToken []byte) (bool, error) {
	if v.err != nil {
		return false, v.err
	}
	return subtle.ConstantTimeCompare(v.token, bearerToken) == 1, nil
}

type fakeStorage struct {
	statusFn    func(ctx context.Context) (storage.StatusResult, error)
	mountFn     func(ctx context.Context, opts storage.MountOptions) (storage.MountResult, error)
	remountROFn func(ctx context.Context) (storage.RemountResult, error)
	unmountFn   func(ctx context.Context) (storage.UnmountResult, error)
	ejectFn     func(ctx context.Context) (storage.EjectResult, error)
}

func (f fakeStorage) Status(ctx context.Context) (storage.StatusResult, error) {
	return f.statusFn(ctx)
}

func (f fakeStorage) Mount(ctx context.Context, opts storage.MountOptions) (storage.MountResult, error) {
	return f.mountFn(ctx, opts)
}

func (f fakeStorage) RemountRO(ctx context.Context) (storage.RemountResult, error) {
	return f.remountROFn(ctx)
}

func (f fakeStorage) Unmount(ctx context.Context) (storage.UnmountResult, error) {
	return f.unmountFn(ctx)
}

func (f fakeStorage) Eject(ctx context.Context) (storage.EjectResult, error) {
	return f.ejectFn(ctx)
}

func newTestServer(v TokenVerifier, svc StorageService, smart SMARTService) *Server {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return New(v, svc, smart, logger)
}

func doReq(t *testing.T, h http.Handler, method, path, auth string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func assertJSONError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, wantStatus, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode error json %q: %v", rec.Body.String(), err)
	}
	if payload["error"] != wantCode {
		t.Fatalf("error code = %q, want %q", payload["error"], wantCode)
	}
}

func TestHealthzUnauthenticated(t *testing.T) {
	t.Parallel()
	srv := newTestServer(fakeVerifier{token: []byte(validTestToken)}, fakeStorage{}, nil)
	rec := doReq(t, srv.Handler(), http.MethodGet, "/healthz", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var body map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !body["ok"] {
		t.Fatalf("unexpected healthz body: %s (err=%v)", rec.Body.String(), err)
	}
}

func TestAuthMiddleware(t *testing.T) {
	t.Parallel()

	svc := fakeStorage{
		statusFn: func(ctx context.Context) (storage.StatusResult, error) {
			return storage.StatusResult{DiskPresent: true, MountTarget: "/srv/cold-mount"}, nil
		},
	}
	srv := newTestServer(fakeVerifier{token: []byte(validTestToken)}, svc, nil)

	for _, hdr := range []string{"", "Basic abc", "Bearer", "Bearer   ", "Bearer bad token", "Bearer wrong-token"} {
		rec := doReq(t, srv.Handler(), http.MethodGet, "/status", hdr, nil)
		assertJSONError(t, rec, http.StatusUnauthorized, "unauthorized")
		if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
			t.Fatalf("header %q: WWW-Authenticate = %q, want Bearer", hdr, got)
		}
	}

	// Config unavailable error must not leak internal secret details.
	const leaked = "SECRET_CONFIG_MATERIAL_XYZ"
	errSrv := newTestServer(fakeVerifier{err: fmt.Errorf("%w: %s", config.ErrConfigClosed, leaked)}, svc, nil)
	rec := doReq(t, errSrv.Handler(), http.MethodGet, "/status", "Bearer "+validTestToken, nil)
	assertJSONError(t, rec, http.StatusInternalServerError, "config_unavailable")
	if strings.Contains(rec.Body.String(), leaked) {
		t.Fatalf("response leaked internal error detail: %s", rec.Body.String())
	}

	// Valid bearer token passes through.
	okRec := doReq(t, srv.Handler(), http.MethodGet, "/status", "Bearer "+validTestToken, nil)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", okRec.Code, okRec.Body.String())
	}
}

func TestEndpointsHappyPathsAndMountBodyValidation(t *testing.T) {
	t.Parallel()

	var lastOpts storage.MountOptions
	svc := fakeStorage{
		statusFn: func(ctx context.Context) (storage.StatusResult, error) {
			return storage.StatusResult{DiskPresent: true, LUKSOpen: true, Mounted: true, MountMode: "rw", MountTarget: "/srv/cold-mount"}, nil
		},
		mountFn: func(ctx context.Context, opts storage.MountOptions) (storage.MountResult, error) {
			lastOpts = opts
			mode := "rw"
			if opts.ReadOnly {
				mode = "ro"
			}
			return storage.MountResult{Status: "mounted", Mode: mode}, nil
		},
		remountROFn: func(ctx context.Context) (storage.RemountResult, error) {
			return storage.RemountResult{Status: "remounted", Mode: "ro"}, nil
		},
		unmountFn: func(ctx context.Context) (storage.UnmountResult, error) {
			return storage.UnmountResult{Status: "unmounted"}, nil
		},
	}

	srv := newTestServer(fakeVerifier{token: []byte(validTestToken)}, svc, nil)
	auth := "Bearer " + validTestToken

	// GET /status
	rec := doReq(t, srv.Handler(), http.MethodGet, "/status", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /status = %d", rec.Code)
	}
	var st storage.StatusResult
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || !st.Mounted || st.MountMode != "rw" {
		t.Fatalf("unexpected /status payload: %s", rec.Body.String())
	}

	// POST /mount with empty body -> read_only=false
	rec = doReq(t, srv.Handler(), http.MethodPost, "/mount", auth, nil)
	if rec.Code != http.StatusOK || lastOpts.ReadOnly {
		t.Fatalf("POST /mount empty body = %d, opts=%+v", rec.Code, lastOpts)
	}

	// POST /mount with {"read_only":true}
	rec = doReq(t, srv.Handler(), http.MethodPost, "/mount", auth, strings.NewReader(`{"read_only":true}`))
	if rec.Code != http.StatusOK || !lastOpts.ReadOnly {
		t.Fatalf("POST /mount read_only=true = %d, opts=%+v", rec.Code, lastOpts)
	}

	// POST /mount invalid JSON, unknown field, trailing data, oversized body
	badBodies := []struct {
		name string
		body string
	}{
		{name: "invalid json", body: `{bad`},
		{name: "unknown field", body: `{"read_only":true,"extra":1}`},
		{name: "trailing token", body: `{"read_only":false} {"read_only":true}`},
		{name: "oversized body", body: `{"read_only":false,` + strings.Repeat(" ", 4200) + `}`},
	}
	for _, tc := range badBodies {
		rec = doReq(t, srv.Handler(), http.MethodPost, "/mount", auth, bytes.NewBufferString(tc.body))
		assertJSONError(t, rec, http.StatusBadRequest, "invalid_request")
	}

	// POST /remount-ro
	rec = doReq(t, srv.Handler(), http.MethodPost, "/remount-ro", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /remount-ro = %d", rec.Code)
	}

	// POST /unmount
	rec = doReq(t, srv.Handler(), http.MethodPost, "/unmount", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /unmount = %d", rec.Code)
	}

	// SMART endpoints return 501 when SMARTService is nil.
	rec = doReq(t, srv.Handler(), http.MethodGet, "/smart", auth, nil)
	assertJSONError(t, rec, http.StatusNotImplemented, "not_implemented")
	rec = doReq(t, srv.Handler(), http.MethodPost, "/smart/test", auth, strings.NewReader(`{"mode":"short"}`))
	assertJSONError(t, rec, http.StatusNotImplemented, "not_implemented")
}

func TestErrorMappingAndRedaction(t *testing.T) {
	t.Parallel()

	const secretDetail = "INTERNAL_STDERR_SECRET_TOKEN_999"
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"operation_in_progress", fmt.Errorf("%w: %s", storage.ErrOperationInProgress, secretDetail), http.StatusConflict, "operation_in_progress"},
		{"target_disk_not_present", storage.ErrTargetDiskNotPresent, http.StatusConflict, "target_disk_not_present"},
		{"not_luks_device", storage.ErrNotLUKSDevice, http.StatusConflict, "not_luks_device"},
		{"mount_target_occupied", storage.ErrMountTargetOccupied, http.StatusConflict, "mount_target_occupied"},
		{"mount_mode_mismatch", storage.ErrMountModeMismatch, http.StatusConflict, "mount_mode_mismatch"},
		{"not_mounted", storage.ErrNotMounted, http.StatusConflict, "not_mounted"},
		{"target_busy", storage.ErrTargetBusy, http.StatusConflict, "target_busy"},
		{"self_test_already_running", storage.ErrSelfTestAlreadyRunning, http.StatusConflict, "self_test_already_running"},
		{"disk_unhealthy", storage.ErrDiskUnhealthy, http.StatusUnprocessableEntity, "disk_unhealthy"},
		{"self_test_failed", storage.ErrSelfTestFailed, http.StatusUnprocessableEntity, "self_test_failed"},
		{"sentinel_missing", storage.ErrSentinelMissing, http.StatusInternalServerError, "sentinel_missing"},
		{"invalid_request", storage.ErrInvalidRequest, http.StatusBadRequest, "invalid_request"},
		{"config_closed", fmt.Errorf("%w: %s", config.ErrConfigClosed, secretDetail), http.StatusInternalServerError, "config_unavailable"},
		{"config_invalid", config.ErrInvalidConfig, http.StatusInternalServerError, "config_unavailable"},
		{"unknown_error", errors.New(secretDetail), http.StatusInternalServerError, "internal_error"},
	}

	auth := "Bearer " + validTestToken
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := fakeStorage{
				unmountFn: func(ctx context.Context) (storage.UnmountResult, error) {
					return storage.UnmountResult{}, tc.err
				},
			}
			srv := newTestServer(fakeVerifier{token: []byte(validTestToken)}, svc, nil)
			rec := doReq(t, srv.Handler(), http.MethodPost, "/unmount", auth, nil)
			assertJSONError(t, rec, tc.wantStatus, tc.wantCode)
			if strings.Contains(rec.Body.String(), secretDetail) {
				t.Fatalf("error response leaked internal detail: %s", rec.Body.String())
			}
		})
	}
}

type fakeSMART struct {
	smartFn func(ctx context.Context) (storage.SMARTReport, error)
	testFn  func(ctx context.Context, req storage.SMARTTestRequest) (storage.SMARTTestResult, error)
}

func (f fakeSMART) SMART(ctx context.Context) (storage.SMARTReport, error) {
	return f.smartFn(ctx)
}

func (f fakeSMART) StartSMARTTest(ctx context.Context, req storage.SMARTTestRequest) (storage.SMARTTestResult, error) {
	return f.testFn(ctx, req)
}

func TestSMARTEndpoints(t *testing.T) {
	t.Parallel()

	auth := "Bearer " + validTestToken

	t.Run("GET /smart status codes and fail_on_unhealthy", func(t *testing.T) {
		unhealthyReport := storage.SMARTReport{Device: "/dev/sda", Passed: false, PendingSectors: 2}
		healthyReport := storage.SMARTReport{Device: "/dev/sda", Passed: true, TemperatureC: 32}

		var current storage.SMARTReport
		srv := newTestServer(fakeVerifier{token: []byte(validTestToken)}, fakeStorage{}, fakeSMART{
			smartFn: func(ctx context.Context) (storage.SMARTReport, error) {
				return current, nil
			},
		})

		// Healthy default -> 200
		current = healthyReport
		rec := doReq(t, srv.Handler(), http.MethodGet, "/smart", auth, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("healthy /smart = %d, want 200", rec.Code)
		}

		// Healthy fail_on_unhealthy=true -> 200
		rec = doReq(t, srv.Handler(), http.MethodGet, "/smart?fail_on_unhealthy=true", auth, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("healthy /smart?fail_on_unhealthy=true = %d, want 200", rec.Code)
		}

		// Unhealthy default -> 200
		current = unhealthyReport
		rec = doReq(t, srv.Handler(), http.MethodGet, "/smart", auth, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("unhealthy /smart default = %d, want 200", rec.Code)
		}

		// Unhealthy fail_on_unhealthy=true -> 422 with full SMARTReport JSON
		rec = doReq(t, srv.Handler(), http.MethodGet, "/smart?fail_on_unhealthy=true", auth, nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("unhealthy /smart?fail_on_unhealthy=true = %d, want 422", rec.Code)
		}
		var decoded storage.SMARTReport
		if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
			t.Fatalf("decode 422 SMARTReport: %v", err)
		}
		if decoded.Passed || decoded.PendingSectors != 2 || decoded.Device != "/dev/sda" {
			t.Fatalf("unexpected 422 SMARTReport payload: %+v", decoded)
		}

		// Invalid boolean query parameter -> 400 invalid_request
		rec = doReq(t, srv.Handler(), http.MethodGet, "/smart?fail_on_unhealthy=maybe", auth, nil)
		assertJSONError(t, rec, http.StatusBadRequest, "invalid_request")
	})

	t.Run("POST /smart/test 202 200 400 409 422", func(t *testing.T) {
		srv := newTestServer(fakeVerifier{token: []byte(validTestToken)}, fakeStorage{}, fakeSMART{
			testFn: func(ctx context.Context, req storage.SMARTTestRequest) (storage.SMARTTestResult, error) {
				switch req.Mode {
				case "short":
					if !req.Wait {
						return storage.SMARTTestResult{Status: "started", Device: "/dev/sda", Mode: "short", EstimatedMinutes: 2}, nil
					}
					return storage.SMARTTestResult{
						Status:   "completed",
						Device:   "/dev/sda",
						Mode:     "short",
						LastTest: &storage.SMARTLastTest{Type: "Short offline", Status: "Completed without error", Passed: true},
					}, nil
				case "long":
					if req.Wait {
						return storage.SMARTTestResult{
							Status:   "failed",
							Device:   "/dev/sda",
							Mode:     "long",
							LastTest: &storage.SMARTLastTest{Type: "Extended offline", Status: "Completed: read failure", Passed: false},
							Error:    "Completed: read failure",
						}, storage.ErrSelfTestFailed
					}
					return storage.SMARTTestResult{}, storage.ErrSelfTestAlreadyRunning
				default:
					return storage.SMARTTestResult{}, storage.ErrInvalidRequest
				}
			},
		})

		// Async -> 202 Accepted
		rec := doReq(t, srv.Handler(), http.MethodPost, "/smart/test", auth, strings.NewReader(`{"mode":"short","wait":false}`))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("async /smart/test = %d, want 202 (%s)", rec.Code, rec.Body.String())
		}
		var asyncRes storage.SMARTTestResult
		if err := json.Unmarshal(rec.Body.Bytes(), &asyncRes); err != nil || asyncRes.Status != "started" {
			t.Fatalf("unexpected 202 body: %s", rec.Body.String())
		}

		// Sync pass -> 200 OK
		rec = doReq(t, srv.Handler(), http.MethodPost, "/smart/test", auth, strings.NewReader(`{"mode":"short","wait":true}`))
		if rec.Code != http.StatusOK {
			t.Fatalf("sync pass /smart/test = %d, want 200 (%s)", rec.Code, rec.Body.String())
		}

		// Sync fail -> 422 with full SMARTTestResult JSON
		rec = doReq(t, srv.Handler(), http.MethodPost, "/smart/test", auth, strings.NewReader(`{"mode":"long","wait":true}`))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("sync fail /smart/test = %d, want 422 (%s)", rec.Code, rec.Body.String())
		}
		var failRes storage.SMARTTestResult
		if err := json.Unmarshal(rec.Body.Bytes(), &failRes); err != nil || failRes.Status != "failed" || failRes.LastTest == nil || failRes.LastTest.Passed {
			t.Fatalf("unexpected 422 body: %s", rec.Body.String())
		}

		// Already running -> 409 Conflict
		rec = doReq(t, srv.Handler(), http.MethodPost, "/smart/test", auth, strings.NewReader(`{"mode":"long","wait":false}`))
		assertJSONError(t, rec, http.StatusConflict, "self_test_already_running")

		// Invalid mode / invalid JSON / unknown field -> 400
		for _, body := range []string{`{"mode":"bad"}`, `{broken`, `{"mode":"short","extra":1}`} {
			rec = doReq(t, srv.Handler(), http.MethodPost, "/smart/test", auth, strings.NewReader(body))
			assertJSONError(t, rec, http.StatusBadRequest, "invalid_request")
		}
	})
}

func TestHTTPAuditLoggingAndRedaction(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	svc := fakeStorage{
		statusFn: func(ctx context.Context) (storage.StatusResult, error) {
			return storage.StatusResult{DiskPresent: true}, nil
		},
		mountFn: func(ctx context.Context, opts storage.MountOptions) (storage.MountResult, error) {
			return storage.MountResult{Status: "mounted", Mode: "ro"}, nil
		},
	}
	srv := New(fakeVerifier{token: []byte(validTestToken)}, svc, nil, logger)

	const wrongToken = "secret-wrong-token-xyz"
	_ = doReq(t, srv.Handler(), http.MethodGet, "/healthz", "", nil)
	_ = doReq(t, srv.Handler(), http.MethodGet, "/status", "Bearer "+validTestToken, nil)
	_ = doReq(t, srv.Handler(), http.MethodPost, "/mount", "Bearer "+validTestToken, strings.NewReader(`{"read_only":true}`))
	_ = doReq(t, srv.Handler(), http.MethodGet, "/status", "Bearer "+wrongToken, nil)

	raw := logBuf.String()
	for _, forbidden := range []string{validTestToken, wrongToken, "Authorization", "Bearer", "read_only", "/healthz"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("audit log unexpectedly contained %q:\n%s", forbidden, raw)
		}
	}

	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 audit log lines (excluding /healthz), got %d:\n%s", len(lines), raw)
	}
	want := []struct {
		method string
		path   string
		status float64
	}{
		{http.MethodGet, "/status", http.StatusOK},
		{http.MethodPost, "/mount", http.StatusOK},
		{http.MethodGet, "/status", http.StatusUnauthorized},
	}
	for i, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		if entry["method"] != want[i].method || entry["path"] != want[i].path || entry["status"] != want[i].status {
			t.Fatalf("line %d = %+v, want %+v", i, entry, want[i])
		}
		if _, ok := entry["duration_ms"]; !ok {
			t.Fatalf("line %d missing duration_ms: %+v", i, entry)
		}
	}
}

func TestEjectEndpoint(t *testing.T) {
	t.Parallel()

	auth := "Bearer " + validTestToken

	t.Run("200 ok", func(t *testing.T) {
		srv := newTestServer(fakeVerifier{token: []byte(validTestToken)}, fakeStorage{
			ejectFn: func(ctx context.Context) (storage.EjectResult, error) {
				return storage.EjectResult{Status: "ejected", Device: "/dev/sdb", StandbyVerified: true}, nil
			},
		}, nil)
		rec := doReq(t, srv.Handler(), http.MethodPost, "/eject", auth, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /eject = %d, want 200 (%s)", rec.Code, rec.Body.String())
		}
		var res storage.EjectResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode EjectResult: %v", err)
		}
		if res.Status != "ejected" || res.Device != "/dev/sdb" || !res.StandbyVerified {
			t.Fatalf("unexpected EjectResult: %+v", res)
		}
	})

	t.Run("401 unauthorized", func(t *testing.T) {
		srv := newTestServer(fakeVerifier{token: []byte(validTestToken)}, fakeStorage{}, nil)
		rec := doReq(t, srv.Handler(), http.MethodPost, "/eject", "", nil)
		assertJSONError(t, rec, http.StatusUnauthorized, "unauthorized")
	})

	t.Run("409 conflict mappings", func(t *testing.T) {
		for _, tc := range []struct {
			err  error
			code string
		}{
			{storage.ErrTargetBusy, "target_busy"},
			{storage.ErrTargetDiskNotPresent, "target_disk_not_present"},
			{storage.ErrOperationInProgress, "operation_in_progress"},
		} {
			srv := newTestServer(fakeVerifier{token: []byte(validTestToken)}, fakeStorage{
				ejectFn: func(ctx context.Context) (storage.EjectResult, error) {
					return storage.EjectResult{}, tc.err
				},
			}, nil)
			rec := doReq(t, srv.Handler(), http.MethodPost, "/eject", auth, nil)
			assertJSONError(t, rec, http.StatusConflict, tc.code)
		}
	})
}
