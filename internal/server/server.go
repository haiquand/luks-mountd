package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/haiquand/luks-mountd/internal/config"
	"github.com/haiquand/luks-mountd/internal/storage"
)

const maxMountBodyBytes = 4096

// TokenVerifier verifies a bearer token against the configured helper_token digest.
// *config.Loader implements this interface.
type TokenVerifier interface {
	VerifyToken(ctx context.Context, bearerToken []byte) (bool, error)
}

// StorageService exposes the storage operations served over HTTP.
// *storage.Manager implements this interface.
type StorageService interface {
	Status(ctx context.Context) (storage.StatusResult, error)
	Mount(ctx context.Context, opts storage.MountOptions) (storage.MountResult, error)
	RemountRO(ctx context.Context) (storage.RemountResult, error)
	Unmount(ctx context.Context) (storage.UnmountResult, error)
	Eject(ctx context.Context) (storage.EjectResult, error)
}

// SMARTService is reserved for M2 SMART health and self-test endpoints.
type SMARTService interface {
	SMART(ctx context.Context) (storage.SMARTReport, error)
	StartSMARTTest(ctx context.Context, req storage.SMARTTestRequest) (storage.SMARTTestResult, error)
}

// Server serves the luks-mountd HTTP API.
type Server struct {
	tokens  TokenVerifier
	storage StorageService
	smart   SMARTService
	logger  *slog.Logger
	mux     *http.ServeMux
}

// New constructs a Server with method-based stdlib routing.
// smart may be nil; when nil, /smart and /smart/test respond with 501.
func New(tokens TokenVerifier, svc StorageService, smart SMARTService, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		tokens:  tokens,
		storage: svc,
		smart:   smart,
		logger:  logger,
		mux:     http.NewServeMux(),
	}
	s.routes()
	return s
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.Handle("GET /status", s.withAudit(s.requireAuth(http.HandlerFunc(s.handleStatus))))
	s.mux.Handle("POST /mount", s.withAudit(s.requireAuth(http.HandlerFunc(s.handleMount))))
	s.mux.Handle("POST /remount-ro", s.withAudit(s.requireAuth(http.HandlerFunc(s.handleRemountRO))))
	s.mux.Handle("POST /unmount", s.withAudit(s.requireAuth(http.HandlerFunc(s.handleUnmount))))
	s.mux.Handle("POST /eject", s.withAudit(s.requireAuth(http.HandlerFunc(s.handleEject))))
	s.mux.Handle("GET /smart", s.withAudit(s.requireAuth(http.HandlerFunc(s.handleSMART))))
	s.mux.Handle("POST /smart/test", s.withAudit(s.requireAuth(http.HandlerFunc(s.handleSMARTTest))))
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status = code
		r.wrote = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wrote {
		r.status = http.StatusOK
		r.wrote = true
	}
	return r.ResponseWriter.Write(p)
}

// Unwrap preserves access to http.ResponseController features (e.g. SetWriteDeadline).
func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (s *Server) withAudit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := extractBearerToken(r.Header.Get("Authorization"))
		if !ok {
			writeUnauthorized(w)
			return
		}
		defer clear(token)

		if s.tokens == nil {
			writeError(w, http.StatusInternalServerError, "config_unavailable")
			return
		}

		valid, err := s.tokens.VerifyToken(r.Context(), token)
		if err != nil {
			s.logger.Error("token verification failed", "method", r.Method, "path", r.URL.Path)
			writeError(w, http.StatusInternalServerError, "config_unavailable")
			return
		}
		if !valid {
			writeUnauthorized(w)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func extractBearerToken(header string) ([]byte, bool) {
	if header == "" {
		return nil, false
	}
	scheme, rest, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, false
	}
	tok := strings.TrimSpace(rest)
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return nil, false
	}
	return []byte(tok), true
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	res, err := s.storage.Status(r.Context())
	if err != nil {
		s.handleOpError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleMount(w http.ResponseWriter, r *http.Request) {
	opts, err := decodeMountOptions(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	res, err := s.storage.Mount(r.Context(), opts)
	if err != nil {
		s.handleOpError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func decodeMountOptions(w http.ResponseWriter, r *http.Request) (storage.MountOptions, error) {
	if r.Body == nil {
		return storage.MountOptions{}, nil
	}
	defer r.Body.Close()

	limited := http.MaxBytesReader(w, r.Body, maxMountBodyBytes)
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()

	var opts storage.MountOptions
	if err := dec.Decode(&opts); err != nil {
		if errors.Is(err, io.EOF) {
			return storage.MountOptions{}, nil
		}
		return storage.MountOptions{}, storage.ErrInvalidRequest
	}
	// Reject trailing tokens or multiple JSON documents.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return storage.MountOptions{}, storage.ErrInvalidRequest
	}
	return opts, nil
}

func (s *Server) handleRemountRO(w http.ResponseWriter, r *http.Request) {
	res, err := s.storage.RemountRO(r.Context())
	if err != nil {
		s.handleOpError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUnmount(w http.ResponseWriter, r *http.Request) {
	res, err := s.storage.Unmount(r.Context())
	if err != nil {
		s.handleOpError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleEject(w http.ResponseWriter, r *http.Request) {
	res, err := s.storage.Eject(r.Context())
	if err != nil {
		s.handleOpError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSMART(w http.ResponseWriter, r *http.Request) {
	if s.smart == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented")
		return
	}
	failOnUnhealthy := false
	if raw := strings.TrimSpace(r.URL.Query().Get("fail_on_unhealthy")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		failOnUnhealthy = v
	}

	res, err := s.smart.SMART(r.Context())
	if err != nil {
		s.handleOpError(w, r, err)
		return
	}
	if failOnUnhealthy && !res.Passed {
		writeJSON(w, http.StatusUnprocessableEntity, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSMARTTest(w http.ResponseWriter, r *http.Request) {
	if s.smart == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented")
		return
	}
	defer r.Body.Close()
	limited := http.MaxBytesReader(w, r.Body, maxMountBodyBytes)
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()

	var req storage.SMARTTestRequest
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	if req.Wait {
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Time{})
	}

	res, err := s.smart.StartSMARTTest(r.Context(), req)
	if err != nil {
		if errors.Is(err, storage.ErrSelfTestFailed) {
			writeJSON(w, http.StatusUnprocessableEntity, res)
			return
		}
		s.handleOpError(w, r, err)
		return
	}
	if !req.Wait {
		writeJSON(w, http.StatusAccepted, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOpError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := mapError(err)
	if status >= http.StatusInternalServerError {
		// Log sanitized operational error reason (storage/config errors never contain secrets).
		s.logger.Error("request failed", "method", r.Method, "path", r.URL.Path, "status", status, "code", code, "reason", err.Error())
	}
	writeError(w, status, code)
}

func mapError(err error) (int, string) {
	switch {
	case errors.Is(err, storage.ErrOperationInProgress):
		return http.StatusConflict, "operation_in_progress"
	case errors.Is(err, storage.ErrTargetDiskNotPresent):
		return http.StatusConflict, "target_disk_not_present"
	case errors.Is(err, storage.ErrNotLUKSDevice):
		return http.StatusConflict, "not_luks_device"
	case errors.Is(err, storage.ErrMountTargetOccupied):
		return http.StatusConflict, "mount_target_occupied"
	case errors.Is(err, storage.ErrMountModeMismatch):
		return http.StatusConflict, "mount_mode_mismatch"
	case errors.Is(err, storage.ErrNotMounted):
		return http.StatusConflict, "not_mounted"
	case errors.Is(err, storage.ErrTargetBusy):
		return http.StatusConflict, "target_busy"
	case errors.Is(err, storage.ErrSelfTestAlreadyRunning):
		return http.StatusConflict, "self_test_already_running"
	case errors.Is(err, storage.ErrDiskUnhealthy):
		return http.StatusUnprocessableEntity, "disk_unhealthy"
	case errors.Is(err, storage.ErrSelfTestFailed):
		return http.StatusUnprocessableEntity, "self_test_failed"
	case errors.Is(err, storage.ErrSentinelMissing):
		return http.StatusInternalServerError, "sentinel_missing"
	case errors.Is(err, storage.ErrInvalidRequest):
		return http.StatusBadRequest, "invalid_request"
	case isConfigError(err):
		return http.StatusInternalServerError, "config_unavailable"
	default:
		return http.StatusInternalServerError, "internal_error"
	}
}

func isConfigError(err error) bool {
	return errors.Is(err, config.ErrInvalidConfig) ||
		errors.Is(err, config.ErrConfigClosed)
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeError(w, http.StatusUnauthorized, "unauthorized")
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
