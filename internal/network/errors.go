package network

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
)

// RequestError is a typed API/validation error for the network module. Export
// it so the actions module can map ValidateACLRequest/ResolveACLPolicy errors
// onto its own HTTP responses.
type RequestError struct {
	Status  int
	Code    string
	Message string
}

func (e *RequestError) Error() string { return e.Message }

func newRequestError(status int, code, message string) *RequestError {
	return &RequestError{Status: status, Code: code, Message: message}
}

func validationErrorf(format string, args ...any) *RequestError {
	return &RequestError{Status: http.StatusUnprocessableEntity, Code: "validation_failed", Message: fmt.Sprintf(format, args...)}
}

func conflictErrorf(code, format string, args ...any) *RequestError {
	return &RequestError{Status: http.StatusConflict, Code: code, Message: fmt.Sprintf(format, args...)}
}

func notFoundErrorf(format string, args ...any) *RequestError {
	return &RequestError{Status: http.StatusNotFound, Code: "not_found", Message: fmt.Sprintf(format, args...)}
}

func apiWriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	api.WriteError(w, r, status, code, message)
}

func writeNetError(w http.ResponseWriter, r *http.Request, log interface {
	Error(msg string, args ...any)
}, err error, fallback string) {
	var re *RequestError
	if errors.As(err, &re) {
		status := re.Status
		if status == 0 {
			status = http.StatusUnprocessableEntity
		}
		code := re.Code
		if code == "" {
			code = "validation_failed"
		}
		apiWriteError(w, r, status, code, re.Message)
		return
	}
	if errors.Is(err, pgx.ErrNoRows) {
		apiWriteError(w, r, http.StatusNotFound, "not_found", "记录不存在")
		return
	}
	if log != nil {
		log.Error("network request failed", "error", err, "path", r.URL.Path)
	}
	apiWriteError(w, r, http.StatusInternalServerError, "internal_error", fallback)
}
