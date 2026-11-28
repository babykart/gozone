package errors

import (
	"errors"
	"net/http"
	"testing"
)

func TestAppError_Error(t *testing.T) {
	err := &AppError{Code: http.StatusNotFound, Name: "NOT_FOUND", Message: "zone not found"}
	if err.Error() != "zone not found" {
		t.Errorf("expected 'zone not found', got %q", err.Error())
	}
}

func TestUnwrap_NilCause(t *testing.T) {
	err := &AppError{Code: http.StatusNotFound, Name: "NOT_FOUND", Message: "zone not found"}
	if err.Unwrap() != nil {
		t.Errorf("expected nil cause, got %v", err.Unwrap())
	}
}

func TestAs_TargetsAppError(t *testing.T) {
	cause := errors.New("root cause")
	wrapped := &AppError{Code: http.StatusConflict, Name: "CONFLICT", Message: "conflict", Cause: cause}

	if !errors.Is(wrapped, cause) {
		t.Error("expected errors.Is to find the underlying cause through Unwrap")
	}

	var appErr *AppError
	if !errors.As(wrapped, &appErr) {
		t.Fatal("expected errors.As to match *AppError")
	}
	if appErr.Name != "CONFLICT" {
		t.Errorf("expected CONFLICT, got %s", appErr.Name)
	}
}

func TestInternal(t *testing.T) {
	err := Internal("db error")
	if err.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", err.Code)
	}
	if err.Name != "INTERNAL_ERROR" {
		t.Errorf("expected INTERNAL_ERROR, got %s", err.Name)
	}
}

func TestInternal_DefaultMessage(t *testing.T) {
	err := Internal("")
	if err.Message != "internal server error" {
		t.Errorf("expected default message, got %q", err.Message)
	}
}
