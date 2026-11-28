// Package errors defines custom error types with HTTP status codes for
// consistent error handling across the GoZone application.
//
// Import this package with an alias (e.g. "apperrors") to avoid shadowing the
// standard library errors package.
package errors

import (
	"net/http"
)

// AppError is a custom error that carries an HTTP status code and an optional
// underlying cause. It implements the standard error wrapping interface so it
// works with errors.Is and errors.As.
type AppError struct {
	Code    int    `json:"code"`
	Name    string `json:"error"`
	Message string `json:"message"`
	Cause   error  `json:"-"`
}

// Error returns the error message.
func (e *AppError) Error() string {
	return e.Message
}

// Unwrap returns the underlying cause, if any. This makes AppError compatible
// with errors.Is and errors.As.
func (e *AppError) Unwrap() error {
	return e.Cause
}

// Internal creates a 500 Internal Server Error.
func Internal(message string) *AppError {
	if message == "" {
		message = "internal server error"
	}
	return &AppError{Code: http.StatusInternalServerError, Name: "INTERNAL_ERROR", Message: message}
}
