package main

import (
	"net/http"

	"router-backend/internal/errcode"
)

// Error codes for user-facing errors (re-exported from internal/errcode).
const (
	ErrAuthInvalidCredentials = errcode.ErrAuthInvalidCredentials
	ErrAuthTokenInvalid       = errcode.ErrAuthTokenInvalid
	ErrAuthTokenExpired       = errcode.ErrAuthTokenExpired
	ErrAuthRateLimited        = errcode.ErrAuthRateLimited

	ErrFirewallAddFailed    = errcode.ErrFirewallAddFailed
	ErrFirewallDeleteFailed = errcode.ErrFirewallDeleteFailed
	ErrFirewallInvalidRule  = errcode.ErrFirewallInvalidRule
	ErrFirewallListFailed   = errcode.ErrFirewallListFailed

	ErrInterfaceNotFound     = errcode.ErrInterfaceNotFound
	ErrInterfaceCreateFailed = errcode.ErrInterfaceCreateFailed
	ErrInterfaceDeleteFailed = errcode.ErrInterfaceDeleteFailed
	ErrInterfaceConfigFailed = errcode.ErrInterfaceConfigFailed

	ErrNetworkInvalidIP        = errcode.ErrNetworkInvalidIP
	ErrNetworkPortInvalid      = errcode.ErrNetworkPortInvalid
	ErrNetworkRuleAddFailed    = errcode.ErrNetworkRuleAddFailed
	ErrNetworkRuleDeleteFailed = errcode.ErrNetworkRuleDeleteFailed

	ErrDHCPConfigFailed = errcode.ErrDHCPConfigFailed
	ErrDHCPInvalidRange = errcode.ErrDHCPInvalidRange
	ErrDHCPSaveFailed   = errcode.ErrDHCPSaveFailed

	ErrSystemConfigLoad     = errcode.ErrSystemConfigLoad
	ErrSystemConfigSave     = errcode.ErrSystemConfigSave
	ErrSystemBackupFailed   = errcode.ErrSystemBackupFailed
	ErrSystemRestoreFailed  = errcode.ErrSystemRestoreFailed
	ErrSystemServiceControl = errcode.ErrSystemServiceControl

	ErrVPNConfigInvalid = errcode.ErrVPNConfigInvalid
	ErrVPNControlFailed = errcode.ErrVPNControlFailed
	ErrVPNCreateFailed  = errcode.ErrVPNCreateFailed

	ErrGenericInvalidRequest = errcode.ErrGenericInvalidRequest
	ErrGenericInternalError  = errcode.ErrGenericInternalError
	ErrGenericNotFound       = errcode.ErrGenericNotFound
	ErrGenericForbidden      = errcode.ErrGenericForbidden
)

// SanitizedError is an alias for errcode.SanitizedError.
type SanitizedError = errcode.SanitizedError

func newSanitizedError(code, userMessage string) SanitizedError {
	return errcode.New(code, userMessage)
}

func respondWithError(w http.ResponseWriter, code string, userMessage string, httpStatus int, internalError error) {
	errcode.Respond(w, code, userMessage, httpStatus, internalError)
}

func respondAuthError(w http.ResponseWriter, message string, internalErr error) {
	respondWithError(w, ErrAuthInvalidCredentials, message, http.StatusUnauthorized, internalErr)
}

func respondFirewallError(w http.ResponseWriter, code, message string, internalErr error) {
	respondWithError(w, code, message, http.StatusInternalServerError, internalErr)
}

func respondNetworkError(w http.ResponseWriter, code, message string, internalErr error) {
	respondWithError(w, code, message, http.StatusBadRequest, internalErr)
}

func respondSystemError(w http.ResponseWriter, code, message string, internalErr error) {
	respondWithError(w, code, message, http.StatusInternalServerError, internalErr)
}

func respondInvalidRequest(w http.ResponseWriter, message string) {
	respondWithError(w, ErrGenericInvalidRequest, message, http.StatusBadRequest, nil)
}
