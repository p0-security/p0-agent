package scripts

import (
	"errors"
	"fmt"
	"os/user"
	"strings"

	"github.com/sirupsen/logrus"
)

// ProvisionCAKeys trusts the P0 CA for one request in the user's key files,
// or removes that trust and expires the account.
func (n Node) ProvisionCAKeys(req ProvisioningRequest, logger *logrus.Logger) ProvisioningResult {
	logger.WithFields(logrus.Fields{
		"username":   req.UserName,
		"action":     req.Action,
		"request_id": req.RequestID,
		"has_ca_key": req.CAPublicKey != "" && req.CAPublicKey != "N/A",
		"run_as":     req.RunAsUser,
	}).Info("🔐 Provisioning CA keys")

	if !isValidUsername(req.UserName) {
		return failure("invalid username format: must match ^[a-z][-a-z0-9_]*$")
	}
	if err := validateRequestID(req.RequestID); err != nil {
		return failure(err.Error())
	}

	switch req.Action {
	case "grant":
		return n.grantCAKey(req, logger)
	case "revoke":
		return n.revokeCAKey(req, logger)
	default:
		return failure("invalid action: must be 'grant' or 'revoke'")
	}
}

func (n Node) grantCAKey(req ProvisioningRequest, logger *logrus.Logger) ProvisioningResult {
	if err := validateCAKeyLine(req.CAPublicKey); err != nil {
		return failure(err.Error())
	}
	if req.RunAsUser != "" {
		if err := n.checkRunAsUser(req.RunAsUser); err != nil {
			return failure(err.Error())
		}
	}

	u, err := n.LookupUser(req.UserName)
	if err != nil {
		return failure(fmt.Sprintf("user %s not found: %v", req.UserName, err))
	}

	add := p0Entry{requestID: req.RequestID, caKey: req.CAPublicKey, runAsUser: req.RunAsUser}
	keep := func(e p0Entry) bool {
		return e.requestID != req.RequestID && sameKey(e.caKey, req.CAPublicKey)
	}
	files, err := n.rewriteKeyFiles(u, keep, &add)
	if err != nil {
		return failure(err.Error())
	}

	if _, err := n.Run(nil, "chage", "-E", "-1", u.Username); err != nil {
		return failure(fmt.Sprintf("failed to clear the account expiry of %s: %v", u.Username, err))
	}

	logger.WithFields(logrus.Fields{
		"username":   u.Username,
		"request_id": req.RequestID,
		"rewritten":  files,
	}).Info("CA key granted")
	return ProvisioningResult{
		Success: true,
		Message: fmt.Sprintf("CA public key trusted for request %s", req.RequestID),
	}
}

// revokeCAKey expires the account first, so the user can't log in even when a
// key file can't be cleaned. Any failure fails the revoke.
func (n Node) revokeCAKey(req ProvisioningRequest, logger *logrus.Logger) ProvisioningResult {
	u, err := n.LookupUser(req.UserName)
	if err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return ProvisioningResult{
				Success: true,
				Message: fmt.Sprintf("user %s does not exist, nothing to revoke", req.UserName),
			}
		}
		return failure(fmt.Sprintf("failed to look up user %s: %v", req.UserName, err))
	}

	var errs []error
	if _, err := n.Run(nil, "chage", "-E", "0", u.Username); err != nil {
		errs = append(errs, fmt.Errorf("failed to expire the account %s: %w", u.Username, err))
	}

	keep := func(e p0Entry) bool { return e.requestID != req.RequestID }
	files, err := n.rewriteKeyFiles(u, keep, nil)
	if err != nil {
		errs = append(errs, err)
	}

	if err := errors.Join(errs...); err != nil {
		return failure(err.Error())
	}

	logger.WithFields(logrus.Fields{
		"username":   u.Username,
		"request_id": req.RequestID,
		"rewritten":  files,
	}).Info("CA key revoked and account expired")
	return ProvisioningResult{
		Success: true,
		Message: fmt.Sprintf("CA public key removed for request %s and account %s expired", req.RequestID, u.Username),
	}
}

// ValidateCAPublicKey validates that a CA public key is properly formatted.
func ValidateCAPublicKey(caPublicKey string) error {
	if caPublicKey == "" {
		return fmt.Errorf("CA public key cannot be empty")
	}

	// Basic validation - should start with key type
	validPrefixes := []string{"ssh-rsa", "ssh-ed25519", "ecdsa-sha2-", "ssh-dss"}
	for _, prefix := range validPrefixes {
		if strings.HasPrefix(caPublicKey, prefix) && len(caPublicKey) > len(prefix) {
			return nil
		}
	}

	return fmt.Errorf("CA public key does not appear to be a valid SSH public key")
}

func failure(message string) ProvisioningResult {
	return ProvisioningResult{Success: false, Error: message}
}
