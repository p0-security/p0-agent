package scripts

import (
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/sirupsen/logrus"
)

func isValidUsername(username string) bool {
	pattern := `^[a-z][-a-z0-9_]*$`
	matched, _ := regexp.MatchString(pattern, username)
	return matched
}

// ExecuteScript runs a provisioning command on this machine.
func ExecuteScript(command string, data interface{}, dryRun bool, logger *logrus.Logger) ProvisioningResult {
	dataBytes, err := json.Marshal(data)
	if err != nil {
		logger.WithError(err).Error("Failed to marshal script data")
		return ProvisioningResult{
			Success: false,
			Error:   fmt.Sprintf("failed to marshal script data: %v", err),
		}
	}

	var req ProvisioningRequest
	if err := json.Unmarshal(dataBytes, &req); err != nil {
		logger.WithError(err).Error("Failed to unmarshal script data to ProvisioningRequest")
		return ProvisioningResult{
			Success: false,
			Error:   fmt.Sprintf("failed to unmarshal ProvisioningRequest: %v", err),
		}
	}

	logger.WithFields(logrus.Fields{
		"command":    command,
		"username":   req.UserName,
		"action":     req.Action,
		"request_id": req.RequestID,
		"sudo":       req.Sudo,
		"has_ca_key": req.CAPublicKey != "" && req.CAPublicKey != "N/A",
		"dry_run":    dryRun,
	}).Info("🚀 Executing provisioning script")

	if dryRun {
		logger.WithFields(logrus.Fields{
			"command":  command,
			"username": req.UserName,
			"action":   req.Action,
		}).Info("🔍 DRY-RUN: Would execute provisioning script (no actual changes made)")

		return ProvisioningResult{
			Success: true,
			Message: fmt.Sprintf("DRY-RUN: Would execute %s for user %s", command, req.UserName),
		}
	}

	return SystemNode().Execute(command, req, logger)
}

// Execute runs one provisioning command on the node.
func (n Node) Execute(command string, req ProvisioningRequest, logger *logrus.Logger) ProvisioningResult {
	switch Command(command) {
	case CommandProvisionUser:
		return n.ProvisionUser(req, logger)
	case CommandProvisionCAKeys:
		return n.ProvisionCAKeys(req, logger)
	case CommandProvisionSudo:
		return n.ProvisionSudo(req, logger)
	case CommandProvisionSession:
		return n.ProvisionSession(req, logger)
	default:
		logger.WithField("command", command).Error("Unknown provisioning command")
		return ProvisioningResult{
			Success: false,
			Error:   fmt.Sprintf("unknown command: %s", command),
		}
	}
}
