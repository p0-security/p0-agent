package scripts

import (
	"errors"
	"fmt"
	"os/user"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

func (n Node) ProvisionSession(req ProvisioningRequest, logger *logrus.Logger) ProvisioningResult {
	logger.WithFields(logrus.Fields{
		"username":   req.UserName,
		"action":     req.Action,
		"request_id": req.RequestID,
	}).Info("🔌 Provisioning SSH session")

	if !isValidUsername(req.UserName) {
		return failure("invalid username format: must match ^[a-z][-a-z0-9_]*$")
	}

	if req.Action != "revoke" {
		return failure("ProvisionSession only supports 'revoke' action to terminate SSH connections")
	}

	return n.killUserSessions(req.UserName, logger)
}

// killUserSessions ends every process the user runs. It fails when any are
// still running afterwards.
func (n Node) killUserSessions(username string, logger *logrus.Logger) ProvisioningResult {
	logger.WithField("username", username).Info("🔍 Terminating all user sessions and processes")

	u, err := n.LookupUser(username)
	if err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return ProvisioningResult{
				Success: true,
				Message: fmt.Sprintf("user %s does not exist, no sessions to end", username),
			}
		}
		return failure(fmt.Sprintf("failed to look up user %s: %v", username, err))
	}

	// On systemd nodes this ends the user's sessions and services in one go.
	// Nodes without systemd fall through to the signals below.
	if _, err := n.Run(nil, "systemctl", "kill", fmt.Sprintf("user-%s.slice", username)); err != nil {
		logger.WithError(err).Debug("Failed to kill user slice, falling back to process-level termination")
	}

	pids, err := n.userProcesses(u)
	if err != nil {
		return failure(err.Error())
	}
	if len(pids) == 0 {
		return ProvisioningResult{
			Success: true,
			Message: fmt.Sprintf("No active processes found for user %s", username),
		}
	}

	logger.WithFields(logrus.Fields{
		"username":  username,
		"pid_count": len(pids),
		"pids":      strings.Join(pids, ","),
	}).Info("🎯 Found user processes to terminate")

	if _, err := n.Run(nil, "pkill", "-TERM", "-u", u.Uid); err != nil {
		logger.WithError(err).Debug("SIGTERM failed, trying SIGKILL")
	} else {
		time.Sleep(n.GracePeriod)
	}
	if _, err := n.Run(nil, "pkill", "-KILL", "-u", u.Uid); err != nil {
		logger.WithError(err).Debug("SIGKILL failed, processes may have already terminated")
	}

	remaining, err := n.userProcesses(u)
	if err != nil {
		return failure(err.Error())
	}
	if len(remaining) > 0 {
		return failure(fmt.Sprintf("%d processes of user %s are still running: %s", len(remaining), username, strings.Join(remaining, ",")))
	}

	return ProvisioningResult{
		Success: true,
		Message: fmt.Sprintf("Successfully terminated %d processes for user %s", len(pids), username),
	}
}

func (n Node) userProcesses(u *user.User) ([]string, error) {
	out, err := n.Run(nil, "pgrep", "-u", u.Uid)
	if exitCode(err) == 1 {
		// pgrep exits 1 when nothing matches.
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to list processes of user %s: %w", u.Username, err)
	}
	return strings.Fields(string(out)), nil
}
