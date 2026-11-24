package scripts

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/sirupsen/logrus"
)

const (
	sudoersFile     = "/etc/sudoers-p0"
	sudoersMain     = "/etc/sudoers"
	sudoersIncludes = "#include sudoers-p0"
)

func (n Node) ProvisionSudo(req ProvisioningRequest, logger *logrus.Logger) ProvisioningResult {
	logger.WithFields(logrus.Fields{
		"username":   req.UserName,
		"action":     req.Action,
		"request_id": req.RequestID,
		"sudo":       req.Sudo,
		"run_as":     req.RunAsUser,
	}).Info("⚡ Provisioning sudo access")

	if !req.Sudo && req.RunAsUser == "" && req.Action == "grant" {
		return ProvisioningResult{
			Success: true,
			Message: "Sudo access not requested, skipping sudo provisioning",
		}
	}
	if !isValidUsername(req.UserName) {
		return failure("invalid username format: must match ^[a-z][-a-z0-9_]*$")
	}
	if err := validateRequestID(req.RequestID); err != nil {
		return failure(err.Error())
	}

	switch req.Action {
	case "grant":
		// Full sudo already covers switching to any user. Otherwise the rule
		// allows switching only to the run-as user, with no -g.
		if req.RunAsUser != "" {
			if err := n.checkRunAsUser(req.RunAsUser); err != nil {
				return failure(err.Error())
			}
		}
		runAs := "ALL"
		if !req.Sudo {
			runAs = req.RunAsUser
		}
		rule := fmt.Sprintf("%s ALL=(%s) NOPASSWD: ALL", req.UserName, runAs)
		if err := n.grantSudo(req.RequestID, rule); err != nil {
			return failure(err.Error())
		}
		return ProvisioningResult{
			Success: true,
			Message: fmt.Sprintf("Sudo access granted successfully for rule: %s", rule),
		}
	case "revoke":
		if err := n.revokeSudo(req.RequestID); err != nil {
			return failure(err.Error())
		}
		return ProvisioningResult{
			Success: true,
			Message: fmt.Sprintf("Sudo access revoked successfully for RequestID: %s", req.RequestID),
		}
	default:
		return failure("invalid action: must be 'grant' or 'revoke'")
	}
}

func (n Node) grantSudo(requestID, rule string) error {
	content, err := n.readRootFile(sudoersFile)
	if err != nil {
		return err
	}
	updated := removeRequestEntry(content, requestID) + requestComment(requestID) + "\n" + rule + "\n"
	if updated != content {
		if err := n.writeRootFile(sudoersFile, updated, 0o440); err != nil {
			return err
		}
	}

	main, err := n.readRootFile(sudoersMain)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(main, "\n") {
		if strings.TrimSpace(line) == sudoersIncludes {
			return nil
		}
	}
	if main != "" && !strings.HasSuffix(main, "\n") {
		main += "\n"
	}
	return n.writeRootFile(sudoersMain, main+sudoersIncludes+"\n", 0o440)
}

func (n Node) revokeSudo(requestID string) error {
	content, err := n.readRootFile(sudoersFile)
	if err != nil {
		return err
	}
	updated := removeRequestEntry(content, requestID)
	if updated == content {
		return nil
	}
	return n.writeRootFile(sudoersFile, updated, 0o440)
}

// removeRequestEntry removes a request's comment line and the one line after
// it. Nothing else in the file is touched.
func removeRequestEntry(content, requestID string) string {
	if content == "" {
		return ""
	}
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	comment := requestComment(requestID)
	kept := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		if lines[i] == comment {
			i++
			continue
		}
		kept = append(kept, lines[i])
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, "\n") + "\n"
}

// readRootFile reads a root-owned file. A missing file reads as empty.
func (n Node) readRootFile(p string) (string, error) {
	b, err := os.ReadFile(n.path(p))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("failed to read %s: %w", p, err)
	}
	return string(b), nil
}

// writeRootFile replaces a root-owned file through a temporary file.
func (n Node) writeRootFile(p, content string, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(n.path(p)), "."+filepath.Base(p)+".p0-agent-*")
	if err != nil {
		return fmt.Errorf("failed to write %s: %w", p, err)
	}
	// After the rename the temporary file is gone, so this only cleans up
	// after a failure.
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write %s: %w", p, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to write %s: %w", p, err)
	}
	if err := os.Chmod(tmp.Name(), perm); err != nil {
		return fmt.Errorf("failed to set permissions on %s: %w", p, err)
	}
	if err := os.Rename(tmp.Name(), n.path(p)); err != nil {
		return fmt.Errorf("failed to replace %s: %w", p, err)
	}
	return nil
}
