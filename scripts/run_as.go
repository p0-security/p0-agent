package scripts

import (
	"fmt"
	"regexp"
)

// runAsUserPattern is the account name useradd accepts by default, minus the
// trailing `$` of machine accounts. It has no character that needs quoting in
// a key file option or a shell command, and can't start with `-`.
var runAsUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func validateRunAsUser(name string) error {
	if !runAsUserPattern.MatchString(name) {
		return fmt.Errorf("invalid run-as user %q: must match %s", name, runAsUserPattern)
	}
	return nil
}

// checkRunAsUser validates a run-as user name and checks the account exists.
// The agent never writes into the run-as account, it only looks it up.
func (n Node) checkRunAsUser(name string) error {
	if err := validateRunAsUser(name); err != nil {
		return err
	}
	if _, err := n.LookupUser(name); err != nil {
		return fmt.Errorf("run-as user %s not found: %w", name, err)
	}
	return nil
}

// runAsCommand is the forced command on a run-as grant line. sshd runs it for
// every login with the request's certificate.
func runAsCommand(name string) string {
	return "sudo -iu " + name
}
