package scripts

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// Node is everything provisioning touches on the machine. On a real node Root
// is "/" and commands run for real. Tests root it in a temporary directory and
// answer the commands themselves.
type Node struct {
	// Root prefixes every path the agent reads or writes as root.
	Root string
	// LookupUser finds a local account by name.
	LookupUser func(name string) (*user.User, error)
	// Run runs a command as root and returns its standard output.
	Run func(stdin io.Reader, name string, args ...string) ([]byte, error)
	// RunAs runs a command with the user's own uid and groups and returns its
	// standard output. Files in a user's home are only ever touched this way.
	RunAs func(u *user.User, stdin io.Reader, name string, args ...string) ([]byte, error)
	// GracePeriod is how long processes get between SIGTERM and SIGKILL.
	GracePeriod time.Duration
}

// SystemNode is the machine the agent runs on. The agent runs as root.
func SystemNode() Node {
	return Node{
		Root:        "/",
		LookupUser:  user.Lookup,
		Run:         runAsRoot,
		RunAs:       runAsUser,
		GracePeriod: 2 * time.Second,
	}
}

func (n Node) path(p string) string {
	return filepath.Join(n.Root, p)
}

func runAsRoot(stdin io.Reader, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(resolveCommand(name), args...)
	cmd.Stdin = stdin
	return output(cmd)
}

func runAsUser(u *user.User, stdin io.Reader, name string, args ...string) ([]byte, error) {
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid uid %q for %s", u.Uid, u.Username)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid gid %q for %s", u.Gid, u.Username)
	}
	groups := []uint32{}
	if ids, err := u.GroupIds(); err == nil {
		for _, id := range ids {
			if g, err := strconv.ParseUint(id, 10, 32); err == nil {
				groups = append(groups, uint32(g))
			}
		}
	}

	cmd := exec.Command(resolveCommand(name), args...)
	cmd.Stdin = stdin
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=" + u.HomeDir, "USER=" + u.Username, "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups},
	}
	return output(cmd)
}

// resolveCommand finds a command in PATH, falling back to the sbin
// directories, which a service's PATH sometimes lacks.
func resolveCommand(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return name
}

func output(cmd *exec.Cmd) ([]byte, error) {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil && stderr.Len() > 0 {
		return out, &commandError{err: err, stderr: bytes.TrimSpace(stderr.Bytes())}
	}
	return out, err
}

// commandError keeps a failed command's stderr and its exit code.
type commandError struct {
	err    error
	stderr []byte
}

func (e *commandError) Error() string { return fmt.Sprintf("%v: %s", e.err, e.stderr) }
func (e *commandError) Unwrap() error { return e.err }

// exitCode is the exit code of a command that ran and failed, or -1.
func exitCode(err error) int {
	var coded interface{ ExitCode() int }
	if errors.As(err, &coded) {
		return coded.ExitCode()
	}
	return -1
}
