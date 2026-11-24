package scripts

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

const (
	testUser   = "alice"
	testHome   = "/home/alice"
	caKey      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP0p0p0p0p0p0p0p0p0p0p0p0p0p0p0p0p0p0p0p0p0p P0 CA"
	otherCAKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherOtherOtherOtherOtherOtherOtherOther other"
	defaultKF  = "authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2"
)

// testNode is a Node rooted in a temporary directory. Commands that run as the
// user run for real (without changing uid). Commands that run as root are
// recorded and answered from the fields below.
type testNode struct {
	Node
	t *testing.T
	// sshdKeyFiles is the authorizedkeysfile line `sshd -T` prints.
	sshdKeyFiles string
	// liveProcesses is how many times pgrep still finds user processes.
	liveProcesses int
	// failCommand makes the named root command fail.
	failCommand string
	rootCalls   []string
}

func newTestNode(t *testing.T) *testNode {
	t.Helper()
	tn := &testNode{t: t, sshdKeyFiles: defaultKF}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testHome), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "sudoers"), []byte("root ALL=(ALL) ALL\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	tn.Node = Node{
		Root: root,
		LookupUser: func(name string) (*user.User, error) {
			switch name {
			case testUser:
				return &user.User{Username: testUser, Uid: "65536", Gid: "65536", HomeDir: testHome}, nil
			// Run-as targets. Nothing may ever run as them, so runAsUser
			// fails the test if it is asked to.
			case "deploy":
				return &user.User{Username: "deploy", Uid: "65537", Gid: "65537", HomeDir: "/home/deploy"}, nil
			case "root":
				return &user.User{Username: "root", Uid: "0", Gid: "0", HomeDir: "/root"}, nil
			}
			return nil, user.UnknownUserError(name)
		},
		Run:   tn.runAsRoot,
		RunAs: tn.runAsUser,
	}
	return tn
}

func (tn *testNode) runAsRoot(stdin io.Reader, name string, args ...string) ([]byte, error) {
	call := strings.TrimSpace(name + " " + strings.Join(args, " "))
	tn.rootCalls = append(tn.rootCalls, call)
	if tn.failCommand != "" && name == tn.failCommand {
		return nil, fmt.Errorf("%s failed", name)
	}
	switch name {
	case "sshd":
		return []byte("port 22\n" + tn.sshdKeyFiles + "\npasswordauthentication no\n"), nil
	case "pgrep":
		if tn.liveProcesses > 0 {
			tn.liveProcesses--
			return []byte("4242\n"), nil
		}
		return nil, &exitError{code: 1}
	}
	return nil, nil
}

func (tn *testNode) runAsUser(u *user.User, stdin io.Reader, name string, args ...string) ([]byte, error) {
	if u.Username != testUser {
		tn.t.Fatalf("ran %s as %s, want %s", name, u.Username, testUser)
	}
	cmd := exec.Command(name, args...)
	cmd.Stdin = stdin
	return cmd.Output()
}

func (tn *testNode) path(p string) string { return filepath.Join(tn.Root, p) }

func (tn *testNode) write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(tn.path(p)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tn.path(p), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (tn *testNode) read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(tn.path(p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (tn *testNode) ran(call string) bool {
	for _, c := range tn.rootCalls {
		if c == call {
			return true
		}
	}
	return false
}

func (tn *testNode) exec(command, action, requestID string, mut ...func(*ProvisioningRequest)) ProvisioningResult {
	req := ProvisioningRequest{UserName: testUser, Action: action, RequestID: requestID}
	if command == string(CommandProvisionCAKeys) && action == "grant" {
		req.CAPublicKey = caKey
	}
	for _, m := range mut {
		m(&req)
	}
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	return tn.Execute(command, req, logger)
}

func entry(requestID, key string) string {
	return fmt.Sprintf("# RequestID: %s\ncert-authority,principals=\"%s\" %s\n", requestID, requestID, key)
}

const keysPath = testHome + "/.ssh/authorized_keys"

func TestGrantWritesRequestIDPrincipal(t *testing.T) {
	tn := newTestNode(t)

	res := tn.exec("provisionCAKeys", "grant", "req1")

	if !res.Success {
		t.Fatalf("grant failed: %s", res.Error)
	}
	if got := tn.read(t, keysPath); got != entry("req1", caKey) {
		t.Fatalf("key file:\n%s", got)
	}
	info, err := os.Stat(tn.path(keysPath))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", info.Mode().Perm())
	}
}

func TestGrantIsIdempotent(t *testing.T) {
	tn := newTestNode(t)

	tn.exec("provisionCAKeys", "grant", "req1")
	res := tn.exec("provisionCAKeys", "grant", "req1")

	if !res.Success {
		t.Fatalf("grant failed: %s", res.Error)
	}
	if got := tn.read(t, keysPath); got != entry("req1", caKey) {
		t.Fatalf("key file:\n%s", got)
	}
}

func TestRevokeRemovesOnlyItsOwnRequest(t *testing.T) {
	tn := newTestNode(t)
	tn.exec("provisionCAKeys", "grant", "req1")
	tn.exec("provisionCAKeys", "grant", "req2")
	tn.exec("provisionCAKeys", "grant", "req3")

	res := tn.exec("provisionCAKeys", "revoke", "req2")

	if !res.Success {
		t.Fatalf("revoke failed: %s", res.Error)
	}
	if got, want := tn.read(t, keysPath), entry("req1", caKey)+entry("req3", caKey); got != want {
		t.Fatalf("key file:\n%s\nwant:\n%s", got, want)
	}
}

func TestNonP0LinesAreDroppedAtGrant(t *testing.T) {
	tn := newTestNode(t)
	tn.write(t, keysPath, strings.Join([]string{
		"ssh-ed25519 AAAAuserkey alice@laptop",
		"cert-authority " + otherCAKey,
		// A planted entry that looks like P0's but trusts another CA.
		strings.TrimSuffix(entry("fake", otherCAKey), "\n"),
		// An entry from the old agent, with the user name as principal.
		"# RequestID: old",
		`cert-authority,principals="alice" ` + caKey,
		"",
	}, "\n"))
	tn.write(t, testHome+"/.ssh/authorized_keys2", "ssh-rsa AAAAsecond alice@other\n")

	res := tn.exec("provisionCAKeys", "grant", "req1")

	if !res.Success {
		t.Fatalf("grant failed: %s", res.Error)
	}
	if got := tn.read(t, keysPath); got != entry("req1", caKey) {
		t.Fatalf("authorized_keys:\n%s", got)
	}
	if got := tn.read(t, testHome+"/.ssh/authorized_keys2"); got != "" {
		t.Fatalf("authorized_keys2:\n%s", got)
	}
}

func TestNonP0LinesAreDroppedAtRevoke(t *testing.T) {
	tn := newTestNode(t)
	tn.exec("provisionCAKeys", "grant", "req1")
	tn.exec("provisionCAKeys", "grant", "req2")
	content := tn.read(t, keysPath)
	tn.write(t, keysPath, content+"ssh-ed25519 AAAAadded alice@laptop\n")
	tn.write(t, testHome+"/.ssh/authorized_keys2", "ssh-rsa AAAAsecond alice@other\n")

	res := tn.exec("provisionCAKeys", "revoke", "req1")

	if !res.Success {
		t.Fatalf("revoke failed: %s", res.Error)
	}
	if got := tn.read(t, keysPath); got != entry("req2", caKey) {
		t.Fatalf("authorized_keys:\n%s", got)
	}
	if got := tn.read(t, testHome+"/.ssh/authorized_keys2"); got != "" {
		t.Fatalf("authorized_keys2:\n%s", got)
	}
}

func TestSymlinkedKeyFileIsRefused(t *testing.T) {
	for _, action := range []string{"grant", "revoke"} {
		t.Run(action, func(t *testing.T) {
			tn := newTestNode(t)
			tn.write(t, "/root/.ssh/authorized_keys", "ssh-ed25519 AAAAroot root@node\n")
			if err := os.MkdirAll(tn.path(testHome+"/.ssh"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tn.path("/root/.ssh/authorized_keys"), tn.path(keysPath)); err != nil {
				t.Fatal(err)
			}

			res := tn.exec("provisionCAKeys", action, "req1")

			if res.Success {
				t.Fatalf("%s through a symlink succeeded", action)
			}
			if got := tn.read(t, "/root/.ssh/authorized_keys"); got != "ssh-ed25519 AAAAroot root@node\n" {
				t.Fatalf("symlink target changed:\n%s", got)
			}
		})
	}
}

func TestSymlinkedSSHDirIsRefused(t *testing.T) {
	tn := newTestNode(t)
	if err := os.MkdirAll(tn.path("/root/.ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tn.path("/root/.ssh"), tn.path(testHome+"/.ssh")); err != nil {
		t.Fatal(err)
	}

	res := tn.exec("provisionCAKeys", "grant", "req1")

	if res.Success {
		t.Fatal("grant through a symlinked .ssh succeeded")
	}
	if _, err := os.Stat(tn.path("/root/.ssh/authorized_keys")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrote into the symlink target: %v", err)
	}
}

func TestRevokeExpiresAccountAndGrantClearsIt(t *testing.T) {
	tn := newTestNode(t)

	tn.exec("provisionCAKeys", "grant", "req1")
	if !tn.ran("chage -E -1 alice") {
		t.Fatalf("grant did not clear the expiry: %v", tn.rootCalls)
	}

	res := tn.exec("provisionCAKeys", "revoke", "req1")
	if !res.Success {
		t.Fatalf("revoke failed: %s", res.Error)
	}
	if !tn.ran("chage -E 0 alice") {
		t.Fatalf("revoke did not expire the account: %v", tn.rootCalls)
	}
}

func TestRevokeFailsWhenExpiryFails(t *testing.T) {
	tn := newTestNode(t)
	tn.exec("provisionCAKeys", "grant", "req1")
	tn.failCommand = "chage"

	res := tn.exec("provisionCAKeys", "revoke", "req1")

	if res.Success {
		t.Fatal("revoke succeeded although the account could not be expired")
	}
	if got := tn.read(t, keysPath); got != "" {
		t.Fatalf("key file still holds the entry:\n%s", got)
	}
}

func TestRevokeExpiresAccountEvenWhenKeyFileIsRefused(t *testing.T) {
	tn := newTestNode(t)
	tn.write(t, "/root/.ssh/authorized_keys", "")
	if err := os.MkdirAll(tn.path(testHome+"/.ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tn.path("/root/.ssh/authorized_keys"), tn.path(keysPath)); err != nil {
		t.Fatal(err)
	}

	res := tn.exec("provisionCAKeys", "revoke", "req1")

	if res.Success {
		t.Fatal("revoke succeeded")
	}
	if !tn.ran("chage -E 0 alice") {
		t.Fatalf("account not expired: %v", tn.rootCalls)
	}
}

func TestRevokeFailsWhenSSHDConfigCannotBeRead(t *testing.T) {
	tn := newTestNode(t)
	tn.failCommand = "sshd"

	res := tn.exec("provisionCAKeys", "revoke", "req1")

	if res.Success {
		t.Fatal("revoke succeeded without reading the key files")
	}
}

func TestGrantFailsWithNoKeyFileInHome(t *testing.T) {
	tn := newTestNode(t)
	tn.sshdKeyFiles = "authorizedkeysfile /etc/ssh/authorized_keys/%u"

	res := tn.exec("provisionCAKeys", "grant", "req1")

	if res.Success {
		t.Fatal("grant succeeded with a central AuthorizedKeysFile")
	}
	if _, err := os.Stat(tn.path("/etc/ssh/authorized_keys/alice")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrote the central key file: %v", err)
	}
}

func TestKeyFileTokensAreExpanded(t *testing.T) {
	tn := newTestNode(t)
	tn.sshdKeyFiles = "authorizedkeysfile /etc/ssh/keys/%u %h/.ssh/p0_keys_%u"

	res := tn.exec("provisionCAKeys", "grant", "req1")

	if !res.Success {
		t.Fatalf("grant failed: %s", res.Error)
	}
	if got := tn.read(t, testHome+"/.ssh/p0_keys_alice"); got != entry("req1", caKey) {
		t.Fatalf("key file:\n%s", got)
	}
	if !tn.ran("sshd -T -C user=alice,host=localhost,addr=127.0.0.1") {
		t.Fatalf("sshd not asked for the user's key files: %v", tn.rootCalls)
	}
}

func TestRevokeOfUnknownUserSucceeds(t *testing.T) {
	tn := newTestNode(t)

	res := tn.exec("provisionCAKeys", "revoke", "req1", func(r *ProvisioningRequest) { r.UserName = "bob" })

	if !res.Success {
		t.Fatalf("revoke failed: %s", res.Error)
	}
}

func TestUnsafeRequestIDIsRejected(t *testing.T) {
	for _, command := range []string{"provisionCAKeys", "provisionSudo"} {
		t.Run(command, func(t *testing.T) {
			tn := newTestNode(t)

			res := tn.exec(command, "grant", "req1\" evil", func(r *ProvisioningRequest) { r.Sudo = true })

			if res.Success {
				t.Fatal("grant accepted a request id with a quote")
			}
		})
	}
}

func TestMultilineCAKeyIsRejected(t *testing.T) {
	tn := newTestNode(t)

	res := tn.exec("provisionCAKeys", "grant", "req1", func(r *ProvisioningRequest) {
		r.CAPublicKey = caKey + "\nssh-ed25519 AAAAinjected"
	})

	if res.Success {
		t.Fatal("grant accepted a multi-line CA key")
	}
}

const sudoersPath = "/etc/sudoers-p0"

func sudoEntry(requestID string) string {
	return fmt.Sprintf("# RequestID: %s\nalice ALL=(ALL) NOPASSWD: ALL\n", requestID)
}

func withSudo(r *ProvisioningRequest) { r.Sudo = true }

func TestSudoRevokeRemovesOnlyItsOwnRequest(t *testing.T) {
	tn := newTestNode(t)
	// The old agent wrote entries with no blank line between them, so its
	// revoke deleted every later entry. Start from that layout.
	tn.write(t, sudoersPath, sudoEntry("req1")+sudoEntry("req2")+"bob ALL=(ALL) NOPASSWD: ALL\n"+sudoEntry("req3"))

	res := tn.exec("provisionSudo", "revoke", "req2")

	if !res.Success {
		t.Fatalf("revoke failed: %s", res.Error)
	}
	want := sudoEntry("req1") + "bob ALL=(ALL) NOPASSWD: ALL\n" + sudoEntry("req3")
	if got := tn.read(t, sudoersPath); got != want {
		t.Fatalf("sudoers:\n%s\nwant:\n%s", got, want)
	}
}

func TestSudoGrantAddsEntryAndInclude(t *testing.T) {
	tn := newTestNode(t)

	res := tn.exec("provisionSudo", "grant", "req1", withSudo)
	if !res.Success {
		t.Fatalf("grant failed: %s", res.Error)
	}
	res = tn.exec("provisionSudo", "grant", "req1", withSudo)
	if !res.Success {
		t.Fatalf("second grant failed: %s", res.Error)
	}

	if got := tn.read(t, sudoersPath); got != sudoEntry("req1") {
		t.Fatalf("sudoers-p0:\n%s", got)
	}
	info, err := os.Stat(tn.path(sudoersPath))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o440 {
		t.Fatalf("sudoers-p0 mode %v", info.Mode().Perm())
	}
	if got := tn.read(t, "/etc/sudoers"); got != "root ALL=(ALL) ALL\n#include sudoers-p0\n" {
		t.Fatalf("sudoers:\n%s", got)
	}
}

func TestSudoGrantRejectsUnsafeUserName(t *testing.T) {
	tn := newTestNode(t)

	res := tn.exec("provisionSudo", "grant", "req1", withSudo, func(r *ProvisioningRequest) {
		r.UserName = "alice ALL=(ALL) NOPASSWD: ALL\nbob"
	})

	if res.Success {
		t.Fatal("grant accepted an unsafe user name")
	}
}

func TestSessionRevokeFailsWhenProcessesSurvive(t *testing.T) {
	tn := newTestNode(t)
	tn.liveProcesses = 2

	res := tn.exec("provisionSession", "revoke", "req1")

	if res.Success {
		t.Fatal("session revoke succeeded with processes still running")
	}
}

func TestSessionRevokeEndsSessions(t *testing.T) {
	tn := newTestNode(t)
	tn.liveProcesses = 1

	res := tn.exec("provisionSession", "revoke", "req1")

	if !res.Success {
		t.Fatalf("session revoke failed: %s", res.Error)
	}
	if !tn.ran("pkill -KILL -u 65536") {
		t.Fatalf("processes not killed: %v", tn.rootCalls)
	}
}

// exitError stands in for *exec.ExitError from a command that ran and failed.
type exitError struct{ code int }

func (e *exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }
func (e *exitError) ExitCode() int { return e.code }
