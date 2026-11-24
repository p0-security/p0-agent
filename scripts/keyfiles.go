package scripts

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
)

// requestIDPattern keeps a request id safe to put in a key file option and a
// sudoers comment.
var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func validateRequestID(requestID string) error {
	if !requestIDPattern.MatchString(requestID) {
		return fmt.Errorf("invalid request id %q: must match %s", requestID, requestIDPattern)
	}
	return nil
}

func requestComment(requestID string) string {
	return "# RequestID: " + requestID
}

// p0Entry is one request's trust line in a key file.
type p0Entry struct {
	requestID string
	// caKey is the CA public key, "<type> <base64>[ comment]".
	caKey string
	// runAsUser, when set, puts a forced `sudo -iu <user>` on the line.
	runAsUser string
}

// options is the line's option list. The request id and run-as user are
// validated before they get here, so neither needs escaping inside quotes.
func (e p0Entry) options() string {
	opts := fmt.Sprintf("cert-authority,principals=%q", e.requestID)
	if e.runAsUser != "" {
		opts += fmt.Sprintf(",command=%q", runAsCommand(e.runAsUser))
	}
	return opts
}

func (e p0Entry) String() string {
	return fmt.Sprintf("%s\n%s %s\n", requestComment(e.requestID), e.options(), e.caKey)
}

// parseP0Entries returns the P0 entries in a key file. A P0 entry is a
// request comment followed by a cert-authority line whose only principal is
// that request id, optionally with a run-as forced command. Every other line
// is not P0's.
func parseP0Entries(content string) []p0Entry {
	lines := strings.Split(content, "\n")
	var entries []p0Entry
	for i := 0; i+1 < len(lines); i++ {
		requestID, ok := strings.CutPrefix(lines[i], "# RequestID: ")
		if !ok || validateRequestID(requestID) != nil {
			continue
		}
		e, ok := parseP0Line(requestID, lines[i+1])
		if !ok {
			continue
		}
		entries = append(entries, e)
		i++
	}
	return entries
}

func parseP0Line(requestID, line string) (p0Entry, bool) {
	rest, ok := strings.CutPrefix(line, fmt.Sprintf("cert-authority,principals=%q", requestID))
	if !ok {
		return p0Entry{}, false
	}
	e := p0Entry{requestID: requestID}
	if after, ok := strings.CutPrefix(rest, `,command="`+runAsCommand("")); ok {
		name, key, ok := strings.Cut(after, `" `)
		if !ok || validateRunAsUser(name) != nil {
			return p0Entry{}, false
		}
		e.runAsUser, rest = name, " "+key
	}
	caKey, ok := strings.CutPrefix(rest, " ")
	if !ok || caKey == "" {
		return p0Entry{}, false
	}
	e.caKey = caKey
	return e, true
}

// sameKey compares the type and key material of two public keys, ignoring
// their comments.
func sameKey(a, b string) bool {
	fa, fb := strings.Fields(a), strings.Fields(b)
	return len(fa) >= 2 && len(fb) >= 2 && fa[0] == fb[0] && fa[1] == fb[1]
}

func validateCAKeyLine(caPublicKey string) error {
	if strings.ContainsAny(caPublicKey, "\r\n\x00") {
		return fmt.Errorf("CA public key must be a single line")
	}
	return ValidateCAPublicKey(caPublicKey)
}

// keyFiles lists the key files sshd reads for the user that sit in the user's
// home. Files outside the home, such as a central AuthorizedKeysFile, are not
// the agent's to manage and are left out.
func (n Node) keyFiles(u *user.User) ([]string, error) {
	out, err := n.Run(nil, "sshd", "-T", "-C", fmt.Sprintf("user=%s,host=localhost,addr=127.0.0.1", u.Username))
	if err != nil {
		return nil, fmt.Errorf("failed to read sshd configuration: %w", err)
	}

	var patterns []string
	found := false
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.EqualFold(fields[0], "authorizedkeysfile") {
			patterns = fields[1:]
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("sshd configuration has no authorizedkeysfile setting")
	}

	home := filepath.Clean(u.HomeDir)
	var files []string
	for _, pattern := range patterns {
		if pattern == "none" {
			continue
		}
		p := expandKeyFileTokens(pattern, u)
		if !filepath.IsAbs(p) {
			p = filepath.Join(home, p)
		}
		p = filepath.Clean(p)
		if home != "/" && strings.HasPrefix(p, home+"/") {
			files = append(files, p)
		}
	}
	return files, nil
}

// expandKeyFileTokens expands the sshd_config tokens AuthorizedKeysFile
// accepts.
func expandKeyFileTokens(pattern string, u *user.User) string {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '%' || i+1 == len(pattern) {
			b.WriteByte(pattern[i])
			continue
		}
		i++
		switch pattern[i] {
		case '%':
			b.WriteByte('%')
		case 'h':
			b.WriteString(u.HomeDir)
		case 'u':
			b.WriteString(u.Username)
		case 'U':
			b.WriteString(u.Uid)
		default:
			b.WriteByte('%')
			b.WriteByte(pattern[i])
		}
	}
	return b.String()
}

// checkNotSymlink refuses a key file, or its directory, that is a symlink or
// not a plain file. It returns whether the file exists.
func (n Node) checkNotSymlink(file string) (bool, error) {
	if info, err := os.Lstat(n.path(filepath.Dir(file))); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		return false, fmt.Errorf("refusing %s: %s is a symlink", file, filepath.Dir(file))
	}
	info, err := os.Lstat(n.path(file))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to inspect %s: %w", file, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return false, fmt.Errorf("refusing %s: it is a symlink", file)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("refusing %s: it is not a regular file", file)
	}
	return true, nil
}

// readKeyFile reads a key file as the user.
func (n Node) readKeyFile(u *user.User, file string) (string, error) {
	out, err := n.RunAs(u, nil, "cat", n.path(file))
	if err != nil {
		return "", fmt.Errorf("failed to read %s as %s: %w", file, u.Username, err)
	}
	return string(out), nil
}

// writeKeyFile replaces a key file as the user, through a temporary file so
// sshd never reads a partial file.
func (n Node) writeKeyFile(u *user.User, file, content string) error {
	dir := n.path(filepath.Dir(file))
	if _, err := n.RunAs(u, nil, "mkdir", "-p", "-m", "700", dir); err != nil {
		return fmt.Errorf("failed to create %s as %s: %w", filepath.Dir(file), u.Username, err)
	}
	tmp := n.path(file) + ".p0-agent-tmp"
	if _, err := n.RunAs(u, strings.NewReader(content), "tee", tmp); err != nil {
		return fmt.Errorf("failed to write %s as %s: %w", file, u.Username, err)
	}
	if _, err := n.RunAs(u, nil, "chmod", "600", tmp); err != nil {
		return fmt.Errorf("failed to set permissions on %s as %s: %w", file, u.Username, err)
	}
	if _, err := n.RunAs(u, nil, "mv", "-f", tmp, n.path(file)); err != nil {
		return fmt.Errorf("failed to replace %s as %s: %w", file, u.Username, err)
	}
	return nil
}

// rewriteKeyFiles keeps only P0 entries in every key file sshd reads in the
// user's home. keep decides which existing entries stay. add, when set, goes
// into the first key file. It returns the files it rewrote.
func (n Node) rewriteKeyFiles(u *user.User, keep func(p0Entry) bool, add *p0Entry) ([]string, error) {
	files, err := n.keyFiles(u)
	if err != nil {
		return nil, err
	}
	if add != nil && len(files) == 0 {
		return nil, fmt.Errorf("sshd reads no key file in %s's home %s", u.Username, u.HomeDir)
	}

	var rewritten []string
	var errs []error
	for i, file := range files {
		exists, err := n.checkNotSymlink(file)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		target := add != nil && i == 0
		if !exists && !target {
			continue
		}

		current := ""
		if exists {
			if current, err = n.readKeyFile(u, file); err != nil {
				errs = append(errs, err)
				continue
			}
		}

		var b strings.Builder
		for _, e := range parseP0Entries(current) {
			if keep(e) {
				b.WriteString(e.String())
			}
		}
		if target {
			b.WriteString(add.String())
		}
		if exists && b.String() == current {
			continue
		}
		if err := n.writeKeyFile(u, file, b.String()); err != nil {
			errs = append(errs, err)
			continue
		}
		rewritten = append(rewritten, file)
	}
	return rewritten, errors.Join(errs...)
}
