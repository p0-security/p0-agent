package scripts

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func runAs(name string) func(*ProvisioningRequest) {
	return func(r *ProvisioningRequest) { r.RunAsUser = name }
}

func runAsEntry(requestID, runAsUser, key string) string {
	return fmt.Sprintf("# RequestID: %s\ncert-authority,principals=\"%s\",command=\"sudo -iu %s\" %s\n", requestID, requestID, runAsUser, key)
}

func runAsSudoEntry(requestID, runAsUser string) string {
	return fmt.Sprintf("# RequestID: %s\nalice ALL=(%s) NOPASSWD: ALL\n", requestID, runAsUser)
}

func TestRunAsGrantLineCarriesForcedCommand(t *testing.T) {
	for _, name := range []string{"deploy", "root"} {
		t.Run(name, func(t *testing.T) {
			tn := newTestNode(t)

			res := tn.exec("provisionCAKeys", "grant", "req1", runAs(name))

			if !res.Success {
				t.Fatalf("grant failed: %s", res.Error)
			}
			if got, want := tn.read(t, keysPath), runAsEntry("req1", name, caKey); got != want {
				t.Fatalf("key file:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestRunAsGrantKeepsOtherRequestsAndRevokeRemovesIt(t *testing.T) {
	tn := newTestNode(t)
	tn.exec("provisionCAKeys", "grant", "req1")
	tn.exec("provisionCAKeys", "grant", "req2", runAs("deploy"))
	tn.exec("provisionCAKeys", "grant", "req3")

	if got, want := tn.read(t, keysPath), entry("req1", caKey)+runAsEntry("req2", "deploy", caKey)+entry("req3", caKey); got != want {
		t.Fatalf("key file after grants:\n%s\nwant:\n%s", got, want)
	}

	res := tn.exec("provisionCAKeys", "revoke", "req2")

	if !res.Success {
		t.Fatalf("revoke failed: %s", res.Error)
	}
	if got, want := tn.read(t, keysPath), entry("req1", caKey)+entry("req3", caKey); got != want {
		t.Fatalf("key file after revoke:\n%s\nwant:\n%s", got, want)
	}
}

func TestRunAsRegrantKeepsForcedCommand(t *testing.T) {
	tn := newTestNode(t)
	tn.exec("provisionCAKeys", "grant", "req1", runAs("deploy"))
	tn.exec("provisionCAKeys", "grant", "req2")

	if got, want := tn.read(t, keysPath), runAsEntry("req1", "deploy", caKey)+entry("req2", caKey); got != want {
		t.Fatalf("key file:\n%s\nwant:\n%s", got, want)
	}
}

func TestPlantedCommandEntryIsDropped(t *testing.T) {
	tn := newTestNode(t)
	tn.write(t, keysPath, strings.Join([]string{
		"# RequestID: fake",
		`cert-authority,principals="fake",command="/bin/bash -c id" ` + caKey,
		"# RequestID: fake2",
		`cert-authority,principals="fake2",command="sudo -iu deploy",no-pty ` + caKey,
		"",
	}, "\n"))

	res := tn.exec("provisionCAKeys", "grant", "req1")

	if !res.Success {
		t.Fatalf("grant failed: %s", res.Error)
	}
	if got := tn.read(t, keysPath); got != entry("req1", caKey) {
		t.Fatalf("key file:\n%s", got)
	}
}

var invalidRunAsNames = []string{
	`deploy" ` + caKey,
	"deploy;id",
	"deploy id",
	"$(id)",
	"-s",
	"Deploy",
	"deploy\n",
	"9deploy",
	strings.Repeat("a", 33),
}

func TestRunAsGrantRefusesInvalidName(t *testing.T) {
	for _, command := range []string{"provisionCAKeys", "provisionSudo"} {
		for _, name := range invalidRunAsNames {
			t.Run(command+"/"+name, func(t *testing.T) {
				tn := newTestNode(t)

				res := tn.exec(command, "grant", "req1", runAs(name))

				if res.Success {
					t.Fatalf("grant accepted run-as user %q", name)
				}
				for _, p := range []string{keysPath, sudoersPath} {
					if _, err := os.Stat(tn.path(p)); err == nil {
						t.Fatalf("grant wrote %s", p)
					}
				}
			})
		}
	}
}

func TestRunAsNameEdgesAreAccepted(t *testing.T) {
	for _, name := range []string{"_svc", "svc-deploy_2", strings.Repeat("a", 32)} {
		if err := validateRunAsUser(name); err != nil {
			t.Errorf("%q refused: %v", name, err)
		}
	}
}

func TestRunAsGrantFailsWhenAccountIsMissing(t *testing.T) {
	for _, command := range []string{"provisionCAKeys", "provisionSudo"} {
		t.Run(command, func(t *testing.T) {
			tn := newTestNode(t)

			res := tn.exec(command, "grant", "req1", runAs("ghost"))

			if res.Success {
				t.Fatal("grant succeeded for a missing run-as account")
			}
			if !strings.Contains(res.Error, "ghost") {
				t.Fatalf("error does not name the account: %s", res.Error)
			}
			for _, p := range []string{keysPath, sudoersPath} {
				if _, err := os.Stat(tn.path(p)); err == nil {
					t.Fatalf("grant wrote %s", p)
				}
			}
		})
	}
}

func TestRunAsSudoEntryIsAddedAndRemoved(t *testing.T) {
	tn := newTestNode(t)
	tn.write(t, sudoersPath, sudoEntry("req0"))

	res := tn.exec("provisionSudo", "grant", "req1", runAs("deploy"))

	if !res.Success {
		t.Fatalf("grant failed: %s", res.Error)
	}
	if got, want := tn.read(t, sudoersPath), sudoEntry("req0")+runAsSudoEntry("req1", "deploy"); got != want {
		t.Fatalf("sudoers-p0:\n%s\nwant:\n%s", got, want)
	}
	if got := tn.read(t, "/etc/sudoers"); got != "root ALL=(ALL) ALL\n#include sudoers-p0\n" {
		t.Fatalf("sudoers:\n%s", got)
	}

	res = tn.exec("provisionSudo", "revoke", "req1")

	if !res.Success {
		t.Fatalf("revoke failed: %s", res.Error)
	}
	if got := tn.read(t, sudoersPath); got != sudoEntry("req0") {
		t.Fatalf("sudoers-p0 after revoke:\n%s", got)
	}
}

func TestRunAsRootSudoEntryOnlyAllowsRoot(t *testing.T) {
	tn := newTestNode(t)

	res := tn.exec("provisionSudo", "grant", "req1", runAs("root"))

	if !res.Success {
		t.Fatalf("grant failed: %s", res.Error)
	}
	if got := tn.read(t, sudoersPath); got != runAsSudoEntry("req1", "root") {
		t.Fatalf("sudoers-p0:\n%s", got)
	}
}

func TestSudoWithRunAsKeepsFullSudo(t *testing.T) {
	tn := newTestNode(t)

	res := tn.exec("provisionSudo", "grant", "req1", withSudo, runAs("deploy"))

	if !res.Success {
		t.Fatalf("grant failed: %s", res.Error)
	}
	if got := tn.read(t, sudoersPath); got != sudoEntry("req1") {
		t.Fatalf("sudoers-p0:\n%s", got)
	}
}

func TestPlainSudoGrantWithoutRunAsIsSkipped(t *testing.T) {
	tn := newTestNode(t)

	res := tn.exec("provisionSudo", "grant", "req1")

	if !res.Success {
		t.Fatalf("grant failed: %s", res.Error)
	}
	if _, err := os.Stat(tn.path(sudoersPath)); err == nil {
		t.Fatal("grant without sudo or run-as wrote sudoers-p0")
	}
}

func TestRunAsGrantWritesNothingIntoTheRunAsAccount(t *testing.T) {
	tn := newTestNode(t)

	tn.exec("provisionCAKeys", "grant", "req1", runAs("deploy"))
	tn.exec("provisionSudo", "grant", "req1", runAs("deploy"))

	// runAsUser fails the test if anything runs as deploy. Check its home too.
	if _, err := os.Stat(tn.path("/home/deploy")); err == nil {
		t.Fatal("grant created the run-as account's home")
	}
}
