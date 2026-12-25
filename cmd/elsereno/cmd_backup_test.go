package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/elsereno/internal/backup"
	"local/elsereno/internal/creds"
)

// TestBackupRestore_RefusesEscapingMember: a member whose name leaves
// --to is refused and nothing is written outside it (PITF-046). The
// archive is sealed with the right vault key, so only the name check
// stands in the way.
func TestBackupRestore_RefusesEscapingMember(t *testing.T) {
	work := t.TempDir()
	pp := filepath.Join(work, "pp")
	if err := os.WriteFile(pp, []byte("a passphrase for this test only"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", work)
	vaultPath, err := creds.DefaultVaultPath()
	if err != nil {
		t.Fatal(err)
	}
	pass, err := loadPassphraseFile(pp)
	if err != nil {
		t.Fatal(err)
	}
	v := creds.New()
	if err := v.InitToFile(t.Context(), pass, vaultPath); err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock(t.Context(), pass); err != nil {
		t.Fatal(err)
	}

	restore := func(member string) error {
		var sealed bytes.Buffer
		if err := backup.Create(&sealed, v, []backup.File{{Name: member, Body: []byte("x")}}); err != nil {
			t.Fatal(err)
		}
		in := filepath.Join(work, "in.bak")
		if err := os.WriteFile(in, sealed.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		root := newRootCmd()
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs([]string{"backup", "restore", "--in", in, "--to", filepath.Join(work, "to"), "--vault-passphrase-file", pp})
		return root.Execute()
	}
	if err := os.Mkdir(filepath.Join(work, "to"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := restore("vault.v1.bin"); err != nil {
		t.Fatalf("plain member refused: %v", err)
	}
	// "../to-evil" shares the "to" prefix: a check without the path
	// separator would let it through.
	for _, member := range []string{"../escaped", "a/../../escaped", "../to-evil"} {
		err := restore(member)
		if err == nil || !strings.Contains(err.Error(), "escapes --to") {
			t.Errorf("%q: err = %v, want a refusal", member, err)
		}
	}
	assertOnlyFiles(t, filepath.Join(work, "to"), "vault.v1.bin")
	for _, name := range []string{"escaped", "to-evil"} {
		if _, err := os.Lstat(filepath.Join(work, name)); !os.IsNotExist(err) {
			t.Errorf("%s was written outside --to (%v)", name, err)
		}
	}
}
