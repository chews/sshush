package main

import (
	"bytes"
	"crypto/mldsa"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// An ML-DSA-65 key in an agent signs in to the test server end to end.
func TestMLDSA65SignInThroughAgent(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: key, Comment: "pq"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "agent.sock")
	al, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	go func() {
		for {
			c, err := al.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(keyring, c)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)

	var keys bytes.Buffer
	if err := run([]string{"keys"}, &keys); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(keys.String(), "ssh-mldsa-65 ") {
		t.Fatalf("keys: %q", keys.String())
	}
	authorized := filepath.Join(dir, "authorized_keys")
	os.WriteFile(authorized, keys.Bytes(), 0o600)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var log bytes.Buffer
	ready := make(chan string, 1)
	hostKeyFile := filepath.Join(dir, "host_key")
	hostKey, err := loadHostKey(hostKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	again, err := loadHostKey(hostKeyFile)
	if err != nil || !bytes.Equal(again.PublicKey().Marshal(), hostKey.PublicKey().Marshal()) {
		t.Fatalf("host key not kept: %v", err)
	}
	go serve(ln, authorized, hostKey, false, writerFunc(func(p []byte) (int, error) {
		if s := string(p); strings.HasPrefix(s, "host key ") {
			ready <- strings.Fields(s)[2]
		}
		return log.Write(p)
	}))
	hostFP := <-ready
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	var out bytes.Buffer
	if err := run([]string{"-p", port, "-host-key-fp", hostFP, "me@" + host, "whoami"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "me signed in with ssh-mldsa-65 ") {
		t.Fatalf("output: %q", out.String())
	}
	// A wrong host key fingerprint is refused.
	if err := run([]string{"-p", port, "-host-key-fp", "SHA256:wrong", "me@" + host}, &out); err == nil {
		t.Fatal("wrong host key accepted")
	}

	// Shell mode: the command runs as this user, with and without a terminal.
	me, _ := user.Current()
	sln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sln.Close()
	go serve(sln, authorized, hostKey, true, io.Discard)
	shost, sport, _ := net.SplitHostPort(sln.Addr().String())
	out.Reset()
	if err := run([]string{"-p", sport, "-host-key-fp", hostFP, me.Username + "@" + shost, "echo pq-$((1+1))"}, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "pq-2\n" {
		t.Fatalf("shell output: %q", out.String())
	}
	if err := run([]string{"-p", sport, "-host-key-fp", hostFP, "someone-else@" + shost, "true"}, &out); err == nil {
		t.Fatal("another user name was let in")
	}
	ag, _ := agentClient()
	client, err := ssh.Dial("tcp", sln.Addr().String(), &ssh.ClientConfig{
		User:            me.Username,
		Auth:            []ssh.AuthMethod{ssh.PublicKeysCallback(ag.Signers)},
		HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sess, _ := client.NewSession()
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	tty, err := sess.Output("tty; echo $TERM")
	if err != nil || !strings.Contains(string(tty), "/dev/") || !strings.Contains(string(tty), "xterm") {
		t.Fatalf("pty session: %q %v", tty, err)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
