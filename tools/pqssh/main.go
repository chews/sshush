// pqssh: a small SSH client and test server that speak ssh-mldsa-65
// (draft-sfluhrer-ssh-mldsa, through Go's golang.org/x/crypto/ssh), for
// trying SSHush's ML-DSA keys before OpenSSH supports them. Keys come from
// the SSH agent in $SSH_AUTH_SOCK.
//
//	pqssh keys                                      list the agent's keys (authorized_keys lines)
//	pqssh serve [-listen 127.0.0.1:2222] -authorized FILE
//	pqssh [-p PORT] [-i KEY.pub] [-host-key-fp SHA256:…] USER@HOST [COMMAND]
//
// The test server runs no commands: it answers with the key that signed in.
// The client checks the server's host key against -host-key-fp, which the
// test server prints when it starts.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "pqssh:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "keys" {
		return listKeys(out)
	}
	if len(args) > 0 && args[0] == "serve" {
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		listen := fs.String("listen", "127.0.0.1:2222", "address to listen on")
		authorized := fs.String("authorized", "", "authorized_keys file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *authorized == "" {
			return errors.New("serve needs -authorized FILE")
		}
		ln, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "listening on %s\n", ln.Addr())
		return serve(ln, *authorized, out)
	}
	fs := flag.NewFlagSet("pqssh", flag.ContinueOnError)
	port := fs.Int("p", 22, "port")
	identity := fs.String("i", "", "public key file: use only this agent key")
	hostFP := fs.String("host-key-fp", "", "expected SHA256 fingerprint of the server's host key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 || !strings.Contains(fs.Arg(0), "@") {
		return errors.New("usage: pqssh [-p PORT] [-i KEY.pub] [-host-key-fp SHA256:…] USER@HOST [COMMAND]")
	}
	user, host, _ := strings.Cut(fs.Arg(0), "@")
	return connect(user, net.JoinHostPort(host, fmt.Sprint(*port)), *identity, *hostFP, strings.Join(fs.Args()[1:], " "), out)
}

func agentClient() (agent.ExtendedAgent, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, errors.New("SSH_AUTH_SOCK is not set (SSHush: ~/.sshush/agent.sock)")
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, err
	}
	return agent.NewClient(conn), nil
}

func listKeys(out io.Writer) error {
	ag, err := agentClient()
	if err != nil {
		return err
	}
	keys, err := ag.List()
	if err != nil {
		return err
	}
	for _, k := range keys {
		fmt.Fprintf(out, "%s %s %s\n", k.Format, strings.Fields(k.String())[1], k.Comment)
	}
	return nil
}

func connect(user, addr, identity, hostFP, command string, out io.Writer) error {
	ag, err := agentClient()
	if err != nil {
		return err
	}
	var want ssh.PublicKey
	if identity != "" {
		b, err := os.ReadFile(identity)
		if err != nil {
			return err
		}
		if want, _, _, _, err = ssh.ParseAuthorizedKey(b); err != nil {
			return fmt.Errorf("%s: %w", identity, err)
		}
	}
	signers := func() ([]ssh.Signer, error) {
		all, err := ag.Signers()
		if err != nil || want == nil {
			return all, err
		}
		for _, s := range all {
			if bytes.Equal(s.PublicKey().Marshal(), want.Marshal()) {
				return []ssh.Signer{s}, nil
			}
		}
		return nil, fmt.Errorf("the agent doesn't hold %s", ssh.FingerprintSHA256(want))
	}
	config := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(signers)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			if hostFP == "" || fp != hostFP {
				return fmt.Errorf("server host key is %s %s; pass -host-key-fp %s if that's the server you expect", key.Type(), fp, fp)
			}
			return nil
		},
	}
	client, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		return err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	session.Stdout, session.Stderr = out, os.Stderr
	if command == "" {
		command = "true"
	}
	return session.Run(command)
}

// serve accepts connections until the listener closes. Each session gets
// one line naming the key it signed in with; nothing is executed.
func serve(ln net.Listener, authorizedFile string, log io.Writer) error {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	hostKey, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		return err
	}
	fmt.Fprintf(log, "host key %s (pass it to the client as -host-key-fp)\n", ssh.FingerprintSHA256(hostKey.PublicKey()))
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			data, err := os.ReadFile(authorizedFile)
			if err != nil {
				return nil, err
			}
			for len(data) > 0 {
				k, _, _, rest, err := ssh.ParseAuthorizedKey(data)
				if err != nil {
					break
				}
				if bytes.Equal(k.Marshal(), key.Marshal()) {
					return &ssh.Permissions{Extensions: map[string]string{
						"key": key.Type() + " " + ssh.FingerprintSHA256(key),
					}}, nil
				}
				data = rest
			}
			return nil, fmt.Errorf("key %s not authorized", ssh.FingerprintSHA256(key))
		},
	}
	config.AddHostKey(hostKey)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go handle(conn, config, log)
	}
}

func handle(conn net.Conn, config *ssh.ServerConfig, log io.Writer) {
	defer conn.Close()
	sc, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		fmt.Fprintf(log, "refused %s: %v\n", conn.RemoteAddr(), err)
		return
	}
	go ssh.DiscardRequests(reqs)
	who := fmt.Sprintf("%s signed in with %s", sc.User(), sc.Permissions.Extensions["key"])
	fmt.Fprintln(log, who)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range chReqs {
				switch req.Type {
				case "exec", "shell":
					req.Reply(true, nil)
					fmt.Fprintf(ch, "pqssh test server: %s (nothing was run)\n", who)
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				default:
					req.Reply(false, nil)
				}
			}
		}()
	}
}
