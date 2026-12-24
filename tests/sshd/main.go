// Test SSH server for the capability tests (npm/agent-jail/test/network.test.ts).
// It listens on a loopback port and prints that port as its first output line,
// accepts one public key, and per session answers "exec" requests:
//   - git-upload-pack '<path>': runs git-upload-pack on <repos>/<base name of path>;
//   - any other command: writes "ssh ok: <command>" and exits 0 without running it.
//
// Usage: sshd -authorized KEY.pub -repos DIR
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

func main() {
	authorized := flag.String("authorized", "", "public key file allowed to log in")
	repos := flag.String("repos", "", "directory holding the repositories git-upload-pack serves")
	flag.Parse()

	keyText, err := os.ReadFile(*authorized)
	if err != nil {
		log.Fatal(err)
	}
	allowed, _, _, _, err := ssh.ParseAuthorizedKey(keyText)
	if err != nil {
		log.Fatal(err)
	}
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		log.Fatal(err)
	}
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(allowed.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	config.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ln.Addr().(*net.TCPAddr).Port)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go serve(c, config, *repos)
	}
}

func serve(c net.Conn, config *ssh.ServerConfig, repos string) {
	defer c.Close()
	_, chans, reqs, err := ssh.NewServerConn(c, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, requests, err := nc.Accept()
		if err != nil {
			continue
		}
		go session(ch, requests, repos)
	}
}

func session(ch ssh.Channel, requests <-chan *ssh.Request, repos string) {
	defer ch.Close()
	for req := range requests {
		if req.Type != "exec" {
			req.Reply(false, nil)
			continue
		}
		var payload struct{ Command string }
		if ssh.Unmarshal(req.Payload, &payload) != nil {
			req.Reply(false, nil)
			continue
		}
		req.Reply(true, nil)
		status := run(ch, payload.Command, repos)
		ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, status))
		return
	}
}

func run(ch ssh.Channel, command, repos string) uint32 {
	const pack = "git-upload-pack "
	if !strings.HasPrefix(command, pack) {
		fmt.Fprintf(ch, "ssh ok: %s\n", command)
		return 0
	}
	path := strings.Trim(strings.TrimPrefix(command, pack), "'\"")
	cmd := exec.Command("git-upload-pack", filepath.Join(repos, filepath.Base(path)))
	// A pipe, not the channel itself: Wait would otherwise wait for the
	// client to close its side, which it does only after the exit status.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return 1
	}
	go func() {
		io.Copy(stdin, ch)
		stdin.Close()
	}()
	cmd.Stdout = ch
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return 1
	}
	return 0
}
