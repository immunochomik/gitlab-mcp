package main

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

var bearerPassword = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

type httpPassword struct {
	salt   [16]byte
	digest []byte
	slots  chan struct{}
}

func promptHTTPPassword() (*httpPassword, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) || !term.IsTerminal(int(os.Stderr.Fd())) {
		return nil, errors.New("HTTP mode requires an interactive terminal to enter the MCP password")
	}
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, fmt.Errorf("prepare MCP password prompt: %w", err)
	}
	terminal := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{os.Stdin, os.Stderr}, "")
	line, readErr := terminal.ReadPassword("Choose an MCP password for this run: ")
	if err := term.Restore(fd, state); err != nil {
		return nil, fmt.Errorf("restore terminal after MCP password prompt: %w", err)
	}
	if readErr != nil {
		fmt.Fprintln(os.Stderr)
		return nil, fmt.Errorf("read MCP password: %w", readErr)
	}
	password := []byte(line)
	defer clear(password)
	return newHTTPPassword(password)
}

func newHTTPPassword(password []byte) (*httpPassword, error) {
	if !bearerPassword.Match(password) {
		return nil, errors.New("MCP password must contain letters, digits, or . _ ~ + / - with optional trailing =")
	}
	// Bound concurrent checks because each derivation allocates 19 MiB.
	auth := &httpPassword{slots: make(chan struct{}, 2)}
	rand.Read(auth.salt[:])
	auth.digest = hashHTTPPassword(password, auth.salt[:])
	return auth, nil
}

func hashHTTPPassword(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, 2, 19*1024, 1, 32)
}

func (auth *httpPassword) allows(w http.ResponseWriter, r *http.Request) bool {
	headers := r.Header.Values("Authorization")
	r.Header.Del("Authorization")
	if len(headers) == 1 {
		scheme, value, found := strings.Cut(headers[0], " ")
		value = strings.TrimLeft(value, " ")
		if found && strings.EqualFold(scheme, "Bearer") && bearerPassword.MatchString(value) {
			select {
			case auth.slots <- struct{}{}:
				defer func() { <-auth.slots }()
			case <-r.Context().Done():
				return false
			}
			password := []byte(value)
			digest := hashHTTPPassword(password, auth.salt[:])
			clear(password)
			match := subtle.ConstantTimeCompare(digest, auth.digest)
			clear(digest)
			if match == 1 {
				return true
			}
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="gitlab-mcp"`)
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
	return false
}
