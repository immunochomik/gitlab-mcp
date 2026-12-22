package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"gitlab-mcp/internal/config"
	"gitlab-mcp/internal/tools"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	gitlab "gitlab.com/gitlab-org/api/client-go"
)

func TestNewGitLabClientUsesBasicAuth(t *testing.T) {
	t.Setenv("GITLAB_USER", "alice")
	t.Setenv("GITLAB_PASSWORD", "secret")

	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := `{"id":1,"username":"alice"}`
		if r.URL.Path == "/oauth/token" {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.Form.Get("username") != "alice" || r.Form.Get("password") != "secret" {
				t.Errorf("OAuth credentials = %q, %q; want alice, secret", r.Form.Get("username"), r.Form.Get("password"))
			}
			body = `{"access_token":"oauth-token","token_type":"bearer","expires_in":3600}`
		} else if got := r.Header.Get("Authorization"); got != "Bearer oauth-token" {
			t.Errorf("Authorization = %q; want Bearer oauth-token", got)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	})

	cfg := &config.Config{GitLab: config.GitLabConfig{
		URL: "https://gitlab.example.com", UserEnv: "GITLAB_USER", PasswordEnv: "GITLAB_PASSWORD",
	}}
	client, err := newGitLabClient(cfg, gitlab.WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.Users.CurrentUser(); err != nil {
		t.Fatal(err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLocalHTTP(t *testing.T) {
	srv := server.NewMCPServer("gitlab-mcp", "test")
	srv.AddTool(mcp.NewTool("test_tool"), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("ok"), nil
	})
	const password = "test-local-mcp-password"
	auth, err := newHTTPPassword([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	handler := mcpHTTPHandler(srv, auth)

	call := func(method, host, origin, session, body string, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://"+host+"/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Session-Id", session)
		req.Header.Set("Origin", origin)
		for _, header := range headers {
			req.Header.Add("Authorization", header)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	const init = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}`
	const local = "127.0.0.1:8787"
	const bearer = "Bearer " + password
	for _, rejected := range []*httptest.ResponseRecorder{
		call(http.MethodPost, "external.example:8788", "", "", init, bearer),
		call(http.MethodPost, local, "https://external.example", "", init, bearer),
	} {
		if rejected.Code != http.StatusForbidden {
			t.Fatalf("expected HTTP 403, got %d: %s", rejected.Code, rejected.Body)
		}
	}
	assertUnauthorized := func(res *httptest.ResponseRecorder) {
		t.Helper()
		if res.Code != http.StatusUnauthorized ||
			res.Header().Get("WWW-Authenticate") != `Bearer realm="gitlab-mcp"` ||
			res.Header().Get("Mcp-Session-Id") != "" {
			t.Fatalf("expected a bearer challenge without a session, got HTTP %d: %s", res.Code, res.Body)
		}
	}
	digestAsBearer := "Bearer " + hex.EncodeToString(auth.digest)
	for _, headers := range [][]string{nil, {"Bearer wrong"}, {"Basic " + password}, {bearer, bearer}, {digestAsBearer}} {
		assertUnauthorized(call(http.MethodPost, local, "", "", init, headers...))
	}
	res := call(http.MethodPost, local, "", "", init, bearer)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "gitlab-mcp") {
		t.Fatalf("initialize returned HTTP %d: %s", res.Code, res.Body)
	}
	session := res.Header().Get("Mcp-Session-Id")
	if session == "" {
		t.Fatal("expected an MCP session ID")
	}
	const listTools = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	assertUnauthorized(call(http.MethodPost, local, "", session, listTools))
	assertUnauthorized(call(http.MethodGet, local, "", session, ""))
	assertUnauthorized(call(http.MethodDelete, local, "", session, ""))
	res = call(http.MethodPost, local, "", session, listTools, "bearer "+password)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "test_tool") {
		t.Fatalf("tools/list returned HTTP %d: %s", res.Code, res.Body)
	}
}

func TestHTTPToolProfiles(t *testing.T) {
	srv := server.NewMCPServer("gitlab-mcp", "test", server.WithToolFilter(filterProfileTools))
	catalog, err := tools.New(nil, nil, nil, nil, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	catalog.RegisterAll(srv)
	const password = "test-local-mcp-password"
	auth, err := newHTTPPassword([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	handler := mcpHTTPHandler(srv, auth)
	post := func(query, session, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp"+query, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+password)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	const init = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}`
	const list = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`

	for _, tc := range []struct {
		query string
		want  []string
		hide  []string
	}{
		{"", []string{"create_branch", "get_mr_changes", "get_job_log", "list_events", "create_mr_diff_note"}, nil},
		{"?profile=mr-author", []string{"get_mr", "create_branch", "commit_files", "create_mr"}, []string{"get_job_log", "create_mr_diff_note"}},
		{"?profile=code-review", []string{"get_mr", "get_mr_changes", "list_mr_discussions", "list_pipelines", "create_mr_diff_note"}, []string{"create_branch"}},
		{"?profile=ci-debug", []string{"get_mr", "get_job_log", "list_project_jobs"}, []string{"create_mr", "create_mr_diff_note"}},
	} {
		res := post(tc.query, "", init)
		session := res.Header().Get("Mcp-Session-Id")
		if res.Code != http.StatusOK || session == "" {
			t.Fatalf("%q initialize returned HTTP %d: %s", tc.query, res.Code, res.Body)
		}
		res = post(tc.query, session, list)
		var reply struct{ Result mcp.ListToolsResult }
		if err := json.Unmarshal(res.Body.Bytes(), &reply); res.Code != http.StatusOK || err != nil {
			t.Fatalf("%q tools/list returned HTTP %d: %s", tc.query, res.Code, res.Body)
		}
		hasTool := func(name string) bool {
			return slices.ContainsFunc(reply.Result.Tools, func(tool mcp.Tool) bool { return tool.Name == name })
		}
		for _, name := range tc.want {
			if !hasTool(name) {
				t.Errorf("%q omitted %q", tc.query, name)
			}
		}
		for _, name := range tc.hide {
			if hasTool(name) {
				t.Errorf("%q listed %q", tc.query, name)
			}
			res := post(tc.query, session, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"`+name+`"}}`)
			if !strings.Contains(res.Body.String(), "tool '"+name+"' not found") {
				t.Errorf("%q call to %q returned HTTP %d: %s", tc.query, name, res.Code, res.Body)
			}
		}
	}
	for _, query := range []string{"?profile=", "?profile=unknown", "?profile=ci-debug&profile=code-review"} {
		if res := post(query, "", init); res.Code != http.StatusBadRequest {
			t.Errorf("%q returned HTTP %d, want 400", query, res.Code)
		}
	}
}
