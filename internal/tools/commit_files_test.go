package tools

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"gitlab-mcp/internal/audit"
	"gitlab-mcp/internal/policy"
)

func commitArgs(files string) map[string]any {
	return map[string]any{"project": "group/root", "branch": "feature/scan", "commit_message": "Gate scan jobs", "files_json": files}
}

func TestCommitFilesPatchPreservesUntouchedContent(t *testing.T) {
	const original = "# Keep this comment\r\njob:\r\n  script: build\r\n  when: manual\r\nother:\r\n  script: test\r\n"
	const expected = "# Keep this comment\r\njob:\r\n  script: scan\r\n  rules:\r\n    - if: $CVE_SCAN_ONLY\r\nother:\r\n  script: test\r\n"
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch r.Method {
		case http.MethodGet:
			if requests != 1 || r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/repository/files/%2Egitlab-ci%2Eyml" || r.URL.Query().Get("ref") != "feature/scan" {
				t.Errorf("unexpected read: %s", r.URL)
			}
			fmt.Fprintf(w, `{"content":%q,"last_commit_id":"file-sha"}`, base64.StdEncoding.EncodeToString([]byte(original)))
		case http.MethodPost:
			if requests != 2 || r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/repository/commits" {
				t.Errorf("unexpected commit: %s", r.URL)
			}
			var payload map[string]any
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error(err)
				return
			}
			want := map[string]any{
				"branch": "feature/scan", "commit_message": "Gate scan jobs",
				"actions": []any{
					map[string]any{"action": "update", "file_path": ".gitlab-ci.yml", "content": expected, "last_commit_id": "file-sha"},
					map[string]any{"action": "create", "file_path": "new.txt", "content": "created"},
					map[string]any{"action": "update", "file_path": "full.txt", "content": ""},
					map[string]any{"action": "delete", "file_path": "old.txt"},
				},
			}
			if !reflect.DeepEqual(payload, want) {
				t.Errorf("commit payload = %#v, want %#v", payload, want)
			}
			fmt.Fprint(w, `{"id":"new-sha","message":"Gate scan jobs"}`)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.GetFile)
	out, err := tools.commitFiles(context.Background(), commitArgs(`[
		{"path":".gitlab-ci.yml","action":"patch","edits":[
			{"old_text":"  script: build\r\n","new_text":"  script: scan\r\n"},
			{"old_text":"  script: scan\r\n  when: manual","new_text":"  script: scan\r\n  rules:\r\n    - if: $CVE_SCAN_ONLY"}
		]},
		{"path":"new.txt","content":"created"},
		{"path":"full.txt","action":"update","content":""},
		{"path":"old.txt","action":"delete"}
	]`))
	var result map[string]any
	if decodeErr := json.Unmarshal([]byte(out), &result); decodeErr != nil {
		t.Fatalf("invalid result %q: %v (handler error: %v)", out, decodeErr, err)
	}
	if err != nil || requests != 2 || result["commit_id"] != "new-sha" {
		t.Fatalf("result = %s, error = %v, requests = %d", out, err, requests)
	}
}

func TestCommitFilesPatchRejectsInvalidInputBeforeRequests(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests++ }))
	defer server.Close()
	tools := testTools(t, server.URL)
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.GetFile)
	for _, files := range []string{
		`null`, `[]`, `{}`, `[null]`,
		`[{"path":"ci","action":"patch"}]`,
		`[{"path":"ci","action":"patch","edits":[]}]`,
		`[{"path":"ci","action":"patch","edits":[null]}]`,
		`[{"path":"ci","action":"patch","edits":[{"new_text":"x"}]}]`,
		`[{"path":"ci","action":"patch","edits":[{"old_text":"","new_text":"x"}]}]`,
		`[{"path":"ci","action":"patch","edits":[{"old_text":"x"}]}]`,
		`[{"path":"ci","action":"patch","content":"","edits":[{"old_text":"x","new_text":"y"}]}]`,
		`[{"path":"ci","action":"update","edits":[{"old_text":"x","new_text":"y"}]}]`,
		`[{"path":"ci","action":"patch","edits":[{"old_text":"x","new_text":"y"}]},{"path":"ci","action":"delete"}]`,
		`[{"path":"ci","action":"patch","edits":[{"old_text":"x","new_text":"y"}]},{"path":"other","action":"invalid"}]`,
	} {
		if _, err := tools.commitFiles(context.Background(), commitArgs(files)); err == nil {
			t.Errorf("expected invalid input error for %s", files)
		}
	}
	for _, key := range []string{"branch", "commit_message"} {
		args := commitArgs(`[{"path":"ci","action":"patch","edits":[{"old_text":"x","new_text":"y"}]}]`)
		args[key] = " "
		if _, err := tools.commitFiles(context.Background(), args); err == nil {
			t.Errorf("expected missing %s error", key)
		}
	}
	if requests != 0 {
		t.Fatalf("invalid input sent %d requests", requests)
	}
}

func TestCommitFilesPatchErrorsNeverCommit(t *testing.T) {
	for _, tc := range []struct {
		name, response, want string
		status               int
	}{
		{"missing match", `{"content":"b3RoZXI=","last_commit_id":"sha"}`, "exactly once", 200},
		{"ambiguous match", `{"content":"eCB4","last_commit_id":"sha"}`, "exactly once", 200},
		{"invalid encoding", `{"content":"!","last_commit_id":"sha"}`, "decode patch file", 200},
		{"invalid UTF-8", `{"content":"/3g=","last_commit_id":"sha"}`, "UTF-8", 200},
		{"missing revision", `{"content":"eA=="}`, "last_commit_id", 200},
		{"missing file", `{"message":"404 File Not Found"}`, "404", 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.Method != http.MethodGet {
					t.Error("failed patch attempted a commit")
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.response)
			}))
			defer server.Close()
			tools := testTools(t, server.URL)
			tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.GetFile)
			_, err := tools.commitFiles(context.Background(), commitArgs(`[{"path":"new","content":"new"},{"path":"ci","action":"patch","edits":[{"old_text":"x","new_text":""}]}]`))
			if err == nil || !strings.Contains(err.Error(), tc.want) || requests != 1 {
				t.Fatalf("error = %v, requests = %d", err, requests)
			}
		})
	}
}

func TestCommitFilesPatchDeletesTextAndPropagatesConcurrentChange(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method == http.MethodGet {
			fmt.Fprintf(w, `{"content":%q,"last_commit_id":"original-sha"}`, base64.StdEncoding.EncodeToString([]byte("before\nremove\nafter\n")))
			return
		}
		var payload struct {
			Actions []struct {
				Content      string `json:"content"`
				LastCommitID string `json:"last_commit_id"`
			} `json:"actions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		if len(payload.Actions) != 1 || payload.Actions[0].Content != "before\nafter\n" || payload.Actions[0].LastCommitID != "original-sha" {
			t.Errorf("unexpected guarded deletion: %#v", payload)
		}
		http.Error(w, `{"message":"The file has changed since you started editing it"}`, http.StatusBadRequest)
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.GetFile)
	_, err := tools.commitFiles(context.Background(), commitArgs(`[{"path":"ci","action":"patch","edits":[{"old_text":"remove\n","new_text":""}]}]`))
	if err == nil || !strings.Contains(err.Error(), "400") || requests != 2 {
		t.Fatalf("expected conflict without retry: error = %v, requests = %d", err, requests)
	}
}

func TestCommitFilesPatchRequiresReadAndWritePolicy(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests++ }))
	defer server.Close()
	tools := testTools(t, server.URL)
	tools.audit, _ = audit.New("")
	var spec handlerSpec
	for _, candidate := range tools.handlerSpecs() {
		if candidate.name == policy.CommitFiles {
			spec = candidate
		}
	}
	if spec.fn == nil {
		t.Fatal("commit_files is not registered")
	}
	args := commitArgs(`[{"path":"ci","action":"patch","edits":[{"old_text":"x","new_text":"y"}]}]`)
	call := func() {
		t.Helper()
		req := mcp.CallToolRequest{}
		req.Params.Arguments = args
		result, err := tools.wrap(spec)(context.Background(), req)
		if err != nil || !result.IsError {
			t.Fatalf("expected policy error, got %#v, %v", result, err)
		}
	}
	call() // No commit_files permission.
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.CommitFiles)
	call() // No get_file permission.
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.GetFile)
	tools.cfg.Projects[0].Deny = []string{policy.GetFile}
	call() // Explicit read deny.
	tools.cfg.Projects[0].Deny = nil
	args["project"] = "unknown/repo"
	call()
	if requests != 0 {
		t.Fatalf("denied patches sent %d requests", requests)
	}
}
