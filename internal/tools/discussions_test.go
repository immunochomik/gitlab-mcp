package tools

import (
	"context"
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

func TestListMRDiscussions(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != "GET" || r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/merge_requests/42/discussions" || r.URL.Query().Get("per_page") != "100" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		switch r.URL.Query().Get("page") {
		case "1":
			w.Header().Set("X-Next-Page", "2")
			fmt.Fprint(w, `[{"id":"inline","notes":[{"id":1,"author":{"username":"alice"},"body":"Fix this","resolvable":true,"resolved":true,"position":{"new_path":"src/main.go","new_line":12,"old_line":null}},{"id":2,"author":{"username":"bob"},"body":"Working on it","resolvable":true,"resolved":false}]},{"id":"resolved","notes":[{"id":3,"body":"Done","resolvable":true,"resolved":true,"position":{"new_path":"old.go","old_line":5}},{"id":4,"body":"Thanks"}]}]`)
		case "2":
			fmt.Fprint(w, `[{"id":"general","notes":[{"id":5,"body":"Looks good"}]}]`)
		default:
			t.Errorf("unexpected page: %s", r.URL)
		}
	}))
	defer srv.Close()
	tools := testTools(t, srv.URL)
	out, err := tools.listMRDiscussions(context.Background(), map[string]any{"project": srv.URL + "/group/root.git", "mr_iid": 42})
	if err != nil {
		t.Fatal(err)
	}
	var got []mrDiscussion
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	want := []mrDiscussion{
		{ID: "inline", Resolvable: true, Notes: []discussionNote{{ID: 1, Author: "alice", Body: "Fix this"}, {ID: 2, Author: "bob", Body: "Working on it"}}, Position: &discussionPosition{NewPath: "src/main.go", NewLine: ptr(int64(12))}},
		{ID: "resolved", Resolvable: true, Resolved: true, Notes: []discussionNote{{ID: 3, Body: "Done"}, {ID: 4, Body: "Thanks"}}, Position: &discussionPosition{NewPath: "old.go", OldLine: ptr(int64(5))}},
		{ID: "general", Notes: []discussionNote{{ID: 5, Body: "Looks good"}}},
	}
	if requests != 2 || !reflect.DeepEqual(got, want) || !strings.Contains(out, `"old_line": null`) {
		t.Fatalf("unexpected discussions (%d requests): %s", requests, out)
	}
}

func TestListMRDiscussionsEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `[]`) }))
	defer srv.Close()
	out, err := testTools(t, srv.URL).listMRDiscussions(context.Background(), map[string]any{"project": "group/root", "mr_iid": 42})
	if err != nil || out != "[]" {
		t.Fatalf("got %q, %v", out, err)
	}
}

func TestReplyToMRDiscussion(t *testing.T) {
	body := "  Fixed this\nwith more context.  "
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/merge_requests/42/discussions/thread-id/notes" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		if payload["body"] != body {
			t.Errorf("body = %#v", payload)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 9, "body": body, "author": map[string]string{"username": "bob"}})
	}))
	defer srv.Close()
	out, err := testTools(t, srv.URL).replyToMRDiscussion(context.Background(), map[string]any{"project": "group/root", "mr_iid": 42, "discussion_id": "thread-id", "body": body})
	if err != nil {
		t.Fatal(err)
	}
	var got discussionNote
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got != (discussionNote{ID: 9, Author: "bob", Body: body}) {
		t.Fatalf("unexpected reply: %s", out)
	}
}

func TestMRDiscussionValidationPolicyAndErrors(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, `{"message":"Not found"}`, 404)
	}))
	defer srv.Close()
	tools := testTools(t, srv.URL)
	tools.audit, _ = audit.New("")
	for _, spec := range tools.handlerSpecs() {
		if spec.name != policy.ListMRDiscussions && spec.name != policy.ReplyToMRDiscussion {
			continue
		}
		t.Run(spec.name, func(t *testing.T) {
			for _, iid := range []any{nil, 0, -1, 1.5, "42", json.Number("1.5")} {
				if _, err := spec.fn(context.Background(), map[string]any{"project": "group/root", "mr_iid": iid, "discussion_id": "thread-id", "body": "reply"}); err == nil {
					t.Errorf("accepted invalid iid: %v", iid)
				}
			}
			if spec.name == policy.ReplyToMRDiscussion {
				for _, args := range []map[string]any{
					{"project": "group/root", "mr_iid": 42, "body": "reply"},
					{"project": "group/root", "mr_iid": 42, "discussion_id": "  ", "body": "reply"},
					{"project": "group/root", "mr_iid": 42, "discussion_id": "thread-id"},
					{"project": "group/root", "mr_iid": 42, "discussion_id": "thread-id", "body": " \n"},
				} {
					if _, err := spec.fn(context.Background(), args); err == nil {
						t.Errorf("accepted invalid args: %v", args)
					}
				}
			}
			call := func(project string) string {
				req := mcp.CallToolRequest{}
				req.Params.Arguments = map[string]any{"project": project, "mr_iid": 42, "discussion_id": "thread-id", "body": "reply"}
				result, err := tools.wrap(spec)(context.Background(), req)
				if err != nil || !result.IsError {
					t.Fatalf("expected tool error: %#v, %v", result, err)
				}
				return result.Content[0].(mcp.TextContent).Text
			}
			before := requests
			call("group/root")
			tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, spec.name)
			call("")
			call("other/root")
			tools.cfg.Projects[0].Deny = []string{spec.name}
			call("group/root")
			if requests != before {
				t.Fatal("invalid or denied calls reached GitLab")
			}
			tools.cfg.Projects[0].Deny = nil
			if out := call("group/root"); !strings.Contains(out, "404") || requests != before+1 {
				t.Fatalf("upstream error missing: %s", out)
			}
		})
	}
}
