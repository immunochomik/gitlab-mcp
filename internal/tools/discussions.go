package tools

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

type discussionNote struct {
	ID     int64  `json:"id"`
	Author string `json:"author"`
	Body   string `json:"body"`
}

type discussionPosition struct {
	NewPath string `json:"new_path"`
	NewLine *int64 `json:"new_line"`
	OldLine *int64 `json:"old_line"`
}

type mrDiscussion struct {
	ID         string              `json:"id"`
	Resolvable bool                `json:"resolvable"`
	Resolved   bool                `json:"resolved"`
	Notes      []discussionNote    `json:"notes"`
	Position   *discussionPosition `json:"position,omitempty"`
}

func positiveDiscussionInt(args map[string]any, key string) (int64, error) {
	n := getInt(args, key)
	value, isFloat := args[key].(float64)
	if n <= 0 || (isFloat && value != float64(n)) {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return n, nil
}

func summarizeDiscussion(d *gitlab.Discussion) mrDiscussion {
	item := mrDiscussion{ID: d.ID, Notes: []discussionNote{}}
	allResolved := true
	for _, n := range d.Notes {
		item.Notes = append(item.Notes, discussionNote{ID: n.ID, Author: n.Author.Username, Body: n.Body})
		if n.Resolvable {
			item.Resolvable = true
			allResolved = allResolved && n.Resolved
		}
		if item.Position == nil && n.Position != nil {
			pos := n.Position
			item.Position = &discussionPosition{NewPath: pos.NewPath}
			if pos.NewLine != 0 {
				item.Position.NewLine = ptr(pos.NewLine)
			}
			if pos.OldLine != 0 {
				item.Position.OldLine = ptr(pos.OldLine)
			}
		}
	}
	item.Resolved = item.Resolvable && allResolved
	return item
}

func (t *Tools) createMRDiffNote(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	iid, err := positiveDiscussionInt(args, "mr_iid")
	if err != nil {
		return "", err
	}
	body := getString(args, "body")
	if strings.TrimSpace(body) == "" {
		return "", errors.New("body must not be empty")
	}
	newPath := getString(args, "new_path")
	if strings.TrimSpace(newPath) == "" {
		return "", errors.New("new_path must not be empty")
	}
	oldPath := newPath
	if _, ok := args["old_path"]; ok {
		oldPath = getString(args, "old_path")
		if strings.TrimSpace(oldPath) == "" {
			return "", errors.New("old_path must not be empty")
		}
	}
	position := &gitlab.PositionOptions{
		PositionType: ptr("text"),
		NewPath:      ptr(newPath),
		OldPath:      ptr(oldPath),
	}
	if _, ok := args["new_line"]; ok {
		line, err := positiveDiscussionInt(args, "new_line")
		if err != nil {
			return "", err
		}
		position.NewLine = ptr(line)
	}
	if _, ok := args["old_line"]; ok {
		line, err := positiveDiscussionInt(args, "old_line")
		if err != nil {
			return "", err
		}
		position.OldLine = ptr(line)
	}
	if position.NewLine == nil && position.OldLine == nil {
		return "", errors.New("at least one of new_line or old_line is required")
	}

	mr, _, err := t.gl.MergeRequests.GetMergeRequest(p, iid, &gitlab.GetMergeRequestsOptions{}, gitlab.WithContext(ctx))
	if err != nil {
		return "", fmt.Errorf("get merge request diff refs: %w", err)
	}
	refs := mr.DiffRefs
	if refs.BaseSha == "" || refs.StartSha == "" || refs.HeadSha == "" {
		return "", errors.New("merge request diff refs are incomplete; try again when GitLab has prepared the diff")
	}
	position.BaseSHA = ptr(refs.BaseSha)
	position.StartSHA = ptr(refs.StartSha)
	position.HeadSHA = ptr(refs.HeadSha)

	// A failed response can follow a successful write. Avoid posting twice.
	noRetry := gitlab.WithRequestRetry(func(context.Context, *http.Response, error) (bool, error) {
		return false, nil
	})
	discussion, _, err := t.gl.Discussions.CreateMergeRequestDiscussion(p, iid, &gitlab.CreateMergeRequestDiscussionOptions{
		Body: ptr(body), Position: position,
	}, gitlab.WithContext(ctx), noRetry)
	if err != nil {
		return "", err
	}
	return toJSON(summarizeDiscussion(discussion)), nil
}

func (t *Tools) listMRDiscussions(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	iid, err := positiveDiscussionInt(args, "mr_iid")
	if err != nil {
		return "", err
	}
	opts := &gitlab.ListMergeRequestDiscussionsOptions{ListOptions: gitlab.ListOptions{Page: 1, PerPage: 100}}
	out := []mrDiscussion{}
	for {
		discussions, resp, err := t.gl.Discussions.ListMergeRequestDiscussions(p, iid, opts, gitlab.WithContext(ctx))
		if err != nil {
			return "", err
		}
		for _, d := range discussions {
			out = append(out, summarizeDiscussion(d))
		}
		if resp == nil || resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}
	return toJSON(out), nil
}

func (t *Tools) replyToMRDiscussion(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	iid, err := positiveDiscussionInt(args, "mr_iid")
	if err != nil {
		return "", err
	}
	id := getString(args, "discussion_id")
	if strings.TrimSpace(id) == "" {
		return "", errors.New("discussion_id must not be empty")
	}
	body := getString(args, "body")
	if strings.TrimSpace(body) == "" {
		return "", errors.New("body must not be empty")
	}
	note, _, err := t.gl.Discussions.AddMergeRequestDiscussionNote(p, iid, id, &gitlab.AddMergeRequestDiscussionNoteOptions{Body: ptr(body)}, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return toJSON(discussionNote{ID: note.ID, Author: note.Author.Username, Body: note.Body}), nil
}
