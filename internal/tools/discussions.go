package tools

import (
	"context"
	"errors"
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

func discussionMRIID(args map[string]any) (int64, error) {
	iid := getInt(args, "mr_iid")
	if iid <= 0 {
		return 0, errors.New("mr_iid must be a positive integer")
	}
	if value, ok := args["mr_iid"].(float64); ok && value != float64(iid) {
		return 0, errors.New("mr_iid must be a positive integer")
	}
	return iid, nil
}

func (t *Tools) listMRDiscussions(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	iid, err := discussionMRIID(args)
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
			// General comments are neither resolvable nor resolved. A thread is
			// resolved only when every resolvable note has been resolved.
			item.Resolved = item.Resolvable && allResolved
			out = append(out, item)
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
	iid, err := discussionMRIID(args)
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
