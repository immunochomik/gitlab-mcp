package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPipelineVariablesAreNotLogged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	args := map[string]any{"ref": "main", "variables_json": `[{"key":"TOKEN","value":"secret"}]`}
	logger.Log("create_pipeline", "group/root", args, nil)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record entry
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if record.Args["variables_json"] != "[REDACTED]" || record.Args["ref"] != "main" || !record.OK {
		t.Fatalf("unexpected audit record: %s", data)
	}
	if args["variables_json"] == "[REDACTED]" {
		t.Fatal("logging modified the original arguments")
	}
}
