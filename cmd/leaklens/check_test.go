package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dinosn/leaklens/pkg/sarif"
	"github.com/stretchr/testify/require"
)

func executeCheck(t *testing.T, args ...string) (string, error) {
	t.Helper()
	previous := quiet
	quiet = false
	defer func() { quiet = previous }()
	cmd := newCheckCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs(args)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	err := cmd.Execute()
	return buf.String(), err
}

func TestCheckCli(t *testing.T) {
	dir := t.TempDir()
	value := strings.Repeat("Test9n", 5) + "42"
	raw := `{"apiKey":"` + value + `"}`
	encoded := base64.StdEncoding.EncodeToString([]byte(raw))
	write := func(path, data string) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, path), []byte(data), 0600))
	}
	write("a.json", raw)
	write("b.txt", encoded)
	write("c.map", raw)
	write("binary.dat", "\x00"+raw)
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".git"), 0700))
	write(".git/file", raw)
	if err := os.Symlink(filepath.Join(dir, "a.json"), filepath.Join(dir, "link")); err != nil {
		t.Skip("symlinks unavailable")
	}
	for _, format := range []string{"human", "json", "sarif"} {
		out, err := executeCheck(t, dir, "-f", format, "--max-decode-depth", "1", "--exclude", "*.map", "--fail-on", "medium")
		require.NoError(t, err)
		for _, bad := range []string{value, encoded, "Azure Notification", "Azure Cognitive", "validation_result", "fingerprints"} {
			require.NotContains(t, out, bad)
		}
		require.Contains(t, out, "Configuration literal")
		require.Contains(t, out, "base64")
		switch format {
		case "json":
			var s checkSummary
			require.NoError(t, json.Unmarshal([]byte(out), &s))
			require.Equal(t, 2, s.Files)
			require.Equal(t, 4, s.Skipped)
			require.Len(t, s.Findings, 2)
			require.NotNil(t, s.Findings[1].DecodedOffset)
			require.Equal(t, "low", s.Findings[1].Detection.Confidence)
		case "sarif":
			require.NotContains(t, out, `"snippet"`)
			var r sarif.Report
			require.NoError(t, json.Unmarshal([]byte(out), &r))
			require.Len(t, r.Runs, 1)
			run := r.Runs[0]
			require.Equal(t, "0.3.1", run.Tool.Driver.Version)
			require.Len(t, run.Tool.Driver.Rules, 1)
			require.Len(t, run.Results, 2)
			require.Equal(t, "note", run.Results[0].Level)
			require.Equal(t, 1, run.Results[1].Properties.Depth)
		}
	}
	out, err := executeCheck(t, filepath.Join(dir, "a.json"), "--fail-on", "low", "-f", "json")
	require.ErrorContains(t, err, "confidence threshold")
	require.True(t, json.Valid([]byte(out)))
	require.NotContains(t, out, value)
}

func TestCheckRejectsInvalidOptions(t *testing.T) {
	for _, args := range [][]string{{"https://example.test"}, {"file", "--max-decode-depth", "3"}, {"file", "--format", "unknown"}, {"file", "--fail-on", "no"}, {"file", "--timeout", "0s"}, {"file", "--exclude", "["}} {
		_, err := executeCheck(t, args...)
		require.Error(t, err)
	}
}
