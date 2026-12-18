package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const (
	olderSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	newerSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestStableVersionOrderingAndAncestry(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tags":
			if r.URL.Query().Get("page") == "1" {
				rows := make([]map[string]any, 100)
				for i := range rows {
					rows[i] = map[string]any{"name": fmt.Sprintf("v0.9.%d", i), "commit": map[string]string{"sha": olderSHA}}
				}
				_ = json.NewEncoder(w).Encode(rows)
				return
			}
			fmt.Fprintf(w, `[{"name":"v1.3.0-beta.1","commit":{"sha":%q}},{"name":"v0.10.0","commit":{"sha":%q}},{"name":"current","commit":{"sha":%q}},{"name":"v1.0","commit":{"sha":%q}}]`, olderSHA, newerSHA, olderSHA, olderSHA)
		case "/commits/v0.9.1":
			fmt.Fprintf(w, `{"sha":%q}`, olderSHA)
		case "/commits/main":
			fmt.Fprintf(w, `{"sha":%q}`, newerSHA)
		case "/compare/" + olderSHA + "..." + newerSHA:
			fmt.Fprint(w, `{"status":"ahead"}`)
		case "/compare/" + newerSHA + "..." + olderSHA:
			fmt.Fprint(w, `{"status":"behind"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	endpoint := server.URL + "/commits/main"
	check := func(identity buildIdentity, channel string) updateStatus {
		status, err := checkChannel(t.Context(), server.Client(), endpoint, identity, channel)
		require.NoError(t, err)
		return status
	}
	status := check(buildIdentity{Version: "v0.9.1"}, "auto")
	require.Equal(t, "stable", status.Channel)
	require.Equal(t, updateStateOutdated, status.State)
	require.Equal(t, "v0.10.0", status.Latest)
	require.Equal(t, newerSHA, status.LatestRevision)
	require.NoError(t, verifyUpgradeDirection(t.Context(), server.Client(), endpoint, status))
	status.CurrentRevision, status.LatestRevision = newerSHA, olderSHA
	require.ErrorContains(t, verifyUpgradeDirection(t.Context(), server.Client(), endpoint, status), "downgrade")
	require.Equal(t, updateStateLatest, check(buildIdentity{Version: "v0.10.0"}, "stable").State)
	require.Equal(t, updateStateAhead, check(buildIdentity{Version: "v0.11.1", Revision: olderSHA}, "auto").State)
	require.Equal(t, "main", check(buildIdentity{Version: "v0.9.1"}, "main").Channel)
	require.Equal(t, "main", check(buildIdentity{Version: "v0.9.2-0.20260502123456-aaaaaaaaaaaa"}, "auto").Channel)
	_, err := checkChannel(t.Context(), server.Client(), endpoint, buildIdentity{Version: "v0.10.0", Revision: olderSHA}, "auto")
	require.ErrorContains(t, err, "different revision")
	_, err = checkChannel(t.Context(), server.Client(), endpoint, buildIdentity{}, "unrecognized")
	require.ErrorContains(t, err, "invalid channel")
}

func TestNoInstallFromMalformedResponses(t *testing.T) {
	for _, content := range []string{
		`[{"name":"v1.0.0-rc.1","commit":{"sha":"bad"}}]`,
		`[{"name":"v0.3.0","commit":{"sha":"abcdef012345"}}]`,
		"[]", "not JSON",
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, content) }))
		_, _, err := latestStable(t.Context(), server.Client(), server.URL)
		server.Close()
		require.Error(t, err)
	}
}

func TestStartupThrottleAndFreshManualCheck(t *testing.T) {
	defer setUpdateGlobalsForTest(t)()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprintf(w, `{"sha":%q}`, newerSHA)
	}))
	defer server.Close()
	version = "v0.1.0-20251212120000-aaaaaaaaaaaa"
	updateCheckURL = server.URL
	var notice, status bytes.Buffer
	cmd := &cobra.Command{Use: "scan"}
	cmd.SetErr(&notice)
	cmd.SetOut(&status)
	notifyUpdateStatus(cmd, nil)
	notifyUpdateStatus(cmd, nil)
	require.Equal(t, int32(1), calls.Load())
	require.Equal(t, 1, strings.Count(notice.String(), "update available"))
	require.Empty(t, status.String())
	updateJSON = true
	require.NoError(t, runUpdate(cmd, nil))
	require.Equal(t, int32(2), calls.Load())
	var result updateStatus
	require.NoError(t, json.Unmarshal(status.Bytes(), &result))
	require.Equal(t, updateStateOutdated, result.State)
	require.Equal(t, newerSHA, result.LatestRevision)
	path := updateStampPath()
	require.False(t, recentUpdateCheck(path, "other build"))
	old := time.Now().Add(-25 * time.Hour)
	require.NoError(t, os.Chtimes(path, old, old))
	notifyUpdateStatus(cmd, nil)
	require.Equal(t, int32(3), calls.Load())
}

func TestUpgradeDryRunAndRateLimit(t *testing.T) {
	defer setUpdateGlobalsForTest(t)()
	var limited atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limited.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/compare/") {
			fmt.Fprint(w, `{"status":"ahead"}`)
			return
		}
		fmt.Fprintf(w, `{"sha":%q}`, newerSHA)
	}))
	defer server.Close()
	version = "v0.1.0-20251212120000-aaaaaaaaaaaa"
	updateCheckURL = server.URL + "/commits/main"
	updateDryRun = true
	var out bytes.Buffer
	cmd := &cobra.Command{Use: "upgrade"}
	cmd.SetOut(&out)
	t.Setenv("PATH", t.TempDir())
	require.NoError(t, runUpdate(cmd, nil))
	require.Contains(t, out.String(), "@"+newerSHA)
	require.Contains(t, out.String(), "No files changed")
	require.NotContains(t, out.String(), "update installed")
	limited.Store(true)
	require.ErrorContains(t, runUpdate(cmd, nil), "429")
}

func TestCandidateIdentityAndMovedTag(t *testing.T) {
	info := &buildinfo.BuildInfo{
		Path: updatePackage, Main: debug.Module{Path: updateModule, Version: "v0.3.0"},
		Settings: []debug.BuildSetting{{Key: "GOOS", Value: runtime.GOOS}, {Key: "GOARCH", Value: runtime.GOARCH}},
	}
	require.NoError(t, validateBuild(info, false))
	require.Error(t, validateBuild(info, true))
	info.Settings = append(info.Settings, debug.BuildSetting{Key: "-tags", Value: "custom,vectorscan"}, debug.BuildSetting{Key: "CGO_ENABLED", Value: "1"})
	require.NoError(t, validateBuild(info, true))
	require.Error(t, validateBuild(info, false))
	info.Path = "example.test/unrelated"
	require.Error(t, validateBuild(info, true))
	info.Path = updatePackage
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, `{"sha":%q}`, newerSHA) }))
	defer server.Close()
	status := updateStatus{Channel: "stable", Latest: "v0.3.0", LatestRevision: newerSHA}
	check := func() error { return verifyCandidate(t.Context(), server.Client(), server.URL, status, info) }
	require.NoError(t, check())
	status.LatestRevision = olderSHA
	require.Error(t, check())
	info.Main.Version = "v0.3.1-0.20260622150000-aaaaaaaaaaaa"
	require.Error(t, check())
	status.Channel = "main"
	require.NoError(t, check())
	info.Settings = append(info.Settings, debug.BuildSetting{Key: "vcs.modified", Value: "true"})
	require.Error(t, check())
}

func TestReplacementAndBackupGuards(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "leaklens")
	backup := previousBinary(target)
	candidate := filepath.Join(t.TempDir(), "staged")
	write := func(path, s string) { require.NoError(t, os.WriteFile(path, []byte(s), 0755)) }
	read := func(path string) string { b, err := os.ReadFile(path); require.NoError(t, err); return string(b) }
	write(target, "original")
	write(candidate, "candidate")
	write(backup, "unrelated")
	original, err := os.Stat(target)
	require.NoError(t, err)
	require.ErrorContains(t, replaceWithBackup(target, candidate, original), "unrelated backup")
	require.Equal(t, "original", read(target))
	require.Equal(t, "unrelated", read(backup))
	require.Error(t, rollbackUpdate(target, false, &bytes.Buffer{}))
	require.NoError(t, os.Remove(backup))
	require.NoError(t, replaceWithBackup(target, candidate, original))
	require.Equal(t, "candidate", read(target))
	require.Equal(t, "original", read(backup))
	require.ErrorContains(t, replaceWithBackup(target, candidate, original), "changed")
}

func TestUpdateFailureLeavesInstalledFileAlone(t *testing.T) {
	defer setUpdateGlobalsForTest(t)()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"status":"ahead"}`) }))
	defer server.Close()
	updateCheckURL = server.URL
	dir := t.TempDir()
	target := filepath.Join(dir, "leaklens")
	require.NoError(t, os.WriteFile(target, []byte("original"), 0755))
	spec := updateInstallSpecForBuild(false, newerSHA)
	spec.Status = updateStatus{CurrentRevision: olderSHA, LatestRevision: newerSHA}
	spec.Target = target
	t.Setenv("PATH", dir)
	var out bytes.Buffer
	require.ErrorContains(t, runUpdateInstallCommand(t.Context(), spec, &out, &out), "building checked revision")
	b, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "original", string(b))
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, files, 1)
}
