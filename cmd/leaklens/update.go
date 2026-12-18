package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/mod/semver"
)

const defaultUpdateCheckURL = "https://api.github.com/repos/dinosn/leaklens/commits/main"

var (
	updateCheckURL           = defaultUpdateCheckURL
	updateCheckTimeout       = 1500 * time.Millisecond
	manualUpdateCheckTimeout = 10 * time.Second
	updateInstallRunner      = runUpdateInstallCommand
	updateInstall            bool
	updateDryRun             bool
	updateRollback           bool
	updateJSON               bool
	updateChannel            string
	updateStampPath          = defaultUpdateStampPath
)

type updateState string

const (
	updateStateLatest   updateState = "latest"
	updateStateOutdated updateState = "outdated"
	updateStateUnknown  updateState = "unknown"
	updateStateAhead    updateState = "ahead"
)

type buildIdentity struct {
	Version  string
	Revision string
}

type updateStatus struct {
	State           updateState `json:"state"`
	Channel         string      `json:"channel"`
	Current         string      `json:"current"`
	CurrentRevision string      `json:"current_revision,omitempty"`
	Latest          string      `json:"latest"`
	LatestRevision  string      `json:"latest_revision,omitempty"`
	LatestURL       string      `json:"url,omitempty"`
}

type latestMainResponse struct {
	SHA     string `json:"sha"`
	HTMLURL string `json:"html_url"`
}

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Check for an update, optionally install it",
	Args:  cobra.NoArgs,
	RunE:  runUpdate,
}
var upgradeCmd = &cobra.Command{
	Use:   "upgrade",
	Short: "Install a verified update or restore the previous local build",
	Args:  cobra.NoArgs,
	RunE:  runUpdate,
}

func init() {
	for _, cmd := range []*cobra.Command{updateCmd, upgradeCmd} {
		cmd.Flags().StringVar(&updateChannel, "channel", "auto", "Update channel (auto, stable, main)")
		cmd.Flags().BoolVar(&updateDryRun, "dry-run", false, "Show the target and installation plan without writing files")
	}
	updateCmd.Flags().BoolVar(&updateInstall, "install", false, "Install the checked build (same as upgrade)")
	updateCmd.Flags().BoolVar(&updateJSON, "json", false, "Print machine-readable update status")
	updateCmd.MarkFlagsMutuallyExclusive("json", "install")
	updateCmd.MarkFlagsMutuallyExclusive("json", "dry-run")
	upgradeCmd.Flags().BoolVar(&updateRollback, "rollback", false, "Restore the previous build without network access")
	upgradeCmd.MarkFlagsMutuallyExclusive("rollback", "channel")
}

func runUpdate(cmd *cobra.Command, args []string) error {
	if updateRollback {
		target, err := runningExecutable()
		if err != nil {
			return err
		}
		return rollbackUpdate(target, updateDryRun, cmd.OutOrStdout())
	}
	ctx, cancel := context.WithTimeout(commandContext(cmd), manualUpdateCheckTimeout)
	defer cancel()
	status, err := checkChannel(ctx, http.DefaultClient, updateCheckURL, currentBuildIdentity(), updateChannel)
	if err != nil {
		return err
	}
	if updateJSON {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(status)
	}
	applying := cmd.Name() == "upgrade" || updateInstall || updateDryRun
	printUpdateStatusTo(cmd.OutOrStdout(), status, !applying)
	if applying {
		return installUpdate(cmd, status, updateDryRun)
	}
	return nil
}

// Only throttle automatic notifications. Never make an install decision from disk.
func defaultUpdateStampPath() string {
	base, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(base, "leaklens", "last-update-check")
}

func recentUpdateCheck(path, identity string) bool {
	if path == "" {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 512 {
		return false
	}
	if age := time.Since(info.ModTime()); age < 0 || age >= 24*time.Hour {
		return false
	}
	b, err := os.ReadFile(path)
	return err == nil && string(b) == identity
}

func recordUpdateCheck(path, identity string) {
	if path == "" || os.MkdirAll(filepath.Dir(path), 0700) != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(path), "check-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(identity)
	if closeErr := f.Close(); err == nil && closeErr == nil {
		_ = os.Rename(f.Name(), path)
	}
}

func notifyUpdateStatus(cmd *cobra.Command, args []string) {
	if shouldSkipUpdateCheck(cmd) {
		return
	}

	current := currentBuildIdentity()
	stamp := updateStampPath()
	identity := current.Version + " " + current.Revision
	if !verbose && recentUpdateCheck(stamp, identity) {
		return
	}
	ctx, cancel := context.WithTimeout(commandContext(cmd), updateCheckTimeout)
	defer cancel()

	status, err := checkChannel(ctx, http.DefaultClient, updateCheckURL, current, "auto")
	if err != nil {
		if verbose {
			fmt.Fprintf(cmd.ErrOrStderr(), "LeakLens update check unavailable: %v\n", err)
		}
		return
	}
	if status.State != updateStateUnknown {
		recordUpdateCheck(stamp, identity)
	}
	if shouldPrintStartupUpdateStatus(status) {
		printUpdateStatusTo(cmd.ErrOrStderr(), status, true)
	}
}

func shouldSkipUpdateCheck(cmd *cobra.Command) bool {
	if quiet || updateCheckDisabled || updateCheckDisabledByEnv() {
		return true
	}
	if cmd == nil {
		return true
	}
	if cmd.Name() == "check" || cmd.Name() == "upgrade" || cmd.Name() == "update" {
		return true
	}
	if cmd.CommandPath() == versionCmd.CommandPath() {
		return true
	}
	return false
}

func commandContext(cmd *cobra.Command) context.Context {
	if cmd == nil {
		return context.Background()
	}
	ctx := cmd.Context()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func updateCheckDisabledByEnv() bool {
	value := strings.TrimSpace(os.Getenv("LEAKLENS_NO_UPDATE_CHECK"))
	if value == "" {
		return false
	}
	disabled, err := strconv.ParseBool(value)
	if err != nil {
		return false
	}
	return disabled
}

func shouldPrintStartupUpdateStatus(status updateStatus) bool {
	if verbose {
		return true
	}
	return status.State == updateStateOutdated
}

func currentBuildIdentity() buildIdentity {
	return buildIdentity{
		Version:  currentVersionBase(),
		Revision: currentBuildRevision(),
	}
}

func currentBuildRevision() string {
	for _, setting := range currentBuildSettings() {
		if setting.Key == "vcs.revision" {
			return strings.TrimSpace(setting.Value)
		}
	}
	return ""
}

func checkForUpdates(ctx context.Context, client *http.Client, endpoint string, current buildIdentity) (updateStatus, error) {
	if client == nil {
		client = http.DefaultClient
	}

	latest, err := fetchCommit(ctx, client, endpoint)
	if err != nil {
		return updateStatus{}, err
	}
	if latest.SHA == "" {
		return classifyUpdateStatus(current, "", "")
	}

	current = resolveCurrentTaggedRevision(ctx, client, endpoint, current)
	return classifyUpdateStatus(current, latest.SHA, strings.TrimSpace(latest.HTMLURL))
}

// Fetch only repository metadata. A missing commit yields an unknown status.
func fetchCommit(ctx context.Context, client *http.Client, endpoint string) (latestMainResponse, error) {
	var result latestMainResponse
	err := githubJSON(ctx, client, endpoint, &result)
	if err == errRefNotFound {
		return latestMainResponse{}, nil
	}
	if err == nil && !validCommit(result.SHA) {
		return latestMainResponse{}, fmt.Errorf("invalid GitHub commit ID")
	}
	return result, err
}

var errRefNotFound = fmt.Errorf("GitHub ref not found")

func githubJSON(ctx context.Context, client *http.Client, endpoint string, dst any) error {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("creating update request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "leaklens")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("checking GitHub: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		return errRefNotFound
	case http.StatusForbidden, http.StatusTooManyRequests:
		return fmt.Errorf("GitHub refused the update check (HTTP %d), check access or retry after the rate limit resets", resp.StatusCode)
	case http.StatusOK:
	default:
		return fmt.Errorf("checking GitHub: HTTP %d", resp.StatusCode)
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(dst); err != nil {
		return fmt.Errorf("decoding GitHub response: %w", err)
	}
	return nil
}

func validCommit(sha string) bool { return len(sha) == 40 && normalizeRevision(sha) == sha }

func repoAPI(endpoint string) string {
	base, _, _ := strings.Cut(endpoint, "/commits/")
	return strings.TrimRight(base, "/")
}

func checkChannel(ctx context.Context, client *http.Client, endpoint string, current buildIdentity, channel string) (updateStatus, error) {
	if channel == "auto" {
		channel = "main"
		if currentReleaseTag(current.Version) != "" {
			channel = "stable"
		}
	}
	switch channel {
	case "main":
		return checkForUpdates(ctx, client, endpoint, current)
	case "stable":
	default:
		return updateStatus{}, fmt.Errorf("invalid channel %q (use auto, stable or main)", channel)
	}
	tag, sha, err := latestStable(ctx, client, endpoint)
	if err != nil {
		return updateStatus{}, err
	}
	installed := currentReleaseTag(current.Version)
	if installed == tag && current.Revision == "" {
		current.Revision = sha
	}
	current = resolveCurrentTaggedRevision(ctx, client, endpoint, current)
	status, err := classifyUpdateStatus(current, sha, "https://github.com/dinosn/leaklens/tree/"+tag)
	if err != nil {
		return status, err
	}
	status.Channel, status.Latest = "stable", tag
	switch {
	case installed != "" && semver.Compare(installed, tag) > 0:
		status.State = updateStateAhead
	case installed == tag && status.State != updateStateLatest:
		return updateStatus{}, fmt.Errorf("installed tag %s has a different revision on GitHub", tag)
	}
	return status, nil
}

// This project has historically published annotated tags without Release objects.
// Compare canonical versions numerically and ignore prereleases and aliases.
func latestStable(ctx context.Context, client *http.Client, endpoint string) (string, string, error) {
	var best, sha string
	for page := 1; page <= 10; page++ {
		var tags []struct {
			Name   string             `json:"name"`
			Commit latestMainResponse `json:"commit"`
		}
		url := fmt.Sprintf("%s/tags?per_page=100&page=%d", repoAPI(endpoint), page)
		if err := githubJSON(ctx, client, url, &tags); err != nil {
			return "", "", err
		}
		for _, tag := range tags {
			if currentReleaseTag(tag.Name) == "" || semver.Compare(tag.Name, best) <= 0 {
				continue
			}
			best, sha = tag.Name, tag.Commit.SHA
		}
		if len(tags) < 100 {
			if best == "" || !validCommit(sha) {
				return "", "", fmt.Errorf("no valid stable tag found on GitHub")
			}
			return best, sha, nil
		}
	}
	return "", "", fmt.Errorf("too many tag pages to establish the latest stable version")
}

func resolveCurrentTaggedRevision(ctx context.Context, client *http.Client, endpoint string, current buildIdentity) buildIdentity {
	if resolveCurrentRevision(current) != "" {
		return current
	}
	tag := currentReleaseTag(current.Version)
	if tag == "" {
		return current
	}
	tagEndpoint := commitEndpointForRef(endpoint, tag)
	if tagEndpoint == "" || tagEndpoint == endpoint {
		return current
	}
	commit, err := fetchCommit(ctx, client, tagEndpoint)
	if err != nil {
		return current
	}
	if revision := normalizeRevision(commit.SHA); revision != "" {
		current.Revision = revision
	}
	return current
}

func currentReleaseTag(version string) string {
	if semver.IsValid(version) && semver.Canonical(version) == version && semver.Prerelease(version) == "" {
		return version
	}
	return ""
}

func commitEndpointForRef(endpoint, ref string) string {
	endpoint = strings.TrimSpace(endpoint)
	ref = strings.TrimSpace(ref)
	if endpoint == "" || ref == "" {
		return ""
	}
	idx := strings.LastIndex(endpoint, "/commits/")
	if idx >= 0 {
		return endpoint[:idx+len("/commits/")] + ref
	}
	return strings.TrimRight(endpoint, "/") + "/" + ref
}

func normalizeCurrentVersion(current string) string {
	current = strings.TrimSpace(current)
	if current == "" {
		return "source"
	}
	return current
}

func classifyUpdateStatus(current buildIdentity, latestRevision, latestURL string) (updateStatus, error) {
	currentVersion := normalizeCurrentVersion(current.Version)
	currentRevision := resolveCurrentRevision(current)
	latestRevision = normalizeRevision(latestRevision)
	latest := shortRevision(latestRevision)
	if latest == "" {
		latest = "unknown"
	}

	status := updateStatus{
		Current:         currentVersion,
		CurrentRevision: currentRevision,
		Latest:          latest,
		LatestRevision:  latestRevision,
		LatestURL:       latestURL,
		Channel:         "main",
	}

	if latestRevision == "" || currentRevision == "" {
		status.State = updateStateUnknown
		return status, nil
	}

	if sameRevision(currentRevision, latestRevision) {
		status.State = updateStateLatest
		return status, nil
	}
	status.State = updateStateOutdated
	return status, nil
}

func resolveCurrentRevision(current buildIdentity) string {
	if revision := normalizeRevision(current.Revision); revision != "" {
		return revision
	}
	return pseudoVersionRevision(current.Version)
}

func pseudoVersionRevision(current string) string {
	parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(current, "v")), "-")
	if len(parts) < 3 {
		return ""
	}

	timestamp := parts[len(parts)-2]
	if idx := strings.LastIndexByte(timestamp, '.'); idx >= 0 {
		timestamp = timestamp[idx+1:]
	}
	if len(timestamp) != 14 {
		return ""
	}
	for _, r := range timestamp {
		if r < '0' || r > '9' {
			return ""
		}
	}

	revision := normalizeRevision(parts[len(parts)-1])
	if len(revision) < 12 {
		return ""
	}
	return revision
}

func normalizeRevision(revision string) string {
	revision = strings.ToLower(strings.TrimSpace(revision))
	if revision == "" {
		return ""
	}
	for _, r := range revision {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return ""
		}
	}
	return revision
}

func sameRevision(current, latest string) bool {
	current = normalizeRevision(current)
	latest = normalizeRevision(latest)
	if current == "" || latest == "" {
		return false
	}
	if len(current) <= len(latest) {
		return strings.HasPrefix(latest, current)
	}
	return strings.HasPrefix(current, latest)
}

func updateCurrentLabel(status updateStatus) string {
	if pseudoVersionRevision(status.Current) != "" && status.CurrentRevision != "" {
		return "main@" + shortRevision(status.CurrentRevision)
	}
	if status.CurrentRevision == "" {
		return status.Current
	}
	return fmt.Sprintf("%s (%s)", status.Current, shortRevision(status.CurrentRevision))
}

func printUpdateStatusTo(out io.Writer, status updateStatus, hint bool) {
	switch status.State {
	case updateStateOutdated:
		fmt.Fprintf(out, "LeakLens %s update available: %s -> %s\n", status.Channel, updateCurrentLabel(status), status.Latest)
		if hint {
			fmt.Fprintf(out, "Run leaklens upgrade --channel %s\n", status.Channel)
		}
	case updateStateLatest:
		fmt.Fprintf(out, "LeakLens is on latest %s: %s\n", status.Channel, status.Latest)
	case updateStateAhead:
		fmt.Fprintf(out, "Installed %s is newer than %s. No downgrade.\n", status.Current, status.Latest)
	case updateStateUnknown:
		fmt.Fprintf(out, "LeakLens update status unknown: current %s, latest %s %s\n", updateCurrentLabel(status), status.Channel, status.Latest)
	}
}
