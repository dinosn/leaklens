package main

import (
	"context"
	"debug/buildinfo"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dinosn/leaklens/pkg/matcher"
	"github.com/spf13/cobra"
)

const (
	updateModule  = "github.com/dinosn/leaklens"
	updatePackage = updateModule + "/cmd/leaklens"
)

type updateInstallSpec struct {
	Env, Args []string
	Target    string
	Status    updateStatus
	DryRun    bool
}

func runningExecutable() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locating LeakLens: %w", err)
	}
	return filepath.EvalSymlinks(path)
}

func updateInstallSpecForBuild(vectorscan bool, revision string) updateInstallSpec {
	spec := updateInstallSpec{
		Env:  []string{"GOPROXY=direct", "GOWORK=off", "GOOS=" + runtime.GOOS, "GOARCH=" + runtime.GOARCH},
		Args: []string{"go", "install"},
	}
	if vectorscan {
		spec.Env = append(spec.Env, "CGO_ENABLED=1")
		spec.Args = append(spec.Args, "-tags", "vectorscan")
	} else {
		spec.Env = append(spec.Env, "CGO_ENABLED=0")
	}
	spec.Args = append(spec.Args, updatePackage+"@"+revision)
	return spec
}

func (s updateInstallSpec) String() string {
	return strings.Join(s.Env, " ") + " " + strings.Join(s.Args, " ")
}

func installUpdate(cmd *cobra.Command, status updateStatus, dryRun bool) error {
	switch status.State {
	case updateStateLatest, updateStateAhead:
		return nil
	case updateStateOutdated:
	default:
		return fmt.Errorf("cannot install update: latest %s status is unknown", status.Channel)
	}
	if !validCommit(status.LatestRevision) || len(normalizeRevision(status.CurrentRevision)) < 12 {
		return fmt.Errorf("cannot install without a verified source and target revision")
	}
	target, err := runningExecutable()
	if err != nil {
		return err
	}
	spec := updateInstallSpecForBuild(matcher.VectorscanAvailable(), status.LatestRevision)
	spec.Status, spec.Target, spec.DryRun = status, target, dryRun
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Target  %s\nBuild   %s\n", target, spec.String())
	if err := updateInstallRunner(commandContext(cmd), spec, out, cmd.ErrOrStderr()); err != nil {
		return fmt.Errorf("upgrading LeakLens: %w", err)
	}
	if dryRun {
		fmt.Fprintln(out, "Dry run complete. No files changed.")
	} else {
		fmt.Fprintln(out, "LeakLens update installed. Use leaklens upgrade --rollback to restore the previous build.")
	}
	return nil
}

// A different SHA may represent a local branch or a newer build. Require
// positive ancestry evidence before installing, including when switching channels.
func verifyUpgradeDirection(ctx context.Context, client *http.Client, endpoint string, status updateStatus) error {
	ctx, cancel := context.WithTimeout(ctx, manualUpdateCheckTimeout)
	defer cancel()
	var comparison struct {
		Status string `json:"status"`
	}
	url := fmt.Sprintf("%s/compare/%s...%s?per_page=1", repoAPI(endpoint), status.CurrentRevision, status.LatestRevision)
	if err := githubJSON(ctx, client, url, &comparison); err != nil {
		return fmt.Errorf("checking commit ancestry: %w", err)
	}
	if comparison.Status != "ahead" {
		return fmt.Errorf("refusing downgrade or divergent history (GitHub comparison %q)", comparison.Status)
	}
	return nil
}

func runUpdateInstallCommand(ctx context.Context, spec updateInstallSpec, stdout, stderr io.Writer) error {
	for _, setting := range currentBuildSettings() {
		if setting.Key == "vcs.modified" && setting.Value == "true" {
			return fmt.Errorf("refusing to replace a modified source build")
		}
	}
	if err := verifyUpgradeDirection(ctx, http.DefaultClient, updateCheckURL, spec.Status); err != nil {
		return err
	}
	if spec.DryRun {
		return nil
	}
	original, err := os.Stat(spec.Target)
	if err != nil {
		return err
	}
	if !original.Mode().IsRegular() {
		return fmt.Errorf("expected a regular file at %s", spec.Target)
	}
	// Staging beside the executable keeps the final rename on one filesystem
	// and avoids updating a different copy in the configured global GOBIN.
	dir, err := os.MkdirTemp(filepath.Dir(spec.Target), ".leaklens-upgrade-*")
	if err != nil {
		return fmt.Errorf("cannot stage next to %s (check directory permissions): %w", spec.Target, err)
	}
	defer os.RemoveAll(dir)
	command := exec.CommandContext(ctx, spec.Args[0], spec.Args[1:]...)
	command.Env = append(os.Environ(), spec.Env...)
	command.Env = append(command.Env, "GOBIN="+dir)
	command.Stdout, command.Stderr = stdout, stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("building checked revision with Go: %w", err)
	}

	name := "leaklens"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	candidate := filepath.Join(dir, name)
	info, err := readLeakLensBuild(candidate)
	if err != nil {
		return err
	}
	if err = verifyCandidate(ctx, http.DefaultClient, updateCheckURL, spec.Status, info); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return replaceWithBackup(spec.Target, candidate, original)
}

// Read Go build metadata without executing a new binary. Both rollback and
// installation must preserve the platform, package and matcher engine.
func readLeakLensBuild(path string) (*buildinfo.BuildInfo, error) {
	file, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !file.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular executable", path)
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading Go build information: %w", err)
	}
	if err = validateBuild(info, matcher.VectorscanAvailable()); err != nil {
		return nil, err
	}
	return info, nil
}

func validateBuild(info *buildinfo.BuildInfo, vectorscan bool) error {
	if info.Path != updatePackage || info.Main.Path != updateModule || info.Main.Replace != nil {
		return fmt.Errorf("unexpected executable or module identity")
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	if settings["GOOS"] != runtime.GOOS || settings["GOARCH"] != runtime.GOARCH {
		return fmt.Errorf("candidate platform differs from the running binary")
	}
	native := false
	for _, tag := range strings.FieldsFunc(settings["-tags"], func(r rune) bool { return r == ',' || r == ' ' }) {
		if tag == "vectorscan" {
			native = true
		}
	}
	if native != vectorscan || (native && settings["CGO_ENABLED"] != "1") {
		return fmt.Errorf("candidate matcher engine differs from the running binary")
	}
	return nil
}

func verifyCandidate(ctx context.Context, client *http.Client, endpoint string, status updateStatus, info *buildinfo.BuildInfo) error {
	version := info.Main.Version
	if status.Channel == "stable" && version != status.Latest {
		return fmt.Errorf("expected tag %s, got %s", status.Latest, version)
	}
	for _, s := range info.Settings {
		if (s.Key == "vcs.modified" && s.Value == "true") || (s.Key == "vcs.revision" && s.Value != status.LatestRevision) {
			return fmt.Errorf("candidate build revision is modified or mismatched")
		}
	}
	// A go install build often carries only a module version. Resolve a tag
	// again after compilation to detect a ref change during the build.
	revision := pseudoVersionRevision(version)
	if tag := currentReleaseTag(version); tag != "" {
		ctx, cancel := context.WithTimeout(ctx, manualUpdateCheckTimeout)
		defer cancel()
		commit, err := fetchCommit(ctx, client, commitEndpointForRef(endpoint, tag))
		if err != nil {
			return fmt.Errorf("verifying installed tag: %w", err)
		}
		revision = commit.SHA
	}
	if len(revision) < 12 || !sameRevision(revision, status.LatestRevision) {
		return fmt.Errorf("candidate version %s does not match the checked commit", version)
	}
	return nil
}

func previousBinary(path string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".previous")
}

func replaceWithBackup(target, candidate string, original os.FileInfo) error {
	current, err := os.Lstat(target)
	if err != nil {
		return err
	}
	if !os.SameFile(original, current) || original.Size() != current.Size() || !original.ModTime().Equal(current.ModTime()) {
		return fmt.Errorf("running executable changed during upgrade")
	}
	backup := previousBinary(target)
	if _, err := os.Lstat(backup); err == nil {
		if _, err = readLeakLensBuild(backup); err != nil {
			return fmt.Errorf("refusing to overwrite unrelated backup %s: %w", backup, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Chmod(candidate, original.Mode().Perm()); err != nil {
		return err
	}
	saved := filepath.Join(filepath.Dir(candidate), "previous")
	if err := os.Link(target, saved); err != nil {
		return fmt.Errorf("saving previous executable: %w", err)
	}
	if err := os.Rename(saved, backup); err != nil {
		return fmt.Errorf("saving rollback copy: %w", err)
	}
	if err := os.Rename(candidate, target); err != nil {
		return fmt.Errorf("replacing %s: %w", target, err)
	}
	return nil
}

func rollbackUpdate(target string, dryRun bool, out io.Writer) error {
	backup := previousBinary(target)
	info, err := readLeakLensBuild(backup)
	if os.IsNotExist(err) {
		return fmt.Errorf("no previous LeakLens build saved for %s", target)
	}
	if err != nil {
		return fmt.Errorf("invalid rollback copy: %w", err)
	}
	fmt.Fprintf(out, "Restore %s from %s (%s)\n", target, backup, info.Main.Version)
	if dryRun {
		fmt.Fprintln(out, "Dry run complete. No files changed.")
		return nil
	}
	if err := os.Rename(backup, target); err != nil {
		return fmt.Errorf("restoring previous build: %w", err)
	}
	fmt.Fprintln(out, "Previous LeakLens build restored.")
	return nil
}
