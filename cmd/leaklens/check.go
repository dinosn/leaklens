package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dinosn/leaklens/pkg/check"
	"github.com/dinosn/leaklens/pkg/sarif"
	"github.com/dinosn/leaklens/pkg/types"
	"github.com/spf13/cobra"
)

type checkFlags struct {
	format, failOn string
	depth          int
	timeout        time.Duration
	exclude        []string
}

func newCheckCmd() *cobra.Command {
	var opts checkFlags
	cmd := &cobra.Command{
		Use:   "check <local-path>",
		Short: "Check local source or configuration for hardcoded values, with redacted output",
		Args:  cobra.ExactArgs(1),
		RunE:  func(cmd *cobra.Command, args []string) error { return opts.run(cmd, args[0]) },
	}
	f := cmd.Flags()
	f.StringVarP(&opts.format, "format", "f", "human", "Output format (human, json, sarif)")
	f.StringVar(&opts.failOn, "fail-on", "never", "Exit nonzero for findings at or above low, medium, high, or never")
	f.IntVar(&opts.depth, "max-decode-depth", 0, "Decode whole text artifacts locally (0, 1 or 2 passes)")
	f.DurationVar(&opts.timeout, "timeout", 15*time.Second, "Per-file time budget, checked between stages")
	f.StringArrayVar(&opts.exclude, "exclude", nil, "Skip matching names or relative paths (repeatable glob)")
	return cmd
}

type checkFinding struct {
	Path string `json:"path"`
	check.Issue
}

type checkSummary struct {
	Files    int            `json:"files"`
	Skipped  int            `json:"skipped"`
	Findings []checkFinding `json:"findings"`
}

func (o checkFlags) run(cmd *cobra.Command, root string) error {
	if strings.Contains(root, "://") {
		return errors.New("check accepts local filesystem paths only")
	}
	if o.format != "human" && o.format != "json" && o.format != "sarif" {
		return fmt.Errorf("unknown format %q", o.format)
	}
	levels := map[string]int{"low": 1, "medium": 2, "high": 3, "never": 4}
	if levels[o.failOn] == 0 {
		return fmt.Errorf("invalid --fail-on %q", o.failOn)
	}
	if o.timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	for _, pattern := range o.exclude {
		if _, err := filepath.Match(pattern, ""); err != nil {
			return fmt.Errorf("invalid exclusion %q: %w", pattern, err)
		}
	}
	c, err := check.New(check.Options{MaxDecodeDepth: o.depth})
	if err != nil {
		return err
	}
	defer c.Close()
	summary := checkSummary{Findings: []checkFinding{}}
	block := false
	ctx := commandContext(cmd)
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if path != root {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			skip := entry.IsDir() && entry.Name() == ".git"
			for _, pattern := range o.exclude {
				name, _ := filepath.Match(pattern, entry.Name())
				sub, _ := filepath.Match(pattern, rel)
				skip = skip || name || sub
			}
			if skip {
				summary.Skipped++
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			if path == root {
				return fmt.Errorf("expected a regular file or directory")
			}
			summary.Skipped++
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, check.MaxBytes+1))
		if err != nil {
			return err
		}
		if path != root && (bytes.IndexByte(b, 0) >= 0 || (len(b) <= check.MaxBytes && !utf8.Valid(b))) {
			summary.Skipped++
			return nil
		}
		fileCtx, cancel := context.WithTimeout(ctx, o.timeout)
		defer cancel()
		issues, err := c.Check(fileCtx, b)
		if err != nil {
			return fmt.Errorf("checking %q: %w", path, err)
		}
		summary.Files++
		for _, issue := range issues {
			summary.Findings = append(summary.Findings, checkFinding{path, issue})
			if levels[issue.Detection.Confidence] >= levels[o.failOn] {
				block = true
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !quiet {
		if err = summary.write(cmd.OutOrStdout(), o.format); err != nil {
			return err
		}
	}
	if block {
		return fmt.Errorf("local findings reached the %s confidence threshold", o.failOn)
	}
	return nil
}

func (s checkSummary) write(out io.Writer, format string) error {
	switch format {
	case "json":
		return json.NewEncoder(out).Encode(s)
	case "sarif":
		r := sarif.NewReport()
		seen := map[string]bool{}
		for _, f := range s.Findings {
			if !seen[f.RuleID] {
				r.AddRule(&types.Rule{ID: f.RuleID, Name: f.RuleName, Description: f.RuleName})
				seen[f.RuleID] = true
			}
			d := f.Detection
			r.AddResult(&types.Match{RuleID: f.RuleID, RuleName: f.RuleName, Location: f.Location, Detection: &d}, f.Path)
		}
		return json.NewEncoder(out).Encode(r)
	default:
		for _, f := range s.Findings {
			p := f.Location.Source.Start
			d := f.Detection
			enc := ""
			if len(d.Encodings) > 0 {
				enc = " via " + strings.Join(d.Encodings, " / ")
			}
			if _, err := fmt.Fprintf(out, "%q:%d:%d  %s [%s, %s]  %s%s\n", f.Path, p.Line, p.Column, f.RuleName, d.Role, d.Confidence, d.Reason, enc); err != nil {
				return err
			}
		}
		_, err := fmt.Fprintf(out, "%d files checked, %d entries skipped, %d findings (values redacted)\n", s.Files, s.Skipped, len(s.Findings))
		return err
	}
}
