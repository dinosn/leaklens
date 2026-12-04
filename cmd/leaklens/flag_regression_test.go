package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dinosn/leaklens/pkg/aianalysis"
	"github.com/dinosn/leaklens/pkg/enum"
	"github.com/dinosn/leaklens/pkg/store"
	"github.com/dinosn/leaklens/pkg/types"
	"github.com/spf13/cobra"
)

type oneBlobEnumerator struct {
	content []byte
	path    string
}

func (e oneBlobEnumerator) Enumerate(ctx context.Context, callback func(content []byte, blobID types.BlobID, prov types.Provenance) error) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	return callback(e.content, types.ComputeBlobID(e.content), types.FileProvenance{FilePath: e.path})
}

type oneURLBlobEnumerator struct {
	content []byte
	rawURL  string
}

func (e oneURLBlobEnumerator) Enumerate(ctx context.Context, callback func(content []byte, blobID types.BlobID, prov types.Provenance) error) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	return callback(e.content, types.ComputeBlobID(e.content), types.URLProvenance{URL: e.rawURL})
}

type contextCheckingAIClient struct {
	calls int
}

func (c *contextCheckingAIClient) Complete(ctx context.Context, req aianalysis.CompletionRequest) (aianalysis.CompletionResponse, error) {
	c.calls++
	if err := ctx.Err(); err != nil {
		return aianalysis.CompletionResponse{}, err
	}
	return aianalysis.CompletionResponse{Text: "AI review complete"}, nil
}

func writeRegressionRule(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rule.yml")
	data := []byte(`rules:
  - name: Test Secret
    id: test.secret
    pattern: testsecret_[A-Z0-9]+
    categories: [test]
`)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatalf("failed to write rule: %v", err)
	}
	return path
}

func setScanGlobalsForRegression(t *testing.T, rulePath, outputPath string) {
	t.Helper()

	oldQuiet := quiet
	oldRulesPath := scanRulesPath
	oldRulesInclude := scanRulesInclude
	oldRulesExclude := scanRulesExclude
	oldOutputPath := scanOutputPath
	oldOutputFormat := scanOutputFormat
	oldMaxFileSize := scanMaxFileSize
	oldContextLines := scanContextLines
	oldIncremental := scanIncremental
	oldValidate := scanValidate
	oldValidateWorkers := scanValidateWorkers
	oldStoreBlobs := scanStoreBlobs
	oldDownloadDir := scanDownloadDir
	oldWorkers := scanWorkers
	oldURLFile := scanURLFile
	oldExtractMaxSize := extractMaxSize
	oldExtractMaxTotal := extractMaxTotal
	oldExtractMaxDepth := extractMaxDepth
	oldSQLiteRowLimit := scanSQLiteRowLimit
	oldCrawlDepth := scanCrawlDepth
	oldCrawlConcurrency := scanCrawlConcurrency
	oldCrawlRateLimit := scanCrawlRateLimit
	oldCrawlHostRateLimit := scanCrawlHostRateLimit
	oldCrawlMaxDomainPages := scanCrawlMaxDomainPages
	oldCrawlBrowserCapture := scanCrawlBrowserCapture
	oldJSIntel := scanJSIntel
	oldJSIntelSourceMaps := scanJSIntelSourceMaps
	oldJSIntelGeneric := scanJSIntelGeneric
	oldJSIntelNPMCheck := scanJSIntelNPMCheck
	oldAI := scanAI
	oldAIMode := scanAIMode
	oldAIReportDir := scanAIReportDir
	oldAICloudRedaction := scanAICloudRedaction
	oldAIProgress := scanAIProgress
	oldAIResume := scanAIResume
	oldAIResolvedReportDir := scanAIResolvedReportDir
	oldAITargetHints := append([]string(nil), scanAITargetHints...)
	oldAIClient := scanAIClient

	t.Cleanup(func() {
		quiet = oldQuiet
		scanRulesPath = oldRulesPath
		scanRulesInclude = oldRulesInclude
		scanRulesExclude = oldRulesExclude
		scanOutputPath = oldOutputPath
		scanOutputFormat = oldOutputFormat
		scanMaxFileSize = oldMaxFileSize
		scanContextLines = oldContextLines
		scanIncremental = oldIncremental
		scanValidate = oldValidate
		scanValidateWorkers = oldValidateWorkers
		scanStoreBlobs = oldStoreBlobs
		scanDownloadDir = oldDownloadDir
		scanWorkers = oldWorkers
		scanURLFile = oldURLFile
		extractMaxSize = oldExtractMaxSize
		extractMaxTotal = oldExtractMaxTotal
		extractMaxDepth = oldExtractMaxDepth
		scanSQLiteRowLimit = oldSQLiteRowLimit
		scanCrawlDepth = oldCrawlDepth
		scanCrawlConcurrency = oldCrawlConcurrency
		scanCrawlRateLimit = oldCrawlRateLimit
		scanCrawlHostRateLimit = oldCrawlHostRateLimit
		scanCrawlMaxDomainPages = oldCrawlMaxDomainPages
		scanCrawlBrowserCapture = oldCrawlBrowserCapture
		scanJSIntel = oldJSIntel
		scanJSIntelSourceMaps = oldJSIntelSourceMaps
		scanJSIntelGeneric = oldJSIntelGeneric
		scanJSIntelNPMCheck = oldJSIntelNPMCheck
		scanAI = oldAI
		scanAIMode = oldAIMode
		scanAIReportDir = oldAIReportDir
		scanAICloudRedaction = oldAICloudRedaction
		scanAIProgress = oldAIProgress
		scanAIResume = oldAIResume
		scanAIResolvedReportDir = oldAIResolvedReportDir
		scanAITargetHints = oldAITargetHints
		scanAIClient = oldAIClient
	})

	quiet = false
	scanRulesPath = rulePath
	scanRulesInclude = ""
	scanRulesExclude = ""
	scanOutputPath = outputPath
	scanOutputFormat = "human"
	scanMaxFileSize = 1024
	scanContextLines = 1
	scanIncremental = false
	scanValidate = false
	scanValidateWorkers = 1
	scanStoreBlobs = false
	scanDownloadDir = ""
	scanWorkers = 1
	scanURLFile = ""
	extractMaxSize = "10MB"
	extractMaxTotal = "100MB"
	extractMaxDepth = 5
	scanSQLiteRowLimit = 1000
	scanCrawlDepth = 3
	scanCrawlConcurrency = 2
	scanCrawlRateLimit = 3
	scanCrawlHostRateLimit = 0
	scanCrawlMaxDomainPages = 0
	scanCrawlBrowserCapture = true
	scanJSIntel = false
	scanJSIntelSourceMaps = true
	scanJSIntelGeneric = false
	scanJSIntelNPMCheck = false
	scanAI = false
	scanAIMode = "all"
	scanAIReportDir = ""
	scanAICloudRedaction = "standard"
	scanAIProgress = "text"
	scanAIResume = false
	scanAIResolvedReportDir = ""
	scanAITargetHints = nil
	scanAIClient = nil
}

func runRegressionScan(t *testing.T, outputPath string) bytes.Buffer {
	t.Helper()
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, outputPath)

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	enumerator := oneBlobEnumerator{
		content: []byte(`const token = "testsecret_ABC123";`),
		path:    filepath.Join(t.TempDir(), "app.js"),
	}
	if err := runEnumeratorScan(cmd, enumerator); err != nil {
		t.Fatalf("runEnumeratorScan failed: %v", err)
	}
	return out
}

func TestRunScan_URLFileSkipsUnresolvedHosts(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`const token = "testsecret_ABC123";`))
	}))
	defer server.Close()

	urlFile := filepath.Join(t.TempDir(), "urls.txt")
	content := strings.Join([]string{
		"https://missing.example.test/app.js",
		server.URL + "/app.js",
	}, "\n")
	if err := os.WriteFile(urlFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write URL file: %v", err)
	}
	scanURLFile = urlFile

	oldLookupHost := scanLookupHost
	t.Cleanup(func() {
		scanLookupHost = oldLookupHost
	})
	scanLookupHost = func(ctx context.Context, host string) ([]string, error) {
		if host == "missing.example.test" {
			return nil, &net.DNSError{Err: "no such host", Name: host}
		}
		return []string{"203.0.113.10"}, nil
	}

	var out bytes.Buffer
	var errOut bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)

	if err := runScan(cmd, nil); err != nil {
		t.Fatalf("runScan failed: %v", err)
	}
	if !strings.Contains(out.String(), "testsecret_ABC123") {
		t.Fatalf("expected resolvable URL finding, got stdout: %s", out.String())
	}
	if !strings.Contains(errOut.String(), "host does not resolve") {
		t.Fatalf("expected unresolved host warning, got stderr: %s", errOut.String())
	}
	if strings.Contains(errOut.String(), "failed to fetch") {
		t.Fatalf("unresolved host should be skipped before fetch, got stderr: %s", errOut.String())
	}
}

func TestScanFailsWhenEveryURLIsUnresolved(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")

	oldLookupHost := scanLookupHost
	t.Cleanup(func() {
		scanLookupHost = oldLookupHost
	})
	scanLookupHost = func(ctx context.Context, host string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}

	const target = "https://missing.example.test/app.js"
	for _, tc := range []struct {
		name string
		run  func(*cobra.Command) error
	}{
		{"direct URL", func(cmd *cobra.Command) error { return runURLScan(cmd, []string{target}) }},
		{"URL list", func(cmd *cobra.Command) error { return runURLScan(cmd, []string{target, target + "?v=2"}) }},
		{"crawl", func(cmd *cobra.Command) error { return runCrawlScan(cmd, target) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldQuiet := quiet
			t.Cleanup(func() { quiet = oldQuiet })
			quiet = true
			var out bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&out)
			err := tc.run(cmd)
			if err == nil || !strings.Contains(err.Error(), "DNS") || !strings.Contains(err.Error(), "missing.example.test") {
				t.Fatalf("expected an actionable DNS error in quiet mode, got %v", err)
			}
			if out.Len() != 0 {
				t.Fatalf("unresolved URLs should return before scanning, got stdout: %s", &out)
			}
		})
	}
}

func TestRunEnumeratorScan_StoreBlobsWritesContent(t *testing.T) {
	rulePath := writeRegressionRule(t)
	outputPath := filepath.Join(t.TempDir(), "out.ds")
	setScanGlobalsForRegression(t, rulePath, outputPath)
	scanStoreBlobs = true
	quiet = true

	content := []byte(`const token = "testsecret_ABC123";`)
	blobID := types.ComputeBlobID(content)
	cmd := &cobra.Command{}
	if err := runEnumeratorScan(cmd, oneBlobEnumerator{content: content, path: "app.js"}); err != nil {
		t.Fatalf("runEnumeratorScan failed: %v", err)
	}

	blobPath := filepath.Join(outputPath, "blobs", blobID.Hex()[:2], blobID.Hex()[2:])
	stored, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("expected blob content at %s: %v", blobPath, err)
	}
	if string(stored) != string(content) {
		t.Fatalf("stored blob content mismatch: %q", string(stored))
	}
}

func TestRunEnumeratorScan_ParsesStandaloneSourceMapSources(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")

	content := []byte(`{
		"version": 3,
		"sources": ["webpack://app/src/config.js"],
		"sourcesContent": ["const token = \"testsecret_\u0041BC123\";"]
	}`)
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	err := runEnumeratorScan(cmd, oneURLBlobEnumerator{
		content: content,
		rawURL:  "https://app.example.test/static/js/app.11111111.js.map",
	})
	if err != nil {
		t.Fatalf("runEnumeratorScan failed: %v", err)
	}

	if !strings.Contains(out.String(), "source-map/webpack://app/src/config.js") {
		t.Fatalf("expected source-map-derived provenance in output, got %s", out.String())
	}
	if !strings.Contains(out.String(), "testsecret_ABC123") {
		t.Fatalf("expected source-map-derived secret in output, got %s", out.String())
	}
}

func TestRunEnumeratorScan_DownloadDirMirrorsURLPath(t *testing.T) {
	rulePath := writeRegressionRule(t)
	outputPath := filepath.Join(t.TempDir(), "out.ds")
	downloadDir := filepath.Join(t.TempDir(), "downloaded")
	setScanGlobalsForRegression(t, rulePath, outputPath)
	scanDownloadDir = downloadDir
	quiet = true

	content := []byte(`const token = "testsecret_ABC123";`)
	cmd := &cobra.Command{}
	err := runEnumeratorScan(cmd, oneURLBlobEnumerator{
		content: content,
		rawURL:  "https://static.example.test/app/Scripts/login.js?v=63",
	})
	if err != nil {
		t.Fatalf("runEnumeratorScan failed: %v", err)
	}

	mirroredPath := filepath.Join(downloadDir, "static.example.test", "app", "Scripts", "login__query_v=63.js")
	stored, err := os.ReadFile(mirroredPath)
	if err != nil {
		t.Fatalf("expected mirrored URL content at %s: %v", mirroredPath, err)
	}
	if string(stored) != string(content) {
		t.Fatalf("mirrored URL content mismatch: %q", string(stored))
	}
}

func TestMirroredURLPath(t *testing.T) {
	tests := []struct {
		rawURL string
		want   string
	}{
		{
			rawURL: "https://example.com/iPAS/Scripts/app.js",
			want:   filepath.Join("example.com", "iPAS", "Scripts", "app.js"),
		},
		{
			rawURL: "https://example.com/iPAS/ScriptResources/UserScriptResource_v2.js?v=63",
			want:   filepath.Join("example.com", "iPAS", "ScriptResources", "UserScriptResource_v2__query_v=63.js"),
		},
		{
			rawURL: "https://example.com/iPAS/",
			want:   filepath.Join("example.com", "iPAS", "index"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.rawURL, func(t *testing.T) {
			got, err := mirroredURLPath(tt.rawURL)
			if err != nil {
				t.Fatalf("mirroredURLPath failed: %v", err)
			}
			if got != tt.want {
				t.Fatalf("mirroredURLPath mismatch: got %q want %q", got, tt.want)
			}
		})
	}
}

func TestRunEnumeratorScan_QuietSuppressesOutput(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")
	quiet = true

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	err := runEnumeratorScan(cmd, oneBlobEnumerator{
		content: []byte(`const token = "testsecret_ABC123";`),
		path:    "app.js",
	})
	if err != nil {
		t.Fatalf("runEnumeratorScan failed: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected quiet scan to suppress stdout, got %q", out.String())
	}
}

func TestRunEnumeratorScan_QuietSuppressesEnumWarnings(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")
	quiet = true

	var enumErr bytes.Buffer
	restoreLogs := enum.SetLogOutput(&enumErr)
	t.Cleanup(restoreLogs)

	var out bytes.Buffer
	var errOut bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)

	err := runEnumeratorScan(cmd, enum.NewURLEnumerator([]string{"not-a-url"}, 1024))
	if err == nil || !strings.Contains(err.Error(), "all URL fetches failed") {
		t.Fatalf("expected URL fetch failure, got %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected quiet scan to suppress stdout, got %q", out.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("expected quiet scan to suppress command stderr, got %q", errOut.String())
	}
	if enumErr.Len() != 0 {
		t.Fatalf("expected quiet scan to suppress enum diagnostics, got %q", enumErr.String())
	}
}

func TestValidateScanOptionsRejectsInvalidValues(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")

	scanOutputFormat = "bogus"
	if err := validateScanOptions(); err == nil || !strings.Contains(err.Error(), "unknown output format") {
		t.Fatalf("expected invalid format error, got %v", err)
	}

	scanOutputFormat = "human"
	scanMaxFileSize = -1
	if err := validateScanOptions(); err == nil || !strings.Contains(err.Error(), "--max-file-size") {
		t.Fatalf("expected negative max-file-size error, got %v", err)
	}

	scanMaxFileSize = 1024
	extractMaxSize = "-1"
	if err := validateScanOptions(); err == nil || !strings.Contains(err.Error(), "extract-max-size") {
		t.Fatalf("expected negative extract-max-size error, got %v", err)
	}
}

func TestMaxFileSizeFlagAcceptsHumanReadableSizes(t *testing.T) {
	flag := scanCmd.Flags().Lookup("max-file-size")
	if flag == nil {
		t.Fatal("max-file-size flag is not registered")
	}

	oldMaxFileSize := scanMaxFileSize
	t.Cleanup(func() {
		scanMaxFileSize = oldMaxFileSize
	})

	tests := []struct {
		input string
		want  int64
	}{
		{input: "2048", want: 2048},
		{input: "20MB", want: 20 * 1024 * 1024},
		{input: "20mb", want: 20 * 1024 * 1024},
		{input: "2GB", want: 2 * 1024 * 1024 * 1024},
		{input: "0", want: 0},
	}

	for _, tt := range tests {
		if err := flag.Value.Set(tt.input); err != nil {
			t.Fatalf("Set(%q) returned error: %v", tt.input, err)
		}
		if scanMaxFileSize != tt.want {
			t.Fatalf("Set(%q) = %d, want %d", tt.input, scanMaxFileSize, tt.want)
		}
	}

	if err := flag.Value.Set("20XB"); err == nil {
		t.Fatal("expected invalid size to be rejected")
	}
}

func TestMaxFileSizeFlagDefaultIs20MB(t *testing.T) {
	flag := scanCmd.Flags().Lookup("max-file-size")
	if flag == nil {
		t.Fatal("max-file-size flag is not registered")
	}
	if flag.DefValue != "20971520" {
		t.Fatalf("max-file-size default = %q, want 20971520", flag.DefValue)
	}
}

func TestValidateScanOptionsRequiresAIEnvOnlyConfiguration(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")
	scanAI = true

	t.Setenv("LEAKLENS_AI_PROVIDER", "")
	t.Setenv("LEAKLENS_AI_MODEL", "")
	t.Setenv("LEAKLENS_OPENAI_API_KEY", "")
	if err := validateScanOptions(); err == nil || !strings.Contains(err.Error(), "LEAKLENS_AI_PROVIDER") {
		t.Fatalf("expected provider env error, got %v", err)
	}

	t.Setenv("LEAKLENS_AI_PROVIDER", "openai")
	t.Setenv("LEAKLENS_AI_MODEL", "test-model")
	if err := validateScanOptions(); err == nil || !strings.Contains(err.Error(), "LEAKLENS_OPENAI_API_KEY") {
		t.Fatalf("expected openai key env error, got %v", err)
	}

	t.Setenv("LEAKLENS_OPENAI_API_KEY", "test-key")
	if err := validateScanOptions(); err != nil {
		t.Fatalf("expected AI env validation to pass, got %v", err)
	}
}

func TestValidateScanOptionsAcceptsAIRuntimeEnvConfiguration(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")
	scanAI = true
	t.Setenv("LEAKLENS_AI_PROVIDER", "openai")
	t.Setenv("LEAKLENS_AI_MODEL", "test-model")
	t.Setenv("LEAKLENS_OPENAI_API_KEY", "test-key")
	t.Setenv("LEAKLENS_AI_TIMEOUT", "7m")
	t.Setenv("LEAKLENS_AI_RETRIES", "0")
	t.Setenv("LEAKLENS_AI_CHUNK_CHARS", "12345")
	t.Setenv("LEAKLENS_AI_CONCURRENCY", "4")

	if err := validateScanOptions(); err != nil {
		t.Fatalf("expected AI runtime env validation to pass, got %v", err)
	}
	options, err := aiRuntimeOptionsFromEnv()
	if err != nil {
		t.Fatalf("aiRuntimeOptionsFromEnv failed: %v", err)
	}
	if options.Timeout.String() != "7m0s" || options.Retries != 0 || options.ChunkChars != 12345 || options.Concurrency != 4 {
		t.Fatalf("unexpected AI runtime options: %#v", options)
	}
}

func TestValidateScanOptionsRejectsInvalidAIRuntimeEnvConfiguration(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")
	scanAI = true
	t.Setenv("LEAKLENS_AI_PROVIDER", "openai")
	t.Setenv("LEAKLENS_AI_MODEL", "test-model")
	t.Setenv("LEAKLENS_OPENAI_API_KEY", "test-key")
	t.Setenv("LEAKLENS_AI_RETRIES", "-1")

	if err := validateScanOptions(); err == nil || !strings.Contains(err.Error(), "LEAKLENS_AI_RETRIES") {
		t.Fatalf("expected invalid retry env error, got %v", err)
	}

	t.Setenv("LEAKLENS_AI_RETRIES", "")
	t.Setenv("LEAKLENS_AI_CONCURRENCY", "0")
	if err := validateScanOptions(); err == nil || !strings.Contains(err.Error(), "LEAKLENS_AI_CONCURRENCY") {
		t.Fatalf("expected invalid concurrency env error, got %v", err)
	}
}

func TestPrepareAIOutputAutoSetsDownloadDirForURLScans(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")
	scanAI = true
	scanAIReportDir = filepath.Join(t.TempDir(), "ai-report")

	if err := prepareAIOutput("https://www.example.test/app/", true, []string{"https://www.example.test/app/"}); err != nil {
		t.Fatalf("prepareAIOutput failed: %v", err)
	}

	if scanAIResolvedReportDir != scanAIReportDir {
		t.Fatalf("unexpected report dir: got %q want %q", scanAIResolvedReportDir, scanAIReportDir)
	}
	wantDownloadDir := filepath.Join(scanAIReportDir, "downloaded")
	if scanDownloadDir != wantDownloadDir {
		t.Fatalf("unexpected download dir: got %q want %q", scanDownloadDir, wantDownloadDir)
	}
	if len(scanAITargetHints) != 1 || scanAITargetHints[0] != "https://www.example.test/app/" {
		t.Fatalf("unexpected target hints: %#v", scanAITargetHints)
	}
}

func TestRunEnumeratorScan_AIRunsAfterScanWithActiveContext(t *testing.T) {
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, ":memory:")
	scanAI = true
	scanAIResolvedReportDir = t.TempDir()
	scanAIProgress = "quiet"
	fakeAI := &contextCheckingAIClient{}
	scanAIClient = fakeAI
	t.Setenv("LEAKLENS_AI_PROVIDER", "openai")
	t.Setenv("LEAKLENS_AI_MODEL", "test-model")
	t.Setenv("LEAKLENS_OPENAI_API_KEY", "test-key")

	cmd := &cobra.Command{}
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := runEnumeratorScan(cmd, oneBlobEnumerator{
		content: []byte(`fetch("/api/test"); const apiKey = "dummy_secret_value_for_redaction_tests";`),
		path:    "app.js",
	})
	if err != nil {
		t.Fatalf("runEnumeratorScan failed: %v", err)
	}
	if fakeAI.calls == 0 {
		t.Fatal("expected fake AI client to be called")
	}
	if _, err := os.Stat(filepath.Join(scanAIResolvedReportDir, "leaklens-ai-report.md")); err != nil {
		t.Fatalf("expected AI report to be written: %v", err)
	}
}

func TestParseRepoURL_GitLabSubgroupPreserved(t *testing.T) {
	rt, ok := parseRepoURL("https://gitlab.com/group/subgroup/project")
	if !ok {
		t.Fatal("expected GitLab URL to parse")
	}
	if rt.Platform != "gitlab" {
		t.Fatalf("expected gitlab platform, got %s", rt.Platform)
	}
	if rt.FullPath != "group/subgroup/project" {
		t.Fatalf("expected full GitLab path to be preserved, got %s", rt.FullPath)
	}

	rt, ok = parseRepoURL("https://gitlab.com/group/subgroup/project/-/tree/main")
	if !ok {
		t.Fatal("expected GitLab web URL to parse")
	}
	if rt.FullPath != "group/subgroup/project" {
		t.Fatalf("expected GitLab UI route to be trimmed, got %s", rt.FullPath)
	}
}

func TestRunReportSARIF(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "out.ds")
	_ = runRegressionScan(t, outputPath)

	oldDatastore := reportDatastore
	oldFormat := reportFormat
	oldColor := reportColor
	oldIncludeJSIntel := reportIncludeJSIntel
	oldQuiet := quiet
	t.Cleanup(func() {
		reportDatastore = oldDatastore
		reportFormat = oldFormat
		reportColor = oldColor
		reportIncludeJSIntel = oldIncludeJSIntel
		quiet = oldQuiet
	})

	reportDatastore = outputPath
	reportFormat = "sarif"
	reportColor = "never"
	reportIncludeJSIntel = false
	quiet = false

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runReport(cmd, nil); err != nil {
		t.Fatalf("runReport failed: %v", err)
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("expected SARIF output, got %s", out.String())
	}
	if !strings.Contains(out.String(), `"ruleId": "test.secret"`) {
		t.Fatalf("expected test finding in SARIF output, got %s", out.String())
	}
}

func TestRunReportJSONIncludesPersistedJSIntelWhenRequested(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "out.ds")
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, outputPath)
	scanJSIntel = true

	cmd := &cobra.Command{}
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	content := []byte(`const endpoint = "https://api.uat.example.test/v1/users";`)
	if err := runEnumeratorScan(cmd, oneBlobEnumerator{content: content, path: "synthetic-app.js"}); err != nil {
		t.Fatalf("runEnumeratorScan failed: %v", err)
	}

	db, err := store.New(store.Config{Path: filepath.Join(outputPath, "datastore.db")})
	if err != nil {
		t.Fatalf("opening scan datastore: %v", err)
	}
	persisted, err := db.GetJSIntelFindings()
	db.Close()
	if err != nil {
		t.Fatalf("retrieving persisted JS intelligence: %v", err)
	}
	if len(persisted) == 0 {
		t.Fatal("expected persisted JS intelligence")
	}

	oldDatastore := reportDatastore
	oldFormat := reportFormat
	oldColor := reportColor
	oldIncludeJSIntel := reportIncludeJSIntel
	oldQuiet := quiet
	t.Cleanup(func() {
		reportDatastore = oldDatastore
		reportFormat = oldFormat
		reportColor = oldColor
		reportIncludeJSIntel = oldIncludeJSIntel
		quiet = oldQuiet
	})
	reportDatastore = outputPath
	reportFormat = "json"
	reportColor = "never"
	quiet = false

	reportIncludeJSIntel = false
	var defaultOut bytes.Buffer
	defaultReportCmd := &cobra.Command{}
	defaultReportCmd.SetOut(&defaultOut)
	if err := runReport(defaultReportCmd, nil); err != nil {
		t.Fatalf("default runReport failed: %v", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(defaultOut.String()), "[") || strings.Contains(defaultOut.String(), `"js_intel"`) {
		t.Fatalf("default JSON report schema changed: %s", defaultOut.String())
	}

	reportIncludeJSIntel = true
	var out bytes.Buffer
	reportCmd := &cobra.Command{}
	reportCmd.SetOut(&out)
	if err := runReport(reportCmd, nil); err != nil {
		t.Fatalf("runReport failed: %v", err)
	}
	if !strings.Contains(out.String(), `"environment": "uat"`) {
		t.Fatalf("expected environment tag in JSON report, got %s", out.String())
	}
	if !strings.Contains(out.String(), `"sources": [`) || !strings.Contains(out.String(), "synthetic-app.js") {
		t.Fatalf("expected source attribution in JSON report, got %s", out.String())
	}
}

func TestIncrementalScanBackfillsJSIntelForExistingBlob(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "out.ds")
	rulePath := writeRegressionRule(t)
	setScanGlobalsForRegression(t, rulePath, outputPath)
	content := []byte(`const endpoint = "https://api.stg.example.test/v1/users";`)
	enumerator := oneBlobEnumerator{content: content, path: "incremental-app.js"}

	cmd := &cobra.Command{}
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := runEnumeratorScan(cmd, enumerator); err != nil {
		t.Fatalf("initial runEnumeratorScan failed: %v", err)
	}

	scanIncremental = true
	scanJSIntel = true
	if err := runEnumeratorScan(cmd, enumerator); err != nil {
		t.Fatalf("incremental runEnumeratorScan failed: %v", err)
	}

	db, err := store.New(store.Config{Path: filepath.Join(outputPath, "datastore.db")})
	if err != nil {
		t.Fatalf("opening scan datastore: %v", err)
	}
	defer db.Close()
	findings, err := db.GetJSIntelFindings()
	if err != nil {
		t.Fatalf("retrieving JS intelligence: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected incremental scan to backfill JS intelligence")
	}
	foundEnvironment := false
	for _, finding := range findings {
		if finding.Value == "api.stg.example.test" && finding.Environment == "stg" {
			foundEnvironment = true
		}
	}
	if !foundEnvironment {
		t.Fatalf("missing stg environment artifact: %#v", findings)
	}
}

func TestRunReportRejectsInvalidColor(t *testing.T) {
	oldFormat := reportFormat
	oldColor := reportColor
	t.Cleanup(func() {
		reportFormat = oldFormat
		reportColor = oldColor
	})

	reportFormat = "human"
	reportColor = "bogus"
	if err := validateReportOptions(); err == nil || !strings.Contains(err.Error(), "unknown color mode") {
		t.Fatalf("expected invalid color error, got %v", err)
	}
}

func TestRunReportRejectsJSIntelSARIFCombination(t *testing.T) {
	oldFormat := reportFormat
	oldColor := reportColor
	oldIncludeJSIntel := reportIncludeJSIntel
	t.Cleanup(func() {
		reportFormat = oldFormat
		reportColor = oldColor
		reportIncludeJSIntel = oldIncludeJSIntel
	})

	reportFormat = "sarif"
	reportColor = "never"
	reportIncludeJSIntel = true
	if err := validateReportOptions(); err == nil || !strings.Contains(err.Error(), "not supported with SARIF") {
		t.Fatalf("expected JS-intel SARIF compatibility error, got %v", err)
	}
}

func TestRunRulesListLoadsRuleDirectory(t *testing.T) {
	dir := t.TempDir()
	data := []byte(`rules:
  - name: Dir Secret
    id: test.dir
    pattern: dirsecret_[A-Z0-9]+
`)
	if err := os.WriteFile(filepath.Join(dir, "dir.yml"), data, 0644); err != nil {
		t.Fatalf("failed to write rule: %v", err)
	}

	oldRulesPath := rulesPath
	oldInclude := rulesInclude
	oldExclude := rulesExclude
	oldFormat := outputFormat
	oldQuiet := quiet
	t.Cleanup(func() {
		rulesPath = oldRulesPath
		rulesInclude = oldInclude
		rulesExclude = oldExclude
		outputFormat = oldFormat
		quiet = oldQuiet
	})

	rulesPath = dir
	rulesInclude = ""
	rulesExclude = ""
	outputFormat = "json"
	quiet = false

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runRulesList(cmd, nil); err != nil {
		t.Fatalf("runRulesList failed: %v", err)
	}
	if !strings.Contains(out.String(), `"ID": "test.dir"`) {
		t.Fatalf("expected directory rule in output, got %s", out.String())
	}
}
