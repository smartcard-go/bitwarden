package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/spf13/cobra"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
)

// SecretRef represents a parsed bw://<item>/<field> secret URI reference.
type SecretRef struct {
	Item  string
	Field string
}

// ParseSecretRef parses a bw://<item>/<field> URI, splitting on the last slash so
// item names containing slashes (for example "prod/db") are supported cleanly.
func ParseSecretRef(raw string) (SecretRef, error) {
	if !strings.HasPrefix(raw, "bw://") {
		return SecretRef{}, fmt.Errorf("invalid secret reference %q: must start with bw://", raw)
	}
	rest := strings.TrimPrefix(raw, "bw://")
	idx := strings.LastIndex(rest, "/")
	if idx <= 0 || idx >= len(rest)-1 {
		return SecretRef{}, fmt.Errorf("invalid secret reference %q: expected bw://<item>/<field>", raw)
	}
	item := strings.TrimSpace(rest[:idx])
	field := strings.TrimSpace(rest[idx+1:])
	if item == "" || field == "" {
		return SecretRef{}, fmt.Errorf("invalid secret reference %q: empty item or field", raw)
	}
	return SecretRef{Item: item, Field: field}, nil
}

func (a *App) runCmd() *cobra.Command {
	var (
		envFiles  []string
		noMasking bool
	)

	cmd := &cobra.Command{
		Use:   "run [flags] [--] COMMAND [ARGS...]",
		Short: "run a command with Bitwarden bw:// secrets injected into its environment",
		Long: "Resolves bw://<item>/<field> references from the current environment and optional " +
			"--env-file dotenv files, injects plaintext secrets into the child process environment " +
			"only (never written to disk), and redacts secret values from stdout/stderr by default.",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.executeRun(cmd, args, envFiles, noMasking)
		},
	}

	f := cmd.Flags()
	f.SetInterspersed(false)
	f.StringArrayVar(&envFiles, "env-file", nil, "dotenv file with KEY=value or KEY=bw://<item>/<field> entries (repeatable)")
	f.BoolVar(&noMasking, "no-masking", false, "disable automatic [REDACTED] output masking")

	_ = cmd.RegisterFlagCompletionFunc("env-file", func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return nil, cobra.ShellCompDirectiveDefault
	})
	return cmd
}

type envEntry struct {
	key string
	val string
}

func (a *App) executeRun(cmd *cobra.Command, args, envFiles []string, noMasking bool) error {
	envList, secrets, err := a.resolveRunEnv(cmd.Context(), envFiles)
	if err != nil {
		return err
	}

	childEnv := make([]string, len(envList))
	for i, e := range envList {
		childEnv[i] = e.key + "=" + e.val
	}

	outW, errW, flushMaskers := a.buildMaskingWriters(secrets, noMasking)

	child := exec.CommandContext(cmd.Context(), args[0], args[1:]...) //nolint:gosec // Intentional execution of user-specified command for secret injection.
	child.Cancel = func() error {
		return child.Process.Signal(syscall.SIGTERM)
	}
	child.Env = childEnv
	child.Stdin = a.In
	child.Stdout = outW
	child.Stderr = errW

	if startErr := child.Start(); startErr != nil {
		return clierr.Explain("failed to execute "+args[0], startErr)
	}

	doneCh := make(chan struct{})
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		defer signal.Stop(sigCh)
		for {
			select {
			case <-doneCh:
				return
			case sig := <-sigCh:
				if child.Process != nil {
					_ = child.Process.Signal(sig)
				}
			}
		}
	}()

	waitErr := child.Wait()
	close(doneCh)
	flushMaskers()

	if waitErr != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](waitErr); ok {
			code := exitErr.ExitCode()
			if code < 0 {
				if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
					code = 128 + int(ws.Signal())
				} else {
					code = 1
				}
			}
			return &exitCodeError{code: code}
		}
		return waitErr
	}
	return nil
}

func (a *App) resolveRunEnv(ctx context.Context, envFiles []string) ([]envEntry, []string, error) {
	envList, err := buildBaseEnv(os.Environ(), envFiles)
	if err != nil {
		return nil, nil, err
	}

	type refEntry struct {
		idx int
		ref SecretRef
		raw string
	}
	var toResolve []refEntry
	for i, e := range envList {
		if strings.HasPrefix(e.val, "bw://") {
			ref, perr := ParseSecretRef(e.val)
			if perr != nil {
				return nil, nil, clierr.Usage("env %s: %v", e.key, perr)
			}
			toResolve = append(toResolve, refEntry{idx: i, ref: ref, raw: e.val})
		}
	}

	var secrets []string
	if len(toResolve) > 0 {
		cache := make(map[string]string, len(toResolve))
		for _, item := range toResolve {
			val, ok := cache[item.raw]
			if !ok {
				resp, rerr := withAutoUnlock(ctx, a, func(rpcCtx context.Context) (*bitwardenv1.GetItemFieldResponse, error) {
					_, vc := a.clients()
					return vc.GetItemField(rpcCtx, &bitwardenv1.GetItemFieldRequest{
						Query: item.ref.Item,
						Field: item.ref.Field,
					})
				})
				if rerr != nil {
					return nil, nil, fmt.Errorf("resolve %s (%s): %w", envList[item.idx].key, item.raw, rerr)
				}
				val = resp.Value
				cache[item.raw] = val
			}
			envList[item.idx].val = val
			if val != "" {
				secrets = append(secrets, val)
			}
		}
	}
	return envList, secrets, nil
}

func (a *App) buildMaskingWriters(secrets []string, noMasking bool) (outW, errW io.Writer, flush func()) {
	outW = a.Out
	errW = a.Err
	if noMasking {
		return outW, errW, func() {}
	}
	patterns := collectMaskPatterns(secrets)
	if len(patterns) == 0 {
		return outW, errW, func() {}
	}
	outMW := newMaskingWriter(a.Out, patterns)
	errMW := newMaskingWriter(a.Err, patterns)
	return outMW, errMW, func() {
		_ = outMW.Flush()
		_ = errMW.Flush()
	}
}

func buildBaseEnv(environ, envFiles []string) ([]envEntry, error) {
	entries := make([]envEntry, 0, len(environ))
	index := make(map[string]int, len(environ))
	set := func(k, v string) {
		if idx, ok := index[k]; ok {
			entries[idx].val = v
			return
		}
		index[k] = len(entries)
		entries = append(entries, envEntry{key: k, val: v})
	}

	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		set(k, v)
	}
	for _, path := range envFiles {
		parsed, err := parseEnvFile(path)
		if err != nil {
			return nil, err
		}
		for _, e := range parsed {
			set(e.key, e.val)
		}
	}
	return entries, nil
}

func parseEnvFile(path string) ([]envEntry, error) {
	f, err := os.Open(path) //nolint:gosec // User explicitly passed env file path via --env-file flag.
	if err != nil {
		return nil, clierr.Explain("cannot open env file "+path, err)
	}
	defer func() { _ = f.Close() }()

	var out []envEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSuffix(sc.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "export\t") {
			trimmed = strings.TrimSpace(trimmed[len("export"):])
		}
		k, rawVal, ok := strings.Cut(trimmed, "=")
		if !ok {
			return nil, clierr.Usage("%s:%d: expected KEY=VALUE", path, lineNo)
		}
		key := strings.TrimSpace(k)
		if key == "" {
			return nil, clierr.Usage("%s:%d: empty variable name", path, lineNo)
		}
		val := parseEnvValue(rawVal)
		out = append(out, envEntry{key: key, val: val})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read env file %s: %w", path, err)
	}
	return out, nil
}

func parseEnvValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 1 && s[0] == '\'' {
		if end := strings.IndexByte(s[1:], '\''); end >= 0 {
			rest := strings.TrimSpace(s[end+2:])
			if rest == "" || strings.HasPrefix(rest, "#") {
				return s[1 : end+1]
			}
		}
	}
	if len(s) >= 1 && s[0] == '"' {
		if val, ok := parseDoubleQuotedEnvValue(s); ok {
			return val
		}
	}
	if !strings.HasPrefix(s, "bw://") {
		if idx := strings.IndexAny(s, " \t"); idx >= 0 {
			rest := strings.TrimLeft(s[idx:], " \t")
			if strings.HasPrefix(rest, "#") {
				s = strings.TrimRight(s[:idx], " \t")
			}
		}
	}
	return s
}

func parseDoubleQuotedEnvValue(s string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	for i := 1; i < len(s); i++ {
		if s[i] == '"' {
			rest := strings.TrimSpace(s[i+1:])
			return b.String(), rest == "" || strings.HasPrefix(rest, "#")
		}
		if s[i] == '\\' && i+1 < len(s) {
			i++
			ch, known := unescapeEnvByte(s[i])
			if !known {
				b.WriteByte('\\')
			}
			b.WriteByte(ch)
			continue
		}
		b.WriteByte(s[i])
	}
	return "", false
}

func unescapeEnvByte(ch byte) (byte, bool) {
	switch ch {
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case '\\', '"':
		return ch, true
	default:
		return ch, false
	}
}

func collectMaskPatterns(secrets []string) []string {
	seen := make(map[string]struct{}, len(secrets))
	add := func(s string, minLen int) {
		if len(s) < minLen {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
	}
	for _, s := range secrets {
		add(s, 3)
		if strings.Contains(s, "\n") {
			for line := range strings.SplitSeq(s, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "-----") {
					continue
				}
				add(line, 8)
			}
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b string) int {
		if len(b) != len(a) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return out
}

type maskingWriter struct {
	mu       sync.Mutex
	dst      io.Writer
	replacer *strings.Replacer
	buf      bytes.Buffer
	maxChunk int
}

func newMaskingWriter(dst io.Writer, patterns []string) *maskingWriter {
	pairs := make([]string, 0, len(patterns)*2)
	maxLen := 0
	for _, p := range patterns {
		pairs = append(pairs, p, "[REDACTED]")
		if len(p) > maxLen {
			maxLen = len(p)
		}
	}
	maxChunk := max(64*1024, maxLen*2)
	return &maskingWriter{
		dst:      dst,
		replacer: strings.NewReplacer(pairs...),
		maxChunk: maxChunk,
	}
}

func (w *maskingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	_, _ = w.buf.Write(p)
	for {
		b := w.buf.Bytes()
		if idx := bytes.LastIndexByte(b, '\n'); idx >= 0 {
			chunk := string(b[:idx+1])
			w.buf.Next(idx + 1)
			if _, err := w.replacer.WriteString(w.dst, chunk); err != nil {
				return len(p), err
			}
			continue
		}
		if w.buf.Len() > w.maxChunk {
			keep := w.maxChunk / 2
			flushLen := w.buf.Len() - keep
			chunk := string(w.buf.Next(flushLen))
			if _, err := w.replacer.WriteString(w.dst, chunk); err != nil {
				return len(p), err
			}
		}
		break
	}
	return len(p), nil
}

func (w *maskingWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.buf.Len() == 0 {
		return nil
	}
	rest := w.buf.String()
	w.buf.Reset()
	_, err := w.replacer.WriteString(w.dst, rest)
	return err
}
