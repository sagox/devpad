package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/sagox/devpad/internal/detect"
	"github.com/sagox/devpad/internal/server"
	"github.com/sagox/devpad/internal/tools"
)

// Version is overridden at build time via -ldflags "-X github.com/sagox/devpad/internal/cli.Version=...".
var Version = "dev"

const defaultUIAddr = "127.0.0.1:7890"

type styler struct {
	color bool
}

func (s styler) wrap(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s styler) bold(text string) string   { return s.wrap("1", text) }
func (s styler) dim(text string) string    { return s.wrap("2", text) }
func (s styler) cyan(text string) string   { return s.wrap("36", text) }
func (s styler) green(text string) string  { return s.wrap("32", text) }
func (s styler) yellow(text string) string { return s.wrap("33", text) }
func (s styler) red(text string) string    { return s.wrap("31", text) }

type globalOpts struct {
	jsonOut bool
	noColor bool
	help    bool
	version bool
}

type flagSpec struct {
	name      string
	short     string
	takesVal  bool
}

type parsedFlags struct {
	set  map[string]bool
	vals map[string]string
	pos  []string
}

func parseArgs(args []string, specs []flagSpec, g *globalOpts, allowVersion bool) (*parsedFlags, error) {
	pf := &parsedFlags{
		set:  make(map[string]bool),
		vals: make(map[string]string),
	}

	byLong := make(map[string]flagSpec, len(specs))
	byShort := make(map[string]flagSpec, len(specs))
	for _, sp := range specs {
		byLong[sp.name] = sp
		if sp.short != "" {
			byShort[sp.short] = sp
		}
	}

	endOfFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if endOfFlags {
			pf.pos = append(pf.pos, a)
			continue
		}
		if a == "--" {
			endOfFlags = true
			continue
		}
		if a == "--json" {
			g.jsonOut = true
			continue
		}
		if a == "--no-color" {
			g.noColor = true
			continue
		}
		if a == "-h" || a == "--help" {
			g.help = true
			continue
		}
		if allowVersion && (a == "-v" || a == "--version") {
			g.version = true
			continue
		}

		if strings.HasPrefix(a, "--") {
			raw := a[2:]
			name, val, hasEq := strings.Cut(raw, "=")
			sp, ok := byLong[name]
			if !ok {
				return nil, fmt.Errorf("unknown flag %q", a)
			}
			pf.set[sp.name] = true
			if sp.takesVal {
				if hasEq {
					pf.vals[sp.name] = val
				} else {
					if i+1 >= len(args) {
						return nil, fmt.Errorf("flag %q requires a value", "--"+sp.name)
					}
					i++
					pf.vals[sp.name] = args[i]
				}
			} else if hasEq {
				b, err := strconv.ParseBool(val)
				if err != nil {
					return nil, fmt.Errorf("invalid boolean value %q for --%s", val, sp.name)
				}
				pf.set[sp.name] = b
			}
			continue
		}

		if strings.HasPrefix(a, "-") && len(a) > 1 {
			short := a[1:]
			// Support -n=5 or -n 5
			name, val, hasEq := strings.Cut(short, "=")
			sp, ok := byShort[name]
			if !ok {
				return nil, fmt.Errorf("unknown flag %q", a)
			}
			pf.set[sp.name] = true
			if sp.takesVal {
				if hasEq {
					pf.vals[sp.name] = val
				} else {
					if i+1 >= len(args) {
						return nil, fmt.Errorf("flag %q requires a value", "-"+sp.short)
					}
					i++
					pf.vals[sp.name] = args[i]
				}
			}
			continue
		}

		pf.pos = append(pf.pos, a)
	}

	return pf, nil
}

// extractPreFlags strips leading global flags before the subcommand name and also
// detects bare invocations with global flags only (e.g. `devpad --json`).
func extractGlobalPrefix(args []string) (subcmd string, rest []string, g globalOpts, err error) {
	i := 0
	for i < len(args) {
		a := args[i]
		switch a {
		case "--json":
			g.jsonOut = true
			i++
		case "--no-color":
			g.noColor = true
			i++
		case "-h", "--help":
			g.help = true
			i++
		case "-v", "--version":
			g.version = true
			i++
		case "--":
			// Anything after '--' is treated as positional input for auto-inspect
			return "", args[i+1:], g, nil
		default:
			if strings.HasPrefix(a, "-") {
				return "", nil, g, fmt.Errorf("unknown flag %q (run 'devpad --help' for usage)", a)
			}
			return a, args[i+1:], g, nil
		}
	}
	return "", nil, g, nil
}

// Run executes the devpad CLI with explicit I/O streams and TTY flags.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	subcmd, rest, g, err := extractGlobalPrefix(args)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	if g.version && subcmd == "" {
		fmt.Fprintf(stdout, "devpad %s\n", Version)
		return 0
	}

	if subcmd == "" && len(rest) == 0 {
		if g.help {
			printTopHelp(stdout)
			return 0
		}
		if stdinIsTTY {
			printTopHelp(stdout)
			return 0
		}
		// Zero-friction piped stdin mode: `pbpaste | devpad`
		raw, err := readStdinAll(stdin)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		st := newStyler(stdoutIsTTY, g.noColor)
		res := detect.Inspect(raw, time.Now())
		if g.jsonOut {
			return writeJSON(stdout, stderr, res)
		}
		renderInspect(stdout, res, st)
		return 0
	}

	if subcmd == "" && len(rest) > 0 {
		// Reached via `devpad -- <something>`
		st := newStyler(stdoutIsTTY, g.noColor)
		res := detect.Inspect(strings.Join(rest, " "), time.Now())
		if g.jsonOut {
			return writeJSON(stdout, stderr, res)
		}
		renderInspect(stdout, res, st)
		return 0
	}

	if subcmd == "help" {
		if len(rest) == 0 {
			printTopHelp(stdout)
			return 0
		}
		if !printSubcommandHelp(stdout, rest[0]) {
			fmt.Fprintf(stderr, "error: unknown command %q (run 'devpad --help' for usage)\n", rest[0])
			return 1
		}
		return 0
	}

	if g.help && len(rest) == 0 {
		if !printSubcommandHelp(stdout, subcmd) {
			fmt.Fprintf(stderr, "error: unknown command %q (run 'devpad --help' for usage)\n", subcmd)
			return 1
		}
		return 0
	}

	switch subcmd {
	case "inspect":
		return runInspect(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "jwt":
		return runJWT(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "cert":
		return runCert(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "json":
		return runJSON(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "diff":
		return runDiff(rest, g, stdout, stderr, stdoutIsTTY)
	case "convert":
		return runConvert(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "cron":
		return runCron(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "regex":
		return runRegex(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "time":
		return runTime(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "base64":
		return runBase64(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "hex":
		return runCodecSimple("hex", rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "url":
		return runURL(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "html":
		return runCodecSimple("html", rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "hash":
		return runHash(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "id":
		return runID(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "cidr":
		return runCIDR(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "text":
		return runText(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "chmod":
		return runChmod(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "http":
		return runHTTP(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "mcp-inspect":
		return runMCPInspect(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "sse":
		return runSSE(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "tokens":
		return runTokens(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "redact":
		return runRedact(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "keygen":
		return runKeygen(rest, g, stdout, stderr, stdoutIsTTY)
	case "struct":
		return runStruct(rest, g, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY)
	case "mcp":
		return runMCPCmd(rest, g, stdin, stdout, stderr)
	case "ui":
		return runUI(ctx, rest, g, stdout, stderr, stdoutIsTTY)
	case "completion":
		return runCompletion(rest, g, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q (run 'devpad --help' for usage)\n", subcmd)
		return 1
	}
}

func newStyler(stdoutIsTTY, noColorFlag bool) styler {
	if !stdoutIsTTY || noColorFlag || os.Getenv("NO_COLOR") != "" {
		return styler{color: false}
	}
	return styler{color: true}
}

func readStdinAll(stdin io.Reader) (string, error) {
	if stdin == nil {
		return "", nil
	}
	b, err := io.ReadAll(stdin)
	if err != nil {
		return "", fmt.Errorf("failed reading stdin: %w", err)
	}
	return string(b), nil
}

func isRegularFile(path string) bool {
	if path == "" || strings.ContainsAny(path, "\r\n\x00") {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func resolveInput(pos []string, stdin io.Reader, stdinIsTTY, allowFile, joinMultiple bool, cmdName string) (string, error) {
	if len(pos) > 0 {
		if len(pos) > 1 && !joinMultiple {
			return "", fmt.Errorf("%s: unexpected extra argument %q", cmdName, pos[1])
		}
		if allowFile && len(pos) == 1 && isRegularFile(pos[0]) {
			b, err := os.ReadFile(pos[0])
			if err != nil {
				return "", fmt.Errorf("%s: read %s: %w", cmdName, pos[0], err)
			}
			return string(b), nil
		}
		return strings.Join(pos, " "), nil
	}
	if stdinIsTTY {
		return "", fmt.Errorf("%s: missing input (provide an argument or pipe via stdin)", cmdName)
	}
	return readStdinAll(stdin)
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "error: failed to encode JSON: %v\n", err)
		return 1
	}
	return 0
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "error:", err)
	return 1
}

// --- Subcommand runners ---

func runInspect(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, nil, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "inspect")
		return 0
	}
	input, err := resolveInput(pf.pos, stdin, stdinIsTTY, false, true, "inspect")
	if err != nil {
		return fail(stderr, err)
	}
	res := detect.Inspect(input, time.Now())
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderInspect(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runJWT(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "secret", takesVal: true},
		{name: "key", takesVal: true},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "jwt")
		return 0
	}
	token, err := resolveInput(pf.pos, stdin, stdinIsTTY, false, false, "jwt")
	if err != nil {
		return fail(stderr, err)
	}
	pubKey := pf.vals["key"]
	if pubKey != "" && isRegularFile(pubKey) {
		b, err := os.ReadFile(pubKey)
		if err != nil {
			return fail(stderr, fmt.Errorf("jwt: read key file %s: %w", pubKey, err))
		}
		pubKey = string(b)
	}
	res, err := tools.DecodeJWT(token, pf.vals["secret"], pubKey, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderJWT(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runCert(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, nil, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "cert")
		return 0
	}
	pemInput, err := resolveInput(pf.pos, stdin, stdinIsTTY, true, false, "cert")
	if err != nil {
		return fail(stderr, err)
	}
	res, err := tools.InspectCert(pemInput, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderCert(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runJSON(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "minify"},
		{name: "sort"},
		{name: "query", takesVal: true},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "json")
		return 0
	}
	input, err := resolveInput(pf.pos, stdin, stdinIsTTY, true, false, "json")
	if err != nil {
		return fail(stderr, err)
	}
	mode := "format"
	if pf.vals["query"] != "" || pf.set["query"] {
		mode = "query"
	} else if pf.set["minify"] {
		mode = "minify"
	}
	res, err := tools.ProcessJSON(input, mode, pf.set["sort"], pf.vals["query"])
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	fmt.Fprintln(stdout, res.Output)
	return 0
}

func runDiff(args []string, g globalOpts, stdout, stderr io.Writer, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "mode", takesVal: true},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "diff")
		return 0
	}
	if len(pf.pos) != 2 {
		return fail(stderr, errors.New("diff: requires exactly two arguments <left> <right>"))
	}
	left, err := readFileOrInline(pf.pos[0], "diff")
	if err != nil {
		return fail(stderr, err)
	}
	right, err := readFileOrInline(pf.pos[1], "diff")
	if err != nil {
		return fail(stderr, err)
	}
	mode := pf.vals["mode"]
	if mode == "" {
		mode = "auto"
	}
	res, err := tools.Diff(left, right, mode)
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderDiff(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func readFileOrInline(arg, cmdName string) (string, error) {
	if isRegularFile(arg) {
		b, err := os.ReadFile(arg)
		if err != nil {
			return "", fmt.Errorf("%s: read %s: %w", cmdName, arg, err)
		}
		return string(b), nil
	}
	return arg, nil
}

func runConvert(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "to", takesVal: true},
		{name: "from", takesVal: true},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "convert")
		return 0
	}
	to := pf.vals["to"]
	if to == "" {
		return fail(stderr, errors.New("convert: --to flag is required (json, yaml, or toml)"))
	}
	input, err := resolveInput(pf.pos, stdin, stdinIsTTY, true, false, "convert")
	if err != nil {
		return fail(stderr, err)
	}
	from := pf.vals["from"]
	if from == "" {
		from = "auto"
	}
	res, err := tools.ConvertFormat(input, from, to)
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	fmt.Fprintln(stdout, res.Output)
	return 0
}

func runCron(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "count", short: "n", takesVal: true},
		{name: "tz", takesVal: true},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "cron")
		return 0
	}
	expr, err := resolveInput(pf.pos, stdin, stdinIsTTY, false, true, "cron")
	if err != nil {
		return fail(stderr, err)
	}
	count := 10
	if pf.set["count"] {
		n, convErr := strconv.Atoi(pf.vals["count"])
		if convErr != nil || n <= 0 {
			return fail(stderr, fmt.Errorf("cron: invalid --count %q (must be a positive integer)", pf.vals["count"]))
		}
		count = n
	}
	tz := pf.vals["tz"]
	if tz == "" {
		tz = "UTC"
	}
	res, err := tools.ExplainCron(expr, count, tz, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderCron(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runRegex(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "replace", takesVal: true},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "regex")
		return 0
	}
	if len(pf.pos) == 0 {
		return fail(stderr, errors.New("regex: missing <pattern> argument"))
	}
	pattern := pf.pos[0]
	var input string
	if len(pf.pos) > 2 {
		return fail(stderr, fmt.Errorf("regex: unexpected extra argument %q", pf.pos[2]))
	} else if len(pf.pos) == 2 {
		input = pf.pos[1]
	} else if !stdinIsTTY {
		input, err = readStdinAll(stdin)
		if err != nil {
			return fail(stderr, err)
		}
	} else {
		return fail(stderr, errors.New("regex: missing input (pass [input] or pipe via stdin)"))
	}

	res, err := tools.RunRegex(pattern, input, pf.vals["replace"], pf.set["replace"])
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderRegex(stdout, res, pf.set["replace"], newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runTime(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "tz", takesVal: true},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "time")
		return 0
	}
	input := "now"
	if len(pf.pos) > 0 {
		input = strings.Join(pf.pos, " ")
	} else if !stdinIsTTY {
		raw, err := readStdinAll(stdin)
		if err != nil {
			return fail(stderr, err)
		}
		if strings.TrimSpace(raw) != "" {
			input = raw
		}
	}
	res, err := tools.ParseTime(input, pf.vals["tz"], time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderTime(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runBase64(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "url"},
		{name: "decode", short: "d"},
		{name: "encode", short: "e"},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "base64")
		return 0
	}
	op, pos, err := resolveCodecOp("base64", pf.pos, pf.set["encode"], pf.set["decode"])
	if err != nil {
		return fail(stderr, err)
	}
	input, err := resolveInput(pos, stdin, stdinIsTTY, false, false, "base64")
	if err != nil {
		return fail(stderr, err)
	}
	codec := "base64"
	if pf.set["url"] {
		codec = "base64url"
	}
	if op == "decode" {
		input = strings.TrimSpace(input)
	}
	res, err := tools.RunCodec(codec, op, input)
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	fmt.Fprintln(stdout, res.Output)
	return 0
}

func runCodecSimple(codec string, args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "decode", short: "d"},
		{name: "encode", short: "e"},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, codec)
		return 0
	}
	op, pos, err := resolveCodecOp(codec, pf.pos, pf.set["encode"], pf.set["decode"])
	if err != nil {
		return fail(stderr, err)
	}
	input, err := resolveInput(pos, stdin, stdinIsTTY, false, false, codec)
	if err != nil {
		return fail(stderr, err)
	}
	if codec == "hex" && op == "decode" {
		input = strings.TrimSpace(input)
	}
	res, err := tools.RunCodec(codec, op, input)
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	fmt.Fprintln(stdout, res.Output)
	return 0
}

func resolveCodecOp(cmdName string, pos []string, encodeFlag, decodeFlag bool) (string, []string, error) {
	if encodeFlag && decodeFlag {
		return "", nil, fmt.Errorf("%s: cannot specify both --encode and --decode", cmdName)
	}
	op := "encode"
	if decodeFlag {
		op = "decode"
	}
	if len(pos) > 0 {
		first := strings.ToLower(pos[0])
		if first == "encode" || first == "decode" {
			if encodeFlag && first != "encode" {
				return "", nil, fmt.Errorf("%s: conflicting --encode flag and %q", cmdName, pos[0])
			}
			if decodeFlag && first != "decode" {
				return "", nil, fmt.Errorf("%s: conflicting --decode flag and %q", cmdName, pos[0])
			}
			return first, pos[1:], nil
		}
	}
	return op, pos, nil
}

func runURL(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "decode", short: "d"},
		{name: "encode", short: "e"},
		{name: "parse", short: "p"},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "url")
		return 0
	}

	op := "parse"
	switch {
	case pf.set["decode"]:
		op = "decode"
	case pf.set["encode"]:
		op = "encode"
	case pf.set["parse"]:
		op = "parse"
	}

	pos := pf.pos
	if len(pos) > 0 {
		first := strings.ToLower(pos[0])
		if first == "parse" || first == "encode" || first == "decode" {
			op = first
			pos = pos[1:]
		}
	}

	input, err := resolveInput(pos, stdin, stdinIsTTY, false, false, "url")
	if err != nil {
		return fail(stderr, err)
	}

	if op == "parse" {
		res, err := tools.ParseURL(input)
		if err != nil {
			return fail(stderr, err)
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, res)
		}
		renderURL(stdout, res, newStyler(stdoutIsTTY, g.noColor))
		return 0
	}

	if op == "decode" {
		input = strings.TrimSpace(input)
	}
	res, err := tools.RunCodec("url", op, input)
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	fmt.Fprintln(stdout, res.Output)
	return 0
}

func runHash(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "key", takesVal: true},
		{name: "compare", takesVal: true},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "hash")
		return 0
	}
	input, err := resolveInput(pf.pos, stdin, stdinIsTTY, true, false, "hash")
	if err != nil {
		return fail(stderr, err)
	}
	res := tools.ComputeHashes(input, pf.vals["key"], pf.vals["compare"])
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderHash(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runID(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "count", short: "n", takesVal: true},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "id")
		return 0
	}

	op := "uuidv7"
	if len(pf.pos) > 0 {
		op = strings.ToLower(pf.pos[0])
	}

	if op == "inspect" {
		input, err := resolveInput(pf.pos[1:], stdin, stdinIsTTY, false, false, "id inspect")
		if err != nil {
			return fail(stderr, err)
		}
		res, err := tools.InspectID(input)
		if err != nil {
			return fail(stderr, err)
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, res)
		}
		renderIDInspect(stdout, res, newStyler(stdoutIsTTY, g.noColor))
		return 0
	}

	if len(pf.pos) > 1 {
		return fail(stderr, fmt.Errorf("id: unexpected extra argument %q", pf.pos[1]))
	}
	count := 1
	if pf.set["count"] {
		n, convErr := strconv.Atoi(pf.vals["count"])
		if convErr != nil || n <= 0 {
			return fail(stderr, fmt.Errorf("id: invalid --count %q (must be between 1 and 100)", pf.vals["count"]))
		}
		count = n
	}
	res, err := tools.GenerateIDs(op, count, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	for _, id := range res.IDs {
		fmt.Fprintln(stdout, id)
	}
	return 0
}

func runCIDR(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "contains", takesVal: true},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "cidr")
		return 0
	}
	cidrStr, err := resolveInput(pf.pos, stdin, stdinIsTTY, false, false, "cidr")
	if err != nil {
		return fail(stderr, err)
	}
	res, err := tools.InspectCIDR(cidrStr, pf.vals["contains"])
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderCIDR(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runText(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, nil, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "text")
		return 0
	}
	if len(pf.pos) == 0 {
		return fail(stderr, errors.New("text: operation required (stats, camel, snake, kebab, pascal, screaming, upper, lower, sort, dedupe, reverse, trim, lines)"))
	}
	op := pf.pos[0]
	input, err := resolveInput(pf.pos[1:], stdin, stdinIsTTY, false, false, "text")
	if err != nil {
		return fail(stderr, err)
	}
	res, err := tools.TransformText(input, op)
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	if strings.EqualFold(strings.TrimSpace(op), "stats") {
		renderTextStats(stdout, res.Stats, newStyler(stdoutIsTTY, g.noColor))
		return 0
	}
	fmt.Fprintln(stdout, res.Output)
	return 0
}

func runChmod(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, nil, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "chmod")
		return 0
	}
	input, err := resolveInput(pf.pos, stdin, stdinIsTTY, false, false, "chmod")
	if err != nil {
		return fail(stderr, err)
	}
	res, err := tools.ParseChmod(input)
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderChmod(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runHTTP(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, nil, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "http")
		return 0
	}
	query := ""
	if len(pf.pos) > 0 {
		query = strings.Join(pf.pos, " ")
	} else if !stdinIsTTY {
		raw, err := readStdinAll(stdin)
		if err != nil {
			return fail(stderr, err)
		}
		query = strings.TrimSpace(raw)
	}
	res := tools.LookupHTTPStatus(query)
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderHTTP(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runUI(ctx context.Context, args []string, g globalOpts, stdout, stderr io.Writer, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, []flagSpec{
		{name: "addr", takesVal: true},
		{name: "open"},
		{name: "allow-remote"},
	}, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "ui")
		return 0
	}
	if len(pf.pos) > 0 {
		return fail(stderr, fmt.Errorf("ui: unexpected argument %q", pf.pos[0]))
	}
	addr := pf.vals["addr"]
	if addr == "" {
		addr = defaultUIAddr
	}
	srv, err := server.New(server.Config{
		Addr:        addr,
		AllowRemote: pf.set["allow-remote"],
		Version:     Version,
	})
	if err != nil {
		return fail(stderr, err)
	}

	st := newStyler(stdoutIsTTY, g.noColor)
	openFlag := pf.set["open"]

	err = srv.ListenAndServe(ctx, func(url string) {
		fmt.Fprintf(stdout, "%s running at %s %s\n",
			st.bold("devpad UI"),
			st.cyan(url),
			st.dim("(offline · zero egress · Ctrl+C to stop)"),
		)
		if openFlag {
			go func() {
				if bErr := openBrowser(url); bErr != nil {
					fmt.Fprintf(stderr, "warning: could not open browser: %v\n", bErr)
				}
			}()
		}
	})
	if err != nil {
		return fail(stderr, err)
	}
	return 0
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}

func runMCPInspect(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, nil, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "mcp-inspect")
		return 0
	}
	in, err := resolveInput(pf.pos, stdin, stdinIsTTY, true, true, "mcp-inspect")
	if err != nil {
		return fail(stderr, err)
	}
	res, err := tools.InspectMCP(in)
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderMCPInspect(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runSSE(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	pf, err := parseArgs(args, nil, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "sse")
		return 0
	}
	in, err := resolveInput(pf.pos, stdin, stdinIsTTY, true, true, "sse")
	if err != nil {
		return fail(stderr, err)
	}
	res, err := tools.DecodeSSE(in)
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderSSE(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runTokens(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	specs := []flagSpec{
		{name: "model", short: "m", takesVal: true},
	}
	pf, err := parseArgs(args, specs, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "tokens")
		return 0
	}
	in, err := resolveInput(pf.pos, stdin, stdinIsTTY, true, true, "tokens")
	if err != nil {
		return fail(stderr, err)
	}
	res, err := tools.EstimateTokens(in, pf.vals["model"])
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderTokens(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runRedact(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	specs := []flagSpec{
		{name: "style", takesVal: true},
		{name: "keep-emails"},
		{name: "keep-ips"},
	}
	pf, err := parseArgs(args, specs, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "redact")
		return 0
	}
	in, err := resolveInput(pf.pos, stdin, stdinIsTTY, true, true, "redact")
	if err != nil {
		return fail(stderr, err)
	}
	res, err := tools.RedactSecrets(in, tools.RedactOptions{
		Style:      pf.vals["style"],
		KeepEmails: pf.set["keep-emails"],
		KeepIPs:    pf.set["keep-ips"],
	})
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderRedact(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runKeygen(args []string, g globalOpts, stdout, stderr io.Writer, stdoutIsTTY bool) int {
	specs := []flagSpec{
		{name: "prefix", takesVal: true},
		{name: "length", short: "l", takesVal: true},
		{name: "count", short: "n", takesVal: true},
	}
	pf, err := parseArgs(args, specs, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "keygen")
		return 0
	}
	kind := "ed25519"
	if len(pf.pos) > 1 {
		return fail(stderr, fmt.Errorf("keygen: unexpected extra argument %q", pf.pos[1]))
	}
	if len(pf.pos) == 1 {
		kind = pf.pos[0]
	}
	length := 0
	if rawLen, ok := pf.vals["length"]; ok {
		v, pErr := strconv.Atoi(rawLen)
		if pErr != nil {
			return fail(stderr, fmt.Errorf("keygen: invalid --length %q", rawLen))
		}
		length = v
	}
	count := 1
	if rawCnt, ok := pf.vals["count"]; ok {
		v, pErr := strconv.Atoi(rawCnt)
		if pErr != nil {
			return fail(stderr, fmt.Errorf("keygen: invalid --count %q", rawCnt))
		}
		count = v
	}
	res, err := tools.GenerateSecret(tools.KeygenOptions{
		Kind:   kind,
		Prefix: pf.vals["prefix"],
		Length: length,
		Count:  count,
	})
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	renderKeygen(stdout, res, newStyler(stdoutIsTTY, g.noColor))
	return 0
}

func runStruct(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool) int {
	specs := []flagSpec{
		{name: "to", takesVal: true},
		{name: "name", takesVal: true},
	}
	pf, err := parseArgs(args, specs, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "struct")
		return 0
	}
	in, err := resolveInput(pf.pos, stdin, stdinIsTTY, true, true, "struct")
	if err != nil {
		return fail(stderr, err)
	}
	target := pf.vals["to"]
	if target == "" {
		target = "go"
	}
	res, err := tools.JSONToTypes(in, target, pf.vals["name"])
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	_ = stdoutIsTTY
	fmt.Fprintln(stdout, res.Output)
	return 0
}

func runMCPCmd(args []string, g globalOpts, stdin io.Reader, stdout, stderr io.Writer) int {
	pf, err := parseArgs(args, nil, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "mcp")
		return 0
	}
	if len(pf.pos) > 0 {
		return fail(stderr, fmt.Errorf("mcp: unexpected argument %q", pf.pos[0]))
	}
	if err := runMCPServer(stdin, stdout); err != nil {
		return fail(stderr, err)
	}
	return 0
}

// --- Human-readable output renderers ---

func renderInspect(w io.Writer, res *detect.Result, st styler) {
	fmt.Fprintf(w, "%s %s %s\n",
		st.bold("Detected:"),
		st.cyan(strings.ToUpper(res.Kind)),
		st.dim(fmt.Sprintf("(%.0f%% confidence)", res.Confidence*100)),
	)
	fmt.Fprintf(w, "%s  %s\n\n", st.bold("Summary:"), res.Summary)

	switch v := res.Result.(type) {
	case *tools.CertResult:
		renderCert(w, v, st)
	case *tools.JWTResult:
		renderJWT(w, v, st)
	case *tools.MCPInspectResult:
		renderMCPInspect(w, v, st)
	case *tools.SSEResult:
		renderSSE(w, v, st)
	case *tools.RedactResult:
		renderRedact(w, v, st)
	case *tools.CIDRResult:
		renderCIDR(w, v, st)
	case *tools.IDInspect:
		renderIDInspect(w, v, st)
	case *tools.URLResult:
		renderURL(w, v, st)
	case *tools.JSONResult:
		fmt.Fprintln(w, v.Output)
	case *tools.CronResult:
		renderCron(w, v, st)
	case *tools.TimeResult:
		renderTime(w, v, st)
	case *tools.CodecResult:
		fmt.Fprintf(w, "%s\n%s\n", st.bold("Decoded:"), v.Output)
	case *detect.TextInspectResult:
		renderTextStats(w, v.Stats, st)
		if v.Hashes != nil {
			fmt.Fprintln(w)
			renderHash(w, v.Hashes, st)
		}
	default:
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
	}
}

func renderRedact(w io.Writer, res *tools.RedactResult, st styler) {
	if res.Clean {
		fmt.Fprintln(w, st.green("Clean: no secrets or PII detected."))
	} else {
		fmt.Fprintf(w, "  Redacted: %s across %d category(s) (style=%s)\n",
			st.yellow(strconv.Itoa(res.FindingCount)), res.UniqueKinds, res.Style)
		for _, f := range res.Findings {
			fmt.Fprintf(w, "    - %-16s x%d  %s\n", f.Kind, f.Count, st.dim(strings.Join(f.Samples, ", ")))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, res.Redacted)
}

func renderKeygen(w io.Writer, res *tools.KeygenResult, st styler) {
	fmt.Fprintf(w, "  Algorithm: %s (%d-bit entropy)\n", st.cyan(res.Algorithm), res.EntropyBits)
	if res.Fingerprint != "" {
		fmt.Fprintf(w, "  Fingerprint: %s\n", res.Fingerprint)
	}
	if res.PublicKey != "" {
		fmt.Fprintf(w, "\n%s\n%s", st.bold("Public Key:"), res.PublicKey)
	}
	if res.PrivateKey != "" {
		fmt.Fprintf(w, "\n%s\n%s", st.bold("Private Key:"), res.PrivateKey)
	}
	if len(res.Values) > 0 {
		fmt.Fprintln(w)
		for _, v := range res.Values {
			fmt.Fprintln(w, v)
		}
	}
}

func renderMCPInspect(w io.Writer, res *tools.MCPInspectResult, st styler) {
	fmt.Fprintf(w, "  Format:  %s (%d frame(s), %d method(s), %d issue(s))\n",
		st.cyan(res.Format), res.FrameCount, res.MethodCount, res.IssueCount)
	if len(res.ToolNames) > 0 {
		fmt.Fprintf(w, "  Tools:   %s\n", strings.Join(res.ToolNames, ", "))
	}
	if len(res.Issues) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.yellow("Schema / Protocol Issues:"))
		for _, iss := range res.Issues {
			fmt.Fprintf(w, "  - %s\n", iss)
		}
	}
	fmt.Fprintf(w, "\n%s\n", st.bold("Frames:"))
	for _, f := range res.Frames {
		fmt.Fprintf(w, "  #%d  %-12s  %s\n", f.Index, st.cyan("["+f.Kind+"]"), f.Summary)
	}
}

func renderSSE(w io.Writer, res *tools.SSEResult, st styler) {
	fmt.Fprintf(w, "  Flavor:  %s (%d event(s), %d JSON)", st.cyan(res.Flavor), res.EventCount, res.JSONCount)
	if res.Model != "" {
		fmt.Fprintf(w, " | model=%s", res.Model)
	}
	if res.FinishReason != "" {
		fmt.Fprintf(w, " | finish=%s", res.FinishReason)
	}
	if res.Done {
		fmt.Fprintf(w, " | %s", st.green("[DONE]"))
	}
	fmt.Fprintln(w)
	if res.Reasoning != "" {
		fmt.Fprintf(w, "\n%s\n%s\n", st.bold("Reasoning:"), res.Reasoning)
	}
	if res.Text != "" {
		fmt.Fprintf(w, "\n%s\n%s\n", st.bold("Reassembled Text:"), res.Text)
	}
	if len(res.ToolCalls) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold("Tool Calls:"))
		for _, tc := range res.ToolCalls {
			fmt.Fprintf(w, "  [%d] %s(%s)\n", tc.Index, st.cyan(tc.Name), tc.Arguments)
		}
	}
}

func renderTokens(w io.Writer, res *tools.TokenEstimateResult, st styler) {
	fmt.Fprintf(w, "  Estimated Tokens: %s (%s, %.2f chars/token)\n",
		st.cyan(strconv.Itoa(res.EstimatedTokens)), res.ContentProfile, res.CharsPerToken)
	fmt.Fprintf(w, "  Input Size:       %d bytes | %d chars | %d words | %d lines\n",
		res.Bytes, res.Chars, res.Words, res.Lines)
	fmt.Fprintf(w, "  Note:             %s\n\n", st.dim(res.EstimateNote))
	fmt.Fprintf(w, "  %-20s %-10s %-10s %-12s %-12s\n", "Model", "Provider", "Context%", "Input $", "Output $")
	for _, m := range res.Models {
		fmt.Fprintf(w, "  %-20s %-10s %8.3f%% $%-11.6f $%-11.6f\n",
			m.Model, m.Provider, m.ContextPct, m.InputCostUSD, m.OutputCostUSD)
	}
}

func renderJWT(w io.Writer, res *tools.JWTResult, st styler) {
	hdrJSON, _ := json.MarshalIndent(res.Header, "", "  ")
	payJSON, _ := json.MarshalIndent(res.Payload, "", "  ")

	fmt.Fprintf(w, "%s %s\n", st.bold("Algorithm:"), res.Algorithm)
	if res.IssuedAt != "" {
		fmt.Fprintf(w, "%s %s\n", st.bold("Issued At:"), res.IssuedAt)
	}
	if res.NotBefore != "" {
		fmt.Fprintf(w, "%s %s\n", st.bold("Not Before:"), res.NotBefore)
	}
	if res.ExpiresAt != "" {
		status := res.ExpiresIn
		if res.Expired != nil && *res.Expired {
			status = st.red(status)
		} else {
			status = st.green(status)
		}
		fmt.Fprintf(w, "%s %s (%s)\n", st.bold("Expires At:"), res.ExpiresAt, status)
	}
	if res.Verified != nil {
		if *res.Verified {
			fmt.Fprintf(w, "%s %s\n", st.bold("Signature:"), st.green(res.VerifyDetail))
		} else {
			fmt.Fprintf(w, "%s %s\n", st.bold("Signature:"), st.red(res.VerifyDetail))
		}
	}
	fmt.Fprintf(w, "\n%s\n%s\n\n%s\n%s\n",
		st.bold("Header:"), string(hdrJSON),
		st.bold("Payload:"), string(payJSON),
	)
}

func renderCert(w io.Writer, res *tools.CertResult, st styler) {
	for i, c := range res.Certificates {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s\n", st.bold(fmt.Sprintf("Certificate #%d", i+1)))
		fmt.Fprintf(w, "  Subject:    %s\n", c.Subject)
		fmt.Fprintf(w, "  Issuer:     %s\n", c.Issuer)
		fmt.Fprintf(w, "  Serial:     %s\n", c.Serial)
		fmt.Fprintf(w, "  NotBefore:  %s\n", c.NotBefore)
		status := st.green(fmt.Sprintf("valid (%dd remaining)", c.DaysRemaining))
		if c.Expired {
			status = st.red("EXPIRED")
		}
		fmt.Fprintf(w, "  NotAfter:   %s (%s)\n", c.NotAfter, status)
		fmt.Fprintf(w, "  CA:         %v\n", c.IsCA)
		fmt.Fprintf(w, "  Key:        %s %d-bit (%s)\n", c.KeyAlgorithm, c.KeyBits, c.SignatureAlgorithm)
		if len(c.DNSNames) > 0 {
			fmt.Fprintf(w, "  DNS SANs:   %s\n", strings.Join(c.DNSNames, ", "))
		}
		if len(c.IPAddresses) > 0 {
			fmt.Fprintf(w, "  IP SANs:    %s\n", strings.Join(c.IPAddresses, ", "))
		}
		if len(c.KeyUsage) > 0 {
			fmt.Fprintf(w, "  Key Usage:  %s\n", strings.Join(c.KeyUsage, ", "))
		}
		fmt.Fprintf(w, "  SHA-256:    %s\n", c.SHA256Fingerprint)
		fmt.Fprintf(w, "  SHA-1:      %s\n", c.SHA1Fingerprint)
	}
}

func renderDiff(w io.Writer, res *tools.DiffResult, st styler) {
	if res.Equal {
		fmt.Fprintln(w, st.green("No differences (equal)."))
		return
	}
	for _, line := range strings.Split(res.Unified, "\n") {
		switch {
		case strings.HasPrefix(line, "--- "), strings.HasPrefix(line, "+++ "):
			fmt.Fprintln(w, st.bold(line))
		case strings.HasPrefix(line, "@@"):
			fmt.Fprintln(w, st.cyan(line))
		case strings.HasPrefix(line, "+"):
			fmt.Fprintln(w, st.green(line))
		case strings.HasPrefix(line, "-"):
			fmt.Fprintln(w, st.red(line))
		default:
			fmt.Fprintln(w, line)
		}
	}
}

func renderCron(w io.Writer, res *tools.CronResult, st styler) {
	fmt.Fprintf(w, "%s  %s\n", st.bold("Expression:"), res.Expression)
	if res.Normalized != res.Expression {
		fmt.Fprintf(w, "%s  %s\n", st.bold("Normalized:"), res.Normalized)
	}
	fmt.Fprintf(w, "%s %s\n", st.bold("Description:"), st.cyan(res.Description))
	if len(res.NextRuns) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold("Next Runs:"))
		for i, run := range res.NextRuns {
			fmt.Fprintf(w, "  %2d. %-25s  %s\n", i+1, run.UTC, st.dim("("+run.Relative+")"))
		}
	}
}

func renderRegex(w io.Writer, res *tools.RegexResult, replaceMode bool, st styler) {
	fmt.Fprintf(w, "%s %d\n", st.bold("Matches:"), res.MatchCount)
	for i, m := range res.Matches {
		fmt.Fprintf(w, "  #%d [%d:%d] %q\n", i+1, m.Start, m.End, m.Full)
		for _, grp := range m.Groups {
			label := fmt.Sprintf("$%d", grp.Index)
			if grp.Name != "" {
				label += " (" + grp.Name + ")"
			}
			fmt.Fprintf(w, "      %s = %q\n", st.dim(label), grp.Value)
		}
	}
	if replaceMode {
		fmt.Fprintf(w, "\n%s\n%s\n", st.bold("Replaced:"), res.Replaced)
	}
}

func renderTime(w io.Writer, res *tools.TimeResult, st styler) {
	fmt.Fprintf(w, "  UTC:      %s\n", st.cyan(res.UTC))
	fmt.Fprintf(w, "  Local:    %s\n", res.Local)
	fmt.Fprintf(w, "  RFC1123:  %s\n", res.RFC1123)
	fmt.Fprintf(w, "  Relative: %s\n", res.Relative)
	fmt.Fprintf(w, "  Unit:     %s\n", res.DetectedUnit)
	fmt.Fprintf(w, "  Unix (s): %d\n", res.Unix)
	fmt.Fprintf(w, "  Unix(ms): %d\n", res.UnixMS)
	fmt.Fprintf(w, "  Unix(us): %d\n", res.UnixUS)
	fmt.Fprintf(w, "  Unix(ns): %d\n", res.UnixNS)
}

func renderURL(w io.Writer, res *tools.URLResult, st styler) {
	fmt.Fprintf(w, "  Scheme:   %s\n", res.Scheme)
	fmt.Fprintf(w, "  Host:     %s\n", st.cyan(res.Host))
	if res.Port != "" {
		fmt.Fprintf(w, "  Port:     %s\n", res.Port)
	}
	if res.Path != "" {
		fmt.Fprintf(w, "  Path:     %s\n", res.Path)
	}
	if res.Fragment != "" {
		fmt.Fprintf(w, "  Fragment: %s\n", res.Fragment)
	}
	if res.RawQuery != "" {
		fmt.Fprintf(w, "  Query:    %s\n", res.RawQuery)
	}
	if len(res.Params) > 0 {
		fmt.Fprintf(w, "  Params:\n")
		for _, p := range res.Params {
			fmt.Fprintf(w, "    %s = %s\n", st.bold(p.Key), p.Value)
		}
	}
}

func renderHash(w io.Writer, res *tools.HashResult, st styler) {
	fmt.Fprintf(w, "  Bytes:   %d\n", res.InputBytes)
	fmt.Fprintf(w, "  MD5:     %s\n", res.MD5)
	fmt.Fprintf(w, "  SHA-1:   %s\n", res.SHA1)
	fmt.Fprintf(w, "  SHA-256: %s\n", st.cyan(res.SHA256))
	fmt.Fprintf(w, "  SHA-512: %s\n", res.SHA512)
	if res.HMACSHA256 != "" {
		fmt.Fprintf(w, "  HMAC-256:%s\n", " "+res.HMACSHA256)
	}
	if res.HMACSHA512 != "" {
		fmt.Fprintf(w, "  HMAC-512:%s\n", " "+res.HMACSHA512)
	}
	if res.CompareMatch != nil {
		if *res.CompareMatch {
			fmt.Fprintf(w, "  Compare: %s\n", st.green("MATCH"))
		} else {
			fmt.Fprintf(w, "  Compare: %s\n", st.red("MISMATCH"))
		}
	}
}

func renderIDInspect(w io.Writer, res *tools.IDInspect, st styler) {
	fmt.Fprintf(w, "  Kind:      %s\n", st.cyan(strings.ToUpper(res.Kind)))
	if res.Version != 0 {
		fmt.Fprintf(w, "  Version:   %d\n", res.Version)
	}
	if res.Variant != "" {
		fmt.Fprintf(w, "  Variant:   %s\n", res.Variant)
	}
	if res.Timestamp != "" {
		fmt.Fprintf(w, "  Timestamp: %s\n", res.Timestamp)
		fmt.Fprintf(w, "  Unix (ms): %d\n", res.UnixMS)
	}
	fmt.Fprintf(w, "  Hex:       %s\n", res.Hex)
}

func renderCIDR(w io.Writer, res *tools.CIDRResult, st styler) {
	fmt.Fprintf(w, "  CIDR:      %s (IPv%d, %s)\n", st.cyan(res.CIDR), res.IPVersion, res.Scope)
	fmt.Fprintf(w, "  Network:   %s\n", res.Network)
	if res.Broadcast != "" {
		fmt.Fprintf(w, "  Broadcast: %s\n", res.Broadcast)
	}
	if res.Netmask != "" {
		fmt.Fprintf(w, "  Netmask:   %s\n", res.Netmask)
	}
	if res.Wildcard != "" {
		fmt.Fprintf(w, "  Wildcard:  %s\n", res.Wildcard)
	}
	fmt.Fprintf(w, "  Range:     %s - %s\n", res.FirstHost, res.LastHost)
	fmt.Fprintf(w, "  Total:     %s\n", res.TotalAddresses)
	fmt.Fprintf(w, "  Usable:    %s\n", res.UsableHosts)
	if res.ContainsIP != nil {
		if *res.ContainsIP {
			fmt.Fprintf(w, "  Contains:  %s\n", st.green("true"))
		} else {
			fmt.Fprintf(w, "  Contains:  %s\n", st.red("false"))
		}
	}
}

func renderTextStats(w io.Writer, stats tools.TextStats, _ styler) {
	fmt.Fprintf(w, "  Bytes: %d\n", stats.Bytes)
	fmt.Fprintf(w, "  Chars: %d\n", stats.Chars)
	fmt.Fprintf(w, "  Words: %d\n", stats.Words)
	fmt.Fprintf(w, "  Lines: %d\n", stats.Lines)
}

func renderChmod(w io.Writer, res *tools.ChmodResult, st styler) {
	fmt.Fprintf(w, "  Octal:    %s\n", st.cyan(res.Octal))
	fmt.Fprintf(w, "  Symbolic: %s\n", res.Symbolic)
	fmt.Fprintf(w, "  Owner:    %s\n", res.Owner)
	fmt.Fprintf(w, "  Group:    %s\n", res.Group)
	fmt.Fprintf(w, "  Other:    %s\n", res.Other)
	if res.Special != "" {
		fmt.Fprintf(w, "  Special:  %s\n", res.Special)
	}
}

func renderHTTP(w io.Writer, res *tools.HTTPStatusResult, st styler) {
	if len(res.Matches) == 0 {
		fmt.Fprintln(w, st.yellow("No matching HTTP status codes."))
		return
	}
	for _, m := range res.Matches {
		fmt.Fprintf(w, "  %s  %-30s  %s\n",
			st.cyan(strconv.Itoa(m.Code)),
			st.bold(m.Name),
			st.dim("("+m.Category+")"),
		)
		fmt.Fprintf(w, "       %s\n", m.Description)
	}
}

// --- Help text ---

func printTopHelp(w io.Writer) {
	fmt.Fprint(w, `devpad - offline-first developer Swiss-Army knife

USAGE:
  pbpaste | devpad                 Auto-detect and inspect piped input
  devpad <command> [args] [flags]  Run a specific tool
  devpad ui                        Start local zero-egress web UI

COMMANDS:
  inspect     Auto-detect format (JWT, cert, SSE, MCP, cron, JSON, CIDR, ...)
  jwt         Decode and optionally verify a JWT
  cert        Inspect X.509 PEM certificate(s) from file or stdin
  mcp-inspect Inspect MCP JSON-RPC 2.0 frames & LLM tool schemas/calls
  sse         Decode text/event-stream (SSE) OpenAI/Anthropic/Gemini/MCP chunks
  tokens      Estimate LLM tokens, context %, and API costs offline
  redact      Redact API keys, JWTs, PEM private keys, DB passwords & PII
  keygen      Generate Ed25519/ECDSA PEM keypairs, API tokens, or passwords
  struct      Convert JSON into Go structs, TypeScript interfaces, or JSON Schema
  json        Format, minify, sort keys, or query JSON
  diff        Compare two JSON or text inputs / files
  convert     Convert between JSON, YAML, and TOML
  cron        Explain a 5-field cron expression and next run times
  regex       Test regular expression matches and replacements
  time        Parse Unix timestamps or RFC3339/ISO-8601 dates
  base64      Encode or decode Base64 / Base64URL
  hex         Encode or decode hexadecimal
  url         Parse URL components or encode/decode query strings
  html        Encode or decode HTML entities
  hash        Compute MD5, SHA-1, SHA-256, SHA-512, and HMAC digests
  id          Generate UUIDv4, UUIDv7, ULID or inspect an ID
  cidr        Calculate IPv4/IPv6 subnet bounds and membership
  text        Transform text case, sort, dedupe, or compute stats
  chmod       Convert octal and symbolic Unix file permissions
  http        Look up HTTP status codes by number or keyword
  mcp         Run offline MCP stdio server (Claude Code, Codex, Cursor)
  ui          Launch the embedded offline web interface
  completion  Generate shell completion script (bash, zsh, fish)

GLOBAL FLAGS:
  --json       Output machine-readable JSON
  --no-color   Disable ANSI color output (also respects NO_COLOR)
  -v, --version  Print version
  -h, --help   Show help

EXAMPLES:
  pbpaste | devpad
  devpad ui
  devpad mcp
  devpad redact .env
  devpad keygen ed25519
  devpad struct payload.json --to ts --name Event
  devpad sse stream.txt
  devpad tokens prompt.md --model claude
  devpad jwt "$TOKEN" --secret mysecret
  devpad convert config.yaml --to json
  devpad cidr 10.0.0.0/24 --contains 10.0.0.42
`)
}

var subcommandHelps = map[string]string{
	"inspect":     "Usage: devpad inspect [input] [--json]\n  Auto-detects input kind and runs the appropriate inspector.",
	"jwt":         "Usage: devpad jwt [token] [--secret S] [--key pub.pem] [--json]\n  Decodes a JWT and optionally verifies HS/RS/PS/ES/EdDSA signatures offline.",
	"cert":        "Usage: devpad cert [file-or-pem] [--json]\n  Inspects one or more X.509 PEM certificates.",
	"mcp-inspect": "Usage: devpad mcp-inspect [input-or-file] [--json]\n  Decodes and validates MCP JSON-RPC 2.0 frames (single, batch, NDJSON, Content-Length) and LLM tool-call schemas.",
	"sse":         "Usage: devpad sse [input-or-file] [--json]\n  Parses raw text/event-stream (SSE) responses from OpenAI, Anthropic, Gemini, or MCP and reassembles chunks.",
	"tokens":      "Usage: devpad tokens [input-or-file] [--model NAME] [--json]\n  Computes offline BPE token approximation, context window %, and frontier model API costs.",
	"redact":      "Usage: devpad redact [input-or-file] [--style placeholder|mask] [--keep-emails] [--keep-ips] [--json]\n  Deterministically redacts API keys, JWTs, PEM private keys, DB passwords, emails, and IPv4s before LLM sharing.",
	"keygen":      "Usage: devpad keygen [ed25519|ecdsa-p256|token|hex|password] [--prefix P] [-l LEN] [-n COUNT] [--json]\n  Generates Ed25519/ECDSA P-256 PEM keypairs, prefixed API tokens, hex secrets, or CSPRNG passwords offline.",
	"struct":      "Usage: devpad struct [input-or-file] [--to go|ts|schema] [--name Root] [--json]\n  Infers Go structs, TypeScript interfaces, or JSON Schema (2020-12) from a JSON sample.",
	"mcp":         "Usage: devpad mcp\n  Starts the dual-framed (NDJSON & Content-Length) zero-egress MCP stdio server.",
	"json":        "Usage: devpad json [input-or-file] [--minify] [--sort] [--query PATH] [--json]\n  Validates, formats, minifies, sorts keys, or queries JSON.",
	"diff":        "Usage: devpad diff <left> <right> [--mode auto|json|text] [--json]\n  Compares two files or inline strings.",
	"convert":     "Usage: devpad convert [input-or-file] --to json|yaml|toml [--from auto|json|yaml|toml] [--json]\n  Converts structured data between JSON, YAML, and TOML.",
	"cron":        "Usage: devpad cron <expr> [--count 10] [--tz UTC] [--json]\n  Explains a cron expression and calculates upcoming run times.",
	"regex":       "Usage: devpad regex <pattern> [input] [--replace STR] [--json]\n  Matches regular expressions and optionally applies replacements.",
	"time":        "Usage: devpad time [input] [--tz ZONE] [--json]\n  Parses Unix timestamps or date strings (defaults to 'now').",
	"base64":      "Usage: devpad base64 [encode|decode] [input] [--url] [-d] [--json]\n  Encodes or decodes Base64 (or Base64URL with --url).",
	"hex":         "Usage: devpad hex [encode|decode] [input] [-d] [--json]\n  Encodes or decodes hexadecimal strings.",
	"url":         "Usage: devpad url [parse|encode|decode] [input] [--json]\n  Parses URL components (default) or encodes/decodes query strings.",
	"html":        "Usage: devpad html [encode|decode] [input] [-d] [--json]\n  Escapes or unescapes HTML entities.",
	"hash":        "Usage: devpad hash [input-or-file] [--key HMAC_KEY] [--compare DIGEST] [--json]\n  Computes MD5/SHA-1/SHA-256/SHA-512, optional HMACs, and constant-time comparison.",
	"id":          "Usage: devpad id [uuidv4|uuidv7|ulid|inspect] [input] [--count N] [--json]\n  Generates UUIDv4/UUIDv7/ULID (default uuidv7) or inspects an existing ID.",
	"cidr":        "Usage: devpad cidr <cidr> [--contains IP] [--json]\n  Computes IPv4/IPv6 CIDR subnet details and IP membership.",
	"text":        "Usage: devpad text <op> [input] [--json]\n  Operations: stats, camel, snake, kebab, pascal, screaming, upper, lower, sort, dedupe, reverse, trim, lines.",
	"chmod":       "Usage: devpad chmod <octal-or-symbolic> [--json]\n  Converts 3/4-digit octal or 9/10-char symbolic Unix file modes.",
	"http":        "Usage: devpad http [code-or-query] [--json]\n  Searches HTTP status codes by number prefix or keyword.",
	"ui":          "Usage: devpad ui [--addr 127.0.0.1:7890] [--open] [--allow-remote]\n  Starts the embedded zero-egress web UI.",
	"completion": `Usage: devpad completion <bash|zsh|fish>
  Generates shell completion scripts for bash, zsh, or fish.

Install:
  # Bash (add to ~/.bashrc)
  source <(devpad completion bash)

  # Zsh (add to ~/.zshrc; ensure compinit is loaded)
  source <(devpad completion zsh)
  # Or write to fpath: devpad completion zsh > "${fpath[1]}/_devpad"

  # Fish
  devpad completion fish > ~/.config/fish/completions/devpad.fish`,
}

func printSubcommandHelp(w io.Writer, cmd string) bool {
	text, ok := subcommandHelps[cmd]
	if !ok {
		return false
	}
	fmt.Fprintln(w, text)
	return true
}
