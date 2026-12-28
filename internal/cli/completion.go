package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

type completionFlag struct {
	long     string
	short    string
	takesVal bool
	values   []string
	isFile   bool
	desc     string
}

type completionCmd struct {
	name       string
	desc       string
	flags      []completionFlag
	posValues  []string
	acceptFile bool
}

var supportedCompletionShells = []string{"bash", "zsh", "fish"}

var completionCommands = []completionCmd{
	{
		name: "inspect",
		desc: "Auto-detect format (JWT, cert, cron, JSON, CIDR, UUID, ...)",
	},
	{
		name: "jwt",
		desc: "Decode and optionally verify a JWT",
		flags: []completionFlag{
			{long: "secret", takesVal: true, desc: "HMAC secret for HS256/384/512 verification"},
			{long: "key", takesVal: true, isFile: true, desc: "PEM public key string or file path"},
		},
	},
	{
		name:       "cert",
		desc:       "Inspect X.509 PEM certificate(s) from file or stdin",
		acceptFile: true,
	},
	{
		name:       "json",
		desc:       "Format, minify, sort keys, or query JSON",
		acceptFile: true,
		flags: []completionFlag{
			{long: "minify", desc: "Minify JSON output"},
			{long: "sort", desc: "Recursively sort object keys"},
			{long: "query", takesVal: true, desc: "Dot/bracket path query"},
		},
	},
	{
		name:       "diff",
		desc:       "Compare two JSON or text inputs / files",
		acceptFile: true,
		flags: []completionFlag{
			{long: "mode", takesVal: true, values: []string{"auto", "json", "text"}, desc: "Diff mode (auto, json, text)"},
		},
	},
	{
		name:       "convert",
		desc:       "Convert between JSON, YAML, and TOML",
		acceptFile: true,
		flags: []completionFlag{
			{long: "to", takesVal: true, values: []string{"json", "yaml", "toml"}, desc: "Target format (json, yaml, toml)"},
			{long: "from", takesVal: true, values: []string{"auto", "json", "yaml", "toml"}, desc: "Source format (auto, json, yaml, toml)"},
		},
	},
	{
		name: "cron",
		desc: "Explain a 5-field cron expression and next run times",
		flags: []completionFlag{
			{long: "count", short: "n", takesVal: true, desc: "Number of upcoming runs to compute"},
			{long: "tz", takesVal: true, desc: "IANA timezone name (default UTC)"},
		},
	},
	{
		name: "regex",
		desc: "Test regular expression matches and replacements",
		flags: []completionFlag{
			{long: "replace", takesVal: true, desc: "Replacement template string"},
		},
	},
	{
		name: "time",
		desc: "Parse Unix timestamps or RFC3339/ISO-8601 dates",
		flags: []completionFlag{
			{long: "tz", takesVal: true, desc: "Target IANA timezone"},
		},
	},
	{
		name:      "base64",
		desc:      "Encode or decode Base64 / Base64URL",
		posValues: []string{"encode", "decode"},
		flags: []completionFlag{
			{long: "url", desc: "Use URL-safe Base64 alphabet"},
			{long: "decode", short: "d", desc: "Decode input"},
			{long: "encode", short: "e", desc: "Encode input"},
		},
	},
	{
		name:      "hex",
		desc:      "Encode or decode hexadecimal",
		posValues: []string{"encode", "decode"},
		flags: []completionFlag{
			{long: "decode", short: "d", desc: "Decode input"},
			{long: "encode", short: "e", desc: "Encode input"},
		},
	},
	{
		name:      "url",
		desc:      "Parse URL components or encode/decode query strings",
		posValues: []string{"parse", "encode", "decode"},
		flags: []completionFlag{
			{long: "parse", short: "p", desc: "Parse URL components (default)"},
			{long: "decode", short: "d", desc: "Decode query/percent-encoded string"},
			{long: "encode", short: "e", desc: "Encode query string"},
		},
	},
	{
		name:      "html",
		desc:      "Encode or decode HTML entities",
		posValues: []string{"encode", "decode"},
		flags: []completionFlag{
			{long: "decode", short: "d", desc: "Unescape HTML entities"},
			{long: "encode", short: "e", desc: "Escape HTML entities"},
		},
	},
	{
		name:       "hash",
		desc:       "Compute MD5, SHA-1, SHA-256, SHA-512, and HMAC digests",
		acceptFile: true,
		flags: []completionFlag{
			{long: "key", takesVal: true, desc: "HMAC key"},
			{long: "compare", takesVal: true, desc: "Expected digest for constant-time comparison"},
		},
	},
	{
		name:      "id",
		desc:      "Generate UUIDv4, UUIDv7, ULID or inspect an ID",
		posValues: []string{"uuidv4", "uuidv7", "ulid", "inspect"},
		flags: []completionFlag{
			{long: "count", short: "n", takesVal: true, desc: "Number of IDs to generate (1-100)"},
		},
	},
	{
		name: "cidr",
		desc: "Calculate IPv4/IPv6 subnet bounds and membership",
		flags: []completionFlag{
			{long: "contains", takesVal: true, desc: "Check whether IP belongs to CIDR"},
		},
	},
	{
		name:      "text",
		desc:      "Transform text case, sort, dedupe, or compute stats",
		posValues: []string{"stats", "camel", "snake", "kebab", "pascal", "screaming", "upper", "lower", "sort", "dedupe", "reverse", "trim", "lines"},
	},
	{
		name: "chmod",
		desc: "Convert octal and symbolic Unix file permissions",
	},
	{
		name: "http",
		desc: "Look up HTTP status codes by number or keyword",
	},
	{
		name:       "mcp-inspect",
		desc:       "Inspect MCP JSON-RPC 2.0 frames and LLM tool schemas/calls",
		acceptFile: true,
	},
	{
		name:       "sse",
		desc:       "Decode text/event-stream (SSE) LLM or MCP chunks",
		acceptFile: true,
	},
	{
		name:       "tokens",
		desc:       "Estimate LLM tokens, context %, and API cost offline",
		acceptFile: true,
		flags: []completionFlag{
			{long: "model", takesVal: true, desc: "Filter models by name or provider"},
		},
	},
	{
		name:       "redact",
		desc:       "Redact API keys, JWTs, PEM private keys, DB passwords & PII before LLM paste",
		acceptFile: true,
		flags: []completionFlag{
			{long: "style", takesVal: true, values: []string{"placeholder", "mask"}, desc: "Redaction style (placeholder or mask)"},
			{long: "keep-emails", desc: "Preserve email addresses"},
			{long: "keep-ips", desc: "Preserve IPv4 addresses"},
		},
	},
	{
		name:      "keygen",
		desc:      "Generate Ed25519/ECDSA PEM keypairs, API tokens, hex secrets, or passwords",
		posValues: []string{"ed25519", "ecdsa-p256", "token", "hex", "password"},
		flags: []completionFlag{
			{long: "prefix", takesVal: true, desc: "Token prefix (default sk_dev_)"},
			{long: "length", short: "l", takesVal: true, desc: "Byte length (token/hex) or char length (password)"},
			{long: "count", short: "n", takesVal: true, desc: "Number of secrets to generate (1-20)"},
		},
	},
	{
		name:       "struct",
		desc:       "Convert JSON into Go structs, TypeScript interfaces, or JSON Schema",
		acceptFile: true,
		flags: []completionFlag{
			{long: "to", takesVal: true, values: []string{"go", "ts", "schema"}, desc: "Target format (go, ts, schema)"},
			{long: "name", takesVal: true, desc: "Root type name (default Root)"},
		},
	},
	{
		name: "mcp",
		desc: "Run zero-egress offline MCP stdio server",
	},
	{
		name: "ui",
		desc: "Launch the embedded offline web interface",
		flags: []completionFlag{
			{long: "addr", takesVal: true, desc: "Listen address (default 127.0.0.1:7890)"},
			{long: "open", desc: "Open browser automatically"},
			{long: "allow-remote", desc: "Allow binding to non-loopback address"},
		},
	},
	{
		name:      "completion",
		desc:      "Generate shell completion script (bash, zsh, fish)",
		posValues: []string{"bash", "zsh", "fish"},
	},
	{
		name: "help",
		desc: "Show help for devpad or a subcommand",
	},
}

func runCompletion(args []string, g globalOpts, stdout, stderr io.Writer) int {
	pf, err := parseArgs(args, nil, &g, false)
	if err != nil {
		return fail(stderr, err)
	}
	if g.help {
		printSubcommandHelp(stdout, "completion")
		return 0
	}
	if len(pf.pos) == 0 {
		return fail(stderr, errors.New("completion: missing shell argument (supported: bash, zsh, fish)"))
	}
	if len(pf.pos) > 1 {
		return fail(stderr, fmt.Errorf("completion: unexpected extra argument %q (supported: bash, zsh, fish)", pf.pos[1]))
	}
	shell := strings.ToLower(strings.TrimSpace(pf.pos[0]))
	script, err := GenerateCompletion(shell)
	if err != nil {
		return fail(stderr, err)
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, map[string]string{
			"shell":  shell,
			"script": script,
		})
	}
	_, _ = io.WriteString(stdout, script)
	return 0
}

// GenerateCompletion returns an idiomatic shell completion script for bash, zsh, or fish.
func GenerateCompletion(shell string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "bash":
		return generateBashCompletion(), nil
	case "zsh":
		return generateZshCompletion(), nil
	case "fish":
		return generateFishCompletion(), nil
	default:
		return "", fmt.Errorf("completion: unsupported shell %q (supported: %s)", shell, strings.Join(supportedCompletionShells, ", "))
	}
}

func allCommandNames() []string {
	names := make([]string, 0, len(completionCommands))
	for _, cmd := range completionCommands {
		names = append(names, cmd.name)
	}
	return names
}

func commandFlagWords(cmd completionCmd) string {
	var words []string
	for _, f := range cmd.flags {
		words = append(words, "--"+f.long)
		if f.short != "" {
			words = append(words, "-"+f.short)
		}
	}
	words = append(words, "--json", "--no-color", "-h", "--help")
	return strings.Join(words, " ")
}

func generateBashCompletion() string {
	var b strings.Builder
	cmdsList := strings.Join(allCommandNames(), " ")

	b.WriteString("# bash completion for devpad -*- shell-script -*-\n\n")
	b.WriteString("_devpad() {\n")
	b.WriteString("    local cur prev subcmd i word\n")
	b.WriteString("    COMPREPLY=()\n")
	b.WriteString("    cur=\"${COMP_WORDS[COMP_CWORD]}\"\n")
	b.WriteString("    prev=\"\"\n")
	b.WriteString("    if [[ ${COMP_CWORD} -gt 0 ]]; then\n")
	b.WriteString("        prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n")
	b.WriteString("    fi\n\n")
	b.WriteString("    subcmd=\"\"\n")
	b.WriteString("    for (( i=1; i < COMP_CWORD; i++ )); do\n")
	b.WriteString("        word=\"${COMP_WORDS[i]}\"\n")
	b.WriteString("        case \"$word\" in\n")
	b.WriteString("            --json|--no-color|-h|--help|-v|--version)\n")
	b.WriteString("                continue\n")
	b.WriteString("                ;;\n")
	b.WriteString("            --)\n")
	b.WriteString("                return 0\n")
	b.WriteString("                ;;\n")
	b.WriteString("            -*)\n")
	b.WriteString("                continue\n")
	b.WriteString("                ;;\n")
	b.WriteString("            *)\n")
	b.WriteString("                subcmd=\"$word\"\n")
	b.WriteString("                break\n")
	b.WriteString("                ;;\n")
	b.WriteString("        esac\n")
	b.WriteString("    done\n\n")
	b.WriteString("    if [[ -z \"$subcmd\" ]]; then\n")
	b.WriteString("        if [[ \"$cur\" == -* ]]; then\n")
	b.WriteString("            COMPREPLY=( $(compgen -W \"--json --no-color -h --help -v --version\" -- \"$cur\") )\n")
	b.WriteString("            return 0\n")
	b.WriteString("        fi\n")
	fmt.Fprintf(&b, "        COMPREPLY=( $(compgen -W %q -- \"$cur\") )\n", cmdsList)
	b.WriteString("        return 0\n")
	b.WriteString("    fi\n\n")
	b.WriteString("    case \"$subcmd\" in\n")

	for _, cmd := range completionCommands {
		fmt.Fprintf(&b, "        %s)\n", cmd.name)
		// Check previous word for value-taking flags
		hasPrevCases := false
		for _, f := range cmd.flags {
			if f.takesVal {
				hasPrevCases = true
				break
			}
		}
		if hasPrevCases {
			b.WriteString("            case \"$prev\" in\n")
			for _, f := range cmd.flags {
				if !f.takesVal {
					continue
				}
				pattern := "--" + f.long
				if f.short != "" {
					pattern += "|-" + f.short
				}
				fmt.Fprintf(&b, "                %s)\n", pattern)
				if f.isFile {
					b.WriteString("                    COMPREPLY=( $(compgen -f -- \"$cur\") )\n")
				} else if len(f.values) > 0 {
					fmt.Fprintf(&b, "                    COMPREPLY=( $(compgen -W %q -- \"$cur\") )\n", strings.Join(f.values, " "))
				}
				b.WriteString("                    return 0\n")
				b.WriteString("                    ;;\n")
			}
			b.WriteString("            esac\n")
		}

		b.WriteString("            if [[ \"$cur\" == -* ]]; then\n")
		fmt.Fprintf(&b, "                COMPREPLY=( $(compgen -W %q -- \"$cur\") )\n", commandFlagWords(cmd))
		b.WriteString("                return 0\n")
		b.WriteString("            fi\n")

		switch {
		case cmd.name == "help":
			fmt.Fprintf(&b, "            COMPREPLY=( $(compgen -W %q -- \"$cur\") )\n", cmdsList)
		case len(cmd.posValues) > 0:
			fmt.Fprintf(&b, "            COMPREPLY=( $(compgen -W %q -- \"$cur\") )\n", strings.Join(cmd.posValues, " "))
		case cmd.acceptFile:
			b.WriteString("            COMPREPLY=( $(compgen -f -- \"$cur\") )\n")
		}
		b.WriteString("            ;;\n")
	}

	b.WriteString("    esac\n")
	b.WriteString("    return 0\n")
	b.WriteString("}\n\n")
	b.WriteString("complete -F _devpad devpad\n")
	return b.String()
}

func zshEscapeDesc(s string) string {
	s = strings.ReplaceAll(s, `'`, `'\''`)
	s = strings.ReplaceAll(s, `[`, `\[`)
	s = strings.ReplaceAll(s, `]`, `\]`)
	return s
}

func generateZshCompletion() string {
	var b strings.Builder
	cmdsList := strings.Join(allCommandNames(), " ")

	b.WriteString("#compdef devpad\n\n")
	b.WriteString("_devpad() {\n")
	b.WriteString("    local context state state_descr line\n")
	b.WriteString("    typeset -A opt_args\n\n")
	b.WriteString("    local -a global_opts\n")
	b.WriteString("    global_opts=(\n")
	b.WriteString("        '--json[Output machine-readable JSON]'\n")
	b.WriteString("        '--no-color[Disable ANSI color output]'\n")
	b.WriteString("        '(-h --help)'{-h,--help}'[Show help]'\n")
	b.WriteString("    )\n\n")
	b.WriteString("    _arguments -C \\\n")
	b.WriteString("        $global_opts \\\n")
	b.WriteString("        '(-v --version)'{-v,--version}'[Print version]' \\\n")
	b.WriteString("        '1:command:->cmds' \\\n")
	b.WriteString("        '*::arg:->args'\n\n")
	b.WriteString("    case \"$state\" in\n")
	b.WriteString("        cmds)\n")
	b.WriteString("            local -a commands\n")
	b.WriteString("            commands=(\n")
	for _, cmd := range completionCommands {
		fmt.Fprintf(&b, "                '%s:%s'\n", cmd.name, zshEscapeDesc(cmd.desc))
	}
	b.WriteString("            )\n")
	b.WriteString("            _describe -t commands 'devpad commands' commands\n")
	b.WriteString("            ;;\n")
	b.WriteString("        args)\n")
	b.WriteString("            case \"$line[1]\" in\n")

	for _, cmd := range completionCommands {
		fmt.Fprintf(&b, "                %s)\n", cmd.name)
		b.WriteString("                    _arguments \\\n")
		b.WriteString("                        $global_opts")

		for _, f := range cmd.flags {
			b.WriteString(" \\\n                        ")
			desc := zshEscapeDesc(f.desc)
			valSpec := ""
			if f.takesVal {
				if f.isFile {
					valSpec = ":file:_files"
				} else if len(f.values) > 0 {
					valSpec = ":value:(" + strings.Join(f.values, " ") + ")"
				} else {
					valSpec = ":value: "
				}
			}
			if f.short != "" {
				fmt.Fprintf(&b, "'(-%s --%s)'{-%s,--%s}'[%s]%s'", f.short, f.long, f.short, f.long, desc, valSpec)
			} else {
				fmt.Fprintf(&b, "'--%s[%s]%s'", f.long, desc, valSpec)
			}
		}

		switch {
		case cmd.name == "help":
			fmt.Fprintf(&b, " \\\n                        '1:command:(%s)'", cmdsList)
		case len(cmd.posValues) > 0:
			fmt.Fprintf(&b, " \\\n                        '1:argument:(%s)'", strings.Join(cmd.posValues, " "))
			if cmd.name != "completion" {
				b.WriteString(" \\\n                        '*:input: '")
			}
		case cmd.acceptFile:
			b.WriteString(" \\\n                        '*:file:_files'")
		default:
			if cmd.name != "ui" {
				b.WriteString(" \\\n                        '*:input: '")
			}
		}
		b.WriteString("\n                    ;;\n")
	}

	b.WriteString("            esac\n")
	b.WriteString("            ;;\n")
	b.WriteString("    esac\n")
	b.WriteString("}\n\n")
	b.WriteString("if [ \"$funcstack[1]\" = \"_devpad\" ]; then\n")
	b.WriteString("    _devpad \"$@\"\n")
	b.WriteString("else\n")
	b.WriteString("    compdef _devpad devpad\n")
	b.WriteString("fi\n")
	return b.String()
}

func fishEscapeDesc(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

func generateFishCompletion() string {
	var b strings.Builder
	cmdsList := strings.Join(allCommandNames(), " ")

	b.WriteString("# fish completion for devpad -*- shell-script -*-\n\n")
	b.WriteString("complete -c devpad -e\n\n")
	b.WriteString("function __devpad_no_subcommand\n")
	b.WriteString("    set -l cmd (commandline -opc)\n")
	b.WriteString("    set -e cmd[1]\n")
	b.WriteString("    for arg in $cmd\n")
	b.WriteString("        switch $arg\n")
	b.WriteString("            case '-*'\n")
	b.WriteString("                continue\n")
	b.WriteString("            case '*'\n")
	b.WriteString("                return 1\n")
	b.WriteString("        end\n")
	b.WriteString("    end\n")
	b.WriteString("    return 0\n")
	b.WriteString("end\n\n")

	b.WriteString("function __devpad_using_command\n")
	b.WriteString("    set -l cmd (commandline -opc)\n")
	b.WriteString("    set -e cmd[1]\n")
	b.WriteString("    for arg in $cmd\n")
	b.WriteString("        switch $arg\n")
	b.WriteString("            case '-*'\n")
	b.WriteString("                continue\n")
	b.WriteString("            case $argv[1]\n")
	b.WriteString("                return 0\n")
	b.WriteString("            case '*'\n")
	b.WriteString("                return 1\n")
	b.WriteString("        end\n")
	b.WriteString("    end\n")
	b.WriteString("    return 1\n")
	b.WriteString("end\n\n")

	b.WriteString("# Global flags\n")
	b.WriteString("complete -c devpad -l json -d 'Output machine-readable JSON'\n")
	b.WriteString("complete -c devpad -l no-color -d 'Disable ANSI color output'\n")
	b.WriteString("complete -c devpad -s h -l help -d 'Show help'\n")
	b.WriteString("complete -c devpad -n '__devpad_no_subcommand' -s v -l version -d 'Print version'\n\n")

	b.WriteString("# Subcommands\n")
	for _, cmd := range completionCommands {
		fmt.Fprintf(&b, "complete -c devpad -f -n '__devpad_no_subcommand' -a '%s' -d '%s'\n",
			cmd.name, fishEscapeDesc(cmd.desc))
	}

	b.WriteString("\n# Subcommand flags and positional arguments\n")
	for _, cmd := range completionCommands {
		cond := fmt.Sprintf("__devpad_using_command %s", cmd.name)
		for _, f := range cmd.flags {
			var parts []string
			parts = append(parts, "complete -c devpad", fmt.Sprintf("-n '%s'", cond))
			if f.short != "" {
				parts = append(parts, fmt.Sprintf("-s %s", f.short))
			}
			parts = append(parts, fmt.Sprintf("-l %s", f.long))
			if f.takesVal {
				if f.isFile {
					parts = append(parts, "-r -F")
				} else if len(f.values) > 0 {
					parts = append(parts, "-r -f", fmt.Sprintf("-a '%s'", strings.Join(f.values, " ")))
				} else {
					parts = append(parts, "-r -f")
				}
			}
			parts = append(parts, fmt.Sprintf("-d '%s'", fishEscapeDesc(f.desc)))
			b.WriteString(strings.Join(parts, " ") + "\n")
		}

		switch {
		case cmd.name == "help":
			fmt.Fprintf(&b, "complete -c devpad -f -n '%s' -a '%s'\n", cond, cmdsList)
		case len(cmd.posValues) > 0:
			fmt.Fprintf(&b, "complete -c devpad -f -n '%s' -a '%s'\n", cond, strings.Join(cmd.posValues, " "))
		case cmd.acceptFile:
			fmt.Fprintf(&b, "complete -c devpad -F -n '%s'\n", cond)
		default:
			fmt.Fprintf(&b, "complete -c devpad -f -n '%s'\n", cond)
		}
	}

	return b.String()
}
