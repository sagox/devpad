package cli

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

func TestCompletionScriptsContainAllSubcommandsAndFlags(t *testing.T) {
	// Ensure completionCommands stays in sync with subcommandHelps (+ "help").
	defined := make(map[string]bool, len(completionCommands))
	for _, c := range completionCommands {
		defined[c.name] = true
	}
	for cmd := range subcommandHelps {
		if !defined[cmd] {
			t.Fatalf("subcommand %q exists in subcommandHelps but is missing from completionCommands", cmd)
		}
	}
	if !defined["help"] {
		t.Fatal(`"help" is missing from completionCommands`)
	}

	expectedFlags := []string{
		"--json",
		"--no-color",
		"--help",
		"--version",
		"--secret",
		"--key",
		"--minify",
		"--sort",
		"--query",
		"--mode",
		"--to",
		"--from",
		"--count",
		"--tz",
		"--replace",
		"--url",
		"--decode",
		"--encode",
		"--parse",
		"--compare",
		"--contains",
		"--addr",
		"--open",
		"--allow-remote",
	}

	for _, shell := range []string{"bash", "zsh", "fish"} {
		t.Run(shell, func(t *testing.T) {
			code, out, errOut := runCLI(t, []string{"completion", shell}, "", true, false)
			if code != 0 || errOut != "" {
				t.Fatalf("completion %s failed: code=%d stderr=%q", shell, code, errOut)
			}
			if strings.TrimSpace(out) == "" {
				t.Fatalf("completion %s returned empty output", shell)
			}

			for _, c := range completionCommands {
				if !strings.Contains(out, c.name) {
					t.Errorf("%s completion missing subcommand %q", shell, c.name)
				}
			}
			for _, flag := range expectedFlags {
				needle := flag
				if shell == "fish" {
					needle = strings.TrimPrefix(flag, "--")
				}
				if !strings.Contains(out, needle) {
					t.Errorf("%s completion missing flag %q", shell, flag)
				}
			}
		})
	}
}

func TestCompletionShellSpecificStructure(t *testing.T) {
	code, bashOut, _ := runCLI(t, []string{"completion", "bash"}, "", true, false)
	if code != 0 || !strings.Contains(bashOut, "_devpad()") || !strings.Contains(bashOut, "complete -F _devpad devpad") {
		t.Fatalf("unexpected bash completion structure:\n%s", bashOut)
	}

	code, zshOut, _ := runCLI(t, []string{"completion", "zsh"}, "", true, false)
	if code != 0 || !strings.HasPrefix(zshOut, "#compdef devpad") || !strings.Contains(zshOut, "_devpad()") {
		t.Fatalf("unexpected zsh completion structure:\n%s", zshOut)
	}

	code, fishOut, _ := runCLI(t, []string{"completion", "fish"}, "", true, false)
	if code != 0 || !strings.Contains(fishOut, "complete -c devpad") || !strings.Contains(fishOut, "__devpad_no_subcommand") {
		t.Fatalf("unexpected fish completion structure:\n%s", fishOut)
	}
}

func TestBashCompletionSyntaxAndExecution(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}

	code, script, errOut := runCLI(t, []string{"completion", "bash"}, "", true, false)
	if code != 0 || errOut != "" {
		t.Fatalf("completion bash failed: code=%d stderr=%q", code, errOut)
	}

	// Syntax check with bash -n
	cmd := exec.Command(bashPath, "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n failed: %v\n%s", err, out)
	}

	// Functional check: evaluate _devpad in bash for top-level and subcommand flags
	testSnippet := script + "\n" + `
COMP_WORDS=(devpad "")
COMP_CWORD=1
_devpad
printf 'TOP:%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(devpad convert --to "")
COMP_CWORD=3
_devpad
printf 'TO:%s\n' "${COMPREPLY[*]}"

COMP_WORDS=(devpad completion "")
COMP_CWORD=2
_devpad
printf 'SHELLS:%s\n' "${COMPREPLY[*]}"
`
	runCmd := exec.Command(bashPath, "-c", testSnippet)
	outBytes, err := runCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash execution failed: %v\n%s", err, outBytes)
	}
	out := string(outBytes)
	if !strings.Contains(out, "TOP:") || !strings.Contains(out, "completion") || !strings.Contains(out, "inspect") {
		t.Fatalf("expected top-level completions, got:\n%s", out)
	}
	if !strings.Contains(out, "TO:json yaml toml") {
		t.Fatalf("expected convert --to completions, got:\n%s", out)
	}
	if !strings.Contains(out, "SHELLS:bash zsh fish") {
		t.Fatalf("expected completion shell completions, got:\n%s", out)
	}
}

func TestCompletionHelpAndJSON(t *testing.T) {
	for _, args := range [][]string{
		{"completion", "--help"},
		{"completion", "-h"},
		{"help", "completion"},
		{"completion", "bash", "--help"},
	} {
		code, out, errOut := runCLI(t, args, "", true, false)
		if code != 0 || errOut != "" {
			t.Fatalf("%v failed: code=%d stderr=%q", args, code, errOut)
		}
		for _, shell := range []string{"bash", "zsh", "fish"} {
			if !strings.Contains(out, shell) {
				t.Errorf("%v help output missing %q:\n%s", args, shell, out)
			}
		}
		if !strings.Contains(out, "source <(devpad completion") {
			t.Errorf("%v help output missing install snippet:\n%s", args, out)
		}
	}

	// Top-level help includes completion
	code, topOut, _ := runCLI(t, []string{"--help"}, "", true, false)
	if code != 0 || !strings.Contains(topOut, "completion") {
		t.Fatalf("top-level help should mention completion, got code=%d\n%s", code, topOut)
	}

	// --json wraps script cleanly
	code, jsonOut, errOut := runCLI(t, []string{"completion", "--json", "zsh"}, "", true, false)
	if code != 0 || errOut != "" {
		t.Fatalf("completion --json zsh failed: code=%d stderr=%q", code, errOut)
	}
	var payload struct {
		Shell  string `json:"shell"`
		Script string `json:"script"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
		t.Fatalf("unmarshal json completion: %v\n%s", err, jsonOut)
	}
	if payload.Shell != "zsh" || !strings.HasPrefix(payload.Script, "#compdef devpad") {
		t.Fatalf("unexpected json payload: %+v", payload)
	}
}

func TestCompletionErrors(t *testing.T) {
	cases := []struct {
		name           string
		args           []string
		wantInStderr   []string
	}{
		{
			name:         "missing shell",
			args:         []string{"completion"},
			wantInStderr: []string{"bash", "zsh", "fish"},
		},
		{
			name:         "unknown shell",
			args:         []string{"completion", "pwsh"},
			wantInStderr: []string{"pwsh", "bash", "zsh", "fish"},
		},
		{
			name:         "extra argument",
			args:         []string{"completion", "bash", "zsh"},
			wantInStderr: []string{"unexpected", "bash", "zsh", "fish"},
		},
		{
			name:         "unknown flag",
			args:         []string{"completion", "--bogus", "bash"},
			wantInStderr: []string{"unknown flag"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runCLI(t, tc.args, "", true, false)
			if code == 0 {
				t.Fatalf("expected non-zero exit code for %v, got stdout=%q", tc.args, out)
			}
			for _, want := range tc.wantInStderr {
				if !strings.Contains(errOut, want) {
					t.Errorf("expected stderr for %v to contain %q, got %q", tc.args, want, errOut)
				}
			}
		})
	}
}
