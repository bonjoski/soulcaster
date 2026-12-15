package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/bonjoski/soulcaster/pkg/ux"
)

func runCompletion(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || isHelpArg(args[0]) {
		_, _ = fmt.Fprintln(stdout, `Usage: soulcaster completion <bash|zsh|fish>

Examples:
  source <(soulcaster completion bash)
  soulcaster completion zsh > "${fpath[1]}/_soulcaster"
  soulcaster completion fish | source`)
		return ux.ExitOK
	}

	fs := flag.NewFlagSet("completion", flag.ContinueOnError)
	asJSON := fs.Bool("json", defaultJSONOutput(), "Emit structured JSON errors on stderr")
	showWhy := fs.Bool("why", false, "Progressive disclosure context on errors")

	if code, ok := parseSoulcasterFlags(fs, args, stdout, stderr, "Usage: soulcaster completion <bash|zsh|fish>", "SOULCASTER_COMPLETION_FLAGS", "soulcaster completion zsh"); !ok {
		return code
	}
	if fs.NArg() != 1 {
		return renderUsageErr(stderr, "SOULCASTER_COMPLETION_ARGS", "specify exactly one shell: bash, zsh, or fish", "soulcaster completion bash", *asJSON, *showWhy)
	}

	shell := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	switch shell {
	case "bash":
		_, _ = fmt.Fprint(stdout, soulcasterBashCompletion)
		return ux.ExitOK
	case "zsh":
		_, _ = fmt.Fprint(stdout, soulcasterZshCompletion)
		return ux.ExitOK
	case "fish":
		_, _ = fmt.Fprint(stdout, soulcasterFishCompletion)
		return ux.ExitOK
	default:
		return renderUsageErr(stderr, "SOULCASTER_COMPLETION_SHELL", fmt.Sprintf("unsupported shell %q (expected bash, zsh, or fish)", shell), "soulcaster completion zsh", *asJSON, *showWhy)
	}
}

const soulcasterBashCompletion = `_soulcaster_completions() {
  local cur cmds
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  cmds="wrap run receipt inspect verify verify-patch verify-variant doctor policy explain completion version help"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
    return 0
  fi
  case "${COMP_WORDS[1]}" in
    explain)
      COMPREPLY=( $(compgen -W "receipt slsa toctou verify-patch wrap verify cnsa2" -- "${cur}") )
      return 0 ;;
    policy)
      COMPREPLY=( $(compgen -W "manifest validate" -- "${cur}") )
      return 0 ;;
    completion)
      COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
      return 0 ;;
  esac
}
complete -F _soulcaster_completions soulcaster
`

const soulcasterZshCompletion = `#compdef soulcaster
_soulcaster() {
  local -a commands
  commands=(
    'wrap:Wrap compiler build and emit in-toto SLSA attestation'
    'run:Alias for wrap'
    'receipt:Emit local in-toto v1.0 / SLSA v1.0 provenance receipt'
    'inspect:Inspect an attestation .intoto.jsonl offline without verifying'
    'verify:Verify binary integrity and DSSE signature against attestation'
    'verify-patch:Run differential AST security analysis on a patch'
    'verify-variant:Run anti-patchslop variant mutation analysis'
    'doctor:Check compilers, signing keys, CNSA 2.0 posture, and OS isolation'
    'policy:Inspect or validate PPMS/EPVP policy manifests'
    'explain:Explain receipt, slsa, toctou, verify-patch, wrap, verify, or cnsa2'
    'completion:Generate shell completion scripts (bash, zsh, fish)'
    'version:Display Soulcaster version and build provenance'
  )
  _describe 'command' commands
}
_soulcaster "$@"
`

const soulcasterFishCompletion = `complete -c soulcaster -f -n '__fish_use_subcommand' -a 'wrap run receipt inspect verify verify-patch verify-variant doctor policy explain completion version help'
complete -c soulcaster -f -n '__fish_seen_subcommand_from explain' -a 'receipt slsa toctou verify-patch wrap verify cnsa2'
complete -c soulcaster -f -n '__fish_seen_subcommand_from policy' -a 'manifest validate'
complete -c soulcaster -f -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish'
`
