// Command rigsandbox brings up a throwaway ghp instance for the scope
// regression rig, runs the rig against it and tears it down. It is an
// operator tool: it is not part of the ghp binary and does not change it.
//
// The instance is an unmodified ghp built from a named git ref, with its own
// SQLite database in a temporary directory, listening on loopback only. A
// shim in front of it terminates TLS with a throwaway CA, answers the rig's
// management calls (/api/tokens, /api/apps) by minting native GitHub tokens
// (installation tokens, or narrowed user tokens), and forwards everything
// else to ghp, which passes native tokens to GitHub untouched. GitHub is
// then the only scope check. See docs/development/scope-regression-rig.md.
package main

import (
	"fmt"
	"io"
	"os"
)

const usage = `usage: rigsandbox <command> [flags]

commands:
  up --ref REF --app FILE [--deny-list FILE] [--mode installation|user]
                      build ghp at REF and start the sandbox
  run [--state FILE] [scoperig run flags]
                      run the scope rig against the sandbox
  probe [--label L]   lifetime probe: replay GET /user with every native token
  refresh-parent      user mode: refresh the parent user token
  status              show the sandbox's state
  down                sweep, stop the sandbox and delete its directory
`

func main() {
	os.Exit(cli(os.Args[1:], os.Stdout, os.Stderr))
}

func cli(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	code := 0
	switch args[0] {
	case "up":
		err = cmdUp(args[1:], stdout, stderr)
	case "run":
		code, err = cmdRun(args[1:], stdout, stderr)
	case "down":
		code, err = cmdDown(args[1:], stdout, stderr)
	case "shim":
		err = cmdShim(args[1:], stderr)
	case "probe", "refresh-parent", "status":
		err = cmdAdmin(args[0], args[1:], stdout)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "rig-sandbox %s: %v\n", args[0], err)
		if code == 0 {
			code = 1
		}
	}
	return code
}
