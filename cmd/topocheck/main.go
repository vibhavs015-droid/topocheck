package main

import (
	"fmt"
	"os"
)

var version = "dev"

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "version":
			fmt.Println("topocheck", version)
			return
		case "env":
			os.Exit(runCheck(args[1:], true))
		case "mcp":
			os.Exit(runMCP(args[1:]))
		case "hook":
			os.Exit(runHook(args[1:]))
		}
	}
	os.Exit(runCheck(args, false))
}
