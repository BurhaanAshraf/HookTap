package main

import (
	"os"

	"github.com/hooktap/hooktap/cli/hooktap/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
