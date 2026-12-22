//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("fencepost-setup.exe is the Windows installer. On Linux use fencepost-setup.sh.")
	os.Exit(1)
}
