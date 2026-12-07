package main

import (
	"fmt"

	L "github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func main() {
	for _, c := range []string{"spoofed-injection", "sandbox-escape", "tcc/sandbox-data", "memory-safety-codec", "file-read/traversal"} {
		fmt.Printf("%-22s factor=%.3f\n", c, L.VerdictRealizedFactor(c))
	}
}
