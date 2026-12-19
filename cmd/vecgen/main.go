// Command vecgen writes the test vectors of SPEC-formats section 17 into spec/vectors, or with -check verifies that
// the committed tree is exactly what the generator produces.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

func main() {
	out := flag.String("out", "spec/vectors", "vector directory")
	check := flag.Bool("check", false, "regenerate in a temporary directory and compare with -out")
	demo := flag.String("demo", "", "write the demo auditor bundle into this directory instead")
	flag.Parse()
	var err error
	if *demo != "" {
		if err = vecgen.WriteDemo(*demo); err != nil {
			fmt.Fprintln(os.Stderr, "vecgen:", err)
			os.Exit(1)
		}
		fmt.Println("vecgen: demo bundle written; pin genesis", vecgen.DemoGenesis())
		return
	}
	if *check {
		err = vecgen.Check(*out)
	} else {
		err = vecgen.Write(*out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vecgen:", err)
		os.Exit(1)
	}
	if *check {
		fmt.Println("vecgen: vectors match the generator")
	}
}
