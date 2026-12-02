package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
)

// rfcSections are the level-1 headings of 0000-template.md in supabase/rfcs
// at commit 326f528.
var rfcSections = []string{
	"Summary",
	"Motivation",
	"Guide-level explanation",
	"Reference-level explanation",
	"Drawbacks",
	"Rationale and alternatives",
	"Prior art",
	"Unresolved questions",
	"Future possibilities",
}

var rfcHeading = regexp.MustCompile(`(?m)^# (.+?)\s*$`)

func rfcCheckCmd(args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	if fl.Parse(args[1:]) != nil || fl.NArg() != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	text, err := os.ReadFile(fl.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "sello: rfc-check: %v\n", err)
		return 2
	}
	return rfcCheck(string(text), stdout)
}

// rfcCheck prints one SECCION line per template section and returns 0 when
// every section is a level-1 heading of text, 1 otherwise.
func rfcCheck(text string, stdout io.Writer) int {
	heads := map[string]bool{}
	for _, m := range rfcHeading.FindAllStringSubmatch(text, -1) {
		heads[m[1]] = true
	}
	code := 0
	for _, s := range rfcSections {
		state := "PRESENTE"
		if !heads[s] {
			state = "FALTA"
			code = 1
		}
		fmt.Fprintf(stdout, "SECCION %s %s\n", s, state)
	}
	return code
}
