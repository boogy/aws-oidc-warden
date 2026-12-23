package utils

import "fmt"

// RejectArgs reports the first positional argument; the flag package silently ignores every flag after it.
func RejectArgs(args []string) error {
	if len(args) == 0 {
		return nil
	}
	return fmt.Errorf("unexpected argument %q: every flag after it would be ignored; write a boolean flag as -flag=value", args[0])
}
