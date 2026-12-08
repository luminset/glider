package log

import (
	"fmt"
	stdlog "log"
	"sync/atomic"
)

// enable is read on every log line and written by Set. It is atomic so that a
// caller may change the verbosity while other goroutines are logging - the
// race detector flags a plain bool here, and a reloadable verbose flag would
// make that racy in production too, not just in tests.
var enable atomic.Bool

// Set sets the logger's verbose mode and output flags.
func Set(verbose bool, flag int) {
	enable.Store(verbose)
	stdlog.SetFlags(flag)
}

// F prints debug log.
func F(f string, v ...any) {
	if enable.Load() {
		stdlog.Output(2, fmt.Sprintf(f, v...))
	}
}

// Print prints log.
func Print(v ...any) {
	stdlog.Print(v...)
}

// Printf prints log.
func Printf(f string, v ...any) {
	stdlog.Printf(f, v...)
}

// Fatal log and exit.
func Fatal(v ...any) {
	stdlog.Fatal(v...)
}

// Fatalf log and exit.
func Fatalf(f string, v ...any) {
	stdlog.Fatalf(f, v...)
}
