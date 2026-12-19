package node

import (
	"os"
	"testing"
	"time"
)

// TestMain lets the test binary serve as a worker process (JC_TEST_SPLIT=proc): the process split starts the
// running executable with the role "worker" as its only argument.
func TestMain(m *testing.M) {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "worker":
			os.Exit(WorkerMain())
		case "canary":
			os.Exit(CanaryMain())
		case "filter":
			os.Exit(FilterMain())
		case "monitor": // a monitor whose children ignore end of file (TestMonitorDeathTakesEveryChild)
			os.Exit(monitorHarness())
		case "sleeper": // a child that ignores end of file (TestKillAfterGrace, TestMonitorDeathTakesEveryChild)
			time.Sleep(time.Hour)
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}
