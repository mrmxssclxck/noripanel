package cores

import (
	"os"
	"strings"
	"testing"
	"time"
)

// TestSupervisorHelperProcess is not a real test: it acts as a child process for Supervisor tests.
func TestSupervisorHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_SUPERVISOR_HELPER") != "1" {
		return
	}
	mode := os.Getenv("SUPERVISOR_HELPER_MODE")
	switch mode {
	case "sleep":
		os.Stdout.WriteString("helper started\n")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "crash":
		os.Stdout.WriteString("helper crashing\n")
		os.Exit(3)
	default:
		os.Exit(2)
	}
}

func TestSupervisorStartsAndStops(t *testing.T) {
	t.Setenv("GO_WANT_SUPERVISOR_HELPER", "1")
	t.Setenv("SUPERVISOR_HELPER_MODE", "sleep")
	sup := NewSupervisor(t.TempDir())
	defer sup.StopAll()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := sup.Run("helper", exe, "-test.run=TestSupervisorHelperProcess"); err != nil {
		t.Fatalf("Run: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st := sup.Status("helper"); st.Running && st.PID > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("process did not start: %+v", sup.Status("helper"))
		}
		time.Sleep(20 * time.Millisecond)
	}

	var logText string
	for i := 0; i < 50; i++ {
		logText, _ = sup.Tail("helper", 10)
		if strings.Contains(logText, "helper started") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(logText, "helper started") {
		t.Errorf("log tail = %q, want helper started", logText)
	}

	if err := sup.Stop("helper"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if st := sup.Status("helper"); st.Running {
		t.Errorf("still running after stop: %+v", st)
	}
}

func TestSupervisorRestartsCrashedProcess(t *testing.T) {
	t.Setenv("GO_WANT_SUPERVISOR_HELPER", "1")
	t.Setenv("SUPERVISOR_HELPER_MODE", "crash")
	sup := NewSupervisor(t.TempDir())
	sup.SetBackoff(50*time.Millisecond, 100*time.Millisecond)
	defer sup.StopAll()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := sup.Run("crasher", exe, "-test.run=TestSupervisorHelperProcess"); err != nil {
		t.Fatalf("Run: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st := sup.Status("crasher"); st.Restarts >= 2 {
			if st.LastError == "" {
				t.Error("last error must be recorded after crashes")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("process was not restarted: %+v", sup.Status("crasher"))
		}
		time.Sleep(30 * time.Millisecond)
	}
}

func TestSupervisorRunMissingBinary(t *testing.T) {
	sup := NewSupervisor(t.TempDir())
	if err := sup.Run("missing", "/nonexistent/binary"); err == nil {
		t.Error("Run with missing binary must fail")
	}
}
