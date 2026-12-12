//go:build gui && windows

package gui

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/daika7ana/sigil-dns/internal/ipc"
)

// TestTrayHostControlWindow covers the parts that need no desktop: the hidden
// control window is findable, one host holds the mutex, WM_CLOSE ends the loop.
// Icon creation needs a real shell and is not covered here.
func TestTrayHostControlWindow(t *testing.T) {
	owned, err := acquireTrayHost()
	if err != nil {
		t.Fatal(err)
	}
	if !owned {
		t.Skip("another tray host is running")
	}
	defer procCloseHandle.Call(trayHostMutex)

	// The mutex is process-wide: a second acquire in this process must fail.
	if second, err := acquireTrayHost(); err != nil || second {
		t.Fatalf("a second host acquired the session mutex (err=%v)", err)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hwnd, err := createTrayHostWindow()
	if err != nil {
		t.Fatal(err)
	}
	defer procDestroyWindow.Call(hwnd)

	// FindWindowW sees top-level windows only: this pins the window type the
	// GUI needs to find.
	if got := trayHostWindow(); got != hwnd {
		t.Fatalf("control window = %#x, want %#x (must be a top-level window)", got, hwnd)
	}

	go func() {
		time.Sleep(100 * time.Millisecond)
		procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}()

	var msg msgW
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}

	if trayHostWindow() != 0 {
		t.Fatal("control window is still findable after WM_CLOSE")
	}
}

// TestTrayHostExitPeekKeepsTheCloseRequest pins that the startup wait observes
// WM_CLOSE without eating it; consuming it left the icon appearing after the
// user switched the tray off.
func TestTrayHostExitPeekKeepsTheCloseRequest(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hwnd, err := createTrayHostWindow()
	if err != nil {
		t.Fatal(err)
	}
	defer procDestroyWindow.Call(hwnd)

	procPostMessageW.Call(hwnd, wmClose, 0, 0)

	// Returns at once: the exit request is checked before the shell.
	waitForShellTray(hwnd, time.Second)

	if !exitRequested(hwnd) {
		t.Fatal("the startup wait consumed the WM_CLOSE")
	}
}

// TestPollTrayHostUsesLiveReadsOnly pins that the background tray poller uses
// lightweight SCM checks on each tick and only dials ReadLive on transitions
// into Running, PID changes, or after trayHostVerify.
func TestPollTrayHostUsesLiveReadsOnly(t *testing.T) {
	live := liveOnly(sampleSnapshot())
	src := &countingSource{full: sampleSnapshot(), live: live}

	var mu sync.Mutex
	curPID := uint32(100)
	curRunning := true
	curInstalled := true
	curState := "running"
	curTime := time.Unix(1000, 0)

	query := func() (uint32, bool, bool, string, error) {
		mu.Lock()
		defer mu.Unlock()
		return curPID, curRunning, curInstalled, curState, nil
	}
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotCh := make(chan string, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		pollTrayHost(ctx, src, query, now, 5*time.Millisecond, func(status string) {
			gotCh <- status
		})
	}()

	waitStatus := func(want string) {
		t.Helper()
		select {
		case got := <-gotCh:
			if got != want {
				t.Fatalf("status = %q, want %q", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for status %q", want)
		}
	}

	waitCount := func(wantLive int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			full, liveN := src.counts()
			if full != 0 {
				t.Fatalf("full reads = %d, want 0", full)
			}
			if liveN == wantLive {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		_, liveN := src.counts()
		t.Fatalf("live reads = %d, want %d", liveN, wantLive)
	}

	// 1. Initial Running state (PID 100) calls ReadLive once and emits Running.
	waitStatus("Service: Running")
	waitCount(1)

	// 2. Subsequent ticks with the same PID and < trayHostVerify do not dial ReadLive.
	time.Sleep(25 * time.Millisecond)
	if full, liveN := src.counts(); full != 0 || liveN != 1 {
		t.Fatalf("steady-state counts = (%d, %d), want (0, 1)", full, liveN)
	}

	// 3. Transition to Stopped emits Stopped without dialing ReadLive.
	mu.Lock()
	curRunning = false
	curState = "stopped"
	mu.Unlock()
	waitStatus("Service: Stopped")
	if full, liveN := src.counts(); full != 0 || liveN != 1 {
		t.Fatalf("stopped counts = (%d, %d), want (0, 1)", full, liveN)
	}

	// 4. Transition back to Running (PID 200) immediately dials ReadLive.
	mu.Lock()
	curPID = 200
	curRunning = true
	curState = "running"
	mu.Unlock()
	waitStatus("Service: Running")
	waitCount(2)

	// 5. Advancing the clock past trayHostVerify triggers one safety re-verify.
	mu.Lock()
	curTime = curTime.Add(trayHostVerify + time.Second)
	mu.Unlock()
	waitCount(3)

	cancel()
	<-done

	if full, _ := src.counts(); full != 0 {
		t.Fatalf("final full reads = %d, want 0", full)
	}
}

// TestLogPathForReadsOnDemand pins that logPathFor fetches ConfigSummary on
// demand via Read and handles nil sources or missing summaries cleanly.
func TestLogPathForReadsOnDemand(t *testing.T) {
	if got := logPathFor(context.Background(), nil); got != "" {
		t.Fatalf("logPathFor(nil) = %q, want empty", got)
	}

	noSum := &countingSource{full: snapshot{}}
	if got := logPathFor(context.Background(), noSum); got != "" {
		t.Fatalf("logPathFor(no summary) = %q, want empty", got)
	}

	full := sampleSnapshot()
	full.summary = &ipc.ConfigSummary{LogPath: `C:\ProgramData\SigilDNS\sigildns.log`}
	src := &countingSource{full: full}
	if got := logPathFor(context.Background(), src); got != full.summary.LogPath {
		t.Fatalf("logPathFor = %q, want %q", got, full.summary.LogPath)
	}
	if fullN, liveN := src.counts(); fullN != 1 || liveN != 0 {
		t.Fatalf("counts = (%d, %d), want (1, 0)", fullN, liveN)
	}
}
