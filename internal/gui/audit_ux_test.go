//go:build gui

package gui

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	gogui "github.com/go-gui-org/go-gui/gui"

	"github.com/daika7ana/sigil-dns/internal/ipc"
)

func TestDraftValidationAndDirtyState(t *testing.T) {
	app := settingsApp()
	app.ensureDraft()
	app.draft.fallback = "work"
	app.draft.failoverAfter = "999"
	app.seeded = true
	app.draftEdited = true

	w := newSettingsWindow(t, app)
	root := w.TestRender(nil)
	assertDisabled(t, root, w, "gui:profile:save", true)
	if !textSet(root)["Failover after must be 1 to 120 seconds."] {
		t.Error("invalid failover budget has no inline validation message")
	}
	if !textSet(root)["Unsaved changes"] {
		t.Error("dirty draft has no unsaved indicator")
	}

	app.draft.failoverAfter = "30"
	root = w.TestRender(nil)
	assertDisabled(t, root, w, "gui:profile:save", false)

	// Reverting the edit returns to the seeded baseline and clears dirty state.
	revert := settingsApp()
	w2, _ := layoutFor(t, revert, defaultWidth, 2400)
	ctx := gogui.EventCtx{Window: w2}
	updateDraft(ctx, func(d *profileDraft) { d.cacheSizeMB = "32" })
	if !revert.draftEdited {
		t.Fatal("draft edit did not mark dirty")
	}
	updateDraft(ctx, func(d *profileDraft) { d.cacheSizeMB = revert.draftBase.cacheSizeMB })
	if revert.draftEdited {
		t.Fatal("reverting to the seeded value kept the draft dirty")
	}
}

func TestNonDraftActionPreservesDraftEdits(t *testing.T) {
	app := settingsApp()
	app.ensureDraft()
	app.draftEdited = true
	app.apply = func(context.Context, applyRequest) (applyResult, error) {
		return applyResult{ok: true, message: "paused"}, nil
	}
	w := gogui.NewTestWindow(t, gogui.WindowCfg{
		Width: defaultWidth, Height: defaultHeight, State: app,
	})
	w.SetView(view)
	w.TestRender(nil)
	runRequest(w, applyRequest{action: actionPauseFiltering})
	waitIdle(t, w, app)
	if !app.draftEdited {
		t.Fatal("non-draft action cleared draftEdited")
	}
}

func TestLogTailStates(t *testing.T) {
	now := time.Now()
	tail := &logTail{}
	if tail.read("", 1, now) {
		t.Fatal("empty path reported a change")
	}
	if tail.state != logStateNoPath {
		t.Fatalf("state = %q, want %q", tail.state, logStateNoPath)
	}

	missing := filepath.Join(t.TempDir(), "missing.log")
	tail.read(missing, 1, now)
	if tail.state != logStateNotFound {
		t.Fatalf("missing file state = %q, want %q", tail.state, logStateNotFound)
	}

	f := filepath.Join(t.TempDir(), "app.log")
	if err := os.WriteFile(f, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !tail.read(f, 1, now.Add(time.Second)) {
		t.Fatal("first read of existing log reported no change")
	}
	if tail.text != "one\n" || tail.state != logStateWatching {
		t.Fatalf("text/state = %q/%q", tail.text, tail.state)
	}
	if err := os.Truncate(f, 0); err != nil {
		t.Fatal(err)
	}
	if !tail.read(f, 1, now.Add(2*time.Second)) {
		t.Fatal("zero-byte truncation did not publish the cleared tail")
	}
	if tail.text != "" || tail.state != logStateWatching {
		t.Fatalf("after truncate text/state = %q/%q", tail.text, tail.state)
	}

	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	tail.read(f, 1, now.Add(3*time.Second))
	if tail.text != "" || tail.state != logStateNotFound {
		t.Fatalf("after remove text/state = %q/%q", tail.text, tail.state)
	}
}

func TestLogApplyDirtyAndPending(t *testing.T) {
	app := loggingApp()
	w, root := layoutFor(t, app, defaultWidth, 2400)
	assertDisabled(t, root, w, "gui:log:apply", true)

	app.logEdited = true
	app.logPending = true
	root = w.TestRender(nil)
	assertDisabled(t, root, w, "gui:log:apply", false)
	if !textSet(root)["Saved. Restart the service to apply the new logging settings."] {
		t.Error("pending apply note is missing after a successful save")
	}

	ctx := gogui.EventCtx{Window: w}
	base := app.logBase
	newLevel := "debug"
	if base.level == newLevel {
		newLevel = "error"
	}
	updateLogDraft(func(a *App) { a.log.level = newLevel }, ctx)
	if app.logPending {
		t.Error("new log edit did not clear logPending")
	}
	if !app.logEdited {
		t.Error("changed log level did not mark dirty")
	}
	updateLogDraft(func(a *App) { a.log.level = base.level }, ctx)
	if app.logEdited {
		t.Error("reverting the log level kept Apply dirty")
	}
}

func TestLogViewerNoPathState(t *testing.T) {
	app := loggingApp()
	app.snap.summary = nil
	_, root := layoutFor(t, app, defaultWidth, 2400)
	if !textSet(root)["No log file path is set. Choose a level and file path above."] {
		t.Error("viewer does not name the missing log path state")
	}
}

func TestHeaderActionStaysWhileBusy(t *testing.T) {
	app := statusApp()
	app.busy = true
	app.busyAction = actionServiceStop
	w, root := layoutFor(t, app, defaultWidth, 2400)
	btn := mustFindLayout(t, w, root, "gui:action:service:stop")
	if !btn.Shape.Disabled {
		t.Error("header action is not disabled while busy")
	}
}

func TestNavHasNoSectionCaptions(t *testing.T) {
	w, root := layoutFor(t, statusApp(), defaultWidth, 2400)
	navText := textSet(mustFindLayout(t, w, root, "gui:nav"))
	for _, label := range []string{"Overview", "Configure", "Diagnostics"} {
		if navText[label] {
			t.Errorf("nav rail still renders section caption %q", label)
		}
	}
	if got := mustFindLayout(t, w, root, "gui:page:title:status").Shape.TC.Text; got != "Status" {
		t.Errorf("Status page title = %q, want Status", got)
	}
}

func TestHeroPrimaryActions(t *testing.T) {
	app := statusApp()
	app.snap.status.Stats = &ipc.RuntimeStats{}
	if app.snap.summary != nil {
		app.snap.summary.FilteringEnabled = true
	}
	w, _ := layoutFor(t, app, defaultWidth, 2400)
	if n := len(w.ResolveID("gui:banner:stop")); n != 0 {
		t.Errorf("Status hero still renders Stop protection (%d)", n)
	}
	if n := len(w.ResolveID("gui:banner:pause")); n != 1 {
		t.Errorf("hero pause control = %d, want 1", n)
	}
	if n := len(w.ResolveID("gui:filtering:toggle")); n != 0 {
		t.Errorf("duplicate pause control = %d, want 0", n)
	}

	stopped := statusApp()
	stopped.snap = stoppedInstalledSnapshot()
	w2, _ := layoutFor(t, stopped, defaultWidth, 2400)
	if n := len(w2.ResolveID("gui:banner:action")); n != 0 {
		t.Errorf("Status hero still renders Start/Restore protection (%d)", n)
	}
}
