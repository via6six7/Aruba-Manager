package main

import "testing"

func TestReconnectSnapshotIsAtomicAndDetached(t *testing.T) {
	app := &App{subscribers: make(map[chan Event]struct{}),
		install:       &installProcess{running: true},
		pendingResult: &InstallResult{Status: "installing", OneTimeApplicationPassword: "synthetic", Notes: []string{"original"}},
	}
	app.publish(Event{Type: "progress", Phase: "upload", Percent: 42})
	ch := app.subscribeWithSnapshot()
	defer app.removeSubscriber(ch)
	app.publish(Event{Type: "progress", Phase: "bootstrap"})
	snapshot := <-ch
	if snapshot.Type != "snapshot" {
		t.Fatalf("first event = %s", snapshot.Type)
	}
	data := snapshot.Data.(map[string]any)
	if data["running"] != true || data["event"].(Event).Percent != 42 {
		t.Fatal("running state or progress was lost")
	}
	app.pendingResult.OneTimeApplicationPassword = "changed"
	app.pendingResult.Notes[0] = "changed"
	result := data["result"].(*InstallResult)
	if result.OneTimeApplicationPassword != "synthetic" || result.Notes[0] != "original" {
		t.Fatal("snapshot aliases mutable result")
	}
	if ev := <-ch; ev.Phase != "bootstrap" {
		t.Fatal("live events did not follow snapshot")
	}
}

func TestReconnectRestoresTerminalResults(t *testing.T) {
	for _, status := range []string{"ready", "failed"} {
		t.Run(status, func(t *testing.T) {
			app := &App{subscribers: make(map[chan Event]struct{})}
			result := &InstallResult{Status: status, OneTimeApplicationPassword: "synthetic"}
			if status == "ready" {
				app.lastResult = result
			} else {
				app.pendingResult = result
			}
			ch := app.subscribeWithSnapshot()
			defer app.removeSubscriber(ch)
			select {
			case ev := <-ch:
				data := ev.Data.(map[string]any)
				if data["running"] != false || data["result"].(*InstallResult).Status != status {
					t.Fatal("terminal result lost")
				}
			default:
				t.Fatal("missing snapshot")
			}
		})
	}
}

func TestFreshSubscriberHasNoDeploymentSnapshot(t *testing.T) {
	app := &App{subscribers: make(map[chan Event]struct{})}
	ch := app.subscribeWithSnapshot()
	defer app.removeSubscriber(ch)
	select {
	case ev := <-ch:
		t.Fatalf("unexpected event: %v", ev)
	default:
	}
}
