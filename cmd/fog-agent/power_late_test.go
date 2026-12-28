package main

import (
	"testing"
	"time"

	"github.com/FOGProject/fog-agent/internal/provider/power"
)

// A schedule that comes due while a pass installs software fires when the
// pass ends. Before, the search started at now and the minute was lost.
func TestScheduleDueDuringAPassFiresLate(t *testing.T) {
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 30, 0, time.Local) }
	due := func(d, h int) time.Time { return time.Date(2026, 12, d, h, 0, 0, 0, time.Local) }
	nightly := []power.Schedule{{Cron: "0 22 * * *", Action: power.ActionShutdown}}
	for _, c := range []struct {
		name               string
		polled, now, fired time.Time
		want               time.Time
	}{
		{"due during the pass", at(1, 21, 50), at(1, 22, 40), time.Time{}, due(1, 22)},
		{"not due yet", at(1, 21, 50), at(1, 21, 51), time.Time{}, due(1, 22)},
		{"past before the poll", at(1, 22, 1), at(1, 22, 40), time.Time{}, due(2, 22)},
		{"already fired", at(1, 21, 59), at(1, 22, 0), due(1, 22), due(2, 22)},
		{"slept until morning", at(1, 21, 50), at(2, 8, 0), time.Time{}, due(2, 22)},
		{"clock set back", at(1, 23, 0), at(1, 21, 0), time.Time{}, due(1, 22)},
	} {
		got, _, ok := power.Next(nightly, firingAfter(c.polled, c.now, c.fired))
		if !ok || !got.Equal(c.want) {
			t.Errorf("%s: next firing %v (found %v), want %v", c.name, got, ok, c.want)
		}
	}
}
