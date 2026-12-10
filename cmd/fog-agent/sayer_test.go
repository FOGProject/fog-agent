package main

import (
	"bytes"
	"strings"
	"testing"
)

// Under the service, logOut is the log file and every line is stamped. A
// repeated state must still print once, not once a poll.
func TestSayerDropsRepeatWhenStamping(t *testing.T) {
	var buf bytes.Buffer
	saved := logOut
	logOut = &buf
	defer func() { logOut = saved }()

	s := &sayer{}
	s.say("directory rejoin: blocked (directory_task_unknown)")
	s.say("directory rejoin: blocked (directory_task_unknown)")
	s.say("directory rejoin: native success")
	s.say("directory rejoin: native success")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d:\n%s", len(lines), buf.String())
	}
	if !strings.HasSuffix(lines[0], " directory rejoin: blocked (directory_task_unknown)") {
		t.Fatalf("first line not stamped as expected: %q", lines[0])
	}
}

// Forum 18352: three lines that every poll says got past the last-line rule
// each time. A line the previous poll said is not said again, and a line that
// skips a poll is said again when it comes back.
func TestSayerDropsLinesRepeatedEveryPoll(t *testing.T) {
	var buf bytes.Buffer
	saved := logOut
	logOut = &buf
	defer func() { logOut = saved }()

	poll := []string{
		"directory rejoin: directory rejoin domain mismatch",
		"host 177 (PC), server capabilities: [hostname directory]",
		"update: unchanged (already v0.1.40)",
	}
	s := &sayer{}
	for i := 0; i < 5; i++ {
		s.nextPoll()
		for _, l := range poll {
			s.say(l)
		}
	}
	if got := strings.Count(buf.String(), "\n"); got != 3 {
		t.Fatalf("five polls of the same three lines printed %d lines, want 3:\n%s", got, buf.String())
	}

	buf.Reset()
	s.nextPoll()
	s.say("poll: cannot find the FOG server")
	s.nextPoll()
	for _, l := range poll {
		s.say(l)
	}
	if got := strings.Count(buf.String(), "\n"); got != 4 {
		t.Fatalf("the outage and the recovered poll printed %d lines, want 4:\n%s", got, buf.String())
	}

	// An outage, a good poll that says nothing, then the same outage: the
	// outage's return is news.
	buf.Reset()
	s.nextPoll()
	s.say("poll: cannot find the FOG server")
	s.nextPoll()
	s.nextPoll()
	s.say("poll: cannot find the FOG server")
	if got := strings.Count(buf.String(), "\n"); got != 2 {
		t.Fatalf("an outage around a silent poll printed %d lines, want 2:\n%s", got, buf.String())
	}
}

// A line said at startup, before the first poll, is not said again by the
// first poll (update probation is checked at both places).
func TestSayerKeepsStartupLineIntoFirstPoll(t *testing.T) {
	var buf bytes.Buffer
	saved := logOut
	logOut = &buf
	defer func() { logOut = saved }()

	s := &sayer{}
	s.say("update: on probation")
	s.nextPoll()
	s.say("update: on probation")
	if got := strings.Count(buf.String(), "\n"); got != 1 {
		t.Fatalf("a startup line printed %d times, want 1:\n%s", got, buf.String())
	}
}
