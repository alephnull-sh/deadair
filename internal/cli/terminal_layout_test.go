package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestTerminalViewWidth(t *testing.T) {
	for _, test := range []struct {
		columns string
		want    int
	}{
		{"", 78},
		{"invalid", 78},
		{"80", 79},
		{"200", 96},
		{"34", 33},
	} {
		t.Setenv("COLUMNS", test.columns)
		if got := newTerminalView(&bytes.Buffer{}).width; got != test.want {
			t.Errorf("COLUMNS=%q: width=%d, want %d", test.columns, got, test.want)
		}
	}
}

func TestTerminalViewHeadingsAndCopyableCommand(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	t.Setenv("NO_COLOR", "1")
	var out bytes.Buffer
	v := newTerminalView(&out)
	v.header("FAIL", "31;1", "Sentinel", "2026-12-24 12:00 UTC")
	v.section("Feed health", "2 feeds")
	v.line("Rule", "Alert\x1b[2Jname\nwith\u202edetail")
	command := "deadair check --feed '" + strings.Repeat("edge-west  ", 3) + "'"
	v.line("Next", command)
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected five lines, got:\n%s", &out)
	}
	if !strings.HasPrefix(lines[0], "[ FAIL ]   Sentinel") || !strings.HasSuffix(lines[0], "2026-12-24 12:00 UTC") || terminalColumns(lines[0]) != 79 {
		t.Errorf("header alignment changed: %q", lines[0])
	}
	if lines[1] != "" || !strings.HasPrefix(lines[2], "Feed health") || !strings.HasSuffix(lines[2], "2 feeds") || terminalColumns(lines[2]) != 79 {
		t.Errorf("section alignment changed: %q, %q", lines[1], lines[2])
	}
	if strings.ContainsAny(out.String(), "\x1b\u202e") || !strings.Contains(lines[3], "Alert [2Jname with detail") {
		t.Errorf("control characters escaped sanitization: %q", &out)
	}
	if !strings.HasSuffix(lines[4], command) || strings.Index(lines[4], command) != strings.Index(lines[3], "Alert") {
		t.Errorf("command is split, has different spacing, or is misaligned: %q", lines[4])
	}
}

func TestTerminalViewItemsAlignAndStyleLabels(t *testing.T) {
	var out bytes.Buffer
	v := terminalView{w: &out, width: 79, colors: true}
	v.line("Last event", "1h0m25s ago (limit 15m)")
	v.item("東京", "edge-west", "31;1")
	v.item("Field\x1b[2J", "Value\nwith\u202edetail", "31m\x1b[2J")
	want := "  \x1b[1mLast event\x1b[0m    1h0m25s ago (limit 15m)\n" +
		"  \x1b[31;1m東京\x1b[0m          edge-west\n" +
		"  Field [2J     Value with detail\n"
	if out.String() != want {
		t.Errorf("items = %q, want %q", &out, want)
	}
}

func TestTerminalViewNarrowHeaderWrapsMetadata(t *testing.T) {
	var out bytes.Buffer
	v := terminalView{w: &out, width: 32, colors: true}
	v.header("WARN", "33;1", "Sentinel event health", "2026-12-24 12:00 UTC from primary")
	want := "\x1b[33;1;7m  WARN  \x1b[0m   \x1b[1mSentinel event health\x1b[0m\n" +
		"2026-12-24 12:00 UTC from\nprimary\n"
	if out.String() != want {
		t.Errorf("header = %q, want %q", &out, want)
	}
}

func TestTerminalViewNarrowItemsKeepIdentifiersWholeWhenPossible(t *testing.T) {
	var out bytes.Buffer
	v := terminalView{w: &out, width: 32}
	field := "東京-command_line.keyword"
	v.line("Example field", field)
	command := "./deadair check --feed 'edge-west  primary'"
	v.line("Next", command)
	feed := strings.Repeat("東京a\u0301-dead-", 9)
	v.item("Source", feed, "31;1")

	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) < 7 {
		t.Fatalf("expected stacked items and wrapped data:\n%s", &out)
	}
	if lines[0] != "  Example field" || lines[1] != "  "+field {
		t.Errorf("split the field identifier unnecessarily: %q", lines[:2])
	}
	if lines[2] != "  Next" || lines[3] != "  "+command {
		t.Errorf("split the copyable command: %q", lines[2:4])
	}
	if lines[4] != "  Source" {
		t.Errorf("source label = %q", lines[4])
	}
	var got strings.Builder
	for i, line := range lines {
		if i != 3 && terminalColumns(line) > 32 {
			t.Errorf("line exceeded column bounds: %q", line)
		}
		if i > 4 {
			got.WriteString(strings.TrimPrefix(line, "  "))
		}
	}
	if got.String() != feed {
		t.Errorf("wrapped identifier changed: got %q, want %q", got.String(), feed)
	}
}
