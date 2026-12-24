package cli

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/term"
	"golang.org/x/text/width"
)

type terminalView struct {
	w      io.Writer
	width  int
	colors bool
	plain  bool
}

func newTerminalView(w io.Writer) terminalView {
	columns := 0
	if device, ok := w.(interface{ Fd() uintptr }); ok {
		columns, _, _ = term.GetSize(int(device.Fd()))
	}
	if columns <= 0 {
		columns, _ = strconv.Atoi(os.Getenv("COLUMNS"))
	}
	if columns <= 0 {
		columns = 79
	}
	// Leave the last column free to avoid a terminal's automatic line wrap.
	return terminalView{w: w, width: min(96, max(1, columns-1)), colors: supportsColor(w)}
}

// Summary views share the same evidence on screen and in logs. Keep names,
// paths and commands on one line in pipes, even if COLUMNS is very small.
func newSummaryView(w io.Writer) terminalView {
	v := newTerminalView(w)
	if !interactiveOutput(w) {
		v.width = max(v.width, 78)
		v.plain = true
	}
	return v
}

func (v terminalView) header(label, ansi, title, right string) {
	label, title, right = terminalText(label), terminalText(title), terminalText(right)
	if label == "" {
		v.heading(title, "1", right)
		return
	}
	badge := "[ " + label + " ]"
	ansi = terminalStyle(ansi)
	if title == "" {
		v.heading(badge, ansi, right)
		return
	}
	leftWidth := terminalColumns(badge) + 3 + terminalColumns(title)
	if leftWidth > v.width {
		v.heading(badge, ansi, "")
		v.heading(title, "1", right)
		return
	}
	// Reverse video distinguishes the decision without relying on hue.
	left := badge
	if ansi != "" && v.colors {
		left = applyColor(v.colors, ansi+";7", "  "+label+"  ")
	}
	left += "   " + applyColor(v.colors, "1", title)
	v.pair(left, leftWidth, right)
}

func (v terminalView) section(title, right string) {
	fmt.Fprintln(v.w)
	v.heading(title, "1", right)
}

func (v terminalView) heading(left, ansi, right string) {
	left, right, ansi = terminalText(left), terminalText(right), terminalStyle(ansi)
	if v.plain {
		v.pair(left, terminalColumns(left), right)
		return
	}
	lines := terminalWrap(left, v.width)
	for _, line := range lines[:len(lines)-1] {
		fmt.Fprintln(v.w, applyColor(v.colors, ansi, line))
	}
	last := lines[len(lines)-1]
	v.pair(applyColor(v.colors, ansi, last), terminalColumns(left), right)
}

func (v terminalView) pair(left string, leftWidth int, right string) {
	if right == "" {
		fmt.Fprintln(v.w, left)
		return
	}
	rightWidth := terminalColumns(right)
	space := v.width - leftWidth - rightWidth
	if space >= 3 {
		fmt.Fprintln(v.w, left+strings.Repeat(" ", space)+right)
		return
	}
	fmt.Fprintln(v.w, left)
	for _, line := range terminalWrap(right, v.width) {
		fmt.Fprintln(v.w, line)
	}
}

func (v terminalView) line(label, value string) {
	v.item(label, value, "1")
}

// Copyable commands may be wider than the usual label column.
func (v terminalView) inspectHint(cmd string) {
	if terminalColumns(cmd)+16 <= v.width {
		v.item("Details", cmd, toneAction)
		return
	}
	indent := min(2, max(0, v.width-terminalColumns(cmd)))
	fmt.Fprintln(v.w, strings.Repeat(" ", indent)+applyColor(v.colors, toneAction, terminalText(cmd)))
}

func (v terminalView) item(label, value, style string) {
	label, value, style = terminalText(label), terminalText(value), terminalStyle(style)
	keepWhole := v.plain || strings.HasPrefix(value, "deadair ") || strings.HasPrefix(value, "./deadair ")
	indent, first := 0, ""
	if label != "" {
		labelWidth := terminalColumns(label)
		padding := min(2, max(0, v.width-2))
		indent = padding + max(12, labelWidth) + 2

		widest := 0
		if keepWhole {
			widest = terminalColumns(value)
		} else {
			for _, word := range strings.Fields(value) {
				widest = max(widest, terminalColumns(word))
			}
		}
		if v.width-indent < max(12, widest) {
			for _, part := range terminalWrap(label, v.width-padding) {
				fmt.Fprintln(v.w, strings.Repeat(" ", padding)+applyColor(v.colors, style, part))
			}
			indent = padding
			if widest <= v.width {
				indent = min(indent, v.width-widest)
			}
			first = strings.Repeat(" ", indent)
		} else {
			first = strings.Repeat(" ", padding) + applyColor(v.colors, style, label) +
				strings.Repeat(" ", indent-padding-labelWidth)
		}
	}

	lines := []string{value}
	if !keepWhole {
		lines = terminalWrap(value, v.width-indent)
	}
	for _, line := range lines {
		fmt.Fprintln(v.w, strings.TrimRight(first+line, " "))
		first = strings.Repeat(" ", indent)
	}
}

func terminalStyle(style string) string {
	if strings.Trim(style, "0123456789;") != "" {
		return ""
	}
	return style
}

func terminalColumns(value string) int {
	columns := 0
	for _, r := range value {
		columns += terminalRuneColumns(r)
	}
	return columns
}

func terminalRuneColumns(r rune) int {
	if r < unicode.MaxASCII {
		return 1
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
		return 0
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	default:
		return 1
	}
}

func terminalWrap(value string, limit int) []string {
	if terminalColumns(value) <= limit {
		return []string{value}
	}
	var lines []string
	line, columns := "", 0
	for _, word := range strings.Fields(value) {
		wordWidth := terminalColumns(word)
		if line != "" && columns+1+wordWidth > limit {
			lines = append(lines, line)
			line, columns = "", 0
		}
		if wordWidth > limit {
			// Break a long identifier at rune boundaries, keeping combining
			// marks with the preceding character.
			start := 0
			for offset, r := range word {
				size := terminalRuneColumns(r)
				if size > 0 && columns+size > limit && offset > start {
					lines = append(lines, word[start:offset])
					start, columns = offset, 0
				}
				columns += size
			}
			line = word[start:]
		} else if line == "" {
			line, columns = word, wordWidth
		} else {
			line += " " + word
			columns += 1 + wordWidth
		}
	}
	return append(lines, line)
}
