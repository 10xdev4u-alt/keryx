// The watch screen: one 80x24 frame rendered from the same read-only status
// snapshot as `keryx status`.
//
// RenderWatch is pure: no clock, file, network or environment. Color is never
// the only signal — the state word and the action sentence are always printed;
// WatchOptions{Color:false} (the NO_COLOR render) drops every ANSI escape and
// uses '*' instead of the filled dot. Every visible format and box character
// lives in internal/ui/strings.go so this file carries no visible string literal.
package ui

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

const (
	watchWidth        = 80
	watchHeight       = 24
	watchContentWidth = watchWidth - 4
)

// WatchOptions carries the one rendering choice the watch screen has. The zero
// value is the NO_COLOR render.
type WatchOptions struct {
	Color bool
}

// RenderWatch renders exactly 24 lines of 80 columns. In color mode the state
// dot and word carry one accent color and an UNKNOWN action (including its safe
// deadline) is bold; stripping ANSI yields the same screen as Color:false with
// the dot shown as '*'.
func RenderWatch(s cred.StatusSnapshot, opt WatchOptions) string {
	content := watchContent(s, opt)
	frame := make([]string, 0, watchHeight)
	fill := strings.Repeat(string('─'), watchWidth-watchRuneLen(t(keyWatchTop, "")))
	frame = append(frame, t(keyWatchTop, fill))
	for _, line := range content {
		if len(frame) >= watchHeight-1 {
			break
		}
		frame = append(frame, watchRow(line))
	}
	for len(frame) < watchHeight-1 {
		frame = append(frame, watchRow(watchEmpty))
	}
	frame = append(frame, t(keyWatchBottom, strings.Repeat(string('─'), watchWidth-2)))

	var b strings.Builder
	for _, line := range frame {
		b.WriteString(line)
		b.WriteRune('\n')
	}
	return b.String()
}

func watchContent(s cred.StatusSnapshot, opt WatchOptions) []string {
	var lines []string
	add := func(line string) { lines = append(lines, line) }
	addWrapped := func(label, text string) {
		for _, line := range watchWrap(text, fmt.Sprintf(t(label), ""), t(keyWatchIndent), watchContentWidth) {
			add(line)
		}
	}

	add(watchEmpty)
	stateRow := fmt.Sprintf(t(keyWatchRowState), watchDot(opt), stateText(s.State))
	if opt.Color {
		stateRow = watchStateColor(s.State) + stateRow + watchANSIReset
	}
	add(stateRow)
	add(watchEmpty)

	addWrapped(keyWatchRowAccess, accessText(s))
	addWrapped(keyWatchRowCred, credentialText(s))
	addWrapped(keyWatchRowJournal, journalText(s))
	addWrapped(keyWatchRowWitness, witnessText(s))
	add(watchEmpty)

	action := watchWrap(actionText(s), fmt.Sprintf(t(keyWatchRowAction), ""), t(keyWatchIndent), watchContentWidth)
	for _, line := range action {
		if opt.Color && s.State == cred.StateUnknown {
			line = watchANSIBold + line + watchANSIReset
		}
		add(line)
	}
	add(watchEmpty)
	add(t(keyWatchFooter))
	return lines
}

func watchDot(opt WatchOptions) string {
	if opt.Color {
		return string('●')
	}
	return string('*')
}

func watchStateColor(state cred.StatusState) string {
	switch state {
	case cred.StateOK:
		return watchANSIGreen
	case cred.StateExpiring:
		return watchANSIYellow
	case cred.StateUnknown:
		return watchANSICyan
	default:
		return watchANSIRed
	}
}

func watchRow(content string) string {
	n := watchRuneLen(content)
	if n > watchContentWidth {
		content = watchTruncate(content, watchContentWidth)
		n = watchContentWidth
	}
	pad := watchContentWidth - n
	if pad < 0 {
		pad = 0
	}
	return fmt.Sprintf(t(keyWatchRow), content+strings.Repeat(string(' '), pad))
}

// watchWrap word-wraps text to width, prefixing the first line with first and
// continuation lines with next. Words longer than the available space are split
// by rune so no line can exceed the screen.
func watchWrap(text, first, next string, width int) []string {
	var lines []string
	cur := first
	curLen := watchRuneLen(cur)
	hasWord := false

	for _, word := range watchWords(text) {
		runes := []rune(word)
		for len(runes) > 0 {
			avail := width - curLen
			if avail < 1 {
				lines = append(lines, cur)
				cur = next
				curLen = watchRuneLen(cur)
				hasWord = false
				avail = width - curLen
				if avail < 1 {
					// No room for content after the continuation indent; emit
					// the word one rune per line rather than looping forever.
					runes = runes[1:]
					continue
				}
			}
			space := 0
			if hasWord {
				space = 1
			}
			// Only room for the separating space but not the next rune: start
			// a continuation line instead of pushing past width.
			if hasWord && avail <= space {
				lines = append(lines, cur)
				cur = next
				curLen = watchRuneLen(cur)
				hasWord = false
				continue
			}
			take := len(runes)
			if space+take > avail {
				nextLen := watchRuneLen(next)
				if hasWord && take <= width-nextLen {
					lines = append(lines, cur)
					cur = next
					curLen = nextLen
					hasWord = false
					continue
				}
				take = avail - space
				if take < 1 {
					// No room even without a separating space; wrap the whole
					// word to the continuation prefix.
					lines = append(lines, cur)
					cur = next
					curLen = watchRuneLen(cur)
					hasWord = false
					continue
				}
			}
			if space == 1 {
				cur += string(' ')
				curLen++
			}
			cur += string(runes[:take])
			curLen += take
			runes = runes[take:]
			hasWord = true
			if len(runes) > 0 {
				lines = append(lines, cur)
				cur = next
				curLen = watchRuneLen(cur)
				hasWord = false
			}
		}
	}
	if hasWord || len(lines) == 0 {
		lines = append(lines, cur)
	}
	return lines
}

func watchWords(s string) []string {
	var words []string
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			words = append(words, b.String())
			b.Reset()
		}
	}
	for _, r := range s {
		if unicode.IsSpace(r) {
			flush()
			continue
		}
		b.WriteRune(r)
	}
	flush()
	return words
}

// watchRuneLen counts visible runes, ignoring ANSI escape sequences.
func watchRuneLen(s string) int {
	n := 0
	esc := false
	for _, r := range s {
		if esc {
			if r == 'm' {
				esc = false
			}
			continue
		}
		if r == '\x1b' {
			esc = true
			continue
		}
		n++
	}
	return n
}

func watchTruncate(s string, width int) string {
	var b strings.Builder
	n := 0
	esc := false
	for _, r := range s {
		if esc {
			b.WriteRune(r)
			if r == 'm' {
				esc = false
			}
			continue
		}
		if r == '\x1b' {
			esc = true
			b.WriteRune(r)
			continue
		}
		if n >= width {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
