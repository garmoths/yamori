// Package console draws alerts in a terminal.
package console

import (
	"cmp"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"

	"yamori/internal/build"
	"yamori/internal/detect"
	"yamori/web"
)

// Printer knows what the terminal can show.
type Printer struct {
	Color   bool
	Turkish bool
}

// NewPrinter looks at the environment: colours only on a terminal, Turkish if the system is.
func NewPrinter(out *os.File) Printer {
	lang := cmp.Or(os.Getenv("YAMORI_LANG"), os.Getenv("LC_ALL"), os.Getenv("LC_MESSAGES"), os.Getenv("LANG"))
	return Printer{Color: term.IsTerminal(int(out.Fd())) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb",
		Turkish: strings.HasPrefix(strings.ToLower(lang), "tr")}
}

// T translates fixed text, rule titles and rule descriptions.
func (p Printer) T(s string) string {
	if p.Turkish {
		s = cmp.Or(turkish[s], web.Turkish()[s], s)
	}
	return strings.ReplaceAll(s, "Yamori", build.Name)
}

// Clean makes text from logs safe to print. Attackers write some of it, and escape sequences
// could otherwise recolour, retitle or hide what the terminal shows.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return ' '
		case r == unicode.ReplacementChar || unicode.IsControl(r):
			return '?'
		case unicode.In(r, unicode.Cf, unicode.Mn, unicode.Me, unicode.Zl, unicode.Zp): // invisible, or changes direction
			return -1
		}
		return r
	}, s)
}

// Style names the look of a text by its SGR code.
type Style string

const (
	Plain  Style = ""
	Bold   Style = "1"
	Dim    Style = "2"
	Invert Style = "7"
	Good   Style = "32"
	Bad    Style = "1;31"
)

func (p Printer) Paint(s string, st Style) string {
	if !p.Color || st == Plain || s == "" {
		return s
	}
	return "\x1b[" + string(st) + "m" + s + "\x1b[0m"
}

var levels = map[string]Style{"critical": "1;97;41", "high": "1;31", "medium": "33", "low": "36", "informational": Dim}

// Level is the severity as a fixed-width coloured word. The word stays readable without colour.
func (p Printer) Level(level string) string {
	word := p.T(strings.ToUpper(level[:1]) + level[1:])
	return p.Paint(Fit(" "+upper(word, p.Turkish), 10), levels[level])
}

func upper(s string, turkish bool) string {
	if turkish {
		return strings.ToUpperSpecial(unicode.TurkishCase, s)
	}
	return strings.ToUpper(s)
}

func runeWidth(r rune) int {
	switch {
	case r >= 0x1100 && (r <= 0x115f || r >= 0x2e80 && r <= 0xa4cf || r >= 0xac00 && r <= 0xd7a3 || r >= 0xf900 && r <= 0xfaff ||
		r >= 0xfe30 && r <= 0xfe6f || r >= 0xff00 && r <= 0xff60 || r >= 0xffe0 && r <= 0xffe6 || r >= 0x1f300 && r <= 0x1faff || r >= 0x20000):
		return 2
	}
	return 1
}

// Width counts terminal columns.
func Width(s string) (n int) {
	for _, r := range s {
		n += runeWidth(r)
	}
	return n
}

// Fit cuts or pads text to exactly w columns.
func Fit(s string, w int) string {
	if w <= 0 {
		return ""
	}
	n := Width(s)
	if n <= w {
		return s + strings.Repeat(" ", w-n)
	}
	var b strings.Builder
	used := 0
	for _, r := range s {
		if used+runeWidth(r) > w-1 {
			break
		}
		b.WriteRune(r)
		used += runeWidth(r)
	}
	return b.String() + "…" + strings.Repeat(" ", w-1-used)
}

// Wrap breaks text into lines of at most w columns, at spaces where possible.
func Wrap(s string, w int) (out []string) {
	if w < 1 {
		return nil
	}
	line, used := "", 0
	flush := func() {
		if line != "" {
			out = append(out, line)
		}
		line, used = "", 0
	}
	for _, word := range strings.Fields(s) {
		if n := Width(word); used > 0 && used+1+n > w {
			flush()
		} else if used > 0 {
			line, used = line+" ", used+1
		}
		for _, r := range word { // a word longer than the line is cut
			if used+runeWidth(r) > w && line != "" {
				flush()
			}
			line, used = line+string(r), used+runeWidth(r)
		}
	}
	flush()
	return out
}

// Who says between whom an alert happened, like the web interface.
func Who(a detect.Alert) string {
	who := slices.DeleteFunc([]string{a.Entity["user"], cmp.Or(a.Entity["host"], a.Host)}, func(s string) bool { return s == "" })
	parts := slices.DeleteFunc([]string{a.Entity["src_ip"], strings.Join(who, "@")}, func(s string) bool { return s == "" })
	return Clean(strings.Join(parts, " → "))
}

// Clock shows the time, and the day too if it is not today.
func Clock(t time.Time) string {
	t, now := t.Local(), time.Now()
	if t.YearDay() == now.YearDay() && t.Year() == now.Year() {
		return t.Format("15:04:05")
	}
	return t.Format("01-02 15:04")
}

// Alert is one line of "yamori watch" and "yamori alerts".
func (p Printer) Alert(a detect.Alert, width int) string {
	who, count := Who(a), ""
	if a.Count > 1 {
		count = " ×" + strconv.Itoa(a.Count)
	}
	title := Clean(p.T(a.Title))
	head := Fit(Clock(a.LastSeen), 11) + " " + p.Level(a.Level) + "  "
	if width > 0 { // the address and account matter more than the end of a long title
		if room := width - 24 - Width(who) - Width(count) - 2; Width(title) > room && room > 20 {
			title = Fit(title, room)
		}
	}
	return head + p.Paint(title, Bold) + "  " + who + p.Paint(count, Dim)
}
