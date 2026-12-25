package console

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"

	"yamori/internal/build"
	"yamori/internal/event"
	"yamori/internal/sigma"
	"yamori/internal/store"
)

// Detail is one alert with the events behind it, oldest first.
type Detail struct {
	Alert       store.StoredAlert `json:"alert"`
	Description string            `json:"description"`
	Events      []*event.Event    `json:"events"`
}

// Board supplies the alerts, from a server or from this machine.
type Board interface {
	Name() string
	Online() bool
	Changed() <-chan struct{}
	// Alerts returns the open ones, and how many there are by level if that is not all of them.
	Alerts(ctx context.Context) ([]store.StoredAlert, map[string]int, error)
	Detail(ctx context.Context, id string) (Detail, error)
	SetStatus(ctx context.Context, id, status string) error
}

// screen is everything that is visible. It is changed only by the loop in Top.
type screen struct {
	Printer
	name     string
	online   bool
	loaded   bool
	all      []store.StoredAlert
	total    map[string]int // set if all does not hold all of them
	selected string         // alert ID, so that new alerts do not move the selection
	top      int            // first visible row
	find     string
	typing   bool
	least    int // index into sigma.Levels
	byTime   bool
	detail   *Detail
	scroll   int
	note     string // the last error
	quit     bool
}

// action is a request to the board that a key has asked for.
type action struct{ open, id, status string }

func (s *screen) rows() []store.StoredAlert {
	low := strings.ToLower(s.find)
	out := slices.DeleteFunc(slices.Clone(s.all), func(a store.StoredAlert) bool {
		text := strings.ToLower(s.T(a.Title) + " " + a.Title + " " + Who(a.Alert))
		return slices.Index(sigma.Levels, a.Level) < s.least || !strings.Contains(text, low)
	})
	slices.SortStableFunc(out, func(a, b store.StoredAlert) int {
		urgent := slices.Index(sigma.Levels, b.Level) - slices.Index(sigma.Levels, a.Level)
		if s.byTime {
			urgent = 0
		}
		return cmp.Or(urgent, b.LastSeen.Compare(a.LastSeen))
	})
	return out
}

func (s *screen) index(rows []store.StoredAlert) int {
	return max(0, slices.IndexFunc(rows, func(a store.StoredAlert) bool { return a.ID == s.selected }))
}

// key changes the screen and says what the board has to do.
func (s *screen) key(k string, height int) (do action) {
	s.note = ""
	if s.typing {
		switch k {
		case "enter":
			s.typing = false
		case "esc":
			s.typing, s.find = false, ""
		case "backspace":
			_, n := utf8.DecodeLastRuneInString(s.find)
			s.find = s.find[:len(s.find)-n]
		case "ctrl-c":
			s.quit = true
		default:
			if r, n := utf8.DecodeRuneInString(k); n == len(k) && unicode.IsPrint(r) && len(s.find) < 100 {
				s.find += k
			}
		}
		return do
	}
	rows := s.rows()
	at := s.index(rows)
	id := ""
	if s.detail != nil {
		id = s.detail.Alert.ID
	} else if len(rows) > 0 {
		id = rows[at].ID
	}
	set := func(status string) {
		if id == "" {
			return
		}
		do = action{id: id, status: status}
		// Work goes on with the row below.
		if s.detail == nil && at+1 < len(rows) {
			s.selected = rows[at+1].ID
		} else if s.detail == nil && at > 0 {
			s.selected = rows[at-1].ID
		}
		s.detail = nil
	}
	move := func(n int) {
		if s.detail != nil {
			s.scroll = max(0, s.scroll+n)
		} else if len(rows) > 0 {
			s.selected = rows[min(max(at+n, 0), len(rows)-1)].ID
		}
	}
	switch k {
	case "ctrl-c":
		s.quit = true
	case "q":
		if s.detail == nil {
			s.quit = true
		}
		s.detail = nil
	case "esc", "left", "backspace", "h":
		if s.detail == nil {
			s.find = ""
		}
		s.detail = nil
	case "up", "k":
		move(-1)
	case "down", "j":
		move(1)
	case "pgup":
		move(-height / 2)
	case "pgdn", " ":
		move(height / 2)
	case "home", "g":
		move(-1 << 30)
	case "end", "G":
		if s.detail == nil {
			move(1 << 30)
		}
	case "enter", "right", "l":
		if s.detail == nil && id != "" {
			s.selected, do.open = id, id
		}
	case "r":
		set("resolved")
	case "f":
		set("false_positive")
	case "i":
		set("investigating")
	case "/":
		if s.detail == nil {
			s.typing = true
		}
	case "v":
		s.least = (s.least + 1) % len(sigma.Levels)
	case "s":
		s.byTime = !s.byTime
	}
	return do
}

// draw returns exactly h lines of at most w columns.
func (s *screen) draw(w, h int) []string {
	if w < 40 || h < 8 {
		out := make([]string, max(h, 1))
		out[0] = Fit(s.T("Window too small"), w)
		return out
	}
	state, look := "● "+s.T("live"), Good
	if !s.online {
		state, look = "○ "+s.T("no connection"), Bad
	}
	left, right := " "+build.Name+"  "+Clean(s.name)+"  ", s.summary()+" "
	pad := max(0, w-Width(left)-Width(state)-Width(right))
	head := s.Paint(Fit(left, min(w, Width(left))), Bold) + s.Paint(state, look)
	if Width(left)+Width(state)+Width(right) <= w {
		head += strings.Repeat(" ", pad) + s.Paint(right, Dim)
	}
	line := s.Paint(strings.Repeat("─", w), Dim)
	out := []string{head, line}
	body := h - 4
	if s.detail != nil {
		text := s.Printer.Detail(*s.detail, w-2)
		s.scroll = min(s.scroll, max(0, len(text)-body))
		for _, l := range text[s.scroll:min(len(text), s.scroll+body)] {
			out = append(out, " "+l)
		}
	} else {
		out = append(out, s.table(w, body)...)
	}
	for len(out) < h-2 {
		out = append(out, "")
	}
	foot := s.keys(w)
	if s.note != "" {
		foot = s.Paint(Fit(" "+Clean(s.note), w), Bad)
	} else if s.typing {
		foot = Fit(" "+s.T("Find")+": "+s.find+"▏", w)
	}
	return append(out, line, foot)
}

func (s *screen) summary() string {
	n := s.total
	if n == nil {
		n = map[string]int{}
		for _, a := range s.all {
			n[a.Level]++
		}
	}
	var parts []string
	for _, l := range []string{"critical", "high", "medium", "low"} {
		if n[l] > 0 {
			parts = append(parts, strconv.Itoa(n[l])+" "+strings.ToLower(s.T(strings.ToUpper(l[:1])+l[1:])))
		}
	}
	return strings.Join(parts, " · ")
}

func (s *screen) table(w, h int) (out []string) {
	rows := s.rows()
	if !s.loaded {
		return []string{"", " " + s.T("Loading")}
	}
	if len(rows) == 0 {
		return []string{"", " " + s.T("No open alerts.")}
	}
	at := s.index(rows)
	s.top = min(max(s.top, at-h+1), at)
	s.top = max(0, min(s.top, len(rows)-h))
	who, count := min(36, w/3), 6
	title := w - 1 - 11 - 1 - 10 - 2 - who - 1 - count
	if w < 80 {
		who, title = 0, w-1-11-1-10-2-count-1
	}
	for i, a := range rows[s.top:min(len(rows), s.top+h)] {
		n := ""
		if a.Count > 1 {
			n = "×" + strconv.Itoa(a.Count)
		}
		mark, look := " ", Plain
		if s.top+i == at {
			mark, look = "▌", Invert
		} else if a.Status == "investigating" {
			look = Dim
		}
		rest := "  " + Fit(Clean(s.T(a.Title)), title)
		if who > 0 {
			rest += " " + Fit(Who(a.Alert), who)
		} else {
			rest += " "
		}
		out = append(out, mark+Fit(Clock(a.LastSeen), 11)+" "+s.Level(a.Level)+s.Paint(rest+Fit(n, count), look))
	}
	return out
}

// Detail lays out everything about one alert.
func (s Printer) Detail(d Detail, w int) (out []string) {
	a := d.Alert
	out = append(out, "", s.Level(a.Level)+"  "+s.Paint(Fit(Clean(s.T(a.Title)), min(w-12, Width(Clean(s.T(a.Title))))), Bold), "")
	out = append(out, Wrap(Clean(s.T(d.Description)), min(w, 90))...)
	out = append(out, "")
	add := func(name, v string) {
		if v != "" {
			for i, l := range Wrap(v, w-16) {
				if i > 0 {
					name = ""
				}
				out = append(out, s.Paint(Fit(s.T(name), 14), Dim)+"  "+l)
			}
		}
	}
	add("Who", Who(a.Alert))
	add("First seen", a.FirstSeen.Local().Format(time.DateTime))
	add("Last seen", a.LastSeen.Local().Format(time.DateTime))
	add("Times", strconv.Itoa(a.Count))
	var techniques []string
	for _, t := range a.Tags {
		if id, ok := strings.CutPrefix(t, "attack.t"); ok && id != "" && id[0] <= '9' {
			techniques = append(techniques, "T"+Clean(id))
		}
	}
	add("Technique", strings.Join(techniques, ", "))
	add("Status", s.T(strings.ReplaceAll(a.Status, "false_positive", "false alarm")))
	out = append(out, "", s.Paint(s.T("Evidence"), Bold))
	if len(d.Events) == 0 {
		out = append(out, s.T("The events are no longer stored."))
	}
	for _, e := range d.Events {
		for i, l := range Wrap(Clean(EventText(e)), w-13) {
			at := strings.Repeat(" ", 13)
			if i == 0 {
				at = s.Paint(Fit(Clock(e.Time), 13), Dim)
			}
			out = append(out, at+l)
		}
	}
	return out
}

// EventText is the message of an event, or its fields if it has none.
func EventText(e *event.Event) string {
	if strings.TrimSpace(e.Message) != "" {
		return e.Message[:min(len(e.Message), 4000)]
	}
	var parts []string
	for k, v := range e.Fields {
		if k != "agent" {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}
	slices.Sort(parts)
	s := strings.Join(parts, " ")
	return s[:min(len(s), 4000)]
}

func (s *screen) keys(w int) string {
	list := [][2]string{{"↑↓", "move"}, {"enter", "details"}, {"r", "resolved"}, {"f", "false alarm"}, {"i", "investigating"}, {"/", "find"}, {"v", "level"}, {"s", "order"}, {"q", "quit"}}
	if s.detail != nil {
		list = [][2]string{{"↑↓", "move"}, {"esc", "back"}, {"r", "resolved"}, {"f", "false alarm"}, {"i", "investigating"}, {"q", "back"}}
	}
	out, used := " ", 1
	for _, k := range list {
		text := s.T(k[1])
		if k[0] == "v" && s.least > 0 {
			l := sigma.Levels[s.least]
			text += " ≥ " + strings.ToLower(s.T(strings.ToUpper(l[:1])+l[1:]))
		}
		n := Width(k[0]) + 1 + Width(text) + 2
		if used+n > w {
			break
		}
		out, used = out+s.Paint(k[0], Bold)+" "+s.Paint(text, Dim)+"  ", used+n
	}
	return out
}

// decode splits what the terminal sent into key names.
func decode(b []byte) (keys []string) {
	named := map[string]string{"\x1b[A": "up", "\x1b[B": "down", "\x1b[C": "right", "\x1b[D": "left", "\x1bOA": "up", "\x1bOB": "down", "\x1bOC": "right", "\x1bOD": "left",
		"\x1b[5~": "pgup", "\x1b[6~": "pgdn", "\x1b[H": "home", "\x1b[F": "end", "\x1b[1~": "home", "\x1b[4~": "end"}
	for len(b) > 0 {
		switch b[0] {
		case 0x1b:
			n := 1
			if len(b) > 2 && (b[1] == '[' || b[1] == 'O') {
				for n = 2; n < len(b)-1 && (b[n] < '@' || b[n] > '~'); n++ {
				}
				n++
			}
			if n == 1 {
				keys = append(keys, "esc")
			} else if k := named[string(b[:n])]; k != "" { // unknown sequences do nothing
				keys = append(keys, k)
			}
			b = b[n:]
		case '\r', '\n':
			keys, b = append(keys, "enter"), b[1:]
		case 0x7f, 8:
			keys, b = append(keys, "backspace"), b[1:]
		case 3:
			keys, b = append(keys, "ctrl-c"), b[1:]
		default:
			_, n := utf8.DecodeRune(b)
			if b[0] >= ' ' {
				keys = append(keys, string(b[:n]))
			}
			b = b[n:]
		}
	}
	return keys
}

// Top runs the full-screen view until the user quits or ctx ends.
func Top(ctx context.Context, p Printer, b Board, in, out *os.File) error {
	old, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		return fmt.Errorf("the full-screen view needs a terminal: %w", err)
	}
	io.WriteString(out, "\x1b[?1049h\x1b[?25l")
	defer func() {
		io.WriteString(out, "\x1b[?25h\x1b[?1049l")
		term.Restore(int(in.Fd()), old)
	}()
	keys := make(chan string)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		buf := make([]byte, 256)
		for {
			n, err := in.Read(buf)
			for _, k := range decode(buf[:n]) {
				select {
				case keys <- k:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				cancel()
				return
			}
		}
	}()
	return loop(ctx, &screen{Printer: p, name: b.Name()}, b, keys, func() (int, int) {
		w, h, err := term.GetSize(int(out.Fd()))
		if err != nil {
			return 80, 24
		}
		return w, h
	}, out)
}

// loop keeps slow requests away from the keyboard: they run aside and come back as functions.
func loop(ctx context.Context, s *screen, b Board, keys <-chan string, size func() (int, int), out io.Writer) error {
	done := make(chan func(), 8)
	aside := func(work func(context.Context) func()) {
		go func() {
			limited, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			f := work(limited)
			select {
			case done <- f:
			case <-ctx.Done():
			}
		}()
	}
	loading, again := false, false
	var load func()
	load = func() {
		if loading {
			again = true
			return
		}
		loading, again = true, false
		aside(func(ctx context.Context) func() {
			as, total, err := b.Alerts(ctx)
			return func() {
				loading = false
				if err != nil {
					s.note = err.Error()
				} else {
					s.all, s.total, s.loaded = as, total, true
				}
				if again {
					load()
				}
			}
		})
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	load()
	last := ""
	for !s.quit {
		w, h := size()
		s.online = b.Online()
		frame := strings.Join(s.draw(w, h), "\x1b[K\r\n") + "\x1b[K"
		if frame != last {
			io.WriteString(out, "\x1b[H"+frame)
			last = frame
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C: // notices a new window size and a lost connection
		case <-b.Changed():
			load()
		case f := <-done:
			f()
		case k := <-keys:
			do := s.key(k, h-4)
			if do.open != "" {
				aside(func(ctx context.Context) func() {
					d, err := b.Detail(ctx, do.open)
					return func() {
						if err != nil {
							s.note = err.Error()
						} else {
							s.detail, s.scroll = &d, 0
						}
					}
				})
			}
			if do.status != "" {
				aside(func(ctx context.Context) func() {
					err := b.SetStatus(ctx, do.id, do.status)
					return func() {
						if err != nil {
							s.note = err.Error()
						}
						load()
					}
				})
			}
		}
	}
	return nil
}
