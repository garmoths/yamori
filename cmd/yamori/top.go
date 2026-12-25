package main

import (
	"errors"
	"os"

	"golang.org/x/term"

	"yamori/internal/client"
	"yamori/internal/console"
)

// top shows the connected server, or the logs of this machine if there is none.
func top(args []string) error {
	f := newLocalFlags("top")
	local := f.Bool("local", false, "watch the logs of this machine even if a server is connected")
	if err := f.Parse(args); err != nil {
		return err
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("the full-screen view needs a terminal; in scripts use yamori watch or yamori alerts")
	}
	ctx, stop := untilStopped()
	defer stop()
	p := console.NewPrinter(os.Stdout)
	if !*local && f.NArg() == 0 {
		profile, err := client.Load()
		if err == nil {
			c := client.New(profile)
			if err := c.Do(ctx, "GET", "/me", nil, nil); err != nil { // a clear message instead of an empty screen
				return err
			}
			go c.Follow(ctx)
			return console.Top(ctx, p, c, os.Stdin, os.Stdout)
		} else if !errors.Is(err, client.ErrNotConnected) {
			return err
		}
	}
	m, _, _, err := f.begin(ctx, nil)
	if err != nil {
		return err
	}
	return console.Top(ctx, p, m, os.Stdin, os.Stdout)
}
