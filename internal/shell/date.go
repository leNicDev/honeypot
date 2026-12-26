package shell

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

func date(c *call) int {
	opts, args, ok := c.options("uRd:s:I::r:f:", "utc=u universal=u date=d set=s rfc-email=R iso-8601=I reference=r file=f")
	if !ok {
		return 1
	}
	now := time.Now().UTC()
	if opts.has('d') {
		at, ok := parseDate(opts['d'], now)
		if !ok {
			return c.fail("invalid date ‘%s’", opts['d'])
		}
		now = at.UTC()
	}
	if opts.has('r') {
		info, err := c.fs.Stat(c.cred(), c.abs(opts['r']), true)
		if err != nil {
			return c.fail("%s: %s", opts['r'], err)
		}
		now = info.ModTime.UTC()
	}
	status := 0
	if opts.has('s') {
		at, ok := parseDate(opts['s'], now)
		if !ok {
			return c.fail("invalid date ‘%s’", opts['s'])
		}
		now = at.UTC()
		if c.user.UID != 0 {
			status = c.fail("cannot set date: %s", vfs.ErrNotOwner)
		}
	}
	format := "%a %b %e %H:%M:%S %Z %Y"
	switch {
	case len(args) > 1:
		return c.fail("extra operand ‘%s’\nTry 'date --help' for more information.", args[1])
	case len(args) == 1 && strings.HasPrefix(args[0], "+"):
		format = args[0][1:]
	case len(args) == 1:
		return c.fail("invalid date ‘%s’", args[0])
	case opts.has('R'):
		format = "%a, %d %b %Y %H:%M:%S %z"
	case opts.has('I'):
		format = map[string]string{"hours": "%FT%H%:z", "minutes": "%FT%H:%M%:z", "seconds": "%FT%T%:z", "ns": "%FT%T,%N%:z"}[opts['I']]
		format = cmpOr(format, "%F")
	}
	c.printf("%s\n", strftime(format, now))
	return status
}

var (
	relativeTime = regexp.MustCompile(`^([+-]?\s*\d+|next|last|this|a|an)?\s*(sec|second|min|minute|hour|day|week|fortnight|month|year)s?\b(\s*ago)?`)
	weekdays     = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}
)

// parseDate understands the usual ways to give a date to "date -d".
func parseDate(text string, now time.Time) (time.Time, bool) {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "@") {
		f, err := strconv.ParseFloat(text[1:], 64)
		return time.Unix(int64(f), int64((f-float64(int64(f)))*1e9)), err == nil
	}
	t := now
	midnight := func(t time.Time) time.Time {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	if text == "" {
		return midnight(t), true
	}
	for text != "" {
		found := false
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05 -0700", "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02", "2006/01/02", "01/02/2006", "20060102", "Mon Jan _2 15:04:05 UTC 2006", "Mon Jan _2 15:04:05 2006",
			"Mon, 02 Jan 2006 15:04:05 -0700", "Mon, 02 Jan 2006 15:04:05 MST", "02 Jan 2006 15:04:05", "Jan 2 2006", "Jan 2, 2006", "2 Jan 2006", "15:04:05", "15:04"} {
			for end := len(text); end >= len(layout)-4 && end > 0; end-- {
				if end < len(text) && text[end] != ' ' {
					continue
				}
				at, err := time.Parse(layout, text[:end])
				if err != nil {
					continue
				}
				if layout == "15:04:05" || layout == "15:04" {
					at = midnight(t).Add(at.Sub(midnight(at)))
				}
				t, text, found = at, strings.TrimSpace(text[end:]), true
				break
			}
			if found {
				break
			}
		}
		if found {
			continue
		}
		lower := strings.ToLower(text)
		word, rest, _ := strings.Cut(lower, " ")
		switch word {
		case "now", "utc", "ago", "gmt":
			text = rest
			continue
		case "today":
			text = rest
			continue
		case "midnight":
			t, text = midnight(t), rest
			continue
		case "noon":
			t, text = midnight(t).Add(12*time.Hour), rest
			continue
		case "yesterday":
			t, text = t.AddDate(0, 0, -1), rest
			continue
		case "tomorrow":
			t, text = t.AddDate(0, 0, 1), rest
			continue
		}
		if m := relativeTime.FindStringSubmatch(lower); m != nil {
			n := 1
			switch m[1] {
			case "last":
				n = -1
			case "this":
				n = 0
			case "", "next", "a", "an":
			default:
				n, _ = strconv.Atoi(strings.ReplaceAll(strings.TrimPrefix(m[1], "+"), " ", ""))
			}
			if m[3] != "" {
				n = -n
			}
			if n > 1e7 || n < -1e7 {
				return t, false
			}
			switch m[2] {
			case "sec", "second":
				t = t.Add(time.Duration(n) * time.Second)
			case "min", "minute":
				t = t.Add(time.Duration(n) * time.Minute)
			case "hour":
				t = t.Add(time.Duration(n) * time.Hour)
			case "day":
				t = t.AddDate(0, 0, n)
			case "week":
				t = t.AddDate(0, 0, 7*n)
			case "fortnight":
				t = t.AddDate(0, 0, 14*n)
			case "month":
				t = t.AddDate(0, n, 0)
			case "year":
				t = t.AddDate(n, 0, 0)
			}
			text = strings.TrimSpace(text[len(m[0]):])
			continue
		}
		next := strings.HasPrefix(lower, "next ")
		name := strings.TrimPrefix(strings.TrimPrefix(lower, "next "), "last ")
		matched := false
		for day, short := range weekdays {
			if !strings.HasPrefix(name, short) {
				continue
			}
			days := (day - int(t.Weekday()) + 7) % 7
			if strings.HasPrefix(lower, "last ") {
				days -= 7
			} else if next && days == 0 {
				days = 7
			}
			t, matched = midnight(t).AddDate(0, 0, days), true
			_, text, _ = strings.Cut(name, " ")
		}
		if !matched {
			return t, false
		}
	}
	return t, true
}
