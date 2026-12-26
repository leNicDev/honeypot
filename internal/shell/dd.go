package shell

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// ddNumber understands 5, 2k, 1kB, 3x4 and, for a number of bytes, 5B.
func ddNumber(s string) (n int64, bytes, ok bool) {
	n = 1
	for part := range strings.SplitSeq(s, "x") {
		digits := strings.TrimLeft(part, "0123456789")
		value, err := strconv.ParseInt(part[:len(part)-len(digits)], 10, 64)
		if err != nil {
			return 0, false, false
		}
		factor := int64(1)
		switch digits {
		case "":
		case "B":
			bytes = true
		case "c":
		case "w":
			factor = 2
		case "b":
			factor = 512
		default:
			power := strings.IndexByte("KMGTP", digits[0]&^0x20) + 1
			unit := int64(1024)
			if digits[1:] == "B" {
				unit = 1000
			}
			if power == 0 || digits[1:] != "" && digits[1:] != "B" && digits[1:] != "iB" {
				return 0, false, false
			}
			for range power {
				factor *= unit
			}
		}
		if value != 0 && n > (1<<62)/value/factor {
			return 1 << 62, bytes, true
		}
		n *= value * factor
	}
	return n, bytes, true
}

var (
	ddConversions = strings.Fields("ascii ebcdic ibm block unblock lcase ucase sparse swab sync excl nocreat notrunc noerror fdatasync fsync")
	ddFlags       = strings.Fields("append direct directory dsync sync fullblock nonblock noatime nocache noctty nofollow count_bytes skip_bytes seek_bytes")
)

func dd(c *call) int {
	const help = "\nTry 'dd --help' for more information."
	ibs, obs, count, skip, seek := int64(512), int64(512), int64(-1), int64(0), int64(0)
	var input, output, status string
	var whole, countBytes, skipBytes, seekBytes bool
	conversions, inFlags, outFlags := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, arg := range c.args[1:] {
		key, value, found := strings.Cut(arg, "=")
		if arg == "--" {
			continue
		}
		set := func(to map[string]bool, known []string, what string) int {
			for name := range strings.SplitSeq(value, ",") {
				if !slices.Contains(known, name) {
					return c.fail("invalid %s: ‘%s’%s", what, name, help)
				}
				to[name] = true
			}
			return 0
		}
		number := func(to *int64, inBytes *bool, least int64) int {
			n, isBytes, ok := ddNumber(value)
			if !ok || n < least {
				return c.fail("invalid number: ‘%s’", value)
			}
			if *to = n; inBytes != nil {
				*inBytes = *inBytes || isBytes
			}
			return 0
		}
		failed := 0
		switch key {
		case "if":
			input = value
		case "of":
			output = value
		case "bs":
			failed = number(&ibs, nil, 1)
			obs, whole = ibs, true
		case "ibs":
			failed = number(&ibs, nil, 1)
		case "obs":
			failed = number(&obs, nil, 1)
		case "cbs":
			var ignored int64
			failed = number(&ignored, nil, 1)
		case "count":
			failed = number(&count, &countBytes, 0)
		case "skip", "iseek":
			failed = number(&skip, &skipBytes, 0)
		case "seek", "oseek":
			failed = number(&seek, &seekBytes, 0)
		case "conv":
			failed = set(conversions, ddConversions, "conversion")
		case "iflag":
			failed = set(inFlags, ddFlags, "input flag")
		case "oflag":
			failed = set(outFlags, ddFlags, "output flag")
		case "status":
			if status = value; !slices.Contains([]string{"none", "noxfer", "progress"}, value) {
				return c.fail("invalid status level: ‘%s’%s", value, help)
			}
		default:
			found = false
		}
		if !found {
			return c.fail("unrecognized operand ‘%s’%s", arg, help)
		}
		if failed != 0 {
			return failed
		}
	}
	if ibs > 1<<33 || obs > 1<<33 {
		return c.fail("memory exhausted by input buffer of size %d bytes (%s)", ibs, humanUnits(float64(ibs), 1024))
	}
	countBytes, skipBytes, seekBytes = countBytes || inFlags["count_bytes"], skipBytes || inFlags["skip_bytes"], seekBytes || outFlags["seek_bytes"]
	in, out := c.in, io.Writer(c.out)
	if input != "" {
		r, err := c.open(input)
		if err != nil {
			return c.fail("failed to open '%s': %s", input, err)
		}
		in = r
	}
	if !skipBytes {
		skip = saturated(skip, ibs)
	}
	if !seekBytes {
		seek = saturated(seek, obs)
	}
	if output != "" {
		info, err := c.fs.Stat(c.cred(), c.abs(output), true)
		switch {
		case err == nil && conversions["excl"]:
			return c.fail("failed to open '%s': File exists", output)
		case err != nil && conversions["nocreat"]:
			return c.fail("failed to open '%s': %s", output, err)
		}
		// Everything but an overwritten regular file is written as it comes.
		w, err := c.create(output, true)
		if err != nil {
			return c.fail("failed to open '%s': %s", output, err)
		}
		out = w
		if _, isFile := w.(*fileWriter); isFile && (info.Kind == vfs.File && info.Mount.Kind < vfs.Proc) {
			if !conversions["notrunc"] {
				if err := c.fs.Truncate(c.cred(), c.abs(output), seek); err != nil {
					if err == vfs.ErrInvalid {
						return c.fail("failed to truncate to %d bytes in output file '%s': %s", seek, output, err)
					}
					return c.fail("failed to open '%s': %s", output, err)
				}
			}
			if !outFlags["append"] {
				out = &openFile{fs: c.fs, cred: c.cred(), path: c.abs(output), pos: seek}
			}
		}
	}

	start := time.Now()
	name := cmpOr(input, "standard input")
	if skip > 0 {
		skipped, err := io.CopyN(io.Discard, in, min(skip, diskTotal*1024))
		if err != nil && skipped < skip {
			if status == "" {
				c.printfErr("dd: %s: cannot skip to specified offset\n", quote(name))
			}
			in = nullDevice{}
		}
	}
	limit := int64(1) << 62
	switch {
	case count >= 0 && countBytes:
		limit = count
	case count >= 0:
		limit = saturated(count, ibs)
	}

	var fullIn, partIn, fullOut, partOut, total int64
	var failure error
	report := func() {
		took := max(time.Since(start).Seconds(), 0.00002+float64(randomInt(20000))*1e-9)
		plural := "bytes"
		if total == 1 {
			plural = "byte"
		}
		sizes := fmt.Sprintf("%d %s", total, plural)
		if total >= 1000 {
			sizes += " (" + humanUnits(float64(total), 1000)
			if total >= 1024 {
				sizes += ", " + humanUnits(float64(total), 1024)
			}
			sizes += ")"
		}
		c.printfErr("%s copied, %.6g s, %s/s", sizes, took, humanUnits(float64(total)/took, 1000))
	}
	progress := start
	tick := func() {
		if status == "progress" && time.Since(progress) >= time.Second {
			progress = time.Now()
			c.printfErr("\r")
			report()
		}
	}
	changes := conversions["lcase"] || conversions["ucase"] || conversions["swab"]
	_, zero := in.(zeros)
	file, isFile := out.(*openFile)
	appended, isAppended := out.(*fileWriter)
	null := isAppended && appended.path == "/dev/null"
	if zero && !changes && (null || isFile || isAppended && outFlags["append"]) {
		// Only the size is recorded, but it takes as long as with a disk.
		for total < limit && c.alive() {
			n := min(limit-total, max(ibs, 64<<20))
			speed := 1.1e9
			if null {
				speed = 11e9
			} else if ibs < 4096 {
				speed = 1.4e6 * float64(ibs)
			}
			if !null {
				path, at := "", int64(-1)
				if isFile {
					path, at = file.path, file.pos
				} else {
					path = appended.path
				}
				before := c.sizeOf(path)
				if failure = c.writeZeros(path, at, n); failure != nil {
					total += max(0, c.sizeOf(path)-before)
					break
				}
				if isFile {
					file.pos += n
				}
			}
			total += n
			c.wait(min(time.Duration(float64(n)/speed*float64(time.Second)), time.Minute))
			tick()
		}
		fullIn, partIn = total/ibs, int64(boolInt(total%ibs > 0))
		fullOut, partOut = total/obs, int64(boolInt(total%obs > 0))
	} else {
		chunk := make([]byte, min(ibs, 256<<10))
		write := func(b []byte) {
			n, err := out.Write(b)
			total, failure = total+int64(n), err
		}
		for done := int64(0); done < limit && failure == nil && c.alive(); tick() {
			// One block. Pipes give what they have.
			want, got := min(ibs, limit-done), int64(0)
			var err error
			for got < want && err == nil && failure == nil {
				var n int
				piece := chunk[:min(int64(len(chunk)), want-got)]
				n, err = in.Read(piece)
				data := piece[:n]
				switch {
				case conversions["ucase"]:
					data = bytes.ToUpper(data)
				case conversions["lcase"]:
					data = bytes.ToLower(data)
				case conversions["swab"]:
					for i := 0; i+1 < n; i += 2 {
						data[i], data[i+1] = data[i+1], data[i]
					}
				}
				if got += int64(n); n > 0 {
					write(data)
				}
				if n < len(piece) && !inFlags["fullblock"] && !regular(in) {
					break
				}
			}
			if c.fromTTY(in) {
				c.work.resume()
			}
			if got == 0 {
				break
			}
			if done += got; got == ibs {
				fullIn++
				continue
			}
			if partIn++; conversions["sync"] && failure == nil {
				write(make([]byte, min(ibs-got, 1<<20)))
			}
		}
		if fullOut, partOut = fullIn, partIn; conversions["sync"] {
			fullOut, partOut = fullIn+partIn, 0
		}
		if !whole {
			fullOut, partOut = total/obs, int64(boolInt(total%obs > 0))
		}
	}
	if failure == io.ErrClosedPipe {
		return 141
	}
	if status == "progress" && progress != start {
		c.printfErr("\n")
	}
	if failure == vfs.ErrNoSpace {
		if isFile || isAppended {
			path := ""
			if isFile {
				path = file.path
			} else {
				path = appended.path
			}
			total = max(total, c.sizeOf(path)-seek)
		}
		fullIn, partIn, fullOut, partOut = total/ibs+1, 0, total/obs, 0
	}
	if failure != nil {
		c.fail("error writing '%s': %s", cmpOr(output, "standard output"), failure)
	}
	if status != "none" {
		c.printfErr("%d+%d records in\n%d+%d records out\n", fullIn, partIn, fullOut, partOut)
		if status != "noxfer" {
			report()
			c.printfErr("\n")
		}
	}
	return boolStatus(failure == nil)
}

func saturated(n, factor int64) int64 {
	if factor > 0 && n > (1<<62)/factor {
		return 1 << 62
	}
	return n * factor
}

// regular reports whether reading less than asked for means the end.
func regular(r io.Reader) bool {
	switch r.(type) {
	case *inputFile, *openFile, random, zeros:
		return true
	}
	return false
}

func (c *call) sizeOf(file string) int64 {
	info, err := c.fs.Stat(c.cred(), file, true)
	if err != nil {
		return 0
	}
	return info.Size
}

// writeZeros records zeros at a position of a file, or at its end.
func (c *call) writeZeros(file string, at, n int64) error {
	info, err := c.fs.Stat(c.cred(), file, true)
	if err != nil {
		return err
	}
	if at < 0 || at == info.Size {
		return c.fs.Append(c.cred(), file, nil, n)
	}
	if at > info.Size {
		if err := c.fs.Truncate(c.cred(), file, at); err != nil {
			return err
		}
		return c.fs.Append(c.cred(), file, nil, n)
	}
	// Over something that is there already.
	inside := min(n, info.Size-at)
	switch {
	case at == 0 && inside == info.Size:
		if err := c.fs.Truncate(c.cred(), file, 0); err != nil {
			return err
		}
		return c.fs.Append(c.cred(), file, nil, n)
	case inside <= 16<<20:
		if err := c.fs.WriteAt(c.cred(), file, make([]byte, inside), at); err != nil {
			return err
		}
	}
	if n > inside {
		return c.fs.Append(c.cred(), file, nil, n-inside)
	}
	return nil
}

// humanUnits prints 1.5 kB, or 1.5 KiB for units of 1024.
func humanUnits(v, base float64) string {
	units := []string{"B", "kB", "MB", "GB", "TB", "PB", "EB"}
	if base == 1024 {
		units = []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	}
	unit := 0
	for v >= base && unit < len(units)-1 {
		v /= base
		unit++
	}
	if v < 9.95 && unit > 0 {
		return fmt.Sprintf("%.1f %s", v, units[unit])
	}
	return fmt.Sprintf("%.0f %s", v, units[unit])
}
