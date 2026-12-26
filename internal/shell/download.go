package shell

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// wget and curl.

// seconds reads a time limit.
func seconds(s string) time.Duration {
	f, _ := strconv.ParseFloat(strings.TrimSuffix(s, "s"), 64)
	return time.Duration(min(max(f, 0), 1e6) * float64(time.Second))
}

// unavailable connects to a web server and returns the error if that fails.
// It gives up after limit, unless that is 0.
func (c *call) unavailable(u *url.URL, ip netip.Addr, port string, limit time.Duration) error {
	if slices.Contains(addressServices, strings.TrimPrefix(u.Hostname(), "www.")) || strings.HasSuffix(u.Hostname(), "httpbin.org") || u.Path == "/cdn-cgi/trace" {
		if _, known := c.ownAddress(); !known { // better no answer than a wrong one
			return c.giveUp(limit)
		}
	}
	if c.isSSH(ip, port) {
		return nil
	}
	return c.connectWithin(ip, port, limit)
}

// isSSH reports whether an address is that of the server's own SSH service.
func (c *call) isSSH(ip netip.Addr, port string) bool {
	return (ip.IsLoopback() || ip == c.Server.Addr().Unmap()) && (port == "22" || port == itoa(int(c.Server.Port())))
}

// moreAddresses are what names resolve to besides the first address.
var moreAddresses = map[string]string{"example.com": "104.20.23.154", "httpbin.org": "3.221.253.123, 54.172.45.38", "google.com": "142.250.185.113, 142.250.185.138, 142.250.185.100",
	"raw.githubusercontent.com": "185.199.109.133, 185.199.110.133, 185.199.111.133", "archive.ubuntu.com": "185.125.190.82, 91.189.91.81", "one.one.one.one": "1.0.0.1", "dns.google": "8.8.4.4"}

func (c *call) addresses(host string, ip netip.Addr) string {
	if more := moreAddresses[strings.ToLower(host)]; more != "" {
		return ip.String() + ", " + more
	}
	return ip.String()
}

const sshNonsense = sshBanner + "\r\nInvalid SSH identification string.\r\n"

func wget(c *call) int {
	options, targets := c.getopt("OPotTUeiwQaABDIXRl", "output-document", "directory-prefix", "output-file", "tries", "timeout", "user-agent", "header", "post-data",
		"connect-timeout", "read-timeout", "input-file", "user", "password", "limit-rate", "wait", "referer", "method", "body-data")
	if has(options, "V", "version") {
		c.printf("GNU Wget 1.21.4 built on linux-gnu.\n\n-cares +digest -gpgme +https +ipv6 +iri +large-file -metalink +nls \n+ntlm +opie +psl +ssl/openssl \n\nCopyright (C) 2015 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later\n<http://www.gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nOriginally written by Hrvoje Niksic <hniksic@xemacs.org>.\nPlease send bug reports and questions to <bug-wget@gnu.org>.\n")
		return 0
	}
	if len(targets) == 0 {
		io.WriteString(c.err, "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n")
		return 1
	}
	log, brief := c.err, c.err
	if has(options, "q", "quiet") {
		log, brief = io.Discard, io.Discard
	} else if has(options, "nv", "no-verbose") || has(options, "n") && has(options, "v") {
		log = io.Discard
	}
	agent := "Wget/1.21.4"
	if has(options, "U", "user-agent") {
		agent = first(options, "U", "user-agent")
	}
	limit := seconds(first(options, "T", "timeout"))
	if v := options["connect-timeout"]; v != "" {
		limit = seconds(v)
	}
	tries, _ := strconv.Atoi(cmpOr(first(options, "t", "tries"), "20"))
	if tries <= 0 {
		tries = 1 << 30
	}
	spider := has(options, "spider")
	now := func() string { return time.Now().UTC().Format("2006-01-02 15:04:05") }
	status, count, bytesTotal := 0, 0, 0
	fail := func(code int) {
		if status == 0 || code < status {
			status = code
		}
	}
	started := time.Now()
	for _, target := range targets[:min(len(targets), 50)] {
		if !c.alive() {
			return 130
		}
		u, _ := parseURL(target)
		if u == nil {
			fmt.Fprintf(brief, "%s: Invalid host name.\n", target)
			fail(1)
			continue
		}
		if u.Path == "" {
			u.Path = "/"
		}
		if before, _, ok := strings.Cut(target, "/"); ok && strings.Contains(before, ":") && !strings.Contains(target, "://") {
			fmt.Fprintf(log, "Prepended http:// to '%s'\n", target)
		}
		q := &webRequest{url: u, agent: agent, headers: c.headerOptions("--header"), method: strings.ToUpper(options["method"]), data: cmpOr(options["post-data"], options["body-data"])}
		if q.data != "" || has(options, "post-data") {
			q.method = cmpOr(q.method, "POST")
			q.headers = append(q.headers, [2]string{"Content-Type", "application/x-www-form-urlencoded"}, [2]string{"Content-Length", itoa(len(q.data))})
		}
		output := first(options, "O", "output-document")
		q.toFile = output != "-"
		if spider {
			q.method = "HEAD"
			fmt.Fprintf(log, "Spider mode enabled. Check if remote file exists.\n")
		}
		if output != "" && output != "-" {
			_ = c.save(output, nil)
		}
		// One round for each address that a redirection leads to.
		var r *response
		for hops := 0; q != nil; hops++ {
			if hops > 20 {
				fmt.Fprintf(brief, "20 redirections exceeded.\n")
				fail(8)
				r = nil
				break
			}
			var code int
			if r, code = c.wgetConnect(q, log, brief, limit, tries, now); r == nil {
				fail(code)
				break
			}
			if has(options, "S", "server-response") {
				fmt.Fprintf(log, "\n  %s\n", strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(r.headers(false), "\r", "")), "\n", "\n  "))
			} else {
				fmt.Fprintf(log, "%d %s\n", r.status, cmpOr(r.reason, statusTexts[r.status]))
			}
			next := r.next(q)
			if next == nil {
				break
			}
			fmt.Fprintf(log, "Location: %s [following]\n", next.url)
			q = next
		}
		if r == nil {
			continue
		}
		if r.status >= 400 {
			fail(8)
			if spider {
				fmt.Fprintf(log, "Remote file does not exist -- broken link!!!\n\n")
				continue
			}
			if log != brief {
				fmt.Fprintf(brief, "%s:\n", q.url)
			}
			text := cmpOr(r.reason, statusTexts[r.status])
			fmt.Fprintf(brief, "%s ERROR %d: %s.\n", now(), r.status, text)
			fmt.Fprintln(log)
			continue
		}
		size := len(r.body)
		human := ""
		if size >= 1024 {
			human = fmt.Sprintf(" (%.0fK)", float64(size)/1024)
			if size < 10*1024 {
				human = fmt.Sprintf(" (%.1fK)", float64(size)/1024)
			}
		}
		kind := strings.Split(r.kind, ";")[0]
		if kind != "" {
			kind = " [" + kind + "]"
		}
		if r.status == 204 {
			fmt.Fprintf(log, "Length: 0%s\n", kind)
		} else if r.chunked {
			fmt.Fprintf(log, "Length: unspecified%s\n", kind)
		} else {
			fmt.Fprintf(log, "Length: %d%s%s\n", size, human, kind)
		}
		if spider {
			fmt.Fprintf(log, "Remote file exists.\n\n")
			continue
		}
		name := output
		if output == "" {
			name = cmpOr(path.Base(strings.TrimSuffix(u.Path, "/")+"/"+path.Base(r.name)), r.name)
			if strings.HasSuffix(u.Path, "/") {
				name = "index.html"
			} else {
				name = path.Base(u.Path)
			}
			if u.RawQuery != "" {
				name += "?" + u.RawQuery
			}
			if dir := first(options, "P", "directory-prefix"); dir != "" {
				name = strings.TrimSuffix(dir, "/") + "/" + name
				c.fs.Mkdir(c.cred(), c.abs(dir), 0o777&^c.umask)
			}
			for i, base := 1, name; i < 100 && !has(options, "N", "c", "nc"); i++ {
				if _, err := c.fs.Stat(c.cred(), c.abs(name), true); err != nil {
					break
				}
				name = base + "." + itoa(i)
			}
		}
		shown, verb := "‘"+name+"’", "saved"
		if output == "-" {
			shown, verb = "‘STDOUT’", "written to stdout"
			c.out.Write(r.body)
		} else if err := c.save(name, r.body); err != nil {
			fmt.Fprintf(brief, "%s: %s\n\nCannot write to ‘%s’ (%s).\n", name, err, name, err)
			fail(3)
			continue
		}
		rate := func(at int) string { return fmt.Sprintf("%d.%02d", 1+(at+size)%8, (at/1024+size)%89) }
		speed := rate(0) + " MB/s"
		took := float64(size) / (float64(2+size%9) * 1024 * 1024)
		in := "0s"
		if took >= 0.001 {
			in = fmt.Sprintf("%.2gs", took)
		}
		fmt.Fprintf(log, "Saving to: %s\n\n", shown)
		if c.tty != nil {
			amount := strings.Trim(cmpOr(human, itoa(size)), " ()")
			if human != "" {
				amount = fmt.Sprintf("%.2fK", float64(size)/1024)
				if size >= 10*1024 {
					amount = fmt.Sprintf("%.2fK", float64(size)/1024)
				}
			}
			if r.chunked {
				fmt.Fprintf(log, "%-20.20s    [ <=>                ] %7s  --.-KB/s    in %-6s\n\n", path.Base(name), amount, in)
			} else {
				fmt.Fprintf(log, "%-20.20s100%%[===================>] %7s  --.-KB/s    in %-6s\n\n", path.Base(name), amount, in)
			}
		} else {
			for at := 0; at < size || at == 0; at += 50 * 1024 {
				blocks := min(50, (size-at)/1024)
				dots := ""
				for i := range 50 {
					if i%10 == 0 {
						dots += " "
					}
					if i < blocks {
						dots += "."
					} else {
						dots += " "
					}
				}
				percent := " "
				if !r.chunked {
					percent = fmt.Sprintf("%3d%% ", min(100, (at+50*1024)*100/max(size, 1)))
				}
				rest := " 0s"
				if at+50*1024 >= size {
					rest = "=" + in
				} else if r.chunked {
					rest = ""
				}
				fmt.Fprintf(log, "%6dK%s%s%sM%s\n", at/1024, dots, percent, rate(at), rest)
			}
			fmt.Fprintln(log)
		}
		length := fmt.Sprintf("%d/%d", size, size)
		if r.chunked {
			length = itoa(size)
		}
		fmt.Fprintf(log, "%s (%s) - %s %s [%s]\n\n", now(), speed, shown, verb, length)
		if log != brief {
			fmt.Fprintf(brief, "%s URL:%s [%s] -> \"%s\" [1]\n", now(), q.url, length, name)
		}
		count++
		bytesTotal += size
	}
	if len(targets) > 1 && count > 0 {
		fmt.Fprintf(log, "FINISHED --%s--\nTotal wall clock time: %.2gs\nDownloaded: %d files, %dK in 0.0%ds (4.31 MB/s)\n", now(), max(time.Since(started).Seconds(), 0.01), count, bytesTotal/1024, 1+count%9)
	}
	return status
}

// wgetConnect sends one request. It returns the exit status if that fails.
func (c *call) wgetConnect(q *webRequest, log, brief io.Writer, limit time.Duration, tries int, now func() string) (*response, int) {
	host := q.url.Hostname()
	_, port := parseURL(q.url.String())
	ip, err := netip.ParseAddr(host)
	named := err != nil
	for try := 1; ; try++ {
		again := ""
		if try > 1 {
			again = fmt.Sprintf("(try:%2d)  ", try)
		}
		fmt.Fprintf(log, "--%s--  %s%s\n", now(), again, q.url)
		where := host + ":" + port
		if named {
			if try == 1 {
				fmt.Fprintf(log, "Resolving %s (%s)... ", host, host)
				var ok bool
				if ip, ok = c.lookupHost(host); !ok {
					fmt.Fprintf(brief, "failed: Name or service not known.\nwget: unable to resolve host address ‘%s’\n", host)
					return nil, 4
				}
				fmt.Fprintf(log, "%s\n", c.addresses(host, ip))
			}
			where = fmt.Sprintf("%s (%s)|%s|:%s", host, host, ip, port)
		}
		fmt.Fprintf(log, "Connecting to %s... ", where)
		err := c.unavailable(q.url, ip, port, limit)
		if err == nil {
			break
		}
		fmt.Fprintf(brief, "failed: %s.\n", err)
		if err != errTimedOut {
			return nil, 4
		}
		if try >= tries || !c.alive() {
			fmt.Fprintf(log, "Giving up.\n\n")
			return nil, 4
		}
		fmt.Fprintf(log, "Retrying.\n\n")
		c.wait(time.Duration(min(try, 10)) * time.Second)
	}
	fmt.Fprintf(log, "connected.\n")
	var r *response
	if c.isSSH(ip, port) {
		r = &response{status: 200, reason: "No headers, assuming HTTP/0.9", chunked: true, body: []byte(sshNonsense)}
	} else {
		r = c.request(q)
	}
	fmt.Fprintf(log, "HTTP request sent, awaiting response... ")
	return r, 0
}

// headerOptions returns the values of an option that may be repeated.
func (c *call) headerOptions(names ...string) (headers [][2]string) {
	for _, v := range c.repeated(names...) {
		if name, value, ok := strings.Cut(v, ":"); ok && value != "" {
			headers = append(headers, [2]string{name, strings.TrimSpace(value)})
		}
	}
	return headers
}

func (c *call) repeated(names ...string) (values []string) {
	for i := 1; i < len(c.args); i++ {
		for _, name := range names {
			if c.args[i] == name && i+1 < len(c.args) {
				values = append(values, c.args[i+1])
				i++
				break
			}
			if len(name) == 2 && len(c.args[i]) > 2 && strings.HasPrefix(c.args[i], name) {
				values = append(values, c.args[i][2:])
			} else if len(name) > 2 && strings.HasPrefix(c.args[i], name+"=") {
				values = append(values, c.args[i][len(name)+1:])
			}
		}
	}
	return values
}

const curlMeter = "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n"

var writeOutPattern = regexp.MustCompile(`%\{([^}]*)\}|%%`)

func curl(c *call) int {
	options, targets := c.getopt("odHAmXxuTeFbcrwECDKPQtUyYz", "output", "data", "data-binary", "data-raw", "data-urlencode", "header", "user-agent", "max-time", "connect-timeout",
		"request", "retry", "retry-delay", "proxy", "user", "form", "cookie", "url", "write-out", "referer", "resolve", "interface", "limit-rate", "output-dir", "cacert", "upload-file", "json", "max-redirs", "form-string")
	if has(options, "V", "version") {
		c.printf("curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3 brotli/1.1.0 zstd/1.5.5 libidn2/2.3.7 libpsl/0.21.2 (+libidn2/2.3.7) libssh/0.10.6/openssl/zlib nghttp2/1.59.0 librtmp/2.3 OpenLDAP/2.6.7\nRelease-Date: 2023-12-06, security patched: 8.5.0-2ubuntu10.6\nProtocols: dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp\nFeatures: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM PSL SPNEGO SSL threadsafe TLS-SRP UnixSockets zstd\n")
		return 0
	}
	if u := options["url"]; u != "" {
		targets = append(targets, u)
	}
	if len(targets) == 0 {
		io.WriteString(c.err, "curl: try 'curl --help' or 'curl --manual' for more information\n")
		return 2
	}
	silent, verbose := has(options, "s", "silent"), has(options, "v", "verbose")
	status := 0
	complain := func(format string, args ...any) {
		if !silent || has(options, "S", "show-error") {
			fmt.Fprintf(c.err, "curl: "+format+"\n", args...)
		}
	}
	agent := "curl/8.5.0"
	if has(options, "A", "user-agent") {
		agent = first(options, "A", "user-agent")
	}
	headers := c.headerOptions("-H", "--header")
	named := func(name string) bool {
		return slices.ContainsFunc(headers, func(h [2]string) bool { return strings.EqualFold(h[0], name) })
	}
	if user := first(options, "u", "user"); user != "" {
		headers = append(headers, [2]string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(user))})
	}
	if v := first(options, "e", "referer"); v != "" {
		headers = append(headers, [2]string{"Referer", v})
	}
	if v := first(options, "b", "cookie"); strings.Contains(v, "=") {
		headers = append(headers, [2]string{"Cookie", v})
	}
	// What to send.
	posting := has(options, "d", "data", "data-binary", "data-raw", "data-urlencode", "F", "form", "form-string", "json")
	var parts []string
	for _, v := range c.repeated("-d", "--data", "--data-binary", "--data-ascii", "--data-urlencode", "--json") {
		if file, ok := strings.CutPrefix(v, "@"); ok {
			var err error
			if file == "-" {
				var b []byte
				b, err = io.ReadAll(io.LimitReader(c.in, maxValue))
				v = string(b)
			} else {
				v, err = c.readFile(file)
			}
			if err != nil {
				fmt.Fprintf(c.err, "curl: Failed to open %s\ncurl: option -d: error encountered when reading a file\ncurl: try 'curl --help' or 'curl --manual' for more information\n", file)
				return 26
			}
			if !has(options, "data-binary") {
				v = strings.NewReplacer("\r", "", "\n", "").Replace(v)
			}
		}
		parts = append(parts, v)
	}
	parts = append(parts, c.repeated("--data-raw")...)
	data := strings.Join(parts, "&")
	query := ""
	if posting && has(options, "G", "get") {
		query, data, posting = data, "", false
	}
	method := cmpOr(first(options, "X", "request"), "GET")
	if posting && !has(options, "X", "request") {
		method = "POST"
	}
	if has(options, "I", "head") && !has(options, "X", "request") {
		method = "HEAD"
	}
	if file := first(options, "T", "upload-file"); file != "" {
		b, err := c.readFile(file)
		if err != nil && file != "-" {
			fmt.Fprintf(c.err, "curl: Can't open '%s'\ncurl: try 'curl --help' or 'curl --manual' for more information\ncurl: (26) Failed to open/read local data from file/application\n", file)
			return 26
		}
		data = b
		if !has(options, "X", "request") {
			method = "PUT"
		}
		headers = append(headers, [2]string{"Content-Length", itoa(len(data))})
	} else if posting {
		headers = append(headers, [2]string{"Content-Length", itoa(len(data))})
		if !named("Content-Type") {
			kind := "application/x-www-form-urlencoded"
			if has(options, "json") {
				kind = "application/json"
			} else if has(options, "F", "form", "form-string") {
				kind = "multipart/form-data; boundary=------------------------" + randomName(22)
			}
			headers = append(headers, [2]string{"Content-Type", kind})
		}
	}
	names, remote := c.repeated("-o", "--output"), has(options, "O", "remote-name", "remote-name-all")
	if len(names) == 0 && first(options, "o", "output") != "" { // -sSo name
		names = []string{first(options, "o", "output")}
	}
	total, connecting := seconds(first(options, "m", "max-time")), seconds(options["connect-timeout"])
	for i, target := range targets[:min(len(targets), 50)] {
		if !c.alive() {
			return 130
		}
		t := &transfer{call: c, start: time.Now(), agent: agent, verbose: verbose, method: method}
		var output string
		if i < len(names) {
			output = names[i]
		}
		fail := func(code int, format string, args ...any) {
			t.exit, t.problem = code, fmt.Sprintf(format, args...)
		}
		done := func() {
			status = t.exit
			if t.exit != 0 {
				complain("(%d) %s", t.exit, t.problem)
			}
			if format := first(options, "w", "write-out"); format != "" {
				c.writeOut(format, t, output)
			}
		}
		u, _ := parseURL(target)
		if strings.HasPrefix(target, "file:") {
			u, _ = url.Parse(target)
		}
		if u == nil {
			fail(3, "URL rejected: Malformed input to a URL function")
			done()
			continue
		}
		if u.Scheme == "file" {
			b, err := c.readFile(u.Path)
			if err != nil {
				fail(37, "Couldn't open file %s", u.Path)
			} else if output != "" {
				c.save(output, []byte(b))
			} else {
				if !silent && !c.toTTY(c.out) {
					t.meter = true
					io.WriteString(c.err, curlMeter)
					t.progress(0, 0, false)
					t.progress(len(b), 0, true)
					io.WriteString(c.err, "\n")
				}
				io.WriteString(c.out, b)
			}
			done()
			continue
		}
		if u.Scheme == "telnet" {
			if status := c.curlTelnet(u.Hostname(), cmpOr(u.Port(), "23"), total); status == 28 {
				fail(28, "Time-out")
			} else if status != 0 {
				fail(status, "Failed to connect to %s port %s after 1 ms: Couldn't connect to server", u.Hostname(), cmpOr(u.Port(), "23"))
			}
			done()
			continue
		}
		if !slices.Contains([]string{"http", "https", "ftp", "tftp"}, u.Scheme) {
			fail(1, "Protocol \"%s\" not supported or disabled in libcurl", u.Scheme)
			done()
			continue
		}
		if u.Path == "" {
			u.Path = "/"
		}
		if query != "" {
			u.RawQuery = strings.Trim(u.RawQuery+"&"+query, "&")
		}
		if output == "" && remote {
			if output = path.Base(u.Path); output == "/" || output == "." {
				complain("Remote file name has no length")
				fail(23, "Failed writing received data to disk/application")
				done()
				continue
			}
		}
		if dir := options["output-dir"]; dir != "" && output != "" {
			output = dir + "/" + output
		}
		t.toFile = output != "" && output != "-"
		t.meter = !silent && (t.toFile || !c.toTTY(c.out))
		if t.meter {
			io.WriteString(c.err, curlMeter)
			t.progress(0, 0, false)
		}
		t.quiet = t.toFile || !c.toTTY(c.out)
		q := &webRequest{url: u, method: method, agent: agent, headers: headers, data: data, toFile: t.toFile}
		var shown []byte
		var r *response
		for q != nil {
			if r = t.connect(q, connecting, total, fail); r == nil {
				break
			}
			t.url, t.response = q.url, r
			body := r.body
			if method == "HEAD" || r.status == 204 {
				body = nil
			}
			if has(options, "i", "include", "I", "head") {
				shown = append(shown, r.headers(t.modern)...)
			}
			next := r.next(q)
			follow := next != nil && has(options, "L", "location")
			if follow && t.redirects >= 50 {
				fail(47, "Maximum (50) redirects followed")
				break
			}
			if !follow {
				if r.status >= 400 && has(options, "f", "fail") {
					if t.meter {
						t.progress(0, 0, true)
						io.WriteString(c.err, "\n")
					}
					fail(22, "The requested URL returned error: %d", r.status)
					if t.verbose {
						t.say("Closing connection")
					}
					break
				}
				shown = append(shown, body...)
				t.size = len(body)
			}
			if t.meter {
				t.progress(len(body), len(data), true)
				io.WriteString(c.err, "\n")
			}
			t.finished(len(body), follow)
			if !follow {
				break
			}
			t.redirects++
			q = next
		}
		if r == nil || t.exit == 22 {
			shown = nil
		}
		if !t.toFile {
			c.out.Write(shown)
		} else if t.exit == 0 {
			if has(options, "create-dirs") {
				c.fs.Mkdir(c.cred(), c.abs(path.Dir(output)), 0o755)
			}
			if err := c.save(output, shown); err != nil {
				fmt.Fprintf(c.err, "Warning: Failed to open the file %s: %s\n", output, err)
				fail(23, "Failure writing output to destination")
			}
		}
		done()
	}
	return status
}

// transfer is one address that curl loads.
type transfer struct {
	*call
	start                               time.Time
	agent, method                       string
	verbose, meter, toFile, quiet       bool
	modern                              bool // HTTP/2
	url                                 *url.URL
	response                            *response
	ip                                  netip.Addr
	port                                string
	local                               int
	size, redirects, connections        int
	resolved, connected, secured, first time.Duration
	exit                                int
	problem                             string
}

func (t *transfer) say(format string, args ...any) {
	fmt.Fprintf(t.err, "* "+format+"\n", args...)
}

// progress writes the line that curl keeps updating.
func (t *transfer) progress(down, up int, again bool) {
	if again {
		io.WriteString(t.err, "\r")
	}
	percent := 0
	if down > 0 {
		percent = 100
	}
	sent := 0
	if up > 0 {
		sent = 100
	}
	speed := func(n int) string {
		v := int(float64(n) / max(time.Since(t.start).Seconds(), 0.001))
		if v >= 100_000 {
			return fmt.Sprintf("%dk", v/1024)
		}
		return itoa(v)
	}
	fmt.Fprintf(t.err, "%3d %5s  %3d %5s  %3d %5s  %5s  %5s --:--:-- --:--:-- --:--:-- %5s", max(percent, sent), kilo(down+up), percent, kilo(down), sent, kilo(up), speed(down), speed(up), speed(down+up))
}

func randomName(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[randomInt(len(letters))]
	}
	return string(b)
}

func kilo(n int) string {
	if n < 100_000 {
		return itoa(n)
	}
	if n < 10_000*1024 {
		return fmt.Sprintf("%dk", n/1024)
	}
	return fmt.Sprintf("%.1fM", float64(n)/1024/1024)
}

// connect sends a request and says so.
func (t *transfer) connect(q *webRequest, connecting, total time.Duration, fail func(int, string, ...any)) *response {
	c := t.call
	host := q.url.Hostname()
	_, port := parseURL(q.url.String())
	begin := time.Now()
	ip, err := netip.ParseAddr(host)
	if err != nil {
		var ok bool
		if ip, ok = c.lookupHost(host); !ok {
			if t.verbose {
				t.say("Could not resolve host: %s", host)
				t.say("Closing connection")
			}
			if t.meter {
				t.progress(0, 0, true)
			}
			fail(6, "Could not resolve host: %s", host)
			return nil
		}
		if t.verbose {
			t.say("Host %s:%s was resolved.", host, port)
			t.say("IPv6: (none)")
			t.say("IPv4: %s", c.addresses(host, ip))
		}
	}
	t.ip, t.port, t.local, t.url = ip, port, 32768+randomInt(28000), q.url
	t.resolved = time.Since(t.start)
	if t.verbose {
		t.say("  Trying %s:%s...", ip, port)
	}
	limit := connecting
	if total > 0 && (limit == 0 || total < limit) {
		limit = total
	}
	if err := c.unavailable(q.url, ip, port, limit); err != nil {
		took := time.Since(begin).Milliseconds()
		var text string
		code := 28
		switch {
		case err != errTimedOut:
			code, text = 7, fmt.Sprintf("Failed to connect to %s port %s after %d ms: Couldn't connect to server", host, port, took)
			if t.verbose {
				source, _ := c.sourceAddress(ip)
				t.say("connect to %s port %s from %s port %d failed: %s", ip, port, source, t.local, err)
			}
		case total > 0 && limit == total:
			text = fmt.Sprintf("Connection timed out after %d milliseconds", took)
		case limit > 0:
			text = fmt.Sprintf("Failed to connect to %s port %s after %d ms: Timeout was reached", host, port, took)
		default:
			text = fmt.Sprintf("Failed to connect to %s port %s after %d ms: Couldn't connect to server", host, port, took)
		}
		if t.verbose {
			t.say("%s", text)
		}
		if t.meter {
			t.progress(0, 0, true)
			io.WriteString(t.err, "\n")
		}
		if t.verbose {
			t.say("Closing connection")
		}
		fail(code, "%s", text)
		return nil
	}
	t.connections++
	t.connected = time.Since(t.start)
	if t.verbose {
		t.say("Connected to %s (%s) port %s", host, ip, port)
	}
	if c.isSSH(ip, port) {
		if t.verbose {
			t.dialog(q, nil)
		}
		if t.meter {
			t.progress(0, 0, true)
			io.WriteString(t.err, "\n")
		}
		if t.verbose {
			t.say("Received HTTP/0.9 when not allowed")
			t.say("Closing connection")
		}
		fail(1, "Received HTTP/0.9 when not allowed")
		return nil
	}
	r := c.request(q)
	t.modern = r.modern && q.url.Scheme == "https"
	t.first = time.Since(t.start)
	if q.url.Scheme == "https" {
		t.secured = (t.connected + t.first) / 2
	}
	if t.verbose {
		if q.url.Scheme == "https" {
			t.handshake(q, host)
		}
		t.dialog(q, r)
	}
	return r
}

// handshake tells how the encryption was set up.
func (t *transfer) handshake(q *webRequest, host string) {
	bytes := func(sign string, n int) {
		if t.quiet {
			fmt.Fprintf(t.err, "%s [%d bytes data]\n", sign, n)
		}
	}
	accepted := "http/1.1"
	if t.modern {
		accepted = "h2"
	}
	year := time.Now().UTC()
	issued := year.Add(-time.Duration(10+int(t.ip.As16()[15])%40) * 24 * time.Hour).Truncate(time.Hour).Add(17*time.Minute + 34*time.Second)
	t.say("ALPN: curl offers h2,http/1.1")
	bytes("}", 5)
	t.say("TLSv1.3 (OUT), TLS handshake, Client hello (1):")
	bytes("}", 512)
	t.say(" CAfile: /etc/ssl/certs/ca-certificates.crt")
	t.say(" CApath: /etc/ssl/certs")
	bytes("{", 5)
	for _, step := range []struct {
		name string
		size int
	}{{"Server hello (2)", 122}, {"Encrypted Extensions (8)", 19}, {"Certificate (11)", 2570 + len(host)*2}, {"CERT verify (15)", 80}, {"Finished (20)", 52}} {
		t.say("TLSv1.3 (IN), TLS handshake, %s:", step.name)
		bytes("{", step.size)
	}
	t.say("TLSv1.3 (OUT), TLS change cipher, Change cipher spec (1):")
	bytes("}", 1)
	t.say("TLSv1.3 (OUT), TLS handshake, Finished (20):")
	bytes("}", 52)
	t.say("SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519 / id-ecPublicKey")
	t.say("ALPN: server accepted %s", accepted)
	t.say("Server certificate:")
	t.say(" subject: CN=%s", host)
	t.say(" start date: %s", issued.Format("Jan _2 15:04:05 2006 GMT"))
	t.say(" expire date: %s", issued.Add(90*24*time.Hour-time.Second).Format("Jan _2 15:04:05 2006 GMT"))
	t.say(" subjectAltName: host \"%s\" matched cert's \"%s\"", host, host)
	t.say(" issuer: C=US; O=Let's Encrypt; CN=E7")
	t.say(" SSL certificate verify ok.")
	t.say("  Certificate level 0: Public key type EC/prime256v1 (256/128 Bits/secBits), signed using ecdsa-with-SHA384")
	t.say("  Certificate level 1: Public key type EC/secp384r1 (384/192 Bits/secBits), signed using sha256WithRSAEncryption")
	t.say("  Certificate level 2: Public key type RSA (4096/152 Bits/secBits), signed using sha256WithRSAEncryption")
	if !t.modern {
		t.say("using HTTP/1.x")
		bytes("}", 5)
		return
	}
	bytes("}", 5)
	t.say("using HTTP/2")
	t.say("[HTTP/2] [1] OPENED stream for %s", q.url)
	for _, h := range append([][2]string{{":method", cmpOr(q.method, "GET")}, {":scheme", "https"}, {":authority", q.url.Host}, {":path", q.url.RequestURI()}}, t.lines(q)...) {
		t.say("[HTTP/2] [1] [%s: %s]", strings.ToLower(h[0]), h[1])
	}
	bytes("}", 5)
}

// lines are the headers that curl sends besides Host.
func (t *transfer) lines(q *webRequest) [][2]string {
	var out [][2]string
	has := func(name string) bool {
		return slices.ContainsFunc(q.headers, func(h [2]string) bool { return strings.EqualFold(h[0], name) })
	}
	for _, h := range q.headers {
		if h[0] == "Authorization" {
			out = append(out, h)
		}
	}
	if q.agent != "" && !has("User-Agent") {
		out = append(out, [2]string{"User-Agent", q.agent})
	}
	if !has("Accept") {
		out = append(out, [2]string{"Accept", "*/*"})
	}
	for _, h := range q.headers {
		if h[0] != "Authorization" {
			out = append(out, h)
		}
	}
	return out
}

// dialog shows the request and the headers of the answer.
func (t *transfer) dialog(q *webRequest, r *response) {
	version := "HTTP/1.1"
	if t.modern {
		version = "HTTP/2"
	}
	fmt.Fprintf(t.err, "> %s %s %s\n> Host: %s\n", cmpOr(q.method, "GET"), q.url.RequestURI(), version, q.url.Host)
	for _, h := range t.lines(q) {
		fmt.Fprintf(t.err, "> %s: %s\n", h[0], h[1])
	}
	io.WriteString(t.err, "> \n")
	if len(q.data) > 0 && t.quiet {
		fmt.Fprintf(t.err, "} [%d bytes data]\n", len(q.data))
	}
	if r == nil {
		return
	}
	if t.secured > 0 {
		for _, size := range []int{5, 230, 230, 0, 5} {
			if size == 230 {
				t.say("TLSv1.3 (IN), TLS handshake, Newsession Ticket (4):")
			}
			if size == 0 {
				t.say("old SSL session ID is stale, removing")
			} else if t.quiet {
				fmt.Fprintf(t.err, "{ [%d bytes data]\n", size)
			}
		}
	}
	for line := range strings.Lines(r.headers(t.modern)) {
		fmt.Fprintf(t.err, "< %s\n", strings.TrimRight(line, "\r\n"))
	}
}

func (t *transfer) finished(size int, ignored bool) {
	if !t.verbose {
		return
	}
	if ignored && size > 0 {
		t.say("Ignoring the response-body")
	}
	if size > 0 && t.quiet {
		fmt.Fprintf(t.err, "{ [%d bytes data]\n", size)
	}
	t.say("Connection #%d to host %s left intact", t.connections-1, t.url.Hostname())
	if next := t.response.location; ignored {
		t.say("Issue another request to this URL: '%s'", next)
	}
}

// writeOut is curl's option -w.
func (c *call) writeOut(format string, t *transfer, output string) {
	if file, ok := strings.CutPrefix(format, "@"); ok {
		b, _ := c.readFile(file)
		format = b
	}
	since := func(d time.Duration) string { return fmt.Sprintf("%.6f", d.Seconds()) }
	r := t.response
	if r == nil {
		r = &response{}
	}
	took := time.Since(t.start)
	values := map[string]any{"http_code": r.status, "size_download": t.size, "size_upload": 0, "size_header": len(r.headers(t.modern)), "num_redirects": t.redirects, "num_connects": t.connections,
		"content_type": r.kind, "remote_ip": "", "remote_port": 0, "local_ip": "", "local_port": 0, "url_effective": "", "url": "", "scheme": "", "http_version": "0", "method": t.method, "errormsg": nil,
		"filename_effective": output, "exitcode": t.exit, "ssl_verify_result": 0, "redirect_url": nil, "http_connect": 0, "urlnum": 0, "num_headers": strings.Count(r.headers(t.modern), "\n") - 2}
	if t.url != nil {
		values["url_effective"], values["url"], values["scheme"] = t.url.String(), t.url.String(), strings.ToUpper(t.url.Scheme)
	}
	if t.response == nil {
		values["size_header"], values["num_headers"] = 0, 0
	} else {
		source, _ := c.sourceAddress(t.ip)
		port, _ := strconv.Atoi(t.port)
		values["remote_ip"], values["remote_port"], values["local_ip"], values["local_port"] = t.ip.String(), port, source, t.local
		values["http_version"] = "1.1"
		if t.modern {
			values["http_version"] = "2"
		}
		if next := r.next(&webRequest{url: t.url}); next != nil {
			values["redirect_url"] = next.url.String()
		}
	}
	if t.exit != 0 {
		values["errormsg"] = t.problem
	}
	values["response_code"] = values["http_code"]
	times := map[string]string{"time_namelookup": since(t.resolved), "time_connect": since(t.connected), "time_appconnect": since(t.secured), "time_pretransfer": since(max(t.connected, t.secured)),
		"time_starttransfer": since(t.first), "time_redirect": since(0), "time_total": since(took)}
	for name, v := range times {
		values[name] = json.Number(v)
	}
	values["speed_download"], values["speed_upload"] = int(float64(t.size)/max(took.Seconds(), 0.001)), 0
	text := writeOutPattern.ReplaceAllStringFunc(format, func(s string) string {
		if s == "%%" {
			return "%"
		}
		name := s[2 : len(s)-1]
		switch name {
		case "http_code", "response_code", "http_connect":
			return fmt.Sprintf("%03d", values[name])
		case "json":
			b, _ := json.Marshal(values)
			return string(b)
		case "stdout", "stderr", "certs", "ftp_entry_path", "proxy_ssl_verify_result", "onerror", "referer":
			return ""
		}
		v, ok := values[name]
		if !ok {
			fmt.Fprintf(c.err, "curl: unknown --write-out variable: '%s'\n", name)
			return ""
		}
		if v == nil {
			return ""
		}
		return fmt.Sprint(v)
	})
	text = strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t").Replace(text)
	io.WriteString(c.out, text)
}
