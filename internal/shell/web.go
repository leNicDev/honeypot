package shell

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Downloads are made up: nothing here opens a connection. What a server
// answers depends on the address alone, so that asking twice gives the same.

// webRequest is what a client sends to a web server.
type webRequest struct {
	url     *url.URL
	method  string // GET if empty
	agent   string
	client  string      // the program, if agent does not tell
	headers [][2]string // more headers
	data    string
	// toFile tells whether the client saves what it gets; scripts are usually
	// piped into a shell instead.
	toFile bool
}

// response is what a web server answers.
type response struct {
	status   int
	reason   string // instead of the usual text
	body     []byte
	kind     string // Content-Type
	name     string // to save it under
	date     time.Time
	location string
	server   string
	extra    [][2]string // more headers
	version  string      // instead of HTTP/1.1
	empty    bool        // whether the server hung up without an answer
	exact    [][2]string // all headers, if they are known exactly
	chunked  bool        // whether the length is not announced
	head     bool        // whether only the headers were asked for
	modern   bool        // whether the server talks HTTP/2
}

var statusTexts = map[int]string{200: "OK", 201: "Created", 202: "Accepted", 204: "No Content", 206: "Partial Content", 301: "Moved Permanently", 302: "Found", 303: "See Other",
	304: "Not Modified", 307: "Temporary Redirect", 308: "Permanent Redirect", 400: "Bad Request", 401: "Unauthorized", 402: "Payment Required", 403: "Forbidden", 404: "Not Found",
	405: "Method Not Allowed", 406: "Not Acceptable", 408: "Request Timeout", 409: "Conflict", 410: "Gone", 418: "I'm a teapot", 422: "Unprocessable Entity", 429: "Too Many Requests",
	500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout"}

const webDate = "Mon, 02 Jan 2006 15:04:05 GMT"

// headers returns the status line and the headers, in HTTP/2's spelling if the
// client and the server speak it.
func (r *response) headers(modern bool) string {
	now := time.Now().UTC().Format(webDate)
	var fields [][2]string
	add := func(name, value string) {
		if value != "" {
			fields = append(fields, [2]string{name, value})
		}
	}
	length := itoa(len(r.body))
	if r.chunked || r.status == 204 {
		length = ""
	}
	if r.exact != nil {
		for _, f := range r.exact {
			switch f[1] {
			case "%date":
				f[1] = now
			case "%length":
				f[1] = itoa(len(r.body))
			case "%type":
				f[1] = r.kind
			}
			add(f[0], f[1])
		}
	} else if strings.HasPrefix(r.server, "nginx") {
		add("Server", r.server)
		add("Date", now)
		add("Content-Type", r.kind)
		add("Content-Length", length)
		if r.status == 200 && !r.chunked {
			add("Last-Modified", r.date.Format(webDate))
		}
		if !modern {
			add("Connection", "keep-alive")
		}
		add("Location", r.location)
		if r.status == 200 && !r.chunked {
			add("ETag", fmt.Sprintf("\"%x-%x\"", r.date.Unix(), len(r.body)))
			add("Accept-Ranges", "bytes")
		}
	} else {
		add("Date", now)
		add("Content-Type", r.kind)
		add("Content-Length", length)
		if !modern {
			if r.chunked && !r.head {
				add("Transfer-Encoding", "chunked")
			}
			add("Connection", "keep-alive")
		}
		add("Location", r.location)
		add("Server", r.server)
	}
	fields = append(fields, r.extra...)
	var out strings.Builder
	if modern {
		fmt.Fprintf(&out, "HTTP/2 %d \r\n", r.status)
	} else {
		fmt.Fprintf(&out, "%s %d %s\r\n", cmpOr(r.version, "HTTP/1.1"), r.status, cmpOr(r.reason, statusTexts[r.status]))
	}
	for _, f := range fields {
		if modern {
			f[0] = strings.ToLower(f[0])
		}
		fmt.Fprintf(&out, "%s: %s\r\n", f[0], f[1])
	}
	return out.String() + "\r\n"
}

// raw is the answer as it goes over the wire.
func (r *response) raw(method string) []byte {
	out := []byte(r.headers(false))
	switch {
	case method == "HEAD" || r.status == 204:
	case r.chunked:
		if len(r.body) > 0 {
			out = fmt.Appendf(out, "%x\r\n%s\r\n", len(r.body), r.body)
		}
		out = append(out, "0\r\n\r\n"...)
	default:
		out = append(out, r.body...)
	}
	return out
}

const nginxPlain = "nginx/1.24.0 (Ubuntu)"

// errorPage fills in the page that nginx shows for a status.
func (r *response) errorPage(status int, server string) {
	title := fmt.Sprintf("%d %s", status, statusTexts[status])
	r.status, r.kind, r.server = status, "text/html", server
	r.body = fmt.Appendf(nil, "<html>\r\n<head><title>%s</title></head>\r\n<body>\r\n<center><h1>%s</h1></center>\r\n<hr><center>%s</center>\r\n</body>\r\n</html>\r\n", title, title, server)
}

// fetch makes up what a web server returns.
func (c *call) fetch(u *url.URL, toFile bool) *response {
	return c.request(&webRequest{url: u, toFile: toFile, agent: "Wget/1.21.4"})
}

// browse is like request but goes where redirections lead. It returns the last address.
func (c *call) browse(q *webRequest) (*response, *url.URL) {
	for range 10 {
		r := c.request(q)
		next := r.next(q)
		if next == nil {
			return r, q.url
		}
		q = next
	}
	return c.request(q), q.url
}

// next returns the request that a redirection asks for, or nil.
func (r *response) next(q *webRequest) *webRequest {
	if r.location == "" || r.status < 300 || r.status > 399 {
		return nil
	}
	u, err := q.url.Parse(r.location)
	if err != nil {
		return nil
	}
	next := *q
	next.url = u
	if r.status <= 303 && next.method == "POST" {
		next.method, next.data = "", ""
	}
	return &next
}

func (c *call) request(q *webRequest) *response {
	u := q.url
	if c.Downloaded != nil {
		c.Downloaded(u.String())
	}
	if r := c.requestLocal(q); r != nil {
		return r
	}
	key := c.Host.keyed("web " + u.String())
	random := rand.New(rand.NewChaCha8(key))
	name := path.Base(u.Path)
	if name == "/" || name == "." || strings.HasSuffix(u.Path, "/") {
		name = ""
	}
	r := &response{status: 200, server: nginxPlain, name: name, head: q.method == "HEAD", date: c.Host.install.Add(time.Duration(random.IntN(80*24)) * time.Hour).UTC()}
	if r.name == "" {
		r.name = "index.html"
	}
	defer func() {
		// A few megabytes per second.
		c.wait(c.Host.latency(netip.AddrFrom4([4]byte(key[:4]))) + time.Duration(len(r.body))*200*time.Nanosecond)
	}()
	if c.ownAddressPage(q, r) || c.knownSite(q, r, random) {
		return r
	}
	if lower := strings.ToLower(name); lower == "robots.txt" || lower == "favicon.ico" || strings.HasPrefix(u.Path, "/.well-known/") {
		r.errorPage(404, nginxPlain)
	} else if q.method != "" && q.method != "GET" && q.method != "HEAD" {
		r.kind, r.chunked = "text/html; charset=UTF-8", true
	} else {
		r.madeUp(name, u, q.toFile, random)
	}
	return r
}

// ownAddressPage answers for the services that tell a client its own address.
func (c *call) ownAddressPage(q *webRequest, r *response) bool {
	u := q.url
	if !slices.Contains(addressServices, strings.TrimPrefix(u.Hostname(), "www.")) {
		return false
	}
	ip, _ := c.ownAddress()
	text := ip.String()
	r.kind, r.server, r.extra = "text/plain; charset=utf-8", "", [][2]string{{"Access-Control-Allow-Origin", "*"}}
	switch u.Hostname() {
	case "ipinfo.io", "ipapi.co", "ip-api.com":
		switch {
		case strings.HasSuffix(u.Path, "/ip"):
		case u.Hostname() == "ip-api.com" && strings.HasPrefix(u.Path, "/line"):
			text = "success\n" + text + "\n"
		case u.Hostname() == "ip-api.com":
			r.kind, text = "application/json; charset=utf-8", `{"status":"success","query":"`+text+`"}`
		default:
			r.kind, text = "application/json; charset=utf-8", "{\n  \"ip\": \""+text+"\"\n}\n"
		}
	case "icanhazip.com", "ipv4.icanhazip.com", "checkip.amazonaws.com", "ifconfig.co", "ip.sb", "api.ip.sb", "ip.me", "ifconfig.io", "wtfismyip.com":
		text += "\n"
	}
	if u.Hostname() == "api.ipify.org" && u.Query().Get("format") == "json" {
		r.kind, text = "application/json", `{"ip":"`+text+`"}`
	}
	r.body = []byte(text)
	return true
}

// popularSites are pages that everybody knows, so that their answers can be
// checked: the server they name, the title of the front page and whether they
// live below www.
var popularSites = map[string]struct {
	server, title string
	www           bool
}{
	"youtube.com": {"ESF", "YouTube", true}, "facebook.com": {"proxygen-bolt", "Facebook", true}, "microsoft.com": {"AkamaiNetStorage", "Microsoft – AI, Cloud, Productivity, Computing, Gaming & Apps", true},
	"apple.com": {"Apple", "Apple", true}, "amazon.com": {"Server", "Amazon.com. Spend less. Smile more.", true}, "wikipedia.org": {"ATS/9.2.11", "Wikipedia", true},
	"yahoo.com": {"ATS", "Yahoo | Mail, Weather, Search, Politics, News, Finance, Sports & Videos", true}, "bing.com": {"", "Bing", true}, "cloudflare.com": {"cloudflare", "Connect, protect, and build everywhere | Cloudflare", true},
	"baidu.com": {"bfe/1.0.8.18", "百度一下，你就知道", true}, "twitter.com": {"cloudflare envoy", "X. It’s what’s happening", false}, "x.com": {"cloudflare envoy", "X. It’s what’s happening", false},
	"linkedin.com": {"cloudflare", "LinkedIn: Log In or Sign Up", true}, "reddit.com": {"snooserv", "Reddit - The heart of the internet", true}, "ubuntu.com": {"nginx/1.14.0 (Ubuntu)", "Enterprise Open Source and Linux | Ubuntu", false},
	"debian.org": {"Apache", "Debian -- The Universal Operating System ", true}, "kernel.org": {"nginx", "The Linux Kernel Archives", true}, "python.org": {"nginx", "Welcome to Python.org", true},
	"instagram.com": {"proxygen-bolt", "Instagram", true}, "netflix.com": {"envoy", "Netflix - Watch TV Shows Online, Watch Movies Online", true}, "stackoverflow.com": {"cloudflare", "Newest Questions - Stack Overflow", false},
	"docker.com": {"nginx", "Docker: Accelerated Container Application Development", true}, "gitlab.com": {"cloudflare", "The most-comprehensive AI-powered DevSecOps platform", false},
	"yandex.ru": {"nginx", "Яндекс", false}, "yandex.com": {"nginx", "Yandex", false}, "one.one.one.one": {"cloudflare", "1.1.1.1 — The free app that makes your Internet faster.", false},
	"github.com": {"github.com", "GitHub · Change is constant. GitHub keeps you ahead. · GitHub", false}, "google.com": {"gws", "Google", true},
}

const exampleDomain = `<!doctype html><html lang=en><head><meta charset=utf-8><link rel=icon href=data:,><meta name=viewport content="width=device-width,initial-scale=1"><title>Example Domain</title><style>html{color-scheme:light dark;background:light-dark(#eee,#222)}body{font:16px/1.6 system-ui,sans-serif;max-width:26em;margin:auto;padding:25vh 2em 2em;text-align:center}</style></head><body><p>This domain is for use in documentation examples without needing permission. This is not a service; avoid relying on it for testing and monitoring purposes.</p><script src=/s.js></script></body></html>
`

const googleNotFound = `<!DOCTYPE html>
<html lang=en>
  <meta charset=utf-8>
  <meta name=viewport content="initial-scale=1, minimum-scale=1, width=device-width">
  <title>Error 404 (Not Found)!!1</title>
  <style>
    *{margin:0;padding:0}html,code{font:15px/22px arial,sans-serif}html{background:#fff;color:#222;padding:15px}body{margin:7%% auto 0;max-width:390px;min-height:180px;padding:30px 0 15px}* > body{background:url(//www.google.com/images/errors/robot.png) 100%% 5px no-repeat;padding-right:205px}p{margin:11px 0 22px;overflow:hidden}ins{color:#777;text-decoration:none}a img{border:0}@media screen and (max-width:772px){body{background:none;margin-top:0;max-width:none;padding-right:0}}#logo{background:url(//www.google.com/images/branding/googlelogo/1x/googlelogo_color_150x54dp.png) no-repeat;margin-left:-5px}@media only screen and (min-resolution:192dpi){#logo{background:url(//www.google.com/images/branding/googlelogo/2x/googlelogo_color_150x54dp.png) no-repeat 0%% 0%%/100%% 100%%;-moz-border-image:url(//www.google.com/images/branding/googlelogo/2x/googlelogo_color_150x54dp.png) 0}}@media only screen and (-webkit-min-device-pixel-ratio:2){#logo{background:url(//www.google.com/images/branding/googlelogo/2x/googlelogo_color_150x54dp.png) no-repeat;-webkit-background-size:100%% 100%%}}#logo{display:inline-block;height:54px;width:150px}
  </style>
  <a href=//www.google.com/><span id=logo aria-label=Google></span></a>
  <p><b>404.</b> <ins>That’s an error.</ins>
  <p>The requested URL <code>%s</code> was not found on this server.  <ins>That’s all we know.</ins>
`

var githubZen = []string{"Accessible for all.", "Anything added dilutes everything else.", "Approachable is better than simple.", "Avoid administrative distraction.", "Design for failure.",
	"Encourage flow.", "Favor focus over features.", "Half measures are as bad as nothing at all.", "It's not fully shipped until it's fast.", "Keep it logically awesome.", "Mind your words, they are important.",
	"Non-blocking is better than blocking.", "Practicality beats purity.", "Responsive is better than fast.", "Speak like a human."}

// knownSite answers for web sites whose pages are known. It reports whether
// the address belongs to one.
func (c *call) knownSite(q *webRequest, r *response, random *rand.Rand) bool {
	u := q.url
	host := strings.ToLower(u.Hostname())
	where := u.Path
	if where == "" {
		where = "/"
	}
	bare := strings.TrimPrefix(host, "www.")
	redirect := func(status int, to string) {
		r.status, r.location = status, to
	}
	plain := func(kind, text string) { r.kind, r.body = kind, []byte(text) }
	switch host {
	case "example.com", "example.org", "example.net", "www.example.com", "www.example.org", "www.example.net":
		plain("text/html; charset=utf-8", exampleDomain)
		r.server, r.chunked, r.modern = "cloudflare", true, true
		r.extra = [][2]string{{"Allow", "GET, HEAD"}, {"Accept-Ranges", "bytes"}, {"Age", itoa(int(time.Now().Unix() % 14000))}, {"cf-cache-status", "HIT"}, {"CF-RAY", hex.EncodeToString(noise(pySource(), 8)) + "-FRA"}, {"alt-svc", `h3=":443"; ma=86400`}}
		if where != "/" && where != "/index.html" {
			r.status, r.extra = 404, r.extra[2:]
		} else {
			r.extra = append([][2]string{{"Last-Modified", time.Now().UTC().Add(-47 * time.Hour).Truncate(24 * time.Hour).Add(18*time.Hour + 115*time.Second).Format(webDate)}}, r.extra...)
		}
		return true
	case "connectivitycheck.gstatic.com", "www.gstatic.com", "clients3.google.com":
		r.status, r.exact = 404, [][2]string{{"Content-Type", "%type"}, {"Referrer-Policy", "no-referrer"}, {"Content-Length", "%length"}, {"Date", "%date"}}
		if where == "/generate_204" {
			r.status, r.exact = 204, googleNoContent
		} else {
			plain("text/html; charset=UTF-8", fmt.Sprintf(googleNotFound, where))
		}
		return true
	case "detectportal.firefox.com":
		plain("text/plain", "success\n")
		if where != "/success.txt" {
			plain("text/html", "<meta http-equiv=\"refresh\" content=\"0;url=https://support.mozilla.org/kb/captive-portal\"/>")
		}
		return true
	case "captive.apple.com":
		plain("text/html", "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>")
		return true
	case "www.msftconnecttest.com", "www.msftncsi.com":
		plain("text/plain", map[string]string{"/connecttest.txt": "Microsoft Connect Test", "/ncsi.txt": "Microsoft NCSI"}[where])
		if len(r.body) == 0 {
			r.status = 404
		}
		return true
	case "api.github.com":
		if u.Scheme == "http" {
			redirect(301, "https://api.github.com"+u.RequestURI())
			r.server, r.kind = "", ""
			return true
		}
		r.server, r.modern = "github.com", true
		r.extra = [][2]string{{"x-github-api-version-selected", "2022-11-28"}, {"Access-Control-Allow-Origin", "*"}, {"Strict-Transport-Security", "max-age=31536000; includeSubdomains; preload"}, {"X-Frame-Options", "deny"},
			{"X-Content-Type-Options", "nosniff"}, {"X-XSS-Protection", "0"}, {"Referrer-Policy", "origin-when-cross-origin, strict-origin-when-cross-origin"}, {"Content-Security-Policy", "default-src 'none'"},
			{"Accept-Ranges", "bytes"}, {"X-RateLimit-Limit", "60"}, {"X-RateLimit-Remaining", "59"}, {"X-RateLimit-Reset", itoa(int(time.Now().Unix()) + 3600)}, {"X-RateLimit-Resource", "core"}, {"X-RateLimit-Used", "1"}}
		if where == "/zen" {
			plain("text/plain;charset=utf-8", githubZen[randomInt(len(githubZen))])
			return true
		}
		r.status = 404
		plain("application/json; charset=utf-8", "{\n  \"message\": \"Not Found\",\n  \"documentation_url\": \"https://docs.github.com/rest\",\n  \"status\": \"404\"\n}")
		if where == "/" {
			r.status = 200
			var out strings.Builder
			for i, name := range strings.Fields("current_user:user authorizations:authorizations emails:user/emails emojis:emojis events:events feeds:feeds followers:user/followers following:user/following{/target} gists:gists{/gist_id} hub:hub") {
				key, target, _ := strings.Cut(name, ":")
				if i > 0 {
					out.WriteString(",\n")
				}
				fmt.Fprintf(&out, "  \"%s_url\": \"https://api.github.com/%s\"", key, target)
			}
			r.body = []byte("{\n" + out.String() + "\n}\n")
		}
		return true
	case "raw.githubusercontent.com":
		r.modern = true
		if strings.Count(strings.Trim(where, "/"), "/") < 3 {
			r.status = 404
			plain("text/plain; charset=utf-8", "404: Not Found")
			return true
		}
		return false
	case "httpbin.org", "www.httpbin.org", "httpbingo.org":
		c.httpbin(q, r)
		return true
	}
	if (bare == "cloudflare.com" || bare == "1.1.1.1" || bare == "one.one.one.one") && where == "/cdn-cgi/trace" {
		ip, _ := c.ownAddress()
		sni, security := "off", "TLSv1.3"
		if u.Scheme == "https" {
			sni = "plaintext"
		} else {
			security = "off"
		}
		plain("text/plain", fmt.Sprintf("fl=%df%d\nh=%s\nip=%s\nts=%d.000\nvisit_scheme=%s\nuag=%s\ncolo=FRA\nsliver=none\nhttp=http/1.1\nloc=DE\ntls=%s\nsni=%s\nwarp=off\ngateway=off\nrbi=off\nkex=X25519\n",
			100+random.IntN(800), 1+random.IntN(900), host, ip, time.Now().Unix(), u.Scheme, q.agent, security, sni))
		r.server = "cloudflare"
		return true
	}
	if host == "1.1.1.1" || host == "1.0.0.1" {
		r.errorPage(301, "cloudflare")
		redirect(301, "https://"+host+u.RequestURI())
		if u.Scheme == "https" {
			r.body, r.modern, r.location = nil, true, "https://one.one.one.one"+u.RequestURI()
		}
		return true
	}
	site, ok := popularSites[bare]
	if !ok || host != bare && host != "www."+bare {
		return false
	}
	home := bare
	if site.www {
		home = "www." + bare
	}
	r.server, r.modern = site.server, u.Scheme == "https"
	switch {
	case bare == "google.com" && where == "/generate_204":
		r.status, r.exact = 204, googleNoContent
	case bare == "google.com" && host == bare && (where == "/" || where == "/search"):
		to := u.Scheme + "://" + home + u.RequestURI()
		redirect(301, to)
		plain("text/html; charset=UTF-8", "<HTML><HEAD><meta http-equiv=\"content-type\" content=\"text/html;charset=utf-8\">\n<TITLE>301 Moved</TITLE></HEAD><BODY>\n<H1>301 Moved</H1>\nThe document has moved\n<A HREF=\""+to+"\">here</A>.\r\n</BODY></HTML>\r\n")
		r.extra = [][2]string{{"Expires", time.Now().UTC().Add(30 * 24 * time.Hour).Format(webDate)}, {"Cache-Control", "public, max-age=2592000"}, {"X-XSS-Protection", "0"}, {"X-Frame-Options", "SAMEORIGIN"}}
	case u.Scheme == "http" && bare != "google.com", host != home && bare != "google.com":
		redirect(301, "https://"+home+u.RequestURI())
		if bare == "github.com" || bare == "ubuntu.com" || bare == "facebook.com" {
			r.exact = [][2]string{{"Content-Length", "0"}, {"Location", r.location}}
		}
		if strings.HasPrefix(site.server, "nginx") {
			location := r.location
			r.errorPage(301, site.server)
			r.location = location
		}
	case where == "/":
		r.kind, r.chunked = "text/html; charset=utf-8", true
		r.body = frontPage(site.title, random)
	case where == "/robots.txt":
		plain("text/plain", "User-agent: *\nDisallow: /search\nDisallow: /admin/\nDisallow: /account/\nAllow: /\n\nSitemap: https://"+home+"/sitemap.xml\n")
	case bare == "github.com" && strings.Contains(where, "/releases/"), bare == "github.com" && strings.Contains(where, "/archive/"), bare == "github.com" && strings.Contains(where, "/raw/"), bare == "gitlab.com" && strings.Contains(where, "/-/"):
		// Files that somebody may have put there.
		if strings.Contains(where, "/raw/") {
			redirect(302, "https://raw.githubusercontent.com"+strings.Replace(where, "/raw/", "/", 1))
		} else {
			redirect(302, "https://release-assets.githubusercontent.com/github-production-release-asset/"+itoa(100_000_000+random.IntN(900_000_000))+"/"+path.Base(where))
		}
		r.kind, r.body = "text/html; charset=utf-8", nil
	case (bare == "github.com" || bare == "gitlab.com") && strings.Count(strings.Trim(where, "/"), "/") == 1 && !strings.Contains(where, ".."):
		r.kind, r.chunked = "text/html; charset=utf-8", true
		r.body = frontPage("GitHub - "+strings.Trim(where, "/"), random)
	case bare == "google.com":
		r.exact = [][2]string{{"Content-Type", "%type"}, {"Referrer-Policy", "no-referrer"}, {"Content-Length", "%length"}, {"Date", "%date"}}
		r.status = 404
		plain("text/html; charset=UTF-8", fmt.Sprintf(googleNotFound, webEscape(where)))
		if where == "/search" {
			r.status, r.exact = 200, nil
			r.body = frontPage("Google Search", random)
		}
	case strings.HasPrefix(site.server, "nginx"):
		r.errorPage(404, site.server)
	default:
		r.status, r.chunked, r.kind = 404, true, "text/html; charset=utf-8"
		r.body = frontPage("Page not found", random)
	}
	return true
}

var googleNoContent = [][2]string{{"Content-Length", "0"}, {"Cross-Origin-Resource-Policy", "cross-origin"}, {"Date", "%date"}}

func webEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// frontPage is a page of a large web site: mostly scripts.
func frontPage(title string, random *rand.Rand) []byte {
	var out strings.Builder
	nonce := base64.RawURLEncoding.EncodeToString(noise(random, 16))
	fmt.Fprintf(&out, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noodp"><title>%s</title>`, webEscape(title))
	words := []string{"window", "document", "module", "config", "flags", "loader", "consent", "locale", "metrics", "session", "theme", "router", "assets", "render", "schedule"}
	word := func() string { return words[random.IntN(len(words))] }
	for range 12 + random.IntN(20) {
		fmt.Fprintf(&out, `<script nonce="%s">(function(){var _%s=_%s||{};`, nonce, word(), word())
		for range 5 + random.IntN(30) {
			fmt.Fprintf(&out, `_%s.%s%d='%s';`, word(), word(), random.IntN(100), base64.RawURLEncoding.EncodeToString(noise(random, 6+random.IntN(40))))
		}
		out.WriteString("}).call(this);</script>")
	}
	fmt.Fprintf(&out, `<link rel="stylesheet" href="/assets/%s.css"></head><body><div id="root"><header role="banner"></header><main id="main"></main><footer></footer></div></body></html>`, hex.EncodeToString(noise(random, 10)))
	return []byte(out.String())
}

// httpbin answers like the web site that tells its visitors what they sent.
func (c *call) httpbin(q *webRequest, r *response) {
	u := q.url
	ip, _ := c.ownAddress()
	method := cmpOr(q.method, "GET")
	r.server, r.kind = "", "application/json"
	r.exact = [][2]string{{"access-control-allow-credentials", "true"}, {"access-control-allow-origin", "*"},
		{"access-control-expose-headers", "Retry-After, RateLimit, RateLimit-Policy, WWW-Authenticate"}, {"content-length", "%length"}, {"content-type", "%type"}, {"x-content-type-options", "nosniff"}, {"date", "%date"}}
	headers := map[string]string{"Host": u.Host}
	if q.agent != "" {
		headers["User-Agent"] = q.agent
	}
	kind := ""
	for _, h := range append(q.accept(), q.headers...) {
		headers[h[0]] = h[1]
		if strings.EqualFold(h[0], "Content-Type") {
			kind = h[1]
		}
	}
	delete(headers, "Connection")
	show := func(v any) {
		var out bytes.Buffer
		e := json.NewEncoder(&out)
		e.SetEscapeHTML(false)
		e.SetIndent("", "  ")
		e.Encode(v)
		r.body = out.Bytes()
	}
	flat := func(v url.Values) map[string]any {
		m := map[string]any{}
		for k, list := range v {
			if m[k] = list; len(list) == 1 {
				m[k] = list[0]
			}
		}
		return m
	}
	first, rest, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	switch first {
	case "":
		r.kind, r.body = "text/html; charset=utf-8", frontPage("httpbin.org", rand.New(rand.NewPCG(1, 2)))
	case "ip":
		show(map[string]string{"origin": ip.String()})
	case "user-agent":
		show(map[string]string{"user-agent": q.agent})
	case "headers":
		show(map[string]any{"headers": headers})
	case "uuid":
		b := noise(pySource(), 16)
		b[6], b[8] = b[6]&15|64, b[8]&63|128
		show(map[string]string{"uuid": fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])})
	case "robots.txt":
		r.kind, r.body = "text/plain", []byte("User-agent: *\nDisallow: /deny\n")
	case "status":
		r.kind, r.status = "text/html; charset=utf-8", 400
		if n, _ := strconv.Atoi(rest); statusTexts[n] != "" {
			r.status = n
		}
		if r.status > 300 && r.status < 304 {
			r.location = "/redirect/1"
			r.exact = append(r.exact, [2]string{"location", r.location})
		}
	case "redirect":
		n, _ := strconv.Atoi(rest)
		r.status, r.location, r.kind = 302, "/get", "text/html; charset=utf-8"
		if n > 1 {
			r.location = "/redirect/" + itoa(min(n, 50)-1)
		}
		r.exact = append(r.exact, [2]string{"location", r.location})
	case "base64":
		text, _ := base64.StdEncoding.DecodeString(rest)
		r.kind, r.body = "text/html; charset=utf-8", text
	case "bytes":
		n, _ := strconv.Atoi(rest)
		r.kind, r.body = "application/octet-stream", noise(pySource(), min(max(n, 0), 100*1024))
	case "delay":
		n, _ := strconv.ParseFloat(rest, 64)
		c.wait(time.Duration(min(max(n, 0), 10) * float64(time.Second)))
		fallthrough
	case "get", "post", "put", "patch", "delete", "anything":
		if first != "anything" && first != "delay" && !strings.EqualFold(first, method) {
			r.errorPage(405, "")
			r.kind, r.body = "text/html", []byte("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<title>405 Method Not Allowed</title>\n<h1>Method Not Allowed</h1>\n<p>The method is not allowed for the requested URL.</p>\n")
			return
		}
		type answer struct {
			Args    map[string]any    `json:"args"`
			Headers map[string]string `json:"headers"`
			Method  string            `json:"method"`
			Origin  string            `json:"origin"`
			URL     string            `json:"url"`
		}
		a := answer{flat(u.Query()), headers, method, ip.String(), u.String()}
		if first == "get" {
			show(a)
			return
		}
		form, data := url.Values{}, q.data
		if strings.HasPrefix(kind, "application/x-www-form-urlencoded") {
			form, _ = url.ParseQuery(q.data)
			data = ""
		}
		var parsed any
		if json.Unmarshal([]byte(data), &parsed) != nil {
			parsed = nil
		}
		show(struct {
			answer
			Data  string         `json:"data"`
			Files map[string]any `json:"files"`
			Form  map[string]any `json:"form"`
			JSON  any            `json:"json"`
		}{a, data, map[string]any{}, flat(form), parsed})
	default:
		r.errorPage(404, "")
		r.body = []byte("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<title>404 Not Found</title>\n<h1>Not Found</h1>\n<p>The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.</p>\n")
	}
}

// accept returns the headers that a client sends by itself.
func (q *webRequest) accept() [][2]string {
	agent := cmpOr(q.client, q.agent)
	switch {
	case strings.HasPrefix(agent, "Wget"):
		return [][2]string{{"Accept", "*/*"}, {"Accept-Encoding", "identity"}, {"Connection", "Keep-Alive"}}
	case strings.HasPrefix(agent, "Python-urllib"):
		return [][2]string{{"Accept-Encoding", "identity"}, {"Connection", "close"}}
	case strings.HasPrefix(agent, "python-requests"):
		return [][2]string{{"Accept-Encoding", "gzip, deflate"}, {"Accept", "*/*"}, {"Connection", "keep-alive"}}
	case strings.HasPrefix(agent, "curl"):
		return [][2]string{{"Accept", "*/*"}}
	}
	return nil
}

const nginxWelcome = `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`

// madeUp invents a file whose contents suit its name.
func (r *response) madeUp(name string, u *url.URL, toFile bool, random *rand.Rand) {
	lower := strings.ToLower(name)
	pick := func(words ...string) string { return words[random.IntN(len(words))] }
	r.kind = "application/octet-stream"
	switch extension := path.Ext(lower); {
	case name == "":
		r.kind, r.body = "text/html", []byte(nginxWelcome)
	case extension == ".html" || extension == ".htm" || extension == ".php":
		r.kind = "text/html"
		r.body = fmt.Appendf(nil, "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<title>%s</title>\n</head>\n<body>\n<p>%s</p>\n</body>\n</html>\n", webEscape(u.Hostname()), pick("OK", "It works!", "Hello", "ok"))
	case extension == ".sh" || extension == ".bash" || extension == "" && !toFile && !elfName(lower):
		r.kind, r.body = "application/x-sh", madeUpScript(random)
	case extension == ".py":
		r.kind = "text/x-python"
		job := pick("main", "run", "start", "work")
		r.body = fmt.Appendf(nil, "#!/usr/bin/env python3\nimport os\nimport sys\n\n%s = %d\n\n\ndef %s():\n    if os.getpid() < 2:\n        return 1\n    return 0\n\n\nif __name__ == \"__main__\":\n    sys.exit(%s())\n",
			pick("INTERVAL", "TIMEOUT", "RETRIES", "WORKERS"), 2+random.IntN(60), job, job)
	case extension == ".pl":
		r.kind = "text/x-perl"
		r.body = fmt.Appendf(nil, "#!/usr/bin/perl\nuse strict;\nuse warnings;\n\nmy $%s = %d;\n\nexit 0;\n", pick("timeout", "interval", "tries", "limit"), 2+random.IntN(60))
	case extension == ".json":
		r.kind = "application/json"
		r.body = fmt.Appendf(nil, "{\"version\": \"%d.%d.%d\", \"%s\": true}\n", 1+random.IntN(4), random.IntN(10), random.IntN(20), pick("enabled", "ok", "active"))
	case extension == ".pub":
		r.kind = "text/plain"
		r.body = []byte("ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), noise(random, 32)...)) + " " + pick("root", "admin", "user") + "@" + pick("server", "localhost", "vps", "main") + "\n")
	case slices.Contains([]string{".txt", ".conf", ".cfg", ".ini", ".list", ".md", ".js", ".css", ".xml", ".key", ".asc"}, extension):
		r.kind = map[string]string{".js": "application/javascript", ".css": "text/css", ".xml": "text/xml"}[extension]
		if r.kind == "" {
			r.kind = "text/plain"
		}
		switch extension {
		case ".js":
			r.body = fmt.Appendf(nil, "var %s = %d;\n", pick("version", "timeout", "interval"), 1+random.IntN(90))
		case ".css":
			r.body = []byte("body { margin: 0; }\n")
		case ".xml":
			r.body = fmt.Appendf(nil, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config version=\"%d\"/>\n", 1+random.IntN(9))
		case ".conf", ".cfg", ".ini":
			r.body = fmt.Appendf(nil, "%s=%d\n%s=%s\n", pick("interval", "timeout", "threads"), 1+random.IntN(90), pick("id", "group", "tag"), hex.EncodeToString(noise(random, 4)))
		default:
			r.body = []byte(hex.EncodeToString(noise(random, 16)) + "\n")
		}
	case strings.HasSuffix(lower, ".tar.gz") || extension == ".tgz" || extension == ".tar" || extension == ".zip":
		r.body = makeArchive(lower, r.date, random)
		if extension == ".zip" {
			r.kind = "application/zip"
		} else if extension != ".tar" {
			r.kind = "application/gzip"
		}
	case extension == ".gz":
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		w.Write(makeProgram(lower, random))
		w.Close()
		r.kind, r.body = "application/gzip", out.Bytes()
	default:
		magic := map[string]string{".jpg": "\xff\xd8\xff\xe0\x00\x10JFIF\x00", ".jpeg": "\xff\xd8\xff\xe0\x00\x10JFIF\x00", ".png": "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
			".gif": "GIF89a", ".xz": "\xfd7zXZ\x00\x00\x04", ".bz2": "BZh91AY&SY", ".exe": "MZ\x90\x00\x03\x00\x00\x00", ".deb": "!<arch>\ndebian-binary   ", ".pdf": "%PDF-1.7\n"}[extension]
		if magic == "" {
			r.body = makeProgram(lower, random)
		} else {
			r.body = append([]byte(magic), noise(random, 20_000+random.IntN(60_000))...)
		}
	}
}

// madeUpScript is a shell script that prints nothing and succeeds.
func madeUpScript(random *rand.Rand) []byte {
	pick := func(words ...string) string { return words[random.IntN(len(words))] }
	dir, name := pick("DIR", "D", "WORK", "dir", "wd"), pick("agent", "update", "worker", "node", "sync", "svc", "helper")
	parts := []string{
		"PATH=$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n",
		pick("umask 022\n", "ulimit -c 0\n", "export LC_ALL=C\n", "HISTFILE=/dev/null\n"),
		pick("ARCH", "arch", "A") + "=`uname -m`\n",
		fmt.Sprintf("LOCK=/tmp/.%s\n", hex.EncodeToString(noise(random, 3))),
		"command -v curl >/dev/null 2>&1 || true\n",
		fmt.Sprintf("NAME=%s\n", name),
	}
	random.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
	out := pick("#!/bin/sh\n", "#!/bin/bash\n", "#!/bin/sh\n# "+name+"\n", "#!/bin/bash\n\n") + strings.Join(parts[:2+random.IntN(4)], "")
	switch random.IntN(3) {
	case 0:
		out += fmt.Sprintf("for %s in /tmp /var/tmp /dev/shm; do\n\tcd $%s 2>/dev/null && break\ndone\n", dir, dir)
	case 1:
		out += "cd /tmp || cd /var/tmp || cd /dev/shm || exit 1\n"
	default:
		out += fmt.Sprintf("%s=/tmp\n[ -w $%s ] || %s=/var/tmp\ncd $%s || exit 1\n", dir, dir, dir, dir)
	}
	return []byte(out + pick("exit 0\n", "exit\n", "\nexit 0\n", "wait\n"))
}
