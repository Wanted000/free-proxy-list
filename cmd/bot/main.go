package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/geoip2-golang"
)

const (
	repoURL       = "https://github.com/sylvanaswindrunner-proxy/free-proxy-list"
	rawBaseURL    = "https://raw.githubusercontent.com/sylvanaswindrunner-proxy/free-proxy-list/main/proxies"
	probeUA       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	statsStartTag = "<!-- STATS:START -->"
	statsEndTag   = "<!-- STATS:END -->"
)

type ProbeTarget struct {
	Name     string
	Host     string
	Port     int
	Path     string
	Validate func(body []byte) bool
}

var probeTargets = []ProbeTarget{
	{
		Host: "www.cloudflare.com",
		Port: 443,
		Path: "/cdn-cgi/trace",
		Validate: func(body []byte) bool {
			s := string(body)
			return strings.Contains(s, "fl=") && strings.Contains(s, "ip=")
		},
	},
	{
		Host: "github.com",
		Port: 443,
		Path: "/",
		Validate: func(body []byte) bool {
			return bytes.Contains(body, []byte("GitHub"))
		},
	},
	{
		Host: "www.youtube.com",
		Port: 443,
		Path: "/",
		Validate: func(body []byte) bool {
			return bytes.Contains(body, []byte("YouTube"))
		},
	},
	{
		Name: "Snapchat",
		Host: "www.snapchat.com",
		Port: 443,
		Path: "/",
		Validate: func(body []byte) bool {
			return len(body) > 0
		},
	},
}

var socks5Sources = []string{
	// ── Original sources ───────────────────────────────────────────────
	"https://raw.githubusercontent.com/Wanted000/testproxies/refs/heads/main/test.txt",
	"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
	"https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks5.txt",
	"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
	"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies_anonymous/socks5.txt",
	"https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks5.txt",
	"https://raw.githubusercontent.com/prxchk/proxy-list/main/socks5.txt",
	"https://raw.githubusercontent.com/komutan234/Proxy-List-Free/main/proxies/socks5.txt",
	"https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks5.txt",
	"https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/socks5.txt",
	"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt",
	"https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt",
	"https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt",
	"https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt",
	"https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt",
	"https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks5.txt",
	"https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
	"https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/socks5_proxies.txt",
	"https://raw.githubusercontent.com/officialputuid/KangProxy/KangProxy/xResults/Proxies/SOCKS5.txt",
	"https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/socks5.txt",
	"https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies_anonymous/socks5.txt",
	"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt",
	"https://raw.githubusercontent.com/elliottophellia/yakumo/master/results/socks5/global/socks5_checked.txt",
	"https://raw.githubusercontent.com/zevtyardt/proxy-list/main/socks5.txt",
	"https://raw.githubusercontent.com/Tsprnay/Proxy-lists/master/proxies/socks5.txt",
	"https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/socks5.txt",
	"https://raw.githubusercontent.com/yemixzy/proxy-list/main/proxies/socks5.txt",
	"https://raw.githubusercontent.com/HyperBeats/proxy-list/main/socks5.txt",
	"https://raw.githubusercontent.com/B4RC0DE-TM/proxy-list/main/SOCKS5.txt",
	"https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/socks5_proxies.txt",
	"https://raw.githubusercontent.com/tuanminpay/live-proxy/master/socks5.txt",
	"https://raw.githubusercontent.com/manuGMG/proxy-365/main/SOCKS5.txt",
	"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=10000&country=all",
	"https://api.proxyscrape.com/v3/free-proxy-list/get?request=displayproxies&protocol=socks5&proxy_format=ipport&format=text&timeout=20000",
	"https://www.proxy-list.download/api/v1/get?type=socks5",
	"https://api.openproxylist.xyz/socks5.txt",
	"https://proxyspace.pro/socks5.txt",
	"https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks5&proxy_format=ipport&format=text&timeout=20000",
	"https://www.socks-proxy.net/",
	"https://openproxy.space/list/socks5",
	"https://spys.me/socks.txt",
	"https://www.proxyscan.io/download?type=socks5",
	"https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5",
	"https://proxylist.geonode.com/api/proxy-list?limit=500&page=2&sort_by=lastChecked&sort_type=desc&protocols=socks5",
	"https://proxylist.geonode.com/api/proxy-list?limit=500&page=3&sort_by=lastChecked&sort_type=desc&protocols=socks5",
	"https://proxylist.geonode.com/api/proxy-list?limit=500&page=4&sort_by=lastChecked&sort_type=desc&protocols=socks5",
	"https://raw.githubusercontent.com/r00tee/Proxy-List/main/Socks5.txt",
	"https://raw.githubusercontent.com/casals-ar/proxy-list/main/socks5",
	"https://raw.githubusercontent.com/Noctiro/getproxy/master/file/socks5.txt",
	"https://raw.githubusercontent.com/BreakingTechFr/Proxy_Free/main/proxies/socks5.txt",
	"https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/main/proxy_files/socks5_proxies.txt",
	"https://raw.githubusercontent.com/zenjahid/FreeProxy4u/master/socks5.txt",
	"https://raw.githubusercontent.com/proxylist-to/proxy-list/main/socks5.txt",
	"https://raw.githubusercontent.com/ObcbO/getproxy/master/file/socks5.txt",
	"https://raw.githubusercontent.com/fahimscirex/proxybd/master/proxylist/socks5.txt",
	"https://raw.githubusercontent.com/fyvri/fresh-proxy-list/archive/storage/classic/socks5.txt",
	"https://raw.githubusercontent.com/ebrasha/abdal-proxy-hub/main/socks5-proxy-list-by-EbraSha.txt",
	"https://raw.githubusercontent.com/gfpcom/free-proxy-list/main/list/socks5.txt",
	"https://raw.githubusercontent.com/Skillter/ProxyGather/master/proxies/working-proxies-socks5.txt",
	"https://raw.githubusercontent.com/hookzof/socks5_list/master/tg/socks.json",

	// ── New: SOCKS5-only (from your file) ──────────────────────────────
	"https://raw.githubusercontent.com/sylvanaswindrunner-proxy/free-proxy-list/refs/heads/main/proxies/socks5.txt",
	"https://raw.githubusercontent.com/zloi-user/hideip.me/refs/heads/main/socks5.txt",
	"https://raw.githubusercontent.com/Argh94/Proxy-List/refs/heads/main/SOCKS5.txt",
	"https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/refs/heads/main/socks5_all.txt",
	"https://raw.githubusercontent.com/Vann-Dev/proxy-list/refs/heads/main/proxies/socks5.txt",
	"https://raw.githubusercontent.com/hproxy-com/free-proxy-list/refs/heads/main/socks5.txt",
	"https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/refs/heads/main/socks5.txt",
	"https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/refs/heads/main/Stable/socks5.txt",
	"https://raw.githubusercontent.com/databay-labs/free-proxy-list/refs/heads/master/socks5.txt",
	"https://raw.githubusercontent.com/Thordata/awesome-free-proxy-list/refs/heads/main/proxies/socks5.txt",
	"https://raw.githubusercontent.com/Mohammedcha/ProxRipper/refs/heads/main/full_proxies/socks5.txt",
	"https://raw.githubusercontent.com/stormsia/proxy-list/refs/heads/main/socks5.txt",

	// ── New: mixed-protocol lists ──────────────────────────────────────
	"https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/all/data.txt",
	"https://raw.githubusercontent.com/iplocate/free-proxy-list/refs/heads/main/all-proxies.txt",
	"https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/refs/heads/main/proxies/all/data.txt",
	"https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/refs/heads/main/proxies/latency/fast/data.txt",
	"https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/US/data.txt",

	// ── New: US-only SOCKS5 ────────────────────────────────────────────
	"https://raw.githubusercontent.com/proxygenerator1/ProxyGenerator/main/Stable/country/United%20States/socks5.txt",
	"https://raw.githubusercontent.com/trio666/proxy-checker/main/country/US/socks5.txt",
	"https://raw.githubusercontent.com/ClearProxy/checked-proxy-list/main/socks5/raw/country/US.txt",
	"https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/by-country/us/socks5.txt",
}

var (
	ipPortRe     = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})`)
	htmlTableRe  = regexp.MustCompile(`(?i)<td[^>]*>\s*(\d{1,3}(?:\.\d{1,3}){3})\s*</td>\s*<td[^>]*>\s*(\d{1,5})\s*</td>`)
	jsonIPPortRe = regexp.MustCompile(`"(?:ip|host|address)"\s*:\s*"(\d{1,3}(?:\.\d{1,3}){3})"[^}]{0,500}"port"\s*:\s*"?(\d{1,5})"?`)
)

type ProtocolStats struct {
	Tested  int `json:"tested"`
	Working int `json:"working"`
	Failed  int `json:"failed"`
}

type Stats struct {
	UpdatedUTC string        `json:"updated_utc"`
	SOCKS5     ProtocolStats `json:"socks5"`
}

func envInt(key string, def, minVal, maxVal int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

func isValidPublicIPv4Port(ipStr, portStr string) (string, bool) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", false
	}
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() || ip4.IsPrivate() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() {
		return "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", false
	}
	return fmt.Sprintf("%s:%d", ip4.String(), port), true
}

func gatherProxies(sources []string, timeout time.Duration) []string {
	client := &http.Client{Timeout: timeout}
	seen := make(map[string]struct{})
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, src := range sources {
		wg.Add(1)
		go func(srcURL string) {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodGet, srcURL, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", probeUA)
			resp, err := client.Do(req)
			if err != nil {
				log.Printf("warn: fetch %s failed: %v", srcURL, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				log.Printf("warn: fetch %s returned status %d", srcURL, resp.StatusCode)
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
			if err != nil {
				return
			}
			text := string(body)
			patterns := []*regexp.Regexp{ipPortRe, htmlTableRe, jsonIPPortRe}
			local := make([]string, 0, 256)
			for _, re := range patterns {
				for _, m := range re.FindAllStringSubmatch(text, -1) {
					if addr, ok := isValidPublicIPv4Port(m[1], m[2]); ok {
						local = append(local, addr)
					}
				}
			}
			mu.Lock()
			for _, addr := range local {
				seen[addr] = struct{}{}
			}
			mu.Unlock()
		}(src)
	}
	wg.Wait()

	list := make([]string, 0, len(seen))
	for addr := range seen {
		list = append(list, addr)
	}
	sort.Strings(list)
	return list
}

type checkedProxy struct {
	addr    string
	latency time.Duration
	target  string
}

func verifyAll(candidates []string, concurrency int, checkFn func(string) (time.Duration, string, bool), onProgress func(checked, working int)) []checkedProxy {
	if len(candidates) == 0 {
		if onProgress != nil {
			onProgress(0, 0)
		}
		return nil
	}
	jobs := make(chan string, concurrency*2)
	var mu sync.Mutex
	var working []checkedProxy
	var wg sync.WaitGroup
	var checked atomic.Int64
	var workingCount atomic.Int64

	workerCount := concurrency
	if len(candidates) < workerCount {
		workerCount = len(candidates)
	}

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for addr := range jobs {
				latency, targetName, ok := checkFn(addr)
				checked.Add(1)
				if ok {
					workingCount.Add(1)
					mu.Lock()
					working = append(working, checkedProxy{addr: addr, latency: latency, target: targetName})
					mu.Unlock()
				}
			}
		}()
	}

	done := make(chan struct{})
	var tickerWg sync.WaitGroup
	if onProgress != nil {
		tickerWg.Add(1)
		go func() {
			defer tickerWg.Done()
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
					onProgress(int(checked.Load()), int(workingCount.Load()))
				}
			}
		}()
	}

	for _, c := range candidates {
		jobs <- c
	}
	close(jobs)
	wg.Wait()

	if onProgress != nil {
		close(done)
		tickerWg.Wait()
		onProgress(len(candidates), len(working))
	}

	sort.Slice(working, func(i, j int) bool {
		if working[i].latency == working[j].latency {
			return working[i].addr < working[j].addr
		}
		return working[i].latency < working[j].latency
	})
	return working
}

func verifyHTTPSOverTunnel(conn net.Conn, target ProbeTarget, start, deadline time.Time) (time.Duration, bool) {
	tlsConn := tls.Client(conn, &tls.Config{ServerName: target.Host})
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, false
	}
	_ = tlsConn.SetDeadline(deadline)

	httpReq := "GET " + target.Path + " HTTP/1.1\r\nHost: " + target.Host + "\r\nUser-Agent: " + probeUA + "\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(httpReq)); err != nil {
		return 0, false
	}

	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(tlsConn, 128<<10)), nil)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || !target.Validate(body) {
		return 0, false
	}
	return time.Since(start), true
}

func checkSOCKS5(proxyAddr string, target ProbeTarget, dialTimeout, totalTimeout time.Duration) (time.Duration, bool) {
	start := time.Now()
	deadline := start.Add(totalTimeout)

	conn, err := net.DialTimeout("tcp", proxyAddr, dialTimeout)
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	// 1. Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return 0, false
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		return 0, false
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		return 0, false
	}

	// 2. CONNECT request to target (ATYP=0x03 domain)
	req := make([]byte, 0, 7+len(target.Host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(target.Host)))
	req = append(req, target.Host...)
	req = append(req, byte(target.Port>>8), byte(target.Port&0xff))
	if _, err := conn.Write(req); err != nil {
		return 0, false
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, false
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return 0, false
	}

	// 3. Skip bound address + 2-byte port
	switch hdr[3] {
	case 0x01: // IPv4
		var b [6]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return 0, false
		}
	case 0x03: // Domain
		var ln [1]byte
		if _, err := io.ReadFull(conn, ln[:]); err != nil {
			return 0, false
		}
		buf := make([]byte, int(ln[0])+2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return 0, false
		}
	case 0x04: // IPv6
		var b [18]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return 0, false
		}
	default:
		return 0, false
	}

	return verifyHTTPSOverTunnel(conn, target, start, deadline)
}

func formatLines(items []string) []byte {
	if len(items) == 0 {
		return []byte{}
	}
	return []byte(strings.Join(items, "\n") + "\n")
}

func writeOutputs(nowUTC time.Time, stats Stats, socks5Working []string) error {
	if err := os.MkdirAll("proxies", 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join("proxies", "socks5.txt"), formatLines(socks5Working), 0o644); err != nil {
		return err
	}
	statsJSON, err := json.MarshalIndent(stats, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join("proxies", "stats.json"), append(statsJSON, '\n'), 0o644); err != nil {
		return err
	}
	return updateReadmeStats("README.md", nowUTC, stats)
}

func successRate(working, tested int) string {
	if tested == 0 {
		return "0.0%"
	}
	return fmt.Sprintf("%.1f%%", float64(working)*100.0/float64(tested))
}

func updateReadmeStats(path string, nowUTC time.Time, s Stats) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	content := string(raw)
	startIdx := strings.Index(content, statsStartTag)
	endIdx := strings.Index(content, statsEndTag)
	if startIdx == -1 || endIdx == -1 || endIdx <= startIdx {
		return nil
	}

	block := fmt.Sprintf(`%s
> **Last Updated:** `+"`%s`"+` · **Next Scan:** Automatic every 1 hour (`+"`0 * * * *`"+` UTC)

| Protocol | Tested | Working | Failed | Pass Rate | Raw List |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **SOCKS5** | %d | **%d** | %d | %s | [socks5.txt](%s/socks5.txt) |
%s`,
		statsStartTag,
		nowUTC.Format("2006-01-02 15:04 UTC"),
		s.SOCKS5.Tested, s.SOCKS5.Working, s.SOCKS5.Failed, successRate(s.SOCKS5.Working, s.SOCKS5.Tested), rawBaseURL,
		statsEndTag,
	)

	updated := content[:startIdx] + block + content[endIdx+len(statsEndTag):]
	return os.WriteFile(path, []byte(updated), 0o644)
}

func sendTelegramDocument(botToken, chatID, filename string, data []byte, caption string) error {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	if err := mw.WriteField("chat_id", chatID); err != nil {
		return err
	}
	if err := mw.WriteField("parse_mode", "HTML"); err != nil {
		return err
	}
	if err := mw.WriteField("caption", caption); err != nil {
		return err
	}
	part, err := mw.CreateFormFile("document", filename)
	if err != nil {
		return err
	}
	if _, err := part.Write(data); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}

	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendDocument", botToken)
	req, err := http.NewRequest(http.MethodPost, apiURL, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sendDocument %s failed (%d): %s", filename, resp.StatusCode, string(respBody))
	}
	return nil
}

func postTelegramJSON(botToken, method string, payload any) ([]byte, error) {
	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/%s", botToken, method)
	req, err := http.NewRequest(http.MethodPost, apiURL, bytes.NewReader(jsonBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode != http.StatusOK {
		return respBody, fmt.Errorf("%s failed (%d): %s", method, resp.StatusCode, string(respBody))
	}
	return respBody, nil
}

func sendTelegramStatus(botToken, chatID, text string) (int64, error) {
	respBody, err := postTelegramJSON(botToken, "sendMessage", map[string]any{
		"chat_id": chatID,
		"text":    text,
	})
	if err != nil {
		return 0, err
	}
	var parsed struct {
		Ok     bool `json:"ok"`
		Result struct {
			MessageID int64 `json:"message_id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return 0, err
	}
	if !parsed.Ok || parsed.Result.MessageID == 0 {
		return 0, fmt.Errorf("unexpected sendMessage response: %s", string(respBody))
	}
	return parsed.Result.MessageID, nil
}

func editTelegramStatus(botToken, chatID string, messageID int64, text string) error {
	_, err := postTelegramJSON(botToken, "editMessageText", map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
		"text":       text,
	})
	return err
}

func renderBar(done, total int) string {
	const width = 10
	if total <= 0 {
		return "[" + strings.Repeat("░", width) + "]"
	}
	filled := (done * width) / total
	if filled < 0 {
		filled = 0
	}
	if filled > width {
		filled = width
	}
	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", width-filled) + "]"
}

func formatDuration(d time.Duration) string {
	sec := int(d.Round(time.Second).Seconds())
	if sec < 0 {
		sec = 0
	}
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	return fmt.Sprintf("%dm %ds", sec/60, sec%60)
}

type liveTracker struct {
	botToken       string
	chatID         string
	msgID          int64
	startedAt      time.Time
	phaseStartedAt time.Time
	lastText       string
	mu             sync.Mutex
	phase          string
	socks5Total    int
	socks5Checked  int
	socks5Working  int
}

func (t *liveTracker) start() {
	if t.botToken == "" || t.chatID == "" {
		return
	}
	t.mu.Lock()
	t.phase = "gathering"
	initial := "🔄 Proxy Scan Started\n📥 Gathering proxy lists from sources..."
	t.mu.Unlock()

	msgID, err := sendTelegramStatus(t.botToken, t.chatID, initial)
	if err != nil {
		log.Printf("warn: failed sending initial live status: %v", err)
		return
	}
	t.mu.Lock()
	t.msgID = msgID
	t.lastText = initial
	t.mu.Unlock()
}

func (t *liveTracker) setTotals(socks5Total int) {
	t.mu.Lock()
	t.socks5Total = socks5Total
	t.mu.Unlock()
}

func (t *liveTracker) setPhase(phase string) {
	t.mu.Lock()
	t.phase = phase
	t.phaseStartedAt = time.Now()
	t.mu.Unlock()
}

func (t *liveTracker) setSOCKS5Progress(checked, working int) {
	t.mu.Lock()
	t.socks5Checked = checked
	t.socks5Working = working
	t.mu.Unlock()
}

func pct(done, total int) int {
	if total <= 0 {
		return 0
	}
	p := (done * 100) / total
	if p > 100 {
		p = 100
	}
	return p
}

func (t *liveTracker) renderLocked() string {
	header := "🔄 Live Proxy Scan"
	switch t.phase {
	case "gathering":
		return "🔄 Proxy Scan Started\n📥 Gathering proxy lists from sources..."
	case "socks5":
		header = "🔄 Live Proxy Scan — Checking SOCKS5..."
	case "retrying":
		header = "🔄 Live Proxy Scan — Retrying Dead Proxies..."
	case "verifying":
		header = "🛡️ Live Proxy Scan — Final Slow Verification..."
	case "verifying2":
		header = "🛡️ Live Proxy Scan — Ultra Slow Verification..."
	case "verifying3":
		header = "🛡️ Live Proxy Scan — Insane Verification..."
	case "uploading":
		header = "📤 Uploading verified proxy files to Telegram..."
	case "done":
		header = "✅ Proxy Scan Completed"
	}

	socks5Failed := t.socks5Checked - t.socks5Working
	if socks5Failed < 0 {
		socks5Failed = 0
	}

	// Calculate ETA
	etaStr := "Calculating..."
	if t.socks5Total > 0 && t.socks5Checked > 0 {
		elapsed := time.Since(t.phaseStartedAt).Seconds()
		if elapsed > 0 {
			rate := float64(t.socks5Checked) / elapsed
			remaining := float64(t.socks5Total - t.socks5Checked)
			if remaining > 0 && rate > 0 {
				etaSecs := remaining / rate
				etaStr = formatDuration(time.Duration(etaSecs) * time.Second)
			} else {
				etaStr = "Finishing up..."
			}
		}
	} else if t.phase == "gathering" {
		etaStr = "Gathering lists..."
	}

	return fmt.Sprintf(
		"%s\n⏱ Elapsed: %s | ⏳ ETA: %s\n\n"+
			"🔒 SOCKS5 Proxies (Collected: %d)\n"+
			"%s %d%% (%d / %d)\n"+
			"✅ Working: %d | ❌ Failed: %d",
		header,
		formatDuration(time.Since(t.startedAt)),
		etaStr,
		t.socks5Total,
		renderBar(t.socks5Checked, t.socks5Total), pct(t.socks5Checked, t.socks5Total), t.socks5Checked, t.socks5Total,
		t.socks5Working, socks5Failed,
	)
}

func (t *liveTracker) update() {
	t.mu.Lock()
	if t.botToken == "" || t.chatID == "" || t.msgID == 0 {
		t.mu.Unlock()
		return
	}
	text := t.renderLocked()
	if text == t.lastText {
		t.mu.Unlock()
		return
	}
	msgID := t.msgID
	botToken := t.botToken
	chatID := t.chatID
	t.mu.Unlock()

	if err := editTelegramStatus(botToken, chatID, msgID, text); err != nil {
		if !strings.Contains(err.Error(), "message is not modified") {
			log.Printf("warn: live status edit failed: %v", err)
		}
		return
	}

	t.mu.Lock()
	t.lastText = text
	t.mu.Unlock()
}

func sendTelegramSummary(botToken, chatID string, socks5Working int) error {
	payload := map[string]any{
		"chat_id":                  chatID,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
		"text": fmt.Sprintf(
			"✅ <b>Delivery complete</b>\n🔒 SOCKS5: <code>%d</code>\n⏱ Next auto scan in <b>1 hour</b>",
			socks5Working,
		),
	}
	_, err := postTelegramJSON(botToken, "sendMessage", payload)
	return err
}

func filterUSProxies(proxies []string, dbPath string) []string {
	db, err := geoip2.Open(dbPath)
	if err != nil {
		log.Printf("warn: failed to open GeoIP db %s: %v (proceeding without US filter)", dbPath, err)
		return proxies // Fallback: return all if DB fails so the bot doesn't die
	}
	defer db.Close()

	var filtered []string
	for _, proxy := range proxies {
		host, _, err := net.SplitHostPort(proxy)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil {
			continue
		}

		record, err := db.Country(ip)
		if err != nil || record.Country.IsoCode != "US" {
			continue
		}
		filtered = append(filtered, proxy)
	}
	return filtered
}

func pushToTargetRepo(repo, filePath, token, content string) error {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/contents/%s", repo, filePath)

	// 1. Get the current SHA of the file (required to update it)
	req, _ := http.NewRequest("GET", apiURL, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	var sha string
	if err == nil && resp.StatusCode == 200 {
		var fileData struct {
			Sha string `json:"sha"`
		}
		body, _ := io.ReadAll(resp.Body)
		json.Unmarshal(body, &fileData)
		sha = fileData.Sha
	}
	if resp != nil {
		resp.Body.Close()
	}

	// 2. Send the new content
	payload := map[string]string{
		"message": "🤖 Auto-update verified proxies",
		"content": base64.StdEncoding.EncodeToString([]byte(content)),
	}
	if sha != "" {
		payload["sha"] = sha
	}

	jsonPayload, _ := json.Marshal(payload)
	req, _ = http.NewRequest("PUT", apiURL, bytes.NewBuffer(jsonPayload))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("Content-Type", "application/json")

	resp, err = client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("github api error (%d): %s", resp.StatusCode, string(body))
	}
	return nil
}

func main() {
	concurrency := envInt("CONCURRENCY", 2500, 1, 8000)
	dialTimeoutSec := envInt("DIAL_TIMEOUT_SEC", 3, 1, 15)
	timeoutSec := envInt("TIMEOUT_SEC", 8, 2, 60)
	dialTimeout := time.Duration(dialTimeoutSec) * time.Second
	timeout := time.Duration(timeoutSec) * time.Second

	botToken := strings.TrimSpace(os.Getenv("BOT_TOKEN"))
	chatID := strings.TrimSpace(os.Getenv("CHAT_ID"))
	statusChatID := strings.TrimSpace(os.Getenv("STATUS_CHAT_ID"))
	if statusChatID == "" && chatID != "" && !strings.HasPrefix(chatID, "@") && !strings.HasPrefix(chatID, "-100") {
		statusChatID = chatID
	}

	tracker := &liveTracker{
		botToken:  botToken,
		chatID:    statusChatID,
		startedAt: time.Now(),
	}
	tracker.start()

	log.Printf("Gathering SOCKS5 proxies (concurrency=%d, dialTimeout=%s, totalTimeout=%s)...", concurrency, dialTimeout, timeout)
	socks5Candidates := gatherProxies(socks5Sources, 15*time.Second)
	log.Printf("Gathered unique SOCKS5 candidates: %d", len(socks5Candidates))

	log.Println("Filtering for US proxies via GeoIP...")
	socks5Candidates = filterUSProxies(socks5Candidates, "GeoLite2-Country.mmdb")
	log.Printf("Filtered down to %d US SOCKS5 candidates", len(socks5Candidates))

	tracker.setTotals(len(socks5Candidates))
	tracker.setPhase("socks5")
	tracker.update()

	// Track latency history for all passes
	latencyHistory := make(map[string][]time.Duration)
	failedSnapchat := make(map[string]bool)    // Tracks if a proxy ever fell back to another target
	succeededSnapchat := make(map[string]bool) // Tracks if a proxy EVER succeeded on Snapchat

	pass1Working := verifyAll(socks5Candidates, concurrency, func(addr string) (time.Duration, string, bool) {
		// 1. Try Snapchat first
		for _, target := range probeTargets {
			if target.Name == "Snapchat" {
				if latency, ok := checkSOCKS5(addr, target, dialTimeout, timeout); ok {
					return latency, "Snapchat", true
				}
			}
		}
		// 2. If Snapchat fails, try the other targets (Cloudflare, etc)
		for _, target := range probeTargets {
			if target.Name != "Snapchat" {
				if latency, ok := checkSOCKS5(addr, target, dialTimeout, timeout); ok {
					return latency, target.Name, true
				}
			}
		}
		return 0, "", false
	}, func(checked, working int) {
		tracker.setSOCKS5Progress(checked, working)
		tracker.update()
	})
	log.Printf("Initial check: %d / %d working", len(pass1Working), len(socks5Candidates))

	for _, p := range pass1Working {
		latencyHistory[p.addr] = append(latencyHistory[p.addr], p.latency)
		if p.target != "Snapchat" {
			failedSnapchat[p.addr] = true
		} else {
			succeededSnapchat[p.addr] = true
		}
	}

	// --- RETRY DEAD PROXIES ---
	// Find out which proxies failed the first pass
	workingMap := make(map[string]bool)
	for _, p := range pass1Working {
		workingMap[p.addr] = true
	}
	var deadCandidates []string
	for _, addr := range socks5Candidates {
		if !workingMap[addr] {
			deadCandidates = append(deadCandidates, addr)
		}
	}

	// Retry the dead ones with a slightly longer timeout
	if len(deadCandidates) > 0 {
		log.Printf("Retrying %d dead proxies...", len(deadCandidates))

		// Save the amount of working proxies we already found
		baseWorking := len(pass1Working)

		tracker.setPhase("retrying")
		tracker.setTotals(len(deadCandidates))
		tracker.setSOCKS5Progress(0, baseWorking) // Start the progress bar at 0, but show the real working count
		tracker.update()

		// Increase timeout slightly for the retry (e.g., +1s dial, +2s total)
		retryDialTimeout := dialTimeout + (1 * time.Second)
		retryTimeout := timeout + (2 * time.Second)

		retryWorking := verifyAll(deadCandidates, concurrency, func(addr string) (time.Duration, string, bool) {
			for _, target := range probeTargets {
				if target.Name == "Snapchat" {
					if latency, ok := checkSOCKS5(addr, target, retryDialTimeout, retryTimeout); ok {
						return latency, "Snapchat", true
					}
				}
			}
			for _, target := range probeTargets {
				if target.Name != "Snapchat" {
					if latency, ok := checkSOCKS5(addr, target, retryDialTimeout, retryTimeout); ok {
						return latency, target.Name, true
					}
				}
			}
			return 0, "", false
		}, func(checked, working int) {
			// Add the newly found proxies to the base count so the number keeps growing
			tracker.setSOCKS5Progress(checked, baseWorking+working)
			tracker.update()
		})

		// Merge the resurrected proxies into the main working list
		pass1Working = append(pass1Working, retryWorking...)
		log.Printf("Resurrected %d proxies from the dead list", len(retryWorking))

		for _, p := range retryWorking {
			latencyHistory[p.addr] = append(latencyHistory[p.addr], p.latency)
			if p.target != "Snapchat" {
				failedSnapchat[p.addr] = true
			} else {
				succeededSnapchat[p.addr] = true
			}
		}
	}

	// Now proceed to the slow verifications with the full combined list
	finalWorking := pass1Working

	// --- SECONDARY VALIDATION (SLOWER) ---
	if len(pass1Working) > 0 {
		log.Printf("Starting slow re-verification for %d proxies...", len(pass1Working))

		tracker.setPhase("verifying")
		tracker.setTotals(len(pass1Working))
		tracker.setSOCKS5Progress(0, 0)
		tracker.update()

		// Increase timeouts for the second pass
		slowDialTimeout := dialTimeout + (2 * time.Second)
		slowTimeout := timeout + (4 * time.Second)

		// Extract just the addresses for the second pass
		var pass2Candidates []string
		for _, p := range pass1Working {
			pass2Candidates = append(pass2Candidates, p.addr)
		}

		finalWorking = verifyAll(pass2Candidates, concurrency, func(addr string) (time.Duration, string, bool) {
			// 1. Try Snapchat first
			for _, target := range probeTargets {
				if target.Name == "Snapchat" {
					if latency, ok := checkSOCKS5(addr, target, slowDialTimeout, slowTimeout); ok {
						return latency, "Snapchat", true
					}
				}
			}
			// 2. If Snapchat fails, try the other targets (like Cloudflare)
			for _, target := range probeTargets {
				if target.Name != "Snapchat" {
					if latency, ok := checkSOCKS5(addr, target, slowDialTimeout, slowTimeout); ok {
						return latency, target.Name, true
					}
				}
			}
			return 0, "", false
		}, func(checked, working int) {
			tracker.setSOCKS5Progress(checked, working)
			tracker.update()
		})
		log.Printf("Final slow verification: %d proxies survived", len(finalWorking))
		for _, p := range finalWorking {
			latencyHistory[p.addr] = append(latencyHistory[p.addr], p.latency)
			if p.target != "Snapchat" {
				failedSnapchat[p.addr] = true
			} else {
				succeededSnapchat[p.addr] = true
			}
		}
	}

	// --- TERTIARY VALIDATION (ULTRA SLOW) ---
	if len(finalWorking) > 0 {
		log.Printf("Starting ultra-slow re-verification for %d proxies...", len(finalWorking))

		tracker.setPhase("verifying2")
		tracker.setTotals(len(finalWorking))
		tracker.setSOCKS5Progress(0, 0)
		tracker.update()

		// Even longer timeouts for the third pass (e.g., +4s dial, +8s total)
		ultraSlowDialTimeout := dialTimeout + (4 * time.Second)
		ultraSlowTimeout := timeout + (8 * time.Second)

		var pass3Candidates []string
		for _, p := range finalWorking {
			pass3Candidates = append(pass3Candidates, p.addr)
		}

		finalWorking = verifyAll(pass3Candidates, concurrency, func(addr string) (time.Duration, string, bool) {
			// 1. Try Snapchat first
			for _, target := range probeTargets {
				if target.Name == "Snapchat" {
					if latency, ok := checkSOCKS5(addr, target, ultraSlowDialTimeout, ultraSlowTimeout); ok {
						return latency, "Snapchat", true
					}
				}
			}
			// 2. If Snapchat fails, try the other targets
			for _, target := range probeTargets {
				if target.Name != "Snapchat" {
					if latency, ok := checkSOCKS5(addr, target, ultraSlowDialTimeout, ultraSlowTimeout); ok {
						return latency, target.Name, true
					}
				}
			}
			return 0, "", false
		}, func(checked, working int) {
			tracker.setSOCKS5Progress(checked, working)
			tracker.update()
		})
		log.Printf("Ultra-slow verification: %d proxies survived", len(finalWorking))
		for _, p := range finalWorking {
			latencyHistory[p.addr] = append(latencyHistory[p.addr], p.latency)
			if p.target != "Snapchat" {
				failedSnapchat[p.addr] = true
			} else {
				succeededSnapchat[p.addr] = true
			}
		}
	}

	// --- QUATERNARY VALIDATION (INSANE SLOW) ---
	if len(finalWorking) > 0 {
		log.Printf("Starting insane re-verification for %d proxies...", len(finalWorking))

		tracker.setPhase("verifying3")
		tracker.setTotals(len(finalWorking))
		tracker.setSOCKS5Progress(0, 0)
		tracker.update()

		// Maximum timeouts for the final pass (e.g., +6s dial, +12s total)
		insaneDialTimeout := dialTimeout + (6 * time.Second)
		insaneTimeout := timeout + (12 * time.Second)

		var pass4Candidates []string
		for _, p := range finalWorking {
			pass4Candidates = append(pass4Candidates, p.addr)
		}

		finalWorking = verifyAll(pass4Candidates, concurrency, func(addr string) (time.Duration, string, bool) {
			// 1. Try Snapchat first
			for _, target := range probeTargets {
				if target.Name == "Snapchat" {
					if latency, ok := checkSOCKS5(addr, target, insaneDialTimeout, insaneTimeout); ok {
						return latency, "Snapchat", true
					}
				}
			}
			// 2. If Snapchat fails, try the other targets
			for _, target := range probeTargets {
				if target.Name != "Snapchat" {
					if latency, ok := checkSOCKS5(addr, target, insaneDialTimeout, insaneTimeout); ok {
						return latency, target.Name, true
					}
				}
			}
			return 0, "", false
		}, func(checked, working int) {
			tracker.setSOCKS5Progress(checked, working)
			tracker.update()
		})
		log.Printf("Insane verification: %d proxies survived", len(finalWorking))
		for _, p := range finalWorking {
			latencyHistory[p.addr] = append(latencyHistory[p.addr], p.latency)
			if p.target != "Snapchat" {
				failedSnapchat[p.addr] = true
			} else {
				succeededSnapchat[p.addr] = true
			}
		}
	}

	// Format the final output into two categories for the GitHub repo text file
	var snapchatProxies, otherProxies []string
	var snapchatRaw, otherRaw []string
	var fastRaw, normalRaw []string
	// Generate the custom format for the second repo
	var snapchatDoesIPs, snapchatMightIPs, fastConfirmedIPs, fastUnconfirmedIPs, normalConfirmedIPs, normalUnconfirmedIPs []string

	for _, p := range finalWorking {
		ms := p.latency.Milliseconds()
		line := fmt.Sprintf("%s | %dms", p.addr, ms)

		// Did this proxy ever succeed on Snapchat?
		if succeededSnapchat[p.addr] {
			// If it succeeded, and NEVER failed, it goes to DOES
			if !failedSnapchat[p.addr] {
				snapchatDoesIPs = append(snapchatDoesIPs, p.addr)
			} else {
				snapchatMightIPs = append(snapchatMightIPs, p.addr)
			}
		}

		if p.target == "Snapchat" {
			snapchatProxies = append(snapchatProxies, line)
			snapchatRaw = append(snapchatRaw, p.addr)
		} else {
			otherProxies = append(otherProxies, line)
			otherRaw = append(otherRaw, p.addr)
		}

		// Check if the proxy was consistent across all passes
		isConfirmed := false
		durations := latencyHistory[p.addr]
		if len(durations) >= 2 {
			minMs, maxMs := int64(999999), int64(0)
			for _, d := range durations {
				dMs := d.Milliseconds()
				if dMs < minMs {
					minMs = dMs
				}
				if dMs > maxMs {
					maxMs = dMs
				}
			}
			// If the difference between the fastest and slowest check is <= 4000ms, it's stable!
			if maxMs-minMs <= 4000 {
				isConfirmed = true
			}
		}

		// Categorize by speed (since finalWorking is already sorted fastest to slowest)
		if ms <= 3000 {
			fastRaw = append(fastRaw, p.addr)
			if isConfirmed {
				fastConfirmedIPs = append(fastConfirmedIPs, p.addr)
			} else {
				fastUnconfirmedIPs = append(fastUnconfirmedIPs, p.addr)
			}
		} else if ms > 3000 && ms <= 10000 {
			normalRaw = append(normalRaw, p.addr)
			if isConfirmed {
				normalConfirmedIPs = append(normalConfirmedIPs, p.addr)
			} else {
				normalUnconfirmedIPs = append(normalUnconfirmedIPs, p.addr)
			}
		}
	}

	customFormat := fmt.Sprintf(`I will add more proxies every now and then. Checking like Thousands of proxies takes time but won't take hours, so expect more.
If a proxy doesn't work, just use a different proxy

If you use a proxy that says that it is confirmed it is working and fast but a website you visit doesn't load fast enough, that doesn't mean the proxy is slow; it just happens sometimes for certain websites. It can be fast for some websites and slow for some.

Checked: This means the proxies were successful 3 times in a row, and they DO WORK for browsing and visiting websites
Unchecked: This means I still did check them using a tool I made, but they were not successful 3 times in a row.
Fast-Speed: These are proxies that are faster than others and let you browse and/or go to websites faster, so it basically loads websites faster.
Normal-Speed: These are proxies that have an average speed, so not slow but not fast.

(THIS IS AS FAST AS THEY GET, DON'T BE INSANELY IMPATIENT FOR A WEBSITE TO LOAD.)


Proxies that DO work for Snapchat:
%s


Proxies that MIGHT work for Snapchat:
%s


Fast-Speed Confirmed/Checked Proxies (Best to use):
%s


Fast-Speed Unconfirmed/Unchecked Proxies (Still a high chance they will work)
%s


Normal-Speed Confirmed/Checked Proxies:
%s


Normal-Speed Unconfirmed/Unchecked Proxies:
%s
`,
		strings.Join(snapchatDoesIPs, "\n"),
		strings.Join(snapchatMightIPs, "\n"),
		strings.Join(fastConfirmedIPs, "\n"),
		strings.Join(fastUnconfirmedIPs, "\n"),
		strings.Join(normalConfirmedIPs, "\n"),
		strings.Join(normalUnconfirmedIPs, "\n"),
	)

	var socks5Working []string

	// 1. Latency Sections
	if len(snapchatProxies) > 0 {
		socks5Working = append(socks5Working, "==== WORKS FOR SNAPCHAT ====")
		socks5Working = append(socks5Working, snapchatProxies...)
		socks5Working = append(socks5Working, "") // Spacer
	}
	if len(otherProxies) > 0 {
		socks5Working = append(socks5Working, "==== OTHER WORKING PROXIES ====")
		socks5Working = append(socks5Working, otherProxies...)
		socks5Working = append(socks5Working, "") // Spacer
	}

	// 2. Raw Sections (No ms, just IP:PORT)
	if len(snapchatRaw) > 0 {
		socks5Working = append(socks5Working, "==== RAW SNAPCHAT PROXIES ====")
		socks5Working = append(socks5Working, snapchatRaw...)
		socks5Working = append(socks5Working, "") // Spacer
	}
	if len(otherRaw) > 0 {
		socks5Working = append(socks5Working, "==== RAW OTHER PROXIES ====")
		socks5Working = append(socks5Working, otherRaw...)
		socks5Working = append(socks5Working, "") // Spacer
	}

	// 3. Speed Sections
	if len(fastRaw) > 0 {
		socks5Working = append(socks5Working, "==== FAST PROXIES (0-3000ms) ====")
		socks5Working = append(socks5Working, fastRaw...)
		socks5Working = append(socks5Working, "") // Spacer
	}
	if len(normalRaw) > 0 {
		socks5Working = append(socks5Working, "==== NORMAL PROXIES (3000-10000ms) ====")
		socks5Working = append(socks5Working, normalRaw...)
	}

	// Remove the very last blank line so the file ends cleanly
	if len(socks5Working) > 0 && socks5Working[len(socks5Working)-1] == "" {
		socks5Working = socks5Working[:len(socks5Working)-1]
	}

	// Use the actual count, not the length of the text slice (which includes headers)
	workingCount := len(finalWorking)

	nowUTC := time.Now().UTC()
	stats := Stats{
		UpdatedUTC: nowUTC.Format(time.RFC3339),
		SOCKS5: ProtocolStats{
			Tested:  len(socks5Candidates),
			Working: workingCount,
			Failed:  len(socks5Candidates) - workingCount,
		},
	}

	if err := writeOutputs(nowUTC, stats, socks5Working); err != nil {
		log.Fatalf("Failed writing outputs: %v", err)
	}

	if botToken == "" || chatID == "" {
		log.Println("BOT_TOKEN or CHAT_ID not set; skipping Telegram delivery")
		return
	}

	tracker.setPhase("uploading")
	tracker.update()

	fileTS := nowUTC.Format("20060102_150405")
	displayTS := nowUTC.Format("2006-01-02 15:04 UTC")

	if workingCount > 0 {
		caption := fmt.Sprintf(
			"🔒 <b>SOCKS5 PROXY LIST</b>\n📊 Tested: <code>%d</code>\n✅ Working: <code>%d</code>\n❌ Failed: <code>%d</code>\n🕒 <code>%s</code>",
			stats.SOCKS5.Tested, stats.SOCKS5.Working, stats.SOCKS5.Failed, displayTS,
		)
		if err := sendTelegramDocument(botToken, chatID, fmt.Sprintf("working_socks5_%s.txt", fileTS), formatLines(socks5Working), caption); err != nil {
			log.Fatalf("Telegram SOCKS5 document error: %v", err)
		}
	}

	if err := sendTelegramSummary(botToken, chatID, stats.SOCKS5.Working); err != nil {
		log.Fatalf("Telegram summary error: %v", err)
	}

	// Push to your second repository
	targetRepo := os.Getenv("TARGET_REPO")
	targetFile := os.Getenv("TARGET_FILE")
	targetToken := os.Getenv("TARGET_REPO_TOKEN")

	if targetRepo != "" && targetFile != "" && targetToken != "" {
		log.Printf("Pushing formatted list to %s/%s...", targetRepo, targetFile)
		if err := pushToTargetRepo(targetRepo, targetFile, targetToken, customFormat); err != nil {
			log.Printf("warn: failed to push to target repo: %v", err)
		} else {
			log.Println("Successfully updated target repository!")
		}
	}

	tracker.setPhase("done")
	tracker.update()
	log.Println("Telegram delivery completed successfully")
}
