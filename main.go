// KeenWay (keenway): простая панель управления xkeen для Keenetic. Сборка и установка — см. README.md
package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var indexHTML []byte

const (
	routingFile = "/opt/etc/xray/configs/05_routing.json"
	configDir   = "/opt/etc/xray/configs"
	datDir      = "/opt/etc/xray/dat"
	socks       = "socks5h://127.0.0.1:10808"
	rci         = "http://localhost:79/rci/"
	vpnOut      = "vless-reality"
	fullPolicy  = "xkeen_full" // description политики «весь трафик через VPN»
)

var geoFiles = []struct{ name, url string }{
	{"geosite_refilter.dat", "https://github.com/1andrevich/Re-filter-lists/releases/latest/download/geosite.dat"},
	{"geoip_refilter.dat", "https://github.com/1andrevich/Re-filter-lists/releases/latest/download/geoip.dat"},
	{"geosite_zkeen.dat", "https://github.com/jameszeroX/zkeen-domains/releases/latest/download/zkeen.dat"},
	{"geoip_zkeenip.dat", "https://github.com/jameszeroX/zkeen-ip/releases/latest/download/zkeenip.dat"},
}

var version = "dev" // подставляется при сборке релиза

var mu sync.Mutex // одна операция с конфигом за раз

func main() {
	addr := flag.String("l", ":2000", "listen address")
	showVersion := flag.Bool("v", false, "print version")
	flag.Parse()
	if *showVersion {
		fmt.Println("keenway", version)
		return
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})
	api("GET /api/status", status)
	api("GET /api/lists", getLists)
	api("POST /api/lists", saveLists)
	api("POST /api/update", updateGeo)
	api("POST /api/power", power)
	api("POST /api/restart", func(*http.Request) (any, error) { return nil, restart() })
	api("GET /api/listinfo", listsInfo)
	api("GET /api/browse", browse)
	api("GET /api/check", check)
	api("GET /api/servers", getServers)
	api("POST /api/sub", setSub)
	api("POST /api/server", setServer)
	api("GET /api/devices", devices)
	api("POST /api/device", setDevice)
	log.Fatal(http.ListenAndServe(*addr, nil))
}

func api(pattern string, h func(*http.Request) (any, error)) {
	http.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		v, err := h(r)
		if err != nil {
			w.WriteHeader(500)
			v = map[string]string{"error": err.Error()}
		}
		json.NewEncoder(w).Encode(v)
	})
}

// XKEEN_FOREGROUND: без него xkeen -start/-stop/-restart уходит в фон и возвращается сразу
func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "XKEEN_FOREGROUND=1", "XRAY_LOCATION_ASSET="+datDir, "PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	// вывод — в файл, а не в pipe: запущенный xkeen'ом xray наследует его, и pipe не закрылся бы никогда
	f, err := os.CreateTemp("", "keenway-*.out")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	cmd.Stdout, cmd.Stderr = f, f
	err = cmd.Run()
	out, _ := os.ReadFile(f.Name())
	return string(out), err
}

// ---------- статус ----------

func status(*http.Request) (any, error) {
	_, err := run("pidof", "xray")
	running := err == nil
	ip := ""
	if running {
		ip, _ = run("curl", "-s", "-m", "10", "-x", socks, "https://ifconfig.me")
		if net.ParseIP(strings.TrimSpace(ip)) == nil {
			ip = ""
		}
	}
	upd := ""
	if st, err := os.Stat(datDir + "/geosite_refilter.dat"); err == nil {
		upd = st.ModTime().Format("02.01.2006 15:04")
	}
	return map[string]any{"running": running, "exitIP": strings.TrimSpace(ip), "listsUpdated": upd}, nil
}

func restart() error {
	if _, err := run("pidof", "xray"); err != nil {
		return nil // VPN выключен: настройки сохранены, применятся при включении
	}
	out, err := run("xkeen", "-restart")
	if err != nil {
		return fmt.Errorf("перезапуск не удался: %s", out)
	}
	return nil
}

const xkeenInit = "/opt/etc/init.d/S05xkeen"

var startAutoRe = regexp.MustCompile(`(?m)^start_auto="[a-z]*"`)

// power включает/выключает VPN; выключенный не поднимется и после перезагрузки роутера
func power(r *http.Request) (any, error) {
	var req struct{ On bool }
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&req); err != nil {
		return nil, err
	}
	mu.Lock()
	defer mu.Unlock()
	b, err := os.ReadFile(xkeenInit)
	if err != nil {
		return nil, err
	}
	state, cmd := "off", "-stop"
	if req.On {
		state, cmd = "on", "-start"
	}
	if !startAutoRe.Match(b) {
		return nil, errors.New("не нашёл настройку автозапуска в " + xkeenInit)
	}
	if err := os.WriteFile(xkeenInit, startAutoRe.ReplaceAll(b, []byte(`start_auto="`+state+`"`)), 0755); err != nil {
		return nil, err
	}
	if out, err := run("xkeen", cmd); err != nil {
		return nil, fmt.Errorf("xkeen %s не удался: %s", cmd, lastLine(out))
	}
	return nil, nil
}

// ---------- свои списки сайтов ----------

var domainRe = regexp.MustCompile(`^(domain:|full:|keyword:|regexp:|geosite:)?[a-z0-9._*-]+$`)

type lists struct {
	Proxy  []string `json:"proxy"`
	Direct []string `json:"direct"`
}

func readRouting() (map[string]any, []any, error) {
	b, err := os.ReadFile(routingFile)
	if err != nil {
		return nil, nil, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, nil, err
	}
	routing, _ := cfg["routing"].(map[string]any)
	if routing == nil {
		return nil, nil, errors.New("в 05_routing.json нет раздела routing")
	}
	rules, _ := routing["rules"].([]any)
	return cfg, rules, nil
}

func tagOf(r any) string {
	m, _ := r.(map[string]any)
	s, _ := m["ruleTag"].(string)
	return s
}

func getLists(*http.Request) (any, error) {
	_, rules, err := readRouting()
	if err != nil {
		return nil, err
	}
	l := lists{Proxy: []string{}, Direct: []string{}}
	for _, r := range rules {
		m := r.(map[string]any)
		var dst *[]string
		switch {
		case strings.HasPrefix(tagOf(r), "ui-proxy"):
			dst = &l.Proxy
		case strings.HasPrefix(tagOf(r), "ui-direct"):
			dst = &l.Direct
		default:
			continue
		}
		for _, k := range []string{"domain", "ip"} {
			vals, _ := m[k].([]any)
			for _, v := range vals {
				*dst = append(*dst, strings.TrimPrefix(v.(string), "domain:"))
			}
		}
	}
	return l, nil
}

// split разбирает ввод пользователя на домены и IP; ошибка — если что-то непонятное
func split(in []string) (domains, ips []string, err error) {
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
		s = strings.TrimSuffix(s, "/")
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		if net.ParseIP(s) != nil {
			ips = append(ips, s)
		} else if _, _, e := net.ParseCIDR(s); e == nil {
			ips = append(ips, s)
		} else if domainRe.MatchString(s) && (strings.Contains(s, ".") || strings.Contains(s, ":")) {
			if !strings.Contains(s, ":") {
				s = "domain:" + s
			}
			domains = append(domains, s)
		} else {
			return nil, nil, fmt.Errorf("не понимаю строку «%s» — нужен сайт (example.com) или IP", s)
		}
	}
	return
}

func saveLists(r *http.Request) (any, error) {
	var l lists
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&l); err != nil {
		return nil, err
	}
	pd, pi, err := split(l.Proxy)
	if err != nil {
		return nil, err
	}
	dd, di, err := split(l.Direct)
	if err != nil {
		return nil, err
	}
	mu.Lock()
	defer mu.Unlock()
	cfg, rules, err := readRouting()
	if err != nil {
		return nil, err
	}
	in := []any{"redirect", "tproxy"}
	var mine []any
	add := func(tag, key string, vals []string, out string) {
		if len(vals) == 0 { // правило без условий поймало бы весь трафик
			return
		}
		mine = append(mine, map[string]any{"ruleTag": tag, "inboundTag": in, key: vals, "outboundTag": out})
	}
	add("ui-direct-domain", "domain", dd, "direct")
	add("ui-direct-ip", "ip", di, "direct")
	add("ui-proxy-domain", "domain", pd, vpnOut)
	add("ui-proxy-ip", "ip", pi, vpnOut)

	// свои правила встают перед первым правилом обычного трафика (после force/служебных)
	var rest []any
	for _, r := range rules {
		if !strings.HasPrefix(tagOf(r), "ui-") {
			rest = append(rest, r)
		}
	}
	pos := len(rest)
	for i, r := range rest {
		tags, _ := r.(map[string]any)["inboundTag"].([]any)
		for _, t := range tags {
			if t == "redirect" {
				pos = min(pos, i)
			}
		}
	}
	newRules := append(append(append([]any{}, rest[:pos]...), mine...), rest[pos:]...)
	cfg["routing"].(map[string]any)["rules"] = newRules
	return nil, applyRouting(cfg)
}

func applyRouting(cfg map[string]any) error {
	st, err := loadState()
	if err != nil {
		return err
	}
	obs := retarget(cfg, st) // свои правила тоже идут на выбранный сервер
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return applyFiles(map[string][]byte{routingFile: b, observatoryFile: obs})
}

// applyFiles записывает файлы конфигурации (nil — удалить), проверяет xray и перезапускает.
// Если xray не принял — всё возвращается как было.
func applyFiles(files map[string][]byte) error {
	old := map[string][]byte{}
	for path, b := range files {
		prev, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		old[path] = prev // nil, если файла не было
		if b == nil {
			os.Remove(path)
		} else if err := os.WriteFile(path, b, 0644); err != nil {
			return err
		}
	}
	if out, err := run("xray", "run", "-test", "-confdir", configDir); err != nil {
		for path, prev := range old {
			if prev == nil {
				os.Remove(path)
			} else {
				os.WriteFile(path, prev, 0644)
			}
		}
		return fmt.Errorf("xray не принял настройки, ничего не изменено: %s", lastLine(out))
	}
	return restart()
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// ---------- обновление списков (через сам VPN: GitHub напрямую недоступен) ----------

func updateGeo(*http.Request) (any, error) {
	mu.Lock()
	defer mu.Unlock()
	var failed []string
	for _, g := range geoFiles {
		tmp := datDir + "/." + g.name + ".new"
		_, err := run("curl", "-sfL", "-m", "180", "-x", socks, "-o", tmp, g.url)
		if st, e := os.Stat(tmp); err != nil || e != nil || st.Size() < 1000 {
			os.Remove(tmp)
			failed = append(failed, g.name)
			continue
		}
		os.Rename(tmp, datDir+"/"+g.name)
	}
	if len(failed) == len(geoFiles) {
		return nil, errors.New("не удалось скачать ни один список — VPN работает?")
	}
	if err := restart(); err != nil {
		return nil, err
	}
	return map[string]any{"failed": failed}, nil
}

// ---------- устройства ----------

func rciGet(path string, v any) error {
	resp, err := http.Get(rci + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(v)
}

func rciPost(body any) error {
	b, _ := json.Marshal(body)
	resp, err := http.Post(rci, "application/json", strings.NewReader(string(b)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(out), `"status":"error"`) {
		return fmt.Errorf("роутер отказал: %s", out)
	}
	return nil
}

func fullPolicyID() (string, error) {
	var p map[string]struct {
		Description string `json:"description"`
	}
	if err := rciGet("show/ip/policy", &p); err != nil {
		return "", err
	}
	for id, v := range p {
		if strings.EqualFold(v.Description, fullPolicy) {
			return id, nil
		}
	}
	return "", errors.New("на роутере нет политики xkeen_full")
}

type device struct {
	MAC    string `json:"mac"`
	IP     string `json:"ip"`
	Name   string `json:"name"`
	Active bool   `json:"active"`
	Full   bool   `json:"full"`
	Other  bool   `json:"other"` // в другой политике — не трогаем без спроса
}

func devices(*http.Request) (any, error) {
	pid, err := fullPolicyID()
	if err != nil {
		return nil, err
	}
	var hs struct {
		Host []struct {
			MAC, IP, Hostname, Name, Policy string
			Active, Registered              bool
		} `json:"host"`
	}
	if err := rciGet("show/ip/hotspot", &hs); err != nil {
		return nil, err
	}
	list := []device{}
	for _, h := range hs.Host {
		if !h.Active && !h.Registered {
			continue
		}
		name := h.Name
		if !h.Registered || name == "" || autoName.MatchString(name) {
			name = h.Hostname
		}
		if name == "" {
			name = h.MAC
		}
		list = append(list, device{h.MAC, h.IP, strings.TrimSpace(name), h.Active, h.Policy == pid, h.Policy != "" && h.Policy != pid})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Active != list[j].Active {
			return list[i].Active
		}
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})
	return list, nil
}

// авто-имя Keenetic: "<имя> - Home network - 2024-11-17 17:00"
var autoName = regexp.MustCompile(`^.+ - .+ - \d{4}-\d{2}-\d{2}`)

var macRe = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

func setDevice(r *http.Request) (any, error) {
	var req struct {
		MAC  string `json:"mac"`
		Full bool   `json:"full"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		return nil, err
	}
	if !macRe.MatchString(req.MAC) {
		return nil, errors.New("неверный MAC")
	}
	pid, err := fullPolicyID()
	if err != nil {
		return nil, err
	}
	var policy any = map[string]bool{"no": true}
	if req.Full {
		policy = pid
	}
	mu.Lock()
	defer mu.Unlock()
	if err := rciPost([]any{map[string]any{"ip": map[string]any{"hotspot": map[string]any{"host": map[string]any{"mac": req.MAC, "policy": policy}}}}}); err != nil {
		return nil, err
	}
	time.Sleep(200 * time.Millisecond)
	return nil, rciPost([]any{map[string]any{"system": map[string]any{"configuration": map[string]any{"save": true}}}})
}
