package main

// Подписка провайдера: ссылка со списком vless-ключей → серверы vpn-1..N,
// выбор конкретного сервера или «автоматически» (балансировщик xray leastPing).

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const (
	stateFile       = "/opt/etc/keenway/sub.json"
	outboundsFile   = configDir + "/04_outbounds.json"
	observatoryFile = configDir + "/07_observatory.json"
	balancer        = "vpn"
	auto            = "auto"
)

type server struct {
	Tag  string `json:"tag"`
	Name string `json:"name"`
	Addr string `json:"addr"`
	Kind string `json:"kind"`
}

type subState struct {
	URL     string   `json:"url"`
	Mode    string   `json:"mode"` // auto или тег сервера
	Servers []server `json:"servers"`
}

func loadState() (*subState, error) {
	b, err := os.ReadFile(stateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s subState
	return &s, json.Unmarshal(b, &s)
}

// isVPN: правило отправляет трафик в VPN (в любом из режимов)
func isVPN(m map[string]any) bool {
	ot, _ := m["outboundTag"].(string)
	return m["balancerTag"] == balancer || ot == vpnOut || strings.HasPrefix(ot, "vpn-")
}

// retarget переключает все VPN-правила на выбранный сервер или на балансировщик.
// Без подписки ничего не трогает. Возвращает содержимое 07_observatory.json (nil — файла быть не должно).
func retarget(cfg map[string]any, st *subState) []byte {
	if st == nil || len(st.Servers) == 0 {
		return nil
	}
	routing := cfg["routing"].(map[string]any)
	rules, _ := routing["rules"].([]any)
	for _, r := range rules {
		m := r.(map[string]any)
		if !isVPN(m) {
			continue
		}
		delete(m, "outboundTag")
		delete(m, "balancerTag")
		if st.Mode == auto {
			m["balancerTag"] = balancer
		} else {
			m["outboundTag"] = st.Mode
		}
	}
	if st.Mode != auto {
		delete(routing, "balancers")
		return nil
	}
	routing["balancers"] = []any{map[string]any{
		"tag": balancer, "selector": []string{"vpn-"},
		"strategy": map[string]any{"type": "leastPing"}, "fallbackTag": st.Servers[0].Tag,
	}}
	// ponytail: проба раз в минуту крошечным запросом; если мало — сделать интервал настраиваемым
	b, _ := json.MarshalIndent(map[string]any{"observatory": map[string]any{
		"subjectSelector": []string{"vpn-"}, "probeUrl": "https://www.gstatic.com/generate_204",
		"probeInterval": "1m", "enableConcurrency": true,
	}}, "", "  ")
	return b
}

// ---------- разбор подписки ----------

func decodeSub(body []byte) string {
	s := strings.TrimSpace(string(body))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if d, err := enc.DecodeString(s); err == nil && strings.Contains(string(d), "://") {
			return string(d)
		}
	}
	return s
}

// parseVless превращает vless://… в outbound xray
func parseVless(link, tag string) (map[string]any, server, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme != "vless" || u.User == nil || u.Hostname() == "" {
		return nil, server{}, fmt.Errorf("не понимаю ключ %.30s…", link)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return nil, server{}, fmt.Errorf("в ключе нет порта: %.30s…", link)
	}
	q := u.Query()
	put := func(m map[string]any, k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	user := map[string]any{"id": u.User.Username(), "encryption": "none"}
	put(user, "encryption", q.Get("encryption"))
	put(user, "flow", q.Get("flow"))

	network := q.Get("type")
	if network == "" {
		network = "tcp"
	}
	stream := map[string]any{"network": network}
	sec := q.Get("security")
	switch sec {
	case "tls":
		t := map[string]any{}
		put(t, "serverName", q.Get("sni"))
		put(t, "fingerprint", q.Get("fp"))
		if a := q.Get("alpn"); a != "" {
			t["alpn"] = strings.Split(a, ",")
		}
		stream["security"], stream["tlsSettings"] = "tls", t
	case "reality":
		t := map[string]any{}
		put(t, "serverName", q.Get("sni"))
		put(t, "fingerprint", q.Get("fp"))
		put(t, "publicKey", q.Get("pbk"))
		put(t, "shortId", q.Get("sid"))
		put(t, "spiderX", q.Get("spx"))
		stream["security"], stream["realitySettings"] = "reality", t
	case "", "none":
	default:
		return nil, server{}, fmt.Errorf("неизвестная защита %q", sec)
	}
	t := map[string]any{}
	switch network {
	case "ws", "httpupgrade":
		put(t, "path", q.Get("path"))
		put(t, "host", q.Get("host"))
	case "xhttp":
		put(t, "path", q.Get("path"))
		put(t, "host", q.Get("host"))
		put(t, "mode", q.Get("mode"))
		if e := q.Get("extra"); e != "" {
			var extra any
			if json.Unmarshal([]byte(e), &extra) != nil {
				return nil, server{}, errors.New("в ключе xhttp битый параметр extra")
			}
			t["extra"] = extra
		}
	case "grpc":
		put(t, "serviceName", q.Get("serviceName"))
	case "tcp":
	default:
		return nil, server{}, fmt.Errorf("неизвестный транспорт %q", network)
	}
	if len(t) > 0 {
		stream[network+"Settings"] = t
	}
	out := map[string]any{
		"tag": tag, "protocol": "vless",
		"settings": map[string]any{"vnext": []any{map[string]any{
			"address": u.Hostname(), "port": port, "users": []any{user}}}},
		"streamSettings": stream,
	}
	name := u.Fragment
	if i := strings.Index(name, " ("); i > 0 { // «🔑 Ключ (provider)12345» → «🔑 Ключ»
		name = name[:i]
	}
	if name == "" {
		name = u.Host
	}
	kind := network
	if sec != "" && sec != "none" {
		kind += " + " + sec
	}
	return out, server{Tag: tag, Name: name, Addr: u.Host, Kind: kind}, nil
}

func parseSub(text string) (outs []any, servers []server, err error) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "vless://") {
			continue // ss://, vmess:// и прочее пока не поддерживаем
		}
		o, s, err := parseVless(line, fmt.Sprintf("vpn-%d", len(servers)+1))
		if err != nil {
			return nil, nil, err
		}
		outs, servers = append(outs, o), append(servers, s)
	}
	if len(servers) == 0 {
		return nil, nil, errors.New("в подписке не нашлось ни одного vless-ключа")
	}
	return
}

// fetchSub: сначала напрямую, не вышло — через сам VPN
func fetchSub(link string) ([]byte, error) {
	for _, args := range [][]string{{}, {"-x", socks}} {
		out, err := run("curl", append([]string{"-sfL", "-m", "30", link}, args...)...)
		if err == nil && len(out) > 0 {
			return []byte(out), nil
		}
	}
	return nil, errors.New("не удалось скачать подписку — проверьте ссылку")
}

// ---------- API ----------

func getServers(*http.Request) (any, error) {
	st, err := loadState()
	if err != nil || st == nil {
		return map[string]any{"url": "", "mode": "", "servers": []server{}}, err
	}
	return st, nil
}

// applyState пишет outbounds (если даны), routing и observatory, проверяет xray, перезапускает
func applyState(st *subState, outs []any) error {
	cfg, _, err := readRouting()
	if err != nil {
		return err
	}
	files := map[string][]byte{routingFile: nil, observatoryFile: retarget(cfg, st)}
	files[routingFile], _ = json.MarshalIndent(cfg, "", "  ")
	if outs != nil {
		b, err := os.ReadFile(outboundsFile)
		if err != nil {
			return err
		}
		var oc map[string]any
		if err := json.Unmarshal(b, &oc); err != nil {
			return err
		}
		old, _ := oc["outbounds"].([]any)
		for _, o := range old { // direct, block и прочее не из подписки оставляем
			tag := tagField(o)
			if tag != vpnOut && !strings.HasPrefix(tag, "vpn-") {
				outs = append(outs, o)
			}
		}
		oc["outbounds"] = outs
		files[outboundsFile], _ = json.MarshalIndent(oc, "", "  ")
	}
	if err := applyFiles(files); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	os.MkdirAll("/opt/etc/keenway", 0700)
	return os.WriteFile(stateFile, b, 0600) // в ссылке подписки токен — только root
}

func tagField(o any) string {
	m, _ := o.(map[string]any)
	s, _ := m["tag"].(string)
	return s
}

func setSub(r *http.Request) (any, error) {
	var req struct{ URL string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		return nil, err
	}
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("нужна ссылка вида https://…")
	}
	mu.Lock()
	defer mu.Unlock()
	body, err := fetchSub(u.String())
	if err != nil {
		return nil, err
	}
	outs, servers, err := parseSub(decodeSub(body))
	if err != nil {
		return nil, err
	}
	old, _ := loadState()
	st := &subState{URL: u.String(), Mode: auto, Servers: servers}
	if old != nil { // сохраняем выбранный сервер, если он ещё есть
		for _, s := range servers {
			if s.Tag == old.Mode {
				st.Mode = old.Mode
			}
		}
	}
	return st, applyState(st, outs)
}

func setServer(r *http.Request) (any, error) {
	var req struct{ Mode string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&req); err != nil {
		return nil, err
	}
	mu.Lock()
	defer mu.Unlock()
	st, err := loadState()
	if err != nil || st == nil {
		return nil, errors.New("сначала добавьте ссылку подписки")
	}
	ok := req.Mode == auto
	for _, s := range st.Servers {
		ok = ok || s.Tag == req.Mode
	}
	if !ok {
		return nil, errors.New("нет такого сервера")
	}
	st.Mode = req.Mode
	return st, applyState(st, nil)
}
