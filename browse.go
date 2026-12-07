package main

// Просмотр загруженных списков (geosite/geoip .dat) и проверка «куда пойдёт сайт».

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- минимальный разбор protobuf (формат v2fly geosite/geoip) ----------

type pbField struct {
	num  int
	wire int
	v    uint64 // varint
	b    []byte // length-delimited
}

func pbFields(b []byte) ([]pbField, error) {
	var out []pbField
	for len(b) > 0 {
		key, n := uvarint(b)
		if n <= 0 {
			return nil, errors.New("битый файл списка")
		}
		b = b[n:]
		f := pbField{num: int(key >> 3), wire: int(key & 7)}
		switch f.wire {
		case 0:
			f.v, n = uvarint(b)
			if n <= 0 {
				return nil, errors.New("битый файл списка")
			}
			b = b[n:]
		case 2:
			l, n := uvarint(b)
			if n <= 0 || uint64(len(b)-n) < l {
				return nil, errors.New("битый файл списка")
			}
			f.b, b = b[n:n+int(l)], b[n+int(l):]
		case 5:
			if len(b) < 4 {
				return nil, errors.New("битый файл списка")
			}
			b = b[4:]
		case 1:
			if len(b) < 8 {
				return nil, errors.New("битый файл списка")
			}
			b = b[8:]
		default:
			return nil, errors.New("битый файл списка")
		}
		out = append(out, f)
	}
	return out, nil
}

func uvarint(b []byte) (uint64, int) {
	var x uint64
	for i := 0; i < len(b) && i < 10; i++ {
		x |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return x, i + 1
		}
	}
	return 0, 0
}

// readCategory достаёт из .dat-файла одну категорию (country_code) как список записей.
// Для geosite запись — "тип:значение" в синтаксисе xray, для geoip — CIDR.
func readCategory(path, cat string, geoip bool) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	top, err := pbFields(data)
	if err != nil {
		return nil, err
	}
	for _, e := range top {
		fs, err := pbFields(e.b)
		if err != nil {
			return nil, err
		}
		if len(fs) == 0 || !strings.EqualFold(string(fs[0].b), cat) {
			continue
		}
		var out []string
		for _, f := range fs[1:] {
			if f.num != 2 {
				continue
			}
			sub, err := pbFields(f.b)
			if err != nil {
				return nil, err
			}
			var typ uint64
			var val []byte
			var prefix uint64
			for _, s := range sub {
				switch {
				case s.num == 1 && s.wire == 0:
					typ = s.v
				case s.num == 1 && s.wire == 2:
					val = s.b
				case s.num == 2 && s.wire == 2:
					val = s.b
				case s.num == 2 && s.wire == 0:
					prefix = s.v
				}
			}
			if geoip {
				out = append(out, fmt.Sprintf("%s/%d", net.IP(val), prefix))
			} else {
				out = append(out, [...]string{"keyword:", "regexp:", "domain:", "full:"}[min(typ, 3)]+string(val))
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("в %s нет категории %s", path, cat)
}

// ---------- кэш списков ----------

type listSet struct {
	Name    string   // как показать человеку
	IP      bool     // список адресов, а не сайтов
	Entries []string // отсортированы
}

var (
	cacheMu   sync.Mutex
	cacheKey  string
	cacheSets []listSet
	dropTimer *time.Timer
)

// списки держим в памяти, только пока ими пользуются: через idleDrop без запросов — выгружаем
const idleDrop = 2 * time.Minute

func dropCache() {
	cacheMu.Lock()
	cacheKey, cacheSets = "", nil
	reCache.Clear()
	cacheMu.Unlock()
	debug.FreeOSMemory() // сразу вернуть память системе, а не ждать сборщика
}

var listNames = map[string]string{"geosite_refilter.dat": "Re-filter", "geoip_refilter.dat": "Re-filter (адреса)",
	"geosite_zkeen.dat": "zkeen", "geoip_zkeenip.dat": "zkeen (адреса)"}

// vpnLists — списки, которые реально подключены в правилах обычного трафика (ext:файл:категория).
func vpnLists() ([]listSet, error) {
	_, rules, err := readRouting()
	if err != nil {
		return nil, err
	}
	var refs []string
	for _, r := range rules {
		m := r.(map[string]any)
		if !isVPN(m) || strings.HasPrefix(tagOf(r), "ui-") {
			continue
		}
		for _, k := range []string{"domain", "ip"} {
			vals, _ := m[k].([]any)
			for _, v := range vals {
				if s, _ := v.(string); strings.HasPrefix(s, "ext:") {
					refs = append(refs, k+"|"+s)
				}
			}
		}
	}
	key := strings.Join(refs, ",")
	for _, ref := range refs {
		parts := strings.Split(strings.SplitN(ref, "|", 2)[1], ":")
		if st, err := os.Stat(datDir + "/" + parts[1]); err == nil {
			key += st.ModTime().String()
		}
	}
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if dropTimer == nil {
		dropTimer = time.AfterFunc(idleDrop, dropCache)
	} else {
		dropTimer.Reset(idleDrop)
	}
	if key == cacheKey {
		return cacheSets, nil
	}
	var sets []listSet
	for _, ref := range refs {
		kind, ext, _ := strings.Cut(ref, "|")
		parts := strings.Split(ext, ":") // ext:file:cat
		if len(parts) != 3 {
			continue
		}
		e, err := readCategory(datDir+"/"+parts[1], parts[2], kind == "ip")
		if err != nil {
			return nil, err
		}
		sort.Strings(e)
		name := listNames[parts[1]]
		if name == "" {
			name = parts[1]
		}
		sets = append(sets, listSet{Name: name, IP: kind == "ip", Entries: e})
	}
	cacheKey, cacheSets = key, sets
	return sets, nil
}

// ---------- API: просмотр ----------

type listInfo struct {
	Name  string `json:"name"`
	IP    bool   `json:"ip"`
	Total int    `json:"total"`
}

func listsInfo(*http.Request) (any, error) {
	sets, err := vpnLists()
	if err != nil {
		return nil, err
	}
	out := []listInfo{}
	for _, s := range sets {
		out = append(out, listInfo{s.Name, s.IP, len(s.Entries)})
	}
	return out, nil
}

const pageSize = 300

// browse: GET /api/browse?list=0&q=yout&offset=0 — записи одного списка с поиском по подстроке
func browse(r *http.Request) (any, error) {
	sets, err := vpnLists()
	if err != nil {
		return nil, err
	}
	i, err := strconv.Atoi(r.URL.Query().Get("list"))
	if err != nil || i < 0 || i >= len(sets) {
		return nil, errors.New("нет такого списка")
	}
	off, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	items, found := []string{}, 0
	for _, e := range sets[i].Entries {
		if q != "" && !strings.Contains(e, q) {
			continue
		}
		if found >= off && len(items) < pageSize {
			items = append(items, strings.TrimPrefix(e, "domain:"))
		}
		found++
	}
	return map[string]any{"items": items, "found": found}, nil
}

// ---------- API: куда пойдёт сайт ----------

var reCache sync.Map // regexp-записи компилируем один раз

func domainMatch(entry, host string) bool {
	typ, val, ok := strings.Cut(entry, ":")
	if !ok {
		typ, val = "keyword", entry // в xray строка без префикса — подстрока
	}
	switch typ {
	case "full":
		return host == val
	case "domain":
		return host == val || strings.HasSuffix(host, "."+val)
	case "keyword":
		return strings.Contains(host, val)
	case "regexp":
		re, ok := reCache.Load(val)
		if !ok {
			c, err := regexp.Compile(val)
			if err != nil {
				return false
			}
			re, _ = reCache.LoadOrStore(val, c)
		}
		return re.(*regexp.Regexp).MatchString(host)
	}
	return false
}

func ipMatch(entry string, ip net.IP) bool {
	if !strings.Contains(entry, "/") {
		return net.ParseIP(entry).Equal(ip)
	}
	_, n, err := net.ParseCIDR(entry)
	return err == nil && n.Contains(ip)
}

// check проходит правила обычного трафика по порядку, как xray, и говорит, какое сработает.
func check(r *http.Request) (any, error) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	q = strings.TrimPrefix(strings.TrimPrefix(q, "https://"), "http://")
	q, _, _ = strings.Cut(q, "/")
	if q == "" {
		return nil, errors.New("введите сайт или IP")
	}
	ip := net.ParseIP(q)
	sets, err := vpnLists()
	if err != nil {
		return nil, err
	}
	_, rules, err := readRouting()
	if err != nil {
		return nil, err
	}
	for _, rr := range rules {
		m := rr.(map[string]any)
		if !hasTag(m, "redirect") {
			continue
		}
		key := "domain"
		if ip != nil {
			key = "ip"
		}
		vals, _ := m[key].([]any)
		if len(vals) == 0 {
			if m["domain"] == nil && m["ip"] == nil { // правило «всё остальное»
				return verdict(m, "обычный сайт, его нет в списках", ""), nil
			}
			continue
		}
		for _, v := range vals {
			s, _ := v.(string)
			if strings.HasPrefix(s, "ext:") {
				for _, set := range sets {
					if set.IP != (ip != nil) || !strings.Contains(s, ":") {
						continue
					}
					if !extIs(s, set.Name) {
						continue
					}
					for _, e := range set.Entries {
						if (ip != nil && ipMatch(e, ip)) || (ip == nil && domainMatch(e, q)) {
							return verdict(m, "есть в списке «"+set.Name+"»", e), nil
						}
					}
				}
				continue
			}
			if (ip != nil && ipMatch(s, ip)) || (ip == nil && domainMatch(s, q)) {
				src := "в ваших сайтах"
				if !strings.HasPrefix(tagOf(rr), "ui-") {
					src = "в настройках xkeen"
				}
				return verdict(m, src, strings.TrimPrefix(s, "domain:")), nil
			}
		}
	}
	return verdict(map[string]any{"outboundTag": "direct"}, "ни одно правило не подошло", ""), nil
}

// extIs: относится ли ссылка ext:файл:категория к списку с этим именем
func extIs(ext, name string) bool {
	parts := strings.Split(ext, ":")
	n := listNames[parts[1]]
	if n == "" {
		n = parts[1]
	}
	return n == name
}

func hasTag(m map[string]any, tag string) bool {
	tags, _ := m["inboundTag"].([]any)
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

func verdict(m map[string]any, why, entry string) map[string]any {
	return map[string]any{"vpn": isVPN(m), "why": why, "entry": strings.TrimPrefix(entry, "domain:")}
}
