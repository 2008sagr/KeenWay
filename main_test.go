package main

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestSplit(t *testing.T) {
	d, ip, err := split([]string{" YouTube.com ", "https://x.com/", "full:a.b", "1.2.3.4", "10.0.0.0/8", "", "youtube.com"})
	if err != nil || len(d) != 3 || len(ip) != 2 || d[0] != "domain:youtube.com" || d[1] != "domain:x.com" || d[2] != "full:a.b" {
		t.Fatal(d, ip, err)
	}
	for _, bad := range []string{"rm -rf", "localhost", "a.b;c"} {
		if _, _, err := split([]string{bad}); err == nil {
			t.Fatal("должно отклонить:", bad)
		}
	}
}

func TestDat(t *testing.T) {
	dir := os.Getenv("GEO_DAT_DIR") // каталог с geosite_refilter.dat / geoip_refilter.dat
	if dir == "" {
		t.Skip("GEO_DAT_DIR не задан")
	}
	dir += "/"
	d, err := readCategory(dir+"geosite_refilter.dat", "refilter", false)
	if err != nil || len(d) < 1000 {
		t.Fatal(err, len(d))
	}
	hit := false
	for _, e := range d {
		hit = hit || domainMatch(e, "www.youtube.com")
	}
	if !hit || domainMatch("domain:youtube.com", "notyoutube.com") || !domainMatch("full:a.b", "a.b") {
		t.Fatal("domain match")
	}
	ips, err := readCategory(dir+"geoip_refilter.dat", "refilter", true)
	if err != nil || len(ips) < 100 || !strings.Contains(ips[0], "/") {
		t.Fatal(err, len(ips), ips[:1])
	}
	t.Log(len(d), "domains, e.g.", d[:3], len(ips), "ips, e.g.", ips[:3])
}

func TestSub(t *testing.T) {
	link := "vless://11111111-2222-3333-4444-555555555555@h.example:8443?security=reality&type=xhttp&path=%2Fp&mode=auto" +
		"&extra=%7B%22a%22%3A+1%7D&sni=s.example&fp=ios&pbk=PK&sid=ab#%F0%9F%94%91%20Key%20%28x%29123"
	outs, srv, err := parseSub(decodeSub([]byte(base64.StdEncoding.EncodeToString([]byte(link + "\nss://skip\n")))))
	if err != nil || len(outs) != 1 || srv[0].Name != "🔑 Key" || srv[0].Tag != "vpn-1" || srv[0].Kind != "xhttp + reality" {
		t.Fatal(err, srv)
	}
	ss := outs[0].(map[string]any)["streamSettings"].(map[string]any)
	if ss["xhttpSettings"].(map[string]any)["extra"].(map[string]any)["a"] != 1.0 || ss["realitySettings"].(map[string]any)["publicKey"] != "PK" {
		t.Fatal(ss)
	}
	cfg := map[string]any{"routing": map[string]any{"rules": []any{
		map[string]any{"outboundTag": "vless-reality"}, map[string]any{"outboundTag": "direct"}}}}
	st := &subState{Mode: auto, Servers: srv}
	if retarget(cfg, st) == nil || cfg["routing"].(map[string]any)["rules"].([]any)[0].(map[string]any)["balancerTag"] != "vpn" {
		t.Fatal(cfg)
	}
	st.Mode = "vpn-1"
	r := cfg["routing"].(map[string]any)
	if retarget(cfg, st) != nil || r["balancers"] != nil || r["rules"].([]any)[0].(map[string]any)["outboundTag"] != "vpn-1" ||
		r["rules"].([]any)[1].(map[string]any)["outboundTag"] != "direct" {
		t.Fatal(cfg)
	}
}
