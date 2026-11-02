package main

import (
	"context"
	"errors"
	"fmt"
	htmlpkg "html"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type NetInfo struct {
	SSID      string
	Interface string
	UUID      string

	// Client's DNS is pinned to the Wi-Fi interface's own nameserver, so
	// captive-portal hostnames resolve even when the system resolver is
	// pinned elsewhere (VPN, DoH).
	Client *http.Client
}

type Handler struct {
	Login func(ctx context.Context, info NetInfo) error
	// Metered, if true, sets connection.metered=yes on the NM profile.
	Metered bool
}

var handlers = map[string]Handler{
	"NormandieTrainConnecte": {Metered: true, Login: normandieTrainConnecte},
	"_SNCF_WIFI_INOUI":       {Metered: true, Login: sncfInoui},
	"ASK4 WiFi":              {Login: ask4},
	"*WIFI-AIRPORT":          {Metered: true, Login: parisAeroport},
	"IKEA WiFi":              {Login: ikea},
}

func normandieTrainConnecte(ctx context.Context, info NetInfo) error {
	return sncfActivate(ctx, info, "wifi.normandie.fr", "{}")
}

func sncfInoui(ctx context.Context, info NetInfo) error {
	return sncfActivate(ctx, info, "wifi.sncf", "{}")
}

// sncfActivate POSTs an activation request to the shared VSCT/SNCF portal
// API used by multiple SNCF train Wi-Fi networks.
func sncfActivate(ctx context.Context, info NetInfo, host, body string) error {
	url := "https://" + host + "/router/api/connection/activate/auto"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := info.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// ask4 walks the ASK4 guest-signup form: GET the page to obtain the
// PHPSESSID cookie and a per-session CSRF token, then POST the form with
// random first/last names and the token.
func ask4(ctx context.Context, info NetInfo) error {
	const signup = "https://signup.ask4.com/en/guest-signup"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, signup, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := info.Client.Do(req)
	if err != nil {
		return err
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET guest-signup: status %d", resp.StatusCode)
	}

	token := extractHiddenInput(page, "personal_details[_token]")
	if token == "" {
		return errors.New("guest-signup: missing _token")
	}

	form := url.Values{
		"personal_details[firstname]": {randAZ(8)},
		"personal_details[surname]":   {randAZ(8)},
		"personal_details[_token]":    {token},
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, signup, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")

	resp, err = info.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode >= 400 {
		return fmt.Errorf("POST guest-signup: status %d", resp.StatusCode)
	}
	return nil
}

// extractHiddenInput finds the HTML-unescaped value of `<input ... name="<name>"
// ... value="..." ...>` in the given HTML.
func extractHiddenInput(page []byte, name string) string {
	re := regexp.MustCompile(`<input[^>]*name="` + regexp.QuoteMeta(name) + `"[^>]*value="([^"]*)"`)
	m := re.FindSubmatch(page)
	if m == nil {
		return ""
	}
	return htmlpkg.UnescapeString(string(m[1]))
}

func randAZ(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

// parisAeroport walks the Hub One captive portal funnel that serves the
// `*WIFI-AIRPORT` SSID at Paris airports (CDG / Orly). The FortiGate
// gateway intercepts HTTP and redirects into a 3-page welcome funnel;
// gateway.php then returns a form pre-populated with the FortiGate auth
// credentials, which we POST to flip the gate.
func parisAeroport(ctx context.Context, info NetInfo) error {
	page, cur, err := hubOneGet(ctx, info.Client, "http://detectportal.firefox.com/success.txt")
	if err != nil {
		return err
	}

	page, cur, err = hubOnePost(ctx, info.Client, cur, url.Values{
		"freqForm_token": {extractHiddenInput(page, "freqForm_token")},
		"frequency_form": {"2"},
		"btnSubmitFreq":  {""},
	})
	if err != nil {
		return err
	}

	page, cur, err = hubOnePost(ctx, info.Client, cur, url.Values{
		"full_token": {extractHiddenInput(page, "full_token")},
		"cond":       {"on"},
	})
	if err != nil {
		return err
	}

	page, _, err = hubOnePost(ctx, info.Client, cur, url.Values{
		"pubForm": {"pubForm"},
	})
	if err != nil {
		return err
	}

	fgAction := extractFormAction(page)
	if fgAction == "" {
		return errors.New("gateway.php: no FortiGate form")
	}
	fgURL, err := url.Parse(fgAction)
	if err != nil {
		return err
	}
	_, _, err = hubOnePost(ctx, info.Client, fgURL, url.Values{
		"magic":    {extractHiddenInput(page, "magic")},
		"4Tredir":  {extractHiddenInput(page, "4Tredir")},
		"username": {extractHiddenInput(page, "username")},
		"password": {extractHiddenInput(page, "password")},
	})
	return err
}

func hubOneGet(ctx context.Context, client *http.Client, rawURL string) ([]byte, *url.URL, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, nil, fmt.Errorf("GET %s: status %d", rawURL, resp.StatusCode)
	}
	return body, resp.Request.URL, nil
}

func hubOnePost(ctx context.Context, client *http.Client, u *url.URL, form url.Values) ([]byte, *url.URL, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, nil, fmt.Errorf("POST %s: status %d", u.String(), resp.StatusCode)
	}
	return body, resp.Request.URL, nil
}

func extractFormAction(page []byte) string {
	re := regexp.MustCompile(`<form[^>]*action="([^"]+)"`)
	m := re.FindSubmatch(page)
	if m == nil {
		return ""
	}
	return htmlpkg.UnescapeString(string(m[1]))
}

// ikea walks the Aruba Cloud Guest / HPE securelogin funnel used by IKEA
// store Wi-Fi. Three HTTP requests: fetch the Aruba login page (via a
// manual meta-refresh hop from the capture page), POST the terms-accept
// form to get an HPE auth config, then POST those server-signed tokens to
// securelogin.hpe.com to flip the gate.
func ikea(ctx context.Context, info NetInfo) error {
	page, _, err := hubOneGet(ctx, info.Client, "http://detectportal.firefox.com/success.txt")
	if err != nil {
		return err
	}
	loginURL := extractMetaRefresh(page)
	if loginURL == "" {
		return errors.New("Aruba capture: no meta-refresh URL")
	}

	page, cur, err := hubOneGet(ctx, info.Client, loginURL)
	if err != nil {
		return err
	}
	capture := cur.Query().Get("capture")
	if capture == "" {
		return errors.New("Aruba login: missing capture query param")
	}
	csrf := extractJSONString(page, "csrf_token")
	if csrf == "" {
		return errors.New("Aruba login: missing csrf_token")
	}

	page, _, err = hubOnePost(ctx, info.Client, cur, url.Values{
		"csrf_token":   {csrf},
		"capture":      {capture},
		"accept_terms": {"on"},
	})
	if err != nil {
		return err
	}

	user := extractJSONString(page, "user")
	password := extractJSONString(page, "password")
	cmd := extractJSONString(page, "cmd")
	continueURL := extractJSONString(page, "continue_url")
	actionRE := regexp.MustCompile(`"action"\s*:\s*"(https://[^"]+)"`)
	am := actionRE.FindSubmatch(page)
	if am == nil || user == "" || password == "" || cmd == "" || continueURL == "" {
		return errors.New("network-login: missing HPE form fields")
	}
	hpeURL, err := url.Parse(string(am[1]))
	if err != nil {
		return err
	}
	_, _, err = hubOnePost(ctx, info.Client, hpeURL, url.Values{
		"user":     {user},
		"password": {password},
		"cmd":      {cmd},
		"Login":    {"Log In"},
		"url":      {continueURL},
	})
	return err
}

func extractJSONString(page []byte, key string) string {
	re := regexp.MustCompile(`"` + regexp.QuoteMeta(key) + `"\s*:\s*"((?:[^"\\]|\\.)*)"`)
	m := re.FindSubmatch(page)
	if m == nil {
		return ""
	}
	return string(m[1])
}

func extractMetaRefresh(page []byte) string {
	re := regexp.MustCompile(`(?i)<meta[^>]*http-equiv=["']?refresh["']?[^>]*content=["'][^"']*;\s*url=([^"'>]+)`)
	m := re.FindSubmatch(page)
	if m == nil {
		return ""
	}
	return string(m[1])
}
