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
	"_SNCF gare-gratuit":     {Login: sncfGare},
	"EurostarTrainsWiFi":     {Metered: true, Login: eurostar},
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

	pii := randPII()
	form := url.Values{
		"personal_details[firstname]": {pii.FirstName},
		"personal_details[surname]":   {pii.LastName},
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

type pii struct {
	FirstName string
	LastName  string
	Email     string
}

func randPII() pii {
	return pii{
		FirstName: randAZ(8),
		LastName:  randAZ(8),
		Email:     randAZ(8) + "@" + randAZ(6) + ".com",
	}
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

// sncfGare walks the SmartWiFi (app-v2.smartwifi.fr) portal that fronts
// SNCF station Wi-Fi (`_SNCF gare-gratuit`). The real gate sits at
// hotspot.wifi-gare.sncf.com:8090/authorize and requires a JWT bearer
// token plus an externalId that only exists after walking the full session
// state machine (ToU opt-in, fake PII submit, callback, page navigations).
func sncfGare(ctx context.Context, info NetInfo) error {
	const smartwifi = "https://app-v2.smartwifi.fr"
	const authorizeURL = "https://hotspot.wifi-gare.sncf.com:8090/authorize"

	page, cur, err := hubOneGet(ctx, info.Client, "http://detectportal.firefox.com/success.txt")
	if err != nil {
		return err
	}
	visitId := cur.Query().Get("visitId")
	if visitId == "" {
		return errors.New("sncfGare: no visitId in landing URL")
	}

	jwt := extractBearerToken(page)
	zoneUuid := extractJSONString(page, "zoneUuid")
	userIP := extractJSONString(page, "ip")
	userMAC := extractJSONString(page, "macAddress")
	touUuid, touLang, touCreatedAt := extractOptinDoc(page, "TERMS_AND_CONDITIONS")
	ppUuid, ppLang, ppCreatedAt := extractOptinDoc(page, "PRIVACY_POLICY")
	if jwt == "" || zoneUuid == "" || userIP == "" || userMAC == "" ||
		touUuid == "" || ppUuid == "" {
		return errors.New("sncfGare: missing landing-page values")
	}

	optinBody := fmt.Sprintf(`{"optins":[{"type":"termsOfUse","isAccepted":true,"documentVersions":[{"type":"TERMS_AND_CONDITIONS","uuid":%q,"languageUuid":%q,"createdAt":%q},{"type":"PRIVACY_POLICY","uuid":%q,"languageUuid":%q,"createdAt":%q}]},{"isAccepted":false,"type":"marketing"}]}`,
		touUuid, touLang, touCreatedAt, ppUuid, ppLang, ppCreatedAt)
	if err := postJSON(ctx, info.Client, smartwifi+"/api/session/optin?visitId="+visitId, smartwifi, optinBody); err != nil {
		return err
	}

	pii := randPII()
	formBody := fmt.Sprintf(`{"firstName":%q,"lastName":%q,"birthDate":"1980-01-01","email":%q,"country":"FR","postalCode":""}`,
		pii.FirstName, pii.LastName, pii.Email)
	if err := postJSON(ctx, info.Client, smartwifi+"/v1/api/auth/form?visitId="+visitId, smartwifi, formBody); err != nil {
		return err
	}
	callbackResp, err := postJSONWithResp(ctx, info.Client, smartwifi+"/v1/api/auth/form/callback?visitId="+visitId, smartwifi, formBody)
	if err != nil {
		return err
	}
	externalId := extractJSONString(callbackResp, "externalId")
	if externalId == "" {
		return errors.New("sncfGare: no externalId in callback response")
	}

	if err := postJSON(ctx, info.Client, smartwifi+"/api/session/page?visitId="+visitId, smartwifi, `{"currentPageIndex":1}`); err != nil {
		return err
	}
	if err := postJSON(ctx, info.Client, smartwifi+"/api/session/optin/marketing?visitId="+visitId, smartwifi, `{"isAccepted":false}`); err != nil {
		return err
	}
	if err := postJSON(ctx, info.Client, smartwifi+"/api/session/page?visitId="+visitId, smartwifi, `{"currentPageIndex":2}`); err != nil {
		return err
	}
	if err := postJSON(ctx, info.Client, smartwifi+"/api/session/page?visitId="+visitId, smartwifi, `{"currentPageIndex":3}`); err != nil {
		return err
	}

	// Refresh the JWT: /connect/page re-issues it with a fresh exp.
	freshPage, _, err := hubOneGet(ctx, info.Client, smartwifi+"/connect/page?visitId="+visitId)
	if err != nil {
		return err
	}
	if freshJWT := extractBearerToken(freshPage); freshJWT != "" {
		jwt = freshJWT
	}

	authBody := fmt.Sprintf(`{"zoneUuid":%q,"user":{"ip":%q,"macAddress":%q,"optins":[],"email":%q,"lastName":%q,"firstName":%q,"externalId":%q,"loginType":"form"}}`,
		zoneUuid, userIP, userMAC, pii.Email, pii.LastName, pii.FirstName, externalId)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authorizeURL, strings.NewReader(authBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Origin", smartwifi)
	resp, err := info.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("authorize: status %d", resp.StatusCode)
	}
	return nil
}

func postJSON(ctx context.Context, client *http.Client, rawURL, origin, body string) error {
	_, err := postJSONWithResp(ctx, client, rawURL, origin, body)
	return err
}

func postJSONWithResp(ctx context.Context, client *http.Client, rawURL, origin, body string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json,text/plain,*/*")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("POST %s: status %d", rawURL, resp.StatusCode)
	}
	return respBody, nil
}

func extractBearerToken(page []byte) string {
	re := regexp.MustCompile(`"authorization"\s*:\s*"Bearer\s+([^"]+)"`)
	m := re.FindSubmatch(page)
	if m == nil {
		return ""
	}
	return string(m[1])
}

func extractOptinDoc(page []byte, docType string) (uuid, languageUuid, createdAt string) {
	re := regexp.MustCompile(`"type":"` + regexp.QuoteMeta(docType) + `","uuid":"([^"]+)","languageUuid":"([^"]+)","createdAt":"([^"]+)"`)
	m := re.FindSubmatch(page)
	if m == nil {
		return "", "", ""
	}
	return string(m[1]), string(m[2]), string(m[3])
}

// eurostar handles onboard Eurostar Wi-Fi: the Laravel portal at
// register.onboard.eurostar.com sets an XSRF-TOKEN cookie on the landing
// GET; we URL-decode it and send it as the X-XSRF-TOKEN header on a POST
// to /api/v1/auth/process with the minimal body the browser used.
func eurostar(ctx context.Context, info NetInfo) error {
	const landingURL = "https://register.onboard.eurostar.com/en/connecttoweb"
	const authURL = "https://register.onboard.eurostar.com/api/v1/auth/process"

	if _, _, err := hubOneGet(ctx, info.Client, "http://detectportal.firefox.com/success.txt"); err != nil {
		return err
	}

	u, _ := url.Parse(landingURL)
	var xsrf string
	for _, c := range info.Client.Jar.Cookies(u) {
		if c.Name == "XSRF-TOKEN" {
			if v, err := url.PathUnescape(c.Value); err == nil {
				xsrf = v
			} else {
				xsrf = c.Value
			}
			break
		}
	}
	if xsrf == "" {
		return errors.New("eurostar: no XSRF-TOKEN cookie")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL, strings.NewReader(`{"limited":false}`))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json,text/plain,*/*")
	req.Header.Set("X-XSRF-TOKEN", xsrf)
	req.Header.Set("Origin", "https://register.onboard.eurostar.com")
	req.Header.Set("Referer", landingURL)

	resp, err := info.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("auth/process: status %d", resp.StatusCode)
	}
	return nil
}
