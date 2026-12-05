package analyzer

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/nobuo-miura/shieldscan/internal/msg"
)

func TestIsSensitiveCookie(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"session_id", true},
		{"auth_token", true},
		{"JWT", true},
		{"XSRF-TOKEN", true},
		{"user_pref", true},
		{"theme", false},
		{"lang", false},
		{"_ga", false},
	}
	for _, tc := range tests {
		got := isSensitiveCookie(tc.name)
		if got != tc.want {
			t.Errorf("isSensitiveCookie(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestUpgradeSeverity(t *testing.T) {
	tests := []struct {
		current, candidate, want string
	}{
		{"info", "warning", "warning"},
		{"warning", "high", "high"},
		{"high", "critical", "critical"},
		{"critical", "high", "critical"},
		{"warning", "info", "warning"},
		{"info", "info", "info"},
	}
	for _, tc := range tests {
		got := upgradeSeverity(tc.current, tc.candidate)
		if got != tc.want {
			t.Errorf("upgradeSeverity(%q, %q) = %q, want %q", tc.current, tc.candidate, got, tc.want)
		}
	}
}

// TestAuditCookiesFlags は Set-Cookie の属性ごとに、検出される問題と
// 深刻度が変わることを確認します。
//
// httptest は平文HTTPなので Secure 欠如の検査（isHTTPS が真のときだけ働く経路）は
// ここでは通りません。その経路は信頼された証明書を持つHTTPSサーバーが必要です。
func TestAuditCookiesFlags(t *testing.T) {
	allowLoopback(t)
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		for _, c := range []string{
			"session=1; HttpOnly; SameSite=Strict",
			"theme=dark",
			"auth_token=x; Secure; SameSite=None",
			"lang=ja; HttpOnly; SameSite=None",
			"cart=1; HttpOnly; SameSite=Lax",
		} {
			w.Header().Add("Set-Cookie", c)
		}
		w.WriteHeader(http.StatusOK)
	})

	got, err := AuditCookies(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("AuditCookies() が失敗しました: %v", err)
	}
	if got.TotalCookies != 5 {
		t.Fatalf("TotalCookies = %d, want 5", got.TotalCookies)
	}
	// 問題を1件以上持つのは theme / auth_token / lang の3つです。
	if got.IssueCount != 3 {
		t.Errorf("IssueCount = %d, want 3", got.IssueCount)
	}

	byName := map[string]CookieResult{}
	for _, c := range got.Cookies {
		byName[c.Name] = c
	}

	tests := []struct {
		name          string
		wantSensitive bool
		wantSecure    bool
		wantHTTPOnly  bool
		wantSameSite  string
		wantSeverity  string
		wantIssues    []string
	}{
		{
			name: "session", wantSensitive: true, wantHTTPOnly: true,
			wantSameSite: "Strict", wantSeverity: "info", wantIssues: nil,
		},
		{
			name: "theme", wantSameSite: "", wantSeverity: "warning",
			wantIssues: []string{msg.CookieIssueNoHTTPOnly, msg.CookieIssueSameSiteUnset},
		},
		{
			name: "auth_token", wantSensitive: true, wantSecure: true,
			wantSameSite: "None", wantSeverity: "high",
			wantIssues: []string{msg.CookieIssueNoHTTPOnlySensitive, msg.CookieIssueSameSiteNoneSensitive},
		},
		{
			name: "lang", wantHTTPOnly: true, wantSameSite: "None", wantSeverity: "warning",
			wantIssues: []string{msg.CookieIssueSameSiteNone},
		},
		{
			name: "cart", wantHTTPOnly: true, wantSameSite: "Lax",
			wantSeverity: "info", wantIssues: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, ok := byName[tc.name]
			if !ok {
				t.Fatalf("Cookie %q の結果がありません", tc.name)
			}
			if c.Sensitive != tc.wantSensitive {
				t.Errorf("Sensitive = %v, want %v", c.Sensitive, tc.wantSensitive)
			}
			if c.Secure != tc.wantSecure {
				t.Errorf("Secure = %v, want %v", c.Secure, tc.wantSecure)
			}
			if c.HttpOnly != tc.wantHTTPOnly {
				t.Errorf("HttpOnly = %v, want %v", c.HttpOnly, tc.wantHTTPOnly)
			}
			if c.SameSite != tc.wantSameSite {
				t.Errorf("SameSite = %q, want %q", c.SameSite, tc.wantSameSite)
			}
			if c.Severity != tc.wantSeverity {
				t.Errorf("Severity = %q, want %q", c.Severity, tc.wantSeverity)
			}
			if got, want := messageKeys(c.Issues), tc.wantIssues; !slices.Equal(got, want) {
				t.Errorf("Issues = %v, want %v", got, want)
			}
		})
	}
}

func TestAuditCookiesNoCookies(t *testing.T) {
	allowLoopback(t)
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	got, err := AuditCookies(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("AuditCookies() が失敗しました: %v", err)
	}
	if got.TotalCookies != 0 {
		t.Errorf("TotalCookies = %d, want 0", got.TotalCookies)
	}
	if got.IssueCount != 0 {
		t.Errorf("IssueCount = %d, want 0", got.IssueCount)
	}
	// JSON で null ではなく空配列として出したいので、nil ではないことも確認します。
	if got.Cookies == nil {
		t.Error("Cookies = nil, 空のスライスになるべきです")
	}
	if got.URL != srv.URL {
		t.Errorf("URL = %q, want %q", got.URL, srv.URL)
	}
}

func TestAuditCookiesInvalidURL(t *testing.T) {
	if _, err := AuditCookies(context.Background(), "http://exa mple.com"); err == nil {
		t.Fatal("不正なURLでもエラーになりませんでした")
	}
}

func TestAuditCookiesRequestFailure(t *testing.T) {
	allowLoopback(t)
	if _, err := AuditCookies(context.Background(), deadURL(t)); err == nil {
		t.Fatal("接続できないURLでもエラーになりませんでした")
	}
}

// TestAuditCookiesSecureOverHTTPS はHTTPS接続のときだけ働く
// Secure 欠如の検査を確認します。
func TestAuditCookiesSecureOverHTTPS(t *testing.T) {
	allowLoopback(t)
	ca := newTestCA(t)
	ca.trust(t)
	srv := newTLSServer(t, ca.issue(t, leafOptions{}), 0, 0, func(w http.ResponseWriter, _ *http.Request) {
		for _, c := range []string{
			// 機密Cookieだが Secure がない: HTTPS なので high になります。
			"sid=1; HttpOnly; SameSite=Strict",
			// Secure あり: 問題なしになります。
			"csrf=2; Secure; HttpOnly; SameSite=Strict",
			// 機密ではないが Secure がない場合も指摘されます。
			"theme=dark; HttpOnly; SameSite=Lax",
		} {
			w.Header().Add("Set-Cookie", c)
		}
		w.WriteHeader(http.StatusOK)
	})

	got, err := AuditCookies(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("AuditCookies() が失敗しました: %v", err)
	}
	if got.TotalCookies != 3 {
		t.Fatalf("TotalCookies = %d, want 3", got.TotalCookies)
	}
	if got.IssueCount != 2 {
		t.Errorf("IssueCount = %d, want 2", got.IssueCount)
	}

	byName := map[string]CookieResult{}
	for _, c := range got.Cookies {
		byName[c.Name] = c
	}

	tests := []struct {
		name         string
		wantSecure   bool
		wantSeverity string
		wantIssues   []string
	}{
		{"sid", false, "high", []string{msg.CookieIssueNoSecure}},
		{"csrf", true, "info", nil},
		{"theme", false, "high", []string{msg.CookieIssueNoSecure}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, ok := byName[tc.name]
			if !ok {
				t.Fatalf("Cookie %q の結果がありません", tc.name)
			}
			if c.Secure != tc.wantSecure {
				t.Errorf("Secure = %v, want %v", c.Secure, tc.wantSecure)
			}
			if c.Severity != tc.wantSeverity {
				t.Errorf("Severity = %q, want %q", c.Severity, tc.wantSeverity)
			}
			if got, want := messageKeys(c.Issues), tc.wantIssues; !slices.Equal(got, want) {
				t.Errorf("Issues = %v, want %v", got, want)
			}
		})
	}
}
