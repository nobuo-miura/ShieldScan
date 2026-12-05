package analyzer

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/nobuo-miura/shieldscan/internal/msg"
)

func TestExtractHost(t *testing.T) {
	tests := []struct {
		rawURL string
		want   string
	}{
		{"https://example.com", "example.com"},
		{"https://example.com/path/to/page", "example.com"},
		{"http://sub.example.com", "sub.example.com"},
		{"https://example.com:8080/path", "example.com:8080"},
	}
	for _, tc := range tests {
		got := extractHost(tc.rawURL)
		if got != tc.want {
			t.Errorf("extractHost(%q) = %q, want %q", tc.rawURL, got, tc.want)
		}
	}
}

// wantCORSOrigins は ScanCORS が試すオリジンを、ホスト名から組み立てます。
func wantCORSOrigins(host string) []string {
	return []string{
		"https://evil-attacker.com",
		"null",
		fmt.Sprintf("https://evil-%s", host),
		fmt.Sprintf("https://%s.evil.com", host),
	}
}

// TestScanCORSReflectsOriginWithCredentials は、送ったオリジンをそのまま返し
// 認証情報も許可するサーバーを脆弱と判定することを確認します。
func TestScanCORSReflectsOriginWithCredentials(t *testing.T) {
	allowLoopback(t)
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.WriteHeader(http.StatusOK)
	})

	got, err := ScanCORS(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("ScanCORS() が失敗しました: %v", err)
	}
	if !got.Vulnerable {
		t.Error("Vulnerable = false, オリジン反射と認証情報許可が揃えば true になるべきです")
	}

	wantOrigins := wantCORSOrigins(extractHost(srv.URL))
	if len(got.Tests) != len(wantOrigins) {
		t.Fatalf("Tests の件数 = %d, want %d", len(got.Tests), len(wantOrigins))
	}
	wantSeverities := []string{"critical", "high", "high", "high"}
	for i, tr := range got.Tests {
		if tr.Origin != wantOrigins[i] {
			t.Errorf("Tests[%d].Origin = %q, want %q", i, tr.Origin, wantOrigins[i])
		}
		if !tr.Reflected {
			t.Errorf("Tests[%d] (%s): Reflected = false, want true", i, tr.Origin)
		}
		if !tr.ACACPresent {
			t.Errorf("Tests[%d] (%s): ACACPresent = false, want true", i, tr.Origin)
		}
		if tr.Severity != wantSeverities[i] {
			t.Errorf("Tests[%d].Severity = %q, want %q", i, tr.Severity, wantSeverities[i])
		}
		if tr.Detail == nil {
			t.Fatalf("Tests[%d].Detail = nil, 詳細が入るべきです", i)
		}
		if tr.Detail.Key != msg.CORSDetailACAOWithACAC {
			t.Errorf("Tests[%d].Detail.Key = %q, want %q", i, tr.Detail.Key, msg.CORSDetailACAOWithACAC)
		}
		if tr.Detail.Params["acao"] != tr.Origin {
			t.Errorf("Tests[%d].Detail.Params[acao] = %v, want %q", i, tr.Detail.Params["acao"], tr.Origin)
		}
		if tr.TestName.IsZero() || tr.Description.IsZero() {
			t.Errorf("Tests[%d]: TestName または Description が空です", i)
		}
	}
}

// TestScanCORSWildcardWithoutCredentials はワイルドカード許可だけなら
// 脆弱と判定しないことを確認します。認証情報が送られないため実害が出ません。
func TestScanCORSWildcardWithoutCredentials(t *testing.T) {
	allowLoopback(t)
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusOK)
	})

	got, err := ScanCORS(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("ScanCORS() が失敗しました: %v", err)
	}
	if got.Vulnerable {
		t.Error("Vulnerable = true, 認証情報が許可されていなければ false になるべきです")
	}
	for i, tr := range got.Tests {
		if !tr.Reflected {
			t.Errorf("Tests[%d]: Reflected = false, ワイルドカードは反射として扱われるべきです", i)
		}
		if tr.ACACPresent {
			t.Errorf("Tests[%d]: ACACPresent = true, want false", i)
		}
		if tr.Detail == nil || tr.Detail.Key != msg.CORSDetailACAO {
			t.Errorf("Tests[%d].Detail = %+v, want キー %q", i, tr.Detail, msg.CORSDetailACAO)
		}
	}
}

// TestScanCORSNoCORSHeaders はCORSヘッダーを返さないサーバーを安全と判定することを確認します。
func TestScanCORSNoCORSHeaders(t *testing.T) {
	allowLoopback(t)
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	got, err := ScanCORS(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("ScanCORS() が失敗しました: %v", err)
	}
	if got.Vulnerable {
		t.Error("Vulnerable = true, want false")
	}
	for i, tr := range got.Tests {
		if tr.Reflected {
			t.Errorf("Tests[%d]: Reflected = true, want false", i)
		}
		if tr.Detail == nil || tr.Detail.Params["acao"] != "" {
			t.Errorf("Tests[%d].Detail = %+v, acao は空になるべきです", i, tr.Detail)
		}
	}
}

// TestScanCORSRequestFailure は接続に失敗してもエラーを返さず、
// 各テストに失敗の詳細が入ることを確認します。
func TestScanCORSRequestFailure(t *testing.T) {
	allowLoopback(t)
	got, err := ScanCORS(context.Background(), deadURL(t))
	if err != nil {
		t.Fatalf("ScanCORS() はエラーを返さない設計です: %v", err)
	}
	if got.Vulnerable {
		t.Error("Vulnerable = true, want false")
	}
	if len(got.Tests) != 4 {
		t.Fatalf("Tests の件数 = %d, want 4", len(got.Tests))
	}
	for i, tr := range got.Tests {
		if tr.Reflected || tr.ACACPresent {
			t.Errorf("Tests[%d]: 接続失敗時に Reflected/ACACPresent が立っています", i)
		}
		if tr.Detail == nil || tr.Detail.Key != msg.CORSDetailRequestFailed {
			t.Errorf("Tests[%d].Detail = %+v, want キー %q", i, tr.Detail, msg.CORSDetailRequestFailed)
		}
		if tr.Detail != nil && tr.Detail.Params["error"] == "" {
			t.Errorf("Tests[%d]: 失敗理由が空です", i)
		}
	}
}

// TestScanCORSPartialMatchOrigins はホスト名を前後に伸ばしたオリジンだけを
// 許可するサーバーを、前方一致・後方一致として検出することを確認します。
func TestScanCORSPartialMatchOrigins(t *testing.T) {
	allowLoopback(t)
	var host string
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		// ホスト名の前後にゴミが付いたオリジンだけを通す、よくある実装ミスを再現します。
		if origin == fmt.Sprintf("https://evil-%s", host) || origin == fmt.Sprintf("https://%s.evil.com", host) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(http.StatusOK)
	})
	host = extractHost(srv.URL)

	got, err := ScanCORS(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("ScanCORS() が失敗しました: %v", err)
	}
	if !got.Vulnerable {
		t.Error("Vulnerable = false, 部分一致の許可は脆弱と判定されるべきです")
	}

	reflected := map[string]bool{}
	for _, tr := range got.Tests {
		reflected[tr.Origin] = tr.Reflected
	}
	for _, origin := range []string{fmt.Sprintf("https://evil-%s", host), fmt.Sprintf("https://%s.evil.com", host)} {
		if !reflected[origin] {
			t.Errorf("オリジン %q が反射として検出されていません", origin)
		}
	}
	if reflected["https://evil-attacker.com"] {
		t.Error("許可していない任意オリジンが反射として検出されました")
	}
	if reflected["null"] {
		t.Error("許可していない null オリジンが反射として検出されました")
	}
}
