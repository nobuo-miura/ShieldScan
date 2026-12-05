package analyzer

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/nobuo-miura/shieldscan/internal/msg"
	"github.com/nobuo-miura/shieldscan/internal/safehttp"
)

func TestCalcGrade(t *testing.T) {
	tests := []struct {
		score, max int
		want       string
	}{
		{90, 100, "A+"},
		{80, 100, "A"},
		{70, 100, "B"},
		{60, 100, "C"},
		{50, 100, "D"},
		{49, 100, "F"},
		{0, 100, "F"},
		{0, 0, "F"},
		{100, 100, "A+"},
	}
	for _, tc := range tests {
		got := calcGrade(tc.score, tc.max)
		if got != tc.want {
			t.Errorf("calcGrade(%d, %d) = %q, want %q", tc.score, tc.max, got, tc.want)
		}
	}
}

// goodHeaders は全ヘッダーが満点になる組み合わせです。
var goodHeaders = map[string]string{
	"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
	"Content-Security-Policy":   "default-src 'self'",
	"X-Frame-Options":           "DENY",
	"X-Content-Type-Options":    "nosniff",
	"Referrer-Policy":           "no-referrer",
	"Permissions-Policy":        "camera=(), microphone=()",
	"X-XSS-Protection":          "1; mode=block",
	"Cache-Control":             "no-store",
}

func TestAnalyzeAllHeadersGood(t *testing.T) {
	allowLoopback(t)
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range goodHeaders {
			w.Header().Set(k, v)
		}
		w.WriteHeader(http.StatusOK)
	})

	got, err := Analyze(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Analyze() が失敗しました: %v", err)
	}

	if got.TotalScore != got.MaxScore {
		t.Errorf("TotalScore = %d, MaxScore = %d。満点になるべきです", got.TotalScore, got.MaxScore)
	}
	if got.MaxScore != 100 {
		t.Errorf("MaxScore = %d, want 100", got.MaxScore)
	}
	if got.Grade != "A+" {
		t.Errorf("Grade = %q, want %q", got.Grade, "A+")
	}
	if len(got.Headers) != len(rules) {
		t.Fatalf("Headers の件数 = %d, want %d", len(got.Headers), len(rules))
	}
	for _, h := range got.Headers {
		if !h.Present {
			t.Errorf("%s: Present = false, want true", h.Name)
		}
		if h.Status != "good" {
			t.Errorf("%s: Status = %q, want %q", h.Name, h.Status, "good")
		}
		if h.Score != h.MaxScore {
			t.Errorf("%s: Score = %d, MaxScore = %d。満点になるべきです", h.Name, h.Score, h.MaxScore)
		}
		if h.Advice != nil {
			t.Errorf("%s: Advice = %+v, 改善点がない場合は nil になるべきです", h.Name, *h.Advice)
		}
		if h.Description.IsZero() {
			t.Errorf("%s: Description が空です", h.Name)
		}
	}
	// httptest.NewServer は平文HTTPなので TLS は無効として報告されます。
	if got.TLSEnabled {
		t.Error("TLSEnabled = true, want false")
	}
	if got.URL != srv.URL {
		t.Errorf("URL = %q, want %q", got.URL, srv.URL)
	}
	if !strings.HasPrefix(got.FinalURL, srv.URL) {
		t.Errorf("FinalURL = %q, %q で始まるべきです", got.FinalURL, srv.URL)
	}
}

func TestAnalyzeNoHeaders(t *testing.T) {
	allowLoopback(t)
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		// Go は Content-Type と Date を自動付与しますが、評価対象には含まれません。
		w.WriteHeader(http.StatusOK)
	})

	got, err := Analyze(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Analyze() が失敗しました: %v", err)
	}

	if got.TotalScore != 0 {
		t.Errorf("TotalScore = %d, want 0", got.TotalScore)
	}
	if got.Grade != "F" {
		t.Errorf("Grade = %q, want %q", got.Grade, "F")
	}
	for _, h := range got.Headers {
		if h.Present {
			t.Errorf("%s: Present = true, want false", h.Name)
		}
		if h.Status != "missing" {
			t.Errorf("%s: Status = %q, want %q", h.Name, h.Status, "missing")
		}
		if h.Score != 0 {
			t.Errorf("%s: Score = %d, want 0", h.Name, h.Score)
		}
		if h.Advice == nil {
			t.Errorf("%s: Advice = nil, 欠如時はアドバイスが付くべきです", h.Name)
		}
	}
}

// TestAnalyzeHeaderScoring はヘッダーごとの採点ルールを1件ずつ固定します。
// 対象ヘッダーだけを設定し、そのヘッダーの得点・ステータス・アドバイスキーを検査します。
func TestAnalyzeHeaderScoring(t *testing.T) {
	allowLoopback(t)
	tests := []struct {
		header     string
		value      string
		wantScore  int
		wantStatus string
		wantAdvice string // 空文字列はアドバイスなし（Advice == nil）を意味します
	}{
		{"Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload", 20, "good", ""},
		{"Strict-Transport-Security", "max-age=0", 5, "warning", msg.HeaderHSTSAdviceMaxAgeZero},
		{"Strict-Transport-Security", "max-age=31536000; includeSubDomains", 15, "warning", msg.HeaderHSTSAdviceNoPreload},
		{"Strict-Transport-Security", "max-age=31536000", 10, "warning", msg.HeaderHSTSAdviceNoSubdomains},

		{"Content-Security-Policy", "default-src 'self'", 25, "good", ""},
		{"Content-Security-Policy", "default-src 'self' 'unsafe-inline' 'unsafe-eval'", 5, "warning", msg.HeaderCSPAdviceUnsafeInlineEval},
		{"Content-Security-Policy", "default-src 'self' 'unsafe-inline'", 12, "warning", msg.HeaderCSPAdviceUnsafeEither},
		{"Content-Security-Policy", "script-src 'self'", 15, "warning", msg.HeaderCSPAdviceNoDefaultSrc},

		{"X-Frame-Options", "DENY", 10, "good", ""},
		{"X-Frame-Options", "sameorigin", 10, "good", ""},
		{"X-Frame-Options", "ALLOW-FROM https://example.com", 5, "warning", msg.HeaderXFrameOptionsAdviceWeakValue},

		{"X-Content-Type-Options", "nosniff", 10, "good", ""},
		{"X-Content-Type-Options", "sniff", 5, "warning", msg.HeaderXContentTypeAdviceNotNosniff},

		{"Referrer-Policy", "strict-origin-when-cross-origin", 10, "good", ""},
		// net/http がヘッダー値の前後の空白を落とすため、ルール側の
		// strings.TrimSpace はHTTP経由では到達しません。値はそのまま検査します。
		{"Referrer-Policy", "same-origin", 10, "good", ""},
		{"Referrer-Policy", "unsafe-url", 5, "warning", msg.HeaderReferrerPolicyAdviceWeakValue},

		{"Permissions-Policy", "camera=()", 10, "good", ""},

		{"X-XSS-Protection", "1; mode=block", 5, "good", ""},
		{"X-XSS-Protection", "0", 2, "warning", msg.HeaderXXSSProtectionAdviceWeakValue},

		{"Cache-Control", "no-store", 10, "good", ""},
		{"Cache-Control", "no-cache", 7, "warning", msg.HeaderCacheControlAdviceAddNoStore},
		{"Cache-Control", "private", 7, "warning", msg.HeaderCacheControlAdviceAddNoStore},
		{"Cache-Control", "max-age=60", 3, "warning", msg.HeaderCacheControlAdviceWeakValue},
	}

	for _, tc := range tests {
		t.Run(tc.header+"="+tc.value, func(t *testing.T) {
			srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(tc.header, tc.value)
				w.WriteHeader(http.StatusOK)
			})

			got, err := Analyze(context.Background(), srv.URL)
			if err != nil {
				t.Fatalf("Analyze() が失敗しました: %v", err)
			}

			h := headerByName(t, got.Headers, tc.header)
			if h.Score != tc.wantScore {
				t.Errorf("Score = %d, want %d", h.Score, tc.wantScore)
			}
			if h.Status != tc.wantStatus {
				t.Errorf("Status = %q, want %q", h.Status, tc.wantStatus)
			}
			if h.Value != tc.value {
				t.Errorf("Value = %q, want %q", h.Value, tc.value)
			}
			switch {
			case tc.wantAdvice == "" && h.Advice != nil:
				t.Errorf("Advice = %q, want nil", h.Advice.Key)
			case tc.wantAdvice != "" && h.Advice == nil:
				t.Errorf("Advice = nil, want %q", tc.wantAdvice)
			case tc.wantAdvice != "" && h.Advice.Key != tc.wantAdvice:
				t.Errorf("Advice = %q, want %q", h.Advice.Key, tc.wantAdvice)
			}
		})
	}
}

// TestAnalyzeFollowsRedirect はリダイレクト先のヘッダーを評価し、
// FinalURL に最終的なURLが入ることを確認します。
func TestAnalyzeFollowsRedirect(t *testing.T) {
	allowLoopback(t)
	final := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	})
	start := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL, http.StatusFound)
	})

	got, err := Analyze(context.Background(), start.URL)
	if err != nil {
		t.Fatalf("Analyze() が失敗しました: %v", err)
	}

	if got.URL != start.URL {
		t.Errorf("URL = %q, want %q（要求したURLがそのまま入るべきです）", got.URL, start.URL)
	}
	if !strings.HasPrefix(got.FinalURL, final.URL) {
		t.Errorf("FinalURL = %q, %q で始まるべきです", got.FinalURL, final.URL)
	}
	if h := headerByName(t, got.Headers, "X-Content-Type-Options"); !h.Present {
		t.Error("リダイレクト先のヘッダーが評価されていません")
	}
}

func TestAnalyzeInvalidURL(t *testing.T) {
	if _, err := Analyze(context.Background(), "http://exa mple.com"); err == nil {
		t.Fatal("不正なURLでもエラーになりませんでした")
	}
}

func TestAnalyzeRequestFailure(t *testing.T) {
	allowLoopback(t)
	if _, err := Analyze(context.Background(), deadURL(t)); err == nil {
		t.Fatal("接続できないURLでもエラーになりませんでした")
	}
}

func TestAnalyzeContextCanceled(t *testing.T) {
	allowLoopback(t)
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := Analyze(ctx, srv.URL); !errors.Is(err, context.Canceled) {
		t.Fatalf("エラー = %v, context.Canceled を含むべきです", err)
	}
}

// TestAnalyzeBlocksPrivateAddress は許可設定がない場合に、
// ループバックへのスキャンが SSRF 保護で止まることを確認します。
func TestAnalyzeBlocksPrivateAddress(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	// allowLoopback を呼ばないので、ここでは拒否されるのが正しい挙動です。
	t.Setenv("SHIELDSCAN_ALLOW_PRIVATE", "")

	_, err := Analyze(context.Background(), srv.URL)
	if err == nil {
		t.Fatal("プライベートアドレスへのスキャンが通ってしまいました")
	}
	if !errors.Is(err, safehttp.ErrBlockedAddress) {
		t.Fatalf("エラー = %v, safehttp.ErrBlockedAddress を含むべきです", err)
	}
}

// TestAnalyzeOverHTTPS はHTTPS接続で TLSEnabled が立つことを確認します。
func TestAnalyzeOverHTTPS(t *testing.T) {
	allowLoopback(t)
	ca := newTestCA(t)
	ca.trust(t)
	srv := newTLSServer(t, ca.issue(t, leafOptions{}), 0, 0, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		w.WriteHeader(http.StatusOK)
	})

	got, err := Analyze(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Analyze() が失敗しました: %v", err)
	}
	if !got.TLSEnabled {
		t.Error("TLSEnabled = false, HTTPS では true になるべきです")
	}
	if h := headerByName(t, got.Headers, "Strict-Transport-Security"); h.Score != 20 {
		t.Errorf("HSTS の Score = %d, want 20", h.Score)
	}
}
