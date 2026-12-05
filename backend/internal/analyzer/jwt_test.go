package analyzer

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nobuo-miura/shieldscan/internal/msg"
)

func TestToInt64(t *testing.T) {
	tests := []struct {
		input interface{}
		want  int64
		ok    bool
	}{
		{float64(1234567890), 1234567890, true},
		{int64(42), 42, true},
		{nil, 0, false},
		{"string", 0, false},
		// 小数点以下は切り捨てる。JSON の数値は float64 で届くため起こりうる。
		{float64(1234567890.9), 1234567890, true},
		{json.Number("1234567890"), 1234567890, true},
		// int64 に収まらない値と整数でない値は変換できない。
		{json.Number("1.5"), 0, false},
		{json.Number("99999999999999999999"), 0, false},
		{json.Number("abc"), 0, false},
		{int(42), 0, false},
		{true, 0, false},
		{map[string]interface{}{}, 0, false},
	}
	for _, tc := range tests {
		got, ok := toInt64(tc.input)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("toInt64(%v) = (%d, %v), want (%d, %v)", tc.input, got, ok, tc.want, tc.ok)
		}
	}
}

func TestAnalyzeJWT_InvalidFormat(t *testing.T) {
	result, err := AnalyzeJWT("notajwt")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ParseError == nil {
		t.Fatal("expected ParseError for invalid JWT, got nil")
	}
	if result.ParseError.Key != msg.JWTParseErrorInvalidParts {
		t.Errorf("ParseError.Key = %q, want %q", result.ParseError.Key, msg.JWTParseErrorInvalidParts)
	}
}

func TestAnalyzeJWT_AlgNone(t *testing.T) {
	// header: {"alg":"none","typ":"JWT"}, payload: {"sub":"1"}, signature: empty
	token := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0."
	result, err := AnalyzeJWT(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	found := false
	for _, f := range result.Findings {
		if f.Severity == "critical" && f.Title.Key == msg.JWTAlgNoneTitle {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected critical finding for alg:none, but not found")
	}
}

func TestAnalyzeJWT_NoExp(t *testing.T) {
	// header: {"alg":"HS256","typ":"JWT"}, payload: {"sub":"1"} (no exp)
	token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abc"
	result, err := AnalyzeJWT(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	found := false
	for _, f := range result.Findings {
		if f.Severity == "high" && f.Title.Key == msg.JWTNoExpTitle {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected high finding for missing exp claim, but not found")
	}
}

// TestAnalyzeJWT_ParamsAreEmbedded はパラメータ付きメッセージに
// 差し込み値が載ることを確認します。
func TestAnalyzeJWT_ParamsAreEmbedded(t *testing.T) {
	// header: {"alg":"HS256","typ":"JWT"}, payload: {"sub":"1"} (no exp)
	token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abc"
	result, err := AnalyzeJWT(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, f := range result.Findings {
		if f.Title.Key != msg.JWTAlgSymmetricTitle {
			continue
		}
		if got := f.Title.Params["alg"]; got != "HS256" {
			t.Errorf("params[alg] = %v, want HS256", got)
		}
		return
	}
	t.Errorf("expected a %s finding, but not found", msg.JWTAlgSymmetricTitle)
}

// makeJWT はヘッダーとペイロードから JWT 形式の文字列を組み立てます。
// 署名は検証しないため、ダミーの文字列を置きます。
func makeJWT(t *testing.T, header, payload map[string]interface{}) string {
	t.Helper()
	encode := func(v map[string]interface{}) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("JSON へ変換できません: %v", err)
		}
		// 実際の JWT と同じくパディングなしの Base64URL を使います。
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return encode(header) + "." + encode(payload) + ".signature"
}

// jwtFindingKeys は findings からタイトルの翻訳キーを取り出します。
func jwtFindingKeys(fs []JWTFinding) []string {
	keys := make([]string, 0, len(fs))
	for _, f := range fs {
		keys = append(keys, f.Title.Key)
	}
	return keys
}

// jwtFindingByKey は findings から指定したキーの1件を取り出します。
func jwtFindingByKey(t *testing.T, fs []JWTFinding, key string) JWTFinding {
	t.Helper()
	for _, f := range fs {
		if f.Title.Key == key {
			return f
		}
	}
	t.Fatalf("finding %q がありません（実際: %v）", key, jwtFindingKeys(fs))
	return JWTFinding{}
}

// validExp は30日以内に切れる exp を返します。期限関連の finding が付かない値です。
func validExp() int64 { return time.Now().Add(24 * time.Hour).Unix() }

func TestAnalyzeJWTAlgorithms(t *testing.T) {
	tests := []struct {
		name         string
		header       map[string]interface{}
		wantKey      string // 空文字列は alg に関する finding が付かないことを意味します
		wantSeverity string
		wantAlgParam string
	}{
		{
			name:    "alg が none",
			header:  map[string]interface{}{"alg": "none", "typ": "JWT"},
			wantKey: msg.JWTAlgNoneTitle, wantSeverity: "critical",
		},
		{
			name:    "alg が大文字の NONE でも検出する",
			header:  map[string]interface{}{"alg": "NONE"},
			wantKey: msg.JWTAlgNoneTitle, wantSeverity: "critical",
		},
		{
			name:    "alg が空文字",
			header:  map[string]interface{}{"alg": ""},
			wantKey: msg.JWTAlgNoneTitle, wantSeverity: "critical",
		},
		{
			name:    "alg がない",
			header:  map[string]interface{}{"typ": "JWT"},
			wantKey: msg.JWTAlgNoneTitle, wantSeverity: "critical",
		},
		{
			name:    "alg が文字列でない",
			header:  map[string]interface{}{"alg": 256},
			wantKey: msg.JWTAlgNoneTitle, wantSeverity: "critical",
		},
		{
			name:    "対称鍵 HS256",
			header:  map[string]interface{}{"alg": "HS256"},
			wantKey: msg.JWTAlgSymmetricTitle, wantSeverity: "info", wantAlgParam: "HS256",
		},
		{
			name:    "対称鍵 hs512（小文字でも判定する）",
			header:  map[string]interface{}{"alg": "hs512"},
			wantKey: msg.JWTAlgSymmetricTitle, wantSeverity: "info", wantAlgParam: "hs512",
		},
		{
			name:    "非対称鍵 RS256",
			header:  map[string]interface{}{"alg": "RS256"},
			wantKey: msg.JWTAlgAsymmetricTitle, wantSeverity: "info", wantAlgParam: "RS256",
		},
		{
			name:    "非対称鍵 ES256",
			header:  map[string]interface{}{"alg": "ES256"},
			wantKey: msg.JWTAlgAsymmetricTitle, wantSeverity: "info", wantAlgParam: "ES256",
		},
		{
			name:   "一覧にない alg には finding を付けない",
			header: map[string]interface{}{"alg": "RS512"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			token := makeJWT(t, tc.header, map[string]interface{}{"exp": validExp()})
			got, err := AnalyzeJWT(token)
			if err != nil {
				t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
			}
			if got.ParseError != nil {
				t.Fatalf("ParseError = %+v, want nil", *got.ParseError)
			}

			algKeys := []string{msg.JWTAlgNoneTitle, msg.JWTAlgSymmetricTitle, msg.JWTAlgAsymmetricTitle}
			keys := jwtFindingKeys(got.Findings)
			if tc.wantKey == "" {
				for _, k := range algKeys {
					if slices.Contains(keys, k) {
						t.Errorf("alg の finding %q が付いています（実際: %v）", k, keys)
					}
				}
				return
			}

			f := jwtFindingByKey(t, got.Findings, tc.wantKey)
			if f.Severity != tc.wantSeverity {
				t.Errorf("Severity = %q, want %q", f.Severity, tc.wantSeverity)
			}
			if tc.wantAlgParam != "" && f.Title.Params["alg"] != tc.wantAlgParam {
				t.Errorf("Params[alg] = %v, want %q", f.Title.Params["alg"], tc.wantAlgParam)
			}
		})
	}
}

func TestAnalyzeJWTKidInjection(t *testing.T) {
	tests := []struct {
		name string
		kid  interface{}
		want bool
	}{
		{"シングルクォート", "key'1", true},
		{"ダブルクォート", `key"1`, true},
		{"SQLコメント", "key--1", true},
		{"セミコロン", "key;1", true},
		{"スラッシュ", "keys/1", true},
		{"バックスラッシュ", `keys\1`, true},
		{"親ディレクトリ参照", "../../etc/passwd", true},
		{"通常の鍵ID", "key-2026-01", false},
		{"空文字", "", false},
		{"文字列でない", 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			header := map[string]interface{}{"alg": "HS256", "kid": tc.kid}
			got, err := AnalyzeJWT(makeJWT(t, header, map[string]interface{}{"exp": validExp()}))
			if err != nil {
				t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
			}

			keys := jwtFindingKeys(got.Findings)
			found := slices.Contains(keys, msg.JWTKidInjectionTitle)
			if found != tc.want {
				t.Fatalf("kid インジェクションの検出 = %v, want %v（実際: %v）", found, tc.want, keys)
			}
			if !tc.want {
				return
			}
			f := jwtFindingByKey(t, got.Findings, msg.JWTKidInjectionTitle)
			if f.Severity != "critical" {
				t.Errorf("Severity = %q, want %q", f.Severity, "critical")
			}
			if f.Description.Params["kid"] != tc.kid {
				t.Errorf("Params[kid] = %v, want %v", f.Description.Params["kid"], tc.kid)
			}
		})
	}
}

// TestAnalyzeJWTKidInjectionReportedOnce は、怪しい文字が複数あっても
// finding が1件だけになることを確認します。
func TestAnalyzeJWTKidInjectionReportedOnce(t *testing.T) {
	header := map[string]interface{}{"alg": "HS256", "kid": `../'; DROP TABLE keys`}
	got, err := AnalyzeJWT(makeJWT(t, header, map[string]interface{}{"exp": validExp()}))
	if err != nil {
		t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
	}
	count := 0
	for _, k := range jwtFindingKeys(got.Findings) {
		if k == msg.JWTKidInjectionTitle {
			count++
		}
	}
	if count != 1 {
		t.Errorf("kid の finding が %d 件、want 1 件", count)
	}
}

func TestAnalyzeJWTExpiry(t *testing.T) {
	const dateTimeFormat = "2006-01-02 15:04:05 MST"
	tests := []struct {
		name        string
		exp         interface{} // time.Duration は判定時刻からの差分、nil は exp の省略
		wantKey     string      // 空文字列は期限関連の finding が付かないことを意味します
		wantExpired bool
	}{
		{"期限切れ", -time.Hour, msg.JWTExpiredTitle, true},
		{"有効期限内", 24 * time.Hour, "", false},
		{"有効期限までちょうど30日", 30 * 24 * time.Hour, "", false},
		{"有効期限まで30日と1秒", 30*24*time.Hour + time.Second, msg.JWTLongExpiryTitle, false},
		{"exp がない", nil, msg.JWTNoExpTitle, false},
		{"exp が文字列", "1234567890", msg.JWTNoExpTitle, false},
		{"exp が小数", -time.Hour + 500*time.Millisecond, msg.JWTExpiredTitle, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				payload := map[string]interface{}{"sub": "1"}
				wantExpiresAt := ""
				switch exp := tc.exp.(type) {
				case time.Duration:
					expiresAt := time.Now().Add(exp)
					payload["exp"] = float64(expiresAt.Unix()) + float64(expiresAt.Nanosecond())/float64(time.Second)
					wantExpiresAt = expiresAt.Local().Format(dateTimeFormat)
				case string:
					payload["exp"] = exp
				}

				got, err := AnalyzeJWT(makeJWT(t, map[string]interface{}{"alg": "HS256"}, payload))
				if err != nil {
					t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
				}

				if got.Expired != tc.wantExpired {
					t.Errorf("Expired = %v, want %v", got.Expired, tc.wantExpired)
				}
				if got.ExpiresAt != wantExpiresAt {
					t.Errorf("ExpiresAt = %q, want %q", got.ExpiresAt, wantExpiresAt)
				}

				expiryKeys := []string{msg.JWTExpiredTitle, msg.JWTLongExpiryTitle, msg.JWTNoExpTitle}
				keys := jwtFindingKeys(got.Findings)
				for _, k := range expiryKeys {
					if slices.Contains(keys, k) != (k == tc.wantKey) {
						t.Errorf("finding %q の有無が想定と違います（実際: %v, want %q）", k, keys, tc.wantKey)
					}
				}

				if tc.wantKey == msg.JWTExpiredTitle || tc.wantKey == msg.JWTLongExpiryTitle {
					f := jwtFindingByKey(t, got.Findings, tc.wantKey)
					if f.Description.Params["expires_at"] != wantExpiresAt {
						t.Errorf("Params[expires_at] = %v, want %q", f.Description.Params["expires_at"], wantExpiresAt)
					}
				}
			})
		})
	}
}

func TestAnalyzeJWTIssuedAt(t *testing.T) {
	iat := time.Now().Add(-time.Hour).Unix()
	payload := map[string]interface{}{"exp": validExp(), "iat": iat}
	got, err := AnalyzeJWT(makeJWT(t, map[string]interface{}{"alg": "HS256"}, payload))
	if err != nil {
		t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
	}
	want := time.Unix(iat, 0).Format("2006-01-02 15:04:05 MST")
	if got.IssuedAt != want {
		t.Errorf("IssuedAt = %q, want %q", got.IssuedAt, want)
	}

	// iat がなければ空文字のまま。
	noIat, err := AnalyzeJWT(makeJWT(t, map[string]interface{}{"alg": "HS256"}, map[string]interface{}{"exp": validExp()}))
	if err != nil {
		t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
	}
	if noIat.IssuedAt != "" {
		t.Errorf("IssuedAt = %q, want 空文字", noIat.IssuedAt)
	}
}

func TestAnalyzeJWTNotBefore(t *testing.T) {
	tests := []struct {
		name string
		nbf  interface{}
		want bool
	}{
		{"nbf が未来", time.Now().Add(time.Hour).Unix(), true},
		{"nbf が過去", time.Now().Add(-time.Hour).Unix(), false},
		{"nbf がない", nil, false},
		{"nbf が文字列", "later", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]interface{}{"exp": validExp()}
			if tc.nbf != nil {
				payload["nbf"] = tc.nbf
			}
			got, err := AnalyzeJWT(makeJWT(t, map[string]interface{}{"alg": "HS256"}, payload))
			if err != nil {
				t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
			}

			keys := jwtFindingKeys(got.Findings)
			found := slices.Contains(keys, msg.JWTNbfFutureTitle)
			if found != tc.want {
				t.Fatalf("nbf の検出 = %v, want %v（実際: %v）", found, tc.want, keys)
			}
			if !tc.want {
				return
			}
			f := jwtFindingByKey(t, got.Findings, msg.JWTNbfFutureTitle)
			if f.Severity != "warning" {
				t.Errorf("Severity = %q, want %q", f.Severity, "warning")
			}
			want := time.Unix(tc.nbf.(int64), 0).Format("2006-01-02 15:04:05")
			if f.Description.Params["not_before"] != want {
				t.Errorf("Params[not_before] = %v, want %q", f.Description.Params["not_before"], want)
			}
		})
	}
}

func TestAnalyzeJWTSensitiveClaims(t *testing.T) {
	tests := []struct {
		name  string
		claim string
		want  bool
	}{
		{"password", "password", true},
		{"passwd", "user_passwd", true},
		{"secret", "client_secret", true},
		{"credit_card", "credit_card_number", true},
		{"ssn", "ssn", true},
		{"token", "access_token", true},
		{"api_key", "api_key", true},
		{"大文字でも検出する", "PASSWORD", true},
		{"通常のクレーム", "sub", false},
		{"role", "role", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]interface{}{"exp": validExp(), tc.claim: "x"}
			got, err := AnalyzeJWT(makeJWT(t, map[string]interface{}{"alg": "HS256"}, payload))
			if err != nil {
				t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
			}

			keys := jwtFindingKeys(got.Findings)
			found := slices.Contains(keys, msg.JWTSensitiveClaimTitle)
			if found != tc.want {
				t.Fatalf("機密クレームの検出 = %v, want %v（実際: %v）", found, tc.want, keys)
			}
			if !tc.want {
				return
			}
			f := jwtFindingByKey(t, got.Findings, msg.JWTSensitiveClaimTitle)
			if f.Severity != "high" {
				t.Errorf("Severity = %q, want %q", f.Severity, "high")
			}
			if f.Description.IsZero() {
				t.Error("Description が空です")
			}
			if f.Title.Params["claim"] != tc.claim {
				t.Errorf("Params[claim] = %v, want %q", f.Title.Params["claim"], tc.claim)
			}
		})
	}
}

// TestAnalyzeJWTSensitiveClaimMatchesTwice は、1つのクレーム名が複数の
// キーワードに当てはまると finding も複数付く現状の挙動を記録します。
func TestAnalyzeJWTSensitiveClaimMatchesTwice(t *testing.T) {
	// "secret_token" は secret と token の両方に一致します。
	payload := map[string]interface{}{"exp": validExp(), "secret_token": "x"}
	got, err := AnalyzeJWT(makeJWT(t, map[string]interface{}{"alg": "HS256"}, payload))
	if err != nil {
		t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
	}
	count := 0
	for _, k := range jwtFindingKeys(got.Findings) {
		if k == msg.JWTSensitiveClaimTitle {
			count++
		}
	}
	if count != 2 {
		t.Errorf("機密クレームの finding が %d 件、現状の実装では 2 件（secret と token）", count)
	}
}

// TestAnalyzeJWTNoIssues は問題が1件もない場合に情報レベルの finding だけが付くことを確認します。
func TestAnalyzeJWTNoIssues(t *testing.T) {
	// RS512 は alg の判定一覧にないため finding が付かない。
	header := map[string]interface{}{"alg": "RS512", "typ": "JWT"}
	payload := map[string]interface{}{"sub": "1", "exp": validExp()}
	got, err := AnalyzeJWT(makeJWT(t, header, payload))
	if err != nil {
		t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
	}
	if want := []string{msg.JWTNoIssuesTitle}; !slices.Equal(jwtFindingKeys(got.Findings), want) {
		t.Fatalf("Findings = %v, want %v", jwtFindingKeys(got.Findings), want)
	}
	if got.Findings[0].Severity != "info" {
		t.Errorf("Severity = %q, want %q", got.Findings[0].Severity, "info")
	}
}

func TestAnalyzeJWTParseErrors(t *testing.T) {
	validPart := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))

	tests := []struct {
		name    string
		token   string
		wantKey string
	}{
		{"ピリオドがない", "notajwt", msg.JWTParseErrorInvalidParts},
		{"2要素しかない", "a.b", msg.JWTParseErrorInvalidParts},
		{"4要素ある", "a.b.c.d", msg.JWTParseErrorInvalidParts},
		{"空文字", "", msg.JWTParseErrorInvalidParts},
		{"ヘッダーがBase64として壊れている", "!!!." + validPart + ".sig", msg.JWTParseErrorHeaderDecode},
		{
			name:    "ヘッダーがJSONでない",
			token:   base64.RawURLEncoding.EncodeToString([]byte("not json")) + "." + validPart + ".sig",
			wantKey: msg.JWTParseErrorHeaderDecode,
		},
		{
			name:    "ヘッダーがJSONオブジェクトでない",
			token:   base64.RawURLEncoding.EncodeToString([]byte(`["alg"]`)) + "." + validPart + ".sig",
			wantKey: msg.JWTParseErrorHeaderDecode,
		},
		{"ペイロードがBase64として壊れている", validPart + ".!!!.sig", msg.JWTParseErrorPayloadDecode},
		{
			name:    "ペイロードがJSONオブジェクトでない",
			token:   validPart + "." + base64.RawURLEncoding.EncodeToString([]byte(`"sub"`)) + ".sig",
			wantKey: msg.JWTParseErrorPayloadDecode,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AnalyzeJWT(tc.token)
			if err != nil {
				// パース失敗はエラーではなく診断結果として返す設計。
				t.Fatalf("AnalyzeJWT() はエラーを返さない設計です: %v", err)
			}
			if got.ParseError == nil {
				t.Fatalf("ParseError = nil, want %q", tc.wantKey)
			}
			if got.ParseError.Key != tc.wantKey {
				t.Errorf("ParseError.Key = %q, want %q", got.ParseError.Key, tc.wantKey)
			}
			if len(got.Findings) != 0 {
				t.Errorf("Findings = %v, パース失敗時は空になるべきです", jwtFindingKeys(got.Findings))
			}
			if got.Raw != strings.TrimSpace(tc.token) {
				t.Errorf("Raw = %q, want %q", got.Raw, tc.token)
			}
			// デコードに失敗した理由は params に載る。
			if tc.wantKey != msg.JWTParseErrorInvalidParts {
				if reason, ok := got.ParseError.Params["error"].(string); !ok || reason == "" {
					t.Errorf("ParseError.Params[error] = %v, 理由が載るべきです", got.ParseError.Params["error"])
				}
			}
		})
	}
}

// TestAnalyzeJWTTrimsWhitespace は、コピー&ペーストで混じる前後の空白を無視することを確認します。
func TestAnalyzeJWTTrimsWhitespace(t *testing.T) {
	token := makeJWT(t, map[string]interface{}{"alg": "HS256"}, map[string]interface{}{"exp": validExp()})
	got, err := AnalyzeJWT("  \n\t" + token + " \n")
	if err != nil {
		t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
	}
	if got.ParseError != nil {
		t.Fatalf("ParseError = %+v, 前後の空白は無視されるべきです", *got.ParseError)
	}
	if got.Raw != token {
		t.Errorf("Raw = %q, want %q", got.Raw, token)
	}
}

// TestAnalyzeJWTKeepsClaims はヘッダーとペイロードがそのまま結果に載ることを確認します。
func TestAnalyzeJWTKeepsClaims(t *testing.T) {
	header := map[string]interface{}{"alg": "HS256", "typ": "JWT", "kid": "key-1"}
	payload := map[string]interface{}{"sub": "1234567890", "name": "Alice", "exp": validExp()}
	got, err := AnalyzeJWT(makeJWT(t, header, payload))
	if err != nil {
		t.Fatalf("AnalyzeJWT() が失敗しました: %v", err)
	}
	if got.Header["typ"] != "JWT" || got.Header["kid"] != "key-1" {
		t.Errorf("Header = %v, 元のヘッダーが載るべきです", got.Header)
	}
	if got.Payload["sub"] != "1234567890" || got.Payload["name"] != "Alice" {
		t.Errorf("Payload = %v, 元のペイロードが載るべきです", got.Payload)
	}
	if got.ScannedAt.IsZero() {
		t.Error("ScannedAt が設定されていません")
	}
}

func TestDecodeJWTPart(t *testing.T) {
	// パディングを落とした Base64URL の長さが 4 で割った余りごとに分岐するため、
	// 余り 0 / 2 / 3 のそれぞれを通す（余り 1 は Base64 として成立しない）。
	lengths := map[int]string{}
	for _, name := range []string{"ab", "abc", "abcd"} {
		raw := fmt.Sprintf(`{"k":%q}`, name)
		encoded := base64.RawURLEncoding.EncodeToString([]byte(raw))
		lengths[len(encoded)%4] = name
		t.Run(fmt.Sprintf("パディング補完 余り%d", len(encoded)%4), func(t *testing.T) {
			got, err := decodeJWTPart(encoded)
			if err != nil {
				t.Fatalf("decodeJWTPart(%q) が失敗しました: %v", encoded, err)
			}
			if got["k"] != name {
				t.Errorf("k = %v, want %q", got["k"], name)
			}
		})
	}
	for _, rem := range []int{0, 2, 3} {
		if _, ok := lengths[rem]; !ok {
			t.Errorf("余り %d のケースを通していません", rem)
		}
	}

	// 標準 Base64 にしか現れない + と / を含む文字列も受け取れる。
	t.Run("標準Base64へのフォールバック", func(t *testing.T) {
		for _, value := range []string{"???", "<<>>"} {
			raw := fmt.Sprintf(`{"k":%q}`, value)
			std := strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(raw)), "=")
			if !strings.ContainsAny(std, "+/") {
				t.Fatalf("%q の標準Base64に + も / も含まれません: %s", value, std)
			}
			got, err := decodeJWTPart(std)
			if err != nil {
				t.Fatalf("decodeJWTPart(%q) が失敗しました: %v", std, err)
			}
			if got["k"] != value {
				t.Errorf("k = %v, want %q", got["k"], value)
			}
		}
	})

	t.Run("エラーになる入力", func(t *testing.T) {
		tests := []struct {
			name  string
			input string
		}{
			{"Base64として壊れている", "!!!!"},
			{"JSONでない", base64.RawURLEncoding.EncodeToString([]byte("not json"))},
			{"JSONオブジェクトでない", base64.RawURLEncoding.EncodeToString([]byte(`[1,2]`))},
			{"空文字", ""},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := decodeJWTPart(tc.input); err == nil {
					t.Errorf("decodeJWTPart(%q) がエラーを返しませんでした", tc.input)
				}
			})
		}
	})
}
