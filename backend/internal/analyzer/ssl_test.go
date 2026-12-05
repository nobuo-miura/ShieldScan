package analyzer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nobuo-miura/shieldscan/internal/msg"
	"github.com/nobuo-miura/shieldscan/internal/safehttp"
)

// selfSignedCert は 127.0.0.1 向けの自己署名証明書を生成します。
// checkLegacyTLS は InsecureSkipVerify で接続するため、信頼されていなくても構いません。
func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("鍵の生成に失敗しました: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("証明書の生成に失敗しました: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// newTLSListener は指定したTLSバージョンだけを受け付けるサーバーを起動し、
// ホストとポートを返します。ハンドシェイクが済んだ接続はすぐ閉じます。
func newTLSListener(t *testing.T, minVersion, maxVersion uint16) (string, string) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{selfSignedCert(t)},
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
	})
	if err != nil {
		t.Fatalf("TLSリスナーの起動に失敗しました: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.HandshakeContext(context.Background())
				}
			}()
		}
	}()

	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("アドレスの分解に失敗しました: %v", err)
	}
	return host, port
}

// deadTCPAddr は誰も待ち受けていない 127.0.0.1 のホストとポートを返します。
func deadTCPAddr(t *testing.T) (string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("リスナーの起動に失敗しました: %v", err)
	}
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("アドレスの分解に失敗しました: %v", err)
	}
	_ = ln.Close()
	return host, port
}

func TestTLSVersionName(t *testing.T) {
	tests := []struct {
		version uint16
		want    string
	}{
		{tls.VersionTLS10, "TLS 1.0"},
		{tls.VersionTLS11, "TLS 1.1"},
		{tls.VersionTLS12, "TLS 1.2"},
		{tls.VersionTLS13, "TLS 1.3"},
		{0x0300, "Unknown (0x0300)"},
		{0, "Unknown (0x0000)"},
	}
	for _, tc := range tests {
		if got := tlsVersionName(tc.version); got != tc.want {
			t.Errorf("tlsVersionName(0x%04x) = %q, want %q", tc.version, got, tc.want)
		}
	}
}

func TestIsWeakCipher(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"TLS_RSA_WITH_RC4_128_SHA", true},
		{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", true},
		{"TLS_RSA_WITH_DES_CBC_SHA", true},
		{"TLS_RSA_EXPORT_WITH_RC4_40_MD5", true},
		{"TLS_RSA_WITH_NULL_SHA", true},
		{"TLS_DH_anon_WITH_AES_128_CBC_SHA", true},
		{"TLS_AES_128_GCM_SHA256", false},
		{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", false},
		{"TLS_CHACHA20_POLY1305_SHA256", false},
	}
	for _, tc := range tests {
		if got := isWeakCipher(tc.name); got != tc.want {
			t.Errorf("isWeakCipher(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCheckWeakKey(t *testing.T) {
	tests := []struct {
		algorithm x509.PublicKeyAlgorithm
		wantKey   string // 空文字列は finding を追加しないことを意味します
	}{
		{x509.RSA, msg.SSLRSAKeyTitle},
		{x509.ECDSA, msg.SSLECDSAKeyTitle},
		{x509.Ed25519, ""},
		{x509.UnknownPublicKeyAlgorithm, ""},
	}
	for _, tc := range tests {
		var findings []SSLFinding
		checkWeakKey(&x509.Certificate{PublicKeyAlgorithm: tc.algorithm}, &findings)

		if tc.wantKey == "" {
			if len(findings) != 0 {
				t.Errorf("%v: findings = %v, want なし", tc.algorithm, findingTitleKeys(findings))
			}
			continue
		}
		if len(findings) != 1 {
			t.Errorf("%v: findings の件数 = %d, want 1", tc.algorithm, len(findings))
			continue
		}
		if findings[0].Title.Key != tc.wantKey {
			t.Errorf("%v: Title = %q, want %q", tc.algorithm, findings[0].Title.Key, tc.wantKey)
		}
		if findings[0].Severity != "info" {
			t.Errorf("%v: Severity = %q, want %q", tc.algorithm, findings[0].Severity, "info")
		}
	}
}

// TestCheckSSLConnectError は接続できない相手に対して、
// エラーではなく ConnectError を載せた結果を返すことを確認します。
func TestCheckSSLConnectError(t *testing.T) {
	allowLoopback(t)
	host, port := deadTCPAddr(t)

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckSSL() はエラーを返さない設計です: %v", err)
	}
	if got.ConnectError == nil {
		t.Fatal("ConnectError = nil, 接続失敗時は設定されるべきです")
	}
	if got.ConnectError.Key != msg.SSLConnectError {
		t.Errorf("ConnectError.Key = %q, want %q", got.ConnectError.Key, msg.SSLConnectError)
	}
	if got.Host != host || got.Port != port {
		t.Errorf("Host/Port = %q/%q, want %q/%q", got.Host, got.Port, host, port)
	}
	if got.TLSVersion != "" || got.CipherSuite != "" || got.Cert != nil {
		t.Errorf("接続失敗時に TLS 情報が入っています: version=%q cipher=%q cert=%+v",
			got.TLSVersion, got.CipherSuite, got.Cert)
	}
	if len(got.Findings) != 0 {
		t.Errorf("Findings = %v, 接続失敗時は空になるべきです", findingTitleKeys(got.Findings))
	}
}

// TestCheckSSLDefaultPort は port が空のとき 443 を使うことを確認します。
// 443 に何かが待ち受けている環境もあるため、結果の Port だけを検査します。
func TestCheckSSLDefaultPort(t *testing.T) {
	allowLoopback(t)
	got, err := CheckSSL(context.Background(), "127.0.0.1", "")
	if err != nil {
		t.Fatalf("CheckSSL() が失敗しました: %v", err)
	}
	if got.Port != "443" {
		t.Errorf("Port = %q, want %q", got.Port, "443")
	}
}

// TestCheckSSLSelfSignedCertificate は自己署名証明書が接続エラーではなく
// finding として報告されることを確認します。
func TestCheckSSLSelfSignedCertificate(t *testing.T) {
	allowLoopback(t)
	// trust を呼ばないので、この証明書はOSの信頼ストアから検証できません。
	srv := newTLSServer(t, selfSignedCert(t), tls.VersionTLS13, tls.VersionTLS13, nil)
	host, port := hostPort(t, srv.URL)

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckSSL() が失敗しました: %v", err)
	}
	if got.ConnectError != nil {
		t.Fatalf("ConnectError = %+v, 証明書の問題は finding で報告するべきです", *got.ConnectError)
	}
	if got.Cert == nil {
		t.Fatal("Cert = nil, 証明書情報が入るべきです")
	}
	if !got.Cert.SelfSigned {
		t.Error("Cert.SelfSigned = false, want true")
	}

	keys := findingTitleKeys(got.Findings)
	if !slices.Contains(keys, msg.SSLSelfSignedTitle) {
		t.Errorf("finding %q がありません（実際: %v）", msg.SSLSelfSignedTitle, keys)
	}
	// 自己署名のほうが具体的なので、発行者不明の finding は重ねません。
	if slices.Contains(keys, msg.SSLUntrustedIssuerTitle) {
		t.Errorf("自己署名の証明書に発行者不明の finding が重なっています（実際: %v）", keys)
	}
}

// TestCheckSSLUntrustedIssuer は、信頼されていないCAが発行した証明書を
// 発行者不明の finding として報告することを確認します。
func TestCheckSSLUntrustedIssuer(t *testing.T) {
	allowLoopback(t)
	// 明示的なルートを使い、OS によるエラー分類の違いに依存させません。
	newTestCA(t).trust(t)
	ca := newTestCA(t)
	srv := newTLSServer(t, ca.issue(t, leafOptions{}), tls.VersionTLS13, tls.VersionTLS13, nil)
	host, port := hostPort(t, srv.URL)

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckSSL() が失敗しました: %v", err)
	}
	if got.ConnectError != nil {
		t.Fatalf("ConnectError = %+v, 証明書の問題は finding で報告するべきです", *got.ConnectError)
	}
	if got.Cert == nil {
		t.Fatal("Cert = nil")
	}
	if got.Cert.SelfSigned {
		t.Error("Cert.SelfSigned = true, CAが発行した証明書では false になるべきです")
	}

	f := findingByKey(t, got.Findings, msg.SSLUntrustedIssuerTitle)
	if f.Severity != "high" {
		t.Errorf("Severity = %q, want %q", f.Severity, "high")
	}
	if got, ok := f.Description.Params["error"].(string); !ok || got == "" {
		t.Errorf("Description.Params[error] に検証理由がありません: %v", f.Description.Params)
	}
	if slices.Contains(findingTitleKeys(got.Findings), msg.SSLSelfSignedTitle) {
		t.Error("CAが発行した証明書に自己署名の finding が付いています")
	}
}

func TestCheckSSLUntrustedWithSystemRoots(t *testing.T) {
	allowLoopback(t)
	ca := newTestCA(t)
	srv := newTLSServer(t, ca.issue(t, leafOptions{}), 0, 0, nil)
	host, port := hostPort(t, srv.URL)

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil || got.ConnectError != nil {
		t.Fatalf("証明書の診断に失敗しました: %+v, %v", got, err)
	}
	// OS がエラーを分類できない場合は、汎用の検証失敗に元の理由が残ります。
	for _, f := range got.Findings {
		if f.Title.Key == msg.SSLUntrustedIssuerTitle || f.Title.Key == msg.SSLVerifyFailedTitle {
			if reason, ok := f.Description.Params["error"].(string); !ok || reason == "" {
				t.Errorf("検証理由がありません: %+v", f)
			}
			return
		}
	}
	t.Errorf("チェーン検証の失敗が報告されていません: %v", findingTitleKeys(got.Findings))
}

func TestCheckSSLSameSubjectAndIssuer(t *testing.T) {
	allowLoopback(t)
	ca := newTestCA(t)
	ca.trust(t)
	// 識別名が同じでも、リーフは別の鍵を持ち、CA の鍵で署名されています。
	srv := newTLSServer(t, ca.issue(t, leafOptions{commonName: ca.cert.Subject.CommonName}), 0, 0, nil)
	host, port := hostPort(t, srv.URL)

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil || got.ConnectError != nil || got.Cert == nil {
		t.Fatalf("証明書の診断に失敗しました: %+v, %v", got, err)
	}
	if got.Cert.Subject != got.Cert.Issuer || got.Cert.SelfSigned {
		t.Errorf("同じ識別名の CA が署名した証明書を自己署名と区別できません: %+v", got.Cert)
	}
	keys := findingTitleKeys(got.Findings)
	for _, unwanted := range []string{msg.SSLSelfSignedTitle, msg.SSLUntrustedIssuerTitle, msg.SSLVerifyFailedTitle} {
		if slices.Contains(keys, unwanted) {
			t.Errorf("信頼された証明書に finding %q が付いています: %v", unwanted, keys)
		}
	}
}

func TestCheckSSLHostnameAndChain(t *testing.T) {
	allowLoopback(t)
	root := newTestCA(t)
	root.trust(t)
	intermediate := newTestAuthority(t, "ShieldScan Intermediate CA", root)
	leaf := intermediate.issue(t, leafOptions{dnsNames: []string{"other.example"}})

	for _, presentIntermediate := range []bool{false, true} {
		t.Run(fmt.Sprintf("中間証明書を提示=%t", presentIntermediate), func(t *testing.T) {
			cert := leaf
			if presentIntermediate {
				cert.Certificate = [][]byte{leaf.Certificate[0], intermediate.cert.Raw}
			}
			srv := newTLSServer(t, cert, 0, 0, nil)
			host, port := hostPort(t, srv.URL)

			got, err := CheckSSL(context.Background(), host, port)
			if err != nil || got.ConnectError != nil {
				t.Fatalf("証明書の診断に失敗しました: %+v, %v", got, err)
			}
			findingByKey(t, got.Findings, msg.SSLHostnameMismatchTitle)
			keys := findingTitleKeys(got.Findings)
			if slices.Contains(keys, msg.SSLUntrustedIssuerTitle) == presentIntermediate || slices.Contains(keys, msg.SSLVerifyFailedTitle) {
				t.Errorf("チェーンの診断結果が不正です: %v", keys)
			}
		})
	}
}

// TestCheckSSLBlocksPrivateAddress は許可設定がない場合に、
// ループバックへのTLS接続が SSRF 保護で止まることを確認します。
func TestCheckSSLBlocksPrivateAddress(t *testing.T) {
	host, port := newTLSListener(t, tls.VersionTLS12, tls.VersionTLS13)
	t.Setenv("SHIELDSCAN_ALLOW_PRIVATE", "")

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckSSL() はエラーを返さない設計です: %v", err)
	}
	if got.ConnectError == nil {
		t.Fatal("ConnectError = nil, プライベートアドレスは拒否されるべきです")
	}
	detail, _ := got.ConnectError.Params["error"].(string)
	if !strings.Contains(detail, safehttp.ErrBlockedAddress.Error()) {
		t.Errorf("ConnectError の詳細 = %q, SSRF 拒否の理由を含むべきです", detail)
	}
}

// TestCheckLegacyTLSAccepted は廃止済みプロトコルを受け入れるサーバーに
// finding が付くことを確認します。
func TestCheckLegacyTLSAccepted(t *testing.T) {
	allowLoopback(t)
	tests := []struct {
		name     string
		version  uint16
		protocol string
	}{
		{"TLS 1.0", tls.VersionTLS10, "TLS 1.0"},
		{"TLS 1.1", tls.VersionTLS11, "TLS 1.1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host, port := newTLSListener(t, tc.version, tc.version)

			var findings []SSLFinding
			checkLegacyTLS(context.Background(), host, port, &findings)

			if len(findings) != 1 {
				t.Fatalf("findings = %v, want %s の1件のみ", findingTitleKeys(findings), tc.protocol)
			}
			if findings[0].Title.Key != msg.SSLLegacyAcceptedTitle {
				t.Errorf("Title = %q, want %q", findings[0].Title.Key, msg.SSLLegacyAcceptedTitle)
			}
			if findings[0].Title.Params["protocol"] != tc.protocol {
				t.Errorf("protocol = %v, want %q", findings[0].Title.Params["protocol"], tc.protocol)
			}
			if findings[0].Severity != "high" {
				t.Errorf("Severity = %q, want %q", findings[0].Severity, "high")
			}
		})
	}
}

// TestCheckLegacyTLSRejected は TLS 1.2 以降しか受け付けないサーバーには
// finding が付かないことを確認します。
func TestCheckLegacyTLSRejected(t *testing.T) {
	allowLoopback(t)
	host, port := newTLSListener(t, tls.VersionTLS12, tls.VersionTLS13)

	var findings []SSLFinding
	checkLegacyTLS(context.Background(), host, port, &findings)

	if len(findings) != 0 {
		t.Errorf("findings = %v, レガシーTLSを拒否するサーバーでは空になるべきです", findingTitleKeys(findings))
	}
}

// TestCheckLegacyTLSUnreachable は接続できない相手に対して
// finding を追加しないことを確認します。
func TestCheckLegacyTLSUnreachable(t *testing.T) {
	allowLoopback(t)
	host, port := deadTCPAddr(t)

	var findings []SSLFinding
	checkLegacyTLS(context.Background(), host, port, &findings)

	if len(findings) != 0 {
		t.Errorf("findings = %v, 接続できない場合は空になるべきです", findingTitleKeys(findings))
	}
}

// findingByKey は findings から指定した翻訳キーの finding を取り出します。
func findingByKey(t *testing.T, fs []SSLFinding, key string) SSLFinding {
	t.Helper()
	for _, f := range fs {
		if f.Title.Key == key {
			return f
		}
	}
	t.Fatalf("finding %q がありません（実際: %v）", key, findingTitleKeys(fs))
	return SSLFinding{}
}

// TestCheckSSLTrustedCertificate は、信頼された証明書を持つサーバーに対して
// ハンドシェイク後の診断が一通り動くことを確認します。
func TestCheckSSLTrustedCertificate(t *testing.T) {
	allowLoopback(t)
	ca := newTestCA(t)
	ca.trust(t)
	srv := newTLSServer(t, ca.issue(t, leafOptions{
		commonName: "127.0.0.1",
		dnsNames:   []string{"localhost"},
		ips:        []net.IP{net.ParseIP("127.0.0.1")},
	}), tls.VersionTLS13, tls.VersionTLS13, nil)
	host, port := hostPort(t, srv.URL)

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckSSL() が失敗しました: %v", err)
	}
	if got.ConnectError != nil {
		t.Fatalf("ConnectError = %+v, 信頼された証明書なら nil になるべきです", *got.ConnectError)
	}
	if got.TLSVersion != "TLS 1.3" {
		t.Errorf("TLSVersion = %q, want %q", got.TLSVersion, "TLS 1.3")
	}
	if got.CipherSuite == "" {
		t.Error("CipherSuite が空です")
	}
	if got.Cert == nil {
		t.Fatal("Cert = nil, 証明書情報が入るべきです")
	}
	if got.Cert.Subject != "127.0.0.1" {
		t.Errorf("Cert.Subject = %q, want %q", got.Cert.Subject, "127.0.0.1")
	}
	if got.Cert.Issuer != "ShieldScan Test CA" {
		t.Errorf("Cert.Issuer = %q, want %q", got.Cert.Issuer, "ShieldScan Test CA")
	}
	if got.Cert.SelfSigned {
		t.Error("SelfSigned = true, CAが発行した証明書では false になるべきです")
	}
	// DNS名のあとにIPアドレスが連結されます。
	if want := []string{"localhost", "127.0.0.1"}; !slices.Equal(got.Cert.SANs, want) {
		t.Errorf("Cert.SANs = %v, want %v", got.Cert.SANs, want)
	}

	keys := findingTitleKeys(got.Findings)
	for _, want := range []string{msg.SSLTLS13Title, msg.SSLCertValidTitle, msg.SSLECDSAKeyTitle} {
		if !slices.Contains(keys, want) {
			t.Errorf("finding %q がありません（実際: %v）", want, keys)
		}
	}
	for _, unwanted := range []string{
		msg.SSLSelfSignedTitle,
		msg.SSLHostnameMismatchTitle,
		msg.SSLLegacyTLSTitle,
		msg.SSLWeakCipherTitle,
		msg.SSLLegacyAcceptedTitle,
	} {
		if slices.Contains(keys, unwanted) {
			t.Errorf("finding %q が付いています（実際: %v）", unwanted, keys)
		}
	}
}

// TestCheckSSLTLS12 は TLS 1.2 のサーバーに情報レベルの finding が付くことを確認します。
func TestCheckSSLTLS12(t *testing.T) {
	allowLoopback(t)
	ca := newTestCA(t)
	ca.trust(t)
	srv := newTLSServer(t, ca.issue(t, leafOptions{}), tls.VersionTLS12, tls.VersionTLS12, nil)
	host, port := hostPort(t, srv.URL)

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckSSL() が失敗しました: %v", err)
	}
	if got.ConnectError != nil {
		t.Fatalf("ConnectError = %+v, want nil", *got.ConnectError)
	}
	if got.TLSVersion != "TLS 1.2" {
		t.Errorf("TLSVersion = %q, want %q", got.TLSVersion, "TLS 1.2")
	}
	f := findingByKey(t, got.Findings, msg.SSLTLS12Title)
	if f.Severity != "info" {
		t.Errorf("Severity = %q, want %q", f.Severity, "info")
	}
}

// TestCheckSSLCertExpiry は証明書の残り日数に応じて深刻度が変わることを確認します。
func TestCheckSSLCertExpiry(t *testing.T) {
	allowLoopback(t)
	tests := []struct {
		name         string
		daysLeft     int
		wantTitle    string
		wantSeverity string
	}{
		{"期限内", 200, msg.SSLCertValidTitle, "info"},
		{"60日未満", 45, msg.SSLCertExpiringWarningTitle, "warning"},
		{"30日未満", 20, msg.SSLCertExpiringHighTitle, "high"},
		{"14日未満", 5, msg.SSLCertExpiringCriticalTitle, "critical"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ca := newTestCA(t)
			ca.trust(t)
			// 切り捨てで1日ずれないよう、1時間の余裕を足しておきます。
			notAfter := time.Now().Add(time.Duration(tc.daysLeft)*24*time.Hour + time.Hour)
			srv := newTLSServer(t, ca.issue(t, leafOptions{notAfter: notAfter}), tls.VersionTLS13, tls.VersionTLS13, nil)
			host, port := hostPort(t, srv.URL)

			got, err := CheckSSL(context.Background(), host, port)
			if err != nil {
				t.Fatalf("CheckSSL() が失敗しました: %v", err)
			}
			if got.ConnectError != nil {
				t.Fatalf("ConnectError = %+v, want nil", *got.ConnectError)
			}
			if got.Cert == nil {
				t.Fatal("Cert = nil")
			}
			if got.Cert.DaysLeft != tc.daysLeft {
				t.Errorf("DaysLeft = %d, want %d", got.Cert.DaysLeft, tc.daysLeft)
			}

			f := findingByKey(t, got.Findings, tc.wantTitle)
			if f.Severity != tc.wantSeverity {
				t.Errorf("Severity = %q, want %q", f.Severity, tc.wantSeverity)
			}
			// 残り日数は finding のパラメータにも載ります。
			if got, want := f.Title.Params["count"], tc.daysLeft; got != want {
				t.Errorf("Title.Params[count] = %v, want %v", got, want)
			}
		})
	}
}

// TestCheckSSLRSAKey は公開鍵アルゴリズムごとに finding が分かれることを確認します。
func TestCheckSSLRSAKey(t *testing.T) {
	allowLoopback(t)
	ca := newTestCA(t)
	ca.trust(t)
	srv := newTLSServer(t, ca.issue(t, leafOptions{useRSA: true}), tls.VersionTLS13, tls.VersionTLS13, nil)
	host, port := hostPort(t, srv.URL)

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckSSL() が失敗しました: %v", err)
	}
	if got.ConnectError != nil {
		t.Fatalf("ConnectError = %+v, want nil", *got.ConnectError)
	}
	keys := findingTitleKeys(got.Findings)
	if !slices.Contains(keys, msg.SSLRSAKeyTitle) {
		t.Errorf("finding %q がありません（実際: %v）", msg.SSLRSAKeyTitle, keys)
	}
	if slices.Contains(keys, msg.SSLECDSAKeyTitle) {
		t.Errorf("RSA証明書に ECDSA の finding が付いています（実際: %v）", keys)
	}
}

// TestCheckSSLExpiredCertificate は期限切れ証明書が finding として報告されることを確認します。
func TestCheckSSLExpiredCertificate(t *testing.T) {
	allowLoopback(t)
	ca := newTestCA(t)
	ca.trust(t)
	tests := []struct {
		name     string
		ago      time.Duration
		wantDesc string
	}{
		{"1日以上前", 25 * time.Hour, msg.SSLCertExpiredDesc},
		{"24時間未満", time.Hour, msg.SSLCertRecentlyExpiredDesc},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTLSServer(t, ca.issue(t, leafOptions{
				notBefore: time.Now().Add(-48 * time.Hour),
				notAfter:  time.Now().Add(-tc.ago),
			}), tls.VersionTLS13, tls.VersionTLS13, nil)
			host, port := hostPort(t, srv.URL)

			got, err := CheckSSL(context.Background(), host, port)
			if err != nil || got.ConnectError != nil || got.Cert == nil {
				t.Fatalf("証明書の診断に失敗しました: %+v, %v", got, err)
			}
			if got.Cert.DaysLeft != -1 {
				t.Errorf("DaysLeft = %d, want -1", got.Cert.DaysLeft)
			}
			f := findingByKey(t, got.Findings, msg.SSLCertExpiredTitle)
			if f.Severity != "critical" || f.Description.Key != tc.wantDesc {
				t.Errorf("期限切れの finding が不正です: %+v", f)
			}
			if tc.wantDesc == msg.SSLCertExpiredDesc && f.Description.Params["count"] != 1 {
				t.Errorf("Description.Params[count] = %v, want 1", f.Description.Params["count"])
			}
			for _, unwanted := range []string{msg.SSLCertExpiringCriticalTitle, msg.SSLVerifyFailedTitle, msg.SSLUntrustedIssuerTitle} {
				if slices.Contains(findingTitleKeys(got.Findings), unwanted) {
					t.Errorf("finding %q が重なっています", unwanted)
				}
			}
		})
	}
}

func TestCheckSSLCertificateNotYetValid(t *testing.T) {
	allowLoopback(t)
	ca := newTestCA(t)
	ca.trust(t)
	notBefore := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	srv := newTLSServer(t, ca.issue(t, leafOptions{notBefore: notBefore}), 0, 0, nil)
	host, port := hostPort(t, srv.URL)

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil || got.ConnectError != nil || got.Cert == nil {
		t.Fatalf("証明書の診断に失敗しました: %+v, %v", got, err)
	}
	f := findingByKey(t, got.Findings, msg.SSLCertNotYetValidTitle)
	if f.Severity != "critical" || f.Description.Params["date"] != notBefore.Format(time.RFC3339) {
		t.Errorf("有効開始前の finding が不正です: %+v", f)
	}
	for _, unwanted := range []string{msg.SSLCertValidTitle, msg.SSLVerifyFailedTitle, msg.SSLUntrustedIssuerTitle} {
		if slices.Contains(findingTitleKeys(got.Findings), unwanted) {
			t.Errorf("finding %q が重なっています", unwanted)
		}
	}
}

// TestCheckSSLHostnameMismatch はホスト名が一致しない証明書が
// finding として報告されることを確認します。
func TestCheckSSLHostnameMismatch(t *testing.T) {
	allowLoopback(t)
	ca := newTestCA(t)
	ca.trust(t)
	srv := newTLSServer(t, ca.issue(t, leafOptions{
		commonName: "other.example",
		dnsNames:   []string{"other.example"},
	}), tls.VersionTLS13, tls.VersionTLS13, nil)
	host, port := hostPort(t, srv.URL)

	got, err := CheckSSL(context.Background(), host, port)
	if err != nil {
		t.Fatalf("CheckSSL() が失敗しました: %v", err)
	}
	if got.ConnectError != nil {
		t.Fatalf("ConnectError = %+v, ホスト名不一致は finding で報告するべきです", *got.ConnectError)
	}

	f := findingByKey(t, got.Findings, msg.SSLHostnameMismatchTitle)
	if f.Severity != "critical" {
		t.Errorf("Severity = %q, want %q", f.Severity, "critical")
	}
	if f.Description.Params["host"] != host {
		t.Errorf("Description.Params[host] = %v, want %q", f.Description.Params["host"], host)
	}
	keys := findingTitleKeys(got.Findings)
	for _, unwanted := range []string{msg.SSLVerifyFailedTitle, msg.SSLUntrustedIssuerTitle} {
		if slices.Contains(keys, unwanted) {
			t.Errorf("finding %q が重なっています（実際: %v）", unwanted, keys)
		}
	}
}

// TestChainFinding は検証エラーの振り分けを直接確認します。
func TestChainFinding(t *testing.T) {
	leaf := &x509.Certificate{}
	intermediate := &x509.Certificate{}
	unknown := x509.UnknownAuthorityError{Cert: leaf}
	opaque := errors.New("x509: platform verifier reported an unspecified failure")
	tests := []struct {
		name            string
		err             error
		selfSigned      bool
		outsideValidity bool
		wantKey         string
	}{
		{name: "エラーなし"},
		{name: "リーフの有効期間外", err: x509.CertificateInvalidError{Cert: leaf, Reason: x509.Expired}, outsideValidity: true},
		{name: "中間証明書の有効期間外", err: x509.CertificateInvalidError{Cert: intermediate, Reason: x509.Expired}, outsideValidity: true, wantKey: msg.SSLVerifyFailedTitle},
		{name: "発行者不明", err: unknown, wantKey: msg.SSLUntrustedIssuerTitle},
		{name: "自己署名の発行者不明", err: unknown, selfSigned: true},
		{name: "用途が不適合", err: x509.CertificateInvalidError{Cert: leaf, Reason: x509.IncompatibleUsage}, wantKey: msg.SSLVerifyFailedTitle},
		{name: "未処理の critical extension", err: x509.UnhandledCriticalExtension{}, wantKey: msg.SSLVerifyFailedTitle},
		{name: "信頼ストアの読み込み失敗", err: x509.SystemRootsError{Err: opaque}, wantKey: msg.SSLVerifyFailedTitle},
		{name: "OS が詳細を分類できない", err: opaque, wantKey: msg.SSLVerifyFailedTitle},
		{name: "自己署名でも原因が特定できない", err: opaque, selfSigned: true, wantKey: msg.SSLVerifyFailedTitle},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := chainFinding(tc.err, leaf, tc.selfSigned, tc.outsideValidity)
			if tc.wantKey == "" {
				if got != nil {
					t.Errorf("finding = %q, want nil", got.Title.Key)
				}
				return
			}
			if got == nil || got.Title.Key != tc.wantKey || got.Severity != "high" {
				t.Fatalf("finding = %+v, want %q (high)", got, tc.wantKey)
			}
			if got.Description.Params["error"] != tc.err.Error() {
				t.Errorf("検証エラーの詳細が保存されていません: %+v", got.Description)
			}
		})
	}
}
