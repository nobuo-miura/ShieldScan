package analyzer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nobuo-miura/shieldscan/internal/msg"
)

// allowLoopback は safehttp のプライベートアドレス拒否を、このテストの間だけ解除します。
// httptest のサーバーは 127.0.0.1 で待ち受けるため、これなしではスキャン対象として
// 接続できず、SSRF 保護に弾かれます。
func allowLoopback(t *testing.T) {
	t.Helper()
	// safehttp 側の定数は非公開なので、環境変数名を直接書いています。
	// 変更された場合はこのテストが落ちて気づけます。
	t.Setenv("SHIELDSCAN_ALLOW_PRIVATE", "true")
}

// newServer はハンドラーを httptest サーバーで公開し、テスト終了時に停止します。
func newServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// deadURL は誰も待ち受けていないアドレスのURLを返します。
// 一度起動したサーバーを即座に閉じることで、他のプロセスに使われていない
// ポートを確実に得られます。
func deadURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	return u
}

// hostPort はURLからホストとポートを取り出します。
func hostPort(t *testing.T, rawURL string) (string, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(extractHost(rawURL))
	if err != nil {
		t.Fatalf("URL %q からホストとポートを取り出せません: %v", rawURL, err)
	}
	return host, port
}

// messageKeys は Message のスライスから翻訳キーだけを取り出します。
func messageKeys(ms []msg.Message) []string {
	keys := make([]string, 0, len(ms))
	for _, m := range ms {
		keys = append(keys, m.Key)
	}
	return keys
}

// findingTitleKeys は SSLFinding のスライスからタイトルの翻訳キーを取り出します。
func findingTitleKeys(fs []SSLFinding) []string {
	keys := make([]string, 0, len(fs))
	for _, f := range fs {
		keys = append(keys, f.Title.Key)
	}
	return keys
}

// headerByName は結果から指定したヘッダーの評価を取り出します。
func headerByName(t *testing.T, results []HeaderResult, name string) HeaderResult {
	t.Helper()
	for _, r := range results {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("ヘッダー %q の結果がありません", name)
	return HeaderResult{}
}

// testCA はテスト用のルート認証局です。
// これを rootCAs に差し替えることで、ここが発行した証明書を
// スキャナが「信頼された証明書」として扱えるようになります。
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

// newTestCA は自己署名のルート認証局を1つ作ります。
func newTestCA(t *testing.T) *testCA {
	t.Helper()
	return newTestAuthority(t, "ShieldScan Test CA", nil)
}

func newTestAuthority(t *testing.T, name string, parent *testCA) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("CA鍵の生成に失敗しました: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	issuer, signingKey := tmpl, key
	if parent != nil {
		issuer, signingKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signingKey)
	if err != nil {
		t.Fatalf("CA証明書の生成に失敗しました: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("CA証明書の解析に失敗しました: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// leafOptions は発行するサーバー証明書の内容です。
// ゼロ値は 127.0.0.1 向け・有効期間1年・ECDSA鍵になります。
type leafOptions struct {
	commonName string
	dnsNames   []string
	ips        []net.IP
	notBefore  time.Time
	notAfter   time.Time
	useRSA     bool // 公開鍵アルゴリズムの finding を分けるために使います
}

// issue は ca が署名したサーバー証明書を発行します。
func (ca *testCA) issue(t *testing.T, opt leafOptions) tls.Certificate {
	t.Helper()

	if opt.commonName == "" {
		opt.commonName = "127.0.0.1"
	}
	if opt.ips == nil && opt.dnsNames == nil {
		opt.ips = []net.IP{net.ParseIP("127.0.0.1")}
	}
	if opt.notBefore.IsZero() {
		opt.notBefore = time.Now().Add(-time.Hour)
	}
	if opt.notAfter.IsZero() {
		opt.notAfter = time.Now().Add(365 * 24 * time.Hour)
	}

	var (
		priv   crypto.Signer
		pubKey any
	)
	if opt.useRSA {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("RSA鍵の生成に失敗しました: %v", err)
		}
		priv, pubKey = key, &key.PublicKey
	} else {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ECDSA鍵の生成に失敗しました: %v", err)
		}
		priv, pubKey = key, &key.PublicKey
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: opt.commonName},
		NotBefore:    opt.notBefore,
		NotAfter:     opt.notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     opt.dnsNames,
		IPAddresses:  opt.ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pubKey, ca.key)
	if err != nil {
		t.Fatalf("サーバー証明書の生成に失敗しました: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// trust は、このテストの間だけ ca を証明書検証の起点にします。
func (ca *testCA) trust(t *testing.T) {
	t.Helper()
	rootCAs = ca.pool
	t.Cleanup(func() { rootCAs = nil })
}

// newTLSServer は cert を提示するHTTPSサーバーを起動し、テスト終了時に停止します。
// minVersion / maxVersion が 0 の場合は Go の既定に任せます。
func newTLSServer(t *testing.T, cert tls.Certificate, minVersion, maxVersion uint16, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
	}
	// checkLegacyTLS が TLS 1.0/1.1 で探りに来るため、サーバー側が
	// ハンドシェイク失敗を大量に記録します。テスト出力を読めるように捨てます。
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}
