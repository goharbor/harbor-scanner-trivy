package api

import (
	"crypto/fips140"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/harbor-scanner-trivy/pkg/etc"
)

func TestNewServerTLSConfig(t *testing.T) {
	s, err := NewServer(etc.API{TLSCertificate: "cert.pem", TLSKey: "key.pem"}, http.NotFoundHandler())
	require.NoError(t, err)
	assert.Nil(t, s.server.TLSConfig.CurvePreferences)
	assert.Equal(t, uint16(tls.VersionTLS13), s.server.TLSConfig.MinVersion)

	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = s.server.TLSConfig
	srv.StartTLS()
	defer srv.Close()

	dial := func(cfg *tls.Config) (tls.ConnectionState, error) {
		cfg.InsecureSkipVerify = true
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}

	for _, c := range []struct {
		name   string
		groups []tls.CurveID
		want   tls.CurveID
	}{
		{"default", nil, tls.X25519MLKEM768},
		{"X25519MLKEM768", []tls.CurveID{tls.X25519MLKEM768}, tls.X25519MLKEM768},
		{"X25519", []tls.CurveID{tls.X25519}, tls.X25519},
		{"P-256", []tls.CurveID{tls.CurveP256}, tls.CurveP256},
		{"P-384", []tls.CurveID{tls.CurveP384}, tls.CurveP384},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, err := dial(&tls.Config{CurvePreferences: c.groups})
			if fips140.Enabled() && c.want == tls.X25519 {
				// FIPS 140 mode allows only approved groups, so crypto/tls rejects plain X25519.
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, uint16(tls.VersionTLS13), st.Version)
			assert.Equal(t, c.want, st.CurveID)
		})
	}

	t.Run("TLS 1.2 rejected", func(t *testing.T) {
		_, err := dial(&tls.Config{MaxVersion: tls.VersionTLS12})
		assert.Error(t, err)
	})
}
