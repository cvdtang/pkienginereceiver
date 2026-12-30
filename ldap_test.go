package pkienginereceiver

import (
	"context"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/cenkalti/backoff/v7"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// Ensures LDAP URLs are parsed as RFC 4516 and the certificate authorities in use define them.
func TestParseLDAPURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		uri     string
		want    ldapQuery
		wantErr string
	}{
		{
			name: "scope and filter without parentheses",
			uri:  "ldap://host:123/ou=People,dc=example,dc=com?certificaterevocationlist?one?objectClass=person",
			want: ldapQuery{
				addr:      "host:123",
				dn:        "ou=People,dc=example,dc=com",
				scope:     ldap.ScopeSingleLevel,
				filter:    "(objectClass=person)",
				attribute: "certificaterevocationlist;binary",
			},
		},
		{
			name: "ldaps with binary attribute",
			uri:  "ldaps://example.com/dc=example,dc=com?certificaterevocationlist;binary?sub",
			want: ldapQuery{
				addr:      "example.com:636",
				tls:       true,
				dn:        "dc=example,dc=com",
				scope:     ldap.ScopeWholeSubtree,
				filter:    "(objectClass=*)",
				attribute: "certificaterevocationlist;binary",
			},
		},
		{
			name: "IPv6 host and default scope",
			uri:  "ldap://[2001:db8::1]/dc=example,dc=com?certificaterevocationlist",
			want: ldapQuery{
				addr:      "[2001:db8::1]:389",
				dn:        "dc=example,dc=com",
				scope:     ldap.ScopeBaseObject,
				filter:    "(objectClass=*)",
				attribute: "certificaterevocationlist;binary",
			},
		},
		{
			name: "extensions are ignored",
			uri:  "ldap:///x?crl?sub??bindname=cn=Manager%2cdc=example%2cdc=com",
			want: ldapQuery{
				addr:      ":389",
				dn:        "x",
				scope:     ldap.ScopeWholeSubtree,
				filter:    "(objectClass=*)",
				attribute: "crl;binary",
			},
		},
		{
			name: "encoded comma, uppercase scope and plus sign",
			uri:  "ldap://localhost/x?a%2Cb?SUB?%28cn=a+b%29",
			want: ldapQuery{
				addr:      "localhost:389",
				dn:        "x",
				scope:     ldap.ScopeWholeSubtree,
				filter:    "(cn=a+b)",
				attribute: "a,b;binary",
			},
		},
		{
			name:    "no attribute",
			uri:     "ldap://localhost/dc=example,dc=com",
			wantErr: "no LDAP object attribute in URI",
		},
		{
			name:    "multiple attributes",
			uri:     "ldap://localhost/dc=example,dc=com?cn,mail",
			wantErr: "got multiple LDAP object attributes in URI, expected 1",
		},
		{
			name:    "invalid scope",
			uri:     "ldap://localhost/dc=example,dc=com?crl?invalid",
			wantErr: "invalid 'scope' parameter value",
		},
		{
			name:    "malformed filter",
			uri:     "ldap://localhost/?crl?sub?%ZZ",
			wantErr: "failed to decode filter",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			u, err := url.Parse(tt.uri)
			require.NoError(t, err)
			got, err := parseLDAPURL(u)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)

				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// Ensures an LDAP fetch from a server that never answers ends at the timeout or when the scrape is cancelled.
func TestFetchLDAPUnresponsiveServer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		scheme      string
		timeout     time.Duration
		cancelAfter time.Duration
	}{
		{
			name:        "search, scrape cancelled",
			scheme:      ldapScheme,
			timeout:     time.Minute,
			cancelAfter: 200 * time.Millisecond,
		},
		{
			name:    "handshake, timeout",
			scheme:  ldapsScheme,
			timeout: 200 * time.Millisecond,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// A listener that never accepts completes the TCP connect and never answers.
			var lc net.ListenConfig
			listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = listener.Close() })

			uri := tt.scheme + "://" + listener.Addr().String() + "/CN=Test CA,dc=example,dc=org?certificateRevocationList"
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancelAfter > 0 {
				time.AfterFunc(tt.cancelAfter, cancel)
			}

			done := make(chan error, 1)
			go func() {
				_, err := newTestCRLFetcher(crlConfig{Timeout: tt.timeout}).fetch(ctx, zap.NewNop(), uri, validators{})
				done <- err
			}()

			select {
			case err := <-done:
				if tt.cancelAfter > 0 {
					require.ErrorIs(t, err, context.Canceled)
				} else {
					require.ErrorIs(t, err, backoff.ErrExhausted, "a timed out attempt should be retryable")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the LDAP fetch is still blocked")
			}
		})
	}
}
