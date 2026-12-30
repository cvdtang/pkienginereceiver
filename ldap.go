package pkienginereceiver

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/cenkalti/backoff/v7"
	"github.com/go-ldap/ldap/v3"
)

// Search for one CRL.
type ldapQuery struct {
	addr      string
	tls       bool
	dn        string
	scope     int
	filter    string
	attribute string
}

// Parses an LDAP URL (RFC 4516): scheme://host:port/dn?attributes?scope?filter?extensions.
func parseLDAPURL(u *url.URL) (ldapQuery, error) {
	q := ldapQuery{tls: u.Scheme == ldapsScheme, dn: strings.TrimPrefix(u.Path, "/")}
	port := ldap.DefaultLdapPort
	if q.tls {
		port = ldap.DefaultLdapsPort
	}
	q.addr = net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), port))

	parts := append(strings.Split(u.RawQuery, "?"), "", "", "")

	// Split before decoding, an encoded comma is part of the name.
	switch attributes := strings.Split(parts[0], ","); {
	case parts[0] == "":
		return ldapQuery{}, errors.New("no LDAP object attribute in URI")
	case len(attributes) > 1:
		return ldapQuery{}, errors.New("got multiple LDAP object attributes in URI, expected 1")
	}
	// QueryUnescape would read a plus sign as a space.
	attribute, err := url.PathUnescape(parts[0])
	if err != nil {
		return ldapQuery{}, fmt.Errorf("failed to decode attribute: %w", err)
	}
	// RFC 4523 section 2.2: a CRL must be transferred with the ;binary option.
	if !strings.HasSuffix(strings.ToLower(attribute), ";binary") {
		attribute += ";binary"
	}
	q.attribute = attribute

	switch scope := strings.ToLower(parts[1]); scope {
	case "", "base":
		q.scope = ldap.ScopeBaseObject
	case "one":
		q.scope = ldap.ScopeSingleLevel
	case "sub":
		q.scope = ldap.ScopeWholeSubtree
	default:
		return ldapQuery{}, fmt.Errorf("invalid 'scope' parameter value: %s. Valid values are 'base', 'one', or 'sub'", scope)
	}

	filter, err := url.PathUnescape(cmp.Or(parts[2], "(objectClass=*)"))
	if err != nil {
		return ldapQuery{}, fmt.Errorf("failed to decode filter: %w", err)
	}
	// AD CS leaves out the parentheses.
	if !strings.HasPrefix(filter, "(") && !strings.HasSuffix(filter, ")") {
		filter = "(" + filter + ")"
	}
	q.filter = filter

	return q, nil
}

// Dials here because go-ldap cannot dial with a context.
func (q ldapQuery) dial(ctx context.Context) (*ldap.Conn, error) {
	var dialer interface {
		DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	} = &net.Dialer{}
	if q.tls {
		dialer = &tls.Dialer{}
	}
	netConn, err := dialer.DialContext(ctx, "tcp", q.addr)
	if err != nil {
		return nil, err
	}
	conn := ldap.NewConn(netConn, q.tls)
	conn.Start()

	return conn, nil
}

func (q ldapQuery) fetch(ctx context.Context) (crlResponse, error) {
	conn, err := q.dial(ctx)
	if err != nil {
		return crlResponse{}, fmt.Errorf("failed connecting to ldap server: %w", err)
	}
	defer conn.Close() //nolint:errcheck

	// Closing the connection is the only way to end a search early.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	// Server-side time limit in whole seconds.
	var secondsLeft int
	if deadline, ok := ctx.Deadline(); ok {
		secondsLeft = int(math.Ceil(max(0, time.Until(deadline).Seconds())))
	}
	result, err := conn.Search(ldap.NewSearchRequest(
		q.dn, q.scope, ldap.DerefAlways, 0, secondsLeft, false, q.filter, []string{q.attribute}, nil))
	if err != nil {
		return crlResponse{}, fmt.Errorf("ldap search failed: %w", err)
	}
	if len(result.Entries) == 0 {
		return crlResponse{}, backoff.Permanent(fmt.Errorf("no entry found for DN: %s", q.dn))
	}

	data := ldapAttributeValue(result.Entries[0], q.attribute)
	if len(data) == 0 {
		return crlResponse{}, backoff.Permanent(fmt.Errorf("attribute not found or is empty: %s", q.attribute))
	}

	return crlResponse{data: data}, nil
}

// Returns the value of the requested attribute,
// which the server may return under another name.
func ldapAttributeValue(entry *ldap.Entry, attribute string) []byte {
	if value := entry.GetEqualFoldRawAttributeValue(attribute); len(value) > 0 {
		return value
	}
	if len(entry.Attributes) == 1 && len(entry.Attributes[0].ByteValues) > 0 {
		return entry.Attributes[0].ByteValues[0]
	}

	return nil
}
