// SPDX-License-Identifier: Apache-2.0

// Package ldapauth signs users in against an LDAP directory or Active Directory (requirements §7): it binds with a
// service account, searches for the user, binds as the user to check the password, and reads the user's groups,
// which map to Stashyard groups through their external names like OIDC and SAML group claims.
package ldapauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/infinitedepo/stashyard/internal/iam"
)

// Source is the user source recorded for directory users.
const Source = "ldap"

// Config configures the directory. An empty URL disables LDAP sign-in.
type Config struct {
	// URL is ldap://host:389 or ldaps://host:636.
	URL string `yaml:"url"`
	// StartTLS upgrades an ldap:// connection to TLS before binding.
	StartTLS bool `yaml:"startTLS"`
	// AllowInsecure permits ldap:// without StartTLS, which sends the service account's and every user's password
	// in clear text. Only for a directory on the same host or a test directory.
	AllowInsecure bool `yaml:"allowInsecure"`
	// CAFile is a PEM bundle of the CAs that sign the directory's certificate; empty uses the system roots.
	CAFile string `yaml:"caFile"`
	// BindDN and BindPassword are the service account that searches the directory. Empty binds anonymously.
	BindDN       string `yaml:"bindDN"`
	BindPassword string `yaml:"bindPassword"`
	// UserBaseDN is where users are searched, e.g. "ou=people,dc=example,dc=org".
	UserBaseDN string `yaml:"userBaseDN"`
	// UserFilter finds the user; {username} is replaced by the escaped sign-in name. Default
	// "(&(objectClass=person)(uid={username}))"; for Active Directory use
	// "(&(objectClass=user)(sAMAccountName={username}))".
	UserFilter string `yaml:"userFilter"`
	// UsernameAttribute is the Stashyard username (default uid; sAMAccountName on Active Directory).
	UsernameAttribute string `yaml:"usernameAttribute"`
	// DisplayNameAttribute (default cn) and EmailAttribute (default mail) fill the profile.
	DisplayNameAttribute string `yaml:"displayNameAttribute"`
	EmailAttribute       string `yaml:"emailAttribute"`
	// IDAttribute identifies the user across renames (default entryUUID; objectGUID on Active Directory). Users
	// without it are identified by their DN.
	IDAttribute string `yaml:"idAttribute"`
	// GroupBaseDN is where groups are searched; empty skips the group search.
	GroupBaseDN string `yaml:"groupBaseDN"`
	// GroupFilter finds the user's groups; {dn} and {username} are replaced by the escaped user DN and username.
	// Default "(|(member={dn})(uniqueMember={dn})(memberUid={username}))". For nested Active Directory groups use
	// "(member:1.2.840.113556.1.4.1941:={dn})".
	GroupFilter string `yaml:"groupFilter"`
	// GroupNameAttribute is the group name matched against Stashyard groups' external names, as well as the
	// group's DN (default cn).
	GroupNameAttribute string `yaml:"groupNameAttribute"`
	// MemberOfAttribute reads groups (as DNs) from the user entry as well, e.g. memberOf. Each maps by its DN;
	// it maps by its bare name too only if it is under GroupBaseDN, since a group with the same name elsewhere
	// in the directory could be created by someone else.
	MemberOfAttribute string `yaml:"memberOfAttribute"`
	// Timeout bounds each sign-in, connection included (default 10s).
	Timeout time.Duration `yaml:"timeout"`
}

// Enabled reports whether LDAP sign-in is configured.
func (c Config) Enabled() bool { return c.URL != "" }

// Validate checks the settings.
func (c Config) Validate() error {
	if !c.Enabled() {
		return nil
	}
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
		return fmt.Errorf("auth.ldap.url %q must be an ldap:// or ldaps:// URL", c.URL)
	}
	if c.StartTLS && u.Scheme == "ldaps" {
		return errors.New("auth.ldap.startTLS applies to ldap:// URLs only")
	}
	if u.Scheme == "ldap" && !c.StartTLS && !c.AllowInsecure {
		return errors.New("auth.ldap.url: ldap:// without startTLS sends passwords in clear text; use ldaps://, set " +
			"startTLS, or set allowInsecure for a directory on the same host")
	}
	if c.GroupBaseDN != "" {
		if _, err := ldap.ParseDN(c.GroupBaseDN); err != nil {
			return fmt.Errorf("auth.ldap.groupBaseDN: %w", err)
		}
	}
	if c.UserBaseDN == "" {
		return errors.New("auth.ldap.userBaseDN is required")
	}
	if c.UserFilter != "" && !strings.Contains(c.UserFilter, "{username}") {
		return errors.New("auth.ldap.userFilter must contain {username}")
	}
	if c.Timeout < 0 {
		return errors.New("auth.ldap.timeout must not be negative")
	}
	return nil
}

// ErrInvalidCredentials means the user does not exist in the directory or the password is wrong. It is
// iam.ErrBadPassword, so sign-in reports it like a wrong local password.
var ErrInvalidCredentials = iam.ErrBadPassword

// Directory authenticates users against the configured directory.
type Directory struct {
	cfg Config
	tls *tls.Config
	// groupBase is GroupBaseDN parsed; nil without one.
	groupBase *ldap.DN
}

// New returns a Directory. It does not connect: the directory is contacted at each sign-in.
func New(c Config) (*Directory, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	def(&c.UserFilter, "(&(objectClass=person)(uid={username}))")
	def(&c.UsernameAttribute, "uid")
	def(&c.DisplayNameAttribute, "cn")
	def(&c.EmailAttribute, "mail")
	def(&c.IDAttribute, "entryUUID")
	def(&c.GroupFilter, "(|(member={dn})(uniqueMember={dn})(memberUid={username}))")
	def(&c.GroupNameAttribute, "cn")
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Second
	}
	u, _ := url.Parse(c.URL)
	d := &Directory{cfg: c, tls: &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}}
	if c.GroupBaseDN != "" {
		d.groupBase, _ = ldap.ParseDN(c.GroupBaseDN) // checked by Validate
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("auth.ldap.caFile: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("auth.ldap.caFile holds no PEM certificates")
		}
		d.tls.RootCAs = pool
	}
	return d, nil
}

func (d *Directory) dial(ctx context.Context) (*ldap.Conn, error) {
	deadline := time.Now().Add(d.cfg.Timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	dialer := &net.Dialer{Deadline: deadline}
	conn, err := ldap.DialURL(d.cfg.URL, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(d.tls))
	if err != nil {
		return nil, fmt.Errorf("connect to the directory: %w", err)
	}
	conn.SetTimeout(time.Until(deadline))
	if d.cfg.StartTLS {
		if err := conn.StartTLS(d.tls); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("directory StartTLS: %w", err)
		}
	}
	return conn, nil
}

func (d *Directory) bindService(conn *ldap.Conn) error {
	if d.cfg.BindDN == "" {
		return nil
	}
	if err := conn.Bind(d.cfg.BindDN, d.cfg.BindPassword); err != nil {
		return fmt.Errorf("directory service account bind: %w", err)
	}
	return nil
}

// Authenticate checks a username and password against the directory and returns the user as an external
// identity with their groups. A wrong password or an unknown user returns ErrInvalidCredentials; other errors
// mean the directory could not be asked.
func (d *Directory) Authenticate(ctx context.Context, username, password string) (iam.ExternalIdentity, error) {
	// An empty password would be an unauthenticated bind, which many directories accept.
	if username == "" || password == "" {
		return iam.ExternalIdentity{}, ErrInvalidCredentials
	}
	conn, err := d.dial(ctx)
	if err != nil {
		return iam.ExternalIdentity{}, err
	}
	defer func() { _ = conn.Close() }()
	if err := d.bindService(conn); err != nil {
		return iam.ExternalIdentity{}, err
	}

	attrs := []string{d.cfg.UsernameAttribute, d.cfg.DisplayNameAttribute, d.cfg.EmailAttribute, d.cfg.IDAttribute}
	if d.cfg.MemberOfAttribute != "" {
		attrs = append(attrs, d.cfg.MemberOfAttribute)
	}
	res, err := conn.Search(ldap.NewSearchRequest(d.cfg.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, 0, false, d.userFilter(username), attrs, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return iam.ExternalIdentity{}, fmt.Errorf("directory user search: %w", err)
	}
	if res == nil || len(res.Entries) != 1 {
		// No such user, or an ambiguous filter: refuse rather than pick one.
		return iam.ExternalIdentity{}, ErrInvalidCredentials
	}
	user := res.Entries[0]
	if err := conn.Bind(user.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return iam.ExternalIdentity{}, ErrInvalidCredentials
		}
		return iam.ExternalIdentity{}, fmt.Errorf("directory user bind: %w", err)
	}

	id := iam.ExternalIdentity{
		Source:      Source,
		ExternalID:  d.externalID(user),
		Username:    strings.ToLower(user.GetAttributeValue(d.cfg.UsernameAttribute)),
		DisplayName: user.GetAttributeValue(d.cfg.DisplayNameAttribute),
		Email:       user.GetAttributeValue(d.cfg.EmailAttribute),
		Groups:      []string{},
	}
	if id.Username == "" {
		id.Username = strings.ToLower(username)
	}
	if d.cfg.MemberOfAttribute != "" {
		for _, dn := range user.GetAttributeValues(d.cfg.MemberOfAttribute) {
			id.Groups = d.appendMemberOf(id.Groups, dn)
		}
	}
	if d.cfg.GroupBaseDN != "" {
		// Search groups as the service account: users often cannot read group membership themselves.
		if err := d.bindService(conn); err != nil {
			return iam.ExternalIdentity{}, err
		}
		res, err := conn.Search(ldap.NewSearchRequest(d.cfg.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			0, 0, false, d.groupFilter(user.DN, id.Username), []string{d.cfg.GroupNameAttribute}, nil))
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return iam.ExternalIdentity{}, fmt.Errorf("directory group search: %w", err)
		}
		if res != nil {
			for _, g := range res.Entries {
				id.Groups = appendGroup(id.Groups, g.DN, g.GetAttributeValue(d.cfg.GroupNameAttribute))
			}
		}
	}
	return id, nil
}

// userFilter fills the user filter with the sign-in name, escaped so it cannot change the filter.
func (d *Directory) userFilter(username string) string {
	return strings.ReplaceAll(d.cfg.UserFilter, "{username}", ldap.EscapeFilter(username))
}

// groupFilter fills the group filter with the user's DN and username, escaped.
func (d *Directory) groupFilter(dn, username string) string {
	return strings.NewReplacer("{dn}", ldap.EscapeFilter(dn), "{username}", ldap.EscapeFilter(username)).
		Replace(d.cfg.GroupFilter)
}

// appendGroup adds a group found by the group search (so under GroupBaseDN) by DN and by name, so Stashyard
// groups can map either.
func appendGroup(groups []string, dn, name string) []string {
	if dn != "" {
		groups = append(groups, strings.ToLower(dn))
	}
	if name != "" {
		groups = append(groups, name)
	}
	return groups
}

// appendMemberOf adds a memberOf value by DN, and by the name in its first RDN ("cn=developers,ou=groups,..." ->
// "developers") only if the group is under GroupBaseDN: a same-named group elsewhere must not map.
func (d *Directory) appendMemberOf(groups []string, dn string) []string {
	if dn == "" {
		return groups
	}
	groups = append(groups, strings.ToLower(dn))
	parsed, err := ldap.ParseDN(dn)
	if err != nil || d.groupBase == nil || !d.groupBase.AncestorOfFold(parsed) {
		return groups
	}
	if len(parsed.RDNs) > 0 && len(parsed.RDNs[0].Attributes) > 0 {
		groups = append(groups, parsed.RDNs[0].Attributes[0].Value)
	}
	return groups
}

// Account is a directory user known to Stashyard.
type Account struct {
	Username   string
	ExternalID string
}

// Status is what the directory says about an account.
type Status int

// Statuses.
const (
	// Active: the account exists and is not disabled.
	Active Status = iota
	// Gone: no entry matches, or the entry that matches is another person (a different id).
	Gone
	// Disabled: Active Directory marks the account disabled (userAccountControl bit 2).
	Disabled
	// Unknown: several entries match, so the directory cannot say.
	Unknown
)

// adAccountDisabled is ACCOUNTDISABLE in Active Directory's userAccountControl.
const adAccountDisabled = 0x2

// Check looks the accounts up with the service account, over one connection. Any error aborts the check, so
// that an unreachable directory or a failing search never reads as accounts that are gone.
func (d *Directory) Check(ctx context.Context, accounts []Account) ([]Status, error) {
	conn, err := d.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if err := d.bindService(conn); err != nil {
		return nil, err
	}
	out := make([]Status, len(accounts))
	for i, a := range accounts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, err := conn.Search(ldap.NewSearchRequest(d.cfg.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			2, 0, false, d.userFilter(a.Username), []string{d.cfg.IDAttribute, "userAccountControl"}, nil))
		if err != nil {
			// Including a missing userBaseDN: a misconfigured base must not read as every user gone.
			return nil, fmt.Errorf("directory user search: %w", err)
		}
		switch {
		case len(res.Entries) == 0:
			out[i] = Gone
		case len(res.Entries) > 1:
			out[i] = Unknown
		default:
			out[i] = d.status(res.Entries[0], a.ExternalID)
		}
	}
	return out, nil
}

// status is what the one entry matching an account's name says about it.
func (d *Directory) status(e *ldap.Entry, externalID string) Status {
	if d.externalID(e) != externalID {
		return Gone // the name now belongs to another entry
	}
	uac := e.GetAttributeValue("userAccountControl")
	if uac == "" {
		return Active // not Active Directory: a disabled OpenLDAP account counts only once its entry is gone
	}
	if v, err := strconv.ParseInt(uac, 10, 64); err == nil && v&adAccountDisabled != 0 {
		return Disabled
	}
	return Active
}

// externalID is the stable id of a user entry: the ID attribute, or the DN without one.
func (d *Directory) externalID(e *ldap.Entry) string {
	if id := attrString(e, d.cfg.IDAttribute); id != "" {
		return id
	}
	return "dn:" + strings.ToLower(e.DN)
}

// attrString reads an attribute as text, or hex for binary values such as Active Directory's objectGUID.
func attrString(e *ldap.Entry, attr string) string {
	raw := e.GetRawAttributeValue(attr)
	if len(raw) == 0 {
		return ""
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	return hex.EncodeToString(raw)
}
