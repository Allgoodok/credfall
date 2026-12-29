// Package aws finds AWS credentials and the roles that local settings say
// they can become.
package aws

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Allgoodok/credfall/internal/scan"
	"github.com/Allgoodok/credfall/internal/scan/ini"
	"github.com/Allgoodok/credfall/internal/secret"
)

// Location is where something was found: a file and line, or a variable in
// the environment.
type Location struct {
	Path string
	Line int
	Env  string
}

// Role is a role that local settings say a credential can become.
type Role struct {
	Account string
	Name    string
	// Profile is the profile whose settings name the role.
	Profile string
	// Via is the role this one is reached through, as "account/name". It is
	// empty when the credential becomes the role directly.
	Via string
	// MFA is true when the profile sets mfa_serial. That is a local setting:
	// the role itself may not require MFA.
	MFA bool
	Location
}

// Key returns "account/name", which identifies the role.
func (r Role) Key() string { return r.Account + "/" + r.Name }

// Credential is one AWS access key, however many places hold it.
type Credential struct {
	// KeyID is the key ID with its middle removed, or "" if the ID doesn't
	// have the shape of an AWS key ID.
	KeyID string
	Kind  Kind
	// Origin says what kind of place the key was found in.
	Origin Origin
	// Account is the account number. AccountGuessed is true when it was
	// worked out from the key ID and not stated by a file.
	Account        string
	AccountGuessed bool
	// Role is set when a cache file says the key belongs to a role session.
	Role      *Role
	Profiles  []string
	Locations []Location
	// Expires is the expiry, when a file states one. Expired is true when
	// it has passed.
	Expires time.Time
	Expired bool
	// Renewable is true when what is stored next to the key can get a new
	// one without the user: a refresh token and the key it is bound to.
	Renewable bool
	// Usable is false for a key that can't work. Why says why.
	Usable bool
	Why    string
	// Roles are the roles local settings say this key can become.
	Roles []Role
}

// Origin is the kind of place a key was found in.
type Origin int

const (
	// Stored is a key in the credentials or config file.
	Stored Origin = iota
	// Environment is a key in environment variables.
	Environment
	// RoleCache is a temporary key the AWS CLI saved after becoming a role.
	RoleCache
	// LoginCache is a temporary key saved by "aws login".
	LoginCache
)

// SSORole is an account and role that a profile reaches through SSO.
type SSORole struct {
	Account string
	Name    string
	Profile string
	Location
}

// SSOSession is a saved AWS SSO sign-in.
type SSOSession struct {
	// Name is the session name from the config file, or "".
	Name string
	// Host is the host of the SSO start address.
	Host string
	Location
	Expires time.Time
	Expired bool
	// Renewable is true when the file holds all that is needed to get a
	// new access token without the user: a refresh token, and a client
	// registration that hasn't expired.
	Renewable bool
	// Usable is true when the access token is valid or can be renewed.
	Usable bool
	// Roles are the accounts and roles the config file lists for this
	// session. The token may allow more, so these are "at least".
	Roles []SSORole
	// Chain are roles reached by becoming an SSO role first.
	Chain []Role
}

// Process is a profile whose keys come from another program. The program is
// never run and its command line is never shown.
type Process struct {
	Profile string
	Location
}

// Result is what the AWS finder found.
type Result struct {
	Credentials []Credential
	SSO         []SSOSession
	Processes   []Process
	// Placeholders counts documentation examples and filler values.
	Placeholders int
	// Incomplete counts key IDs with no secret, or secrets with no key ID.
	// An access key ID alone is an identifier, not a secret.
	Incomplete int
}

type profile struct {
	name    string
	loc     Location
	credIdx int // index into Result.Credentials, or -1
	roleARN string
	roleLoc Location
	source  string
	credSrc string
	mfa     bool
	process bool
	// webIdentity is true when the profile gets its keys from a web
	// identity token file, which is not read.
	webIdentity bool
	ssoName     string
	ssoURL      string
	ssoAcct     string
	ssoRole     string
	login       string
	loginIdx    int
}

type finder struct {
	r        *scan.Reader
	now      time.Time
	res      Result
	byID     map[string]int
	profiles map[string]*profile
	order    []string
	sessions map[string]string // sso-session name -> start address
	// sessionOrder lists the session names in the order the file has them.
	sessionOrder []string
	envIdx       int
	pending      []ssoChain
	// data holds the files read so far, by real path, so that one file
	// used as both the config and the credentials file is parsed as each.
	data map[string][]byte
	// roleSeen says which roles a credential or sign-in already has.
	roleSeen map[string]bool
}

func secretKey(key string) bool {
	return key == "aws_secret_access_key" || key == "aws_session_token" ||
		key == "aws_security_token" || key == "credential_process"
}

// Find reads the standard AWS locations.
func Find(r *scan.Reader, now time.Time) Result {
	f := &finder{r: r, now: now, byID: map[string]int{}, profiles: map[string]*profile{}, sessions: map[string]string{}, envIdx: -1,
		data: map[string][]byte{}, roleSeen: map[string]bool{}}
	home := r.Home()
	dir := filepath.Join(home.Dir, ".aws")

	configPath := filepath.Join(dir, "config")
	if p := home.Env["AWS_CONFIG_FILE"]; p != "" {
		configPath = expandHome(p, home.Dir)
	}
	credsPath := filepath.Join(dir, "credentials")
	if p := home.Env["AWS_SHARED_CREDENTIALS_FILE"]; p != "" {
		credsPath = expandHome(p, home.Dir)
	}

	f.readINI(configPath, true)
	f.readINI(credsPath, false)
	f.readEnv(home.Env)
	f.readRoleCache(filepath.Join(dir, "cli", "cache"))
	loginCache := filepath.Join(dir, "login", "cache")
	if p := home.Env["AWS_LOGIN_CACHE_DIRECTORY"]; p != "" {
		loginCache = expandHome(p, home.Dir)
	}
	f.readLoginCache(loginCache)
	f.resolveRoles()
	f.readSSOCache(filepath.Join(dir, "sso", "cache"))
	return f.res
}

// expandHome resolves a leading ~ in a path from the environment, as the
// AWS tools do.
func expandHome(path, home string) string {
	switch {
	case path == "~":
		return home
	case strings.HasPrefix(path, "~/"):
		return filepath.Join(home, path[2:])
	}
	return path
}

// unquote removes one pair of quotes around a profile or session name. The
// AWS CLI splits section names the way a shell does.
func unquote(name string) string {
	name = strings.TrimSpace(name)
	if n := len(name); n >= 2 && (name[0] == '\'' || name[0] == '"') && name[n-1] == name[0] {
		return name[1 : n-1]
	}
	return name
}

func (f *finder) profile(name string, loc Location) *profile {
	p := f.profiles[name]
	if p == nil {
		p = &profile{name: name, loc: loc, credIdx: -1, loginIdx: -1}
		f.profiles[name] = p
		f.order = append(f.order, name)
	}
	return p
}

func (f *finder) readINI(path string, isConfig bool) {
	file, status := f.r.ReadKnown(path)
	var data []byte
	switch status {
	case scan.OK:
		data = file.Data
		f.data[file.Real] = data
	case scan.Duplicate:
		// The same file under a second name: one file can be both the
		// config and the credentials file.
		var ok bool
		if data, ok = f.data[file.Real]; !ok {
			return
		}
	default:
		return
	}
	parsed := ini.Parse(data, secretKey)
	for _, line := range parsed.BadLines {
		f.r.AddProblem(path, line, "not a valid setting")
	}
	for _, s := range parsed.Sections {
		name := s.Name
		if isConfig {
			switch {
			case name == "default":
			case strings.HasPrefix(name, "profile "):
				name = unquote(strings.TrimPrefix(name, "profile "))
			case strings.HasPrefix(name, "sso-session "):
				session := unquote(strings.TrimPrefix(name, "sso-session "))
				if u := s.Keys["sso_start_url"].Text; u != "" {
					if _, known := f.sessions[session]; !known {
						f.sessionOrder = append(f.sessionOrder, session)
					}
					f.sessions[session] = u
				}
				continue
			default:
				continue
			}
		}
		loc := Location{Path: path, Line: s.Line}
		p := f.profile(name, loc)

		id, hasID := s.Keys["aws_access_key_id"]
		sec, hasSecret := s.Keys["aws_secret_access_key"]
		token := s.Keys["aws_session_token"].Secret
		if token.IsZero() {
			token = s.Keys["aws_security_token"].Secret
		}
		if hasID || hasSecret {
			keyLoc := loc
			if hasID {
				keyLoc.Line = id.Line
			}
			if idx := f.addKey(id.Text, sec.Secret, token, Stored, keyLoc); idx >= 0 {
				f.addProfile(idx, name)
				p.credIdx = idx
			}
		}

		if v, ok := s.Keys["role_arn"]; ok {
			p.roleARN, p.roleLoc = v.Text, Location{Path: path, Line: v.Line}
		}
		if v, ok := s.Keys["source_profile"]; ok {
			p.source = v.Text
		}
		if v, ok := s.Keys["credential_source"]; ok {
			p.credSrc = v.Text
		}
		if _, ok := s.Keys["mfa_serial"]; ok {
			p.mfa = true
		}
		if v, ok := s.Keys["credential_process"]; ok {
			p.process = true
			f.res.Processes = append(f.res.Processes, Process{Profile: secret.Name(name), Location: Location{Path: path, Line: v.Line}})
		}
		if _, ok := s.Keys["web_identity_token_file"]; ok {
			p.webIdentity = true
		}
		if v, ok := s.Keys["sso_session"]; ok {
			p.ssoName = v.Text
		}
		if v, ok := s.Keys["sso_start_url"]; ok {
			p.ssoURL = v.Text
		}
		if v, ok := s.Keys["sso_account_id"]; ok {
			p.ssoAcct, p.loc = v.Text, Location{Path: path, Line: v.Line}
		}
		if v, ok := s.Keys["sso_role_name"]; ok {
			p.ssoRole = v.Text
		}
		if v, ok := s.Keys["login_session"]; ok {
			p.login = v.Text
		}
	}
}

func (f *finder) addProfile(idx int, name string) {
	name = secret.Name(name)
	c := &f.res.Credentials[idx]
	for _, p := range c.Profiles {
		if p == name {
			return
		}
	}
	c.Profiles = append(c.Profiles, name)
}

// addKey records one key ID and secret found together. It returns the index
// of the credential, or -1 if the pair is not a finding.
func (f *finder) addKey(id string, sec, token secret.Secret, origin Origin, loc Location) int {
	id = strings.TrimSpace(id)
	switch {
	case id == "" || sec.IsZero():
		// An access key ID alone is an identifier, not a secret, and a
		// secret alone can't be used.
		f.res.Incomplete++
		return -1
	case secret.IsPlaceholder(id) || sec.IsPlaceholder():
		f.res.Placeholders++
		return -1
	}
	hasToken := !token.IsZero() && !token.IsPlaceholder()
	if idx, ok := f.byID[id]; ok {
		c := &f.res.Credentials[idx]
		c.Locations = append(c.Locations, loc)
		if !c.Usable && c.Why == whyNoToken && hasToken {
			// Another copy of the same key has its token.
			c.Usable, c.Why = true, ""
		}
		return idx
	}

	c := Credential{KeyID: maskKeyID(id), Kind: kindOf(id), Origin: origin, Locations: []Location{loc}, Usable: true}
	if acct, ok := AccountFromKeyID(id); ok {
		c.Account, c.AccountGuessed = acct, true
	}
	if c.Kind == Temporary && !hasToken {
		c.Usable, c.Why = false, whyNoToken
	}
	f.res.Credentials = append(f.res.Credentials, c)
	f.byID[id] = len(f.res.Credentials) - 1
	return f.byID[id]
}

const whyNoToken = "a temporary key with no session token"

func (f *finder) readEnv(env map[string]string) {
	id, sec := env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"]
	if id == "" && sec == "" {
		return
	}
	token := env["AWS_SESSION_TOKEN"]
	if token == "" {
		token = env["AWS_SECURITY_TOKEN"] // the older name, still read by the AWS tools
	}
	f.envIdx = f.addKey(id, secret.New([]byte(sec)), secret.New([]byte(token)), Environment, Location{Env: "AWS_ACCESS_KEY_ID"})
}

func parseTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05UTC", "2006-01-02T15:04:05Z0700", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// maxCacheFiles is how many files are read from one cache folder.
const maxCacheFiles = 1000

func (f *finder) jsonFiles(dir string) []string {
	var out []string
	for _, name := range f.r.List(dir) {
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		if len(out) == maxCacheFiles {
			f.r.AddProblem(dir, 0, "holds more than 1,000 files; the rest were not read")
			break
		}
		out = append(out, filepath.Join(dir, name))
	}
	return out
}

// decode reads a JSON cache file into doc. It reports false, and records
// why, if the file can't be used.
func (f *finder) decode(path string, data []byte, doc any) bool {
	switch {
	case !json.Valid(data):
		f.r.AddProblem(path, 0, "isn't valid JSON")
	case json.Unmarshal(data, doc) != nil:
		// The library's message can quote the file, so it is never shown.
		f.r.AddProblem(path, 0, "isn't in the format expected")
	default:
		return true
	}
	return false
}

// expire marks a credential unusable if its stated expiry has passed.
func (f *finder) expire(c *Credential, expiry string) {
	t, ok := parseTime(expiry)
	if !ok {
		return
	}
	c.Expires = t
	if !t.After(f.now) {
		c.Expired = true
		if c.Usable {
			c.Usable, c.Why = false, "expired"
		}
	}
}

func (f *finder) readRoleCache(dir string) {
	for _, path := range f.jsonFiles(dir) {
		file, status := f.r.Read(path)
		if status != scan.OK {
			continue
		}
		var doc struct {
			Credentials struct {
				AccessKeyID     string        `json:"AccessKeyId"`
				SecretAccessKey secret.Secret `json:"SecretAccessKey"`
				SessionToken    secret.Secret `json:"SessionToken"`
				Expiration      string        `json:"Expiration"`
				AccountID       string        `json:"AccountId"`
			} `json:"Credentials"`
			AssumedRoleUser struct {
				Arn string `json:"Arn"`
			} `json:"AssumedRoleUser"`
		}
		if !f.decode(path, file.Data, &doc) {
			continue
		}
		idx := f.addKey(doc.Credentials.AccessKeyID, doc.Credentials.SecretAccessKey, doc.Credentials.SessionToken, RoleCache, Location{Path: path})
		if idx < 0 {
			continue
		}
		c := &f.res.Credentials[idx]
		f.expire(c, doc.Credentials.Expiration)
		if accountShape.MatchString(doc.Credentials.AccountID) {
			c.Account, c.AccountGuessed = doc.Credentials.AccountID, false
		}
		if m := assumedShape.FindStringSubmatch(doc.AssumedRoleUser.Arn); m != nil {
			c.Account, c.AccountGuessed = m[1], false
			c.Role = &Role{Account: m[1], Name: secret.Name(m[2]), Location: Location{Path: path}}
		}
	}
}

func (f *finder) readLoginCache(dir string) {
	// The file is named after a hash of the profile's login_session.
	byName := map[string][]string{}
	for _, name := range f.order {
		if p := f.profiles[name]; p.login != "" {
			sum := sha256.Sum256([]byte(p.login))
			byName[hex.EncodeToString(sum[:])] = append(byName[hex.EncodeToString(sum[:])], name)
		}
	}
	for _, path := range f.jsonFiles(dir) {
		file, status := f.r.Read(path)
		if status != scan.OK {
			continue
		}
		var doc struct {
			AccessToken struct {
				AccessKeyID     string        `json:"accessKeyId"`
				SecretAccessKey secret.Secret `json:"secretAccessKey"`
				SessionToken    secret.Secret `json:"sessionToken"`
				AccountID       string        `json:"accountId"`
				ExpiresAt       string        `json:"expiresAt"`
			} `json:"accessToken"`
			RefreshToken secret.Secret `json:"refreshToken"`
			IDToken      secret.Secret `json:"idToken"`
			DPoPKey      secret.Secret `json:"dpopKey"`
		}
		if !f.decode(path, file.Data, &doc) {
			continue
		}
		idx := f.addKey(doc.AccessToken.AccessKeyID, doc.AccessToken.SecretAccessKey, doc.AccessToken.SessionToken, LoginCache, Location{Path: path})
		if idx < 0 {
			continue
		}
		c := &f.res.Credentials[idx]
		f.expire(c, doc.AccessToken.ExpiresAt)
		if accountShape.MatchString(doc.AccessToken.AccountID) {
			c.Account, c.AccountGuessed = doc.AccessToken.AccountID, false
		}
		// The refresh token works only with the key stored beside it. With
		// both, the AWS tools get new keys without asking the user.
		c.Renewable = !doc.RefreshToken.IsZero() && !doc.DPoPKey.IsZero()
		if c.Expired && c.Renewable && c.Why == "expired" {
			c.Usable, c.Why = true, ""
		}

		for _, name := range byName[strings.TrimSuffix(filepath.Base(path), ".json")] {
			f.profiles[name].loginIdx = idx
			f.addProfile(idx, name)
		}
	}
}

// maxChain is how many profiles a role chain may pass through.
const maxChain = 20

// base says what a profile's keys come from.
type base struct {
	cred  int // index into Credentials, or -1
	sso   string
	steps []Role
}

// source finds what stands behind a profile, following source_profile through
// as many profiles as it takes. It stops on a loop.
func (f *finder) source(name string, visited map[string]bool) (base, string) {
	p := f.profiles[name]
	if p == nil {
		return base{cred: -1}, "names a source profile that doesn't exist"
	}
	// Keys stored in a profile win over anything else it says.
	if p.credIdx >= 0 {
		return base{cred: p.credIdx}, ""
	}
	if p.loginIdx >= 0 {
		return base{cred: p.loginIdx}, ""
	}
	if visited[name] {
		return base{cred: -1}, "leads back to itself through source_profile"
	}
	if len(visited) == maxChain {
		return base{cred: -1}, "is more than 20 profiles away from its keys; not followed"
	}
	visited[name] = true

	switch {
	case p.roleARN != "":
		m := roleARNShape.FindStringSubmatch(p.roleARN)
		if m == nil {
			return base{cred: -1}, "has a role_arn that isn't a role"
		}
		var b base
		var problem string
		switch {
		case p.source != "":
			b, problem = f.source(p.source, visited)
		case strings.EqualFold(p.credSrc, "Environment"):
			if f.envIdx < 0 {
				return base{cred: -1}, "takes its keys from the environment, which holds none"
			}
			b = base{cred: f.envIdx}
		case p.credSrc != "":
			return base{cred: -1}, "takes its keys from a cloud machine, not from this laptop"
		case p.webIdentity:
			return base{cred: -1}, "takes its keys from a web identity token file, which isn't read"
		default:
			return base{cred: -1}, "names a role but nothing to become it with"
		}
		if problem != "" {
			return b, problem
		}
		role := Role{Account: m[1], Name: secret.Name(lastPart(m[2])), Profile: secret.Name(name), MFA: p.mfa, Location: p.roleLoc}
		if n := len(b.steps); n > 0 {
			role.Via = b.steps[n-1].Key()
		}
		b.steps = append(append([]Role(nil), b.steps...), role)
		return b, ""
	case p.ssoAcct != "" && p.ssoRole != "":
		start := f.startURL(p)
		if start == "" {
			return base{cred: -1}, "uses SSO but names no start address"
		}
		if !accountShape.MatchString(p.ssoAcct) || !roleName.MatchString(p.ssoRole) {
			return base{cred: -1}, "has SSO settings that aren't an account and a role"
		}
		return base{cred: -1, sso: start, steps: []Role{{Account: p.ssoAcct, Name: secret.Name(p.ssoRole), Profile: secret.Name(name), Location: p.loc}}}, ""
	case p.process:
		return base{cred: -1}, "takes its keys from another program, which is never run"
	}
	return base{cred: -1}, "has no keys that can be seen"
}

func lastPart(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		return path[i+1:]
	}
	return path
}

func (f *finder) startURL(p *profile) string {
	if p.ssoName != "" {
		return normaliseURL(f.sessions[p.ssoName])
	}
	return normaliseURL(p.ssoURL)
}

func normaliseURL(u string) string {
	u = strings.TrimSpace(u)
	if i := strings.IndexByte(u, '#'); i >= 0 {
		u = u[:i]
	}
	return strings.TrimRight(u, "/")
}

// ssoChains holds role chains that start from an SSO session, by start address.
type ssoChain struct {
	start string
	roles []Role
}

func (f *finder) resolveRoles() {
	for _, name := range f.order {
		p := f.profiles[name]
		if p.roleARN == "" {
			continue
		}
		b, problem := f.resolveProfile(p)
		if problem != "" {
			f.r.AddProblem(p.roleLoc.Path, p.roleLoc.Line, "this profile "+problem)
			continue
		}
		switch {
		case b.cred >= 0:
			c := &f.res.Credentials[b.cred]
			c.Roles = f.mergeRoles(fmt.Sprint("key ", b.cred), c.Roles, b.steps)
		case b.sso != "":
			f.pending = append(f.pending, ssoChain{start: b.sso, roles: b.steps})
		}
	}
}

// resolveProfile handles a profile that names a role. A profile that holds
// its own keys and names a role uses those keys to become it.
func (f *finder) resolveProfile(p *profile) (base, string) {
	if p.credIdx >= 0 && (p.source == "" || p.source == p.name) && p.credSrc == "" {
		m := roleARNShape.FindStringSubmatch(p.roleARN)
		if m == nil {
			return base{cred: -1}, "has a role_arn that isn't a role"
		}
		return base{cred: p.credIdx, steps: []Role{{Account: m[1], Name: secret.Name(lastPart(m[2])), Profile: secret.Name(p.name), MFA: p.mfa, Location: p.roleLoc}}}, ""
	}
	// Step past the profile's own keys: with a source_profile set, the role
	// is reached from the source, not from them.
	saved := p.credIdx
	p.credIdx = -1
	savedLogin := p.loginIdx
	p.loginIdx = -1
	b, problem := f.source(p.name, map[string]bool{})
	p.credIdx, p.loginIdx = saved, savedLogin
	return b, problem
}

// mergeRoles adds roles to the list of an owner, a credential or a sign-in,
// leaving out those it already has.
func (f *finder) mergeRoles(owner string, have, add []Role) []Role {
	for _, r := range add {
		key := owner + "\x00" + r.Key() + "\x00" + r.Via
		if !f.roleSeen[key] {
			f.roleSeen[key] = true
			have = append(have, r)
		}
	}
	return have
}

func (f *finder) readSSOCache(dir string) {
	// Sessions the config file knows about, by start address.
	type known struct {
		name  string
		roles []SSORole
		chain []Role
	}
	byStart := map[string]*known{}
	get := func(start string) *known {
		k := byStart[start]
		if k == nil {
			k = &known{}
			byStart[start] = k
		}
		return k
	}
	for _, name := range f.sessionOrder {
		// Two sessions with one start address: the first one names it.
		if s := normaliseURL(f.sessions[name]); s != "" && get(s).name == "" {
			get(s).name = name
		}
	}
	for _, name := range f.order {
		p := f.profiles[name]
		start := f.startURL(p)
		if start == "" || !accountShape.MatchString(p.ssoAcct) || !roleName.MatchString(p.ssoRole) {
			continue
		}
		k := get(start)
		k.roles = append(k.roles, SSORole{Account: p.ssoAcct, Name: secret.Name(p.ssoRole), Profile: secret.Name(name), Location: p.loc})
	}
	for _, c := range f.pending {
		k := get(c.start)
		// The first step is the SSO role itself, already listed above.
		k.chain = f.mergeRoles("sso "+c.start, k.chain, c.roles[1:])
	}

	for _, path := range f.jsonFiles(dir) {
		file, status := f.r.Read(path)
		if status != scan.OK {
			continue
		}
		var doc struct {
			StartURL     string        `json:"startUrl"`
			AccessToken  secret.Secret `json:"accessToken"`
			ExpiresAt    string        `json:"expiresAt"`
			RefreshToken secret.Secret `json:"refreshToken"`
			ClientID     secret.Secret `json:"clientId"`
			ClientSecret secret.Secret `json:"clientSecret"`
			Registration string        `json:"registrationExpiresAt"`
		}
		if !f.decode(path, file.Data, &doc) {
			continue
		}
		if doc.AccessToken.IsZero() {
			// A client registration, not a sign-in. Nothing to report.
			continue
		}
		if doc.AccessToken.IsPlaceholder() {
			f.res.Placeholders++
			continue
		}
		// A refresh token works only with the client registration stored
		// beside it, and only until that registration expires. With all of
		// them, the AWS tools get a new access token without the user.
		s := SSOSession{Location: Location{Path: path}}
		s.Renewable = !doc.RefreshToken.IsZero() && !doc.ClientID.IsZero() && !doc.ClientSecret.IsZero()
		if t, ok := parseTime(doc.Registration); ok && !t.After(f.now) {
			s.Renewable = false
		}
		if t, ok := parseTime(doc.ExpiresAt); ok {
			s.Expires = t
			s.Expired = !t.After(f.now)
		}
		s.Usable = !s.Expired || s.Renewable
		start := normaliseURL(doc.StartURL)
		if u, err := url.Parse(start); err == nil && hostShape.MatchString(u.Hostname()) {
			s.Host = u.Hostname()
		}
		k := byStart[start]
		if k == nil {
			// Some files don't state the start address. The file is named
			// after a hash of the session name or of the address.
			base := strings.TrimSuffix(filepath.Base(path), ".json")
			candidates := make([]string, 0, len(byStart))
			for candidate := range byStart {
				candidates = append(candidates, candidate)
			}
			sort.Strings(candidates)
			for _, candidate := range candidates {
				known := byStart[candidate]
				for _, name := range []string{known.name, candidate} {
					sum := sha1.Sum([]byte(name))
					if name != "" && hex.EncodeToString(sum[:]) == base {
						k = known
						if u, err := url.Parse(candidate); err == nil && hostShape.MatchString(u.Hostname()) {
							s.Host = u.Hostname()
						}
					}
				}
			}
		}
		if k != nil {
			s.Name, s.Roles, s.Chain = secret.Name(k.name), k.roles, k.chain
		}
		f.res.SSO = append(f.res.SSO, s)
	}
	sort.SliceStable(f.res.SSO, func(i, j int) bool { return f.res.SSO[i].Path < f.res.SSO[j].Path })
}
