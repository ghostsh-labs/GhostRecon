package dedup

import "strings"

// approvedTerms is the closed vocabulary that fingerprint text is built from. A word
// not in this list never reaches the embedding model, so identifiers, names, emails,
// hosts, secrets and quoted evidence are excluded by construction rather than by
// pattern matching. Changing this list changes what is embedded: bump
// RedactionVersion with it.
var approvedTerms = setOf(`
a an the of on in to for by via with without from and or not no nor as at into onto
through across between within before after during while when where which that this
these those it its their they them is are be been being was were has have had can
could may might will would should must does do did than then also only any all every
each some own other another same more less most least many much few one two multiple
single unlimited arbitrary another's other's users' user's

idor bola bfla xss ssrf csrf xsrf sqli sql nosql injection rce xxe ssti lfi rfi crlf
cors csp hsts jwt jwk jws saml oauth oidc sso otp mfa totp captcha graphql rest api
json xml html svg css javascript script iframe websocket http https tls ssl dns cname
cookie cookies header headers token tokens session sessions nonce signature algorithm
none alg hmac rsa key keys secret secrets credential credentials password passwords
passcode pin hash hashes salt cache cdn proxy smuggling desync poisoning deception
clickjacking framing prototype pollution deserialization serialization template
traversal inclusion upload uploads download downloads redirect redirects redirection
takeover subdomain dangling enumeration brute force rate limit limits limiting lockout
throttle throttling race condition toctou replay reuse reused fixation hijacking
impersonation escalation privilege privileges vertical horizontal bypass bypassed
broken access control authentication authorization authn authz unauthenticated
unauthorized authenticated authorized missing improper insecure weak predictable
guessable sequential incremental default hardcoded exposed exposure disclosure leak
leaks leaked leakage information sensitive personal private internal metadata
verbose debug stack trace error errors version versions banner misconfiguration
misconfigured open reflected stored dom blind persistent self mass assignment
parameter parameters pollution business logic price prices quantity negative
discount coupon coupons gift card balance refund refunds payment payments checkout
cart order orders invoice invoices billing subscription subscriptions plan plans
validation validated unvalidated sanitization sanitized unsanitized encoding encoded
unencoded escaping escaped unescaped filter filtering allowlist denylist blacklist
whitelist check checks checked unchecked ownership scope scoped tenant tenants
isolation organization organizations org workspace workspaces team teams project
projects member members membership role roles permission permissions admin
administrator administrators moderator owner owners support staff employee employees
customer customers user users account accounts profile profiles avatar picture
image images photo photos file files attachment attachments document documents
report reports export exports import imports backup backups log logs audit
notification notifications email emails message messages chat comment comments post
posts review reviews ticket tickets search query results result page pages form forms
field fields setting settings preference preferences dashboard panel console portal
login logout signin signout signup register registration onboarding invite invites
invitation invitations reset recovery forgot verification verify verified confirm
confirmation change update updates delete deletion remove create creation edit
modify modification read write view list listing detail details share sharing link
links url urls endpoint endpoints route routes path paths webhook webhooks callback
callbacks integration integrations connector connectors plugin plugins extension
extensions mobile app application applications web server servers client clients
backend frontend service services microservice cloud bucket buckets storage
database databases network networks host hosts address addresses port ports
localhost loopback private public external third party partner vendor analytics
tracking newsletter marketing catalog product products inventory shipping
delivery address addresses phone sms otp

allow allows allowed allowing let lets permit permits enable enables enabled
disable disabled accept accepts accepted accepting reject rejects rejected return
returns returned returning respond responds response responses request requests
requested send sends sent fetch fetches fetched fetching load loads loaded render
renders rendered rendering execute executes executed execution run runs running
reach reaches reached access accesses accessed accessing read reads reading obtain
obtains obtained steal steals stolen gain gains gained escalate escalates escalated
take takes taken modify modifies modified overwrite overwrites overwritten replace
replaces replaced change changes changed delete deletes deleted view views viewed
list lists listed enumerate enumerates enumerated guess guesses guessed guessing
increment increments incremented incrementing iterate iterating forge forges forged
forging sign signs signed unsigned spoof spoofs spoofed reveal reveals revealed
expose exposes leak leaks include includes included contain contains contained
inject injects injected store stores trigger triggers triggered persist persists
persisted remain remains remained invalidate invalidated invalidation expire
expires expired expiry expiration rotate rotated revoke revoked verify verifies
validate validates sanitize sanitizes escape escapes encode encodes trust trusts
trusted untrusted follow follows followed process processes processed parse parses
parsed bind binds bound assign assigns assigned grant grants granted promote
promotes promoted impersonate impersonates

attacker attackers victim victims viewer viewers visitor visitors anonymous
unauthenticated logged signed another other others any arbitrary own their
cross site origin same side server-side client-side cross-site cross-origin
full partial complete entire whole new old previous existing current valid invalid
first second identifier identifiers id ids number numbers numeric value values
input inputs output outputs content body bodies data record records object objects
resource resources instance item items entry entries name names type types
format size length count status code codes state flow flows step steps stage action
actions feature features function functions functionality operation operations
method methods event events job jobs task tasks queue queues
`)

func setOf(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

// isApproved accepts a lower-case word in the vocabulary, or one whose simple plural
// or verb suffix reduces to a vocabulary word.
func isApproved(w string) bool {
	if approvedTerms[w] {
		return true
	}
	for _, suf := range []string{"s", "es", "ed", "ing", "ly"} {
		if base, ok := strings.CutSuffix(w, suf); ok && len(base) >= 3 && approvedTerms[base] {
			return true
		}
	}
	return false
}

// r2 additions, reviewed against the words r1 dropped from the calibration pairs.
// Deliberately still excluded from that list: function words with no distinguishing
// value (so, against, out, regardless, still, again, once, even, such, who, whoever,
// whose, themselves, directly), number words that could spell values (six), and
// deployment geography (eu, european). The stray "s" was a possessive artifact, now
// handled by normalizeSource rather than the vocabulary.
var r2Additions = setOf(`
anti attribute attributes boolean clause column columns concatenated concatenate
configuration configured configure config configs deployment deprovisioned
deprovision destination docs documentation domain domains embedded embed enforce
enforced enforcement extraction extract framework frameworks handler handlers
handling handle inline local locked malformed pattern patterns pdf pdfs policy
policies range ranges referrer referer region regional replacement restriction
restrictions restricted unrestricted reusable sort sorting submission submissions
submitted submit target targets throttled unclaimed claimable readable writable
issued issue display displayed date time timing test option options digit digits

changing served serve supplied supply adding add applied apply attached attach
authenticates authenticate available belong belongs call calls carry carries claim
claims claimed completing crafted craft declares declare disclosed disclose echoed
echo entered enter exact failed fail forced generated generate keeps keep lacks lack
letting naming name never always placed place points point possible pulls pull
regular removing repeated repeat require required requires set sets shows show
succeeds succeed successful success term terms use used uses using working work
wrong amount amounts based including enabling next

cwe owasp top weakness weaknesses vulnerability vulnerabilities vulnerable outdated
component components cryptographic cryptography crypto failure failures design
identification software integrity security logging monitoring forgery
neutralization neutralize improperly generation command commands os shell eval
dangerous actor actors transmission cleartext plaintext insufficient insufficiently
expiration entity external excessive attempts attempt integer overflow underflow
bounds null pointer dereference uncontrolled consumption exhaustion denial dos
layer layers ui permissive certificate certificates risky inadequate strength random
randomness entropy httponly samesite secure flag flags management dynamically
determined controlled inventory unsafe property level regex redos catastrophic
backtracking oracle padding downgrade encryption encrypt encrypted unencrypted
wildcard subresource sri dependency dependencies library libraries package packages
chain tampering tamper tampered repudiation idempotency idempotent concurrency
concurrent quota quotas pagination cursor batch batching bulk spoofing

wallet wallets transfer transfers transaction transactions payout payouts bank
banking kyc identity group groups channel channels repository repositories repo
repos branch branches pipeline pipelines build builds release releases environment
environments variable variables vault consent refresh mutation mutations resolver
resolvers schema introspection alias aliases rpc grpc soap wsdl sitemap robots
health metrics actuator swagger openapi graphiql terminal editor markdown preview
previews thumbnail thumbnails csv spreadsheet archive zip media video videos audio
stream streams calendar booking bookings reservation reservations appointment
appointments tier trial license licenses worker workers cron scheduler mailer mail
inbox ldap directory directories folder folders drive rating ratings wishlist
location locations map maps geolocation device devices push voice bot bots assistant
ai llm prompt prompts model models
`)

func init() {
	for w := range r2Additions {
		approvedTerms[w] = true
	}
}
