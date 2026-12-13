package hitl

// Local resume credential. The Tool Gateway admits agent SVIDs only, and a worker
// has none, so outside the local demo a resumed call carries no agent credential (the
// production credential for resume is a registered follow-up). In environment "local" the
// worker may hold the local issuer's private key; LocalResumeAuthorizer then mints, for one
// resumed call of an approval an agent filed, a JWT-SVID for that agent and sends it as the
// bearer next to the one-shot capability token:
//
//	sub spiffe://<trust domain>/tenant/<subject tenant>/agent/<subject principal>
//	aud tool-gw        iss <issuer>        exp - iat = 60 s        alg ES256
//
// The subject is the ResumeSubject the service passes with the call; the request is only
// written to. A credential is minted only when the stored envelope's principal type is AGENT
// and the approval row's recorded requester is that same principal (ResumeSubject.credentialed);
// for every other subject nothing is minted and the request leaves as it would without the
// key, with no bearer. This is the second of two layers. The first is create: an AGENT-typed
// envelope is accepted only from a caller authenticated as that agent (validateCreate), so a
// person who files an approval never has an AGENT-typed envelope stored. The row records the
// requester's id, not its type, so this layer alone cannot tell an agent's approval from a
// row written with a person's id and an AGENT-typed envelope; create is what prevents that
// row. The mint is wim.NewLocalIssuer, which exists only in environment "local", so this
// cannot be built anywhere else. Neither the key nor a token is logged or put in an error.

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	// LocalResumeAudience is the audience of a minted resume credential (the Tool Gateway's).
	LocalResumeAudience = "tool-gw"
	// LocalResumeTokenTTL is the lifetime of a minted resume credential.
	LocalResumeTokenTTL = 60 * time.Second
)

// errLocalResumeMint is every mint failure (it never carries token or key material).
var errLocalResumeMint = errors.New("hitl: local resume credential unavailable")

// LocalResumeAuthorizer returns the HTTPGateway subject authorizer described above. It
// fails unless environment is exactly "local" (wim.ErrLocalIssuerNotLocal) and the trust
// domain, issuer and P-256 key are usable. now is the minting clock (nil: time.Now).
func LocalResumeAuthorizer(environment string, td spiffeid.TrustDomain, issuer string, key *ecdsa.PrivateKey, now func() time.Time) (func(*http.Request, ResumeSubject) error, error) {
	if !wim.LocalIssuerAllowed(environment) {
		return nil, fmt.Errorf("%w: environment %q", wim.ErrLocalIssuerNotLocal, environment)
	}
	mint, err := wim.NewLocalIssuer(environment, td, LocalResumeAudience, issuer, key, now)
	if err != nil {
		return nil, err
	}
	return func(req *http.Request, subject ResumeSubject) error {
		if req == nil {
			return errLocalResumeMint
		}
		// Whatever the caller put there, the only credential is the one minted here.
		req.Header.Del("Authorization")
		if !subject.credentialed() {
			return nil
		}
		token, err := mint.Mint(wim.WorkloadID{TenantID: subject.TenantID, AgentID: subject.PrincipalID}, LocalResumeTokenTTL)
		if err != nil {
			return errLocalResumeMint
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return nil
	}, nil
}
