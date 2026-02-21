;; Encode Shape - Decentralized Reputation System

;; =============================================================
;; CONSTANTS
;; =============================================================

(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-ALREADY-REGISTERED   (err u101))
(define-constant ERR-NOT-FOUND            (err u102))
(define-constant ERR-INVALID-SCORE        (err u103))
(define-constant ERR-INVALID-CREDENTIAL   (err u104))
(define-constant ERR-DISPUTE-EXISTS       (err u105))
(define-constant ERR-DISPUTE-NOT-FOUND    (err u106))
(define-constant ERR-NOT-VALIDATOR        (err u107))
(define-constant ERR-ALREADY-VOTED        (err u108))
(define-constant ERR-SELF-VOTE            (err u109))

;; Credential type identifiers
(define-constant CRED-DRIVING     u1)
(define-constant CRED-EMPLOYMENT  u2)
(define-constant CRED-CREDIT      u3)
(define-constant CRED-SOCIAL      u4)
(define-constant CRED-EDUCATION   u5)

;; Scoring weights (out of 100, must sum to 100)
(define-constant WEIGHT-DRIVING    u20)
(define-constant WEIGHT-EMPLOYMENT u30)
(define-constant WEIGHT-CREDIT     u25)
(define-constant WEIGHT-SOCIAL     u10)
(define-constant WEIGHT-EDUCATION  u15)

;; Max reputation score
(define-constant MAX-SCORE u1000)

;; Minimum score required to become a validator
(define-constant MIN-VALIDATOR-SCORE u600)

;; =============================================================
;; DATA MAPS AND VARS
;; =============================================================

;; User profile
(define-map users
  { user: principal }
  {
    registered:       bool,
    reputation-score: uint,
    credential-count: uint,
    dispute-count:    uint,
    created-at:       uint
  }
)

;; Individual credentials linked to a user
;; credential-hash is a sha256 commitment to the raw credential data
(define-map credentials
  { user: principal, credential-id: uint }
  {
    cred-type:        uint,
    credential-hash:  (buff 32),
    issuer:           principal,
    verified:         bool,
    issued-at:        uint,
    expires-at:       uint,
    score-contribution: uint
  }
)

;; Per-user credential counter (used as credential-id)
(define-map user-credential-nonce
  { user: principal }
  { nonce: uint }
)

;; Selective-disclosure attributes
;; Users can expose a subset of attributes derived from a credential
;; without revealing the full credential details.
(define-map disclosed-attributes
  { user: principal, attribute-key: (string-ascii 64) }
  {
    value-hash:  (buff 32),  ;; hash of the actual value
    cred-type:   uint,
    disclosed:   bool
  }
)

;; Validator registry
(define-map validators
  { validator: principal }
  {
    active:         bool,
    validations:    uint,
    reputation:     uint,
    registered-at:  uint
  }
)

;; Dispute records
(define-map disputes
  { dispute-id: uint }
  {
    complainant:  principal,
    respondent:   principal,
    credential-id: uint,
    reason-hash:  (buff 32),  ;; hash of off-chain dispute document
    resolved:     bool,
    outcome:      (optional bool),  ;; true = complainant wins
    votes-for:    uint,
    votes-against: uint,
    created-at:   uint
  }
)

;; Tracks which validators have voted on a dispute
(define-map dispute-votes
  { dispute-id: uint, validator: principal }
  { voted: bool }
)

;; Global counters
(define-data-var dispute-nonce uint u0)
(define-data-var total-users   uint u0)
(define-data-var total-validators uint u0)

;; =============================================================
;; PRIVATE HELPERS
;; =============================================================

;; Get the current credential nonce for a user, defaulting to 0
(define-private (get-user-nonce (user principal))
  (default-to u0
    (get nonce (map-get? user-credential-nonce { user: user })))
)

;; Compute a weighted score contribution for a credential type
(define-private (weight-for-type (cred-type uint))
  (if (is-eq cred-type CRED-DRIVING)     WEIGHT-DRIVING
  (if (is-eq cred-type CRED-EMPLOYMENT)  WEIGHT-EMPLOYMENT
  (if (is-eq cred-type CRED-CREDIT)      WEIGHT-CREDIT
  (if (is-eq cred-type CRED-SOCIAL)      WEIGHT-SOCIAL
  (if (is-eq cred-type CRED-EDUCATION)   WEIGHT-EDUCATION
  u0)))))
)

;; Clamp value to MAX-SCORE
(define-private (clamp-score (score uint))
  (if (> score MAX-SCORE) MAX-SCORE score)
)

;; =============================================================
;; USER REGISTRATION
;; =============================================================

;; Register a new user profile
(define-public (register-user)
  (let ((caller tx-sender))
    (asserts! (is-none (map-get? users { user: caller })) ERR-ALREADY-REGISTERED)
    (map-set users { user: caller }
      {
        registered:       true,
        reputation-score: u0,
        credential-count: u0,
        dispute-count:    u0,
        created-at:       block-height
      })
    (var-set total-users (+ (var-get total-users) u1))
    (ok true)
  )
)

;; Read-only: get user profile
(define-read-only (get-user (user principal))
  (map-get? users { user: user })
)

;; =============================================================
;; CREDENTIAL MANAGEMENT
;; =============================================================

;; Submit a new credential for verification.
;; The credential-hash is a sha256 of the off-chain credential document.
;; The issuer (tx-sender when acting as an oracle/authority) calls this.
(define-public (add-credential
    (user          principal)
    (cred-type     uint)
    (cred-hash     (buff 32))
    (expires-at    uint))
  (let (
    (issuer    tx-sender)
    (nonce     (get-user-nonce user))
    (new-nonce (+ nonce u1))
  )
    ;; User must be registered
    (asserts! (is-some (map-get? users { user: user })) ERR-NOT-FOUND)
    ;; cred-type must be valid
    (asserts! (and (>= cred-type u1) (<= cred-type u5)) ERR-INVALID-CREDENTIAL)

    (map-set credentials
      { user: user, credential-id: nonce }
      {
        cred-type:          cred-type,
        credential-hash:    cred-hash,
        issuer:             issuer,
        verified:           false,
        issued-at:          block-height,
        expires-at:         expires-at,
        score-contribution: u0
      })

    (map-set user-credential-nonce { user: user } { nonce: new-nonce })
    (ok nonce)
  )
)

;; Verify a credential (called by a registered validator).
;; On verification the reputation score is updated.
(define-public (verify-credential
    (user          principal)
    (credential-id uint))
  (let (
    (validator tx-sender)
    (v-data    (unwrap! (map-get? validators { validator: validator }) ERR-NOT-VALIDATOR))
    (cred      (unwrap! (map-get? credentials { user: user, credential-id: credential-id }) ERR-NOT-FOUND))
    (u-data    (unwrap! (map-get? users { user: user }) ERR-NOT-FOUND))
    (contribution (weight-for-type (get cred-type cred)))
    (new-score (clamp-score (+ (get reputation-score u-data) contribution)))
  )
    (asserts! (get active v-data) ERR-NOT-VALIDATOR)
    ;; Mark credential verified and store score contribution
    (map-set credentials { user: user, credential-id: credential-id }
      (merge cred { verified: true, score-contribution: contribution }))
    ;; Update user reputation
    (map-set users { user: user }
      (merge u-data {
        reputation-score: new-score,
        credential-count: (+ (get credential-count u-data) u1)
      }))
    ;; Increment validator's validation count
    (map-set validators { validator: validator }
      (merge v-data { validations: (+ (get validations v-data) u1) }))
    (ok new-score)
  )
)

;; Read-only: get a credential record
(define-read-only (get-credential (user principal) (credential-id uint))
  (map-get? credentials { user: user, credential-id: credential-id })
)

;; =============================================================
;; SELECTIVE DISCLOSURE
;; =============================================================

;; Disclose a hashed attribute derived from a credential.
;; The value is never stored in plaintext - only a sha256 hash.
;; Off-chain verifiers can confirm the preimage matches.
(define-public (disclose-attribute
    (attribute-key (string-ascii 64))
    (value-hash    (buff 32))
    (cred-type     uint))
  (let ((caller tx-sender))
    (asserts! (is-some (map-get? users { user: caller })) ERR-NOT-FOUND)
    (map-set disclosed-attributes
      { user: caller, attribute-key: attribute-key }
      {
        value-hash: value-hash,
        cred-type:  cred-type,
        disclosed:  true
      })
    (ok true)
  )
)

;; Revoke a disclosed attribute
(define-public (revoke-attribute (attribute-key (string-ascii 64)))
  (let (
    (caller tx-sender)
    (entry  (unwrap! (map-get? disclosed-attributes { user: caller, attribute-key: attribute-key }) ERR-NOT-FOUND))
  )
    (map-set disclosed-attributes
      { user: caller, attribute-key: attribute-key }
      (merge entry { disclosed: false }))
    (ok true)
  )
)

;; Read-only: check if an attribute is disclosed and return its value hash
(define-read-only (get-disclosed-attribute (user principal) (attribute-key (string-ascii 64)))
  (map-get? disclosed-attributes { user: user, attribute-key: attribute-key })
)

;; =============================================================
;; VALIDATOR REGISTRY
;; =============================================================

;; Any user with sufficient reputation can self-register as a validator.
(define-public (register-validator)
  (let (
    (caller tx-sender)
    (u-data (unwrap! (map-get? users { user: caller }) ERR-NOT-FOUND))
  )
    (asserts! (>= (get reputation-score u-data) MIN-VALIDATOR-SCORE) ERR-INVALID-SCORE)
    (asserts! (is-none (map-get? validators { validator: caller })) ERR-ALREADY-REGISTERED)

    (map-set validators { validator: caller }
      {
        active:        true,
        validations:   u0,
        reputation:    (get reputation-score u-data),
        registered-at: block-height
      })
    (var-set total-validators (+ (var-get total-validators) u1))
    (ok true)
  )
)

;; Read-only: get validator info
(define-read-only (get-validator (validator principal))
  (map-get? validators { validator: validator })
)

;; Read-only: check if an address is an active validator
(define-read-only (is-active-validator (validator principal))
  (match (map-get? validators { validator: validator })
    v-data (get active v-data)
    false
  )
)

;; =============================================================
;; DISPUTE RESOLUTION
;; =============================================================

;; Open a dispute against a credential.
;; reason-hash is a sha256 of the off-chain dispute document.
(define-public (open-dispute
    (respondent    principal)
    (credential-id uint)
    (reason-hash   (buff 32)))
  (let (
    (caller     tx-sender)
    (dispute-id (var-get dispute-nonce))
    (u-data     (unwrap! (map-get? users { user: caller }) ERR-NOT-FOUND))
  )
    ;; Complainant must be registered
    (asserts! (not (is-eq caller respondent)) ERR-SELF-VOTE)

    (map-set disputes { dispute-id: dispute-id }
      {
        complainant:   caller,
        respondent:    respondent,
        credential-id: credential-id,
        reason-hash:   reason-hash,
        resolved:      false,
        outcome:       none,
        votes-for:     u0,
        votes-against: u0,
        created-at:    block-height
      })

    (map-set users { user: caller }
      (merge u-data { dispute-count: (+ (get dispute-count u-data) u1) }))

    (var-set dispute-nonce (+ dispute-id u1))
    (ok dispute-id)
  )
)

;; Validators vote on a dispute.
;; vote-for = true means validator sides with the complainant.
(define-public (vote-on-dispute (dispute-id uint) (vote-for bool))
  (let (
    (validator tx-sender)
    (v-data    (unwrap! (map-get? validators { validator: validator }) ERR-NOT-VALIDATOR))
    (dispute   (unwrap! (map-get? disputes { dispute-id: dispute-id }) ERR-DISPUTE-NOT-FOUND))
  )
    (asserts! (get active v-data) ERR-NOT-VALIDATOR)
    (asserts! (not (get resolved dispute)) ERR-DISPUTE-EXISTS)
    (asserts! (is-none (map-get? dispute-votes { dispute-id: dispute-id, validator: validator })) ERR-ALREADY-VOTED)

    ;; Record vote
    (map-set dispute-votes { dispute-id: dispute-id, validator: validator } { voted: true })

    ;; Update tally
    (if vote-for
      (map-set disputes { dispute-id: dispute-id }
        (merge dispute { votes-for: (+ (get votes-for dispute) u1) }))
      (map-set disputes { dispute-id: dispute-id }
        (merge dispute { votes-against: (+ (get votes-against dispute) u1) }))
    )
    (ok true)
  )
)

;; Resolve a dispute once enough votes have been cast (contract owner arbitrates).
;; In a fully decentralised setup this would use a quorum threshold.
(define-public (resolve-dispute (dispute-id uint))
  (let (
    (dispute (unwrap! (map-get? disputes { dispute-id: dispute-id }) ERR-DISPUTE-NOT-FOUND))
    (complainant-wins (> (get votes-for dispute) (get votes-against dispute)))
    (respondent (get respondent dispute))
    (credential-id (get credential-id dispute))
  )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (not (get resolved dispute)) ERR-DISPUTE-EXISTS)

    ;; If complainant wins, invalidate the credential
    (if complainant-wins
      (match (map-get? credentials { user: respondent, credential-id: credential-id })
        cred (map-set credentials
                { user: respondent, credential-id: credential-id }
                (merge cred { verified: false, score-contribution: u0 }))
        true  ;; credential not found - nothing to do
      )
      true  ;; respondent wins - no action
    )

    ;; Mark dispute resolved
    (map-set disputes { dispute-id: dispute-id }
      (merge dispute { resolved: true, outcome: (some complainant-wins) }))

    (ok complainant-wins)
  )
)

;; Read-only: get dispute details
(define-read-only (get-dispute (dispute-id uint))
  (map-get? disputes { dispute-id: dispute-id })
)

;; =============================================================
;; GLOBAL STATS
;; =============================================================

(define-read-only (get-stats)
  {
    total-users:      (var-get total-users),
    total-validators: (var-get total-validators),
    total-disputes:   (var-get dispute-nonce)
  }
)

;; =============================================================
;; ADMIN
;; =============================================================

;; Contract owner can deactivate a validator (e.g. for misconduct)
(define-public (deactivate-validator (validator principal))
  (let ((v-data (unwrap! (map-get? validators { validator: validator }) ERR-NOT-FOUND)))
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (map-set validators { validator: validator }
      (merge v-data { active: false }))
    (ok true)
  )
)
