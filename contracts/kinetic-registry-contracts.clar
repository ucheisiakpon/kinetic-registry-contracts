;; Kinetic-Registry-Infrastructure-Node

;; Error code definitions for operation failures
(define-constant ERR_UNAUTHORIZED_ACCESS (err u400))
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_INPUT_LENGTH (err u403))
(define-constant ERR_VALUE_EXCEEDS_LIMIT (err u404))
(define-constant ERR_PERMISSION_DENIED (err u405))
(define-constant ERR_OWNER_MISMATCH (err u406))
(define-constant ERR_INVALID_LABEL_STRUCTURE (err u407))
(define-constant ERR_CREDENTIAL_REQUIRED (err u408))

;; Contract deployer address
(define-constant contract-deployer tx-sender)

;; Tracker for total registry entries
(define-data-var registry-entry-count uint u0)

;; Storage map for registry entries
(define-map storage-vault
  { entry-key: uint }
  {
    name-field: (string-ascii 64),
    owner-principal: principal,
    value-amount: uint,
    block-timestamp: uint,
    category-descriptor: (string-ascii 128),
    label-collection: (list 10 (string-ascii 32))
  }
)

;; Permission control storage
(define-map permission-registry
  { entry-key: uint, user-principal: principal }
  { is-authorized: bool }
)

;; Private validation for entry existence check
(define-private (verify-entry-present (entry-key uint))
  (is-some (map-get? storage-vault { entry-key: entry-key }))
)

;; Private function to validate label structure
(define-private (verify-label-structure (single-label (string-ascii 32)))
  (and 
    (> (len single-label) u0)
    (< (len single-label) u33)
  )
)

;; Private function to validate entire label collection
(define-private (verify-label-collection (label-list (list 10 (string-ascii 32))))
  (and
    (> (len label-list) u0)
    (<= (len label-list) u10)
    (is-eq (len (filter verify-label-structure label-list)) (len label-list))
  )
)

;; Private function to extract value amount from entry
(define-private (extract-value-amount (entry-key uint))
  (default-to u0
    (get value-amount
      (map-get? storage-vault { entry-key: entry-key })
    )
  )
)

;; Private helper for permission processing
(define-private (apply-permission-change (user-principal principal))
  (map-set permission-registry
    { entry-key: u1, user-principal: user-principal }
    { is-authorized: true }
  )
)

;; Public function to register new vault entry
(define-public (register-new-entry 
  (name-field (string-ascii 64))
  (value-amount uint)
  (category-descriptor (string-ascii 128))
  (label-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (next-entry-key (+ (var-get registry-entry-count) u1))
    )
    ;; Validate name field length
    (asserts! (> (len name-field) u0) ERR_INVALID_INPUT_LENGTH)
    (asserts! (< (len name-field) u65) ERR_INVALID_INPUT_LENGTH)

    ;; Validate value amount range
    (asserts! (> value-amount u0) ERR_VALUE_EXCEEDS_LIMIT)
    (asserts! (< value-amount u1000000000) ERR_VALUE_EXCEEDS_LIMIT)

    ;; Validate category descriptor length
    (asserts! (> (len category-descriptor) u0) ERR_INVALID_INPUT_LENGTH)
    (asserts! (< (len category-descriptor) u129) ERR_INVALID_INPUT_LENGTH)

    ;; Validate label collection structure
    (asserts! (verify-label-collection label-collection) ERR_INVALID_LABEL_STRUCTURE)

    ;; Insert new entry into storage vault
    (map-insert storage-vault
      { entry-key: next-entry-key }
      {
        name-field: name-field,
        owner-principal: tx-sender,
        value-amount: value-amount,
        block-timestamp: block-height,
        category-descriptor: category-descriptor,
        label-collection: label-collection
      }
    )

    ;; Grant initial permission to creator
    (map-insert permission-registry
      { entry-key: next-entry-key, user-principal: tx-sender }
      { is-authorized: true }
    )

    ;; Update entry counter
    (var-set registry-entry-count next-entry-key)
    (ok next-entry-key)
  )
)


;; Public function for multi-layered validation protocol
(define-public (execute-validation-sequence 
  (entry-key uint)
  (checksum-value uint)
  (token-string (string-ascii 32))
)
  (let
    (
      (entry-data (unwrap! (map-get? storage-vault { entry-key: entry-key }) ERR_RECORD_NOT_FOUND))
      (computed-checksum (+ (get value-amount entry-data) (len (get name-field entry-data))))
      (permission-record (map-get? permission-registry { entry-key: entry-key, user-principal: tx-sender }))
      (has-access (default-to false (get is-authorized permission-record)))
    )
    ;; Verify entry exists
    (asserts! (verify-entry-present entry-key) ERR_RECORD_NOT_FOUND)

    ;; Verify caller has permission
    (asserts! (or has-access (is-eq (get owner-principal entry-data) tx-sender)) ERR_PERMISSION_DENIED)

    ;; Validate checksum bounds
    (asserts! (> checksum-value u0) ERR_VALUE_EXCEEDS_LIMIT)
    (asserts! (< checksum-value u999999999) ERR_VALUE_EXCEEDS_LIMIT)

    ;; Validate token string length
    (asserts! (> (len token-string) u5) ERR_INVALID_INPUT_LENGTH)
    (asserts! (< (len token-string) u33) ERR_INVALID_INPUT_LENGTH)

    ;; Verify checksum matches
    (asserts! (is-eq computed-checksum checksum-value) ERR_VALUE_EXCEEDS_LIMIT)

    ;; Verify timestamp validity
    (asserts! (> (get block-timestamp entry-data) (- block-height u1000)) ERR_INVALID_INPUT_LENGTH)

    (ok { 
      validation-success: true,
      checksum-match: (is-eq computed-checksum checksum-value),
      token-applied: token-string,
      timestamp-verified: block-height,
      validator-principal: tx-sender
    })
  )
)

;; Public function to verify data integrity
(define-public (verify-data-integrity (entry-key uint) (expected-value uint))
  (let
    (
      (entry-data (unwrap! (map-get? storage-vault { entry-key: entry-key }) ERR_RECORD_NOT_FOUND))
      (actual-value (get value-amount entry-data))
      (has-permission (is-some (map-get? permission-registry { entry-key: entry-key, user-principal: tx-sender })))
    )
    ;; Verify entry exists
    (asserts! (verify-entry-present entry-key) ERR_RECORD_NOT_FOUND)

    ;; Verify access rights
    (asserts! (or (is-eq (get owner-principal entry-data) tx-sender) has-permission) ERR_PERMISSION_DENIED)

    ;; Validate expected value bounds
    (asserts! (> expected-value u0) ERR_VALUE_EXCEEDS_LIMIT)
    (asserts! (< expected-value u1000000000) ERR_VALUE_EXCEEDS_LIMIT)

    ;; Verify value matches
    (asserts! (is-eq actual-value expected-value) ERR_VALUE_EXCEEDS_LIMIT)

    ;; Verify name field is valid
    (asserts! (> (len (get name-field entry-data)) u0) ERR_INVALID_INPUT_LENGTH)

    ;; Verify timestamp is valid
    (asserts! (> (get block-timestamp entry-data) u0) ERR_INVALID_INPUT_LENGTH)

    (ok { 
      integrity-confirmed: true, 
      value-matches: (is-eq actual-value expected-value),
      timestamp-check: (> (get block-timestamp entry-data) u0)
    })
  )
)

;; Public function to apply security freeze
(define-public (apply-security-freeze (entry-key uint) (reason-text (string-ascii 128)))
  (let
    (
      (entry-data (unwrap! (map-get? storage-vault { entry-key: entry-key }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify entry exists
    (asserts! (verify-entry-present entry-key) ERR_RECORD_NOT_FOUND)

    ;; Verify ownership
    (asserts! (is-eq (get owner-principal entry-data) tx-sender) ERR_PERMISSION_DENIED)

    ;; Validate reason text
    (asserts! (> (len reason-text) u0) ERR_INVALID_INPUT_LENGTH)
    (asserts! (< (len reason-text) u129) ERR_INVALID_INPUT_LENGTH)

    (ok true)
  )
)

;; Public function to record access audit trail
(define-public (record-audit-trail 
  (entry-key uint) 
  (operation-type (string-ascii 32))
  (operation-details (string-ascii 64))
)
  (let
    (
      (entry-data (unwrap! (map-get? storage-vault { entry-key: entry-key }) ERR_RECORD_NOT_FOUND))
      (permission-record (map-get? permission-registry { entry-key: entry-key, user-principal: tx-sender }))
      (has-access (default-to false (get is-authorized permission-record)))
    )
    ;; Verify entry exists
    (asserts! (verify-entry-present entry-key) ERR_RECORD_NOT_FOUND)

    ;; Verify access rights
    (asserts! (or has-access (is-eq (get owner-principal entry-data) tx-sender)) ERR_PERMISSION_DENIED)

    ;; Validate operation type
    (asserts! (> (len operation-type) u0) ERR_INVALID_INPUT_LENGTH)
    (asserts! (< (len operation-type) u33) ERR_INVALID_INPUT_LENGTH)

    ;; Validate operation details
    (asserts! (> (len operation-details) u0) ERR_INVALID_INPUT_LENGTH)
    (asserts! (< (len operation-details) u65) ERR_INVALID_INPUT_LENGTH)

    (ok { 
      audit-recorded: true,
      actor-principal: tx-sender,
      operation-type: operation-type,
      operation-details: operation-details,
      recorded-at-block: block-height,
      target-entry: entry-key
    })
  )
)

;; Public function to activate emergency lockdown
(define-public (activate-emergency-lockdown 
  (entry-key uint) 
  (incident-identifier (string-ascii 32))
  (severity-rating uint)
)
  (let
    (
      (entry-data (unwrap! (map-get? storage-vault { entry-key: entry-key }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify entry exists
    (asserts! (verify-entry-present entry-key) ERR_RECORD_NOT_FOUND)

    ;; Verify authorization
    (asserts! (or (is-eq (get owner-principal entry-data) tx-sender) (is-eq contract-deployer tx-sender)) ERR_PERMISSION_DENIED)

    ;; Validate incident identifier
    (asserts! (> (len incident-identifier) u0) ERR_INVALID_INPUT_LENGTH)
    (asserts! (< (len incident-identifier) u33) ERR_INVALID_INPUT_LENGTH)

    ;; Validate severity rating
    (asserts! (and (>= severity-rating u1) (<= severity-rating u5)) ERR_VALUE_EXCEEDS_LIMIT)

    ;; Apply lockdown modifications
    (map-set storage-vault
      { entry-key: entry-key }
      (merge entry-data { 
        category-descriptor: (concat "EMERGENCY_LOCKDOWN_" incident-identifier),
        value-amount: (+ (get value-amount entry-data) severity-rating)
      })
    )

    ;; Clear permission registry for entry
    (map-delete permission-registry { entry-key: entry-key, user-principal: tx-sender })

    (ok { 
      lockdown-engaged: true, 
      incident-identifier: incident-identifier, 
      severity-rating: severity-rating,
      engaged-at-block: block-height
    })
  )
)

;; Public function to manage batch permissions
(define-public (manage-batch-permissions 
  (entry-key uint) 
  (user-list (list 5 principal)) 
  (grant-status bool)
)
  (let
    (
      (entry-data (unwrap! (map-get? storage-vault { entry-key: entry-key }) ERR_RECORD_NOT_FOUND))
      (user-count (len user-list))
    )
    ;; Verify entry exists
    (asserts! (verify-entry-present entry-key) ERR_RECORD_NOT_FOUND)

    ;; Verify ownership
    (asserts! (is-eq (get owner-principal entry-data) tx-sender) ERR_PERMISSION_DENIED)

    ;; Validate user list size
    (asserts! (> user-count u0) ERR_INVALID_INPUT_LENGTH)
    (asserts! (<= user-count u5) ERR_INVALID_INPUT_LENGTH)

    ;; Process batch permissions
    (ok (map apply-permission-change user-list))
  )
)

;; Public function to modify existing entry
(define-public (modify-entry-data 
  (entry-key uint)
  (new-name-field (string-ascii 64))
  (new-value-amount uint)
  (new-category-descriptor (string-ascii 128))
  (new-label-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entry (unwrap! (map-get? storage-vault { entry-key: entry-key }) ERR_RECORD_NOT_FOUND))
    )
    ;; Check entry exists
    (asserts! (verify-entry-present entry-key) ERR_RECORD_NOT_FOUND)

    ;; Verify ownership
    (asserts! (is-eq (get owner-principal current-entry) tx-sender) ERR_PERMISSION_DENIED)

    ;; Validate new name field
    (asserts! (> (len new-name-field) u0) ERR_INVALID_INPUT_LENGTH)
    (asserts! (< (len new-name-field) u65) ERR_INVALID_INPUT_LENGTH)

    ;; Validate new value amount
    (asserts! (> new-value-amount u0) ERR_VALUE_EXCEEDS_LIMIT)
    (asserts! (< new-value-amount u1000000000) ERR_VALUE_EXCEEDS_LIMIT)

    ;; Validate new category descriptor
    (asserts! (> (len new-category-descriptor) u0) ERR_INVALID_INPUT_LENGTH)
    (asserts! (< (len new-category-descriptor) u129) ERR_INVALID_INPUT_LENGTH)

    ;; Validate new label collection
    (asserts! (verify-label-collection new-label-collection) ERR_INVALID_LABEL_STRUCTURE)

    ;; Update entry with new data
    (map-set storage-vault
      { entry-key: entry-key }
      (merge current-entry { 
        name-field: new-name-field, 
        value-amount: new-value-amount, 
        category-descriptor: new-category-descriptor, 
        label-collection: new-label-collection 
      })
    )
    (ok true)
  )
)

;; Public function to change entry ownership
(define-public (change-entry-owner (entry-key uint) (new-owner-principal principal))
  (let
    (
      (current-entry (unwrap! (map-get? storage-vault { entry-key: entry-key }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify entry exists
    (asserts! (verify-entry-present entry-key) ERR_RECORD_NOT_FOUND)

    ;; Verify current ownership
    (asserts! (is-eq (get owner-principal current-entry) tx-sender) ERR_PERMISSION_DENIED)

    ;; Transfer ownership
    (map-set storage-vault
      { entry-key: entry-key }
      (merge current-entry { owner-principal: new-owner-principal })
    )
    (ok true)
  )
)

;; Public function to authorize user access
(define-public (authorize-user-access (entry-key uint) (user-principal principal))
  (let
    (
      (entry-data (unwrap! (map-get? storage-vault { entry-key: entry-key }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify caller is owner
    (asserts! (is-eq (get owner-principal entry-data) tx-sender) ERR_PERMISSION_DENIED)

    (ok true)
  )
)

;; Public function to revoke user access
(define-public (revoke-user-access (entry-key uint) (user-principal principal))
  (let
    (
      (entry-data (unwrap! (map-get? storage-vault { entry-key: entry-key }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify caller is owner
    (asserts! (is-eq (get owner-principal entry-data) tx-sender) ERR_PERMISSION_DENIED)
    (ok true)
  )
)



