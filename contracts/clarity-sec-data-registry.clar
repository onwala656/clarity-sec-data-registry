;; sec-data-registryl

;; Error code definitions for contract response handling
(define-constant ERR_RECORD_NOT_FOUND (err u300))
(define-constant ERR_ADMIN_AUTHORIZATION_REQUIRED (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_INPUT_FIELD (err u303))
(define-constant ERR_NUMERIC_VALUE_OUT_OF_RANGE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS_ATTEMPT (err u305))
(define-constant ERR_INVALID_OWNER_PRINCIPAL (err u306))
(define-constant ERR_INVALID_CLASSIFICATION_DATA (err u307))
(define-constant ERR_INSUFFICIENT_PERMISSIONS (err u308))

;; Primary record counter for sequential identification
(define-data-var record-counter uint u0)

;; Transfer operation tracking counter
(define-data-var transfer-operation-counter uint u0)


;; Administrative authority for contract operations
(define-constant contract-administrator tx-sender)

;; Multi-authorization operation counter
(define-data-var multi-auth-counter uint u0)


;; Data validation checksum storage
(define-map checksum-validation-map
  { record-id: uint }
  {
    computed-checksum: uint,
    validation-block: uint,
    is-valid: bool,
    validated-by: principal
  }
)

;; Multi-signature operation tracking storage
(define-map multi-signature-map
  { operation-id: uint }
  {
    target-record-id: uint,
    operation-category: (string-ascii 32),
    signatures-required: uint,
    signatures-collected: (list 5 principal),
    initiator-address: principal,
    expiration-block: uint
  }
)

;; Emergency lock mechanism storage
(define-map emergency-lock-map
  { record-id: uint }
  {
    is-locked: bool,
    lock-initiator: principal,
    lock-block: uint,
    lock-justification: (string-ascii 64)
  }
)

;; Access control mapping for record permissions
(define-map access-control-map
  { record-id: uint, authorized-principal: principal }
  { has-access: bool }
)

;; Record transfer history tracking
(define-map transfer-history-map
  { transfer-id: uint }
  {
    origin-record-id: uint,
    destination-record-id: uint,
    transfer-executor: principal,
    transfer-state: (string-ascii 16),
    transfer-block: uint,
    validation-code: uint
  }
)


;; Main storage structure for ledger records
(define-map ledger-record-store
  { record-id: uint }
  {
    identifier-text: (string-ascii 64),
    owner-address: principal,
    quantity-value: uint,
    creation-block: uint,
    metadata-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Access attempt logging storage
(define-map access-log-map
  { record-id: uint, log-timestamp: uint }
  {
    accessor-principal: principal,
    operation-category: (string-ascii 32),
    was-successful: bool,
    log-block: uint
  }
)

;; Classification tag validation helper
(define-private (is-valid-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Full classification array validation
(define-private (validate-tag-array (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-valid-tag tag-list)) (len tag-list))
  )
)


;; Comprehensive input validation function
(define-private (validate-input-parameters (text-input (string-ascii 64)) (numeric-input uint) (notes-input (string-ascii 128)))
  (and
    (> (len text-input) u0)
    (< (len text-input) u65)
    (> numeric-input u0)
    (< numeric-input u1000000000)
    (> (len notes-input) u0)
    (< (len notes-input) u129)
  )
)

;; Protocol integrity validation
(define-private (verify-record-integrity (record-id uint))
  (and 
    (does-record-exist record-id)
    (> record-id u0)
    (<= record-id (var-get record-counter))
  )
)

;; Record existence verification utility
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? ledger-record-store { record-id: record-id }))
)

;; Batch permission application helper
(define-private (process-permission-change 
  (principal-target principal) 
  (operation-context { target-id: uint, grant-access: bool, operation-success: bool }))
  (if (get operation-success operation-context)
    (begin
      (if (get grant-access operation-context)
        (map-set access-control-map
          { record-id: (get target-id operation-context), authorized-principal: principal-target }
          { has-access: true }
        )
        (map-delete access-control-map
          { record-id: (get target-id operation-context), authorized-principal: principal-target }
        )
      )
      operation-context
    )
    operation-context
  )
)

;; Protocol operational status check
(define-public (check-protocol-status)
  (ok {
    is-active: (> (var-get record-counter) u0),
    is-administrator: (is-eq contract-administrator tx-sender),
    version-number: u1
  })
)

;; Secure record migration with history preservation
(define-public (execute-record-migration 
  (source-record-id uint) 
  (new-owner-principal principal)
  (maintain-permissions bool))
  (let
    (
      (source-data (unwrap! (map-get? ledger-record-store { record-id: source-record-id }) ERR_RECORD_NOT_FOUND))
      (new-record-id (+ (var-get record-counter) u1))
      (new-transfer-id (+ (var-get transfer-operation-counter) u1))
      (validation-hash (+ 
        (* source-record-id u1000)
        (* new-record-id u100)
        (mod block-height u1000)
      ))
    )
    (asserts! (does-record-exist source-record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address source-data) tx-sender) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)

    (if maintain-permissions
      (map-insert access-control-map
        { record-id: new-record-id, authorized-principal: tx-sender }
        { has-access: true }
      )
      true
    )

    (map-insert transfer-history-map
      { transfer-id: new-transfer-id }
      {
        origin-record-id: source-record-id,
        destination-record-id: new-record-id,
        transfer-executor: tx-sender,
        transfer-state: "completed",
        transfer-block: block-height,
        validation-code: validation-hash
      }
    )

    (var-set record-counter new-record-id)
    (var-set transfer-operation-counter new-transfer-id)

    (ok new-record-id)
  )
)


;; Record creation function with validation
(define-public (create-new-record 
  (identifier-text (string-ascii 64))
  (quantity-value uint)
  (metadata-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    (asserts! (> (len identifier-text) u0) ERR_INVALID_INPUT_FIELD)
    (asserts! (< (len identifier-text) u65) ERR_INVALID_INPUT_FIELD)
    (asserts! (> quantity-value u0) ERR_NUMERIC_VALUE_OUT_OF_RANGE)
    (asserts! (< quantity-value u1000000000) ERR_NUMERIC_VALUE_OUT_OF_RANGE)
    (asserts! (> (len metadata-notes) u0) ERR_INVALID_INPUT_FIELD)
    (asserts! (< (len metadata-notes) u129) ERR_INVALID_INPUT_FIELD)
    (asserts! (validate-tag-array classification-tags) ERR_INVALID_CLASSIFICATION_DATA)

    (map-insert ledger-record-store
      { record-id: new-record-id }
      {
        identifier-text: identifier-text,
        owner-address: tx-sender,
        quantity-value: quantity-value,
        creation-block: block-height,
        metadata-notes: metadata-notes,
        classification-tags: classification-tags
      }
    )

    (map-insert access-control-map
      { record-id: new-record-id, authorized-principal: tx-sender }
      { has-access: true }
    )

    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)

;; Ownership transfer function
(define-public (change-record-owner (record-id uint) (new-owner-address principal))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)

    (map-set ledger-record-store
      { record-id: record-id }
      (merge record-data { owner-address: new-owner-address })
    )
    (ok true)
  )
)

;; Consent status modification
(define-public (update-consent-flag (record-id uint) (consent-status bool))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get owner-address record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)
    (ok consent-status)
  )
)

;; Access permission granting
(define-public (authorize-principal-access (record-id uint) (principal-to-authorize principal))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get owner-address record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)
    (ok true)
  )
)

;; Access permission revocation
(define-public (revoke-principal-access (record-id uint) (principal-to-revoke principal))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get owner-address record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)
    (ok true)
  )
)


;; Migration validation and verification
(define-public (validate-migration-record (transfer-id uint))
  (let
    (
      (transfer-data (unwrap! (map-get? transfer-history-map { transfer-id: transfer-id }) ERR_RECORD_NOT_FOUND))
      (source-record (map-get? ledger-record-store { record-id: (get origin-record-id transfer-data) }))
      (target-record (unwrap! (map-get? ledger-record-store { record-id: (get destination-record-id transfer-data) }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (or
      (is-eq (get transfer-executor transfer-data) tx-sender)
      (is-eq (get owner-address target-record) tx-sender)
      (match source-record
        source-data (is-eq (get owner-address source-data) tx-sender)
        false
      )
    ) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)

    (ok {
      is-valid-migration: (is-eq (get transfer-state transfer-data) "completed"),
      source-still-exists: (is-some source-record),
      target-exists: true,
      validation-hash: (get validation-code transfer-data)
    })
  )
)

;; Data integrity validation with checksum
(define-public (compute-record-integrity (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (text-length (len (get identifier-text record-data)))
      (notes-length (len (get metadata-notes record-data)))
      (quantity-mod (get quantity-value record-data))
      (tags-count (len (get classification-tags record-data)))
      (integrity-checksum (+ 
        (* text-length u100)
        (* notes-length u10)
        (mod quantity-mod u1000)
        (* tags-count u50)
        (mod block-height u100)
      ))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or
      (is-eq (get owner-address record-data) tx-sender)
      (is-some (map-get? access-control-map { record-id: record-id, authorized-principal: tx-sender }))
      (is-eq contract-administrator tx-sender)
    ) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)

    (asserts! (validate-input-parameters 
      (get identifier-text record-data)
      (get quantity-value record-data)
      (get metadata-notes record-data)
    ) ERR_INVALID_INPUT_FIELD)

    (asserts! (validate-tag-array (get classification-tags record-data)) ERR_INVALID_CLASSIFICATION_DATA)

    (map-set checksum-validation-map
      { record-id: record-id }
      {
        computed-checksum: integrity-checksum,
        validation-block: block-height,
        is-valid: true,
        validated-by: tx-sender
      }
    )
    (ok integrity-checksum)
  )
)

;; Integrity status retrieval
(define-public (get-integrity-status (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (checksum-data (map-get? checksum-validation-map { record-id: record-id }))
    )
    (asserts! (or
      (is-eq (get owner-address record-data) tx-sender)
      (is-some (map-get? access-control-map { record-id: record-id, authorized-principal: tx-sender }))
    ) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)

    (match checksum-data
      integrity-result (ok (get is-valid integrity-result))
      (ok false)
    )
  )
)

;; Multi-signature operation initialization
(define-public (start-multi-auth-operation 
  (record-id uint) 
  (operation-category (string-ascii 32)) 
  (required-count uint)
  (expiry-duration uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (new-operation-id (+ (var-get multi-auth-counter) u1))
      (expiry-block (+ block-height expiry-duration))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)
    (asserts! (> required-count u0) ERR_NUMERIC_VALUE_OUT_OF_RANGE)
    (asserts! (<= required-count u5) ERR_NUMERIC_VALUE_OUT_OF_RANGE)
    (asserts! (> expiry-duration u0) ERR_NUMERIC_VALUE_OUT_OF_RANGE)
    (asserts! (< expiry-duration u1000) ERR_NUMERIC_VALUE_OUT_OF_RANGE)
    (asserts! (> (len operation-category) u0) ERR_INVALID_INPUT_FIELD)
    (asserts! (< (len operation-category) u33) ERR_INVALID_INPUT_FIELD)

    (map-insert multi-signature-map
      { operation-id: new-operation-id }
      {
        target-record-id: record-id,
        operation-category: operation-category,
        signatures-required: required-count,
        signatures-collected: (list tx-sender),
        initiator-address: tx-sender,
        expiration-block: expiry-block
      }
    )

    (var-set multi-auth-counter new-operation-id)
    (ok new-operation-id)
  )
)

;; Multi-signature approval submission
(define-public (submit-signature-approval (operation-id uint))
  (let
    (
      (operation-data (unwrap! (map-get? multi-signature-map { operation-id: operation-id }) ERR_RECORD_NOT_FOUND))
      (record-data (unwrap! (map-get? ledger-record-store { record-id: (get target-record-id operation-data) }) ERR_RECORD_NOT_FOUND))
      (existing-signatures (get signatures-collected operation-data))
    )
    (asserts! (< block-height (get expiration-block operation-data)) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)
    (asserts! (is-none (index-of existing-signatures tx-sender)) ERR_RECORD_ALREADY_EXISTS)

    (asserts! (or
      (is-eq (get owner-address record-data) tx-sender)
      (is-some (map-get? access-control-map { record-id: (get target-record-id operation-data), authorized-principal: tx-sender }))
    ) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)

    (ok true)
  )
)

;; Emergency lock activation
(define-public (activate-emergency-lock 
  (record-id uint) 
  (justification-text (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (existing-lock (map-get? emergency-lock-map { record-id: record-id }))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-address record-data) tx-sender)
      (is-eq contract-administrator tx-sender)
    ) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)

    (asserts! (> (len justification-text) u0) ERR_INVALID_INPUT_FIELD)
    (asserts! (< (len justification-text) u65) ERR_INVALID_INPUT_FIELD)

    (asserts! (is-none existing-lock) ERR_RECORD_ALREADY_EXISTS)

    (map-insert emergency-lock-map
      { record-id: record-id }
      {
        is-locked: true,
        lock-initiator: tx-sender,
        lock-block: block-height,
        lock-justification: justification-text
      }
    )
    (ok true)
  )
)

;; Emergency lock deactivation
(define-public (deactivate-emergency-lock (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (lock-data (unwrap! (map-get? emergency-lock-map { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (or 
      (is-eq (get owner-address record-data) tx-sender)
      (is-eq contract-administrator tx-sender)
      (is-eq (get lock-initiator lock-data) tx-sender)
    ) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)

    (ok true)
  )
)

;; Access attempt logging
(define-public (record-access-attempt 
  (record-id uint) 
  (operation-category (string-ascii 32)) 
  (was-successful bool))
  (let
    (
      (timestamp-value (+ (* block-height u1000) (mod block-height u1000)))
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (> (len operation-category) u0) ERR_INVALID_INPUT_FIELD)
    (asserts! (< (len operation-category) u33) ERR_INVALID_INPUT_FIELD)

    (asserts! (or 
      (is-eq (get owner-address record-data) tx-sender)
      (is-some (map-get? access-control-map { record-id: record-id, authorized-principal: tx-sender }))
    ) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)
    (ok timestamp-value)
  )
)

;; Batch permission management
(define-public (manage-multiple-permissions 
  (record-id uint) 
  (principal-list (list 5 principal)) 
  (grant-access bool))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS_ATTEMPT)
    (asserts! (> (len principal-list) u0) ERR_INVALID_INPUT_FIELD)
    (asserts! (<= (len principal-list) u5) ERR_INVALID_INPUT_FIELD)

    (fold process-permission-change principal-list { target-id: record-id, grant-access: grant-access, operation-success: true })
    (ok true)
  )
)


