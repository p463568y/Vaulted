(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_ALREADY_EXISTS (err u102))
(define-constant ERR_INVALID_KEY (err u103))
(define-constant ERR_VAULT_LOCKED (err u104))
(define-constant ERR_INSUFFICIENT_PAYMENT (err u105))

(define-data-var vault-counter uint u0)
(define-data-var storage-fee uint u1000000)
(define-data-var emergency-unlock-delay uint u144)

(define-map vaults
  { vault-id: uint }
  {
    owner: principal,
    content-hash: (string-ascii 64),
    encrypted-content: (string-utf8 2048),
    access-key: (string-ascii 64),
    fallback-keys: (list 5 (string-ascii 64)),
    fallback-guardians: (list 5 principal),
    created-at: uint,
    last-accessed: uint,
    is-locked: bool,
    unlock-requests: (list 10 { guardian: principal, requested-at: uint }),
    metadata: (string-utf8 256)
  }
)

(define-map user-vaults
  { user: principal }
  { vault-ids: (list 50 uint) }
)

(define-map guardian-vaults
  { guardian: principal }
  { vault-ids: (list 100 uint) }
)

(define-map access-logs
  { vault-id: uint, accessor: principal, timestamp: uint }
  { access-type: (string-ascii 20), success: bool }
)

(define-public (create-vault 
  (content-hash (string-ascii 64))
  (encrypted-content (string-utf8 2048))
  (access-key (string-ascii 64))
  (fallback-keys (list 5 (string-ascii 64)))
  (fallback-guardians (list 5 principal))
  (metadata (string-utf8 256)))
  (let (
    (vault-id (+ (var-get vault-counter) u1))
    (fee (var-get storage-fee))
  )
    (asserts! (>= (stx-get-balance tx-sender) fee) ERR_INSUFFICIENT_PAYMENT)
    (try! (stx-transfer? fee tx-sender CONTRACT_OWNER))
    
    (map-set vaults
      { vault-id: vault-id }
      {
        owner: tx-sender,
        content-hash: content-hash,
        encrypted-content: encrypted-content,
        access-key: access-key,
        fallback-keys: fallback-keys,
        fallback-guardians: fallback-guardians,
        created-at: stacks-block-height,
        last-accessed: stacks-block-height,
        is-locked: false,
        unlock-requests: (list),
        metadata: metadata
      }
    )
    
    (let ((current-user-vaults (default-to { vault-ids: (list) } 
                                (map-get? user-vaults { user: tx-sender }))))
      (map-set user-vaults
        { user: tx-sender }
        { vault-ids: (unwrap! (as-max-len? (append (get vault-ids current-user-vaults) vault-id) u50) ERR_UNAUTHORIZED) }
      )
    )
    
    ;; (map update-guardian-vaults fallback-guardians vault-id)
    (var-set vault-counter vault-id)
    (ok vault-id)
  )
)

(define-public (access-vault (vault-id uint) (provided-key (string-ascii 64)))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND)))
    (asserts! (not (get is-locked vault-data)) ERR_VAULT_LOCKED)
    
    (let ((is-valid-key (or 
                          (is-eq provided-key (get access-key vault-data))
                          (is-some (index-of (get fallback-keys vault-data) provided-key)))))
      (asserts! is-valid-key ERR_INVALID_KEY)
      
      (map-set vaults
        { vault-id: vault-id }
        (merge vault-data { last-accessed: stacks-block-height })
      )
      
      (map-set access-logs
        { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
        { access-type: "direct-access", success: true }
      )
      
      (ok {
        content-hash: (get content-hash vault-data),
        encrypted-content: (get encrypted-content vault-data),
        metadata: (get metadata vault-data)
      })
    )
  )
)

(define-public (request-emergency-unlock (vault-id uint))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND)))
    (asserts! (is-some (index-of (get fallback-guardians vault-data) tx-sender)) ERR_UNAUTHORIZED)
    
    (let ((current-requests (get unlock-requests vault-data))
          (new-request { guardian: tx-sender, requested-at: stacks-block-height }))
      (map-set vaults
        { vault-id: vault-id }
        (merge vault-data {
          unlock-requests: (unwrap! (as-max-len? (append current-requests new-request) u10) ERR_UNAUTHORIZED)
        })
      )
      
      (map-set access-logs
        { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
        { access-type: "unlock-request", success: true }
      )
      
      (ok true)
    )
  )
)

(define-public (execute-emergency-unlock (vault-id uint))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND)))
    (asserts! (is-some (index-of (get fallback-guardians vault-data) tx-sender)) ERR_UNAUTHORIZED)
    
    (let ((valid-requests (filter check-request-validity (get unlock-requests vault-data))))
      (asserts! (>= (len valid-requests) u3) ERR_UNAUTHORIZED)
      
      (map-set vaults
        { vault-id: vault-id }
        (merge vault-data { is-locked: false, unlock-requests: (list) })
      )
      
      (ok true)
    )
  )
)

(define-public (lock-vault (vault-id uint))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND)))
    (asserts! (is-eq tx-sender (get owner vault-data)) ERR_UNAUTHORIZED)
    
    (map-set vaults
      { vault-id: vault-id }
      (merge vault-data { is-locked: true })
    )
    
    (ok true)
  )
)

(define-public (update-vault-metadata (vault-id uint) (new-metadata (string-utf8 256)))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND)))
    (asserts! (is-eq tx-sender (get owner vault-data)) ERR_UNAUTHORIZED)
    
    (map-set vaults
      { vault-id: vault-id }
      (merge vault-data { metadata: new-metadata })
    )
    
    (ok true)
  )
)

(define-public (transfer-vault-ownership (vault-id uint) (new-owner principal))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND)))
    (asserts! (is-eq tx-sender (get owner vault-data)) ERR_UNAUTHORIZED)
    
    (map-set vaults
      { vault-id: vault-id }
      (merge vault-data { owner: new-owner })
    )
    
    (ok true)
  )
)

(define-public (set-storage-fee (new-fee uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (var-set storage-fee new-fee)
    (ok true)
  )
)

(define-read-only (get-vault (vault-id uint))
  (map-get? vaults { vault-id: vault-id })
)

(define-read-only (get-user-vaults (user principal))
  (map-get? user-vaults { user: user })
)

(define-read-only (get-guardian-vaults (guardian principal))
  (map-get? guardian-vaults { guardian: guardian })
)

(define-read-only (get-vault-count)
  (var-get vault-counter)
)

(define-read-only (get-storage-fee)
  (var-get storage-fee)
)

(define-read-only (get-access-log (vault-id uint) (accessor principal) (timestamp uint))
  (map-get? access-logs { vault-id: vault-id, accessor: accessor, timestamp: timestamp })
)

(define-private (update-guardian-vaults (guardian principal) (vault-id uint))
  (let ((current-guardian-vaults (default-to { vault-ids: (list) } 
                                  (map-get? guardian-vaults { guardian: guardian }))))
    (map-set guardian-vaults
      { guardian: guardian }
      { vault-ids: (unwrap! (as-max-len? (append (get vault-ids current-guardian-vaults) vault-id) u100) ERR_UNAUTHORIZED) }
    )
    (ok true)
  )
)

(define-private (check-request-validity (request { guardian: principal, requested-at: uint }))
  (>= (- stacks-block-height (get requested-at request)) (var-get emergency-unlock-delay))
)