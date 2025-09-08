(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_ALREADY_EXISTS (err u102))
(define-constant ERR_INVALID_KEY (err u103))
(define-constant ERR_VAULT_LOCKED (err u104))
(define-constant ERR_INSUFFICIENT_PAYMENT (err u105))
(define-constant ERR_INVALID_SHARE (err u106))
(define-constant ERR_SHARE_EXPIRED (err u107))
(define-constant ERR_SHARE_NOT_FOUND (err u108))
(define-constant ERR_PERMISSION_DENIED (err u109))
(define-constant ERR_BACKUP_NOT_FOUND (err u110))
(define-constant ERR_BACKUP_ALREADY_EXISTS (err u111))
(define-constant ERR_INSUFFICIENT_GUARDIANS (err u112))
(define-constant ERR_BACKUP_CORRUPTED (err u113))
(define-constant ERR_RECOVERY_IN_PROGRESS (err u114))

(define-data-var vault-counter uint u0)
(define-data-var storage-fee uint u1000000)
(define-data-var emergency-unlock-delay uint u144)
(define-data-var backup-counter uint u0)
(define-data-var min-backup-guardians uint u3)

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

(define-map vault-shares
  { vault-id: uint, shared-with: principal }
  {
    share-id: uint,
    permission-level: (string-ascii 20),
    expires-at: (optional uint),
    created-at: uint,
    created-by: principal,
    access-count: uint,
    max-access-count: (optional uint),
    is-active: bool
  }
)

(define-map share-counter
  { vault-id: uint }
  { counter: uint }
)

(define-map user-shares
  { user: principal }
  { shared-vault-ids: (list 100 uint) }
)

(define-map shared-vault-access
  { vault-id: uint, accessor: principal }
  { last-accessed: uint, total-accesses: uint }
)

(define-map vault-backups
  { vault-id: uint, backup-id: uint }
  {
    backup-hash: (string-ascii 64),
    encrypted-backup-data: (string-utf8 2048),
    created-at: uint,
    created-by: principal,
    guardian-fragments: (list 10 { guardian: principal, fragment-hash: (string-ascii 64) }),
    is-verified: bool,
    backup-version: uint
  }
)

(define-map backup-recovery-requests
  { vault-id: uint, backup-id: uint }
  {
    requester: principal,
    requested-at: uint,
    guardian-approvals: (list 10 principal),
    required-approvals: uint,
    is-completed: bool
  }
)

(define-map guardian-backup-fragments
  { guardian: principal, vault-id: uint, backup-id: uint }
  {
    fragment-data: (string-utf8 1024),
    fragment-hash: (string-ascii 64),
    stored-at: uint
  }
)

(define-map vault-backup-metadata
  { vault-id: uint }
  {
    backup-ids: (list 20 uint),
    latest-backup-id: uint,
    total-backups: uint,
    last-backup-at: uint
  }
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

(define-public (share-vault 
  (vault-id uint)
  (shared-with principal)
  (permission-level (string-ascii 20))
  (expires-at (optional uint))
  (max-access-count (optional uint)))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND)))
    (asserts! (is-eq tx-sender (get owner vault-data)) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq tx-sender shared-with)) ERR_UNAUTHORIZED)
    
    (let ((share-counter-data (default-to { counter: u0 } (map-get? share-counter { vault-id: vault-id })))
          (new-share-id (+ (get counter share-counter-data) u1)))
      
      (map-set vault-shares
        { vault-id: vault-id, shared-with: shared-with }
        {
          share-id: new-share-id,
          permission-level: permission-level,
          expires-at: expires-at,
          created-at: stacks-block-height,
          created-by: tx-sender,
          access-count: u0,
          max-access-count: max-access-count,
          is-active: true
        }
      )
      
      (map-set share-counter
        { vault-id: vault-id }
        { counter: new-share-id }
      )
      
      (let ((current-user-shares (default-to { shared-vault-ids: (list) } 
                                  (map-get? user-shares { user: shared-with }))))
        (map-set user-shares
          { user: shared-with }
          { shared-vault-ids: (unwrap! (as-max-len? (append (get shared-vault-ids current-user-shares) vault-id) u100) ERR_UNAUTHORIZED) }
        )
      )
      
      (map-set access-logs
        { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
        { access-type: "share-created", success: true }
      )
      
      (ok new-share-id)
    )
  )
)

(define-public (access-shared-vault (vault-id uint))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND))
        (share-data (unwrap! (map-get? vault-shares { vault-id: vault-id, shared-with: tx-sender }) ERR_SHARE_NOT_FOUND)))
    
    (asserts! (not (get is-locked vault-data)) ERR_VAULT_LOCKED)
    (asserts! (get is-active share-data) ERR_INVALID_SHARE)
    
    (asserts! (match (get expires-at share-data)
                some-expiry (< stacks-block-height some-expiry)
                true) ERR_SHARE_EXPIRED)
    
    (asserts! (match (get max-access-count share-data)
                some-max (< (get access-count share-data) some-max)
                true) ERR_PERMISSION_DENIED)
    
    (map-set vault-shares
      { vault-id: vault-id, shared-with: tx-sender }
      (merge share-data { access-count: (+ (get access-count share-data) u1) })
    )
    
    (let ((current-access (default-to { last-accessed: u0, total-accesses: u0 } 
                           (map-get? shared-vault-access { vault-id: vault-id, accessor: tx-sender }))))
      (map-set shared-vault-access
        { vault-id: vault-id, accessor: tx-sender }
        { 
          last-accessed: stacks-block-height,
          total-accesses: (+ (get total-accesses current-access) u1)
        }
      )
    )
    
    (map-set access-logs
      { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
      { access-type: "shared-access", success: true }
    )
    
    (let ((permission (get permission-level share-data)))
      (if (is-eq permission "read-only")
        (ok {
          content-hash: (get content-hash vault-data),
          encrypted-content: (get encrypted-content vault-data),
          metadata: (get metadata vault-data)
        })
        (if (is-eq permission "full-access")
          (ok {
            content-hash: (get content-hash vault-data),
            encrypted-content: (get encrypted-content vault-data),
            metadata: (get metadata vault-data)
          })
          (ok {
            content-hash: (get content-hash vault-data),
            encrypted-content: (get encrypted-content vault-data),
            metadata: (get metadata vault-data)
          })
        )
      )
    )
  )
)

(define-public (revoke-vault-share (vault-id uint) (shared-with principal))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND))
        (share-data (unwrap! (map-get? vault-shares { vault-id: vault-id, shared-with: shared-with }) ERR_SHARE_NOT_FOUND)))
    
    (asserts! (is-eq tx-sender (get owner vault-data)) ERR_UNAUTHORIZED)
    
    (map-set vault-shares
      { vault-id: vault-id, shared-with: shared-with }
      (merge share-data { is-active: false })
    )
    
    (map-set access-logs
      { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
      { access-type: "share-revoked", success: true }
    )
    
    (ok true)
  )
)

(define-public (update-share-permissions 
  (vault-id uint)
  (shared-with principal)
  (new-permission-level (string-ascii 20))
  (new-expires-at (optional uint))
  (new-max-access-count (optional uint)))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND))
        (share-data (unwrap! (map-get? vault-shares { vault-id: vault-id, shared-with: shared-with }) ERR_SHARE_NOT_FOUND)))
    
    (asserts! (is-eq tx-sender (get owner vault-data)) ERR_UNAUTHORIZED)
    
    (map-set vault-shares
      { vault-id: vault-id, shared-with: shared-with }
      (merge share-data {
        permission-level: new-permission-level,
        expires-at: new-expires-at,
        max-access-count: new-max-access-count
      })
    )
    
    (map-set access-logs
      { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
      { access-type: "share-updated", success: true }
    )
    
    (ok true)
  )
)

(define-public (extend-share-expiry (vault-id uint) (shared-with principal) (new-expires-at uint))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND))
        (share-data (unwrap! (map-get? vault-shares { vault-id: vault-id, shared-with: shared-with }) ERR_SHARE_NOT_FOUND)))
    
    (asserts! (is-eq tx-sender (get owner vault-data)) ERR_UNAUTHORIZED)
    (asserts! (> new-expires-at stacks-block-height) ERR_INVALID_SHARE)
    
    (map-set vault-shares
      { vault-id: vault-id, shared-with: shared-with }
      (merge share-data { expires-at: (some new-expires-at) })
    )
    
    (ok true)
  )
)

(define-read-only (get-vault-share (vault-id uint) (shared-with principal))
  (map-get? vault-shares { vault-id: vault-id, shared-with: shared-with })
)

(define-read-only (get-user-shared-vaults (user principal))
  (map-get? user-shares { user: user })
)

(define-read-only (get-shared-vault-access-info (vault-id uint) (accessor principal))
  (map-get? shared-vault-access { vault-id: vault-id, accessor: accessor })
)

(define-read-only (is-vault-shared-with (vault-id uint) (user principal))
  (is-some (map-get? vault-shares { vault-id: vault-id, shared-with: user }))
)

(define-read-only (get-active-vault-shares (vault-id uint) (shared-with principal))
  (match (map-get? vault-shares { vault-id: vault-id, shared-with: shared-with })
    some-share (if (get is-active some-share) (some some-share) none)
    none
  )
)

(define-private (is-share-expired (share-data { share-id: uint, permission-level: (string-ascii 20), expires-at: (optional uint), created-at: uint, created-by: principal, access-count: uint, max-access-count: (optional uint), is-active: bool }))
  (match (get expires-at share-data)
    some-expiry (>= stacks-block-height some-expiry)
    false
  )
)

(define-private (is-share-access-limit-reached (share-data { share-id: uint, permission-level: (string-ascii 20), expires-at: (optional uint), created-at: uint, created-by: principal, access-count: uint, max-access-count: (optional uint), is-active: bool }))
  (match (get max-access-count share-data)
    some-max (>= (get access-count share-data) some-max)
    false
  )
)

;; Vault backup and recovery system functions
(define-public (create-vault-backup 
  (vault-id uint)
  (backup-hash (string-ascii 64))
  (encrypted-backup-data (string-utf8 2048))
  (guardian-fragments (list 10 { guardian: principal, fragment-hash: (string-ascii 64) })))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND)))
    (asserts! (is-eq tx-sender (get owner vault-data)) ERR_UNAUTHORIZED)
    (asserts! (>= (len guardian-fragments) (var-get min-backup-guardians)) ERR_INSUFFICIENT_GUARDIANS)
    
    (let ((backup-id (+ (var-get backup-counter) u1))
          (backup-metadata (default-to { backup-ids: (list), latest-backup-id: u0, total-backups: u0, last-backup-at: u0 } 
                           (map-get? vault-backup-metadata { vault-id: vault-id }))))
      
      (asserts! (is-none (map-get? vault-backups { vault-id: vault-id, backup-id: backup-id })) ERR_BACKUP_ALREADY_EXISTS)
      
      (map-set vault-backups
        { vault-id: vault-id, backup-id: backup-id }
        {
          backup-hash: backup-hash,
          encrypted-backup-data: encrypted-backup-data,
          created-at: stacks-block-height,
          created-by: tx-sender,
          guardian-fragments: guardian-fragments,
          is-verified: false,
          backup-version: (+ (get total-backups backup-metadata) u1)
        }
      )
      
      (map-set vault-backup-metadata
        { vault-id: vault-id }
        {
          backup-ids: (unwrap! (as-max-len? (append (get backup-ids backup-metadata) backup-id) u20) ERR_UNAUTHORIZED),
          latest-backup-id: backup-id,
          total-backups: (+ (get total-backups backup-metadata) u1),
          last-backup-at: stacks-block-height
        }
      )
      
      (var-set backup-counter backup-id)
      
      (map-set access-logs
        { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
        { access-type: "backup-created", success: true }
      )
      
      (ok backup-id)
    )
  )
)

(define-public (store-backup-fragment 
  (vault-id uint)
  (backup-id uint)
  (fragment-data (string-utf8 1024))
  (fragment-hash (string-ascii 64)))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND))
        (backup-data (unwrap! (map-get? vault-backups { vault-id: vault-id, backup-id: backup-id }) ERR_BACKUP_NOT_FOUND)))
    
    (asserts! (is-some (index-of (get fallback-guardians vault-data) tx-sender)) ERR_UNAUTHORIZED)
    
    (map-set guardian-backup-fragments
      { guardian: tx-sender, vault-id: vault-id, backup-id: backup-id }
      {
        fragment-data: fragment-data,
        fragment-hash: fragment-hash,
        stored-at: stacks-block-height
      }
    )
    
    (map-set access-logs
      { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
      { access-type: "fragment-stored", success: true }
    )
    
    (ok true)
  )
)

(define-public (request-backup-recovery 
  (vault-id uint)
  (backup-id uint))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND))
        (backup-data (unwrap! (map-get? vault-backups { vault-id: vault-id, backup-id: backup-id }) ERR_BACKUP_NOT_FOUND)))
    
    (asserts! (is-eq tx-sender (get owner vault-data)) ERR_UNAUTHORIZED)
    (asserts! (get is-verified backup-data) ERR_BACKUP_CORRUPTED)
    
    (asserts! (is-none (map-get? backup-recovery-requests { vault-id: vault-id, backup-id: backup-id })) ERR_RECOVERY_IN_PROGRESS)
    
    (map-set backup-recovery-requests
      { vault-id: vault-id, backup-id: backup-id }
      {
        requester: tx-sender,
        requested-at: stacks-block-height,
        guardian-approvals: (list),
        required-approvals: (var-get min-backup-guardians),
        is-completed: false
      }
    )
    
    (map-set access-logs
      { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
      { access-type: "recovery-requested", success: true }
    )
    
    (ok true)
  )
)

(define-public (approve-backup-recovery 
  (vault-id uint)
  (backup-id uint))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND))
        (recovery-request (unwrap! (map-get? backup-recovery-requests { vault-id: vault-id, backup-id: backup-id }) ERR_NOT_FOUND)))
    
    (asserts! (is-some (index-of (get fallback-guardians vault-data) tx-sender)) ERR_UNAUTHORIZED)
    (asserts! (not (get is-completed recovery-request)) ERR_RECOVERY_IN_PROGRESS)
    (asserts! (is-none (index-of (get guardian-approvals recovery-request) tx-sender)) ERR_ALREADY_EXISTS)
    
    (let ((updated-approvals (unwrap! (as-max-len? (append (get guardian-approvals recovery-request) tx-sender) u10) ERR_UNAUTHORIZED)))
      (map-set backup-recovery-requests
        { vault-id: vault-id, backup-id: backup-id }
        (merge recovery-request { guardian-approvals: updated-approvals })
      )
      
      (map-set access-logs
        { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
        { access-type: "recovery-approved", success: true }
      )
      
      (ok true)
    )
  )
)

(define-public (execute-backup-recovery 
  (vault-id uint)
  (backup-id uint))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND))
        (backup-data (unwrap! (map-get? vault-backups { vault-id: vault-id, backup-id: backup-id }) ERR_BACKUP_NOT_FOUND))
        (recovery-request (unwrap! (map-get? backup-recovery-requests { vault-id: vault-id, backup-id: backup-id }) ERR_NOT_FOUND)))
    
    (asserts! (is-eq tx-sender (get owner vault-data)) ERR_UNAUTHORIZED)
    (asserts! (>= (len (get guardian-approvals recovery-request)) (get required-approvals recovery-request)) ERR_INSUFFICIENT_GUARDIANS)
    (asserts! (not (get is-completed recovery-request)) ERR_RECOVERY_IN_PROGRESS)
    
    (map-set vaults
      { vault-id: vault-id }
      (merge vault-data {
        encrypted-content: (get encrypted-backup-data backup-data),
        last-accessed: stacks-block-height
      })
    )
    
    (map-set backup-recovery-requests
      { vault-id: vault-id, backup-id: backup-id }
      (merge recovery-request { is-completed: true })
    )
    
    (map-set access-logs
      { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
      { access-type: "recovery-executed", success: true }
    )
    
    (ok true)
  )
)

(define-public (verify-backup 
  (vault-id uint)
  (backup-id uint)
  (expected-hash (string-ascii 64)))
  (let ((vault-data (unwrap! (map-get? vaults { vault-id: vault-id }) ERR_NOT_FOUND))
        (backup-data (unwrap! (map-get? vault-backups { vault-id: vault-id, backup-id: backup-id }) ERR_BACKUP_NOT_FOUND)))
    
    (asserts! (is-some (index-of (get fallback-guardians vault-data) tx-sender)) ERR_UNAUTHORIZED)
    (asserts! (is-eq expected-hash (get backup-hash backup-data)) ERR_BACKUP_CORRUPTED)
    
    (map-set vault-backups
      { vault-id: vault-id, backup-id: backup-id }
      (merge backup-data { is-verified: true })
    )
    
    (map-set access-logs
      { vault-id: vault-id, accessor: tx-sender, timestamp: stacks-block-height }
      { access-type: "backup-verified", success: true }
    )
    
    (ok true)
  )
)

(define-public (set-min-backup-guardians (new-min uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (var-set min-backup-guardians new-min)
    (ok true)
  )
)

;; Read-only functions for backup system
(define-read-only (get-vault-backup (vault-id uint) (backup-id uint))
  (map-get? vault-backups { vault-id: vault-id, backup-id: backup-id })
)

(define-read-only (get-vault-backup-metadata (vault-id uint))
  (map-get? vault-backup-metadata { vault-id: vault-id })
)

(define-read-only (get-backup-recovery-request (vault-id uint) (backup-id uint))
  (map-get? backup-recovery-requests { vault-id: vault-id, backup-id: backup-id })
)

(define-read-only (get-guardian-backup-fragment (guardian principal) (vault-id uint) (backup-id uint))
  (map-get? guardian-backup-fragments { guardian: guardian, vault-id: vault-id, backup-id: backup-id })
)

(define-read-only (get-backup-counter)
  (var-get backup-counter)
)

(define-read-only (get-min-backup-guardians)
  (var-get min-backup-guardians)
)

(define-read-only (is-backup-verified (vault-id uint) (backup-id uint))
  (match (map-get? vault-backups { vault-id: vault-id, backup-id: backup-id })
    some-backup (get is-verified some-backup)
    false
  )
)

;; Private helper functions for backup system
(define-private (validate-guardian-fragments (guardians (list 10 { guardian: principal, fragment-hash: (string-ascii 64) })) (vault-guardians (list 5 principal)))
  (>= (len guardians) (var-get min-backup-guardians))
)

