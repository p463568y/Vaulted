;; VaultMonitor - Vault activity tracking and analytics
;; Provides insights into vault usage patterns and security alerts

(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u200))
(define-constant ERR_VAULT_NOT_FOUND (err u201))
(define-constant ERR_INVALID_PERIOD (err u202))
(define-constant ERR_ALERT_EXISTS (err u203))

;; Track vault activity metrics
(define-map vault-activity-stats
  { vault-id: uint }
  {
    total-accesses: uint,
    unique-accessors: uint,
    last-access-time: uint,
    creation-time: uint,
    access-frequency: uint,
    guardian-activities: uint,
    share-activities: uint,
    backup-activities: uint,
    suspicious-activity-score: uint
  }
)

;; Track daily activity summaries
(define-map daily-activity-summary
  { vault-id: uint, day: uint }
  {
    access-count: uint,
    unique-users: uint,
    failed-attempts: uint,
    guardian-requests: uint,
    share-events: uint,
    alert-triggers: uint
  }
)

;; Monitor user activity patterns
(define-map user-activity-profile
  { user: principal }
  {
    vaults-accessed: uint,
    total-interactions: uint,
    last-activity: uint,
    activity-pattern-score: uint,
    risk-level: (string-ascii 10)
  }
)

;; Security alerts and anomalies
(define-map security-alerts
  { alert-id: uint }
  {
    vault-id: uint,
    alert-type: (string-ascii 30),
    severity: (string-ascii 10),
    triggered-by: principal,
    triggered-at: uint,
    description: (string-utf8 200),
    is-resolved: bool,
    resolved-at: (optional uint)
  }
)

;; Vault health scores
(define-map vault-health-metrics
  { vault-id: uint }
  {
    security-score: uint,
    accessibility-score: uint,
    guardian-reliability: uint,
    backup-coverage: uint,
    overall-health: uint,
    last-evaluated: uint
  }
)

;; Global monitoring statistics
(define-data-var total-monitored-vaults uint u0)
(define-data-var total-security-alerts uint u0)
(define-data-var alert-counter uint u0)

;; Record vault access activity
(define-public (record-vault-access 
  (vault-id uint)
  (access-type (string-ascii 20))
  (success bool))
  (let ((current-stats (default-to {
          total-accesses: u0,
          unique-accessors: u0,
          last-access-time: u0,
          creation-time: stacks-block-height,
          access-frequency: u0,
          guardian-activities: u0,
          share-activities: u0,
          backup-activities: u0,
          suspicious-activity-score: u0
        } (map-get? vault-activity-stats { vault-id: vault-id })))
        (today (/ stacks-block-height u144))
        (daily-stats (default-to {
          access-count: u0,
          unique-users: u0,
          failed-attempts: u0,
          guardian-requests: u0,
          share-events: u0,
          alert-triggers: u0
        } (map-get? daily-activity-summary { vault-id: vault-id, day: today }))))
    
    ;; Update vault activity stats
    (map-set vault-activity-stats
      { vault-id: vault-id }
      (merge current-stats {
        total-accesses: (+ (get total-accesses current-stats) u1),
        last-access-time: stacks-block-height,
        access-frequency: (calculate-access-frequency 
          (get total-accesses current-stats) 
          (get creation-time current-stats))
      }))
    
    ;; Update daily summary
    (map-set daily-activity-summary
      { vault-id: vault-id, day: today }
      (merge daily-stats {
        access-count: (+ (get access-count daily-stats) u1),
        failed-attempts: (if success 
          (get failed-attempts daily-stats)
          (+ (get failed-attempts daily-stats) u1))
      }))
    
    ;; Check for suspicious activity
    (unwrap-panic (check-for-anomalies vault-id access-type success))
    
    (ok true)
  )
)

;; Update user activity profile
(define-public (update-user-activity (user principal))
  (let ((current-profile (default-to {
          vaults-accessed: u0,
          total-interactions: u0,
          last-activity: u0,
          activity-pattern-score: u50,
          risk-level: "low"
        } (map-get? user-activity-profile { user: user }))))
    
    (map-set user-activity-profile
      { user: user }
      (merge current-profile {
        total-interactions: (+ (get total-interactions current-profile) u1),
        last-activity: stacks-block-height,
        activity-pattern-score: (calculate-pattern-score user current-profile)
      }))
    
    (ok true)
  )
)

;; Calculate vault health score
(define-public (calculate-vault-health (vault-id uint))
  (let ((activity-stats (unwrap! (map-get? vault-activity-stats { vault-id: vault-id }) ERR_VAULT_NOT_FOUND))
        (security-score (calculate-security-score vault-id activity-stats))
        (accessibility-score (calculate-accessibility-score activity-stats))
        (guardian-score u75) ;; Placeholder - would integrate with main contract
        (backup-score u80))   ;; Placeholder - would integrate with main contract
    
    (let ((overall-health (/ (+ security-score accessibility-score guardian-score backup-score) u4)))
      (map-set vault-health-metrics
        { vault-id: vault-id }
        {
          security-score: security-score,
          accessibility-score: accessibility-score,
          guardian-reliability: guardian-score,
          backup-coverage: backup-score,
          overall-health: overall-health,
          last-evaluated: stacks-block-height
        })
      
      (ok overall-health)
    )
  )
)

;; Create security alert
(define-public (create-security-alert 
  (vault-id uint)
  (alert-type (string-ascii 30))
  (severity (string-ascii 10))
  (description (string-utf8 200)))
  (let ((alert-id (+ (var-get alert-counter) u1)))
    
    (map-set security-alerts
      { alert-id: alert-id }
      {
        vault-id: vault-id,
        alert-type: alert-type,
        severity: severity,
        triggered-by: tx-sender,
        triggered-at: stacks-block-height,
        description: description,
        is-resolved: false,
        resolved-at: none
      })
    
    (var-set alert-counter alert-id)
    (var-set total-security-alerts (+ (var-get total-security-alerts) u1))
    
    (ok alert-id)
  )
)

;; Resolve security alert
(define-public (resolve-alert (alert-id uint))
  (let ((alert-data (unwrap! (map-get? security-alerts { alert-id: alert-id }) ERR_VAULT_NOT_FOUND)))
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    
    (map-set security-alerts
      { alert-id: alert-id }
      (merge alert-data {
        is-resolved: true,
        resolved-at: (some stacks-block-height)
      }))
    
    (ok true)
  )
)

;; Get vault activity report
(define-read-only (get-vault-activity-report (vault-id uint))
  (let ((stats (map-get? vault-activity-stats { vault-id: vault-id }))
        (health (map-get? vault-health-metrics { vault-id: vault-id })))
    (ok {
      activity-stats: stats,
      health-metrics: health,
      report-generated-at: stacks-block-height
    })
  )
)

;; Get daily activity summary
(define-read-only (get-daily-activity (vault-id uint) (day uint))
  (map-get? daily-activity-summary { vault-id: vault-id, day: day })
)

;; Get user activity profile
(define-read-only (get-user-profile (user principal))
  (map-get? user-activity-profile { user: user })
)

;; Get security alerts for vault
(define-read-only (get-vault-alerts (vault-id uint))
  ;; Simplified - would need iterator in real implementation
  (ok { vault-id: vault-id, alert-count: u0 })
)

;; Get monitoring statistics
(define-read-only (get-monitoring-stats)
  (ok {
    total-monitored-vaults: (var-get total-monitored-vaults),
    total-security-alerts: (var-get total-security-alerts),
    active-alerts: (var-get alert-counter)
  })
)

;; Private helper functions
(define-private (calculate-access-frequency (total-accesses uint) (creation-time uint))
  (let ((time-elapsed (- stacks-block-height creation-time)))
    (if (> time-elapsed u0)
      (/ (* total-accesses u100) time-elapsed)
      u0)
  )
)

(define-private (calculate-security-score 
  (vault-id uint) 
  (stats { total-accesses: uint, unique-accessors: uint, last-access-time: uint, creation-time: uint, access-frequency: uint, guardian-activities: uint, share-activities: uint, backup-activities: uint, suspicious-activity-score: uint }))
  (let ((base-score u70)
        (suspicious-penalty (* (get suspicious-activity-score stats) u5)))
    (if (>= base-score suspicious-penalty)
      (- base-score suspicious-penalty)
      u10)
  )
)

(define-private (calculate-accessibility-score 
  (stats { total-accesses: uint, unique-accessors: uint, last-access-time: uint, creation-time: uint, access-frequency: uint, guardian-activities: uint, share-activities: uint, backup-activities: uint, suspicious-activity-score: uint }))
  (let ((days-since-access (/ (- stacks-block-height (get last-access-time stats)) u144)))
    (if (< days-since-access u7)
      u90
      (if (< days-since-access u30)
        u70
        u40)
    )
  )
)

(define-private (calculate-pattern-score 
  (user principal) 
  (profile { vaults-accessed: uint, total-interactions: uint, last-activity: uint, activity-pattern-score: uint, risk-level: (string-ascii 10) }))
  (let ((interaction-frequency (get total-interactions profile))
        (consistency-score u60))
    (if (> interaction-frequency u10)
      (+ consistency-score u20)
      consistency-score)
  )
)

(define-private (check-for-anomalies (vault-id uint) (access-type (string-ascii 20)) (success bool))
  (match (map-get? vault-activity-stats { vault-id: vault-id })
    some-stats (begin
      ;; Check for multiple failed attempts - simplified
      (if (and (not success) (> (get suspicious-activity-score some-stats) u3))
        (begin
          ;; Just increment the alert counter without creating detailed alert
          (var-set total-security-alerts (+ (var-get total-security-alerts) u1))
          (ok true))
        (ok true))
    )
    (ok true)
  )
)
