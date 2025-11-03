;; Threat Detection Engine
;; Monitors network traffic and system logs for suspicious activity in real-time

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-invalid-input (err u103))
(define-constant err-unauthorized (err u104))

;; Threat severity levels
(define-constant severity-low u1)
(define-constant severity-medium u2)
(define-constant severity-high u3)
(define-constant severity-critical u4)

;; Threat types
(define-constant threat-type-malware u1)
(define-constant threat-type-phishing u2)
(define-constant threat-type-ddos u3)
(define-constant threat-type-intrusion u4)
(define-constant threat-type-data-exfiltration u5)
(define-constant threat-type-zero-day u6)
(define-constant threat-type-insider u7)

;; Data Variables
(define-data-var total-threats-detected uint u0)
(define-data-var total-systems-monitored uint u0)
(define-data-var detection-enabled bool true)
(define-data-var min-confidence-threshold uint u75)

;; Data Maps
;; Threat intelligence database
(define-map threats
  { threat-id: uint }
  {
    threat-type: uint,
    severity: uint,
    source-ip: (string-ascii 45),
    target-system: (string-ascii 100),
    timestamp: uint,
    confidence-score: uint,
    attack-signature: (string-ascii 200),
    is-active: bool,
    detected-by: principal
  }
)

;; Monitored systems registry
(define-map monitored-systems
  { system-id: (string-ascii 100) }
  {
    system-name: (string-ascii 100),
    system-type: (string-ascii 50),
    monitoring-since: uint,
    last-scan: uint,
    threat-count: uint,
    status: (string-ascii 20),
    owner: principal
  }
)

;; Attack pattern database
(define-map attack-patterns
  { pattern-id: uint }
  {
    pattern-name: (string-ascii 100),
    pattern-signature: (string-ascii 200),
    threat-type: uint,
    severity: uint,
    detection-count: uint,
    created-at: uint,
    is-active: bool
  }
)

;; Security analysts registry
(define-map security-analysts
  { analyst: principal }
  {
    name: (string-ascii 100),
    access-level: uint,
    threats-analyzed: uint,
    registered-at: uint,
    is-active: bool
  }
)

;; Behavioral analysis data
(define-map behavioral-anomalies
  { anomaly-id: uint }
  {
    system-id: (string-ascii 100),
    anomaly-type: (string-ascii 100),
    baseline-deviation: uint,
    detected-at: uint,
    risk-score: uint,
    is-resolved: bool
  }
)

;; Read-only functions
(define-read-only (get-threat (threat-id uint))
  (map-get? threats { threat-id: threat-id })
)

(define-read-only (get-monitored-system (system-id (string-ascii 100)))
  (map-get? monitored-systems { system-id: system-id })
)

(define-read-only (get-attack-pattern (pattern-id uint))
  (map-get? attack-patterns { pattern-id: pattern-id })
)

(define-read-only (get-security-analyst (analyst principal))
  (map-get? security-analysts { analyst: analyst })
)

(define-read-only (get-behavioral-anomaly (anomaly-id uint))
  (map-get? behavioral-anomalies { anomaly-id: anomaly-id })
)

(define-read-only (get-total-threats-detected)
  (ok (var-get total-threats-detected))
)

(define-read-only (get-total-systems-monitored)
  (ok (var-get total-systems-monitored))
)

(define-read-only (is-detection-enabled)
  (ok (var-get detection-enabled))
)

(define-read-only (get-confidence-threshold)
  (ok (var-get min-confidence-threshold))
)

;; Public functions

;; Register a new monitored system
(define-public (register-system (system-id (string-ascii 100)) (system-name (string-ascii 100)) (system-type (string-ascii 50)))
  (let ((existing-system (map-get? monitored-systems { system-id: system-id })))
    (if (is-some existing-system)
      err-already-exists
      (begin
        (map-set monitored-systems
          { system-id: system-id }
          {
            system-name: system-name,
            system-type: system-type,
            monitoring-since: stacks-block-height,
            last-scan: stacks-block-height,
            threat-count: u0,
            status: "active",
            owner: tx-sender
          }
        )
        (var-set total-systems-monitored (+ (var-get total-systems-monitored) u1))
        (ok true)
      )
    )
  )
)

;; Report a detected threat
(define-public (report-threat 
    (threat-id uint)
    (threat-type uint)
    (severity uint)
    (source-ip (string-ascii 45))
    (target-system (string-ascii 100))
    (confidence-score uint)
    (attack-signature (string-ascii 200))
  )
  (let (
    (existing-threat (map-get? threats { threat-id: threat-id }))
    (analyst (map-get? security-analysts { analyst: tx-sender }))
  )
    (asserts! (var-get detection-enabled) (err u105))
    (asserts! (is-none existing-threat) err-already-exists)
    (asserts! (>= confidence-score (var-get min-confidence-threshold)) err-invalid-input)
    (asserts! (<= severity severity-critical) err-invalid-input)
    
    (map-set threats
      { threat-id: threat-id }
      {
        threat-type: threat-type,
        severity: severity,
        source-ip: source-ip,
        target-system: target-system,
        timestamp: stacks-block-height,
        confidence-score: confidence-score,
        attack-signature: attack-signature,
        is-active: true,
        detected-by: tx-sender
      }
    )
    
    ;; Update system threat count if it exists
    (match (map-get? monitored-systems { system-id: target-system })
      system-data (map-set monitored-systems
        { system-id: target-system }
        (merge system-data { threat-count: (+ (get threat-count system-data) u1), last-scan: stacks-block-height })
      )
      true
    )
    
    (var-set total-threats-detected (+ (var-get total-threats-detected) u1))
    (ok threat-id)
  )
)

;; Register attack pattern
(define-public (register-attack-pattern
    (pattern-id uint)
    (pattern-name (string-ascii 100))
    (pattern-signature (string-ascii 200))
    (threat-type uint)
    (severity uint)
  )
  (let ((existing-pattern (map-get? attack-patterns { pattern-id: pattern-id })))
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-none existing-pattern) err-already-exists)
    
    (map-set attack-patterns
      { pattern-id: pattern-id }
      {
        pattern-name: pattern-name,
        pattern-signature: pattern-signature,
        threat-type: threat-type,
        severity: severity,
        detection-count: u0,
        created-at: stacks-block-height,
        is-active: true
      }
    )
    (ok true)
  )
)

;; Register security analyst
(define-public (register-analyst (analyst principal) (name (string-ascii 100)) (access-level uint))
  (let ((existing-analyst (map-get? security-analysts { analyst: analyst })))
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-none existing-analyst) err-already-exists)
    
    (map-set security-analysts
      { analyst: analyst }
      {
        name: name,
        access-level: access-level,
        threats-analyzed: u0,
        registered-at: stacks-block-height,
        is-active: true
      }
    )
    (ok true)
  )
)

;; Report behavioral anomaly
(define-public (report-anomaly
    (anomaly-id uint)
    (system-id (string-ascii 100))
    (anomaly-type (string-ascii 100))
    (baseline-deviation uint)
    (risk-score uint)
  )
  (let ((existing-anomaly (map-get? behavioral-anomalies { anomaly-id: anomaly-id })))
    (asserts! (is-none existing-anomaly) err-already-exists)
    (asserts! (<= risk-score u100) err-invalid-input)
    
    (map-set behavioral-anomalies
      { anomaly-id: anomaly-id }
      {
        system-id: system-id,
        anomaly-type: anomaly-type,
        baseline-deviation: baseline-deviation,
        detected-at: stacks-block-height,
        risk-score: risk-score,
        is-resolved: false
      }
    )
    (ok true)
  )
)

;; Resolve threat
(define-public (resolve-threat (threat-id uint))
  (let ((threat (unwrap! (map-get? threats { threat-id: threat-id }) err-not-found)))
    (map-set threats
      { threat-id: threat-id }
      (merge threat { is-active: false })
    )
    (ok true)
  )
)

;; Update system scan timestamp
(define-public (update-system-scan (system-id (string-ascii 100)))
  (let ((system (unwrap! (map-get? monitored-systems { system-id: system-id }) err-not-found)))
    (map-set monitored-systems
      { system-id: system-id }
      (merge system { last-scan: stacks-block-height })
    )
    (ok true)
  )
)

;; Toggle detection status
(define-public (toggle-detection (enabled bool))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (var-set detection-enabled enabled)
    (ok true)
  )
)

;; Update confidence threshold
(define-public (set-confidence-threshold (threshold uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (<= threshold u100) err-invalid-input)
    (var-set min-confidence-threshold threshold)
    (ok true)
  )
)


;; title: threat-detection-engine
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

