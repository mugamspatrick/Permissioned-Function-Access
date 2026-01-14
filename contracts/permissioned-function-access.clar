(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u401))
(define-constant ERR_ALREADY_EXISTS (err u409))
(define-constant ERR_NOT_FOUND (err u404))
(define-constant ERR_INVALID_ROLE (err u400))
(define-constant ERR_CANNOT_REVOKE_SELF (err u403))
(define-constant ERR_ROLE_EXPIRED (err u410))
(define-constant ERR_PROPOSAL_NOT_FOUND (err u411))
(define-constant ERR_PROPOSAL_EXECUTED (err u412))
(define-constant ERR_ALREADY_VOTED (err u413))
(define-constant ERR_INSUFFICIENT_APPROVALS (err u414))
(define-constant ERR_LOG_LIMIT_REACHED (err u415))

(define-constant EVENT_ROLE_ASSIGNED u1)
(define-constant EVENT_ROLE_REVOKED u2)
(define-constant EVENT_PROFILE_CREATED u3)
(define-constant EVENT_PROFILE_UPDATED u4)
(define-constant EVENT_PROFILE_DEACTIVATED u5)
(define-constant EVENT_DATA_STORED u6)
(define-constant EVENT_DATA_DELETED u7)
(define-constant EVENT_SYSTEM_PAUSED u8)
(define-constant EVENT_SYSTEM_UNPAUSED u9)
(define-constant EVENT_PROPOSAL_CREATED u10)
(define-constant EVENT_PROPOSAL_VOTED u11)
(define-constant EVENT_PROPOSAL_EXECUTED u12)

(define-constant ROLE_ADMIN u1)
(define-constant ROLE_MODERATOR u2)
(define-constant ROLE_USER u3)

(define-map user-roles principal uint)
(define-map role-permissions uint (list 10 (string-ascii 50)))
(define-map protected-data (string-ascii 50) (string-ascii 200))
(define-map user-profiles principal {username: (string-ascii 50), email: (string-ascii 100), active: bool})
(define-map system-settings (string-ascii 50) (string-ascii 200))
(define-map role-invites uint {creator: principal, role: uint, expiry: uint, redeemed: bool, redeemer: (optional principal)})
(define-map role-expiration principal uint)
(define-map proposals uint {proposer: principal, action: (string-ascii 50), target: principal, data: (string-ascii 200), executed: bool, approval-count: uint})
(define-map proposal-votes {proposal-id: uint, voter: principal} bool)
(define-map activity-logs uint {actor: principal, event-type: uint, target: principal, block: uint, description: (string-ascii 100)})

(define-data-var total-users uint u0)
(define-data-var next-log-id uint u1)
(define-data-var max-log-entries uint u10000)
(define-data-var next-proposal-id uint u1)
(define-data-var multisig-threshold uint u2)
(define-data-var system-paused bool false)
(define-data-var contract-version (string-ascii 20) "1.0.0")
(define-data-var next-invite-id uint u1)

(define-private (is-contract-owner (user principal))
  (is-eq user CONTRACT_OWNER))

(define-private (is-role-expired (user principal))
  (let ((expiration (map-get? role-expiration user)))
    (match expiration
      exp (> stacks-block-height exp)
      false)))

(define-private (has-role (user principal) (required-role uint))
  (if (is-role-expired user)
    false
    (let ((user-role (default-to u0 (map-get? user-roles user))))
      (or (is-contract-owner user) (is-eq user-role required-role)))))

(define-private (has-admin-role (user principal))
  (has-role user ROLE_ADMIN))

(define-private (has-moderator-role (user principal))
  (or (has-admin-role user) (has-role user ROLE_MODERATOR)))

(define-private (has-user-role (user principal))
  (or (has-moderator-role user) (has-role user ROLE_USER)))

(define-private (is-valid-role (role uint))
  (or (is-eq role ROLE_ADMIN) (is-eq role ROLE_MODERATOR) (is-eq role ROLE_USER)))

(define-private (can-assign-role (assigner principal) (target-role uint))
  (if (is-contract-owner assigner)
    true
    (if (and (has-admin-role assigner) (or (is-eq target-role ROLE_MODERATOR) (is-eq target-role ROLE_USER)))
      true
      (if (and (has-moderator-role assigner) (is-eq target-role ROLE_USER))
        true
        false))))

(define-private (increment-user-count)
  (var-set total-users (+ (var-get total-users) u1)))

(define-private (decrement-user-count)
  (let ((current-count (var-get total-users)))
    (if (> current-count u0)
      (var-set total-users (- current-count u1))
      (var-set total-users u0))))

(define-private (log-activity (event-type uint) (target principal) (description (string-ascii 100)))
  (let ((log-id (var-get next-log-id)))
    (if (< log-id (var-get max-log-entries))
      (begin
        (map-set activity-logs log-id {
          actor: tx-sender,
          event-type: event-type,
          target: target,
          block: stacks-block-height,
          description: description
        })
        (var-set next-log-id (+ log-id u1))
        true)
      false)))

(define-read-only (get-user-role (user principal))
  (default-to u0 (map-get? user-roles user)))

(define-read-only (get-role-name (role uint))
  (if (is-eq role ROLE_ADMIN) 
    "Admin"
    (if (is-eq role ROLE_MODERATOR) 
      "Moderator"
      (if (is-eq role ROLE_USER) 
        "User" 
        "Unknown"))))

(define-read-only (get-user-profile (user principal))
  (map-get? user-profiles user))

(define-read-only (get-protected-data (key (string-ascii 50)))
  (map-get? protected-data key))

(define-read-only (get-system-setting (key (string-ascii 50)))
  (map-get? system-settings key))

(define-read-only (get-total-users)
  (var-get total-users))

(define-read-only (is-system-paused)
  (var-get system-paused))

(define-read-only (get-contract-version)
  (var-get contract-version))

(define-read-only (get-role-expiration (user principal))
  (map-get? role-expiration user))

(define-read-only (get-proposal (proposal-id uint))
  (map-get? proposals proposal-id))

(define-read-only (get-proposal-vote (proposal-id uint) (voter principal))
  (map-get? proposal-votes {proposal-id: proposal-id, voter: voter}))

(define-read-only (get-multisig-threshold)
  (var-get multisig-threshold))

(define-read-only (get-activity-log (log-id uint))
  (map-get? activity-logs log-id))

(define-read-only (get-logs-by-actor (actor principal) (start uint) (limit uint))
  (let ((end (+ start limit)))
    (filter is-actor-log (map get-log-entry (list start (+ start u1) (+ start u2) (+ start u3) (+ start u4) (+ start u5) (+ start u6) (+ start u7) (+ start u8) (+ start u9))))))

(define-private (get-log-entry (id uint))
  {id: id, log: (map-get? activity-logs id)})

(define-private (is-actor-log (entry {id: uint, log: (optional {actor: principal, event-type: uint, target: principal, block: uint, description: (string-ascii 100)})}))
  (match (get log entry)
    log-data true
    false))

(define-read-only (get-total-logs)
  (- (var-get next-log-id) u1))

(define-read-only (check-permission (user principal) (required-role uint))
  (has-role user required-role))

(define-public (create-proposal (action (string-ascii 50)) (target principal) (data (string-ascii 200)))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (let ((proposal-id (var-get next-proposal-id)))
      (map-set proposals proposal-id {
        proposer: tx-sender,
        action: action,
        target: target,
        data: data,
        executed: false,
        approval-count: u1
      })
      (map-set proposal-votes {proposal-id: proposal-id, voter: tx-sender} true)
      (var-set next-proposal-id (+ proposal-id u1))
      (ok proposal-id))))

(define-public (vote-on-proposal (proposal-id uint) (approve bool))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (let ((proposal (map-get? proposals proposal-id)))
      (asserts! (is-some proposal) ERR_PROPOSAL_NOT_FOUND)
      (let ((proposal-data (unwrap-panic proposal)))
        (asserts! (not (get executed proposal-data)) ERR_PROPOSAL_EXECUTED)
        (asserts! (is-none (map-get? proposal-votes {proposal-id: proposal-id, voter: tx-sender})) ERR_ALREADY_VOTED)
        (if approve
          (begin
            (map-set proposal-votes {proposal-id: proposal-id, voter: tx-sender} true)
            (map-set proposals proposal-id (merge proposal-data {approval-count: (+ (get approval-count proposal-data) u1)}))
            (ok true))
          (begin
            (map-set proposal-votes {proposal-id: proposal-id, voter: tx-sender} false)
            (ok false)))))))

(define-public (execute-proposal (proposal-id uint))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (let ((proposal (map-get? proposals proposal-id)))
      (asserts! (is-some proposal) ERR_PROPOSAL_NOT_FOUND)
      (let ((proposal-data (unwrap-panic proposal)))
        (asserts! (not (get executed proposal-data)) ERR_PROPOSAL_EXECUTED)
        (asserts! (>= (get approval-count proposal-data) (var-get multisig-threshold)) ERR_INSUFFICIENT_APPROVALS)
        (map-set proposals proposal-id (merge proposal-data {executed: true}))
        (ok true)))))

(define-public (set-multisig-threshold (new-threshold uint))
  (begin
    (asserts! (is-contract-owner tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> new-threshold u0) ERR_INVALID_ROLE)
    (var-set multisig-threshold new-threshold)
    (ok true)))

(define-public (initialize-contract)
  (begin
    (asserts! (is-contract-owner tx-sender) ERR_UNAUTHORIZED)
    (try! (assign-role CONTRACT_OWNER ROLE_ADMIN))
    (map-set system-settings "initialized" "true")
    (map-set system-settings "creation-date" "2024-01-01")
    (ok true)))

(define-public (assign-role (user principal) (role uint))
  (begin
    (asserts! (is-valid-role role) ERR_INVALID_ROLE)
    (asserts! (can-assign-role tx-sender role) ERR_UNAUTHORIZED)
    (let ((existing-role (map-get? user-roles user)))
      (if (is-none existing-role)
        (increment-user-count)
        true)
      (map-set user-roles user role)
      (log-activity EVENT_ROLE_ASSIGNED user "Role assigned")
      (ok true))))

(define-public (assign-role-with-expiration (user principal) (role uint) (expiration-blocks uint))
  (begin
    (asserts! (is-valid-role role) ERR_INVALID_ROLE)
    (asserts! (can-assign-role tx-sender role) ERR_UNAUTHORIZED)
    (asserts! (> expiration-blocks stacks-block-height) ERR_INVALID_ROLE)
    (let ((existing-role (map-get? user-roles user)))
      (if (is-none existing-role)
        (increment-user-count)
        true)
      (map-set user-roles user role)
      (map-set role-expiration user expiration-blocks)
      (ok true))))

(define-read-only (get-role-invite (invite-id uint))
  (map-get? role-invites invite-id))

(define-public (create-role-invite (role uint) (expiry uint))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (asserts! (is-valid-role role) ERR_INVALID_ROLE)
    (asserts! (> expiry stacks-block-height) ERR_INVALID_ROLE)
    (let ((invite-id (var-get next-invite-id)))
      (map-set role-invites invite-id {creator: tx-sender, role: role, expiry: expiry, redeemed: false, redeemer: none})
      (var-set next-invite-id (+ invite-id u1))
      (ok invite-id))))

(define-public (redeem-role-invite (invite-id uint))
  (begin
    (let ((invite (map-get? role-invites invite-id)))
      (asserts! (is-some invite) ERR_NOT_FOUND)
      (let ((data (unwrap-panic invite)))
        (asserts! (not (get redeemed data)) ERR_ALREADY_EXISTS)
        (asserts! (> (get expiry data) stacks-block-height) ERR_ROLE_EXPIRED)
        (let ((existing-role (map-get? user-roles tx-sender)))
          (if (is-none existing-role)
            (increment-user-count)
            true)
          (map-set user-roles tx-sender (get role data))
          (map-set role-invites invite-id (merge data {redeemed: true, redeemer: (some tx-sender)}))
          (log-activity EVENT_ROLE_ASSIGNED tx-sender "Role assigned via invite")
          (ok true))))))

(define-public (cancel-role-invite (invite-id uint))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (asserts! (is-some (map-get? role-invites invite-id)) ERR_NOT_FOUND)
    (map-delete role-invites invite-id)
    (ok true)))

(define-public (extend-role-expiration (user principal) (new-expiration uint))
  (begin
    (asserts! (or (is-contract-owner tx-sender) (has-admin-role tx-sender)) ERR_UNAUTHORIZED)
    (asserts! (is-some (map-get? user-roles user)) ERR_NOT_FOUND)
    (asserts! (> new-expiration stacks-block-height) ERR_INVALID_ROLE)
    (map-set role-expiration user new-expiration)
    (ok true)))

(define-public (revoke-role (user principal))
  (begin
    (asserts! (or (is-contract-owner tx-sender) (has-admin-role tx-sender)) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq user tx-sender)) ERR_CANNOT_REVOKE_SELF)
    (asserts! (is-some (map-get? user-roles user)) ERR_NOT_FOUND)
    (map-delete user-roles user)
    (map-delete role-expiration user)
    (map-delete user-profiles user)
    (decrement-user-count)
    (log-activity EVENT_ROLE_REVOKED user "Role revoked")
    (ok true)))

(define-public (create-user-profile (username (string-ascii 50)) (email (string-ascii 100)))
  (begin
    (asserts! (not (var-get system-paused)) ERR_UNAUTHORIZED)
    (asserts! (has-user-role tx-sender) ERR_UNAUTHORIZED)
    (let ((existing-profile (map-get? user-profiles tx-sender)))
      (asserts! (is-none existing-profile) ERR_ALREADY_EXISTS)
      (map-set user-profiles tx-sender {username: username, email: email, active: true})
      (ok true))))

(define-public (update-user-profile (username (string-ascii 50)) (email (string-ascii 100)))
  (begin
    (asserts! (not (var-get system-paused)) ERR_UNAUTHORIZED)
    (asserts! (has-user-role tx-sender) ERR_UNAUTHORIZED)
    (let ((existing-profile (map-get? user-profiles tx-sender)))
      (asserts! (is-some existing-profile) ERR_NOT_FOUND)
      (map-set user-profiles tx-sender {username: username, email: email, active: true})
      (ok true))))

(define-public (deactivate-user-profile (user principal))
  (begin
    (asserts! (has-moderator-role tx-sender) ERR_UNAUTHORIZED)
    (let ((existing-profile (map-get? user-profiles user)))
      (asserts! (is-some existing-profile) ERR_NOT_FOUND)
      (let ((profile (unwrap-panic existing-profile)))
        (map-set user-profiles user {username: (get username profile), email: (get email profile), active: false})
        (ok true)))))

(define-public (store-protected-data (key (string-ascii 50)) (value (string-ascii 200)))
  (begin
    (asserts! (has-moderator-role tx-sender) ERR_UNAUTHORIZED)
    (map-set protected-data key value)
    (ok true)))

(define-public (delete-protected-data (key (string-ascii 50)))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (asserts! (is-some (map-get? protected-data key)) ERR_NOT_FOUND)
    (map-delete protected-data key)
    (ok true)))

(define-public (update-system-setting (key (string-ascii 50)) (value (string-ascii 200)))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (map-set system-settings key value)
    (ok true)))

(define-public (pause-system)
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (var-set system-paused true)
    (log-activity EVENT_SYSTEM_PAUSED tx-sender "System paused")
    (ok true)))

(define-public (unpause-system)
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (var-set system-paused false)
    (log-activity EVENT_SYSTEM_UNPAUSED tx-sender "System unpaused")
    (ok true)))

(define-public (update-contract-version (new-version (string-ascii 20)))
  (begin
    (asserts! (is-contract-owner tx-sender) ERR_UNAUTHORIZED)
    (var-set contract-version new-version)
    (ok true)))

(define-public (emergency-reset-proposal (proposal-id uint))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (let ((proposal (map-get? proposals proposal-id)))
      (asserts! (is-some proposal) ERR_PROPOSAL_NOT_FOUND)
      (let ((proposal-data (unwrap-panic proposal)))
        (asserts! (get executed proposal-data) ERR_PROPOSAL_EXECUTED)
        (asserts! (is-eq (get action proposal-data) "emergency-reset") ERR_UNAUTHORIZED)
        (var-set system-paused true)
        (var-set total-users u0)
        (ok true)))))

(define-public (emergency-reset)
  (begin
    (asserts! (is-contract-owner tx-sender) ERR_UNAUTHORIZED)
    (var-set system-paused true)
    (var-set total-users u0)
    (ok true)))

(define-public (bulk-assign-roles (users (list 10 principal)) (role uint))
  (begin
    (asserts! (is-valid-role role) ERR_INVALID_ROLE)
    (asserts! (can-assign-role tx-sender role) ERR_UNAUTHORIZED)
    (ok (map assign-role-helper users (list role role role role role role role role role role)))))

(define-private (assign-role-helper (user principal) (role uint))
  (let ((existing-role (map-get? user-roles user)))
    (if (is-none existing-role)
      (increment-user-count)
      true)
    (map-set user-roles user role)
    true))

(define-public (get-user-stats)
  (begin
    (asserts! (has-moderator-role tx-sender) ERR_UNAUTHORIZED)
    (ok {
      total-users: (var-get total-users),
      system-paused: (var-get system-paused),
      contract-version: (var-get contract-version),
      caller-role: (get-user-role tx-sender)
    })))

(define-public (cleanup-expired-roles (users (list 10 principal)))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (ok (map cleanup-expired-role-helper users))))

(define-private (cleanup-expired-role-helper (user principal))
  (if (is-role-expired user)
    (begin
      (map-delete user-roles user)
      (map-delete role-expiration user)
      (decrement-user-count)
      true)
    false))

(define-public (get-proposal-status (proposal-id uint))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (let ((proposal (map-get? proposals proposal-id)))
      (asserts! (is-some proposal) ERR_PROPOSAL_NOT_FOUND)
      (let ((proposal-data (unwrap-panic proposal)))
        (ok {
          proposer: (get proposer proposal-data),
          action: (get action proposal-data),
          target: (get target proposal-data),
          executed: (get executed proposal-data),
          approval-count: (get approval-count proposal-data),
          threshold-met: (>= (get approval-count proposal-data) (var-get multisig-threshold))
        })))))

(define-public (get-recent-logs (limit uint))
  (begin
    (asserts! (has-moderator-role tx-sender) ERR_UNAUTHORIZED)
    (let ((total (var-get next-log-id))
          (start (if (> total limit) (- total limit) u1)))
      (ok {total: (- total u1), logs: (map get-activity-log (list start (+ start u1) (+ start u2) (+ start u3) (+ start u4) (+ start u5) (+ start u6) (+ start u7) (+ start u8) (+ start u9)))}))))

(define-public (validate-access (required-role uint))
  (begin
    (asserts! (has-role tx-sender required-role) ERR_UNAUTHORIZED)
    (ok (get-role-name required-role))))

(define-constant ERR_REQUEST_PROCESSED (err u416))
(define-constant REQUEST_STATUS_PENDING u1)
(define-constant REQUEST_STATUS_APPROVED u2)
(define-constant REQUEST_STATUS_REJECTED u3)
(define-constant EVENT_ROLE_REQUESTED u13)
(define-constant EVENT_ROLE_REQUEST_REVIEWED u14)

(define-map role-requests uint {requester: principal, role: uint, reason: (string-ascii 100), status: uint, block: uint})
(define-data-var next-request-id uint u1)

(define-read-only (get-role-request (request-id uint))
  (map-get? role-requests request-id))

(define-public (request-role (role uint) (reason (string-ascii 100)))
  (begin
    (asserts! (is-valid-role role) ERR_INVALID_ROLE)
    (asserts! (not (has-role tx-sender role)) ERR_ALREADY_EXISTS)
    (let ((request-id (var-get next-request-id)))
      (map-set role-requests request-id {requester: tx-sender, role: role, reason: reason, status: REQUEST_STATUS_PENDING, block: stacks-block-height})
      (var-set next-request-id (+ request-id u1))
      (log-activity EVENT_ROLE_REQUESTED tx-sender "Role requested")
      (ok request-id))))

(define-public (review-role-request (request-id uint) (approve bool))
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (let ((req (map-get? role-requests request-id)))
      (asserts! (is-some req) ERR_NOT_FOUND)
      (let ((data (unwrap-panic req)))
        (asserts! (is-eq (get status data) REQUEST_STATUS_PENDING) ERR_REQUEST_PROCESSED)
        (if approve
          (begin
            (try! (assign-role (get requester data) (get role data)))
            (map-set role-requests request-id (merge data {status: REQUEST_STATUS_APPROVED}))
            (log-activity EVENT_ROLE_REQUEST_REVIEWED (get requester data) "Role request approved")
            (ok true))
          (begin
            (map-set role-requests request-id (merge data {status: REQUEST_STATUS_REJECTED}))
            (log-activity EVENT_ROLE_REQUEST_REVIEWED (get requester data) "Role request rejected")
            (ok false)))))))

(define-public (cancel-role-request (request-id uint))
  (begin
    (let ((req (map-get? role-requests request-id)))
      (asserts! (is-some req) ERR_NOT_FOUND)
      (let ((data (unwrap-panic req)))
        (asserts! (is-eq (get requester data) tx-sender) ERR_UNAUTHORIZED)
        (asserts! (is-eq (get status data) REQUEST_STATUS_PENDING) ERR_REQUEST_PROCESSED)
        (map-delete role-requests request-id)
        (ok true)))))
