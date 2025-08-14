(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u401))
(define-constant ERR_ALREADY_EXISTS (err u409))
(define-constant ERR_NOT_FOUND (err u404))
(define-constant ERR_INVALID_ROLE (err u400))
(define-constant ERR_CANNOT_REVOKE_SELF (err u403))
(define-constant ERR_ROLE_EXPIRED (err u410))

(define-constant ROLE_ADMIN u1)
(define-constant ROLE_MODERATOR u2)
(define-constant ROLE_USER u3)

(define-map user-roles principal uint)
(define-map role-permissions uint (list 10 (string-ascii 50)))
(define-map protected-data (string-ascii 50) (string-ascii 200))
(define-map user-profiles principal {username: (string-ascii 50), email: (string-ascii 100), active: bool})
(define-map system-settings (string-ascii 50) (string-ascii 200))
(define-map role-expiration principal uint)

(define-data-var total-users uint u0)
(define-data-var system-paused bool false)
(define-data-var contract-version (string-ascii 20) "1.0.0")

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

(define-read-only (check-permission (user principal) (required-role uint))
  (has-role user required-role))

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
    (ok true)))

(define-public (unpause-system)
  (begin
    (asserts! (has-admin-role tx-sender) ERR_UNAUTHORIZED)
    (var-set system-paused false)
    (ok true)))

(define-public (update-contract-version (new-version (string-ascii 20)))
  (begin
    (asserts! (is-contract-owner tx-sender) ERR_UNAUTHORIZED)
    (var-set contract-version new-version)
    (ok true)))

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

(define-public (validate-access (required-role uint))
  (begin
    (asserts! (has-role tx-sender required-role) ERR_UNAUTHORIZED)
    (ok (get-role-name required-role))))
