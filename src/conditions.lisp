(in-package #:ldap-protocol)

;;; RFC 4511 §4.1.9 result codes. Handlers bind on TYPE, not integers.

(defparameter *ldap-result-codes*
  '((0 . :success)
    (1 . :operations-error)
    (2 . :protocol-error)
    (3 . :time-limit-exceeded)
    (4 . :size-limit-exceeded)
    (5 . :compare-false)
    (6 . :compare-true)
    (7 . :auth-method-not-supported)
    (8 . :stronger-auth-required)
    (10 . :referral)
    (11 . :admin-limit-exceeded)
    (12 . :unavailable-critical-extension)
    (13 . :confidentiality-required)
    (14 . :sasl-bind-in-progress)
    (16 . :no-such-attribute)
    (17 . :undefined-attribute-type)
    (18 . :inappropriate-matching)
    (19 . :constraint-violation)
    (20 . :attribute-or-value-exists)
    (21 . :invalid-attribute-syntax)
    (32 . :no-such-object)
    (33 . :alias-problem)
    (34 . :invalid-dn-syntax)
    (36 . :alias-dereferencing-problem)
    (48 . :inappropriate-authentication)
    (49 . :invalid-credentials)
    (50 . :insufficient-access-rights)
    (51 . :busy)
    (52 . :unavailable)
    (53 . :unwilling-to-perform)
    (54 . :loop-detect)
    (64 . :naming-violation)
    (65 . :object-class-violation)
    (66 . :not-allowed-on-non-leaf)
    (67 . :not-allowed-on-rdn)
    (68 . :entry-already-exists)
    (69 . :object-class-mods-prohibited)
    (71 . :affects-multiple-dsas)
    (80 . :other)))

(defun ldap-result-code-name (code)
  (or (cdr (assoc code *ldap-result-codes*)) :other))

(defun ldap-result-code (name)
  (or (car (rassoc name *ldap-result-codes*)) 80))

(define-condition ldap-error (error)
  ((result-code :initarg :result-code :reader ldap-error-result-code :initform 80)
   (message :initarg :message :reader ldap-error-message :initform nil)
   (matched-dn :initarg :matched-dn :reader ldap-error-matched-dn :initform nil)
   (diagnostic :initarg :diagnostic :reader ldap-error-diagnostic :initform nil))
  (:report (lambda (c s)
             (format s "LDAP error ~A (~A)~@[: ~A~]"
                     (ldap-error-result-code c)
                     (ldap-result-code-name (ldap-error-result-code c))
                     (or (ldap-error-message c) (ldap-error-diagnostic c))))))

(define-condition ldap-operations-error (ldap-error) ()
  (:default-initargs :result-code 1))

(define-condition ldap-protocol-error (ldap-error) ()
  (:default-initargs :result-code 2))

(define-condition ldap-auth-method-not-supported (ldap-error) ()
  (:default-initargs :result-code 7))

(define-condition ldap-no-such-attribute (ldap-error) ()
  (:default-initargs :result-code 16))

(define-condition ldap-no-such-object (ldap-error) ()
  (:default-initargs :result-code 32))

(define-condition ldap-invalid-dn-syntax (ldap-error) ()
  (:default-initargs :result-code 34))

(define-condition ldap-invalid-credentials (ldap-error) ()
  (:default-initargs :result-code 49))

(define-condition ldap-insufficient-access (ldap-error) ()
  (:default-initargs :result-code 50))

(define-condition ldap-busy (ldap-error) ()
  (:default-initargs :result-code 51))

(define-condition ldap-unavailable (ldap-error) ()
  (:default-initargs :result-code 52))

(define-condition ldap-unwilling-to-perform (ldap-error) ()
  (:default-initargs :result-code 53))

(define-condition ldap-entry-already-exists (ldap-error) ()
  (:default-initargs :result-code 68))

(define-condition ldap-filter-error (ldap-protocol-error) ())

(defun ldap-result-class (code)
  (case code
    (1 'ldap-operations-error)
    (2 'ldap-protocol-error)
    (7 'ldap-auth-method-not-supported)
    (16 'ldap-no-such-attribute)
    (32 'ldap-no-such-object)
    (34 'ldap-invalid-dn-syntax)
    (49 'ldap-invalid-credentials)
    (50 'ldap-insufficient-access)
    (51 'ldap-busy)
    (52 'ldap-unavailable)
    (53 'ldap-unwilling-to-perform)
    (68 'ldap-entry-already-exists)
    (t 'ldap-error)))

(defun signal-ldap-error (&key (result-code 80) message matched-dn diagnostic)
  (error (ldap-result-class result-code)
         :result-code result-code
         :message message
         :matched-dn matched-dn
         :diagnostic diagnostic))
