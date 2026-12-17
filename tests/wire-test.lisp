(in-package #:ldap-protocol/tests)

;;; A wire connection cannot read responses yet: bind and search must not
;;; report success. Unauthenticated binds (DN, empty password) are refused.

(defun %pipe-conn (&rest args)
  (apply #'make-ldap-connection :host "t" :stream (make-ldap-byte-pipe) args))

(deftest wire-bind-signals
  (let ((conn (%pipe-conn)))
    (ok (signals (ldap-bind conn :dn "cn=admin,dc=x" :password "wrong")
                 'ldap-unwilling-to-perform))
    (ok (null (ldap-connection-bound-dn conn)))
    (ok (zerop (length (ldap-byte-pipe-output (ldap-connection-stream conn))))
        "no password written when the response cannot be read")))

(deftest wire-bind-clears-old-bound-dn
  (let ((conn (%pipe-conn :bound-dn "cn=old,dc=x")))
    (ok (signals (ldap-bind conn :dn "cn=admin,dc=x" :password "pw")
                 'ldap-unwilling-to-perform))
    (ok (null (ldap-connection-bound-dn conn)))))

(deftest wire-bind-empty-password-refused
  (let ((conn (%pipe-conn)))
    (ok (signals (ldap-bind conn :dn "cn=admin,dc=x" :password "")
                 'ldap-unwilling-to-perform))
    (ok (signals (ldap-bind conn :dn "cn=admin,dc=x")
                 'ldap-unwilling-to-perform))
    (ok (null (ldap-connection-bound-dn conn)))))

(deftest wire-search-signals
  (let ((conn (%pipe-conn)))
    (ok (signals (ldap-search conn :base "dc=x" :filter '(= "uid" "bob"))
                 'ldap-unwilling-to-perform))))

(deftest wire-unbind-writes
  (let ((conn (%pipe-conn :bound-dn "cn=old,dc=x")))
    (ldap-unbind conn)
    (ok (string= "30050201014200"
                 (%hex (ldap-byte-pipe-output (ldap-connection-stream conn)))))
    (ok (null (ldap-connection-bound-dn conn)))))

(deftest bind-error-text-has-no-password
  (flet ((text (thunk)
           (handler-case (progn (funcall thunk) "")
             (ldap-error (c) (princ-to-string c)))))
    (let ((dir (make-mock-ldap-directory
                :entries (list (cons "cn=u,dc=ex" '(("userPassword" "good")))))))
      (dolist (s (list (text (lambda () (ldap-bind (%pipe-conn) :dn "cn=u" :password "s3cr3t-pw")))
                       (text (lambda () (ldap-bind dir :dn "cn=u,dc=ex" :password "s3cr3t-pw")))))
        (ok (plusp (length s)))
        (ng (search "s3cr3t-pw" s))))))

(deftest mock-bind-empty-password-refused
  (let ((dir (make-mock-ldap-directory
              :entries (list (cons "cn=u,dc=ex" '(("userPassword" "good")))))))
    (ok (signals (ldap-bind dir :dn "cn=u,dc=ex" :password "")
                 'ldap-unwilling-to-perform))
    (ok (null (ldap-connection-bound-dn dir)))
    (ok (eq dir (ldap-bind dir :dn "cn=u,dc=ex" :password "" :allow-unauthenticated t)))
    (ok (null (ldap-connection-bound-dn dir)) "unauthenticated bind is anonymous")
    (handler-bind ((ldap-unwilling-to-perform
                     (lambda (c)
                       (declare (ignore c))
                       (invoke-restart 'rebind-credentials "cn=u,dc=ex" "good"))))
      (ldap-bind dir :dn "cn=u,dc=ex" :password ""))
    (ok (string-equal "cn=u,dc=ex" (ldap-connection-bound-dn dir)))))
