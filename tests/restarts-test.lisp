(in-package #:ldap-protocol/tests)

(deftest bind-invalid-signals
  (let ((dir (make-mock-ldap-directory
              :entries (list (cons "cn=u,dc=ex"
                                   '(("objectClass" "person")
                                     ("userPassword" "good")))))))
    (ok (signals (ldap-bind dir :dn "cn=u,dc=ex" :password "bad")
                 'ldap-invalid-credentials))))

(deftest rebind-credentials-restart
  (let* ((dir (make-mock-ldap-directory
               :entries (list (cons "cn=u,dc=ex"
                                    '(("objectClass" "person")
                                      ("userPassword" "good"))))))
         (got nil))
    (handler-bind ((ldap-invalid-credentials
                    (lambda (c)
                      (declare (ignore c))
                      (invoke-restart 'ldap-protocol:rebind-credentials
                                      "cn=u,dc=ex" "good"))))
      (setf got (ldap-bind dir :dn "cn=u,dc=ex" :password "bad")))
    (ok (eq dir got))
    (ok (string-equal "cn=u,dc=ex" (ldap-connection-bound-dn dir)))))

(deftest use-value-credentials
  (let* ((dir (make-mock-ldap-directory
               :entries (list (cons "cn=u,dc=ex"
                                    '(("objectClass" "person")
                                      ("userPassword" "good"))))))
         (got nil))
    (handler-bind ((ldap-invalid-credentials
                    (lambda (c)
                      (use-value '("cn=u,dc=ex" "good") c))))
      (setf got (ldap-bind dir :dn "cn=nobody" :password "x")))
    (ok (eq dir got))
    (ok (string-equal "cn=u,dc=ex" (ldap-connection-bound-dn dir)))))

(deftest retry-bind-after-mutate
  (let* ((dir (make-mock-ldap-directory
               :entries (list (cons "cn=u,dc=ex"
                                    '(("objectClass" "person")
                                      ("userPassword" "good"))))))
         (tries 0)
         (got nil))
    (handler-bind ((ldap-invalid-credentials
                    (lambda (c)
                      (declare (ignore c))
                      (incf tries)
                      (when (= tries 1)
                        (ldap-modify dir "cn=u,dc=ex"
                                     '((:replace "userPassword" ("wrong"))))
                        (invoke-restart 'ldap-protocol:retry-bind)))))
      (setf got (ldap-bind dir :dn "cn=u,dc=ex" :password "wrong")))
    (ok (eq dir got))
    (ok (= 1 tries))))
