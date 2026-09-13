(in-package #:ldap-protocol/tests)

(defun %sample-dir ()
  (make-mock-ldap-directory
   :entries
   (list (cons "dc=example,dc=com"
               '(("objectClass" "domain") ("dc" "example")))
         (cons "ou=people,dc=example,dc=com"
               '(("objectClass" "organizationalUnit") ("ou" "people")))
         (cons "cn=alice,ou=people,dc=example,dc=com"
               '(("objectClass" "person" "inetOrgPerson")
                 ("cn" "alice")
                 ("sn" "A")
                 ("mail" "alice@ex")
                 ("userPassword" "s3cret")))
         (cons "cn=bob,ou=people,dc=example,dc=com"
               '(("objectClass" "person")
                 ("cn" "bob")
                 ("sn" "B")
                 ("userPassword" "bobpw"))))))

(deftest mock-bind-success
  (let ((dir (%sample-dir)))
    (ldap-bind dir :dn "cn=alice,ou=people,dc=example,dc=com" :password "s3cret")
    (ok (string-equal "cn=alice,ou=people,dc=example,dc=com"
                      (ldap-connection-bound-dn dir)))
    (ldap-unbind dir)
    (ok (null (ldap-connection-bound-dn dir)))))

(deftest mock-bind-anonymous
  (let ((dir (%sample-dir)))
    (ldap-bind dir :dn "" :password "")
    (ok (null (ldap-connection-bound-dn dir)))))

(deftest mock-bind-bad-password
  (let ((dir (%sample-dir)))
    (ok (signals (ldap-bind dir :dn "cn=alice,ou=people,dc=example,dc=com"
                            :password "nope")
                 'ldap-invalid-credentials))))

(deftest mock-bind-missing-dn
  (let ((dir (%sample-dir)))
    (ok (signals (ldap-bind dir :dn "cn=nobody,dc=example,dc=com" :password "x")
                 'ldap-invalid-credentials))))

(deftest mock-search-and-filter
  (let* ((dir (%sample-dir))
         (hits (ldap-search dir
                            :base "ou=people,dc=example,dc=com"
                            :scope :sub
                            :filter '(& (= "objectClass" "person")
                                        (~= "cn" "ali")))))
    (ok (= 1 (length hits)))
    (ok (string-equal "cn=alice,ou=people,dc=example,dc=com"
                      (ldap-entry-dn (first hits))))))

(deftest mock-search-scope-one
  (let* ((dir (%sample-dir))
         (hits (ldap-search dir
                            :base "ou=people,dc=example,dc=com"
                            :scope :one
                            :filter '(* "objectClass"))))
    (ok (= 2 (length hits)))
    (ok (every (lambda (e)
                 (search "ou=people,dc=example,dc=com"
                         (string-downcase (ldap-entry-dn e))))
               hits))))

(deftest mock-search-scope-base
  (let* ((dir (%sample-dir))
         (hits (ldap-search dir
                            :base "dc=example,dc=com"
                            :scope :base
                            :filter '(* "objectClass"))))
    (ok (= 1 (length hits)))
    (ok (string-equal "dc=example,dc=com" (ldap-entry-dn (first hits))))))

(deftest mock-compare-add-modify-delete
  (let ((dir (%sample-dir)))
    (ok (ldap-compare dir "cn=alice,ou=people,dc=example,dc=com" "cn" "alice"))
    (ng (ldap-compare dir "cn=alice,ou=people,dc=example,dc=com" "cn" "bob"))
    (ldap-add dir "cn=carol,ou=people,dc=example,dc=com"
              '(("objectClass" "person") ("cn" "carol") ("userPassword" "c")))
    (ok (ldap-bind dir :dn "cn=carol,ou=people,dc=example,dc=com" :password "c"))
    (ok (signals (ldap-add dir "cn=carol,ou=people,dc=example,dc=com"
                           '(("cn" "carol")))
                 'ldap-entry-already-exists))
    (ldap-modify dir "cn=carol,ou=people,dc=example,dc=com"
                 '((:add "mail" "carol@ex")
                   (:replace "sn" ("C"))))
    (ok (ldap-compare dir "cn=carol,ou=people,dc=example,dc=com" "mail" "carol@ex"))
    (ok (ldap-compare dir "cn=carol,ou=people,dc=example,dc=com" "sn" "C"))
    (ldap-delete dir "cn=carol,ou=people,dc=example,dc=com")
    (ok (signals (ldap-delete dir "cn=carol,ou=people,dc=example,dc=com")
                 'ldap-no-such-object))))

(deftest mock-search-missing-base
  (let ((dir (%sample-dir)))
    (ok (signals (ldap-search dir :base "ou=missing,dc=example,dc=com"
                              :scope :base
                              :filter '(* "objectClass"))
                 'ldap-no-such-object))))
