(in-package #:ldap-protocol/tests)

(defparameter *filter-rfc4515-cases*
  '(((& (= "objectClass" "person") (~= "cn" "x"))
     "(&(objectClass=person)(cn~=x))")
    ((\| (= "cn" "a") (= "sn" "b"))
     "(|(cn=a)(sn=b))")
    ((! (= "cn" "foo"))
     "(!(cn=foo))")
    ((* "cn")
     "(cn=*)")
    ((= "cn" "*")
     "(cn=\\2a)")
    ((>= "uid" "a")
     "(uid>=a)")
    ((<= "uid" "z")
     "(uid<=z)")
    ((= "cn" "foo*")
     "(cn=foo\\2a)")
    ((:substring "cn" :initial "foo")
     "(cn=foo*)")
    ((:substring "cn" :final "bar")
     "(cn=*bar)")
    ((:substring "cn" :initial "a" :any ("b") :final "c")
     "(cn=a*b*c)")
    ((= "cn" "a(b)")
     "(cn=a\\28b\\29)")
    ((= "cn" "x")
     "(cn=x)")
    ((:and (= "objectClass" "inetOrgPerson") (* "mail"))
     "(&(objectClass=inetOrgPerson)(mail=*))")
    ((:or (= "cn" "a") (= "cn" "b"))
     "(|(cn=a)(cn=b))")))

(deftest filter-sexp-rfc4515
  (dolist (row *filter-rfc4515-cases*)
    (destructuring-bind (sexp expected) row
      (ok (string= expected (ldap-filter-string (compile-ldap-filter sexp)))
          (format nil "~S → ~S" sexp expected)))))

(deftest compile-identity
  (let ((f (compile-ldap-filter '(= "cn" "x"))))
    (ok (ldap-filter-p f))
    (ok (eq f (compile-ldap-filter f)))
    (ok (string= "(cn=x)" (ldap-filter-string '(= "cn" "x"))))))

(deftest unknown-operator
  (ok (signals (compile-ldap-filter '(?? "cn" "x"))
               'ldap-filter-error)))

(deftest filter-ber-present
  (let ((hex (%hex (encode-ldap-filter '(* "cn")))))
    (ok (string= "8702636E" hex))))
