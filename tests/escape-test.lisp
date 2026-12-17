(in-package #:ldap-protocol/tests)

;;; Filter values are always literal; RFC 4515 escaping of UTF-8 octets;
;;; attribute descriptions checked against RFC 4512. Vectors frozen from
;;; JNDI (tests/fixtures/FilterVectors.java), cross-checked with ldap3.

(defun %str (&rest codes)
  (map 'string (lambda (c) (if (characterp c) c (code-char c))) codes))

(defun %octets (&rest bytes)
  (coerce bytes '(simple-array (unsigned-byte 8) (*))))

(defun %vector-sexps ()
  `(("eq-utf8" (= "cn" ,(%str #\J #xE9 #x4E2D)))
    ("eq-star" (= "uid" "*"))
    ("eq-prefix-star" (= "uid" "a*"))
    ("eq-specials" (= "cn" ,(%str #\a #\( #\b #\) #\\ #\c 0 #\d)))
    ("eq-control" (= "cn" ,(%str #\a 10 #\b 127)))
    ("eq-empty" (= "cn" ""))
    ("and-injection" (& (= "objectClass" "person") (= "uid" "*)(uid=*")))
    ("substring" (:substring "cn" :initial "a*" :any ("(b)") :final "c"))
    ("substring-any" (:substring "cn" :any "mid"))
    ("substring-final" (:substring "cn" :final "end"))
    ("substring-initial" (:substring "cn" :initial ,(%str #\s #\t #xE5 #\r #\t)))
    ("present" (* "mail"))
    ("ge-number" (>= "age" 30))
    ("le" (<= "uid" "z"))
    ("approx" (~= "cn" "x*"))
    ("not-or" (! (\| (= "cn" "a") (= "sn" "b"))))
    ("octets" (= "objectGUID" ,(%octets 1 255 42)))
    ("option" (= "cn;lang-en" "x"))
    ("oid" (= "2.5.4.3" "x"))))

(defun %jndi-vectors ()
  (with-open-file (in (asdf:system-relative-pathname
                       "ldap-protocol/tests" "tests/fixtures/filter-vectors.sexp")
                      :external-format :utf-8)
    (with-standard-io-syntax
      (let ((*read-eval* nil))
        (loop for row = (read in nil in)
              until (eq row in)
              collect row)))))

(deftest filter-jndi-vectors
  (let ((rows (%jndi-vectors))
        (sexps (%vector-sexps)))
    (ok (= (length sexps) (length rows)))
    (dolist (row rows)
      (destructuring-bind (id expected ber) row
        (let ((sexp (second (assoc id sexps :test #'string=))))
          (ok sexp (format nil "~A has a sexp" id))
          (ok (string= expected (ldap-filter-string sexp))
              (format nil "~A string ~A" id expected))
          (ok (string= ber (%hex (encode-ldap-filter sexp)))
              (format nil "~A BER" id)))))))

(deftest equality-is-always-literal
  (ok (typep (compile-ldap-filter '(= "uid" "*")) 'ldap-protocol::ldap-filter-equality))
  (ok (typep (compile-ldap-filter '(= "uid" "a*")) 'ldap-protocol::ldap-filter-equality))
  (ok (string= "*" (ldap-protocol::ldap-filter-value (compile-ldap-filter '(= "uid" "*")))))
  (ok (string= "(&(objectClass=person)(uid=\\2a))"
               (ldap-filter-string '(& (= "objectClass" "person") (= "uid" "*"))))))

(deftest mock-equality-star-is-literal
  (let ((dir (make-mock-ldap-directory
              :entries (list (cons "uid=bob,dc=x" '(("uid" "bob")))
                             (cons "uid=star,dc=x" '(("uid" "*")))))))
    (ok (= 1 (length (ldap-search dir :filter '(= "uid" "*")))))
    (ok (string= "uid=star,dc=x"
                 (ldap-entry-dn (first (ldap-search dir :filter '(= "uid" "*"))))))
    (ok (null (ldap-search dir :filter '(= "uid" "b*"))))
    (ok (= 1 (length (ldap-search dir :filter '(:substring "uid" :initial "b")))))
    (ok (= 1 (length (ldap-search dir :filter '(:substring "uid" :any "o")))))
    (ok (= 1 (length (ldap-search dir :filter '(:substring "uid" :final "ob")))))
    (ok (null (ldap-search dir :filter '(:substring "uid" :initial "o"))))))

(deftest escape-filter-value
  (ok (string= "a\\2a\\28b\\29\\5c" (escape-ldap-filter-value "a*(b)\\")))
  (ok (string= "J\\c3\\a9\\e4\\b8\\ad"
               (escape-ldap-filter-value (%str #\J #xE9 #x4E2D))))
  (ok (string= "\\00\\01\\ff" (escape-ldap-filter-value (%octets 0 1 255))))
  (ok (string= "42" (escape-ldap-filter-value 42)))
  (ok (signals (escape-ldap-filter-value nil) 'ldap-filter-error)))

(deftest filter-rejects-bad-values
  (ok (signals (ldap-filter-string '(= "uid" nil)) 'ldap-filter-error))
  (ok (signals (compile-ldap-filter '(= "uid")) 'ldap-filter-error))
  (ok (signals (compile-ldap-filter '(= "uid" :bob)) 'ldap-filter-error))
  (ok (signals (compile-ldap-filter '(>= "uid" (1 2))) 'ldap-filter-error))
  (ok (signals (compile-ldap-filter '(:substring "cn")) 'ldap-filter-error))
  (ok (signals (compile-ldap-filter '(:substring "cn" :any (""))) 'ldap-filter-error))
  (ok (signals (compile-ldap-filter '(:substring "cn" :initial nil :final nil))
               'ldap-filter-error)))

(deftest filter-rejects-bad-attributes
  (dolist (attr '("uid=*)(cn" "" "1cn" "cn;" "c n" "cn)" "-cn" "2.5..4" "2." nil))
    (ok (signals (compile-ldap-filter `(= ,attr "x")) 'ldap-filter-error)
        (format nil "~S rejected" attr))
    (ok (signals (compile-ldap-filter `(* ,attr)) 'ldap-filter-error)
        (format nil "~S rejected in presence" attr)))
  (dolist (attr '("cn" "objectClass" "cn;lang-en" "cn;x-a;binary" "2.5.4.3" "x-1" :cn))
    (ok (compile-ldap-filter `(= ,attr "x")) (format nil "~S accepted" attr))))
