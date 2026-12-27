(in-package #:ldap-protocol/tests)

;;; #6: add, modify and delete requests, byte for byte as ldap3 encodes them
;;; (fixtures/requests_ldap3.py).

(defun %request-vector (name)
  (with-open-file (in (asdf:system-relative-pathname "ldap-protocol"
                                                     "tests/fixtures/request-vectors.sexp"))
    (let ((*read-eval* nil))
      (or (second (assoc name (read in) :test #'string=))
          (error "no request vector ~S" name)))))

(defun %ok-request (name octets)
  (ok (string= (%request-vector name) (%hex octets)) name))

(defparameter *alice* "cn=alice,dc=example,dc=com")

(deftest add-request
  (%ok-request "add" (encode-ldap-add-request
                      :message-id 2 :dn *alice*
                      :attributes (list (list "objectClass" "top" "person")
                                        (list "cn" "alice")
                                        (list "sn" (format nil "~Cngstr~Cm" (code-char #xC5) (code-char #xF6))))))
  (%ok-request "add-octets" (encode-ldap-add-request
                             :message-id 3 :dn *alice*
                             :attributes (list (list "jpegPhoto;binary"
                                                     (coerce #(0 255 128) '(vector (unsigned-byte 8))))
                                               (list "uidNumber" 1000))))
  (%ok-request "add-long" (encode-ldap-add-request
                           :message-id 300 :dn *alice*
                           :attributes (list (list "description" (make-string 300 :initial-element #\x))))))

(deftest modify-request
  (%ok-request "modify" (encode-ldap-modify-request
                         :message-id 4 :dn *alice*
                         :modifications '((:add "mail" "a@example.com" "b@example.com")
                                          (:delete "telephoneNumber")
                                          (:delete "cn" ("old"))
                                          (:replace "sn" ("New"))
                                          (:replace "title")))))

(deftest delete-request
  (%ok-request "delete" (encode-ldap-delete-request
                         :message-id 5 :dn (format nil "cn=~Cke,dc=example,dc=com" (code-char #xC5))))
  (%ok-request "delete-long" (encode-ldap-delete-request
                              :message-id 128
                              :dn (format nil "cn=~A" (make-string 200 :initial-element #\y)))))

(deftest request-without-values-refused
  ;; RFC 4511 4.7 and 4.6: an added attribute has at least one value
  (ok (signals (encode-ldap-add-request :dn *alice* :attributes '(("cn" "alice") ("sn")))
               'ldap-protocol-error))
  (ok (signals (encode-ldap-modify-request :dn *alice* :modifications '((:add "mail")))
               'ldap-protocol-error))
  (ok (signals (encode-ldap-modify-request :dn *alice* :modifications '((:increment "uidNumber" 1)))
               'ldap-protocol-error)
      "an unknown operation"))
