(in-package #:ldap-protocol/tests)

(defparameter *ber-integer-cases*
  '((0 "020100")
    (1 "020101")
    (127 "02017F")
    (128 "02020080")
    (256 "02020100")
    (-1 "0201FF")
    (-128 "020180")
    (-129 "0202FF7F")))

(deftest ber-integer
  (dolist (row *ber-integer-cases*)
    (destructuring-bind (n hex) row
      (ok (string= hex (%hex (ber-encode-integer n)))
          (format nil "~D → ~A" n hex)))))

(deftest ber-octet-string
  (ok (string= "04024869" (%hex (ber-encode-octet-string "Hi"))))
  (ok (string= "0400" (%hex (ber-encode-octet-string "")))))

(deftest ber-boolean-and-null
  (ok (string= "0101FF" (%hex (ber-encode-boolean t))))
  (ok (string= "010100" (%hex (ber-encode-boolean nil))))
  (ok (string= "0500" (%hex (ber-encode-null)))))

(deftest ber-sequence
  (ok (string= "3006020101020102"
               (%hex (ber-encode-sequence (ber-encode-integer 1)
                                          (ber-encode-integer 2))))))

(deftest bind-request-anonymous
  (let ((hex (%hex (encode-ldap-bind-request :message-id 1 :version 3
                                             :name "" :password ""))))
    (ok (string= "300C020101600702010304008000" hex))))

(deftest bind-request-simple
  (let* ((bytes (encode-ldap-bind-request
                 :message-id 1 :version 3
                 :name "cn=admin,dc=example,dc=com"
                 :password "secret"))
         (hex (%hex bytes)))
    (ok (char= #\3 (char hex 0)))
    (ok (char= #\0 (char hex 1)))
    (ok (search "60" hex))
    (ok (search "8006" hex))
    (ok (= 48 (aref bytes 0)))
    (ok (= 96 (aref bytes 5)))))

(deftest unbind-request
  (ok (string= "30050201014200"
               (%hex (encode-ldap-unbind-request :message-id 1)))))

(deftest search-request-smoke
  (let ((bytes (encode-ldap-search-request
                :message-id 1 :base "dc=example,dc=com"
                :scope :sub :filter '(* "objectClass"))))
    (ok (= 48 (aref bytes 0)))
    (ok (find 99 bytes))))

(deftest write-bind-to-byte-pipe
  (let* ((pipe (make-ldap-byte-pipe))
         (conn (make-ldap-connection :host "t" :stream pipe)))
    (ldap-bind conn :dn "cn=admin" :password "x")
    (ok (plusp (length (ldap-byte-pipe-output pipe))))
    (ok (= 48 (aref (ldap-byte-pipe-output pipe) 0)))
    (ok (string= "cn=admin" (ldap-connection-bound-dn conn)))
    (ldap-unbind conn)
    (ok (null (ldap-connection-bound-dn conn)))))
