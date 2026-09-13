(in-package #:ldap-protocol)

;;; ASN.1 BER (X.690) — internal codec. Extraction into asn1-protocol is
;;; deferred until a second consumer exists. Length/integer writers are
;;; local; binary-protocol is the stack octet-pack sibling, not a TLV DSL.

(deftype octet () '(unsigned-byte 8))
(deftype octet-vector () '(simple-array (unsigned-byte 8) (*)))

(defun make-octets (n)
  (make-array n :element-type 'octet :initial-element 0))

(defun concatenate-octets (&rest parts)
  (let* ((total (loop for p in parts sum (length p)))
         (out (make-octets total))
         (off 0))
    (dolist (p parts out)
      (replace out p :start1 off)
      (incf off (length p)))))

(defun string-to-utf8 (value)
  (etypecase value
    (string (encoding-protocol:encode value :encoding :utf-8))
    ((vector (unsigned-byte 8)) (coerce value 'octet-vector))
    (vector (coerce value 'octet-vector))))

(defun ber-encode-length (n)
  (check-type n (integer 0 *))
  (cond
    ((< n 128)
     (let ((o (make-octets 1)))
       (setf (aref o 0) n)
       o))
    (t
     (let* ((tmp nil)
            (v n))
       (loop while (plusp v)
             do (push (logand v #xFF) tmp)
                (setf v (ash v -8)))
       (let ((out (make-octets (1+ (length tmp)))))
         (setf (aref out 0) (logior #x80 (length tmp)))
         (loop for i from 1
               for b in tmp
               do (setf (aref out i) b))
         out)))))

(defun ber-encode-tlv (tag content)
  (concatenate-octets
   (let ((o (make-octets 1)))
     (setf (aref o 0) tag)
     o)
   (ber-encode-length (length content))
   content))

(defun ber-integer-bytes (value)
  (cond
    ((zerop value) (list 0))
    ((plusp value)
     (let ((acc nil)
           (v value))
       (loop while (plusp v)
             do (push (logand v #xFF) acc)
                (setf v (ash v -8)))
       (when (>= (first acc) #x80)
         (push 0 acc))
       acc))
    (t
     (let ((acc nil)
           (v value))
       (loop
         (push (logand v #xFF) acc)
         (setf v (ash v -8))
         (when (and (>= (first acc) #x80) (= v -1))
           (return acc)))))))

(defun ber-encode-integer (value)
  "Two's-complement INTEGER, minimal octets (X.690 §8.3)."
  (check-type value integer)
  (ber-encode-tlv #x02 (coerce (ber-integer-bytes value) 'octet-vector)))

(defun ber-encode-octet-string (value)
  (ber-encode-tlv #x04 (string-to-utf8 value)))

(defun ber-encode-boolean (value)
  (ber-encode-tlv #x01 (let ((o (make-octets 1)))
                         (setf (aref o 0) (if value #xFF 0))
                         o)))

(defun ber-encode-enumerated (value)
  (check-type value integer)
  (let ((int (ber-encode-integer value)))
    (setf (aref int 0) #x0A)
    int))

(defun ber-encode-null ()
  (ber-encode-tlv #x05 #()))

(defun ber-encode-sequence (&rest children)
  (ber-encode-tlv #x30 (apply #'concatenate-octets children)))

(defun ber-encode-set (&rest children)
  (ber-encode-tlv #x31 (apply #'concatenate-octets children)))

(defun ber-encode-context (number content &key constructed)
  (ber-encode-tlv (logior #x80 (if constructed #x20 0) number)
                  content))

(defun ber-encode-application (number content &key (constructed t))
  (ber-encode-tlv (logior #x40 (if constructed #x20 0) number)
                  content))

(defun encode-ldap-message (message-id protocol-op)
  (ber-encode-sequence (ber-encode-integer message-id) protocol-op))

(defun encode-ldap-bind-request (&key (message-id 1) (version 3) name password)
  "LDAPMessage + BindRequest (APPLICATION 0), simple authentication [0]."
  (encode-ldap-message
   message-id
   (ber-encode-application
    0
    (concatenate-octets
     (ber-encode-integer version)
     (ber-encode-octet-string (or name ""))
     (ber-encode-context 0 (string-to-utf8 (or password "")))))))

(defun encode-ldap-unbind-request (&key (message-id 1))
  "LDAPMessage + UnbindRequest (APPLICATION 2 NULL)."
  (encode-ldap-message
   message-id
   (ber-encode-application 2 #() :constructed nil)))

(defun %scope-enum (scope)
  (ecase scope
    ((:base :base-object) 0)
    ((:one :single-level :onelevel) 1)
    ((:sub :whole-subtree :subtree) 2)))

(defun %deref-enum (deref)
  (ecase deref
    ((:never :never-deref-aliases nil) 0)
    ((:searching :deref-in-searching) 1)
    ((:finding :deref-finding-base-obj) 2)
    ((:always :deref-always) 3)))

(defun encode-ldap-search-request (&key (message-id 1)
                                       (base "")
                                       (scope :sub)
                                       (deref :never)
                                       (size-limit 0)
                                       (time-limit 0)
                                       types-only
                                       filter
                                       attributes)
  "LDAPMessage + SearchRequest (APPLICATION 3)."
  (let* ((filter-obj (compile-ldap-filter
                      (or filter '(* "objectClass"))))
         (attr-seq (apply #'ber-encode-sequence
                          (mapcar #'ber-encode-octet-string
                                  (mapcar #'string (or attributes nil))))))
    (encode-ldap-message
     message-id
     (ber-encode-application
      3
      (concatenate-octets
       (ber-encode-octet-string base)
       (ber-encode-enumerated (%scope-enum scope))
       (ber-encode-enumerated (%deref-enum deref))
       (ber-encode-integer size-limit)
       (ber-encode-integer time-limit)
       (ber-encode-boolean types-only)
       (encode-ldap-filter filter-obj)
       attr-seq)))))
