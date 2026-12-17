(in-package #:ldap-protocol)

(defclass ldap-connection ()
  ((host :initarg :host :accessor ldap-connection-host :initform "localhost")
   (port :initarg :port :accessor ldap-connection-port :initform 389)
   (ssl-p :initarg :ssl-p :accessor ldap-connection-ssl-p :initform nil)
   (starttls-p :initarg :starttls-p :accessor ldap-connection-starttls-p :initform nil)
   (bound-dn :initarg :bound-dn :accessor ldap-connection-bound-dn :initform nil)
   (stream :initarg :stream :accessor ldap-connection-stream :initform nil
           :documentation "Binary stream or LDAP-BYTE-PIPE for tests.")
   (socket :initarg :socket :accessor ldap-connection-socket :initform nil
           :documentation "Reserved for usocket.")
   (ssl-stream :initarg :ssl-stream :accessor ldap-connection-ssl-stream :initform nil
               :documentation "Reserved for cl-stack-ssl (LDAPS / StartTLS).")
   (timeout :initarg :timeout :accessor ldap-connection-timeout :initform 30)
   (message-id :initarg :message-id :accessor ldap-connection-message-id :initform 0)))

(defun ldap-connection-p (x)
  (typep x 'ldap-connection))

(defun make-ldap-connection (&key (host "localhost") port ssl-p starttls-p
                               stream socket bound-dn (timeout 30))
  (make-instance 'ldap-connection
                 :host host
                 :port (or port (if ssl-p 636 389))
                 :ssl-p ssl-p
                 :starttls-p starttls-p
                 :stream stream
                 :socket socket
                 :bound-dn bound-dn
                 :timeout timeout))

(defclass ldap-byte-pipe ()
  ((input :initarg :input :accessor ldap-byte-pipe-input
          :initform (make-octets 0))
   (output :initarg :output :accessor ldap-byte-pipe-output
           :initform (make-array 0 :element-type 'octet
                                 :adjustable t :fill-pointer 0))
   (in-pos :initform 0 :accessor ldap-byte-pipe-in-pos))
  (:documentation "In-memory octet pipe for tests (inject as :STREAM)."))

(defun ldap-byte-pipe-p (x)
  (typep x 'ldap-byte-pipe))

(defun make-ldap-byte-pipe (&optional initial-input)
  (make-instance 'ldap-byte-pipe
                 :input (if initial-input
                            (coerce initial-input 'octet-vector)
                            (make-octets 0))))

(defclass ldap-entry ()
  ((dn :initarg :dn :accessor ldap-entry-dn)
   (attributes :initarg :attributes :accessor ldap-entry-attributes :initform nil)))

(defun ldap-entry-p (x)
  (typep x 'ldap-entry))

(defun make-ldap-entry (dn &optional attributes)
  (make-instance 'ldap-entry :dn dn :attributes attributes))

(defun ldap-next-message-id (connection)
  (incf (ldap-connection-message-id connection)))

(defun ldap-write-octets (connection octets)
  (let ((s (ldap-connection-stream connection)))
    (cond
      ((null s)
       (error 'ldap-unavailable
              :message "ldap-connection has no stream — use mock-ldap-directory or inject :stream"))
      ((ldap-byte-pipe-p s)
       (let ((out (ldap-byte-pipe-output s)))
         (loop for b across octets do (vector-push-extend b out)))
       octets)
      ((streamp s)
       (write-sequence octets s)
       (force-output s)
       octets)
      (t
       (error 'ldap-unavailable
              :message (format nil "unsupported ldap stream ~S" (type-of s)))))))

(defun %ensure-stream (connection)
  (unless (ldap-connection-stream connection)
    (error 'ldap-unavailable
           :message "ldap-connection has no stream — use mock-ldap-directory or inject :stream")))

(defun %interactive-credentials ()
  (format *query-io* "Bind DN: ")
  (force-output *query-io*)
  (let ((dn (read-line *query-io*)))
    (format *query-io* "Password: ")
    (force-output *query-io*)
    (list dn (read-line *query-io*))))

(defun call-with-bind-restarts (dn password thunk)
  "RETRY-BIND / REBIND-CREDENTIALS / USE-VALUE around a bind attempt."
  (let ((dn dn)
        (password password))
    (tagbody
     :retry
       (return-from call-with-bind-restarts
         (restart-case (funcall thunk dn password)
           (retry-bind ()
             :report "Retry the LDAP bind"
             (go :retry))
           (rebind-credentials (new-dn new-password)
             :report "Supply new bind DN and password"
             :interactive (lambda () (%interactive-credentials))
             (setf dn new-dn password new-password)
             (go :retry))
           (use-value (creds)
             :report "Use a (dn password) list as new credentials"
             :interactive (lambda () (%interactive-credentials))
             (setf dn (if (consp creds) (first creds) creds)
                   password (if (consp creds) (second creds) nil))
             (go :retry)))))))

(defun %refuse-unauthenticated-bind (dn password allow-unauthenticated)
  "RFC 4513 §5.1.2: a DN with an empty password is an unauthenticated bind."
  (when (and (plusp (length (or dn "")))
             (zerop (length (or password "")))
             (not allow-unauthenticated))
    (error 'ldap-unwilling-to-perform
           :message "unauthenticated bind refused (DN with an empty password); pass :allow-unauthenticated t to allow it")))

(defgeneric ldap-bind (connection &key dn password allow-unauthenticated)
  (:documentation "Simple bind. SASL is deferred. Signals LDAP-INVALID-CREDENTIALS etc.
BOUND-DN is cleared first and set only after a successful bind.
A non-empty DN with an empty password (an unauthenticated bind, RFC 4513
§5.1.2) signals LDAP-UNWILLING-TO-PERFORM unless ALLOW-UNAUTHENTICATED.
On a wire connection responses are not decoded yet, so this signals
LDAP-UNWILLING-TO-PERFORM and sends nothing."))

(defgeneric ldap-search (connection &key base scope deref filter attributes
                                      types-only size-limit time-limit)
  (:documentation "Search. SCOPE is :BASE :ONE :SUB. FILTER is a sexp or LDAP-FILTER.
On a wire connection results are not decoded yet, so this signals
LDAP-UNWILLING-TO-PERFORM and sends nothing."))

(defgeneric ldap-compare (connection dn attribute value &key)
  (:documentation "Compare ATTRIBUTE=VALUE at DN. Returns T or NIL."))

(defgeneric ldap-add (connection dn attributes &key)
  (:documentation "Add DN with ATTRIBUTES (alist of name → value list)."))

(defgeneric ldap-modify (connection dn modifications &key)
  (:documentation "MODIFICATIONS are (:ADD attr values) (:DELETE attr [values]) (:REPLACE attr values)."))

(defgeneric ldap-delete (connection dn &key)
  (:documentation "Delete DN."))

(defgeneric ldap-unbind (connection &key)
  (:documentation "Unbind and clear BOUND-DN."))

(defmethod ldap-bind ((connection ldap-connection) &key dn password allow-unauthenticated)
  (%ensure-stream connection)
  (call-with-bind-restarts
   (or dn "") (or password "")
   (lambda (dn password)
     (setf (ldap-connection-bound-dn connection) nil)
     (%refuse-unauthenticated-bind dn password allow-unauthenticated)
     (error 'ldap-unwilling-to-perform
            :message "wire bind cannot be confirmed: BindResponse decoding is not implemented; nothing was sent — use mock-ldap-directory"))))

(defmethod ldap-search ((connection ldap-connection) &key base scope deref filter
                                                       attributes types-only
                                                       size-limit time-limit)
  (declare (ignore base scope deref filter attributes types-only size-limit time-limit))
  (%ensure-stream connection)
  (error 'ldap-unwilling-to-perform
         :message "wire search cannot return entries: SearchResult decoding is not implemented; nothing was sent — use mock-ldap-directory"))

(defmethod ldap-compare ((connection ldap-connection) dn attribute value &key)
  (declare (ignore dn attribute value))
  (%ensure-stream connection)
  (error 'ldap-unwilling-to-perform
         :message "wire CompareRequest encoding is not in wave-1 — use mock-ldap-directory"))

(defmethod ldap-add ((connection ldap-connection) dn attributes &key)
  (declare (ignore dn attributes))
  (%ensure-stream connection)
  (error 'ldap-unwilling-to-perform
         :message "wire AddRequest encoding is not in wave-1 — use mock-ldap-directory"))

(defmethod ldap-modify ((connection ldap-connection) dn modifications &key)
  (declare (ignore dn modifications))
  (%ensure-stream connection)
  (error 'ldap-unwilling-to-perform
         :message "wire ModifyRequest encoding is not in wave-1 — use mock-ldap-directory"))

(defmethod ldap-delete ((connection ldap-connection) dn &key)
  (declare (ignore dn))
  (%ensure-stream connection)
  (error 'ldap-unwilling-to-perform
         :message "wire DelRequest encoding is not in wave-1 — use mock-ldap-directory"))

(defmethod ldap-unbind ((connection ldap-connection) &key)
  (when (ldap-connection-stream connection)
    (ldap-write-octets
     connection
     (encode-ldap-unbind-request
      :message-id (ldap-next-message-id connection))))
  (setf (ldap-connection-bound-dn connection) nil)
  connection)
