(in-package #:ldap-protocol)

;;; RFC 4515 filter strings + RFC 4511 Filter CHOICE.

(defclass ldap-filter () ())

(defun ldap-filter-p (x)
  (typep x 'ldap-filter))

(defclass ldap-filter-and (ldap-filter)
  ((filters :initarg :filters :reader ldap-filter-filters)))

(defclass ldap-filter-or (ldap-filter)
  ((filters :initarg :filters :reader ldap-filter-filters)))

(defclass ldap-filter-not (ldap-filter)
  ((filter :initarg :filter :reader ldap-filter-child)))

(defclass ldap-filter-present (ldap-filter)
  ((attribute :initarg :attribute :reader ldap-filter-attribute)))

(defclass ldap-filter-equality (ldap-filter)
  ((attribute :initarg :attribute :reader ldap-filter-attribute)
   (value :initarg :value :reader ldap-filter-value)))

(defclass ldap-filter-approx (ldap-filter)
  ((attribute :initarg :attribute :reader ldap-filter-attribute)
   (value :initarg :value :reader ldap-filter-value)))

(defclass ldap-filter-ge (ldap-filter)
  ((attribute :initarg :attribute :reader ldap-filter-attribute)
   (value :initarg :value :reader ldap-filter-value)))

(defclass ldap-filter-le (ldap-filter)
  ((attribute :initarg :attribute :reader ldap-filter-attribute)
   (value :initarg :value :reader ldap-filter-value)))

(defclass ldap-filter-substring (ldap-filter)
  ((attribute :initarg :attribute :reader ldap-filter-attribute)
   (value :initarg :value :reader ldap-filter-value)))

(defun %stringify (x)
  (etypecase x
    (string x)
    (character (string x))
    (symbol (string x))
    (number (princ-to-string x))))

(defun %sym-name= (op name)
  (and (symbolp op) (string= (symbol-name op) name)))

(defun %op-name (op)
  (cond
    ((or (%sym-name= op "&") (eq op :and) (eq op 'and)) :and)
    ((or (%sym-name= op "|") (eq op :or) (eq op 'or)) :or)
    ((or (%sym-name= op "!") (eq op :not) (eq op 'not)) :not)
    ((or (%sym-name= op "=") (eq op :eq) (eq op :equal)) :eq)
    ((or (%sym-name= op ">=") (eq op :ge)) :ge)
    ((or (%sym-name= op "<=") (eq op :le)) :le)
    ((or (%sym-name= op "~=") (eq op :approx)) :approx)
    ((or (%sym-name= op "*") (eq op :present)) :present)
    (t nil)))

(defun %present-or-substring (attr value)
  (let ((attr (%stringify attr))
        (value (%stringify value)))
    (cond
      ((string= value "*")
       (make-instance 'ldap-filter-present :attribute attr))
      ((find #\* value)
       (make-instance 'ldap-filter-substring :attribute attr :value value))
      (t
       (make-instance 'ldap-filter-equality :attribute attr :value value)))))

(defun compile-ldap-filter (sexp)
  "Compile a sexp DSL filter into an LDAP-FILTER object.

   (& (= \"objectClass\" \"person\") (~= \"cn\" x))
   Operators: & | !  =  >=  <=  ~=  *   (also :and :or :not :eq :ge :le :approx :present)."
  (cond
    ((ldap-filter-p sexp) sexp)
    ((or (null sexp) (eq sexp t) (eq sexp :present))
     (make-instance 'ldap-filter-present :attribute "objectClass"))
    ((not (consp sexp))
     (error 'ldap-filter-error
            :message (format nil "filter sexp must be a list, got ~S" sexp)))
    (t
     (let ((kind (%op-name (first sexp))))
       (unless kind
         (error 'ldap-filter-error
                :message (format nil "unknown filter operator ~S" (first sexp))))
       (ecase kind
         (:and
          (make-instance 'ldap-filter-and
                         :filters (mapcar #'compile-ldap-filter (rest sexp))))
         (:or
          (make-instance 'ldap-filter-or
                         :filters (mapcar #'compile-ldap-filter (rest sexp))))
         (:not
          (unless (= (length sexp) 2)
            (error 'ldap-filter-error :message "(! filter) takes one child"))
          (make-instance 'ldap-filter-not
                         :filter (compile-ldap-filter (second sexp))))
         (:present
          (make-instance 'ldap-filter-present
                         :attribute (%stringify (second sexp))))
         (:eq
          (%present-or-substring (second sexp) (third sexp)))
         (:ge
          (make-instance 'ldap-filter-ge
                         :attribute (%stringify (second sexp))
                         :value (%stringify (third sexp))))
         (:le
          (make-instance 'ldap-filter-le
                         :attribute (%stringify (second sexp))
                         :value (%stringify (third sexp))))
         (:approx
          (make-instance 'ldap-filter-approx
                         :attribute (%stringify (second sexp))
                         :value (%stringify (third sexp)))))))))

(defun %escape-assertion (value)
  "RFC 4515 §3 — escape NUL * ( ) \\ and non-ASCII as \\XX."
  (with-output-to-string (o)
    (loop for c across value
          for code = (char-code c)
          do (cond
               ((or (char= c #\Nul) (char= c #\*) (char= c #\()
                    (char= c #\)) (char= c #\\)
                    (< code #x20) (> code #x7E))
                (format o "\\~2,'0x" code))
               (t (write-char c o))))))

(defun %escape-substring (value)
  "Escape assertion pieces; leave wildcard asterisks."
  (with-output-to-string (o)
    (let ((start 0)
          (len (length value)))
      (loop for i from 0 to len
            do (when (or (= i len) (char= (char value i) #\*))
                 (write-string (%escape-assertion (subseq value start i)) o)
                 (when (< i len) (write-char #\* o))
                 (setf start (1+ i)))))))

(defgeneric ldap-filter-string (filter)
  (:documentation "RFC 4515 string representation of FILTER."))

(defmethod ldap-filter-string ((filter ldap-filter-and))
  (format nil "(&~{~A~})" (mapcar #'ldap-filter-string (ldap-filter-filters filter))))

(defmethod ldap-filter-string ((filter ldap-filter-or))
  (format nil "(|~{~A~})" (mapcar #'ldap-filter-string (ldap-filter-filters filter))))

(defmethod ldap-filter-string ((filter ldap-filter-not))
  (format nil "(!~A)" (ldap-filter-string (ldap-filter-child filter))))

(defmethod ldap-filter-string ((filter ldap-filter-present))
  (format nil "(~A=*)" (ldap-filter-attribute filter)))

(defmethod ldap-filter-string ((filter ldap-filter-equality))
  (format nil "(~A=~A)"
          (ldap-filter-attribute filter)
          (%escape-assertion (ldap-filter-value filter))))

(defmethod ldap-filter-string ((filter ldap-filter-approx))
  (format nil "(~A~A~A)"
          (ldap-filter-attribute filter)
          "~="
          (%escape-assertion (ldap-filter-value filter))))

(defmethod ldap-filter-string ((filter ldap-filter-ge))
  (format nil "(~A>=~A)"
          (ldap-filter-attribute filter)
          (%escape-assertion (ldap-filter-value filter))))

(defmethod ldap-filter-string ((filter ldap-filter-le))
  (format nil "(~A<=~A)"
          (ldap-filter-attribute filter)
          (%escape-assertion (ldap-filter-value filter))))

(defmethod ldap-filter-string ((filter ldap-filter-substring))
  (format nil "(~A=~A)"
          (ldap-filter-attribute filter)
          (%escape-substring (ldap-filter-value filter))))

(defmethod ldap-filter-string ((filter list))
  (ldap-filter-string (compile-ldap-filter filter)))

(defun %ava (attr value)
  (concatenate-octets
   (ber-encode-octet-string attr)
   (ber-encode-octet-string value)))

(defun %substring-parts (pattern)
  (let* ((parts (uiop:split-string pattern :separator '(#\*)))
         (len (length pattern))
         (star-start (and (plusp len) (char= (char pattern 0) #\*)))
         (star-end (and (plusp len) (char= (char pattern (1- len)) #\*))))
    (values parts star-start star-end)))

(defun encode-ldap-filter (filter)
  "BER Filter CHOICE (RFC 4511 §4.5.1)."
  (let ((filter (compile-ldap-filter filter)))
    (etypecase filter
      (ldap-filter-and
       (ber-encode-context
        0 (apply #'concatenate-octets
                 (mapcar #'encode-ldap-filter (ldap-filter-filters filter)))
        :constructed t))
      (ldap-filter-or
       (ber-encode-context
        1 (apply #'concatenate-octets
                 (mapcar #'encode-ldap-filter (ldap-filter-filters filter)))
        :constructed t))
      (ldap-filter-not
       (ber-encode-context
        2 (encode-ldap-filter (ldap-filter-child filter))
        :constructed t))
      (ldap-filter-equality
       (ber-encode-context
        3 (%ava (ldap-filter-attribute filter) (ldap-filter-value filter))
        :constructed t))
      (ldap-filter-substring
       (multiple-value-bind (parts star-start star-end)
           (%substring-parts (ldap-filter-value filter))
         (let ((chunks nil)
               (n (length parts)))
           (loop for i from 0 below n
                 for part in parts
                 do (when (plusp (length part))
                      (let ((tag (cond
                                   ((and (zerop i) (not star-start)) 0)
                                   ((and (= i (1- n)) (not star-end)) 2)
                                   (t 1))))
                        (push (ber-encode-context tag (string-to-utf8 part))
                              chunks))))
           (ber-encode-context
            4
            (concatenate-octets
             (ber-encode-octet-string (ldap-filter-attribute filter))
             (apply #'ber-encode-sequence (nreverse chunks)))
            :constructed t))))
      (ldap-filter-ge
       (ber-encode-context
        5 (%ava (ldap-filter-attribute filter) (ldap-filter-value filter))
        :constructed t))
      (ldap-filter-le
       (ber-encode-context
        6 (%ava (ldap-filter-attribute filter) (ldap-filter-value filter))
        :constructed t))
      (ldap-filter-present
       (ber-encode-context
        7 (string-to-utf8 (ldap-filter-attribute filter))))
      (ldap-filter-approx
       (ber-encode-context
        8 (%ava (ldap-filter-attribute filter) (ldap-filter-value filter))
        :constructed t)))))
