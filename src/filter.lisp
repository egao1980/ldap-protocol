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
   (initial :initarg :initial :initform nil :reader ldap-filter-initial)
   (any :initarg :any :initform nil :reader ldap-filter-any)
   (final :initarg :final :initform nil :reader ldap-filter-final)))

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
    ((eq op :substring) :substring)
    (t nil)))

(defun %filter-error (control &rest args)
  (error 'ldap-filter-error :message (apply #'format nil control args)))

(defun %ascii-alpha-p (c)
  (or (char<= #\a c #\z) (char<= #\A c #\Z)))

(defun %ascii-digit-p (c)
  (char<= #\0 c #\9))

(defun %keychar-p (c)
  (or (%ascii-alpha-p c) (%ascii-digit-p c) (char= c #\-)))

(defun %descr-p (s)
  "RFC 4512 descr: ALPHA *(ALPHA / DIGIT / HYPHEN)."
  (and (plusp (length s))
       (%ascii-alpha-p (char s 0))
       (every #'%keychar-p s)))

(defun %numericoid-p (s)
  "RFC 4512 numericoid: number 1*(DOT number), no leading zeros."
  (let ((parts (uiop:split-string s :separator ".")))
    (and (> (length parts) 1)
         (every (lambda (p)
                  (and (plusp (length p))
                       (every #'%ascii-digit-p p)
                       (or (= 1 (length p)) (char/= #\0 (char p 0)))))
                parts))))

(defun %attribute-description-p (s)
  "RFC 4512 attributedescription: (descr / numericoid) *(SEMI 1*keychar)."
  (let ((parts (uiop:split-string s :separator ";")))
    (and (or (%descr-p (first parts)) (%numericoid-p (first parts)))
         (every (lambda (o) (and (plusp (length o)) (every #'%keychar-p o)))
                (rest parts)))))

(defun %filter-attribute (x)
  (let ((s (typecase x
             (string x)
             ((and symbol (not null)) (string x))
             (t (%filter-error "filter attribute must be a string or symbol, got ~S"
                               (type-of x))))))
    (unless (%attribute-description-p s)
      (%filter-error "invalid attribute description ~S" s))
    s))

(defun %filter-value (x)
  "A filter assertion value: a string, an integer or an octet vector."
  (typecase x
    (string x)
    (integer (princ-to-string x))
    ((vector (unsigned-byte 8)) (coerce x 'octet-vector))
    (t (%filter-error "filter value must be a string, integer or octet vector, got ~S"
                      (type-of x)))))

(defun %value-octets (value)
  (if (stringp value) (string-to-utf8 value) value))

(defun escape-ldap-filter-value (value)
  "RFC 4515 §3 escaped form of VALUE (string, integer or octet vector).
Strings are taken as UTF-8. Every octet that is NUL, a control character,
* ( ) \\ or outside ASCII is written as \\xx, so the result is always a
literal match when placed in a filter string."
  (with-output-to-string (o)
    (loop for b across (%value-octets (%filter-value value))
          do (if (or (< b #x20) (> b #x7E) (member b '(#x2A #x28 #x29 #x5C)))
                 (format o "\\~(~2,'0x~)" b)
                 (write-char (code-char b) o)))))

(defun %ava-filter (class sexp)
  (unless (and (listp (cdr sexp)) (= (length sexp) 3))
    (%filter-error "(~A attribute value) takes two arguments" (first sexp)))
  (make-instance class
                 :attribute (%filter-attribute (second sexp))
                 :value (%filter-value (third sexp))))

(defun %substring-filter (sexp)
  (let ((plist (cddr sexp)))
    (unless (and (consp (cdr sexp))
                 (evenp (length plist))
                 (loop for k in plist by #'cddr
                       always (member k '(:initial :any :final))))
      (%filter-error "(:substring attribute &key initial any final), got ~S" sexp))
    (flet ((part (x)
             (let ((v (%filter-value x)))
               (when (zerop (length v))
                 (%filter-error "empty substring part in ~S" sexp))
               v)))
      (let* ((initial (getf plist :initial))
             (any (getf plist :any))
             (final (getf plist :final))
             (initial (and initial (part initial)))
             (any (mapcar #'part (if (listp any) any (list any))))
             (final (and final (part final))))
        (unless (or initial any final)
          (%filter-error "substring filter needs :initial, :any or :final"))
        (make-instance 'ldap-filter-substring
                       :attribute (%filter-attribute (second sexp))
                       :initial initial :any any :final final)))))

(defun compile-ldap-filter (sexp)
  "Compile a sexp DSL filter into an LDAP-FILTER object.

   (& (= \"objectClass\" \"person\") (~= \"cn\" x))
   Operators: & | !  =  >=  <=  ~=  *   (also :and :or :not :eq :ge :le :approx :present).
   (= attr value) is always an equality match: * in VALUE is literal.
   Substrings: (:substring attr :initial \"a\" :any (\"b\" \"c\") :final \"d\").
   Values are strings, integers or octet vectors; attributes are RFC 4512
   attribute descriptions. Anything else signals LDAP-FILTER-ERROR."
  (cond
    ((ldap-filter-p sexp) sexp)
    ((or (null sexp) (eq sexp t) (eq sexp :present))
     (make-instance 'ldap-filter-present :attribute "objectClass"))
    ((not (consp sexp))
     (%filter-error "filter sexp must be a list, got ~S" sexp))
    (t
     (let ((kind (%op-name (first sexp))))
       (unless kind
         (%filter-error "unknown filter operator ~S" (first sexp)))
       (ecase kind
         (:and
          (make-instance 'ldap-filter-and
                         :filters (mapcar #'compile-ldap-filter (rest sexp))))
         (:or
          (make-instance 'ldap-filter-or
                         :filters (mapcar #'compile-ldap-filter (rest sexp))))
         (:not
          (unless (= (length sexp) 2)
            (%filter-error "(! filter) takes one child"))
          (make-instance 'ldap-filter-not
                         :filter (compile-ldap-filter (second sexp))))
         (:present
          (unless (= (length sexp) 2)
            (%filter-error "(* attribute) takes one argument"))
          (make-instance 'ldap-filter-present
                         :attribute (%filter-attribute (second sexp))))
         (:eq (%ava-filter 'ldap-filter-equality sexp))
         (:ge (%ava-filter 'ldap-filter-ge sexp))
         (:le (%ava-filter 'ldap-filter-le sexp))
         (:approx (%ava-filter 'ldap-filter-approx sexp))
         (:substring (%substring-filter sexp)))))))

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
          (escape-ldap-filter-value (ldap-filter-value filter))))

(defmethod ldap-filter-string ((filter ldap-filter-approx))
  (format nil "(~A~A~A)"
          (ldap-filter-attribute filter)
          "~="
          (escape-ldap-filter-value (ldap-filter-value filter))))

(defmethod ldap-filter-string ((filter ldap-filter-ge))
  (format nil "(~A>=~A)"
          (ldap-filter-attribute filter)
          (escape-ldap-filter-value (ldap-filter-value filter))))

(defmethod ldap-filter-string ((filter ldap-filter-le))
  (format nil "(~A<=~A)"
          (ldap-filter-attribute filter)
          (escape-ldap-filter-value (ldap-filter-value filter))))

(defmethod ldap-filter-string ((filter ldap-filter-substring))
  (let ((initial (ldap-filter-initial filter))
        (final (ldap-filter-final filter)))
    (format nil "(~A=~@[~A~]*~{~A*~}~@[~A~])"
            (ldap-filter-attribute filter)
            (and initial (escape-ldap-filter-value initial))
            (mapcar #'escape-ldap-filter-value (ldap-filter-any filter))
            (and final (escape-ldap-filter-value final)))))

(defmethod ldap-filter-string ((filter list))
  (ldap-filter-string (compile-ldap-filter filter)))

(defun %ava (attr value)
  (concatenate-octets
   (ber-encode-octet-string attr)
   (ber-encode-octet-string (%value-octets value))))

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
       (let ((chunks
               (append
                (let ((initial (ldap-filter-initial filter)))
                  (and initial (list (ber-encode-context 0 (%value-octets initial)))))
                (mapcar (lambda (part) (ber-encode-context 1 (%value-octets part)))
                        (ldap-filter-any filter))
                (let ((final (ldap-filter-final filter)))
                  (and final (list (ber-encode-context 2 (%value-octets final))))))))
         (ber-encode-context
          4
          (concatenate-octets
           (ber-encode-octet-string (ldap-filter-attribute filter))
           (apply #'ber-encode-sequence chunks))
          :constructed t)))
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
