(in-package #:ldap-protocol)

(defclass mock-ldap-directory (ldap-connection)
  ((entries :initarg :entries :accessor mock-ldap-entries
            :initform (make-hash-table :test #'equal)))
  (:documentation "In-memory DN → attribute alist. Implements bind/search/add/modify/delete."))

(defun mock-ldap-directory-p (x)
  (typep x 'mock-ldap-directory))

(defun %dn-normalize (dn)
  (string-downcase (string-trim '(#\Space #\Tab) (or dn ""))))

(defun %normalize-attrs (attrs)
  (mapcar (lambda (pair)
            (let* ((name (string (car pair)))
                   (vals (cdr pair))
                   (vals (cond
                           ((null vals) nil)
                           ((listp vals) vals)
                           (t (list vals)))))
              (cons name (mapcar #'%stringify vals))))
          attrs))

(defun %attr-values (attrs name)
  (let ((name (string name)))
    (cdr (or (assoc name attrs :test #'string-equal)
             (assoc (string-downcase name) attrs :test #'string-equal)))))

(defun %set-attr (attrs name values)
  (let ((name (string name))
        (values (mapcar #'%stringify (if (listp values) values (list values)))))
    (cons (cons name values)
          (remove name attrs :key #'car :test #'string-equal))))

(defun %put-entry (dir dn attrs)
  (setf (gethash (%dn-normalize dn) (mock-ldap-entries dir))
        (cons dn (%normalize-attrs attrs))))

(defun %get-entry (dir dn)
  (gethash (%dn-normalize dn) (mock-ldap-entries dir)))

(defun make-mock-ldap-directory (&key entries host)
  (let ((dir (make-instance 'mock-ldap-directory
                            :host (or host "mock")
                            :port 0)))
    (dolist (e entries dir)
      (cond
        ((ldap-entry-p e)
         (%put-entry dir (ldap-entry-dn e) (ldap-entry-attributes e)))
        ((consp e)
         (%put-entry dir (car e) (cdr e)))
        (t (error 'ldap-error
                  :message (format nil "not an LDAP entry: ~S" e)))))))

(defun %dn-under-p (dn base)
  (let ((d (%dn-normalize dn))
        (b (%dn-normalize base)))
    (cond
      ((zerop (length b)) t)
      ((string= d b) t)
      ((and (> (length d) (length b))
            (string= d b :start1 (- (length d) (length b)))
            (char= (char d (- (length d) (length b) 1)) #\,))
       t)
      (t nil))))

(defun %dn-child-p (dn base)
  (let ((d (%dn-normalize dn))
        (b (%dn-normalize base)))
    (and (%dn-under-p d b)
         (not (string= d b))
         (let ((prefix (subseq d 0 (max 0 (- (length d) (length b) 1)))))
           (not (find #\, prefix))))))

(defun %in-scope-p (dn base scope)
  (ecase scope
    ((:base :base-object)
     (string= (%dn-normalize dn) (%dn-normalize base)))
    ((:one :single-level :onelevel)
     (%dn-child-p dn base))
    ((:sub :whole-subtree :subtree)
     (%dn-under-p dn base))))

(defun %mock-text (value)
  "Filter values may be octet vectors; the mock stores strings."
  (if (stringp value)
      value
      (encoding-protocol:decode value :encoding :utf-8)))

(defun %substring-match-p (value initial any final)
  "RFC 4511 SubstringFilter match, case-insensitive like the mock's equality."
  (let ((pos 0)
        (end (length value)))
    (when initial
      (unless (and (<= (length initial) end)
                   (string-equal initial value :end2 (length initial)))
        (return-from %substring-match-p nil))
      (setf pos (length initial)))
    (when final
      (unless (and (<= (+ pos (length final)) end)
                   (string-equal final value :start2 (- end (length final))))
        (return-from %substring-match-p nil))
      (setf end (- end (length final))))
    (dolist (m any t)
      (let ((found (search m value :start2 pos :end2 end :test #'char-equal)))
        (unless found
          (return-from %substring-match-p nil))
        (setf pos (+ found (length m)))))))

(defun %attr-match-p (attrs filter)
  (labels ((vals (name) (%attr-values attrs name))
           (any (name pred)
             (some pred (vals name)))
           (text (filter) (%mock-text (ldap-filter-value filter))))
    (etypecase filter
      (ldap-filter-and
       (every (lambda (f) (%attr-match-p attrs f)) (ldap-filter-filters filter)))
      (ldap-filter-or
       (some (lambda (f) (%attr-match-p attrs f)) (ldap-filter-filters filter)))
      (ldap-filter-not
       (not (%attr-match-p attrs (ldap-filter-child filter))))
      (ldap-filter-present
       (not (null (assoc (ldap-filter-attribute filter) attrs :test #'string-equal))))
      (ldap-filter-equality
       (any (ldap-filter-attribute filter)
            (lambda (v) (string-equal v (text filter)))))
      (ldap-filter-approx
       (any (ldap-filter-attribute filter)
            (lambda (v)
              (or (string-equal v (text filter))
                  (search (text filter) v :test #'char-equal)))))
      (ldap-filter-ge
       (any (ldap-filter-attribute filter)
            (lambda (v) (string>= v (text filter)))))
      (ldap-filter-le
       (any (ldap-filter-attribute filter)
            (lambda (v) (string<= v (text filter)))))
      (ldap-filter-substring
       (let ((initial (ldap-filter-initial filter))
             (any (ldap-filter-any filter))
             (final (ldap-filter-final filter)))
         (any (ldap-filter-attribute filter)
              (lambda (v)
                (%substring-match-p v
                                    (and initial (%mock-text initial))
                                    (mapcar #'%mock-text any)
                                    (and final (%mock-text final))))))))))

(defun %password-of (attrs)
  (first (%attr-values attrs "userPassword")))

(defmethod ldap-bind ((dir mock-ldap-directory) &key dn password allow-unauthenticated)
  (call-with-bind-restarts
   (or dn "") (or password "")
   (lambda (dn password)
     (setf (ldap-connection-bound-dn dir) nil)
     (%refuse-unauthenticated-bind dn password allow-unauthenticated)
     (cond
       ((or (zerop (length (or dn "")))
            (zerop (length (or password ""))))
        ;; anonymous, or an unauthenticated bind the caller allowed
        dir)
       (t
        (let ((entry (%get-entry dir dn)))
          (unless entry
            (error 'ldap-invalid-credentials
                   :message (format nil "no such bind DN ~S" dn)
                   :matched-dn dn))
          (let ((want (%password-of (cdr entry))))
            (unless (and want (string= want password))
              (error 'ldap-invalid-credentials
                     :message "simple bind failed"
                     :matched-dn dn))
            (setf (ldap-connection-bound-dn dir) (car entry))
            dir)))))))

(defmethod ldap-search ((dir mock-ldap-directory) &key (base "")
                                                    (scope :sub)
                                                    deref
                                                    filter
                                                    attributes
                                                    types-only
                                                    size-limit
                                                    time-limit)
  (declare (ignore deref types-only time-limit))
  (let ((filter (if filter
                    (compile-ldap-filter filter)
                    (make-instance 'ldap-filter-present :attribute "objectClass")))
        (base (or base ""))
        (hits nil))
    (unless (or (zerop (length (%dn-normalize base)))
                (%get-entry dir base)
                (eq scope :sub)
                (eq scope :whole-subtree)
                (eq scope :subtree))
      ;; missing base for :base / :one
      (when (member scope '(:base :base-object :one :single-level :onelevel))
        (unless (%get-entry dir base)
          (error 'ldap-no-such-object
                 :message (format nil "search base ~S does not exist" base)
                 :matched-dn base))))
    (when (and (member scope '(:base :base-object))
               (plusp (length (%dn-normalize base)))
               (not (%get-entry dir base)))
      (error 'ldap-no-such-object
             :message (format nil "search base ~S does not exist" base)
             :matched-dn base))
    (maphash
     (lambda (key packed)
       (declare (ignore key))
       (destructuring-bind (dn . attrs) packed
         (when (and (%in-scope-p dn base scope)
                    (%attr-match-p attrs filter))
           (let ((attrs (if attributes
                            (remove-if-not
                             (lambda (pair)
                               (member (car pair) attributes :test #'string-equal))
                             attrs)
                            attrs)))
             (push (make-ldap-entry dn attrs) hits)))))
     (mock-ldap-entries dir))
    (let ((hits (nreverse hits)))
      (if (and (integerp size-limit) (plusp size-limit))
          (subseq hits 0 (min size-limit (length hits)))
          hits))))

(defmethod ldap-compare ((dir mock-ldap-directory) dn attribute value &key)
  (let ((entry (%get-entry dir dn)))
    (unless entry
      (error 'ldap-no-such-object
             :message (format nil "no such object ~S" dn)
             :matched-dn dn))
    (let ((vals (%attr-values (cdr entry) attribute)))
      (and vals (member (%stringify value) vals :test #'string-equal) t))))

(defmethod ldap-add ((dir mock-ldap-directory) dn attributes &key)
  (when (%get-entry dir dn)
    (error 'ldap-entry-already-exists
           :message (format nil "entry exists: ~S" dn)
           :matched-dn dn))
  (%put-entry dir dn attributes)
  dir)

(defmethod ldap-modify ((dir mock-ldap-directory) dn modifications &key)
  (let ((entry (%get-entry dir dn)))
    (unless entry
      (error 'ldap-no-such-object
             :message (format nil "no such object ~S" dn)
             :matched-dn dn))
    (let ((attrs (copy-tree (cdr entry))))
      (dolist (mod modifications)
        (let* ((op (first mod))
               (name (string (second mod)))
               (values (cddr mod))
               (values (if (and (plusp (length values))
                                (listp (first values))
                                (not (stringp (first values))))
                           (first values)
                           values)))
          (setf attrs
                (ecase op
                  (:add
                   (let ((cur (%attr-values attrs name)))
                     (%set-attr attrs name (append cur (mapcar #'%stringify values)))))
                  (:delete
                   (if values
                       (%set-attr attrs name
                                  (remove-if (lambda (v)
                                               (member v values :test #'string-equal))
                                             (%attr-values attrs name)))
                       (remove name attrs :key #'car :test #'string-equal)))
                  (:replace
                   (%set-attr attrs name values))))))
      (setf (cdr entry) attrs)
      (%put-entry dir (car entry) attrs)
      dir)))

(defmethod ldap-delete ((dir mock-ldap-directory) dn &key)
  (unless (%get-entry dir dn)
    (error 'ldap-no-such-object
           :message (format nil "no such object ~S" dn)
           :matched-dn dn))
  (remhash (%dn-normalize dn) (mock-ldap-entries dir))
  dir)

(defmethod ldap-unbind ((dir mock-ldap-directory) &key)
  (setf (ldap-connection-bound-dn dir) nil)
  dir)
