(defpackage #:ldap-protocol/tests
  (:use #:cl #:rove #:ldap-protocol))

(in-package #:ldap-protocol/tests)

(defun %hex (octets)
  (format nil "~{~2,'0X~}" (coerce octets 'list)))
