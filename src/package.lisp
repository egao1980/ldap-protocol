(defpackage #:ldap-protocol
  (:use #:cl)
  (:nicknames #:stack-ldap)
  (:export
   ;; conditions
   #:ldap-error
   #:ldap-error-result-code
   #:ldap-error-message
   #:ldap-error-matched-dn
   #:ldap-error-diagnostic
   #:ldap-operations-error
   #:ldap-protocol-error
   #:ldap-auth-method-not-supported
   #:ldap-no-such-attribute
   #:ldap-no-such-object
   #:ldap-invalid-dn-syntax
   #:ldap-invalid-credentials
   #:ldap-insufficient-access
   #:ldap-busy
   #:ldap-unavailable
   #:ldap-unwilling-to-perform
   #:ldap-entry-already-exists
   #:ldap-filter-error
   #:signal-ldap-error
   #:ldap-result-code-name
   #:ldap-result-code
   #:retry-bind
   #:rebind-credentials

   ;; connection
   #:ldap-connection
   #:ldap-connection-p
   #:make-ldap-connection
   #:ldap-connection-host
   #:ldap-connection-port
   #:ldap-connection-ssl-p
   #:ldap-connection-starttls-p
   #:ldap-connection-bound-dn
   #:ldap-connection-stream
   #:ldap-connection-socket
   #:ldap-connection-ssl-stream
   #:ldap-connection-timeout
   #:ldap-byte-pipe
   #:ldap-byte-pipe-p
   #:make-ldap-byte-pipe
   #:ldap-byte-pipe-output
   #:ldap-byte-pipe-input

   ;; GFs
   #:ldap-bind
   #:ldap-search
   #:ldap-compare
   #:ldap-add
   #:ldap-modify
   #:ldap-delete
   #:ldap-unbind

   ;; entries
   #:ldap-entry
   #:ldap-entry-p
   #:make-ldap-entry
   #:ldap-entry-dn
   #:ldap-entry-attributes

   ;; filters
   #:ldap-filter
   #:ldap-filter-p
   #:compile-ldap-filter
   #:ldap-filter-string
   #:encode-ldap-filter
   #:escape-ldap-filter-value

   ;; BER / PDUs (internal codec, exported for tests)
   #:ber-encode-integer
   #:ber-encode-octet-string
   #:ber-encode-boolean
   #:ber-encode-enumerated
   #:ber-encode-null
   #:ber-encode-sequence
   #:ber-encode-set
   #:encode-ldap-bind-request
   #:encode-ldap-search-request
   #:encode-ldap-add-request
   #:encode-ldap-modify-request
   #:encode-ldap-delete-request
   #:encode-ldap-unbind-request

   ;; mock
   #:mock-ldap-directory
   #:mock-ldap-directory-p
   #:make-mock-ldap-directory
   #:mock-ldap-entries))

(in-package #:ldap-protocol)
