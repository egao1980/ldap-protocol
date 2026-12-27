(defsystem "ldap-protocol"
  :version "0.3.0"
  :description "CLOS LDAP protocol for cl-stack (RFC 4511/4515, stack-ldap)"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("encoding-protocol")
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "conditions")
               (:file "ber")
               (:file "filter")
               (:file "protocol")
               (:file "mock"))
  :in-order-to ((test-op (test-op "ldap-protocol/tests"))))

(defsystem "ldap-protocol/tests"
  :depends-on ("ldap-protocol" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "filter-test")
               (:file "escape-test")
               (:file "ber-test")
               (:file "request-test")
               (:file "wire-test")
               (:file "mock-test")
               (:file "restarts-test"))
  :perform (test-op (o c)
                    (unless (symbol-call :rove :run c)
                      (error "tests failed for ~A" (component-name c)))))
