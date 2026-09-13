# ldap-protocol

Lispy **CLOS** LDAP client protocol for [cl-stack](https://github.com/egao1980/cl-stack) — RFC 4511 operations, RFC 4515 filter strings, ASN.1 BER codec.

| System | Role | Repo |
|--------|------|------|
| `ldap-protocol` (`stack-ldap`) | Protocol + BER + in-memory `mock-ldap-directory` | this repo |

Wave-1 is encode + mock directory. Live usocket / `cl-stack-ssl` (LDAPS, StartTLS) slots are on `ldap-connection`; a dockerized OpenLDAP parity canary is later.

```lisp
(asdf:load-system "ldap-protocol")

(let ((dir (stack-ldap:make-mock-ldap-directory
            :entries (list (cons "cn=alice,dc=ex"
                                 '(("objectClass" "person")
                                   ("cn" "alice")
                                   ("userPassword" "s3cret")))))))
  (stack-ldap:ldap-bind dir :dn "cn=alice,dc=ex" :password "s3cret")
  (stack-ldap:ldap-search dir :base "dc=ex" :scope :sub
                          :filter '(& (= "objectClass" "person")
                                      (~= "cn" "ali"))))
```

## API

| Piece | Notes |
|-------|--------|
| `ldap-connection` | `host` `port` `ssl-p` `starttls-p` `bound-dn`; optional `:stream` (binary or `ldap-byte-pipe`) |
| GFs | `ldap-bind` (simple) `ldap-search` `ldap-compare` `ldap-add` `ldap-modify` `ldap-delete` `ldap-unbind` |
| Search | `:scope` `:base` `:one` `:sub`; `:deref` `:never` `:searching` `:finding` `:always` |
| Filters | sexp → `compile-ldap-filter` → `ldap-filter-string` (RFC 4515) |
| BER | `ber-encode-integer` / `ber-encode-octet-string` / `encode-ldap-bind-request` (internal TLV module; UTF-8 via `encoding-protocol`; not `asn1-protocol` yet) |
| Mock | `mock-ldap-directory` — DN → attribute alist |

Filter operators: `&` `\|` `!` `=` `>=` `<=` `~=` `*` (also `:and` `:or` `:not` `:eq` `:ge` `:le` `:approx` `:present`).

```lisp
(stack-ldap:ldap-filter-string
 '(& (= "objectClass" "person") (~= "cn" "x")))
;; => "(&(objectClass=person)(cn~=x))"
```

Conditions are keyed by RFC 4511 result codes (`ldap-invalid-credentials`, `ldap-no-such-object`, …) with slot `result-code`. Bind establishes `retry-bind`, `rebind-credentials`, and `use-value` (new dn/password).

## License

MIT — see [LICENSE](LICENSE).
