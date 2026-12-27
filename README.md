# ldap-protocol

Lispy **CLOS** LDAP client protocol for [cl-stack](https://github.com/egao1980/cl-stack) — RFC 4511 operations, RFC 4515 filter strings, ASN.1 BER codec.

| System | Role | Repo |
|--------|------|------|
| `ldap-protocol` (`stack-ldap`) | Protocol + BER + in-memory `mock-ldap-directory` | this repo |

Wave-1 is encode + mock directory. Responses are not decoded yet, so `ldap-bind` and `ldap-search` on a wire connection signal `ldap-unwilling-to-perform` and send nothing; use `mock-ldap-directory`. Live usocket / `cl-stack-ssl` (LDAPS, StartTLS) slots are on `ldap-connection`; a dockerized OpenLDAP parity canary is later.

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
| Bind | `bound-dn` is set only after a successful bind. A DN with an empty password (unauthenticated bind, RFC 4513 §5.1.2) signals `ldap-unwilling-to-perform` unless `:allow-unauthenticated t` |
| GFs | `ldap-bind` (simple) `ldap-search` `ldap-compare` `ldap-add` `ldap-modify` `ldap-delete` `ldap-unbind` |
| Search | `:scope` `:base` `:one` `:sub`; `:deref` `:never` `:searching` `:finding` `:always` |
| Filters | sexp → `compile-ldap-filter` → `ldap-filter-string` (RFC 4515) |
| BER | `ber-encode-integer` / `ber-encode-octet-string` / `encode-ldap-bind-request` (internal TLV module; UTF-8 via `encoding-protocol`; not `asn1-protocol` yet) |
| Requests | `encode-ldap-bind-request` `encode-ldap-search-request` `encode-ldap-add-request` `encode-ldap-modify-request` `encode-ldap-delete-request` `encode-ldap-unbind-request` → octets of the whole LDAPMessage, for a caller that writes the stream and reads responses itself. `:attributes` as `ldap-add`, `:modifications` as `ldap-modify` |
| Mock | `mock-ldap-directory` — DN → attribute alist |

Filter operators: `&` `\|` `!` `=` `>=` `<=` `~=` `*` (also `:and` `:or` `:not` `:eq` `:ge` `:le` `:approx` `:present`), and `(:substring attr :initial … :any (…) :final …)`.

- `(= attr value)` is always an equality match: `*` in the value is literal, so outside input is safe there. Wildcards only come from `:substring` and `*`.
- Values: strings (UTF-8), integers or octet vectors. Attributes: RFC 4512 attribute descriptions (`cn`, `cn;lang-en`, `2.5.4.3`). Anything else signals `ldap-filter-error`.
- `escape-ldap-filter-value` gives the RFC 4515 escaped form (UTF-8 octets, `\xx`) for callers who build filter strings by hand.
- Filter strings and BER are checked against JNDI (`tests/fixtures/FilterVectors.java`) and ldap3 (`tests/fixtures/check_ldap3.py`); add, modify and delete requests against ldap3 (`tests/fixtures/requests_ldap3.py`).

```lisp
(stack-ldap:ldap-filter-string
 '(& (= "objectClass" "person") (~= "cn" "x")))
;; => "(&(objectClass=person)(cn~=x))"
```

Conditions are keyed by RFC 4511 result codes (`ldap-invalid-credentials`, `ldap-no-such-object`, …) with slot `result-code`. Bind establishes `retry-bind`, `rebind-credentials`, and `use-value` (new dn/password).

## License

MIT — see [LICENSE](LICENSE).
