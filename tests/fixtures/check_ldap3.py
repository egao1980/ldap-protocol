"""Second reference: ldap3 parses each filter string in filter-vectors.sexp
and encodes it to BER; compare with the JNDI hex.
Run: uv run --with ldap3 python tests/fixtures/check_ldap3.py"""
import re
import sys
from pathlib import Path

from ldap3.operation.search import compile_filter, parse_filter
from pyasn1.codec.ber import encoder

rows = re.findall(r'^\("([^"]*)" "((?:[^"\\]|\\.)*)" "([0-9A-F]*)"\)$',
                  (Path(__file__).parent / "filter-vectors.sexp").read_text(), re.M)
agree = 0
for ident, lisp_str, hexed in rows:
    text = re.sub(r'\\(.)', r'\1', lisp_str)
    try:
        tree = parse_filter(text, None, auto_escape=False, auto_encode=False,
                            validator=None, check_names=False)
        got = encoder.encode(compile_filter(tree.elements[0])).hex().upper()
    except Exception as exc:  # report and go on
        got = f"error: {exc}"
    if got == hexed:
        agree += 1
    else:
        print(f"DIFF {ident}: ldap3 {got} jndi {hexed}")
print(f"{agree} of {len(rows)} agree")
sys.exit(0)
