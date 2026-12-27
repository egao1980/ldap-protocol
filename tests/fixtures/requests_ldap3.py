"""Reference request PDUs from ldap3 (pyasn1 BER) for request-vectors.sexp.
Run: uv run --with ldap3 python tests/fixtures/requests_ldap3.py > tests/fixtures/request-vectors.sexp"""
from ldap3 import MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE
from ldap3.operation.add import add_operation
from ldap3.operation.delete import delete_operation
from ldap3.operation.modify import modify_operation
from ldap3.protocol.rfc4511 import LDAPMessage, MessageID, ProtocolOp
from pyasn1.codec.ber import encoder


def pdu(message_id, name, request):
    message = LDAPMessage()
    message["messageID"] = MessageID(message_id)
    message["protocolOp"] = ProtocolOp().setComponentByName(name, request)
    return encoder.encode(message).hex().upper()


ALICE = "cn=alice,dc=example,dc=com"
rows = [
    ("add", pdu(2, "addRequest", add_operation(
        ALICE, {"objectClass": ["top", "person"], "cn": ["alice"], "sn": ["Ångström"]}, False))),
    ("add-octets", pdu(3, "addRequest", add_operation(
        ALICE, {"jpegPhoto;binary": [bytes([0, 255, 128])], "uidNumber": ["1000"]}, False))),
    ("add-long", pdu(300, "addRequest", add_operation(ALICE, {"description": ["x" * 300]}, False))),
    ("modify", pdu(4, "modifyRequest", modify_operation(
        ALICE,
        {"mail": [(MODIFY_ADD, ["a@example.com", "b@example.com"])],
         "telephoneNumber": [(MODIFY_DELETE, [])],
         "cn": [(MODIFY_DELETE, ["old"])],
         "sn": [(MODIFY_REPLACE, ["New"])],
         "title": [(MODIFY_REPLACE, [])]}, False))),
    ("delete", pdu(5, "delRequest", delete_operation("cn=Åke,dc=example,dc=com"))),
    ("delete-long", pdu(128, "delRequest", delete_operation("cn=" + "y" * 200))),
]
print(";;; ldap3 2.9.1: written by requests_ldap3.py")
print("(" + "\n ".join(f'("{name}" "{hexed}")' for name, hexed in rows) + ")")
