# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import uuid

import pytest

from pypsexec._rpc import (
    BindAckPDU,
    BindNakPDU,
    BindNakReason,
    BindPDU,
    ContextElement,
    ContextResult,
    DataRepresentationFormat,
    FaultPDU,
    FaultStatus,
    FloatingPointRepresentation,
    IntegerCharacterRepresentation,
    PFlags,
    PType,
    RequestPDU,
    ResponsePDU,
    Result,
    ResultReason,
    SyntaxIdElement,
    parse_pdu,
)
from pypsexec.exceptions import (
    PDUException,
)

UUID_FF = uuid.UUID(bytes=b"\xff" * 16)
UUID_EE = uuid.UUID(bytes=b"\xee" * 16)
UUID_DD = uuid.UUID(bytes=b"\xdd" * 16)
DREP = b"\x10\x00\x00\x00"
BIND_NAK = b"\x05\x00\x0d\x00\x10\x00\x00\x00\x15\x00\x00\x00\x04\x00\x00\x00\x02\x00\x01\x05\x00"
SYNTAX = b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02\x00\x00\x00"
RESULT = b"\x00\x00\x00\x00" + SYNTAX

CONTEXT_ELEMENT = (
    b"\x04\x00"
    b"\x02"
    b"\x00"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\x00\x00\x00\x00"
    b"\xee\xee\xee\xee\xee\xee\xee\xee"
    b"\xee\xee\xee\xee\xee\xee\xee\xee"
    b"\x00\x00\x00\x00"
    b"\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd"
    b"\xdd\xdd\xdd\xdd\xdd\xdd\xdd\xdd"
    b"\x00\x00\x00\x00"
)

BIND = (
    b"\x05"
    b"\x00"
    b"\x0b"
    b"\x40"
    b"\x10"
    b"\x00"
    b"\x00"
    b"\x00"
    b"\x48\x00"
    b"\x00\x00"
    b"\x04\x00\x00\x00"
    b"\xb8\x10"
    b"\xb8\x10"
    b"\x02\x00\x00\x00"
    b"\x01"
    b"\x00"
    b"\x00\x00"
    b"\x01"
    b"\x00"
    b"\x01"
    b"\x00"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\x00\x00\x00\x00"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\x00\x00\x00\x00"
)

BIND_ACK = (
    b"\x05"
    b"\x00"
    b"\x0c"
    b"\x00"
    b"\x10\x00\x00\x00"
    b"\x5c\x00"
    b"\x00\x00"
    b"\x04\x00\x00\x00"
    b"\xb8\x10"
    b"\xb8\x10"
    b"\x02\x00\x00\x00"
    b"\x0d\x00"
    b"\x5c\x70\x69\x70\x65\x5c\x6e\x74"
    b"\x73\x76\x63\x73\x00"
    b"\x00"
    b"\x02"
    b"\x00"
    b"\x00\x00"
    b"\x00\x00"
    b"\x00\x00"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\x02\x00\x00\x00"
    b"\x03\x00"
    b"\x03\x00"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\x02\x00\x00\x00"
)

FAULT = (
    b"\x05\x00\x03\x22\x10\x00\x00\x00\x1c\x00\x00\x00\x01\x00\x00\x00\x20\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x1c"
)

REQUEST = (
    b"\x05\x00\x00\x00\x10\x00\x00\x00\x1c\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x01\x00\x0a\x00\x01\x02\x03\x04"
)

RESPONSE = (
    b"\x05\x00\x02\x00\x10\x00\x00\x00\x1c\x00\x00\x00\x04\x00\x00\x00\x08\x00\x00\x00\x0c\x00\x01\x00\x01\x02\x03\x04"
)

REQUEST_WITH_OBJECT = (
    b"\x05"
    b"\x00"
    b"\x00"
    b"\x80"
    b"\x10\x00\x00\x00"
    b"\x2c\x00"
    b"\x00\x00"
    b"\x04\x00\x00\x00"
    b"\x00\x00\x00\x00"
    b"\x01\x00"
    b"\x0a\x00"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\xff\xff\xff\xff\xff\xff\xff\xff"
    b"\x01\x02\x03\x04"
)


def _bind_ack() -> BindAckPDU:
    syntax = SyntaxIdElement(uuid=UUID_FF, version=2)
    return BindAckPDU(
        call_id=4,
        max_xmit_frag=4280,
        max_recv_frag=4280,
        assoc_group_id=2,
        sec_addr=b"\x5c\x70\x69\x70\x65\x5c\x6e\x74\x73\x76\x63\x73\x00",
        results=(
            Result(
                result=ContextResult.ACCEPTANCE,
                reason=ResultReason.REASON_NOT_SPECIFIED,
                transfer_syntax=syntax,
            ),
            Result(
                result=ContextResult.NEGOTIATE_ACK,
                reason=ResultReason.LOCAL_LIMIT_EXCEEDED,
                transfer_syntax=syntax,
            ),
        ),
    )


def test_parse_pdu_known() -> None:
    message = BindNakPDU(call_id=4, provider_reject_reason=BindNakReason.LOCAL_LIMIT_EXCEEDED, p_protocols=(5,))
    actual = parse_pdu(message.pack())
    assert isinstance(actual, BindNakPDU)
    assert actual == message


def test_parse_pdu_unknown() -> None:
    data = b"\x00\x00\x99"
    with pytest.raises(PDUException) as exc:
        parse_pdu(data)
    assert str(exc.value) == "Cannot parse PDU of type 153"


def test_unpack_wrong_ptype() -> None:
    with pytest.raises(PDUException) as exc:
        RequestPDU.unpack(BIND_NAK)
    assert str(exc.value) == "Expecting PDU of type REQUEST but got 13"


class TestDataRepresentationFormat:
    def test_create_message(self) -> None:
        message = DataRepresentationFormat(floating_point=FloatingPointRepresentation.IEEE)
        actual = message.pack()
        assert len(actual) == 4
        assert actual == DREP

    def test_parse_message(self) -> None:
        actual = DataRepresentationFormat.unpack(DREP)
        assert actual.integer_character == IntegerCharacterRepresentation.ASCII_LITTLE_ENDIAN
        assert actual.floating_point == FloatingPointRepresentation.IEEE


class TestSyntaxIdElement:
    def test_create_message(self) -> None:
        message = SyntaxIdElement(uuid=UUID_FF, version=2)
        actual = message.pack()
        assert len(actual) == 20
        assert actual == SYNTAX

    def test_parse_message(self) -> None:
        actual = SyntaxIdElement.unpack(SYNTAX)
        assert actual.uuid == UUID_FF
        assert actual.version == 2

    def test_uuid_ndr_encoding(self) -> None:
        # UUIDs are encoded in the NDR little endian form
        message = SyntaxIdElement(uuid=uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860"), version=2)
        assert message.pack() == b"\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60\x02\x00\x00\x00"
        assert SyntaxIdElement.unpack(message.pack()) == message


class TestContextElement:
    def test_create_message(self) -> None:
        message = ContextElement(
            context_id=4,
            abstract_syntax=SyntaxIdElement(uuid=UUID_FF),
            transfer_syntaxes=(SyntaxIdElement(uuid=UUID_EE), SyntaxIdElement(uuid=UUID_DD)),
        )
        actual = message.pack()
        assert len(actual) == 64
        assert actual == CONTEXT_ELEMENT

    def test_parse_message(self) -> None:
        actual = ContextElement.unpack(CONTEXT_ELEMENT)
        assert actual.context_id == 4
        assert actual.abstract_syntax == SyntaxIdElement(uuid=UUID_FF, version=0)
        assert actual.transfer_syntaxes == (
            SyntaxIdElement(uuid=UUID_EE, version=0),
            SyntaxIdElement(uuid=UUID_DD, version=0),
        )


class TestResult:
    def test_create_message(self) -> None:
        message = Result(
            result=ContextResult.ACCEPTANCE,
            reason=ResultReason.REASON_NOT_SPECIFIED,
            transfer_syntax=SyntaxIdElement(uuid=UUID_FF, version=2),
        )
        actual = message.pack()
        assert len(actual) == 24
        assert actual == RESULT

    def test_parse_message(self) -> None:
        actual = Result.unpack(RESULT)
        assert actual.result == ContextResult.ACCEPTANCE
        assert actual.reason == ResultReason.REASON_NOT_SPECIFIED
        assert actual.transfer_syntax == SyntaxIdElement(uuid=UUID_FF, version=2)

    def test_parse_unknown_result(self) -> None:
        with pytest.raises(ValueError):
            Result.unpack(b"\x09\x00" + RESULT[2:])


class TestBindPDU:
    def test_create_message(self) -> None:
        syntax = SyntaxIdElement(uuid=UUID_FF)
        message = BindPDU(
            pfx_flags=PFlags.PFC_MAYBE,
            packed_drep=DataRepresentationFormat(
                integer_character=IntegerCharacterRepresentation.ASCII_LITTLE_ENDIAN,
                floating_point=FloatingPointRepresentation.IEEE,
            ),
            call_id=4,
            assoc_group_id=2,
            context_elems=(ContextElement(context_id=1, abstract_syntax=syntax, transfer_syntaxes=(syntax,)),),
        )
        actual = message.pack()
        assert len(actual) == 72
        assert actual == BIND

    def test_parse_message(self) -> None:
        actual = BindPDU.unpack(BIND)
        assert actual.rpc_vers == 5
        assert actual.rpc_vers_minor == 0
        assert actual.PTYPE == PType.BIND
        assert actual.pfx_flags == PFlags.PFC_MAYBE
        assert actual.packed_drep == DataRepresentationFormat()
        assert actual.call_id == 4
        assert actual.max_xmit_frag == 4280
        assert actual.max_recv_frag == 4280
        assert actual.assoc_group_id == 2
        assert len(actual.context_elems) == 1
        assert actual.context_elems[0].context_id == 1
        assert actual.context_elems[0].abstract_syntax == SyntaxIdElement(uuid=UUID_FF, version=0)
        assert actual.context_elems[0].transfer_syntaxes == (SyntaxIdElement(uuid=UUID_FF, version=0),)
        assert actual.auth_verifier == b""

    def test_auth_verifier(self) -> None:
        message = BindPDU(call_id=1, auth_verifier=b"\x01\x02\x03\x04")
        data = message.pack()
        assert data[8:12] == b"\x20\x00\x04\x00"  # frag_length = 32, auth_length = 4
        assert BindPDU.unpack(data) == message


class TestBindAckPDU:
    def test_create_message(self) -> None:
        actual = _bind_ack().pack()
        assert len(actual) == 92
        assert actual == BIND_ACK

    def test_parse_message(self) -> None:
        actual = BindAckPDU.unpack(BIND_ACK)
        assert actual == _bind_ack()
        assert actual.rpc_vers == 5
        assert actual.rpc_vers_minor == 0
        assert actual.PTYPE == PType.BIND_ACK
        assert actual.pfx_flags == 0
        assert actual.packed_drep.pack() == DREP
        assert actual.call_id == 4
        assert actual.max_xmit_frag == 4280
        assert actual.max_recv_frag == 4280
        assert actual.assoc_group_id == 2
        assert actual.sec_addr == b"\x5c\x70\x69\x70\x65\x5c\x6e\x74\x73\x76\x63\x73\x00"
        assert len(actual.results) == 2
        assert actual.results[0].result == ContextResult.ACCEPTANCE
        assert actual.results[0].reason == ResultReason.REASON_NOT_SPECIFIED
        assert actual.results[1].result == ContextResult.NEGOTIATE_ACK
        assert actual.results[1].reason == ResultReason.LOCAL_LIMIT_EXCEEDED
        assert actual.auth_verifier == b""

    @pytest.mark.parametrize("sec_addr_len", range(0, 12))
    def test_pad2_alignment(self, sec_addr_len: int) -> None:
        message = BindAckPDU(sec_addr=b"\x01" * sec_addr_len, results=_bind_ack().results)
        data = message.pack()
        # n_results is aligned to a 4 byte boundary
        assert (26 + sec_addr_len + BindAckPDU._pad2_size(sec_addr_len)) % 4 == 0
        assert BindAckPDU.unpack(data) == message


class TestBindNakPDU:
    def test_create_message(self) -> None:
        message = BindNakPDU(call_id=4, provider_reject_reason=BindNakReason.LOCAL_LIMIT_EXCEEDED, p_protocols=(5,))
        actual = message.pack()
        assert len(actual) == 21
        assert actual == BIND_NAK

    def test_parse_message(self) -> None:
        actual = BindNakPDU.unpack(BIND_NAK)
        assert actual.rpc_vers == 5
        assert actual.rpc_vers_minor == 0
        assert actual.PTYPE == PType.BIND_NAK
        assert actual.pfx_flags == 0
        assert actual.packed_drep.pack() == DREP
        assert actual.call_id == 4
        assert actual.provider_reject_reason == BindNakReason.LOCAL_LIMIT_EXCEEDED
        assert actual.p_protocols == (5,)


class TestFaultPDU:
    def test_create_message(self) -> None:
        message = FaultPDU(
            pfx_flags=PFlags.PFC_DID_NOT_EXECUTE | PFlags.PFC_LAST_FRAG,
            call_id=1,
            alloc_hint=32,
            status=FaultStatus.NCA_S_FAULT_ADDR_ERROR,
        )
        actual = message.pack()
        assert len(actual) == 28
        assert actual == FAULT

    def test_parse_message(self) -> None:
        actual = FaultPDU.unpack(FAULT)
        assert actual.rpc_vers == 5
        assert actual.rpc_vers_minor == 0
        assert actual.PTYPE == PType.FAULT
        assert actual.pfx_flags == 34
        assert actual.packed_drep.pack() == DREP
        assert actual.call_id == 1
        assert actual.alloc_hint == 32
        assert actual.p_cont_id == 0
        assert actual.cancel_count == 0
        assert actual.status == FaultStatus.NCA_S_FAULT_ADDR_ERROR
        assert isinstance(actual.status, FaultStatus)

    def test_parse_unknown_status(self) -> None:
        actual = FaultPDU.unpack(FAULT[:-4] + b"\x05\x00\x00\x00")
        assert actual.status == 5
        assert not isinstance(actual.status, FaultStatus)


class TestRequestPDU:
    def test_create_message(self) -> None:
        message = RequestPDU(call_id=4, cont_id=1, opnum=10, stub_data=b"\x01\x02\x03\x04")
        actual = message.pack()
        assert len(actual) == 28
        assert actual == REQUEST

    def test_create_message_with_object(self) -> None:
        message = RequestPDU(call_id=4, cont_id=1, opnum=10, object=UUID_FF, stub_data=b"\x01\x02\x03\x04")
        actual = message.pack()
        assert len(actual) == 44
        assert actual == REQUEST_WITH_OBJECT

    def test_parse_message(self) -> None:
        actual = RequestPDU.unpack(REQUEST)
        assert actual.rpc_vers == 5
        assert actual.rpc_vers_minor == 0
        assert actual.PTYPE == PType.REQUEST
        assert actual.pfx_flags == 0
        assert actual.packed_drep.pack() == DREP
        assert actual.call_id == 4
        assert actual.alloc_hint == 0
        assert actual.cont_id == 1
        assert actual.opnum == 10
        assert actual.object is None
        assert actual.stub_data == b"\x01\x02\x03\x04"
        assert actual.auth_verifier == b""

    def test_parse_message_with_object(self) -> None:
        actual = RequestPDU.unpack(REQUEST_WITH_OBJECT)
        assert actual.pfx_flags == PFlags.PFC_OBJECT_UUID
        assert actual.call_id == 4
        assert actual.cont_id == 1
        assert actual.opnum == 10
        assert actual.object == UUID_FF
        assert actual.stub_data == b"\x01\x02\x03\x04"
        assert actual.auth_verifier == b""

    def test_parse_message_with_auth_verifier(self) -> None:
        message = RequestPDU(call_id=4, opnum=10, stub_data=b"\x01\x02", auth_verifier=b"\x03\x04\x05")
        actual = RequestPDU.unpack(message.pack())
        assert actual.stub_data == b"\x01\x02"
        assert actual.auth_verifier == b"\x03\x04\x05"


class TestResponsePDU:
    def test_create_message(self) -> None:
        message = ResponsePDU(call_id=4, alloc_hint=8, cont_id=12, cancel_count=1, stub_data=b"\x01\x02\x03\x04")
        actual = message.pack()
        assert len(actual) == 28
        assert actual == RESPONSE

    def test_parse_message(self) -> None:
        actual = ResponsePDU.unpack(RESPONSE)
        assert actual.rpc_vers == 5
        assert actual.rpc_vers_minor == 0
        assert actual.PTYPE == PType.RESPONSE
        assert actual.pfx_flags == 0
        assert actual.packed_drep.pack() == DREP
        assert actual.call_id == 4
        assert actual.alloc_hint == 8
        assert actual.cont_id == 12
        assert actual.cancel_count == 1
        assert actual.stub_data == b"\x01\x02\x03\x04"
        assert actual.auth_verifier == b""

    def test_parse_message_with_trailing_data(self) -> None:
        # Data past frag_length is not part of the PDU
        actual = ResponsePDU.unpack(RESPONSE + b"\xff\xff")
        assert actual.stub_data == b"\x01\x02\x03\x04"
