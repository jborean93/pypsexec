# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import dataclasses
import enum
import struct
import typing as t
import uuid

from pypsexec.exceptions import (
    PDUException,
)


def parse_pdu(data: bytes | memoryview) -> _PDU:
    """
    Converts the raw byte string of PDU data into a *PDU() structure. If the
    type is invalid or unknown to pypsexec it will throw a PDUException.

    :param data: The byte string returned in the buffer of the IOCTL response
    :return: *PDU() structure that is dependent on the type being parsed
    """
    ptype = struct.unpack_from("<B", data, 2)[0]  # third element is PType
    known_types: dict[int, type[_PDU]] = {
        PType.REQUEST: RequestPDU,
        PType.RESPONSE: ResponsePDU,
        PType.FAULT: FaultPDU,
        PType.BIND: BindPDU,
        PType.BIND_ACK: BindAckPDU,
        PType.BIND_NAK: BindNakPDU,
    }

    pdu_type = known_types.get(ptype, None)
    if not pdu_type:
        raise PDUException("Cannot parse PDU of type %s" % ptype)
    return pdu_type.unpack(data)


class PFlags(enum.IntFlag):
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagtcjh_28

    Connection-oriented PDU Data Types
    """

    PFC_FIRST_FRAG = 0x01
    PFC_LAST_FRAG = 0x02
    PFC_PENDING_CANCEL = 0x04
    PFC_RESERVED_1 = 0x08
    PFC_CONC_MPX = 0x10
    PFC_DID_NOT_EXECUTE = 0x20
    PFC_MAYBE = 0x40
    PFC_OBJECT_UUID = 0x80


class PType(enum.IntEnum):
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm

    Table: RPC Protocol Data Unit
    Various RPC PDU Type values used in a PDU message
    """

    REQUEST = 0
    PING = 1
    RESPONSE = 2
    FAULT = 3
    WORKING = 4
    NOCALL = 6
    REJECT = 6
    ACK = 7
    CL_CANCEL = 8
    FACK = 9
    CANCEL_ACK = 10
    BIND = 11
    BIND_ACK = 12
    BIND_NAK = 13
    ALTER_CONTEXT = 14
    ALTER_CONTEXT_RESP = 15
    SHUTDOWN = 17
    CO_CANCEL = 18
    ORPHANED = 19


class IntegerCharacterRepresentation(enum.IntEnum):
    ASCII_BIG_ENDIAN = 0x00
    ASCII_LITTLE_ENDIAN = 0x10
    EBCDIC_BIG_ENDIAN = 0x01
    EBCDIC_LITTLE_ENDIAN = 0x11


class FloatingPointRepresentation(enum.IntEnum):
    IEEE = 0x0
    VAX = 0x1
    CRAY = 0x2
    IBM = 0x3


class ContextResult(enum.IntEnum):
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagcjh_17_06_03
    p_cont_def_result_t
    """

    ACCEPTANCE = 0
    USER_REJECTION = 1
    PROVIDER_REJECTION = 2
    NEGOTIATE_ACK = 3  # not in spec but in MS-RPCE 2.2.2.4


class ResultReason(enum.IntEnum):
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagcjh_17_06_03
    p_provider_reason_t
    """

    REASON_NOT_SPECIFIED = 0
    ABSTRACT_SYNTAX_NOT_SUPPORTED = 1
    PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED = 2
    LOCAL_LIMIT_EXCEEDED = 3


class BindNakReason(enum.IntEnum):
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagcjh_17_06_03
    Reasons for rejection of an association are returned in the bind_nak PDU
    """

    REASON_NOT_SPECIFIED = 0
    TEMPORARY_CONGESTION = 1
    LOCAL_LIMIT_EXCEEDED = 2
    CALLED_PADDR_UNKNOWN = 3
    PROTOCOL_VERSION_NOT_SUPPORTED = 4
    DEFAULT_CONTEXT_NOT_SUPPORTED = 5
    USER_DATA_NOT_READABLE = 6
    NO_PSAP_AVAILABLE = 7


class FaultStatus(enum.IntEnum):
    """
    http://pubs.opengroup.org/onlinepubs/9629399/apdxe.htm#tagtcjh_43
    fault_status Parameter
    """

    RPC_S_FAULT_OBJECT_NOT_FOUND = 0x16C9A01B
    RPC_S_CALL_CANCELLED = 0x16C9A031
    RPC_S_FAULT_ADDR_ERROR = 0x16C9A074
    RPC_S_FAULT_CONTEXT_MISMATCH = 0x16C9A075
    RPC_S_FAULT_FP_DIV_BY_ZERO = 0x16C9A076
    RPC_S_FAULT_FP_ERROR = 0x16C9A077
    RPC_S_FAULT_FP_OVERFLOW = 0x16C9A078
    RPC_S_FAULT_FP_UNDERFLOW = 0x16C9A079
    RPC_S_FAULT_ILL_INST = 0x16C9A07A
    RPC_S_FAULT_INT_DIV_BY_ZERO = 0x16C9A07B
    RPC_S_FAULT_INT_OVERFLOW = 0x16C9A07C
    RPC_S_FAULT_INVALID_BOUND = 0x16C9A07D
    RPC_S_FAULT_INVALID_TAG = 0x16C9A07E
    RPC_S_FAULT_PIPE_CLOSED = 0x16C9A07F
    RPC_S_FAULT_PIPE_COMM_ERROR = 0x16C9A080
    RPC_S_FAULT_PIPE_DISCIPLINE = 0x16C9A081
    RPC_S_FAULT_PIPE_EMPTY = 0x16C9A082
    RPC_S_FAULT_PIPE_MEMORY = 0x16C9A083
    RPC_S_FAULT_PIPE_ORDER = 0x16C9A084
    RPC_S_FAULT_REMOTE_NO_MEMORY = 0x16C9A086
    RPC_S_FAULT_UNSPEC = 0x16C9A087
    RPC_S_FAULT_USER_DEFINED = 0x16C9A113
    RPC_S_FAULT_TX_OPEN_FAILED = 0x16C9A116
    RPC_S_FAULT_CODESET_CONV_ERROR = 0x16C9A16E
    RPC_S_FAULT_NO_CLIENT_STUB = 0x16C9A170
    NCA_S_FAULT_OBJECT_NOT_FOUND = 0x1C000024
    NCA_S_FAULT_CANCEL = 0x1C00000D
    NCA_S_FAULT_ADDR_ERROR = 0x1C000002
    NCA_S_FAULT_CONTEXT_MISMATCH = 0x1C00001A
    NCA_S_FAULT_FP_DIV_ZERO = 0x1C000003
    NCA_S_FAULT_FP_ERROR = 0x1C00000F
    NCA_S_FAULT_FP_OVERFLOW = 0x1C000005
    NCA_S_FAULT_FP_UNDERFLOW = 0x1C000004
    NCA_S_FAULT_ILL_INST = 0x1C00000E
    NCA_S_FAULT_INT_DIV_BY_ZERO = 0x1C000001
    NCA_S_FAULT_INT_OVERFLOW = 0x1C000010
    NCA_S_FAULT_INVALID_BOUND = 0x1C000007
    NCA_S_FAULT_INVALID_TAG = 0x1C000006
    NCA_S_FAULT_PIPE_CLOSED = 0x1C000015
    NCA_S_FAULT_PIPE_COMM_ERROR = 0x1C000018
    NCA_S_FAULT_PIPE_DISCIPLINE = 0x1C000017
    NCA_S_FAULT_PIPE_EMPTY = 0x1C000014
    NCA_S_FAULT_PIPE_MEMORY = 0x1C000019
    NCA_S_FAULT_PIPE_ORDER = 0x1C000016
    NCA_S_FAULT_REMOTE_NO_MEMORY = 0x1C00001B
    NCS_S_FAULT_USER_DEFINED = 0x1C000021
    NCA_S_FAULT_TX_OPEN_FAILED = 0x1C000022
    NCA_S_FAULT_CODESET_CONV_ERROR = 0x1C000023
    NCA_S_FAULT_NO_CLIENT_STUB = 0x1C000025
    NCA_S_FAULT_NDR = 0x000006F7


@dataclasses.dataclass(frozen=True, kw_only=True)
class DataRepresentationFormat:
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap14.htm#tagcjh_19
    """

    integer_character: IntegerCharacterRepresentation = IntegerCharacterRepresentation.ASCII_LITTLE_ENDIAN
    floating_point: FloatingPointRepresentation = FloatingPointRepresentation.IEEE

    def pack(self) -> bytes:
        return struct.pack("<BBBB", self.integer_character, self.floating_point, 0, 0)

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> t.Self:
        integer_character, floating_point = struct.unpack_from("<BB", data, 0)
        return cls(
            integer_character=IntegerCharacterRepresentation(integer_character),
            floating_point=FloatingPointRepresentation(floating_point),
        )


@dataclasses.dataclass(frozen=True, kw_only=True)
class SyntaxIdElement:
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagcjh_17_06_03
    p_syntax_id_t
    """

    uuid: uuid.UUID
    version: int = 0

    def pack(self) -> bytes:
        return self.uuid.bytes_le + struct.pack("<I", self.version)

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> t.Self:
        return cls(
            uuid=uuid.UUID(bytes_le=bytes(data[:16])),
            version=struct.unpack_from("<I", data, 16)[0],
        )


@dataclasses.dataclass(frozen=True, kw_only=True)
class ContextElement:
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagcjh_17_06_03
    p_cont_elem_t
    """

    context_id: int
    abstract_syntax: SyntaxIdElement
    transfer_syntaxes: tuple[SyntaxIdElement, ...] = ()

    def pack(self) -> bytes:
        return b"".join(
            [
                struct.pack("<HBB", self.context_id, len(self.transfer_syntaxes), 0),
                self.abstract_syntax.pack(),
                *(s.pack() for s in self.transfer_syntaxes),
            ]
        )

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> t.Self:
        return cls._unpack_from(memoryview(data), 0)[0]

    @classmethod
    def _unpack_from(cls, view: memoryview, offset: int) -> tuple[t.Self, int]:
        context_id, n_transfer_syn = struct.unpack_from("<HB", view, offset)
        offset += 4
        abstract_syntax = SyntaxIdElement.unpack(view[offset : offset + 20])
        offset += 20

        transfer_syntaxes = []
        for _ in range(n_transfer_syn):
            transfer_syntaxes.append(SyntaxIdElement.unpack(view[offset : offset + 20]))
            offset += 20

        elem = cls(
            context_id=context_id,
            abstract_syntax=abstract_syntax,
            transfer_syntaxes=tuple(transfer_syntaxes),
        )
        return elem, offset


@dataclasses.dataclass(frozen=True, kw_only=True)
class Result:
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagcjh_17_06_03
    p_result_t
    """

    result: ContextResult
    reason: ResultReason
    transfer_syntax: SyntaxIdElement

    def pack(self) -> bytes:
        return struct.pack("<HH", self.result, self.reason) + self.transfer_syntax.pack()

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> t.Self:
        result, reason = struct.unpack_from("<HH", data, 0)
        return cls(
            result=ContextResult(result),
            reason=ResultReason(reason),
            transfer_syntax=SyntaxIdElement.unpack(data[4:24]),
        )


_PDU_HEADER = struct.Struct("<BBBB4sHHI")


@dataclasses.dataclass(frozen=True, kw_only=True)
class _PDU:
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagtcjh_28

    The common header shared by all connection-oriented PDUs. The ptype is
    defined by the subclass and frag_length/auth_length are calculated when
    packing.
    """

    PTYPE: t.ClassVar[PType]

    rpc_vers: int = 5
    rpc_vers_minor: int = 0
    pfx_flags: PFlags = PFlags(0)
    packed_drep: DataRepresentationFormat = DataRepresentationFormat()
    call_id: int = 0

    def pack(self) -> bytes:
        body, auth_verifier = self._pack_body()
        frag_length = _PDU_HEADER.size + len(body) + len(auth_verifier)
        header = _PDU_HEADER.pack(
            self.rpc_vers,
            self.rpc_vers_minor,
            self.PTYPE,
            self._get_pfx_flags(),
            self.packed_drep.pack(),
            frag_length,
            len(auth_verifier),
            self.call_id,
        )
        return header + body + auth_verifier

    @classmethod
    def unpack(cls, data: bytes | memoryview) -> t.Self:
        view = memoryview(data)
        (
            rpc_vers,
            rpc_vers_minor,
            ptype,
            pfx_flags,
            packed_drep,
            frag_length,
            auth_length,
            call_id,
        ) = _PDU_HEADER.unpack_from(view, 0)
        if ptype != cls.PTYPE:
            raise PDUException(f"Expecting PDU of type {cls.PTYPE.name} but got {ptype}")

        flags = PFlags(pfx_flags)
        auth_offset = frag_length - auth_length
        body = cls._unpack_body(
            view[_PDU_HEADER.size : auth_offset],
            flags,
            bytes(view[auth_offset:frag_length]),
        )
        return cls(
            rpc_vers=rpc_vers,
            rpc_vers_minor=rpc_vers_minor,
            pfx_flags=flags,
            packed_drep=DataRepresentationFormat.unpack(packed_drep),
            call_id=call_id,
            **body,
        )

    def _get_pfx_flags(self) -> PFlags:
        return self.pfx_flags

    def _pack_body(self) -> tuple[bytes, bytes]:
        """Returns the PDU body and auth_verifier bytes."""
        raise NotImplementedError()  # pragma: no cover

    @classmethod
    def _unpack_body(cls, _body: memoryview, _pfx_flags: PFlags, _auth_verifier: bytes, /) -> dict[str, t.Any]:
        """Returns the subclass specific field values as kwargs."""
        raise NotImplementedError()  # pragma: no cover


@dataclasses.dataclass(frozen=True, kw_only=True)
class BindPDU(_PDU):
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagtcjh_28

    The bind PDU
    A BIND PDU message
    rpcconn_bind_hdr_t
    """

    PTYPE = PType.BIND

    max_xmit_frag: int = 4280
    max_recv_frag: int = 4280
    assoc_group_id: int = 0
    context_elems: tuple[ContextElement, ...] = ()
    auth_verifier: bytes = b""

    def _pack_body(self) -> tuple[bytes, bytes]:
        body = b"".join(
            [
                struct.pack(
                    "<HHIBBH",
                    self.max_xmit_frag,
                    self.max_recv_frag,
                    self.assoc_group_id,
                    len(self.context_elems),
                    0,
                    0,
                ),
                *(e.pack() for e in self.context_elems),
            ]
        )
        return body, self.auth_verifier

    @classmethod
    def _unpack_body(cls, body: memoryview, pfx_flags: PFlags, auth_verifier: bytes) -> dict[str, t.Any]:
        max_xmit_frag, max_recv_frag, assoc_group_id, n_context_elem = struct.unpack_from("<HHIB", body, 0)
        offset = 12
        context_elems = []
        for _ in range(n_context_elem):
            elem, offset = ContextElement._unpack_from(body, offset)
            context_elems.append(elem)

        return {
            "max_xmit_frag": max_xmit_frag,
            "max_recv_frag": max_recv_frag,
            "assoc_group_id": assoc_group_id,
            "context_elems": tuple(context_elems),
            "auth_verifier": auth_verifier,
        }


@dataclasses.dataclass(frozen=True, kw_only=True)
class BindAckPDU(_PDU):
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagtcjh_28

    The bind_ack PDU
    A BIND ACK PDU message
    """

    PTYPE = PType.BIND_ACK

    max_xmit_frag: int = 0
    max_recv_frag: int = 0
    assoc_group_id: int = 0
    sec_addr: bytes = b""
    results: tuple[Result, ...] = ()
    auth_verifier: bytes = b""

    @staticmethod
    def _pad2_size(sec_addr_len: int) -> int:
        # pad2 aligns the results list to a 4 byte boundary from the start of
        # the PDU, 26 is the size of the header and fields before sec_addr.
        return -(26 + sec_addr_len) % 4

    def _pack_body(self) -> tuple[bytes, bytes]:
        body = b"".join(
            [
                struct.pack(
                    "<HHIH",
                    self.max_xmit_frag,
                    self.max_recv_frag,
                    self.assoc_group_id,
                    len(self.sec_addr),
                ),
                self.sec_addr,
                b"\x00" * self._pad2_size(len(self.sec_addr)),
                struct.pack("<BBH", len(self.results), 0, 0),
                *(r.pack() for r in self.results),
            ]
        )
        return body, self.auth_verifier

    @classmethod
    def _unpack_body(cls, body: memoryview, pfx_flags: PFlags, auth_verifier: bytes) -> dict[str, t.Any]:
        max_xmit_frag, max_recv_frag, assoc_group_id, sec_addr_len = struct.unpack_from("<HHIH", body, 0)
        offset = 10
        sec_addr = bytes(body[offset : offset + sec_addr_len])
        offset += sec_addr_len + cls._pad2_size(sec_addr_len)

        n_results = struct.unpack_from("<B", body, offset)[0]
        offset += 4
        results = []
        for _ in range(n_results):
            results.append(Result.unpack(body[offset : offset + 24]))
            offset += 24

        return {
            "max_xmit_frag": max_xmit_frag,
            "max_recv_frag": max_recv_frag,
            "assoc_group_id": assoc_group_id,
            "sec_addr": sec_addr,
            "results": tuple(results),
            "auth_verifier": auth_verifier,
        }


@dataclasses.dataclass(frozen=True, kw_only=True)
class BindNakPDU(_PDU):
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagcjh_17_06_03
    rpcconn_bind_nak_hdr_t
    """

    PTYPE = PType.BIND_NAK

    provider_reject_reason: BindNakReason = BindNakReason.REASON_NOT_SPECIFIED
    p_protocols: tuple[int, ...] = ()

    def _pack_body(self) -> tuple[bytes, bytes]:
        body = struct.pack(
            f"<HB{len(self.p_protocols)}H",
            self.provider_reject_reason,
            len(self.p_protocols),
            *self.p_protocols,
        )
        return body, b""

    @classmethod
    def _unpack_body(cls, body: memoryview, pfx_flags: PFlags, auth_verifier: bytes) -> dict[str, t.Any]:
        provider_reject_reason, n_protocols = struct.unpack_from("<HB", body, 0)
        return {
            "provider_reject_reason": BindNakReason(provider_reject_reason),
            "p_protocols": struct.unpack_from(f"<{n_protocols}H", body, 3),
        }


@dataclasses.dataclass(frozen=True, kw_only=True)
class FaultPDU(_PDU):
    """
    http://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagcjh_17_06_03
    rpcconn_fault_hdr_t
    """

    PTYPE = PType.FAULT

    alloc_hint: int = 0
    p_cont_id: int = 0
    cancel_count: int = 0
    status: FaultStatus | int = 0

    def _pack_body(self) -> tuple[bytes, bytes]:
        body = struct.pack("<IHBBI", self.alloc_hint, self.p_cont_id, self.cancel_count, 0, self.status)
        return body, b""

    @classmethod
    def _unpack_body(cls, body: memoryview, pfx_flags: PFlags, auth_verifier: bytes) -> dict[str, t.Any]:
        alloc_hint, p_cont_id, cancel_count, _, status = struct.unpack_from("<IHBBI", body, 0)

        # The status can be any Win32 error code, not just the known ones.
        try:
            status = FaultStatus(status)
        except ValueError:
            pass

        return {
            "alloc_hint": alloc_hint,
            "p_cont_id": p_cont_id,
            "cancel_count": cancel_count,
            "status": status,
        }


@dataclasses.dataclass(frozen=True, kw_only=True)
class RequestPDU(_PDU):
    """
    rpcconn_request_hdr_t

    The PFC_OBJECT_UUID flag is automatically set when object is specified.
    """

    PTYPE = PType.REQUEST

    alloc_hint: int = 0
    cont_id: int = 0
    opnum: int = 0
    object: uuid.UUID | None = None
    stub_data: bytes = b""
    auth_verifier: bytes = b""

    def _get_pfx_flags(self) -> PFlags:
        if self.object is not None:
            return self.pfx_flags | PFlags.PFC_OBJECT_UUID
        return self.pfx_flags

    def _pack_body(self) -> tuple[bytes, bytes]:
        body = b"".join(
            [
                struct.pack("<IHH", self.alloc_hint, self.cont_id, self.opnum),
                self.object.bytes_le if self.object is not None else b"",
                self.stub_data,
            ]
        )
        return body, self.auth_verifier

    @classmethod
    def _unpack_body(cls, body: memoryview, pfx_flags: PFlags, auth_verifier: bytes) -> dict[str, t.Any]:
        alloc_hint, cont_id, opnum = struct.unpack_from("<IHH", body, 0)
        offset = 8
        obj = None
        if pfx_flags & PFlags.PFC_OBJECT_UUID:
            obj = uuid.UUID(bytes_le=bytes(body[offset : offset + 16]))
            offset += 16

        return {
            "alloc_hint": alloc_hint,
            "cont_id": cont_id,
            "opnum": opnum,
            "object": obj,
            "stub_data": bytes(body[offset:]),
            "auth_verifier": auth_verifier,
        }


@dataclasses.dataclass(frozen=True, kw_only=True)
class ResponsePDU(_PDU):
    """
    rpcconn_response_hdr_t
    """

    PTYPE = PType.RESPONSE

    alloc_hint: int = 0
    cont_id: int = 0
    cancel_count: int = 0
    stub_data: bytes = b""
    auth_verifier: bytes = b""

    def _pack_body(self) -> tuple[bytes, bytes]:
        body = struct.pack("<IHBB", self.alloc_hint, self.cont_id, self.cancel_count, 0) + self.stub_data
        return body, self.auth_verifier

    @classmethod
    def _unpack_body(cls, body: memoryview, pfx_flags: PFlags, auth_verifier: bytes) -> dict[str, t.Any]:
        alloc_hint, cont_id, cancel_count = struct.unpack_from("<IHB", body, 0)
        return {
            "alloc_hint": alloc_hint,
            "cont_id": cont_id,
            "cancel_count": cancel_count,
            "stub_data": bytes(body[8:]),
            "auth_verifier": auth_verifier,
        }
