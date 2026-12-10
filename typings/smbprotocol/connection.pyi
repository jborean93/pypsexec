# Copyright: (c) 2026, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import collections.abc as c
import threading
import uuid

from smbprotocol.header import NtStatus as NtStatus
from smbprotocol.header import SMB2HeaderResponse
from smbprotocol.structure import Structure

class Request:
    def cancel(self) -> None: ...

class Connection:
    server_name: str
    port: int
    transport: object | None
    # Set from the negotiate response in connect().
    max_read_size: int | None
    max_write_size: int | None
    supports_multi_credit: bool
    # Guarded by sequence_lock, the message ids available to send with, high - low is the available credits.
    sequence_window: dict[str, int]
    sequence_lock: threading.Lock

    def __init__(self, guid: uuid.UUID, server_name: str, port: int = 445, require_signing: bool = True) -> None: ...
    def connect(
        self,
        dialect: int | None = None,
        timeout: int = 60,
        preferred_encryption_algos: c.Sequence[int] | None = None,
        preferred_signing_algos: c.Sequence[int] | None = None,
    ) -> None: ...
    def disconnect(self, close: bool = True, timeout: float | None = None) -> None: ...
    def send(
        self,
        message: Structure,
        sid: int | None = None,
        tid: int | None = None,
        credit_request: int | None = None,
        message_id: int | None = None,
        async_id: int | None = None,
        force_signature: bool = False,
    ) -> Request: ...
    def send_compound(
        self, messages: c.Sequence[Structure], sid: int | None, tid: int | None, related: bool = False
    ) -> list[Request]: ...
    def receive(
        self, request: Request, wait: bool = True, timeout: float | None = None, resolve_symlinks: bool = True
    ) -> SMB2HeaderResponse: ...
