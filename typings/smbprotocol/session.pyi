# Copyright: (c) 2026, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import typing as t

from smbprotocol.connection import Connection

class Session:
    connection: Connection
    username: str | None
    password: str | None
    require_encryption: bool
    # None once disconnected.
    session_id: int | None

    def __init__(
        self,
        connection: Connection,
        username: str | None = None,
        password: str | None = None,
        require_encryption: bool = True,
        hostname_override: str | None = None,
        auth_protocol: t.Literal["negotiate", "ntlm", "kerberos"] = "negotiate",
    ) -> None: ...
    def connect(self) -> None: ...
    def disconnect(self, close: bool = True, timeout: float | None = None) -> None: ...
