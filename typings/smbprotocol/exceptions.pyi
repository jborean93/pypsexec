# Copyright: (c) 2026, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from smbprotocol.header import SMB2HeaderResponse

class SMBException(Exception): ...

class SMBResponseException(SMBException):
    header: SMB2HeaderResponse

    def __init__(self, header: SMB2HeaderResponse) -> None: ...
    @property
    def message(self) -> str: ...
    @property
    def status(self) -> int: ...

class CannotDelete(SMBResponseException): ...
