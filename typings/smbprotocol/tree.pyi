# Copyright: (c) 2026, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from smbprotocol.session import Session

class TreeConnect:
    session: Session
    share_name: str
    # Set in connect().
    tree_connect_id: int | None

    def __init__(self, session: Session, share_name: str) -> None: ...
    def connect(self, require_secure_negotiate: bool = True) -> None: ...
    def disconnect(self) -> None: ...
