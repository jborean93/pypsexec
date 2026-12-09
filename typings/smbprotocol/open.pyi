# Copyright: (c) 2026, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import collections.abc as c
import typing as t

from smbprotocol.connection import Request
from smbprotocol.file_info import FileAttributes as FileAttributes
from smbprotocol.file_info import FileInformationClass as FileInformationClass
from smbprotocol.structure import Structure
from smbprotocol.tree import TreeConnect

_T = t.TypeVar("_T")

# The request message and the function that receives its response, returned
# instead of sending the request when send=False.
_Pending: t.TypeAlias = tuple[Structure, c.Callable[[Request], _T]]

class ImpersonationLevel:
    Anonymous: int
    Identification: int
    Impersonation: int
    Delegate: int

class ShareAccess:
    FILE_SHARE_READ: int
    FILE_SHARE_WRITE: int
    FILE_SHARE_DELETE: int

class CreateDisposition:
    FILE_SUPERSEDE: int
    FILE_OPEN: int
    FILE_CREATE: int
    FILE_OPEN_IF: int
    FILE_OVERWRITE: int
    FILE_OVERWRITE_IF: int

class CreateOptions:
    FILE_DIRECTORY_FILE: int
    FILE_WRITE_THROUGH: int
    FILE_SEQUENTIAL_ONLY: int
    FILE_NO_INTERMEDIATE_BUFFERING: int
    FILE_SYNCHRONOUS_IO_ALERT: int
    FILE_SYNCHRONOUS_IO_NONALERT: int
    FILE_NON_DIRECTORY_FILE: int
    FILE_COMPLETE_IF_OPLOCKED: int
    FILE_NO_EA_KNOWLEDGE: int
    FILE_RANDOM_ACCESS: int
    FILE_DELETE_ON_CLOSE: int
    FILE_OPEN_BY_FILE_ID: int
    FILE_OPEN_FOR_BACKUP_INTENT: int
    FILE_NO_COMPRESSION: int
    FILE_OPEN_REMOTE_INSTANCE: int
    FILE_OPEN_REQUIRING_OPLOCK: int
    FILE_DISALLOW_EXCLUSIVE: int
    FILE_RESERVE_OPFILTER: int
    FILE_OPEN_REPARSE_POINT: int
    FILE_OPEN_NO_RECALL: int
    FILE_OPEN_FOR_FREE_SPACE_QUERY: int

class FilePipePrinterAccessMask:
    FILE_READ_DATA: int
    FILE_WRITE_DATA: int
    FILE_APPEND_DATA: int
    FILE_READ_EA: int
    FILE_WRITE_EA: int
    FILE_DELETE_CHILD: int
    FILE_EXECUTE: int
    FILE_READ_ATTRIBUTES: int
    FILE_WRITE_ATTRIBUTES: int
    DELETE: int
    READ_CONTROL: int
    WRITE_DAC: int
    WRITE_OWNER: int
    SYNCHRONIZE: int
    ACCESS_SYSTEM_SECURITY: int
    MAXIMUM_ALLOWED: int
    GENERIC_ALL: int
    GENERIC_EXECUTE: int
    GENERIC_WRITE: int
    GENERIC_READ: int

class DirectoryAccessMask:
    FILE_LIST_DIRECTORY: int
    FILE_ADD_FILE: int
    FILE_ADD_SUBDIRECTORY: int
    FILE_READ_EA: int
    FILE_WRITE_EA: int
    FILE_TRAVERSE: int
    FILE_DELETE_CHILD: int
    FILE_READ_ATTRIBUTES: int
    FILE_WRITE_ATTRIBUTES: int
    DELETE: int
    READ_CONTROL: int
    WRITE_DAC: int
    WRITE_OWNER: int
    SYNCHRONIZE: int
    ACCESS_SYSTEM_SECURITY: int
    MAXIMUM_ALLOWED: int
    GENERIC_ALL: int
    GENERIC_EXECUTE: int
    GENERIC_WRITE: int
    GENERIC_READ: int

class Open:
    tree: TreeConnect
    file_name: str
    file_id: bytes

    def __init__(self, tree: TreeConnect, name: str) -> None: ...
    @t.overload
    def create(
        self,
        impersonation_level: int,
        desired_access: int,
        file_attributes: int,
        share_access: int,
        create_disposition: int,
        create_options: int,
        create_contexts: c.Sequence[Structure] | None = None,
        oplock_level: int = ...,
        send: t.Literal[True] = True,
    ) -> list[Structure] | None: ...
    @t.overload
    def create(
        self,
        impersonation_level: int,
        desired_access: int,
        file_attributes: int,
        share_access: int,
        create_disposition: int,
        create_options: int,
        create_contexts: c.Sequence[Structure] | None = None,
        oplock_level: int = ...,
        *,
        send: t.Literal[False],
    ) -> _Pending[list[Structure] | None]: ...
    @t.overload
    def read(
        self,
        offset: int,
        length: int,
        min_length: int = 0,
        unbuffered: bool = False,
        wait: bool = True,
        send: t.Literal[True] = True,
    ) -> bytes: ...
    @t.overload
    def read(
        self,
        offset: int,
        length: int,
        min_length: int = 0,
        unbuffered: bool = False,
        wait: bool = True,
        *,
        send: t.Literal[False],
    ) -> _Pending[bytes]: ...
    @t.overload
    def write(
        self,
        data: bytes,
        offset: int = 0,
        write_through: bool = False,
        unbuffered: bool = False,
        wait: bool = True,
        send: t.Literal[True] = True,
    ) -> int: ...
    @t.overload
    def write(
        self,
        data: bytes,
        offset: int = 0,
        write_through: bool = False,
        unbuffered: bool = False,
        wait: bool = True,
        *,
        send: t.Literal[False],
    ) -> _Pending[int]: ...
    @t.overload
    def query_directory(
        self,
        pattern: str,
        file_information_class: int,
        flags: int | None = None,
        file_index: int = 0,
        max_output: int = ...,
        send: t.Literal[True] = True,
    ) -> list[Structure]: ...
    @t.overload
    def query_directory(
        self,
        pattern: str,
        file_information_class: int,
        flags: int | None = None,
        file_index: int = 0,
        max_output: int = ...,
        *,
        send: t.Literal[False],
    ) -> _Pending[list[Structure]]: ...
    @t.overload
    def close(self, get_attributes: bool = False, send: t.Literal[True] = True) -> Structure | None: ...
    @t.overload
    def close(self, get_attributes: bool = False, *, send: t.Literal[False]) -> _Pending[Structure | None]: ...
