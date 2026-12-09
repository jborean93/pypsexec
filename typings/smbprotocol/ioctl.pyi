# Copyright: (c) 2026, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from smbprotocol.structure import Structure

class CtlCode:
    FSCTL_DFS_GET_REFERRALS: int
    FSCTL_PIPE_PEEK: int
    FSCTL_PIPE_WAIT: int
    FSCTL_PIPE_TRANSCEIVE: int
    FSCTL_SRV_COPYCHUNK: int
    FSCTL_SRV_ENUMERATE_SNAPSHOTS: int
    FSCTL_SRV_REQUEST_RESUME_KEY: int
    FSCTL_SRV_READ_HASH: int
    FSCTL_SRV_COPYCHUNK_WRITE: int
    FSCTL_LMR_REQUEST_RESILIENCY: int
    FSCTL_QUERY_NETWORK_INTERFACE_INFO: int
    FSCTL_SET_REPARSE_POINT: int
    FSCTL_GET_REPARSE_POINT: int
    FSCTL_DELETE_REPARSE_POINT: int
    FSCTL_CREATE_OR_GET_OBJECT_ID: int
    FSCTL_SET_SPARSE: int
    FSCTL_QUERY_ALLOCATED_RANGES: int
    FSCTL_DFS_GET_REFERRALS_EX: int
    FSCTL_SET_ZERO_DATA: int
    FSCTL_FILE_LEVEL_TRIM: int
    FSCTL_VALIDATE_NEGOTIATE_INFO: int

class IOCTLFlags:
    SMB2_0_IOCTL_IS_IOCTL: int
    SMB2_0_IOCTL_IS_FSCTL: int

class SMB2IOCTLRequest(Structure): ...
class SMB2IOCTLResponse(Structure): ...
