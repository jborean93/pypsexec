# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import dataclasses
import pkgutil
import struct
from datetime import UTC, datetime

import pytest

from pypsexec._paexec import (
    PAExecFileInfo,
    PAExecMsg,
    PAExecMsgId,
    PAExecReturnBuffer,
    PAExecSettingsBuffer,
    PAExecSettingsMsg,
    PAExecStartBuffer,
    ProcessPriority,
    _xor_data,
    get_unique_id,
    paexec_out_stream,
)
from pypsexec.exceptions import (
    PAExecException,
)

SETTINGS_MSG = (
    b"\x01\x00\x01\x02\x03\x04\x00\x06"
    b"\x06\x0f\x07\x14\x16\x13\x1d\x19"
    b"\x1a\x27\x22\x2d\x2e\x2b\x35\x31"
    b"\x32\x3f\x3a\x45\x46\x43\x4c\x49"
    b"\x4a\x57\x50\x5d\x5e\x5b\x64\x60"
    b"\x62\x6f\x6c\x75\x76\x73\x0c\x79"
    b"\x1b\x87\xf3\x8d\xfd\x8b\x90\x91"
    b"\x92\x9f\xed\xa5\xd5\xa3\xc9\xa9"
    b"\xd8\xb7\xb0\xbd\xbe\xbb\xc4\xc1"
    b"\xe2\xcf\xc8\xd5\xd3\xd3\xdc\xd9"
    b"\xbb\xe7\xce\xed\x8b\xeb\x8c\xf1"
    b"\x97\xff\xfc\x05\x07\x02\x6c\x08"
    b"\x79\x16\x76\x1c\x2e\x1a\x25\x20"
    b"\x23\x2e\x29\x34\x37\x3b\x3d\x38"
    b"\x3b\x05\x41\x76\x4f\x16\x55\x23"
    b"\x53\x31\x59\x11\x67\x10\x6d\x0b"
    b"\x6b\x13\x71\x75\x7f\x7a\x85\xc3"
    b"\x83\xb4\x89\xc8\x97\xe6\x9d\xf9"
    b"\x9b\xd4\xa1\xcb\xaf\xcf\xb5\xc4"
    b"\xb3\xbc\xb9\xc4\xc7\xc6\xcd\xc8"
    b"\xcb\xa5\xd1\xae\xdf\xb9\xe5\xd1"
    b"\xe3\xee\x69\xca\x22\x2c\x4c\x65"
    b"\xfa\x06\x06\x0b\x08\x0d\x12\x17"
    b"\x14\x19\x1a\x23\x20\x25\x59\x2f"
    b"\x5e\x31\x55\x3b\x0a\x3d\x42\xc7"
    b"\x7a\x9c\x90\xe2\xcd\x54\x5a\x5f"
    b"\x5c\x61\x66\x6b\x68\x6d\x72\x75"
    b"\x74\x79\x7e\x86\x80\x85\x8a\xeb"
    b"\x8c\xf4\x96\xe8\x98\xe9\xa2\x96"
    b"\xa4\xa9\x2e\x8d\x65\x6b\x0b\x22"
    b"\xbd\xc1\xc6\xcb\xc8\xcd\xd2\xd7"
    b"\xd4\xd9\xdb\xe3\xe0\xe5\x8e\xef"
    b"\x89\xf1\x85\xfb\x8c\xfd\x30\x06"
    b"\x05\x88\x31\xc7\xcf\xa5\x86\x1f"
    b"\x1d\x20\x27\x2a\x29\x2c\x33\x36"
    b"\x35\x38\x02\x07\x04"
)

SETTINGS_BUFFER = (
    b"\x01\x00\x00\x00"
    b"\x02\x00\x00\x00"
    b"\x01\x00\x00\x00\x02\x00\x00\x00"
    b"\x00"
    b"\x00"
    b"\x00"
    b"\x00"
    b"\x00"
    b"\x00\x00\x00\x00"
    b"\x01"
    b"\x00"
    b"\x00"
    b"\x04\x00\x00\x00"
    b"\x70\x00\x61\x00\x73\x00\x73\x00"
    b"\x04\x00\x00\x00"
    b"\x75\x00\x73\x00\x65\x00\x72\x00"
    b"\x00"
    b"\x00\x00\x00\x00"
    b"\x00"
    b"\x20\x00\x00\x00"
    b"\x05\x00\x00\x00"
    b"\x61\x00\x2e\x00\x65\x00\x78\x00"
    b"\x65\x00"
    b"\x04\x00\x00\x00"
    b"\x61\x00\x72\x00\x67\x00\x31\x00"
    b"\x00"
    b"\x00"
    b"\x00\x00\x00\x00"
    b"\x00"
    b"\x09\x00\x00\x00"
    b"\x43\x00\x3a\x00\x5c\x00\x73\x00"
    b"\x6f\x00\x75\x00\x72\x00\x63\x00"
    b"\x65\x00"
    b"\x09\x00\x00\x00"
    b"\x43\x00\x3a\x00\x5c\x00\x74\x00"
    b"\x61\x00\x72\x00\x67\x00\x65\x00"
    b"\x74\x00"
    b"\x02\x00\x00\x00"
    b"\x04\x00\x00\x00"
    b"\x73\x00\x72\x00\x63\x00\x31\x00"
    b"\x00\x80\x3e\xd5\xde\xb1\x9d\x01"
    b"\x00\x00\x00\x00"
    b"\x00\x00\x00\x00"
    b"\x00"
    b"\x04\x00\x00\x00"
    b"\x73\x00\x72\x00\x63\x00\x32\x00"
    b"\x00\x80\x3e\xd5\xde\xb1\x9d\x01"
    b"\x00\x00\x00\x00"
    b"\x00\x00\x00\x00"
    b"\x00"
    b"\x02\x00\x00\x00"
    b"\x05\x00\x00\x00"
    b"\x64\x00\x65\x00\x73\x00\x74\x00"
    b"\x31\x00"
    b"\x00\x80\x3e\xd5\xde\xb1\x9d\x01"
    b"\x00\x00\x00\x00"
    b"\x00\x00\x00\x00"
    b"\x00"
    b"\x05\x00\x00\x00"
    b"\x64\x00\x65\x00\x73\x00\x74\x00"
    b"\x32\x00"
    b"\x00\x80\x3e\xd5\xde\xb1\x9d\x01"
    b"\x00\x00\x00\x00"
    b"\x00\x00\x00\x00"
    b"\x00"
    b"\x00\x00\x00\x00"
)

FILE_INFO = (
    b"\x04\x00\x00\x00"
    b"\x66\x00\x69\x00\x6c\x00\x65\x00"
    b"\x00\x80\x3e\xd5\xde\xb1\x9d\x01"
    b"\x0a\x00\x00\x00"
    b"\x0a\x00\x00\x00"
    b"\x01"
)

EPOCH = datetime.fromtimestamp(0, tz=UTC)


def _settings_buffer() -> PAExecSettingsBuffer:
    return PAExecSettingsBuffer(
        processors=(1, 2),
        interactive=True,
        password="pass",
        username="user",
        executable="a.exe",
        arguments="arg1",
        src_dir="C:\\source",
        dest_dir="C:\\target",
        src_files=(
            PAExecFileInfo(filename="src1", file_last_write=EPOCH),
            PAExecFileInfo(filename="src2", file_last_write=EPOCH),
        ),
        dest_files=(
            PAExecFileInfo(filename="dest1", file_last_write=EPOCH),
            PAExecFileInfo(filename="dest2", file_last_write=EPOCH),
        ),
    )


def _assert_settings_buffer(actual: PAExecSettingsBuffer) -> None:
    assert actual == _settings_buffer()
    assert actual.version == 1
    assert actual.processors == (1, 2)
    assert not actual.copy_files
    assert not actual.force_copy
    assert not actual.copy_if_newer_or_higher_ver
    assert not actual.asynchronous
    assert not actual.dont_load_profile
    assert actual.interactive_session == 0
    assert actual.interactive
    assert not actual.run_elevated
    assert not actual.run_limited
    assert actual.password == "pass"
    assert actual.username == "user"
    assert not actual.use_system_account
    assert actual.working_dir == ""
    assert not actual.show_ui_on_win_logon
    assert actual.priority == ProcessPriority.NORMAL_PRIORITY_CLASS
    assert isinstance(actual.priority, ProcessPriority)
    assert actual.executable == "a.exe"
    assert actual.arguments == "arg1"
    assert not actual.disable_file_redirection
    assert not actual.enable_debug
    assert actual.remote_log_path == ""
    assert not actual.no_delete
    assert actual.src_dir == "C:\\source"
    assert actual.dest_dir == "C:\\target"
    assert [f.filename for f in actual.src_files] == ["src1", "src2"]
    assert [f.filename for f in actual.dest_files] == ["dest1", "dest2"]
    for file_info in actual.src_files + actual.dest_files:
        assert file_info.file_last_write == EPOCH
        assert file_info.file_version_ls == 0
        assert file_info.file_version_ms == 0
        assert not file_info.copy_file
    assert actual.timeout_seconds == 0


def test_paexec_out_stream() -> None:
    actual = b""
    for data, _ in paexec_out_stream(4096):
        actual += data

    assert actual == pkgutil.get_data("pypsexec", "paexec.exe")


def test_get_unique_id() -> None:
    comp_name = "ABCDEF"
    pid = 1234
    expected = 4326547
    actual = get_unique_id(pid, comp_name)
    assert actual == expected


def test_get_unique_id_short_hostname() -> None:
    comp_name = "A"
    pid = 1234
    expected = 1171
    actual = get_unique_id(pid, comp_name)
    assert actual == expected


class TestPAExecMsg:
    def test_create_message(self) -> None:
        message = PAExecMsg(msg_id=PAExecMsgId.MSGID_OK, unique_id=1234, buffer=b"\x01\x02\x03\x04")
        expected = b"\x04\x00\xd2\x04\x00\x00\x04\x00\x00\x00\x01\x02\x03\x04"
        actual = message.pack()
        assert len(actual) == 14
        assert actual == expected

    def test_parse_message(self) -> None:
        data = b"\x04\x00\xd2\x04\x00\x00\x04\x00\x00\x00\x01\x02\x03\x04"
        actual = PAExecMsg.unpack(data)
        assert actual.msg_id == PAExecMsgId.MSGID_OK
        assert isinstance(actual.msg_id, PAExecMsgId)
        assert actual.unique_id == 1234
        assert actual.buffer == b"\x01\x02\x03\x04"
        actual.check_resp()

    def test_parse_message_fail_response(self) -> None:
        data = b"\x06\x00\xd2\x04\x00\x00\x08\x00\x00\x00\x04\x00\x00\x00\x68\x00\x69\x00"
        actual = PAExecMsg.unpack(data)
        with pytest.raises(PAExecException) as exc:
            actual.check_resp()
        assert str(exc.value) == "Received exception from remote PAExec service: hi"
        assert exc.value.msg_id == PAExecMsgId.MSGID_FAILED
        assert exc.value.buffer == b"\x04\x00\x00\x00\x68\x00\x69\x00"

    def test_is_frozen(self) -> None:
        message = PAExecMsg(msg_id=PAExecMsgId.MSGID_OK, unique_id=1)
        with pytest.raises(dataclasses.FrozenInstanceError):
            message.unique_id = 2  # pyright: ignore[reportAttributeAccessIssue]


class TestPAExecSettingsMsg:
    def test_create_message(self) -> None:
        message = PAExecSettingsMsg(
            msg_id=PAExecMsgId.MSGID_SETTINGS,
            xor_val=0x04030201,
            unique_id=1,
            buffer=_settings_buffer(),
        )
        actual = message.pack()
        assert len(actual) == 285
        assert actual == SETTINGS_MSG

    def test_parse_message(self) -> None:
        actual = PAExecSettingsMsg.unpack(SETTINGS_MSG)
        assert actual.msg_id == PAExecMsgId.MSGID_SETTINGS
        assert actual.xor_val == 67305985
        assert actual.unique_id == 1
        _assert_settings_buffer(actual.buffer)

    def test_buffer_length_is_payload_size(self) -> None:
        # PAExec's RemMsg::GetDataToSend sends the payload size after the unique id
        data = _xor_data(0x04030201, SETTINGS_MSG[6:])
        assert struct.unpack("<II", data[:8]) == (1, len(SETTINGS_BUFFER))
        assert data[8:] == SETTINGS_BUFFER

    def test_random_xor_val(self) -> None:
        message = PAExecSettingsMsg(unique_id=1, buffer=PAExecSettingsBuffer())
        assert message.msg_id == PAExecMsgId.MSGID_SETTINGS
        assert PAExecSettingsMsg.unpack(message.pack()) == message

    def test_xor_val_wraps(self) -> None:
        message = PAExecSettingsMsg(unique_id=1, xor_val=0xFFFFFFFF, buffer=_settings_buffer())
        assert PAExecSettingsMsg.unpack(message.pack()) == message

    def test_password_not_in_repr(self) -> None:
        message = PAExecSettingsMsg(unique_id=1, buffer=PAExecSettingsBuffer(password="secret"))
        assert "secret" not in repr(message)


class TestPAExecSettingsBuffer:
    def test_create_message(self) -> None:
        actual = _settings_buffer().pack()
        assert len(actual) == 271
        assert actual == SETTINGS_BUFFER

    def test_parse_message(self) -> None:
        _assert_settings_buffer(PAExecSettingsBuffer.unpack(SETTINGS_BUFFER))


class TestPAExecFileInfo:
    def test_create_message(self) -> None:
        message = PAExecFileInfo(
            filename="file",
            file_last_write=datetime(1970, 1, 1),
            file_version_ls=10,
            file_version_ms=10,
            copy_file=True,
        )
        actual = message.pack()
        assert len(actual) == 29
        assert actual == FILE_INFO

    def test_parse_message(self) -> None:
        actual = PAExecFileInfo.unpack(FILE_INFO)
        assert actual.filename == "file"
        assert actual.file_last_write == EPOCH
        assert actual.file_version_ls == 10
        assert actual.file_version_ms == 10
        assert actual.copy_file

    def test_parse_max_filetime(self) -> None:
        data = b"\x00\x00\x00\x00" + b"\xff" * 8 + b"\x00" * 9
        actual = PAExecFileInfo.unpack(data)
        assert actual.file_last_write == datetime.max


class TestPAExecStartBuffer:
    def test_create_message(self) -> None:
        message = PAExecStartBuffer(process_id=1234, comp_name="comp")
        expected = b"\xd2\x04\x00\x00\x04\x00\x00\x00\x63\x00\x6f\x00\x6d\x00\x70\x00"
        actual = message.pack()
        assert len(actual) == 16
        assert actual == expected

    def test_parse_message(self) -> None:
        data = b"\xd2\x04\x00\x00\x04\x00\x00\x00\x63\x00\x6f\x00\x6d\x00\x70\x00"
        actual = PAExecStartBuffer.unpack(data)
        assert actual.process_id == 1234
        assert actual.comp_name == "comp"


class TestPAExecReturnBuffer:
    def test_create_message(self) -> None:
        message = PAExecReturnBuffer(return_code=10)
        expected = b"\x0a\x00\x00\x00"
        actual = message.pack()
        assert len(actual) == 4
        assert actual == expected

    def test_parse_message(self) -> None:
        actual = PAExecReturnBuffer.unpack(b"\x0a\x00\x00\x00")
        assert actual.return_code == 10


def test_deprecated_paexec_module_process_priority() -> None:
    import pypsexec
    import pypsexec.paexec

    with pytest.warns(DeprecationWarning, match="use pypsexec.ProcessPriority instead"):
        actual = pypsexec.paexec.ProcessPriority

    assert actual is pypsexec.ProcessPriority


def test_deprecated_paexec_module_from_import() -> None:
    with pytest.warns(DeprecationWarning, match="use pypsexec.ProcessPriority instead"):
        from pypsexec.paexec import ProcessPriority as actual

    assert actual is ProcessPriority


def test_deprecated_paexec_module_unknown_attribute() -> None:
    import pypsexec.paexec

    with pytest.raises(AttributeError, match="has no attribute 'PAExecMsg'"):
        pypsexec.paexec.PAExecMsg
