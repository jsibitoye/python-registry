"""Generate registry fixtures using only Windows application-hive and offline-hive APIs."""
import argparse
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import struct
import tempfile
import winreg

BINARY_VALUE = b"Windows registry value sample.\n" * 700
TEXT_VALUE = "Windows registry text sample.\n" * 350
VALUES = (
    ("SmallDword", winreg.REG_DWORD, struct.pack("<I", 42)),
    ("SmallBinary", winreg.REG_BINARY, b"small value sample"),
    ("LargeBinary", winreg.REG_BINARY, BINARY_VALUE),
    ("LargeText", winreg.REG_SZ, (TEXT_VALUE + "\0").encode("utf-16-le")),
)


def function(library, name, *types):
    call = getattr(library, name)
    call.argtypes = types
    call.restype = wintypes.DWORD
    return call


def check(status):
    if status:
        raise ctypes.WinError(status)


def write_legacy(path):
    advapi = ctypes.WinDLL("advapi32.dll", winmode=0x800)
    load = function(advapi, "RegLoadAppKeyW", wintypes.LPCWSTR, ctypes.POINTER(wintypes.HANDLE),
                    wintypes.DWORD, wintypes.DWORD, wintypes.DWORD)
    put = function(advapi, "RegSetValueExW", wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD,
                   wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD)
    key = wintypes.HANDLE()
    check(load(str(path), ctypes.byref(key), winreg.KEY_READ | winreg.KEY_WRITE, 1, 0))
    try:
        for name, kind, data in VALUES:
            check(put(key, name, 0, kind, data, len(data)))
        winreg.FlushKey(key.value)
    finally:
        winreg.CloseKey(key.value)


def write_modern(path):
    offreg = ctypes.WinDLL("offreg.dll", winmode=0x800)
    create = function(offreg, "ORCreateHive", ctypes.POINTER(wintypes.HANDLE))
    close = function(offreg, "ORCloseHive", wintypes.HANDLE)
    put = function(offreg, "ORSetValue", wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD,
                   ctypes.c_void_p, wintypes.DWORD)
    save = function(offreg, "ORSaveHive", wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD)
    key = wintypes.HANDLE()
    check(create(ctypes.byref(key)))
    try:
        for name, kind, data in VALUES:
            check(put(key, name, kind, data, len(data)))
        check(save(key, str(path), 6, 1))
    finally:
        check(close(key))


def check_native_values(path):
    offreg = ctypes.WinDLL("offreg.dll", winmode=0x800)
    open_hive = function(offreg, "OROpenHive", wintypes.LPCWSTR, ctypes.POINTER(wintypes.HANDLE))
    get = function(offreg, "ORGetValue", wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR,
                   ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD))
    close = function(offreg, "ORCloseHive", wintypes.HANDLE)
    key = wintypes.HANDLE()
    check(open_hive(str(path), ctypes.byref(key)))
    try:
        for name, kind, expected in VALUES:
            result_type = wintypes.DWORD()
            size = wintypes.DWORD(len(expected))
            buffer = ctypes.create_string_buffer(size.value)
            check(get(key, None, name, ctypes.byref(result_type), buffer, ctypes.byref(size)))
            assert (result_type.value, buffer.raw[:size.value]) == (kind, expected)
    finally:
        check(close(key))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    dest = parser.parse_args().output.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    for name, writer, version in (("legacy", write_legacy, (1, 3)), ("segmented", write_modern, (1, 5))):
        output = dest / (name + ".hive")
        if output.exists():
            raise FileExistsError(output)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "native-registry-value-storage-fixture-files"
            directory.mkdir()
            path = directory / (name + ".hive")
            writer(path)
            check_native_values(path)
            data = path.read_bytes()
            assert data[:4] == b"regf" and struct.unpack_from("<II", data, 20) == version
            # Windows can store the tail of the source filename in the base block.
            header_path = data[48:112].decode("utf-16-le").rstrip("\0")
            if header_path and not str(path).endswith(header_path):
                raise ValueError("Unexpected filename in the hive header")
            for field in ("USERPROFILE", "COMPUTERNAME", "USERNAME"):
                value = os.environ.get(field, "")
                if len(value) >= 4:
                    for encoding in ("utf-8", "utf-16-le"):
                        if value.lower().encode(encoding) in data.lower():
                            raise ValueError("Unexpected host identifier in fixture")
            output.write_bytes(data)
            print(f"{output.name}  {len(data)} bytes  SHA256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
