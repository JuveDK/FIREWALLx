import struct
import ctypes
from ctypes import wintypes
import os
import sys

def embed_ico(exe_path, ico_path):
    if not os.path.exists(exe_path):
        print(f"[SKIP] Target executable not found: {exe_path}")
        return False
    if not os.path.exists(ico_path):
        print(f"[ERROR] Icon not found: {ico_path}")
        return False

    with open(ico_path, "rb") as f:
        ico_data = f.read()

    reserved, type_, count = struct.unpack_from("<HHH", ico_data, 0)
    if reserved != 0 or type_ != 1:
        raise ValueError("Invalid ICO file format")

    grp_header = bytearray()
    grp_header.extend(struct.pack("<HHH", 0, 1, count))

    icons = []
    offset = 6
    for i in range(count):
        width, height, colors, res_b, planes, bpp, size, img_offset = struct.unpack_from("<BBBBHHII", ico_data, offset)
        offset += 16
        n_id = i + 1
        grp_entry = struct.pack("<BBBBHHIH", width, height, colors, res_b, planes, bpp, size, n_id)
        grp_header.extend(grp_entry)
        img_bytes = ico_data[img_offset:img_offset+size]
        icons.append((n_id, img_bytes))

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    BeginUpdateResourceW = kernel32.BeginUpdateResourceW
    BeginUpdateResourceW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL]
    BeginUpdateResourceW.restype = wintypes.HANDLE

    UpdateResourceW = kernel32.UpdateResourceW
    UpdateResourceW.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.WORD,
        ctypes.c_void_p,
        wintypes.DWORD
    ]
    UpdateResourceW.restype = wintypes.BOOL

    EndUpdateResourceW = kernel32.EndUpdateResourceW
    EndUpdateResourceW.argtypes = [wintypes.HANDLE, wintypes.BOOL]
    EndUpdateResourceW.restype = wintypes.BOOL

    RT_ICON = 3
    RT_GROUP_ICON = 14
    LANG_NEUTRAL = 0

    h_update = BeginUpdateResourceW(exe_path, False)
    if not h_update:
        err = ctypes.get_last_error()
        print(f"[ERROR] BeginUpdateResourceW failed on {exe_path} (error {err})")
        return False

    grp_buf = ctypes.create_string_buffer(bytes(grp_header), len(grp_header))
    res = UpdateResourceW(
        h_update,
        ctypes.c_void_p(RT_GROUP_ICON),
        ctypes.c_void_p(1),
        LANG_NEUTRAL,
        ctypes.cast(grp_buf, ctypes.c_void_p),
        len(grp_header)
    )
    if not res:
        err = ctypes.get_last_error()
        EndUpdateResourceW(h_update, True)
        print(f"[ERROR] UpdateResourceW GRPICON failed (error {err})")
        return False

    for n_id, img_bytes in icons:
        buf = ctypes.create_string_buffer(img_bytes, len(img_bytes))
        res = UpdateResourceW(
            h_update,
            ctypes.c_void_p(RT_ICON),
            ctypes.c_void_p(n_id),
            LANG_NEUTRAL,
            ctypes.cast(buf, ctypes.c_void_p),
            len(img_bytes)
        )
        if not res:
            err = ctypes.get_last_error()
            EndUpdateResourceW(h_update, True)
            print(f"[ERROR] UpdateResourceW RT_ICON #{n_id} failed (error {err})")
            return False

    if not EndUpdateResourceW(h_update, False):
        err = ctypes.get_last_error()
        print(f"[ERROR] EndUpdateResourceW failed (error {err})")
        return False

    print(f"[OK] Icon successfully embedded into: {exe_path}")
    return True

if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ico = os.path.join(base_dir, "assets", "firewallx.ico")

    targets = [
        os.path.join(base_dir, "FIREWALLx.exe"),
        os.path.join(base_dir, "target", "release", "FIREWALLx.exe"),
        os.path.join(base_dir, "target", "release", "firewallx-launcher.exe"),
        os.path.join(base_dir, "target", "release", "firewallx-tui.exe"),
        os.path.join(base_dir, "target", "release", "firewallx-daemon.exe"),
        os.path.join(base_dir, "target", "release", "firewallx-tray.exe"),
        os.path.join(base_dir, "target", "debug", "firewallx-tui.exe"),
        os.path.join(base_dir, "target", "debug", "firewallx-daemon.exe"),
        os.path.join(base_dir, "target", "debug", "firewallx-tray.exe"),
    ]

    for target in targets:
        embed_ico(target, ico)
