"""Interact with the dedicated VM's local named-pipe serial console.

JSON lines on stdin: {"op":"read","wait":2} or
{"op":"send","data":"\r","wait":2}. No desktop input is injected.
"""
import ctypes
from ctypes import wintypes
import json
import msvcrt
import os
import sys
import threading
import time

import pyte

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")
pipe = r"\\.\pipe\IA-pfSense"
fd = os.open(pipe, os.O_RDWR | os.O_BINARY)
handle = msvcrt.get_osfhandle(fd)
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
peek = kernel.PeekNamedPipe
peek.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                 ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
peek.restype = wintypes.BOOL
screen = pyte.Screen(80, 25)
stream = pyte.ByteStream(screen)
lock = threading.Lock()
stop = threading.Event()


def reader():
    while not stop.is_set():
        available = wintypes.DWORD()
        if not peek(handle, None, 0, None, ctypes.byref(available), None):
            print("Serial pipe disconnected:", ctypes.get_last_error(), flush=True)
            stop.set()
            return
        if available.value:
            data = os.read(fd, min(available.value, 65536))
            with lock:
                stream.feed(data)
        else:
            time.sleep(0.03)


def show(wait):
    time.sleep(min(max(float(wait), 0), 30))
    with lock:
        print("--- SERIAL SCREEN ---", flush=True)
        print("\n".join(line.rstrip() for line in screen.display).rstrip(), flush=True)
        print("--- END SCREEN ---", flush=True)


threading.Thread(target=reader, daemon=True).start()
print("Connected to IA-pfSense serial console", flush=True)
show(4)
try:
    for line in sys.stdin:
        command = json.loads(line)
        if command.get("op") == "close":
            break
        if command.get("op") == "send":
            os.write(fd, command["data"].encode("utf-8"))
        show(command.get("wait", 2))
finally:
    stop.set()
    os.close(fd)
