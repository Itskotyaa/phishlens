"""PhishLens package.

On Windows, lib_lightgbm.dll is built with a recent MSVC toolset and crashes
(access violation in std::mutex) when an older MSVCP140.dll from System32 is
loaded into the process first. A current copy of the runtime is therefore
loaded by full path before any other package can pull in the old one.
"""
import os as _os
import sys as _sys

if _sys.platform == "win32":
    def _preload_msvcp():
        import ctypes
        import importlib.util
        candidates = []
        for pkg, sub in (("lightgbm", "bin"), ("sklearn", ".libs")):
            spec = importlib.util.find_spec(pkg)
            if spec and spec.origin:
                candidates.append(_os.path.join(_os.path.dirname(spec.origin), sub, "msvcp140.dll"))
        for path in candidates:
            if _os.path.exists(path):
                try:
                    ctypes.WinDLL(path)
                    return path
                except OSError:
                    continue
        return None

    MSVCP_PRELOADED = _preload_msvcp()
