"""
AddressSanitizer + UndefinedBehaviorSanitizer for the native tests
(env:native only), when the host compiler supports them.

The PDU codec and the AT parsers read untrusted input (test_pdu_fuzz
feeds them mutated and truncated PDUs): a read out of bounds must stop
the test run, not pass silently. The probe compiles and links a trivial
program with the flags; without support the tests run without them (the
build log says so).
"""

import os
import subprocess
import tempfile

Import("env")  # noqa: F821

FLAGS = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]


def supported(cxx):
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "probe.cpp")
        with open(src, "w") as f:
            f.write("int main() { return 0; }\n")
        try:
            r = subprocess.run([cxx, *FLAGS, src, "-o", os.path.join(tmp, "probe")],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0


cxx = env.subst("$CXX")  # noqa: F821
if supported(cxx):
    env.Append(CCFLAGS=FLAGS, LINKFLAGS=FLAGS)  # noqa: F821
else:
    print("native_sanitize: the host compiler has no ASan/UBSan - native tests run without them")
